//
// ntid_milan_session.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_milan_session.hpp"

#include <cstdio>
#include <cstring>

std::vector<NTIDMilanGallerySlot> NTIDMilanSession::decodeGallery(const std::vector<NTIDIdentityBlob> &gallery) const {
    std::vector<NTIDMilanGallerySlot> decoded;
    decoded.reserve(gallery.size());
    for (const NTIDIdentityBlob &item : gallery) {
        if (item.data.empty())
            continue;
        NTIDMilanGallerySlot slot {};
        if (!matcher_.deserializeTemplate(item.data.data(), item.data.size(), slot.tmpl))
            continue;
        slot.uid = item.uid;
        memcpy(slot.uuid, item.uuid, 16);
        decoded.push_back(std::move(slot));
    }
    return decoded;
}

void NTIDMilanSession::reset() {
    enrollOpId_ = 0;
    pendingEnroll_ = NTIDTemplateData {};
    matchOpId_ = 0;
    gallery_.clear();
    allowAdaptive_ = true;
}

void NTIDMilanSession::handleEnrollFrame(uint64_t opId,
                                         const std::atomic<uint64_t> &activeOpId,
                                         uint32_t targetSamples,
                                         const NTIDRawFrame &frame,
                                         const NTIDSensorCallbacks &callbacks,
                                         const std::function<void()> &onCompletedDisarm,
                                         const std::function<void(const std::string &)> &logFn) {
    if (opId == 0 || activeOpId.load() != opId)
        return;

    if (enrollOpId_ != opId) {
        pendingEnroll_ = NTIDTemplateData {};
        enrollOpId_ = opId;
    }

    NTIDQualityReport quality {};
    if (!matcher_.enrollFrame(pendingEnroll_, frame, &quality)) {
        if (logFn) {
            char buf[160];
            snprintf(buf,
                     sizeof(buf),
                     "enroll sample rejected: %s (cov=%.2f q=%.2f kp=%u)",
                     quality.rejectReason.empty() ? "retry" : quality.rejectReason.c_str(),
                     quality.coverageRatio,
                     quality.coherence,
                     quality.keypointCount);
            logFn(buf);
        }
        if (activeOpId.load() == opId && callbacks.onCaptureFeedback) {
            const NTIDCaptureFeedback fb = (quality.coverageRatio < 0.35f) ? NTIDCaptureFeedback::InsufficientArea
                                                                           : NTIDCaptureFeedback::PoorQuality;
            callbacks.onCaptureFeedback(opId, fb);
        }
        return;
    }

    if (activeOpId.load() != opId)
        return;

    const uint32_t target = targetSamples ? targetSamples : matcher_.recommendedEnrollSamples();
    const uint32_t count = pendingEnroll_.sampleCount;
    if (callbacks.onEnrollProgress)
        callbacks.onEnrollProgress(opId, count, target);

    if (count >= target) {
        std::vector<uint8_t> serialized;
        const bool ok = matcher_.finalizeEnroll(pendingEnroll_) &&
                        matcher_.serializeTemplate(pendingEnroll_, serialized) &&
                        !serialized.empty();
        pendingEnroll_ = NTIDTemplateData {};
        enrollOpId_ = 0;
        if (onCompletedDisarm)
            onCompletedDisarm();
        if (ok) {
            if (callbacks.onEnrollCompleted)
                callbacks.onEnrollCompleted(opId, serialized);
        } else if (callbacks.onEnrollFailed) {
            callbacks.onEnrollFailed(opId, "failed to finalize Milan template");
        }
    }
}

void NTIDMilanSession::handleMatchFrame(
    uint64_t opId,
    const std::atomic<uint64_t> &activeOpId,
    const std::function<bool(std::vector<NTIDMilanGallerySlot> &, bool &)> &loadGallery,
    const NTIDRawFrame &frame,
    const NTIDSensorCallbacks &callbacks,
    const std::function<void(const std::string &)> &logFn) {
    if (opId == 0 || activeOpId.load() != opId)
        return;

    if (matchOpId_ != opId) {
        if (!loadGallery(gallery_, allowAdaptive_))
            return;
        matchOpId_ = opId;
    }

    std::vector<NTIDGalleryEntry> view;
    view.reserve(gallery_.size());
    for (NTIDMilanGallerySlot &slot : gallery_) {
        NTIDGalleryEntry entry {};
        entry.uid = slot.uid;
        memcpy(entry.uuid, slot.uuid, 16);
        entry.tmpl = &slot.tmpl;
        view.push_back(entry);
    }

    NTIDQualityReport quality {};
    const NTIDMatchResult m = matcher_.matchFrame(frame, view, allowAdaptive_, &quality);
    if (activeOpId.load() != opId)
        return;

    if (logFn) {
        char buf[128];
        snprintf(buf,
                 sizeof(buf),
                 "match verify matched=%d score=%.3f inliers=%u gallery=%zu",
                 m.matched ? 1 : 0,
                 m.score,
                 m.inliers,
                 view.size());
        logFn(buf);
    }

    if (m.matched && m.matchedGalleryIndex >= 0 && static_cast<size_t>(m.matchedGalleryIndex) < gallery_.size()) {
        NTIDMilanGallerySlot &hit = gallery_[static_cast<size_t>(m.matchedGalleryIndex)];
        std::vector<uint8_t> updatedBlob;
        if (m.templateUpdated)
            (void)matcher_.serializeTemplate(hit.tmpl, updatedBlob);
        if (callbacks.onMatchResult)
            callbacks.onMatchResult(opId, hit.uid, hit.uuid, updatedBlob.empty() ? nullptr : &updatedBlob);
    } else if (callbacks.onNoMatch) {
        callbacks.onNoMatch(opId);
    }
}
