//
// ntid_press_session.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_press_session.hpp"

#include <stdio.h>
#include <string.h>

std::vector<NTIDPressGallerySlot> NTIDPressSession::decodeGallery(const std::vector<NTIDIdentityBlob> &gallery) const {
    std::vector<NTIDPressGallerySlot> out;
    out.reserve(gallery.size());
    for (const auto &blob : gallery) {
        NTIDPressTemplate tmpl {};
        if (!NTIDPressMatcher::deserializeTemplate(blob.data.data(), blob.data.size(), tmpl))
            continue;
        NTIDPressGallerySlot slot {};
        slot.uid = blob.uid;
        memcpy(slot.uuid, blob.uuid, sizeof(slot.uuid));
        slot.tmpl = std::move(tmpl);
        out.push_back(std::move(slot));
    }
    return out;
}

void NTIDPressSession::reset() {
    enrollOpId_ = 0;
    pendingEnroll_ = {};
    matchOpId_ = 0;
    gallery_.clear();
    allowAdaptive_ = true;
}

void NTIDPressSession::handleEnrollFrame(uint64_t opId,
                                         const std::atomic<uint64_t> &activeOpId,
                                         uint32_t targetSamples,
                                         const NTIDGrayFrame &frame,
                                         const NTIDSensorCallbacks &callbacks,
                                         const std::function<void()> &onCompletedDisarm,
                                         const std::function<void(const std::string &)> &logFn) {
    if (enrollOpId_ != opId) {
        enrollOpId_ = opId;
        pendingEnroll_ = {};
    }

    NTIDPressEnrollResult res = matcher_.addEnrollSample(pendingEnroll_, frame, targetSamples);
    if (logFn) {
        char msg[160];
        snprintf(msg,
                 sizeof(msg),
                 "enroll sample accepted=%d poor=%d count=%u/%u kp=%u%s%s",
                 res.accepted ? 1 : 0,
                 res.poorQuality ? 1 : 0,
                 res.sampleCount,
                 targetSamples,
                 res.keypointCount,
                 res.reason.empty() ? "" : " reason=",
                 res.reason.c_str());
        logFn(msg);
    }

    if (activeOpId.load() != opId)
        return;

    if (!res.accepted) {
        if (callbacks.onCaptureFeedback)
            callbacks.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
        return;
    }

    if (callbacks.onEnrollProgress)
        callbacks.onEnrollProgress(opId, res.sampleCount, targetSamples);

    if (res.sampleCount >= targetSamples) {
        std::vector<uint8_t> blob;
        bool ok = NTIDPressMatcher::serializeTemplate(pendingEnroll_, blob);
        pendingEnroll_ = {};
        enrollOpId_ = 0;
        if (onCompletedDisarm)
            onCompletedDisarm();
        if (ok) {
            if (callbacks.onEnrollCompleted)
                callbacks.onEnrollCompleted(opId, blob);
        } else if (callbacks.onEnrollFailed) {
            callbacks.onEnrollFailed(opId, "failed to serialize press template");
        }
    }
}

void NTIDPressSession::handleMatchFrame(
    uint64_t opId,
    const std::atomic<uint64_t> &activeOpId,
    const std::function<bool(std::vector<NTIDPressGallerySlot> &, bool &)> &loadGallery,
    const NTIDGrayFrame &frame,
    const NTIDSensorCallbacks &callbacks,
    const std::function<void(const std::string &)> &logFn) {
    if (matchOpId_ != opId) {
        gallery_.clear();
        allowAdaptive_ = true;
        if (!loadGallery(gallery_, allowAdaptive_))
            return;
        matchOpId_ = opId;
    }

    if (gallery_.empty()) {
        if (activeOpId.load() == opId && callbacks.onNoMatch)
            callbacks.onNoMatch(opId);
        return;
    }

    std::vector<NTIDPressTemplate> templates;
    templates.reserve(gallery_.size());
    for (const auto &slot : gallery_)
        templates.push_back(slot.tmpl);

    NTIDPressMatchResult mres = matcher_.matchGallery(templates, frame, allowAdaptive_);
    if (logFn) {
        char msg[160];
        snprintf(msg,
                 sizeof(msg),
                 "match verify matched=%d poor=%d score=%.3f inliers=%u gallery=%zu",
                 mres.matched ? 1 : 0,
                 mres.poorQuality ? 1 : 0,
                 mres.score,
                 mres.inliers,
                 gallery_.size());
        logFn(msg);
    }

    if (activeOpId.load() != opId)
        return;

    if (mres.poorQuality) {
        if (callbacks.onCaptureFeedback)
            callbacks.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
        return;
    }

    if (mres.matched && mres.matchedIndex >= 0 && static_cast<size_t>(mres.matchedIndex) < gallery_.size()) {
        const auto &slot = gallery_[static_cast<size_t>(mres.matchedIndex)];
        std::vector<uint8_t> updatedBlob;
        const std::vector<uint8_t> *updatedPtr = nullptr;
        if (mres.updated && NTIDPressMatcher::serializeTemplate(mres.updatedTemplate, updatedBlob))
            updatedPtr = &updatedBlob;
        if (callbacks.onMatchResult)
            callbacks.onMatchResult(opId, slot.uid, slot.uuid, updatedPtr);
        return;
    }

    if (callbacks.onNoMatch)
        callbacks.onNoMatch(opId);
}
