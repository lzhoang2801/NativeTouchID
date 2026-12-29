//
// ntid_milan_matcher.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_milan_matcher.hpp"

#include "compat/libdeflate.h"   // 1.0.1: header nam canh file, project khong co header path
#include <mutex>
#include <string.h>

extern "C" {
#include "milan/print.h"
#include "milan/runtime.h"
}

struct MilanOutputDeleter {
    void operator()(GoodixMilanRuntimeOutput *output) const {
        if (output)
            goodix_milan_runtime_output_free(output);
    }
};

using MilanOutputPtr = std::unique_ptr<GoodixMilanRuntimeOutput, MilanOutputDeleter>;

struct NTIDMilanMatcher::RuntimeState {
    std::mutex mutex;
    GoodixMilanPreprocessState preprocess {};
    GoodixMilanProfileState profile {};
    uint64_t lastBackgroundGeneration {0};
    uint64_t nextEpoch {1};

    RuntimeState() { goodix_milan_preprocess_reset(&preprocess); }

    MilanOutputPtr run(const NTIDRawFrame &frame,
                       GoodixMilanPreprocessPurpose purpose,
                       GoodixMilanRuntimeGalleryInput *const *gallery,
                       size_t galleryCount) {
        std::lock_guard<std::mutex> lock(mutex);
        if (frame.backgroundGeneration != lastBackgroundGeneration && profile.setup_initialized) {
            profile.setup_refresh_pending = 1;
            profile.setup_not_ready = 0;
        }
        const uint16_t subtype = frame.sensorSubtype ? frame.sensorSubtype : GOODIX_MILAN_PRINT_SENSOR_TYPE;
        GoodixMilanRuntimeInput *input = goodix_milan_runtime_input_new(nextEpoch++,
                                                                        frame.backgroundGeneration,
                                                                        purpose,
                                                                        &preprocess,
                                                                        &profile,
                                                                        frame.background16.data(),
                                                                        frame.pixels16.data(),
                                                                        frame.tcode,
                                                                        frame.dacHigh,
                                                                        frame.dacLow,
                                                                        subtype,
                                                                        gallery,
                                                                        galleryCount);
        if (!input)
            return {};

        MilanOutputPtr output(goodix_milan_runtime_run(input));
        goodix_milan_runtime_input_free(input);
        if (output && output->preprocess_state_valid) {
            preprocess = output->preprocess_state;
            profile = output->profile_state;
            lastBackgroundGeneration = frame.backgroundGeneration;
        }
        return output;
    }
};

static constexpr uint32_t kTemplateMagic = 0x56544D32U;
static constexpr uint32_t kTemplateVersion = 2U;

struct MilanEnrollSession {
    GoodixMilanEnrollmentTransaction *txn {nullptr};
    guint badRecordCount {0};
    guint badContinueCount {0};

    MilanEnrollSession() : txn(goodix_milan_enrollment_transaction_new()) {}
    ~MilanEnrollSession() {
        if (txn)
            goodix_milan_enrollment_transaction_free(txn);
    }

    MilanEnrollSession(const MilanEnrollSession &) = delete;
    MilanEnrollSession &operator=(const MilanEnrollSession &) = delete;
};

static void appendLE32(std::vector<uint8_t> &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFU));
}

static bool readLE32(const uint8_t *buf, size_t len, size_t &off, uint32_t &out) {
    if (off + 4U > len)
        return false;
    out = static_cast<uint32_t>(buf[off]) |
          (static_cast<uint32_t>(buf[off + 1]) << 8) |
          (static_cast<uint32_t>(buf[off + 2]) << 16) |
          (static_cast<uint32_t>(buf[off + 3]) << 24);
    off += 4U;
    return true;
}

static bool isValidFrameGeometry(const NTIDRawFrame &frame) {
    return frame.width == GOODIX_MILAN_SENSOR_COLUMNS &&
           frame.height == GOODIX_MILAN_SENSOR_ROWS &&
           frame.pixels16.size() == GOODIX_MILAN_SENSOR_PIXELS &&
           frame.background16.size() == GOODIX_MILAN_SENSOR_PIXELS;
}

static void populateQuality(const GoodixMilanRuntimeOutput *output, NTIDQualityReport *qualityOut) {
    if (!qualityOut || !output)
        return;
    qualityOut->coverageRatio = static_cast<float>(output->coverage) / 100.0f;
    qualityOut->coherence = static_cast<float>(output->quality) / 100.0f;
    qualityOut->keypointCount = output->probe_record_count;
    qualityOut->acceptable = (output->probe_template != nullptr && output->probe_record_count > 0);
    if (output->error && output->error->message)
        qualityOut->rejectReason = output->error->message;
    else
        qualityOut->rejectReason.clear();
}

NTIDMilanMatcher::NTIDMilanMatcher() : state_(std::make_unique<RuntimeState>()) {}

NTIDMilanMatcher::~NTIDMilanMatcher() = default;

bool NTIDMilanMatcher::enrollFrame(NTIDTemplateData &tmpl,
                                   const NTIDRawFrame &frame,
                                   NTIDQualityReport *qualityOut) const {
    if (qualityOut)
        *qualityOut = NTIDQualityReport {};
    if (!isValidFrameGeometry(frame)) {
        if (qualityOut)
            qualityOut->rejectReason = "invalid raw frame or missing background reference";
        return false;
    }

    MilanOutputPtr output = state_->run(frame, GOODIX_MILAN_PURPOSE_ENROLL, nullptr, 0);
    if (!output)
        return false;

    populateQuality(output.get(), qualityOut);

    auto session = std::static_pointer_cast<MilanEnrollSession>(tmpl.enrollState);
    if (!session || !session->txn) {
        session = std::make_shared<MilanEnrollSession>();
        if (!session->txn)
            return false;
        tmpl.enrollState = session;
        tmpl.width = frame.width;
        tmpl.height = frame.height;
    }

    const bool admitted = goodix_milan_runtime_enrollment_admitted(output.get()) != FALSE;
    if (output->enrollment_sample_admitted && !admitted && session->badContinueCount < 3U)
        session->badContinueCount = 0U;

    if (!admitted) {
        if (qualityOut) {
            qualityOut->acceptable = false;
            if (qualityOut->rejectReason.empty())
                qualityOut->rejectReason = "enrollment sample rejected by Milan runtime";
        }
        return false;
    }

    GoodixMilanEnrollmentResult eres {};
    GoodixMilanEnrollmentAttemptStatus st = goodix_milan_enrollment_transaction_attempt(
        &session->txn, output->probe_template, &session->badRecordCount, &session->badContinueCount, &eres);

    if (st != GOODIX_MILAN_ENROLLMENT_ACCEPTED) {
        if (qualityOut) {
            qualityOut->acceptable = false;
            qualityOut->rejectReason = "enrollment sample did not add new ridge geometry";
        }
        return false;
    }

    tmpl.width = frame.width;
    tmpl.height = frame.height;
    tmpl.sampleCount = static_cast<uint32_t>(goodix_milan_enrollment_transaction_count(session->txn));
    return true;
}

bool NTIDMilanMatcher::finalizeEnroll(NTIDTemplateData &tmpl) const {
    auto session = std::static_pointer_cast<MilanEnrollSession>(tmpl.enrollState);
    if (!session || !session->txn)
        return !tmpl.milanBytes.empty();

    GBytes *published = goodix_milan_enrollment_transaction_publish(session->txn);
    if (!published)
        return false;

    gsize pubLen = 0;
    const auto *pubPtr = static_cast<const uint8_t *>(g_bytes_get_data(published, &pubLen));
    const bool ok = (pubPtr != nullptr && pubLen > 0 && pubLen <= GOODIX_MILAN_TEMPLATE_MAX_SIZE);
    if (ok) {
        tmpl.milanBytes.assign(pubPtr, pubPtr + pubLen);
        tmpl.sampleCount = static_cast<uint32_t>(goodix_milan_enrollment_transaction_count(session->txn));
    }
    g_bytes_unref(published);
    tmpl.enrollState.reset();
    return ok;
}

NTIDMatchResult NTIDMilanMatcher::matchFrame(const NTIDRawFrame &frame,
                                             const std::vector<NTIDGalleryEntry> &gallery,
                                             bool allowAdaptiveStudy,
                                             NTIDQualityReport *qualityOut) const {
    NTIDMatchResult res {};
    if (qualityOut)
        *qualityOut = NTIDQualityReport {};
    if (!isValidFrameGeometry(frame)) {
        if (qualityOut)
            qualityOut->rejectReason = "invalid raw frame or missing background reference";
        return res;
    }
    if (gallery.empty())
        return res;

    std::vector<GoodixMilanRuntimeGalleryInput *> runtimeGallery;
    runtimeGallery.reserve(gallery.size());
    for (size_t gi = 0; gi < gallery.size(); gi++) {
        const NTIDTemplateData *tmpl = gallery[gi].tmpl;
        if (!tmpl || tmpl->milanBytes.empty())
            continue;
        GBytes *bytes = g_bytes_new(tmpl->milanBytes.data(), tmpl->milanBytes.size());
        if (!bytes)
            continue;
        GoodixMilanRuntimeGalleryInput *item = goodix_milan_runtime_gallery_input_new(static_cast<guint>(gi), bytes);
        g_bytes_unref(bytes);
        if (item)
            runtimeGallery.push_back(item);
    }
    if (runtimeGallery.empty())
        return res;

    MilanOutputPtr output =
        state_->run(frame, GOODIX_MILAN_PURPOSE_IDENTIFY, runtimeGallery.data(), runtimeGallery.size());
    for (GoodixMilanRuntimeGalleryInput *item : runtimeGallery)
        goodix_milan_runtime_gallery_input_free(item);
    runtimeGallery.clear();
    if (!output)
        return res;

    populateQuality(output.get(), qualityOut);

    if (output->status == GOODIX_MILAN_RUNTIME_MATCH && output->winner_index < gallery.size()) {
        res.matched = true;
        res.matchedGalleryIndex = static_cast<int>(output->winner_index);
        res.score = static_cast<float>(output->score) / 100.0f;
        res.inliers = static_cast<uint32_t>(output->match_result.retained_evidence_count);

        if (allowAdaptiveStudy &&
            output->final_candidate &&
            !output->learning_error &&
            gallery[output->winner_index].tmpl) {
            gsize upLen = 0;
            const auto *upPtr = static_cast<const uint8_t *>(g_bytes_get_data(output->final_candidate, &upLen));
            if (upPtr && upLen > 0 && upLen <= GOODIX_MILAN_TEMPLATE_MAX_SIZE) {
                NTIDTemplateData *winnerTmpl = gallery[output->winner_index].tmpl;
                winnerTmpl->milanBytes.assign(upPtr, upPtr + upLen);
                if (output->final_candidate_info.feature_count > 0)
                    winnerTmpl->sampleCount = output->final_candidate_info.feature_count;
                res.templateUpdated = true;
            }
        }
    }

    return res;
}

bool NTIDMilanMatcher::serializeTemplate(const NTIDTemplateData &tmpl, std::vector<uint8_t> &bytesOut) const {
    bytesOut.clear();
    if (tmpl.milanBytes.empty() || tmpl.milanBytes.size() > GOODIX_MILAN_TEMPLATE_MAX_SIZE)
        return false;

    bytesOut.reserve(20U + tmpl.milanBytes.size());
    appendLE32(bytesOut, kTemplateMagic);
    appendLE32(bytesOut, kTemplateVersion);
    appendLE32(bytesOut, tmpl.sampleCount);
    appendLE32(bytesOut, static_cast<uint32_t>(tmpl.milanBytes.size()));
    bytesOut.insert(bytesOut.end(), tmpl.milanBytes.begin(), tmpl.milanBytes.end());
    appendLE32(bytesOut, libdeflate_crc32(0U, bytesOut.data(), bytesOut.size()));
    return true;
}

bool NTIDMilanMatcher::deserializeTemplate(const uint8_t *bytes, size_t len, NTIDTemplateData &tmplOut) const {
    tmplOut = NTIDTemplateData {};
    if (!bytes || len < 20U)
        return false;

    uint32_t storedCrc = 0;
    size_t crcOff = len - 4U;
    if (!readLE32(bytes, len, crcOff, storedCrc))
        return false;
    if (libdeflate_crc32(0U, bytes, len - 4U) != storedCrc)
        return false;

    size_t off = 0;
    uint32_t magic = 0;
    uint32_t version = 0;
    uint32_t sampleCount = 0;
    uint32_t blobLen = 0;
    if (!readLE32(bytes, len - 4U, off, magic) ||
        !readLE32(bytes, len - 4U, off, version) ||
        !readLE32(bytes, len - 4U, off, sampleCount) ||
        !readLE32(bytes, len - 4U, off, blobLen))
        return false;

    if (magic != kTemplateMagic ||
        version != kTemplateVersion ||
        blobLen == 0U ||
        blobLen > GOODIX_MILAN_TEMPLATE_MAX_SIZE ||
        off + blobLen != len - 4U)
        return false;

    GBytes *gBytes = g_bytes_new(bytes + off, blobLen);
    if (!gBytes)
        return false;

    GoodixMilanPrintTemplateInfo info {};
    bool valid = goodix_milan_print_validate_template(gBytes, &info, nullptr) != FALSE;
    g_bytes_unref(gBytes);
    if (!valid)
        return false;

    tmplOut.width = GOODIX_MILAN_SENSOR_COLUMNS;
    tmplOut.height = GOODIX_MILAN_SENSOR_ROWS;
    tmplOut.sampleCount = info.feature_count ? info.feature_count : sampleCount;
    tmplOut.milanBytes.assign(bytes + off, bytes + off + blobLen);
    return true;
}

#ifdef DEBUG
bool NTIDMilanMatcher::renderPreviewU8(const NTIDRawFrame &frame, std::vector<uint8_t> &imageOut) const {
    if (!isValidFrameGeometry(frame))
        return false;

    auto pstate = std::make_unique<GoodixMilanPreprocessState>();
    GoodixMilanProfileState prof {};
    goodix_milan_preprocess_reset(pstate.get());

    std::vector<uint16_t> setupCopy = frame.background16;
    if (goodix_milan_runtime_initialize_setup(&prof, setupCopy.data()) != 0)
        return false;

    imageOut.assign(GOODIX_MILAN_SENSOR_PIXELS, 0);
    int quality = 0;
    int coverage = 0;
    int st = goodix_milan_preprocess(pstate.get(),
                                     &prof,
                                     setupCopy.data(),
                                     frame.pixels16.data(),
                                     GOODIX_MILAN_PURPOSE_IDENTIFY,
                                     imageOut.data(),
                                     &quality,
                                     &coverage);
    return (st == 0 || st == GOODIX_MILAN_PREPROCESS_RETRY_CLASSIFICATION) && quality > 0 && coverage > 0;
}
#endif
