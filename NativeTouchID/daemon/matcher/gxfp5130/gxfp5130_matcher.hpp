//
// gxfp5130_matcher.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//
// Self-contained SIGFM-style matcher for GXFP5130.
//
// This is an independent BSD-3-Clause implementation of the matcher
// description (local contrast normalization, scale-space keypoints, ratio-test
// descriptor matching and pairwise angular/length geometric consistency).
// It does not link OpenCV or copy LGPL-2.1 code from libfprint/sigfm, and its
// serialized template format is intentionally not byte-compatible with
// libfprint's OpenCV SigfmImgInfo format.
//

#ifndef GXFP5130_MATCHER_HPP
#define GXFP5130_MATCHER_HPP

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <string>
#include <vector>

#include "../../sensors/gxfp5130/gxfp5130_image.hpp"

namespace gxfp5130 {

constexpr uint32_t kSigfmDescriptorLen = 128U;
constexpr uint32_t kSigfmDefaultThreshold = 40U;
constexpr uint32_t kSigfmMinMatch = 5U;
constexpr uint32_t kSigfmRecommendedEnrollSamples = 16U;
constexpr uint32_t kSigfmMinKeypoints = 25U;
constexpr uint32_t kSigfmAdaptMinSupport = 1U;
constexpr uint32_t kSigfmAdaptMaxSamples = 8U;
constexpr uint32_t kSigfmMaxKeypointsPerSample = 256U;
constexpr uint32_t kSigfmMaxTemplateSamples = 32U;

struct SigfmKeypoint {
    float x {0.0f};
    float y {0.0f};
    float scale {0.0f};
    float angle {0.0f};
    std::array<uint8_t, kSigfmDescriptorLen> descriptor {};
};

struct SigfmImageInfo {
    uint32_t width {0};
    uint32_t height {0};
    std::vector<SigfmKeypoint> keypoints;
};

struct SigfmQualityReport {
    bool acceptable {false};
    uint32_t keypointCount {0};
    float coverageRatio {0.0f};
    std::string rejectReason;
};

struct SigfmTemplateData {
    uint32_t width {0};
    uint32_t height {0};
    // Number of original enrolled samples. Adapted samples are appended after
    // these and are never counted as enrollment support.
    uint32_t enrolledSamples {0};
    std::vector<SigfmImageInfo> samples;
};

struct SigfmGalleryEntry {
    uint32_t uid {0};
    uint8_t uuid[16] {};
    SigfmTemplateData *tmpl {nullptr};
};

struct SigfmMatchResult {
    bool matched {false};
    int matchedGalleryIndex {-1};
    uint32_t score {0};
    uint32_t matchedKeypoints {0};
    uint32_t keypointCount {0};
    bool templateUpdated {false};
};

// Thread-safe: holds no mutable state.
class SigfmMatcher final {
public:
    SigfmMatcher() = default;

    // Converts a decoded 12-bit GXFP5130 image to 8-bit, applies local contrast
    // normalization (CLAHE-style 4x4 tiles) and extracts scale-space keypoints
    // with 128-byte descriptors. Fails if fewer than kSigfmMinKeypoints remain.
    bool extract(const DecodedImage &image, SigfmImageInfo &out, SigfmQualityReport *qualityOut = nullptr) const;

    // Enrollment adds one accepted image sample at a time. Each sample must
    // produce at least kSigfmMinKeypoints keypoints.
    bool enrollFrame(SigfmTemplateData &tmpl,
                     const DecodedImage &image,
                     SigfmQualityReport *qualityOut = nullptr) const;

    bool finalizeEnroll(SigfmTemplateData &tmpl) const;

    // Extracts a probe from image and compares it against each gallery template.
    // Matches if any enrolled/adapted sample reaches threshold (default 40).
    // With allowAdaptiveStudy a successful match may append the probe as an
    // adapted sample (up to kSigfmAdaptMaxSamples) and sets templateUpdated.
    SigfmMatchResult matchImage(const DecodedImage &image,
                                const std::vector<SigfmGalleryEntry> &gallery,
                                bool allowAdaptiveStudy,
                                SigfmQualityReport *qualityOut = nullptr,
                                uint32_t threshold = kSigfmDefaultThreshold) const;

    // Pairwise geometric consistency score (same units as libfprint SIGFM:
    // number of consistent angle-pair combinations; 0 means reject).
    uint32_t matchScore(const SigfmImageInfo &frame, const SigfmImageInfo &enrolled) const;

    bool adaptTemplate(SigfmTemplateData &tmpl,
                       const SigfmImageInfo &probe,
                       uint32_t threshold = kSigfmDefaultThreshold,
                       uint32_t minSupport = kSigfmAdaptMinSupport,
                       uint32_t maxAdapted = kSigfmAdaptMaxSamples,
                       bool *updatedOut = nullptr) const;

    bool serializeTemplate(const SigfmTemplateData &tmpl, std::vector<uint8_t> &bytesOut) const;
    bool deserializeTemplate(const uint8_t *bytes, size_t len, SigfmTemplateData &tmplOut) const;

    uint32_t recommendedEnrollSamples() const { return kSigfmRecommendedEnrollSamples; }
};

} // namespace gxfp5130

#endif
