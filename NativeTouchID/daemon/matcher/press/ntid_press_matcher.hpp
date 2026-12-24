//
// ntid_press_matcher.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_PRESS_MATCHER_HPP
#define NTID_PRESS_MATCHER_HPP

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

struct NTIDGrayFrame {
    uint32_t width {0};
    uint32_t height {0};
    std::vector<uint8_t> pixels;
};

struct NTIDPressKeypoint {
    float x {0.0f};
    float y {0.0f};
    uint8_t angle {0};
    uint64_t desc[4] {};
};

struct NTIDPressView {
    std::vector<NTIDPressKeypoint> keypoints;
};

struct NTIDPressTemplate {
    uint32_t width {0};
    uint32_t height {0};
    std::vector<NTIDPressView> views;
};

struct NTIDPressEnrollResult {
    bool accepted {false};
    bool poorQuality {false};
    uint32_t sampleCount {0};
    uint32_t keypointCount {0};
    std::string reason;
};

struct NTIDPressMatchResult {
    bool matched {false};
    bool poorQuality {false};
    bool updated {false};
    int32_t matchedIndex {-1};
    uint32_t inliers {0};
    float score {0.0f};
    NTIDPressTemplate updatedTemplate;
};

class NTIDPressMatcher {
public:
    static constexpr uint32_t kMaxViewsPerTemplate = 24U;
    static constexpr uint32_t kMinKeypoints = 16U;
    static constexpr uint32_t kMaxKeypointsPerView = 96U;

    bool extractView(const NTIDGrayFrame &frame, NTIDPressView &viewOut, std::string *reasonOut = nullptr) const;

    NTIDPressEnrollResult addEnrollSample(NTIDPressTemplate &tmpl,
                                          const NTIDGrayFrame &frame,
                                          uint32_t targetSamples = 10U) const;

    NTIDPressMatchResult matchGallery(const std::vector<NTIDPressTemplate> &gallery,
                                      const NTIDGrayFrame &frame,
                                      bool allowAdaptiveUpdate = true) const;

    static bool serializeTemplate(const NTIDPressTemplate &tmpl, std::vector<uint8_t> &blobOut);
    static bool deserializeTemplate(const uint8_t *data, size_t len, NTIDPressTemplate &tmplOut);
};

#endif
