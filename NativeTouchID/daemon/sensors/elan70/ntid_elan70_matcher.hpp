//
// ntid_elan70_matcher.hpp
// NativeTouchID
//
// ELAN 04f3:0C70 host-side image matching core, ported from hack-fpc fpcimg.c.
//

#ifndef NTID_ELAN70_MATCHER_HPP
#define NTID_ELAN70_MATCHER_HPP

#include <stddef.h>
#include <stdint.h>

namespace ntid_elan70 {

constexpr uint32_t kImageWidth = 80U;
constexpr uint32_t kImageHeight = 80U;
constexpr size_t kPixelCount = static_cast<size_t>(kImageWidth) * static_cast<size_t>(kImageHeight);
constexpr size_t kRawFrameBytes = kPixelCount * 2U;

struct MatchResult {
    double score {0.0};
    double rot {0.0};
    int dx {0};
    int dy {0};
    int overlap {0};
};

// 16-bit little-endian raw frame -> 8-bit gray with p2/p98 per-frame normalization.
void normalizeRawFrame(const uint8_t *raw16, uint8_t *grayOut);

// Ridge energy ratio var(DoG)/var(raw); used to pick the best frame of a burst.
double ridgeScore(const uint8_t *raw16);

// Bandpass + zero-mean/unit-variance preprocessing for matching.
void preprocess(const uint8_t *gray, float *dst);

// Image quality in [0, 1]; optionally returns bandpass contrast (std).
double quality(const uint8_t *gray, double *outStd = nullptr);

// Wide-range rotation/translation search Pearson correlation match.
MatchResult matchWide(const float *tpl, const float *prb);

} // namespace ntid_elan70

#endif
