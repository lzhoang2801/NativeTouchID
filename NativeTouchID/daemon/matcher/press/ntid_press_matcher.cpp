//
// ntid_press_matcher.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_press_matcher.hpp"

#include <algorithm>
#include <cmath>
#include <string.h>

namespace {

static constexpr uint8_t kBlobMagic[8] {'N', 'T', 'I', 'D', 'P', 'R', '0', '2'};
static constexpr float kDegToRad = 3.14159265358979323846f / 180.0f;
static constexpr float kMatchAnglesDeg[5] {-24.0f, -12.0f, 0.0f, 12.0f, 24.0f};

struct BriefPair {
    float x1;
    float y1;
    float x2;
    float y2;
};

static const BriefPair *briefPattern() {
    static BriefPair pairs[256];
    static bool initialized = false;
    if (!initialized) {
        // Deterministic pseudo-Gaussian pattern within radius 7.5 px for BRIEF-256.
        uint64_t state = 0x5EED4E1A9B3C2D1FULL;
        auto nextRand = [&state]() -> float {
            state = state * 6364136223846793005ULL + 1442695040888963407ULL;
            return static_cast<float>((state >> 40) & 0xFFFFFFU) / static_cast<float>(0x1000000U);
        };
        auto nextGauss = [&nextRand]() -> float {
            float s = 0.0f;
            for (int k = 0; k < 6; k++)
                s += nextRand();
            return (s - 3.0f) * 2.8f;
        };
        for (int i = 0; i < 256; i++) {
            float x1 = std::clamp(nextGauss(), -7.5f, 7.5f);
            float y1 = std::clamp(nextGauss(), -7.5f, 7.5f);
            float x2 = std::clamp(nextGauss(), -7.5f, 7.5f);
            float y2 = std::clamp(nextGauss(), -7.5f, 7.5f);
            if ((x1 - x2) * (x1 - x2) + (y1 - y2) * (y1 - y2) < 2.25f) {
                x2 = std::clamp(-x1, -7.5f, 7.5f);
                y2 = std::clamp(-y1, -7.5f, 7.5f);
            }
            pairs[i] = {x1, y1, x2, y2};
        }
        initialized = true;
    }
    return pairs;
}

static float sampleBilinear(const std::vector<float> &img, uint32_t w, uint32_t h, float x, float y) {
    int x0 = static_cast<int>(std::floor(x));
    int y0 = static_cast<int>(std::floor(y));
    float fx = x - static_cast<float>(x0);
    float fy = y - static_cast<float>(y0);
    int x1 = std::clamp(x0 + 1, 0, static_cast<int>(w) - 1);
    int y1 = std::clamp(y0 + 1, 0, static_cast<int>(h) - 1);
    x0 = std::clamp(x0, 0, static_cast<int>(w) - 1);
    y0 = std::clamp(y0, 0, static_cast<int>(h) - 1);

    float p00 = img[static_cast<size_t>(y0) * w + static_cast<size_t>(x0)];
    float p10 = img[static_cast<size_t>(y0) * w + static_cast<size_t>(x1)];
    float p01 = img[static_cast<size_t>(y1) * w + static_cast<size_t>(x0)];
    float p11 = img[static_cast<size_t>(y1) * w + static_cast<size_t>(x1)];
    float top = p00 + fx * (p10 - p00);
    float bot = p01 + fx * (p11 - p01);
    return top + fy * (bot - top);
}

static uint32_t hammingDistance(const uint64_t a[4], const uint64_t b[4]) {
    return static_cast<uint32_t>(__builtin_popcountll(a[0] ^ b[0]) +
                                 __builtin_popcountll(a[1] ^ b[1]) +
                                 __builtin_popcountll(a[2] ^ b[2]) +
                                 __builtin_popcountll(a[3] ^ b[3]));
}

struct PreparedFrame {
    uint32_t width {0};
    uint32_t height {0};
    std::vector<float> smooth;
    std::vector<std::pair<float, float>> points;
};

static bool prepareFrame(const NTIDGrayFrame &frame, PreparedFrame &out, std::string *reasonOut) {
    out = {};
    const uint32_t w = frame.width;
    const uint32_t h = frame.height;
    if (w < 40U || h < 40U || w > 512U || h > 512U || frame.pixels.size() != static_cast<size_t>(w) * h) {
        if (reasonOut)
            *reasonOut = "invalid frame geometry";
        return false;
    }

    const size_t n = static_cast<size_t>(w) * h;
    double sum = 0.0;
    double sumSq = 0.0;
    for (size_t i = 0; i < n; i++) {
        double v = static_cast<double>(frame.pixels[i]);
        sum += v;
        sumSq += v * v;
    }
    double mean = sum / static_cast<double>(n);
    double var = std::max(0.0, (sumSq / static_cast<double>(n)) - mean * mean);
    if (std::sqrt(var) < 14.0) {
        if (reasonOut)
            *reasonOut = "low contrast frame";
        return false;
    }

    // Integral images for O(W*H) local mean/variance contrast normalization (11x11 window).
    const size_t iw = static_cast<size_t>(w) + 1U;
    const size_t ih = static_cast<size_t>(h) + 1U;
    std::vector<double> intSum(iw * ih, 0.0);
    std::vector<double> intSq(iw * ih, 0.0);
    for (uint32_t y = 0; y < h; y++) {
        double rowSum = 0.0;
        double rowSq = 0.0;
        for (uint32_t x = 0; x < w; x++) {
            double v = static_cast<double>(frame.pixels[static_cast<size_t>(y) * w + x]);
            rowSum += v;
            rowSq += v * v;
            intSum[(y + 1U) * iw + (x + 1U)] = intSum[y * iw + (x + 1U)] + rowSum;
            intSq[(y + 1U) * iw + (x + 1U)] = intSq[y * iw + (x + 1U)] + rowSq;
        }
    }

    std::vector<float> norm(n, 0.0f);
    constexpr int kNormRad = 5;
    for (uint32_t y = 0; y < h; y++) {
        int y0 = std::max(0, static_cast<int>(y) - kNormRad);
        int y1 = std::min(static_cast<int>(h) - 1, static_cast<int>(y) + kNormRad);
        for (uint32_t x = 0; x < w; x++) {
            int x0 = std::max(0, static_cast<int>(x) - kNormRad);
            int x1 = std::min(static_cast<int>(w) - 1, static_cast<int>(x) + kNormRad);
            double area = static_cast<double>((x1 - x0 + 1) * (y1 - y0 + 1));
            double s = intSum[(y1 + 1) * iw + (x1 + 1)] -
                       intSum[y0 * iw + (x1 + 1)] -
                       intSum[(y1 + 1) * iw + x0] +
                       intSum[y0 * iw + x0];
            double sq = intSq[(y1 + 1) * iw + (x1 + 1)] -
                        intSq[y0 * iw + (x1 + 1)] -
                        intSq[(y1 + 1) * iw + x0] +
                        intSq[y0 * iw + x0];
            double lm = s / area;
            double lv = std::max(0.0, (sq / area) - lm * lm);
            double lstd = std::sqrt(lv);
            float raw = static_cast<float>(frame.pixels[static_cast<size_t>(y) * w + x]);
            float val = (lstd > 6.0) ? static_cast<float>((raw - lm) / lstd) : 0.0f;
            norm[static_cast<size_t>(y) * w + x] = std::clamp(val, -3.0f, 3.0f);
        }
    }

    std::vector<float> smooth(n, 0.0f);
    for (uint32_t y = 1; y + 1 < h; y++) {
        for (uint32_t x = 1; x + 1 < w; x++) {
            float v = norm[(y - 1) * w + (x - 1)] +
                      2.0f * norm[(y - 1) * w + x] +
                      norm[(y - 1) * w + (x + 1)] +
                      2.0f * norm[y * w + (x - 1)] +
                      4.0f * norm[y * w + x] +
                      2.0f * norm[y * w + (x + 1)] +
                      norm[(y + 1) * w + (x - 1)] +
                      2.0f * norm[(y + 1) * w + x] +
                      norm[(y + 1) * w + (x + 1)];
            smooth[y * w + x] = v * (1.0f / 16.0f);
        }
    }

    std::vector<float> ixx(n, 0.0f);
    std::vector<float> ixy(n, 0.0f);
    std::vector<float> iyy(n, 0.0f);
    for (uint32_t y = 2; y + 2 < h; y++) {
        for (uint32_t x = 2; x + 2 < w; x++) {
            float gx = -smooth[(y - 1) * w + (x - 1)] +
                       smooth[(y - 1) * w + (x + 1)] -
                       2.0f * smooth[y * w + (x - 1)] +
                       2.0f * smooth[y * w + (x + 1)] -
                       smooth[(y + 1) * w + (x - 1)] +
                       smooth[(y + 1) * w + (x + 1)];
            float gy = -smooth[(y - 1) * w + (x - 1)] -
                       2.0f * smooth[(y - 1) * w + x] -
                       smooth[(y - 1) * w + (x + 1)] +
                       smooth[(y + 1) * w + (x - 1)] +
                       2.0f * smooth[(y + 1) * w + x] +
                       smooth[(y + 1) * w + (x + 1)];
            ixx[y * w + x] = gx * gx;
            ixy[y * w + x] = gx * gy;
            iyy[y * w + x] = gy * gy;
        }
    }

    const uint32_t margin = std::min<uint32_t>(7U, std::min(w, h) / 6U);
    std::vector<float> response(n, 0.0f);
    for (uint32_t y = margin; y + margin < h; y++) {
        for (uint32_t x = margin; x + margin < w; x++) {
            float sxx = 0.0f;
            float sxy = 0.0f;
            float syy = 0.0f;
            for (int dy = -2; dy <= 2; dy++) {
                size_t row = static_cast<size_t>(static_cast<int>(y) + dy) * w;
                for (int dx = -2; dx <= 2; dx++) {
                    size_t idx = row + static_cast<size_t>(static_cast<int>(x) + dx);
                    sxx += ixx[idx];
                    sxy += ixy[idx];
                    syy += iyy[idx];
                }
            }
            float det = sxx * syy - sxy * sxy;
            float tr = sxx + syy;
            float r = det - 0.04f * tr * tr;
            if (r > 10.0f)
                response[y * w + x] = r;
        }
    }

    struct Cand {
        uint32_t x;
        uint32_t y;
        float score;
    };
    std::vector<Cand> cands;
    for (uint32_t y = margin; y + margin < h; y++) {
        for (uint32_t x = margin; x + margin < w; x++) {
            float r = response[y * w + x];
            if (r <= 0.0f)
                continue;
            bool isMax = true;
            for (int dy = -1; dy <= 1 && isMax; dy++) {
                for (int dx = -1; dx <= 1; dx++) {
                    if (dx == 0 && dy == 0)
                        continue;
                    if (response[static_cast<size_t>(static_cast<int>(y) + dy) * w +
                                 static_cast<size_t>(static_cast<int>(x) + dx)] > r) {
                        isMax = false;
                        break;
                    }
                }
            }
            if (isMax)
                cands.push_back({x, y, r});
        }
    }

    std::sort(cands.begin(), cands.end(), [](const Cand &a, const Cand &b) { return a.score > b.score; });

    out.points.reserve(NTIDPressMatcher::kMaxKeypointsPerView);
    for (const Cand &c : cands) {
        if (out.points.size() >= NTIDPressMatcher::kMaxKeypointsPerView)
            break;
        bool tooClose = false;
        for (const auto &pt : out.points) {
            float dx = pt.first - static_cast<float>(c.x);
            float dy = pt.second - static_cast<float>(c.y);
            if (dx * dx + dy * dy < 9.0f) {
                tooClose = true;
                break;
            }
        }
        if (!tooClose)
            out.points.emplace_back(static_cast<float>(c.x), static_cast<float>(c.y));
    }

    if (out.points.size() < NTIDPressMatcher::kMinKeypoints) {
        if (reasonOut)
            *reasonOut = "insufficient fingerprint features";
        out.points.clear();
        return false;
    }

    out.width = w;
    out.height = h;
    out.smooth = std::move(smooth);
    return true;
}

static void buildViewAtAngle(const PreparedFrame &prep, float angleDeg, NTIDPressView &viewOut) {
    viewOut.keypoints.clear();
    viewOut.keypoints.reserve(prep.points.size());
    const BriefPair *pattern = briefPattern();
    const float rad = angleDeg * kDegToRad;
    const float ct = std::cos(rad);
    const float st = std::sin(rad);

    for (const auto &pt : prep.points) {
        NTIDPressKeypoint kp {};
        kp.x = pt.first;
        kp.y = pt.second;
        kp.angle = 0;
        for (int b = 0; b < 256; b++) {
            float rx1 = pattern[b].x1 * ct - pattern[b].y1 * st;
            float ry1 = pattern[b].x1 * st + pattern[b].y1 * ct;
            float rx2 = pattern[b].x2 * ct - pattern[b].y2 * st;
            float ry2 = pattern[b].x2 * st + pattern[b].y2 * ct;
            float p1 = sampleBilinear(prep.smooth, prep.width, prep.height, kp.x + rx1, kp.y + ry1);
            float p2 = sampleBilinear(prep.smooth, prep.width, prep.height, kp.x + rx2, kp.y + ry2);
            if (p1 < p2)
                kp.desc[b >> 6] |= (1ULL << (b & 63));
        }
        viewOut.keypoints.push_back(kp);
    }
}

struct ViewMatchScore {
    uint32_t inliers {0};
    float meanHamming {256.0f};
};

// Match a query view (sampled at queryAngleDeg) against an upright reference view via rigid 2D consensus.
static ViewMatchScore matchViewsAtAngle(const NTIDPressView &query, const NTIDPressView &ref, float queryAngleDeg) {
    ViewMatchScore out {};
    if (query.keypoints.size() < NTIDPressMatcher::kMinKeypoints ||
        ref.keypoints.size() < NTIDPressMatcher::kMinKeypoints)
        return out;

    struct Corr {
        uint32_t qi;
        uint32_t ri;
        uint32_t dist;
    };

    std::vector<Corr> corrs;
    corrs.reserve(query.keypoints.size());

    for (uint32_t qi = 0; qi < query.keypoints.size(); qi++) {
        uint32_t bestD = 256U;
        uint32_t secondD = 256U;
        uint32_t bestRi = 0;
        for (uint32_t ri = 0; ri < ref.keypoints.size(); ri++) {
            uint32_t d = hammingDistance(query.keypoints[qi].desc, ref.keypoints[ri].desc);
            if (d < bestD) {
                secondD = bestD;
                bestD = d;
                bestRi = ri;
            } else if (d < secondD) {
                secondD = d;
            }
        }
        if (bestD <= 84U && bestD * 20U <= secondD * 17U)
            corrs.push_back({qi, bestRi, bestD});
    }

    if (corrs.size() < 4U)
        return out;

    const float rad = queryAngleDeg * kDegToRad;
    const float c = std::cos(rad);
    const float s = std::sin(rad);
    constexpr float kMaxPosErrSq = 20.25f; // 4.5 px
    std::vector<uint8_t> usedRef(ref.keypoints.size(), 0);

    for (size_t seed = 0; seed < corrs.size(); seed++) {
        const auto &sc = corrs[seed];
        const auto &qk = query.keypoints[sc.qi];
        const auto &rk = ref.keypoints[sc.ri];
        const float tx = qk.x - (rk.x * c - rk.y * s);
        const float ty = qk.y - (rk.x * s + rk.y * c);

        std::fill(usedRef.begin(), usedRef.end(), 0);
        uint32_t inliers = 0;
        uint32_t sumDist = 0;

        for (size_t k = 0; k < corrs.size(); k++) {
            const auto &cand = corrs[k];
            if (usedRef[cand.ri])
                continue;
            const auto &rq = query.keypoints[cand.qi];
            const auto &rr = ref.keypoints[cand.ri];
            float px = rr.x * c - rr.y * s + tx;
            float py = rr.x * s + rr.y * c + ty;
            float dx = px - rq.x;
            float dy = py - rq.y;
            if (dx * dx + dy * dy <= kMaxPosErrSq) {
                usedRef[cand.ri] = 1;
                inliers++;
                sumDist += cand.dist;
            }
        }

        if (inliers > out.inliers || (inliers == out.inliers &&
                                      inliers > 0 &&
                                      (static_cast<float>(sumDist) / static_cast<float>(inliers)) < out.meanHamming)) {
            out.inliers = inliers;
            out.meanHamming = inliers > 0 ? (static_cast<float>(sumDist) / static_cast<float>(inliers)) : 256.0f;
        }
    }

    return out;
}

template <typename T> static void appendVal(std::vector<uint8_t> &out, const T &val) {
    const auto *p = reinterpret_cast<const uint8_t *>(&val);
    out.insert(out.end(), p, p + sizeof(T));
}

template <typename T> static bool readVal(const uint8_t *data, size_t len, size_t &off, T &val) {
    if (off + sizeof(T) > len)
        return false;
    memcpy(&val, data + off, sizeof(T));
    off += sizeof(T);
    return true;
}

}

bool NTIDPressMatcher::extractView(const NTIDGrayFrame &frame, NTIDPressView &viewOut, std::string *reasonOut) const {
    viewOut.keypoints.clear();
    PreparedFrame prep {};
    if (!prepareFrame(frame, prep, reasonOut))
        return false;
    buildViewAtAngle(prep, 0.0f, viewOut);
    return true;
}

NTIDPressEnrollResult NTIDPressMatcher::addEnrollSample(NTIDPressTemplate &tmpl,
                                                        const NTIDGrayFrame &frame,
                                                        uint32_t targetSamples) const {
    NTIDPressEnrollResult res {};
    NTIDPressView view {};
    std::string reason;
    if (!extractView(frame, view, &reason)) {
        res.poorQuality = true;
        res.sampleCount = static_cast<uint32_t>(tmpl.views.size());
        res.reason = reason;
        return res;
    }

    if (tmpl.views.empty()) {
        tmpl.width = frame.width;
        tmpl.height = frame.height;
    } else if (tmpl.width != frame.width || tmpl.height != frame.height) {
        res.poorQuality = true;
        res.sampleCount = static_cast<uint32_t>(tmpl.views.size());
        res.reason = "frame dimension mismatch";
        return res;
    }

    if (tmpl.views.size() < kMaxViewsPerTemplate && tmpl.views.size() < std::max(targetSamples, 1U))
        tmpl.views.push_back(std::move(view));

    res.accepted = true;
    res.sampleCount = static_cast<uint32_t>(tmpl.views.size());
    res.keypointCount = static_cast<uint32_t>(tmpl.views.back().keypoints.size());
    return res;
}

NTIDPressMatchResult NTIDPressMatcher::matchGallery(const std::vector<NTIDPressTemplate> &gallery,
                                                    const NTIDGrayFrame &frame,
                                                    bool allowAdaptiveUpdate) const {
    NTIDPressMatchResult res {};
    PreparedFrame prep {};
    if (!prepareFrame(frame, prep, nullptr)) {
        res.poorQuality = true;
        return res;
    }

    constexpr size_t kNumAngles = sizeof(kMatchAnglesDeg) / sizeof(kMatchAnglesDeg[0]);
    NTIDPressView rotatedQueries[kNumAngles];
    for (size_t a = 0; a < kNumAngles; a++)
        buildViewAtAngle(prep, kMatchAnglesDeg[a], rotatedQueries[a]);

    int32_t bestIdx = -1;
    uint32_t bestInliers = 0;
    float bestScore = 0.0f;

    for (size_t g = 0; g < gallery.size(); g++) {
        const auto &tmpl = gallery[g];
        if (tmpl.views.empty() || tmpl.width != frame.width || tmpl.height != frame.height)
            continue;

        uint32_t top1 = 0;
        uint32_t top2 = 0;
        float top1Hamming = 256.0f;
        for (const auto &v : tmpl.views) {
            ViewMatchScore viewBest {};
            for (size_t a = 0; a < kNumAngles; a++) {
                ViewMatchScore vs = matchViewsAtAngle(rotatedQueries[a], v, kMatchAnglesDeg[a]);
                if (vs.inliers > viewBest.inliers ||
                    (vs.inliers == viewBest.inliers && vs.meanHamming < viewBest.meanHamming))
                    viewBest = vs;
            }
            if (viewBest.inliers > top1 || (viewBest.inliers == top1 && viewBest.meanHamming < top1Hamming)) {
                top2 = top1;
                top1 = viewBest.inliers;
                top1Hamming = viewBest.meanHamming;
            } else if (viewBest.inliers > top2) {
                top2 = viewBest.inliers;
            }
        }

        const bool pass = (top1 >= 10U) || (top1 >= 8U && (top1 + top2) >= 15U && top1Hamming <= 62.0f);
        float score = static_cast<float>(top1) / static_cast<float>(std::max<size_t>(prep.points.size(), 1U));
        if (pass && (top1 > bestInliers || (top1 == bestInliers && score > bestScore))) {
            bestIdx = static_cast<int32_t>(g);
            bestInliers = top1;
            bestScore = score;
        }
    }

    if (bestIdx >= 0) {
        res.matched = true;
        res.matchedIndex = bestIdx;
        res.inliers = bestInliers;
        res.score = bestScore;

        const auto &matchedTmpl = gallery[static_cast<size_t>(bestIdx)];
        if (allowAdaptiveUpdate &&
            matchedTmpl.views.size() < kMaxViewsPerTemplate &&
            bestInliers >= 12U &&
            bestInliers < 36U) {
            res.updatedTemplate = matchedTmpl;
            // Store the upright (0 deg) view so future templates remain rotation-consistent.
            res.updatedTemplate.views.push_back(std::move(rotatedQueries[2]));
            res.updated = true;
        }
    }
    return res;
}

bool NTIDPressMatcher::serializeTemplate(const NTIDPressTemplate &tmpl, std::vector<uint8_t> &blobOut) {
    blobOut.clear();
    if (tmpl.views.empty() || tmpl.views.size() > kMaxViewsPerTemplate)
        return false;

    blobOut.insert(blobOut.end(), kBlobMagic, kBlobMagic + sizeof(kBlobMagic));
    uint16_t w = static_cast<uint16_t>(tmpl.width);
    uint16_t h = static_cast<uint16_t>(tmpl.height);
    uint16_t vc = static_cast<uint16_t>(tmpl.views.size());
    uint16_t reserved = 0;
    appendVal(blobOut, w);
    appendVal(blobOut, h);
    appendVal(blobOut, vc);
    appendVal(blobOut, reserved);

    for (const auto &v : tmpl.views) {
        uint16_t kc = static_cast<uint16_t>(std::min<size_t>(v.keypoints.size(), kMaxKeypointsPerView));
        appendVal(blobOut, kc);
        for (uint16_t i = 0; i < kc; i++) {
            const auto &kp = v.keypoints[i];
            appendVal(blobOut, kp.x);
            appendVal(blobOut, kp.y);
            uint32_t packedAngle = kp.angle;
            appendVal(blobOut, packedAngle);
            for (int d = 0; d < 4; d++)
                appendVal(blobOut, kp.desc[d]);
        }
    }
    return true;
}

bool NTIDPressMatcher::deserializeTemplate(const uint8_t *data, size_t len, NTIDPressTemplate &tmplOut) {
    tmplOut = {};
    if (!data || len < sizeof(kBlobMagic) + 8U || memcmp(data, kBlobMagic, sizeof(kBlobMagic)) != 0)
        return false;

    size_t off = sizeof(kBlobMagic);
    uint16_t w = 0;
    uint16_t h = 0;
    uint16_t vc = 0;
    uint16_t reserved = 0;
    if (!readVal(data, len, off, w) ||
        !readVal(data, len, off, h) ||
        !readVal(data, len, off, vc) ||
        !readVal(data, len, off, reserved))
        return false;
    if (w < 40U || h < 40U || vc == 0 || vc > kMaxViewsPerTemplate)
        return false;

    tmplOut.width = w;
    tmplOut.height = h;
    tmplOut.views.reserve(vc);

    for (uint16_t vi = 0; vi < vc; vi++) {
        uint16_t kc = 0;
        if (!readVal(data, len, off, kc) || kc > kMaxKeypointsPerView)
            return false;
        NTIDPressView view {};
        view.keypoints.reserve(kc);
        for (uint16_t ki = 0; ki < kc; ki++) {
            NTIDPressKeypoint kp {};
            uint32_t packedAngle = 0;
            if (!readVal(data, len, off, kp.x) ||
                !readVal(data, len, off, kp.y) ||
                !readVal(data, len, off, packedAngle))
                return false;
            kp.angle = static_cast<uint8_t>(packedAngle & 0xFFU);
            for (int d = 0; d < 4; d++) {
                if (!readVal(data, len, off, kp.desc[d]))
                    return false;
            }
            view.keypoints.push_back(kp);
        }
        tmplOut.views.push_back(std::move(view));
    }
    return off == len;
}
