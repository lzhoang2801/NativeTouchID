//
// gxfp5130_matcher.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "gxfp5130_matcher.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <set>
#include <string.h>
#include <utility>

namespace gxfp5130 {

namespace {

constexpr int kClaheTilesX = 4;
constexpr int kClaheTilesY = 4;
constexpr float kClaheClipLimit = 2.0f;
constexpr int kOctaves = 3;
constexpr int kGaussianLayers = 6;
constexpr int kDogLayers = kGaussianLayers - 1;
constexpr int kScaleLevels = 3; // DoG indices 1..3
constexpr float kBaseSigma = 1.6f;
constexpr float kExtremumThreshold = 1.2f;
constexpr int kMaxExtractedKeypoints = 192;
constexpr float kRatioTest = 0.85f;
constexpr float kLengthMatchTol = 0.05f;
constexpr double kAngleTolRad = 0.10;
constexpr int kDescriptorWidth = 4;
constexpr int kDescriptorBins = 8;
constexpr int kOrientationBins = 36;
constexpr uint32_t kTemplateMagic = 0x4D465847U; // "GXFM" little-endian
constexpr uint32_t kTemplateVersion = 1U;
constexpr uint32_t kMaxSerializedSamples = kSigfmMaxTemplateSamples;
constexpr uint32_t kMaxSerializedKeypoints = kSigfmMaxKeypointsPerSample;
constexpr uint32_t kMaxDimension = 2048U;
constexpr double kPi = 3.14159265358979323846;
constexpr float kPiF = 3.14159265358979323846f;

uint32_t readLe32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

void appendLe32(std::vector<uint8_t> &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFU));
}

void appendFloat(std::vector<uint8_t> &out, float v) {
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    appendLe32(out, bits);
}

bool readFloat(const uint8_t *bytes, size_t len, size_t &off, float &out) {
    if (off + 4U > len)
        return false;
    const uint32_t bits = readLe32(bytes + off);
    off += 4U;
    memcpy(&out, &bits, sizeof(out));
    return std::isfinite(out);
}

uint32_t crc32Ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));
    }
    return ~crc;
}

std::vector<float> gaussianKernel(float sigma) {
    const int radius = std::max(1, static_cast<int>(std::ceil(sigma * 3.0f)));
    std::vector<float> kernel(static_cast<size_t>(radius * 2 + 1));
    float sum = 0.0f;
    const float inv2s2 = 1.0f / (2.0f * sigma * sigma);
    for (int i = -radius; i <= radius; i++) {
        const float v = std::exp(-static_cast<float>(i * i) * inv2s2);
        kernel[static_cast<size_t>(i + radius)] = v;
        sum += v;
    }
    for (float &v : kernel)
        v /= sum;
    return kernel;
}

std::vector<float> gaussianBlur(const std::vector<float> &src, int w, int h, float sigma) {
    if (sigma <= 0.01f || w <= 0 || h <= 0)
        return src;
    const std::vector<float> kernel = gaussianKernel(sigma);
    const int radius = static_cast<int>(kernel.size() / 2U);
    std::vector<float> tmp(static_cast<size_t>(w) * static_cast<size_t>(h), 0.0f);
    std::vector<float> dst(tmp.size(), 0.0f);

    for (int y = 0; y < h; y++) {
        const float *row = src.data() + static_cast<size_t>(y) * static_cast<size_t>(w);
        float *out = tmp.data() + static_cast<size_t>(y) * static_cast<size_t>(w);
        for (int x = 0; x < w; x++) {
            float acc = 0.0f;
            for (int k = -radius; k <= radius; k++) {
                int sx = x + k;
                if (sx < 0)
                    sx = 0;
                else if (sx >= w)
                    sx = w - 1;
                acc += row[sx] * kernel[static_cast<size_t>(k + radius)];
            }
            out[x] = acc;
        }
    }
    for (int y = 0; y < h; y++) {
        float *out = dst.data() + static_cast<size_t>(y) * static_cast<size_t>(w);
        for (int x = 0; x < w; x++) {
            float acc = 0.0f;
            for (int k = -radius; k <= radius; k++) {
                int sy = y + k;
                if (sy < 0)
                    sy = 0;
                else if (sy >= h)
                    sy = h - 1;
                acc += tmp[static_cast<size_t>(sy) * static_cast<size_t>(w) + static_cast<size_t>(x)] *
                       kernel[static_cast<size_t>(k + radius)];
            }
            out[x] = acc;
        }
    }
    return dst;
}

std::vector<float> downsampleHalf(const std::vector<float> &src, int w, int h, int &outW, int &outH) {
    outW = std::max(1, w / 2);
    outH = std::max(1, h / 2);
    std::vector<float> dst(static_cast<size_t>(outW) * static_cast<size_t>(outH), 0.0f);
    for (int y = 0; y < outH; y++) {
        for (int x = 0; x < outW; x++) {
            const int sx = std::min(x * 2, w - 1);
            const int sy = std::min(y * 2, h - 1);
            const int sx1 = std::min(sx + 1, w - 1);
            const int sy1 = std::min(sy + 1, h - 1);
            const float a = src[static_cast<size_t>(sy) * static_cast<size_t>(w) + static_cast<size_t>(sx)];
            const float b = src[static_cast<size_t>(sy) * static_cast<size_t>(w) + static_cast<size_t>(sx1)];
            const float c = src[static_cast<size_t>(sy1) * static_cast<size_t>(w) + static_cast<size_t>(sx)];
            const float d = src[static_cast<size_t>(sy1) * static_cast<size_t>(w) + static_cast<size_t>(sx1)];
            dst[static_cast<size_t>(y) * static_cast<size_t>(outW) + static_cast<size_t>(x)] = (a + b + c + d) * 0.25f;
        }
    }
    return dst;
}

void claheEnhance(const std::vector<uint8_t> &src, int w, int h, std::vector<float> &dst) {
    std::array<std::array<std::array<uint8_t, 256>, kClaheTilesX>, kClaheTilesY> luts {};
    for (int ty = 0; ty < kClaheTilesY; ty++) {
        const int y0 = ty * h / kClaheTilesY;
        const int y1 = (ty + 1) * h / kClaheTilesY;
        for (int tx = 0; tx < kClaheTilesX; tx++) {
            const int x0 = tx * w / kClaheTilesX;
            const int x1 = (tx + 1) * w / kClaheTilesX;
            const int area = std::max(1, (x1 - x0) * (y1 - y0));
            std::array<int, 256> hist {};
            for (int y = y0; y < y1; y++) {
                for (int x = x0; x < x1; x++)
                    hist[static_cast<size_t>(src[static_cast<size_t>(y) * static_cast<size_t>(w) + static_cast<size_t>(x)])]++;
            }
            const int clipLimit = std::max(1, static_cast<int>(kClaheClipLimit * static_cast<float>(area) / 256.0f));
            int excess = 0;
            for (int i = 0; i < 256; i++) {
                if (hist[static_cast<size_t>(i)] > clipLimit) {
                    excess += hist[static_cast<size_t>(i)] - clipLimit;
                    hist[static_cast<size_t>(i)] = clipLimit;
                }
            }
            if (excess > 0) {
                const int add = excess / 256;
                int rem = excess % 256;
                for (int i = 0; i < 256; i++) {
                    hist[static_cast<size_t>(i)] += add + (rem > 0 ? 1 : 0);
                    if (rem > 0)
                        rem--;
                }
            }
            int cdf = 0;
            for (int i = 0; i < 256; i++) {
                cdf += hist[static_cast<size_t>(i)];
                const int scaled = (cdf * 255 + area / 2) / area;
                luts[static_cast<size_t>(ty)][static_cast<size_t>(tx)][static_cast<size_t>(i)] =
                    static_cast<uint8_t>(std::clamp(scaled, 0, 255));
            }
        }
    }

    dst.assign(static_cast<size_t>(w) * static_cast<size_t>(h), 0.0f);
    for (int y = 0; y < h; y++) {
        float gy = (static_cast<float>(y) + 0.5f) * static_cast<float>(kClaheTilesY) / static_cast<float>(h) - 0.5f;
        int ty0 = static_cast<int>(std::floor(gy));
        int ty1 = ty0 + 1;
        float fy = gy - static_cast<float>(ty0);
        if (ty0 < 0) {
            ty0 = 0;
            ty1 = 0;
            fy = 0.0f;
        } else if (ty1 >= kClaheTilesY) {
            ty0 = kClaheTilesY - 1;
            ty1 = ty0;
            fy = 0.0f;
        }
        for (int x = 0; x < w; x++) {
            float gx =
                (static_cast<float>(x) + 0.5f) * static_cast<float>(kClaheTilesX) / static_cast<float>(w) - 0.5f;
            int tx0 = static_cast<int>(std::floor(gx));
            int tx1 = tx0 + 1;
            float fx = gx - static_cast<float>(tx0);
            if (tx0 < 0) {
                tx0 = 0;
                tx1 = 0;
                fx = 0.0f;
            } else if (tx1 >= kClaheTilesX) {
                tx0 = kClaheTilesX - 1;
                tx1 = tx0;
                fx = 0.0f;
            }
            const uint8_t v =
                src[static_cast<size_t>(y) * static_cast<size_t>(w) + static_cast<size_t>(x)];
            const float a = luts[static_cast<size_t>(ty0)][static_cast<size_t>(tx0)][v];
            const float b = luts[static_cast<size_t>(ty0)][static_cast<size_t>(tx1)][v];
            const float c = luts[static_cast<size_t>(ty1)][static_cast<size_t>(tx0)][v];
            const float d = luts[static_cast<size_t>(ty1)][static_cast<size_t>(tx1)][v];
            const float top = a + (b - a) * fx;
            const float bottom = c + (d - c) * fx;
            dst[static_cast<size_t>(y) * static_cast<size_t>(w) + static_cast<size_t>(x)] =
                top + (bottom - top) * fy;
        }
    }
}

struct Octave {
    int w {0};
    int h {0};
    std::vector<std::vector<float>> layers;
    std::vector<std::vector<float>> dog;
};

struct Candidate {
    int octave {0};
    int layer {1};
    int x {0};
    int y {0};
    float response {0.0f};
};

float gradientAt(const std::vector<float> &img, int w, int h, int x, int y, float &gxOut, float &gyOut) {
    if (x <= 0 || x >= w - 1 || y <= 0 || y >= h - 1) {
        gxOut = 0.0f;
        gyOut = 0.0f;
        return 0.0f;
    }
    const size_t idx = static_cast<size_t>(y) * static_cast<size_t>(w) + static_cast<size_t>(x);
    const float dx = img[idx + 1U] - img[idx - 1U];
    const float dy = img[idx + static_cast<size_t>(w)] - img[idx - static_cast<size_t>(w)];
    gxOut = dx;
    gyOut = dy;
    return std::sqrt(dx * dx + dy * dy);
}

float computeOrientation(const std::vector<float> &img, int w, int h, int x, int y, float sigma) {
    const int radius = std::max(2, static_cast<int>(std::ceil(3.0f * sigma)));
    std::array<float, kOrientationBins> hist {};
    const float inv2s2 = 1.0f / (2.0f * 1.5f * sigma * 1.5f * sigma);
    for (int dy = -radius; dy <= radius; dy++) {
        const int py = y + dy;
        if (py <= 0 || py >= h - 1)
            continue;
        for (int dx = -radius; dx <= radius; dx++) {
            const int px = x + dx;
            if (px <= 0 || px >= w - 1)
                continue;
            float gx = 0.0f;
            float gy = 0.0f;
            const float mag = gradientAt(img, w, h, px, py, gx, gy);
            if (mag <= 1e-6f)
                continue;
            float ang = std::atan2(gy, gx);
            if (ang < 0.0f)
                ang += 2.0f * kPiF;
            const float binPos = ang * static_cast<float>(kOrientationBins) / (2.0f * kPiF);
            const int b0 = static_cast<int>(std::floor(binPos)) % kOrientationBins;
            const int b1 = (b0 + 1) % kOrientationBins;
            const float frac = binPos - std::floor(binPos);
            const float weight = mag * std::exp(-static_cast<float>(dx * dx + dy * dy) * inv2s2);
            hist[static_cast<size_t>(b0)] += weight * (1.0f - frac);
            hist[static_cast<size_t>(b1)] += weight * frac;
        }
    }
    int best = 0;
    for (int i = 1; i < kOrientationBins; i++) {
        if (hist[static_cast<size_t>(i)] > hist[static_cast<size_t>(best)])
            best = i;
    }
    // Parabolic peak refinement around the dominant orientation bin.
    const float left = hist[static_cast<size_t>((best + kOrientationBins - 1) % kOrientationBins)];
    const float center = hist[static_cast<size_t>(best)];
    const float right = hist[static_cast<size_t>((best + 1) % kOrientationBins)];
    float delta = 0.0f;
    const float denom = left - 2.0f * center + right;
    if (std::fabs(denom) > 1e-6f)
        delta = std::clamp(0.5f * (left - right) / denom, -0.5f, 0.5f);
    return (static_cast<float>(best) + delta) * (2.0f * kPiF) / static_cast<float>(kOrientationBins);
}

std::array<uint8_t, kSigfmDescriptorLen> computeDescriptor(const std::vector<float> &img,
                                                           int w,
                                                           int h,
                                                           float kpX,
                                                           float kpY,
                                                           float sigma,
                                                           float angle) {
    std::array<float, kSigfmDescriptorLen> hist {};
    const float histWidth = 3.0f * sigma;
    const float radius = histWidth * 1.41421356f * static_cast<float>(kDescriptorWidth + 1) * 0.5f;
    const float cosA = std::cos(angle);
    const float sinA = std::sin(angle);
    const int cx = static_cast<int>(std::lround(kpX));
    const int cy = static_cast<int>(std::lround(kpY));
    const int ir = static_cast<int>(std::ceil(radius));
    const float invTwoR2 = 1.0f / (2.0f * radius * radius);
    const float binScale = static_cast<float>(kDescriptorBins) / (2.0f * kPiF);

    for (int dy = -ir; dy <= ir; dy++) {
        const int py = cy + dy;
        if (py <= 0 || py >= h - 1)
            continue;
        for (int dx = -ir; dx <= ir; dx++) {
            const int px = cx + dx;
            if (px <= 0 || px >= w - 1)
                continue;
            const float rx = cosA * static_cast<float>(dx) + sinA * static_cast<float>(dy);
            const float ry = -sinA * static_cast<float>(dx) + cosA * static_cast<float>(dy);
            const float cbin = rx / histWidth + 1.5f;
            const float rbin = ry / histWidth + 1.5f;
            if (cbin < -1.0f || cbin > static_cast<float>(kDescriptorWidth) ||
                rbin < -1.0f || rbin > static_cast<float>(kDescriptorWidth))
                continue;

            float gx = 0.0f;
            float gy = 0.0f;
            const float mag = gradientAt(img, w, h, px, py, gx, gy);
            if (mag <= 1e-6f)
                continue;
            float ori = std::atan2(gy, gx) - angle;
            while (ori < 0.0f)
                ori += 2.0f * kPiF;
            while (ori >= 2.0f * kPiF)
                ori -= 2.0f * kPiF;
            const float obin = ori * binScale;

            const int c0 = static_cast<int>(std::floor(cbin));
            const int r0 = static_cast<int>(std::floor(rbin));
            const int o0 = static_cast<int>(std::floor(obin)) % kDescriptorBins;
            const float dc = cbin - static_cast<float>(c0);
            const float dr = rbin - static_cast<float>(r0);
            const float dO = obin - std::floor(obin);
            const float weight = mag * std::exp(-(rx * rx + ry * ry) * invTwoR2);

            for (int di = 0; di < 2; di++) {
                const int ri = r0 + di;
                if (ri < 0 || ri >= kDescriptorWidth)
                    continue;
                const float wr = di == 0 ? (1.0f - dr) : dr;
                for (int dj = 0; dj < 2; dj++) {
                    const int ci = c0 + dj;
                    if (ci < 0 || ci >= kDescriptorWidth)
                        continue;
                    const float wc = dj == 0 ? (1.0f - dc) : dc;
                    for (int dk = 0; dk < 2; dk++) {
                        const int oi = (o0 + dk) % kDescriptorBins;
                        const float wo = dk == 0 ? (1.0f - dO) : dO;
                        const size_t idx =
                            static_cast<size_t>((ri * kDescriptorWidth + ci) * kDescriptorBins + oi);
                        hist[idx] += weight * wr * wc * wo;
                    }
                }
            }
        }
    }

    float norm = 0.0f;
    for (float v : hist)
        norm += v * v;
    norm = std::sqrt(norm);
    if (norm > 1e-8f) {
        for (float &v : hist)
            v /= norm;
    }
    // Clamp oversized bins and renormalize (standard SIFT illumination fix).
    norm = 0.0f;
    for (float &v : hist) {
        if (v > 0.2f)
            v = 0.2f;
        norm += v * v;
    }
    norm = std::sqrt(norm);
    std::array<uint8_t, kSigfmDescriptorLen> out {};
    for (size_t i = 0; i < hist.size(); i++) {
        const float value = norm > 1e-8f ? hist[i] / norm : 0.0f;
        const long q = std::lround(value * 1024.0f);
        out[i] = static_cast<uint8_t>(std::clamp<long>(q, 0L, 255L));
    }
    return out;
}

void rejectReason(SigfmQualityReport *quality, const std::string &reason) {
    if (!quality)
        return;
    quality->acceptable = false;
    quality->rejectReason = reason;
}

} // namespace

bool SigfmMatcher::extract(const DecodedImage &image,
                           SigfmImageInfo &out,
                           SigfmQualityReport *qualityOut) const {
    out = SigfmImageInfo {};
    if (qualityOut)
        *qualityOut = SigfmQualityReport {};
    if (!image.valid()) {
        rejectReason(qualityOut, "invalid decoded image");
        return false;
    }
    if (image.cols <= 8 || image.rows <= 8) {
        rejectReason(qualityOut, "image too small for keypoint extraction");
        return false;
    }

    const int w = image.cols;
    const int h = image.rows;
    std::vector<uint8_t> gray8(static_cast<size_t>(w) * static_cast<size_t>(h));
    for (size_t i = 0; i < gray8.size(); i++) {
        const uint32_t v = static_cast<uint32_t>(image.pixels[i]);
        const uint32_t scaled = std::min<uint32_t>(v, 4095U) * 255U + 2047U;
        gray8[i] = static_cast<uint8_t>(scaled / 4095U);
    }

    std::vector<float> gray;
    claheEnhance(gray8, w, h, gray);

    std::vector<Octave> octaves;
    std::vector<float> base = gray;
    int baseW = w;
    int baseH = h;
    for (int o = 0; o < kOctaves && baseW >= 12 && baseH >= 12; o++) {
        Octave oct;
        oct.w = baseW;
        oct.h = baseH;
        oct.layers.resize(kGaussianLayers);
        oct.dog.resize(kDogLayers);
        if (o == 0)
            oct.layers[0] = gaussianBlur(base, baseW, baseH, kBaseSigma);
        else
            oct.layers[0] = base; // base is downsampled layer 3, already has sigma 1.6 at this scale.
        for (int l = 1; l < kGaussianLayers; l++) {
            const float sigmaPrev = kBaseSigma * std::pow(2.0f, static_cast<float>(l - 1) / 3.0f);
            const float sigmaCur = kBaseSigma * std::pow(2.0f, static_cast<float>(l) / 3.0f);
            const float delta = std::sqrt(std::max(0.01f, sigmaCur * sigmaCur - sigmaPrev * sigmaPrev));
            oct.layers[static_cast<size_t>(l)] =
                gaussianBlur(oct.layers[static_cast<size_t>(l - 1)], baseW, baseH, delta);
        }
        for (int l = 0; l < kDogLayers; l++) {
            oct.dog[static_cast<size_t>(l)].resize(static_cast<size_t>(baseW) * static_cast<size_t>(baseH));
            for (size_t i = 0; i < oct.dog[static_cast<size_t>(l)].size(); i++)
                oct.dog[static_cast<size_t>(l)][i] =
                    oct.layers[static_cast<size_t>(l + 1)][i] - oct.layers[static_cast<size_t>(l)][i];
        }
        int nextW = 0;
        int nextH = 0;
        std::vector<float> nextBase = downsampleHalf(oct.layers[3], baseW, baseH, nextW, nextH);
        octaves.push_back(std::move(oct));
        base = std::move(nextBase);
        baseW = nextW;
        baseH = nextH;
    }

    std::vector<Candidate> candidates;
    for (int oi = 0; oi < static_cast<int>(octaves.size()); oi++) {
        const Octave &oct = octaves[static_cast<size_t>(oi)];
        for (int l = 1; l <= kScaleLevels; l++) {
            const std::vector<float> &prev = oct.dog[static_cast<size_t>(l - 1)];
            const std::vector<float> &cur = oct.dog[static_cast<size_t>(l)];
            const std::vector<float> &next = oct.dog[static_cast<size_t>(l + 1)];
            const size_t stride = static_cast<size_t>(oct.w);
            for (int y = 1; y < oct.h - 1; y++) {
                for (int x = 1; x < oct.w - 1; x++) {
                    const size_t idx = static_cast<size_t>(y) * stride + static_cast<size_t>(x);
                    const float v = cur[idx];
                    if (std::fabs(v) < kExtremumThreshold)
                        continue;
                    const bool isMax = v > 0.0f;
                    bool extreme = true;
                    for (int dz = -1; dz <= 1 && extreme; dz++) {
                        const std::vector<float> &layer =
                            dz < 0 ? prev : (dz == 0 ? cur : next);
                        for (int dy = -1; dy <= 1 && extreme; dy++) {
                            for (int dx = -1; dx <= 1; dx++) {
                                if (dz == 0 && dy == 0 && dx == 0)
                                    continue;
                                const float n = layer[static_cast<size_t>(y + dy) * stride +
                                                      static_cast<size_t>(x + dx)];
                                if (isMax ? (n >= v) : (n <= v)) {
                                    extreme = false;
                                    break;
                                }
                            }
                        }
                    }
                    if (!extreme)
                        continue;
                    const float dxx = cur[idx + 1U] + cur[idx - 1U] - 2.0f * v;
                    const float dyy = cur[idx + stride] + cur[idx - stride] - 2.0f * v;
                    const float dxy =
                        (cur[idx + stride + 1U] - cur[idx + stride - 1U] - cur[idx - stride + 1U] +
                         cur[idx - stride - 1U]) *
                        0.25f;
                    const float det = dxx * dyy - dxy * dxy;
                    if (det <= 1e-6f)
                        continue;
                    const float tr = dxx + dyy;
                    if (tr * tr / det >= 12.1f)
                        continue;
                    candidates.push_back(Candidate {oi, l, x, y, std::fabs(v)});
                }
            }
        }
    }

    std::sort(candidates.begin(), candidates.end(), [](const Candidate &a, const Candidate &b) {
        if (a.response != b.response)
            return a.response > b.response;
        if (a.octave != b.octave)
            return a.octave < b.octave;
        if (a.y != b.y)
            return a.y < b.y;
        return a.x < b.x;
    });
    if (candidates.size() > static_cast<size_t>(kMaxExtractedKeypoints))
        candidates.resize(static_cast<size_t>(kMaxExtractedKeypoints));

    out.width = static_cast<uint32_t>(w);
    out.height = static_cast<uint32_t>(h);
    out.keypoints.reserve(candidates.size());
    for (const Candidate &c : candidates) {
        const Octave &oct = octaves[static_cast<size_t>(c.octave)];
        const float layerSigma = kBaseSigma * std::pow(2.0f, static_cast<float>(c.layer + 1) / 3.0f);
        const std::vector<float> &layer = oct.layers[static_cast<size_t>(c.layer + 1)];
        const float angle = computeOrientation(layer, oct.w, oct.h, c.x, c.y, layerSigma);
        const float angleRad = angle;
        const std::array<uint8_t, kSigfmDescriptorLen> desc =
            computeDescriptor(layer, oct.w, oct.h, static_cast<float>(c.x), static_cast<float>(c.y), layerSigma,
                              angleRad);
        const float octScale = static_cast<float>(1 << c.octave);
        SigfmKeypoint kp {};
        kp.x = (static_cast<float>(c.x) + 0.5f) * octScale - 0.5f;
        kp.y = (static_cast<float>(c.y) + 0.5f) * octScale - 0.5f;
        kp.scale = layerSigma * octScale;
        kp.angle = angleRad;
        kp.descriptor = desc;
        out.keypoints.push_back(kp);
    }

    // Spatial coverage: fraction of 4x4 cells containing at least one keypoint.
    int covered = 0;
    for (int gy = 0; gy < 4; gy++) {
        for (int gx = 0; gx < 4; gx++) {
            bool any = false;
            for (const SigfmKeypoint &kp : out.keypoints) {
                const int tx = static_cast<int>(std::clamp(kp.x * 4.0f / static_cast<float>(w), 0.0f, 3.0f));
                const int ty = static_cast<int>(std::clamp(kp.y * 4.0f / static_cast<float>(h), 0.0f, 3.0f));
                if (tx == gx && ty == gy) {
                    any = true;
                    break;
                }
            }
            if (any)
                covered++;
        }
    }
    const float coverage = static_cast<float>(covered) / 16.0f;
    if (qualityOut) {
        qualityOut->keypointCount = static_cast<uint32_t>(out.keypoints.size());
        qualityOut->coverageRatio = coverage;
        qualityOut->acceptable = out.keypoints.size() >= kSigfmMinKeypoints;
        qualityOut->rejectReason.clear();
    }
    if (out.keypoints.size() < kSigfmMinKeypoints) {
        rejectReason(qualityOut,
                     "insufficient keypoints (" + std::to_string(out.keypoints.size()) + " < " +
                         std::to_string(kSigfmMinKeypoints) + ")");
        out.keypoints.clear();
        return false;
    }
    return true;
}

bool SigfmMatcher::enrollFrame(SigfmTemplateData &tmpl,
                               const DecodedImage &image,
                               SigfmQualityReport *qualityOut) const {
    SigfmImageInfo info;
    if (!extract(image, info, qualityOut))
        return false;
    if (!tmpl.samples.empty() &&
        (tmpl.width != info.width || tmpl.height != info.height)) {
        rejectReason(qualityOut, "image dimensions changed during enrollment");
        return false;
    }
    if (tmpl.samples.size() >= kSigfmMaxTemplateSamples) {
        rejectReason(qualityOut, "template sample limit reached");
        return false;
    }
    tmpl.width = info.width;
    tmpl.height = info.height;
    tmpl.samples.push_back(std::move(info));
    tmpl.enrolledSamples = static_cast<uint32_t>(tmpl.samples.size());
    if (qualityOut) {
        qualityOut->acceptable = true;
        qualityOut->rejectReason.clear();
    }
    return true;
}

bool SigfmMatcher::finalizeEnroll(SigfmTemplateData &tmpl) const {
    if (tmpl.samples.empty() || tmpl.samples.size() > kSigfmMaxTemplateSamples)
        return false;
    if (tmpl.enrolledSamples == 0 || tmpl.enrolledSamples > tmpl.samples.size()) {
        tmpl.enrolledSamples = static_cast<uint32_t>(tmpl.samples.size());
    }
    return true;
}

namespace {

struct ScoreDetail {
    uint32_t score {0};
    uint32_t matchedKeypoints {0};
};

bool descriptorDistance(const SigfmKeypoint &a, const SigfmKeypoint &b, int &d2Out) {
    int d2 = 0;
    for (size_t i = 0; i < kSigfmDescriptorLen; i++) {
        const int diff = static_cast<int>(a.descriptor[i]) - static_cast<int>(b.descriptor[i]);
        d2 += diff * diff;
    }
    d2Out = d2;
    return true;
}

ScoreDetail computeMatchScore(const SigfmImageInfo &frame, const SigfmImageInfo &enrolled) {
    ScoreDetail detail {};
    if (frame.keypoints.size() < kSigfmMinMatch || enrolled.keypoints.size() < kSigfmMinMatch)
        return detail;

    struct PointPair {
        int p1x, p1y, p2x, p2y;
        bool operator<(const PointPair &o) const {
            if (p1y != o.p1y)
                return p1y < o.p1y;
            if (p1x != o.p1x)
                return p1x < o.p1x;
            if (p2y != o.p2y)
                return p2y < o.p2y;
            return p2x < o.p2x;
        }
    };
    std::set<PointPair> uniqueMatches;
    int matched = 0;
    for (const SigfmKeypoint &fk : frame.keypoints) {
        int best = std::numeric_limits<int>::max();
        int second = std::numeric_limits<int>::max();
        size_t bestIdx = 0;
        bool haveBest = false;
        for (size_t j = 0; j < enrolled.keypoints.size(); j++) {
            int d2 = 0;
            descriptorDistance(fk, enrolled.keypoints[j], d2);
            if (d2 < best) {
                second = best;
                best = d2;
                bestIdx = j;
                haveBest = true;
            } else if (d2 < second) {
                second = d2;
            }
        }
        if (!haveBest)
            continue;
        if (second == std::numeric_limits<int>::max() || second <= 0)
            continue;
        // Compare Euclidean distances (best < ratio * second), not squared
        // distances: the latter would effectively loosen 0.85 to ~0.92.
        if (std::sqrt(static_cast<double>(best)) >= static_cast<double>(kRatioTest) * std::sqrt(static_cast<double>(second)))
            continue;
        const SigfmKeypoint &ek = enrolled.keypoints[bestIdx];
        PointPair pair {static_cast<int>(std::lround(fk.x)),
                        static_cast<int>(std::lround(fk.y)),
                        static_cast<int>(std::lround(ek.x)),
                        static_cast<int>(std::lround(ek.y))};
        uniqueMatches.insert(pair);
        matched++;
    }
    detail.matchedKeypoints = static_cast<uint32_t>(matched);
    if (matched < static_cast<int>(kSigfmMinMatch))
        return detail;

    struct PairAngle {
        double c;
        double s;
    };
    std::vector<PairAngle> angles;
    std::vector<PointPair> matches(uniqueMatches.begin(), uniqueMatches.end());
    for (size_t i = 0; i < matches.size(); i++) {
        for (size_t j = i + 1; j < matches.size(); j++) {
            const PointPair &a = matches[i];
            const PointPair &b = matches[j];
            const int v1x = a.p1x - b.p1x;
            const int v1y = a.p1y - b.p1y;
            const int v2x = a.p2x - b.p2x;
            const int v2y = a.p2y - b.p2y;
            const double len1 = std::sqrt(static_cast<double>(v1x * v1x + v1y * v1y));
            const double len2 = std::sqrt(static_cast<double>(v2x * v2x + v2y * v2y));
            if (len1 <= 1e-9 || len2 <= 1e-9)
                continue;
            const double minLen = std::min(len1, len2);
            const double maxLen = std::max(len1, len2);
            if (1.0 - minLen / maxLen > static_cast<double>(kLengthMatchTol))
                continue;
            const double product = len1 * len2;
            auto clampUnit = [](double v) { return std::clamp(v, -1.0, 1.0); };
            const double dot = static_cast<double>(v1x * v2x + v1y * v2y) / product;
            const double cross = static_cast<double>(v1x * v2y - v1y * v2x) / product;
            const double c = kPi / 2.0 + std::asin(clampUnit(dot));
            const double s = std::acos(clampUnit(cross));
            angles.push_back(PairAngle {c, s});
        }
    }
    if (angles.size() < kSigfmMinMatch)
        return detail;

    uint32_t count = 0;
    for (size_t i = 0; i < angles.size(); i++) {
        for (size_t j = i + 1; j < angles.size(); j++) {
            if (std::fabs(angles[i].s - angles[j].s) <= kAngleTolRad &&
                std::fabs(angles[i].c - angles[j].c) <= kAngleTolRad) {
                count++;
            }
        }
    }
    detail.score = count;
    return detail;
}

} // namespace

uint32_t SigfmMatcher::matchScore(const SigfmImageInfo &frame, const SigfmImageInfo &enrolled) const {
    return computeMatchScore(frame, enrolled).score;
}

bool SigfmMatcher::adaptTemplate(SigfmTemplateData &tmpl,
                                 const SigfmImageInfo &probe,
                                 uint32_t threshold,
                                 uint32_t minSupport,
                                 uint32_t maxAdapted,
                                 bool *updatedOut) const {
    if (updatedOut)
        *updatedOut = false;
    if (tmpl.enrolledSamples == 0 || tmpl.enrolledSamples > tmpl.samples.size())
        return false;
    if (probe.keypoints.size() < kSigfmMinMatch || maxAdapted == 0)
        return false;
    uint32_t support = 0;
    for (uint32_t i = 0; i < tmpl.enrolledSamples; i++) {
        if (computeMatchScore(probe, tmpl.samples[i]).score >= threshold)
            support++;
    }
    if (support < minSupport)
        return false;
    if (tmpl.samples.size() >= kSigfmMaxTemplateSamples)
        return false;
    uint32_t adapted = static_cast<uint32_t>(tmpl.samples.size() - tmpl.enrolledSamples);
    while (adapted >= maxAdapted && tmpl.samples.size() > tmpl.enrolledSamples) {
        tmpl.samples.erase(tmpl.samples.begin() + static_cast<ptrdiff_t>(tmpl.enrolledSamples));
        adapted--;
    }
    tmpl.samples.push_back(probe);
    if (updatedOut)
        *updatedOut = true;
    return true;
}

SigfmMatchResult SigfmMatcher::matchImage(const DecodedImage &image,
                                          const std::vector<SigfmGalleryEntry> &gallery,
                                          bool allowAdaptiveStudy,
                                          SigfmQualityReport *qualityOut,
                                          uint32_t threshold) const {
    SigfmMatchResult result {};
    SigfmImageInfo probe;
    if (!extract(image, probe, qualityOut)) {
        if (qualityOut)
            result.keypointCount = qualityOut->keypointCount;
        return result;
    }
    result.keypointCount = static_cast<uint32_t>(probe.keypoints.size());

    uint32_t bestScore = 0;
    uint32_t bestMatched = 0;
    int bestIndex = -1;
    for (size_t gi = 0; gi < gallery.size(); gi++) {
        const SigfmTemplateData *tmpl = gallery[gi].tmpl;
        if (!tmpl || tmpl->samples.empty())
            continue;
        for (const SigfmImageInfo &sample : tmpl->samples) {
            const ScoreDetail detail = computeMatchScore(probe, sample);
            if (detail.score > bestScore) {
                bestScore = detail.score;
                bestMatched = detail.matchedKeypoints;
                bestIndex = static_cast<int>(gi);
            }
        }
    }
    if (bestIndex < 0 || bestScore < threshold) {
        result.score = bestScore;
        result.matchedKeypoints = bestMatched;
        return result;
    }

    result.matched = true;
    result.matchedGalleryIndex = bestIndex;
    result.score = bestScore;
    result.matchedKeypoints = bestMatched;
    if (allowAdaptiveStudy) {
        SigfmTemplateData *winner = gallery[static_cast<size_t>(bestIndex)].tmpl;
        if (winner) {
            bool updated = false;
            if (adaptTemplate(*winner,
                              probe,
                              threshold,
                              kSigfmAdaptMinSupport,
                              kSigfmAdaptMaxSamples,
                              &updated) &&
                updated) {
                result.templateUpdated = true;
            }
        }
    }
    return result;
}

bool SigfmMatcher::serializeTemplate(const SigfmTemplateData &tmpl, std::vector<uint8_t> &bytesOut) const {
    bytesOut.clear();
    if (tmpl.width == 0 || tmpl.height == 0 || tmpl.width > kMaxDimension || tmpl.height > kMaxDimension)
        return false;
    if (tmpl.samples.empty() || tmpl.samples.size() > kMaxSerializedSamples)
        return false;
    if (tmpl.enrolledSamples == 0 || tmpl.enrolledSamples > tmpl.samples.size())
        return false;
    size_t total = 24U + 4U;
    for (const SigfmImageInfo &sample : tmpl.samples) {
        if (sample.keypoints.size() > kMaxSerializedKeypoints)
            return false;
        total += 4U + sample.keypoints.size() * (16U + kSigfmDescriptorLen);
    }
    bytesOut.reserve(total);
    appendLe32(bytesOut, kTemplateMagic);
    appendLe32(bytesOut, kTemplateVersion);
    appendLe32(bytesOut, tmpl.width);
    appendLe32(bytesOut, tmpl.height);
    appendLe32(bytesOut, tmpl.enrolledSamples);
    appendLe32(bytesOut, static_cast<uint32_t>(tmpl.samples.size()));
    for (const SigfmImageInfo &sample : tmpl.samples) {
        appendLe32(bytesOut, static_cast<uint32_t>(sample.keypoints.size()));
        for (const SigfmKeypoint &kp : sample.keypoints) {
            appendFloat(bytesOut, kp.x);
            appendFloat(bytesOut, kp.y);
            appendFloat(bytesOut, kp.scale);
            appendFloat(bytesOut, kp.angle);
            bytesOut.insert(bytesOut.end(), kp.descriptor.begin(), kp.descriptor.end());
        }
    }
    const uint32_t crc = crc32Ieee(bytesOut.data(), bytesOut.size());
    appendLe32(bytesOut, crc);
    return true;
}

bool SigfmMatcher::deserializeTemplate(const uint8_t *bytes, size_t len, SigfmTemplateData &tmplOut) const {
    tmplOut = SigfmTemplateData {};
    if (!bytes || len < 24U + 4U)
        return false;
    const uint32_t storedCrc = readLe32(bytes + len - 4U);
    if (crc32Ieee(bytes, len - 4U) != storedCrc)
        return false;

    size_t off = 0;
    const size_t bodyLen = len - 4U;
    const auto readU32 = [&bytes, &bodyLen, &off](uint32_t &out) -> bool {
        if (off + 4U > bodyLen)
            return false;
        out = readLe32(bytes + off);
        off += 4U;
        return true;
    };
    uint32_t magic = 0;
    uint32_t version = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t enrolled = 0;
    uint32_t sampleCount = 0;
    if (!readU32(magic) || !readU32(version) || !readU32(width) || !readU32(height) || !readU32(enrolled) ||
        !readU32(sampleCount))
        return false;
    if (magic != kTemplateMagic || version != kTemplateVersion || width == 0 || height == 0 ||
        width > kMaxDimension || height > kMaxDimension || sampleCount == 0 || sampleCount > kMaxSerializedSamples ||
        enrolled == 0 || enrolled > sampleCount)
        return false;

    SigfmTemplateData parsed;
    parsed.width = width;
    parsed.height = height;
    parsed.enrolledSamples = enrolled;
    parsed.samples.reserve(sampleCount);
    for (uint32_t si = 0; si < sampleCount; si++) {
        uint32_t kpCount = 0;
        if (!readU32(kpCount) || kpCount == 0 || kpCount > kMaxSerializedKeypoints)
            return false;
        SigfmImageInfo sample;
        sample.width = width;
        sample.height = height;
        sample.keypoints.reserve(kpCount);
        for (uint32_t ki = 0; ki < kpCount; ki++) {
            SigfmKeypoint kp {};
            if (!readFloat(bytes, len - 4U, off, kp.x) || !readFloat(bytes, len - 4U, off, kp.y) ||
                !readFloat(bytes, len - 4U, off, kp.scale) || !readFloat(bytes, len - 4U, off, kp.angle))
                return false;
            if (kp.scale <= 0.0f || kp.x < -2.0f || kp.y < -2.0f || kp.x > static_cast<float>(width) + 2.0f ||
                kp.y > static_cast<float>(height) + 2.0f || std::fabs(kp.angle) > 16.0f)
                return false;
            if (off + kSigfmDescriptorLen > len - 4U)
                return false;
            memcpy(kp.descriptor.data(), bytes + off, kSigfmDescriptorLen);
            off += kSigfmDescriptorLen;
            sample.keypoints.push_back(kp);
        }
        parsed.samples.push_back(std::move(sample));
    }
    if (off != len - 4U)
        return false;
    tmplOut = std::move(parsed);
    return true;
}

} // namespace gxfp5130
