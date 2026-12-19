//
// gxfp5130_matcher_tests.cpp
// NativeTouchID
//
// Synthetic geometry, image extraction, enrollment, matching, adaptive update
// and template serialization tests for the GXFP5130 SIGFM-style matcher.
//

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <cmath>
#include <string>
#include <vector>

#include "NativeTouchID/daemon/matcher/gxfp5130/gxfp5130_matcher.hpp"

namespace {

int gFailures = 0;

void fail(const char *file, int line, const std::string &message) {
    fprintf(stderr, "FAIL %s:%d: %s\n", file, line, message.c_str());
    gFailures++;
}

#define EXPECT_TRUE(cond)                                                                                     \
    do {                                                                                                      \
        if (!(cond))                                                                                          \
            fail(__FILE__, __LINE__, "expected true: " #cond);                                                \
    } while (0)

#define EXPECT_FALSE(cond)                                                                                    \
    do {                                                                                                      \
        if ((cond))                                                                                           \
            fail(__FILE__, __LINE__, "expected false: " #cond);                                               \
    } while (0)

#define EXPECT_EQ_U32(actual, expected)                                                                       \
    do {                                                                                                      \
        uint64_t a_ = static_cast<uint64_t>(actual);                                                          \
        uint64_t e_ = static_cast<uint64_t>(expected);                                                        \
        if (a_ != e_) {                                                                                       \
            char buf_[160];                                                                                   \
            snprintf(buf_, sizeof(buf_), "%s: got %llu expected %llu", #actual, (unsigned long long)a_,        \
                     (unsigned long long)e_);                                                                 \
            fail(__FILE__, __LINE__, buf_);                                                                   \
        }                                                                                                     \
    } while (0)

using gxfp5130::DecodedImage;
using gxfp5130::SigfmGalleryEntry;
using gxfp5130::SigfmImageInfo;
using gxfp5130::SigfmKeypoint;
using gxfp5130::SigfmMatchResult;
using gxfp5130::SigfmMatcher;
using gxfp5130::SigfmQualityReport;
using gxfp5130::SigfmTemplateData;

uint32_t crc32Ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));
    }
    return ~crc;
}

void writeLe32(uint8_t *p, uint32_t value) {
    p[0] = static_cast<uint8_t>(value & 0xFFU);
    p[1] = static_cast<uint8_t>((value >> 8) & 0xFFU);
    p[2] = static_cast<uint8_t>((value >> 16) & 0xFFU);
    p[3] = static_cast<uint8_t>((value >> 24) & 0xFFU);
}

void refreshCrc(std::vector<uint8_t> &bytes) {
    if (bytes.size() < 4U)
        return;
    writeLe32(bytes.data() + bytes.size() - 4U, crc32Ieee(bytes.data(), bytes.size() - 4U));
}

// Deterministic synthetic "fingerprint": concentric ridge wave modulated by
// smooth phase terms plus seeded Gaussian blobs and low-level noise.
DecodedImage makeBlobImage(int w,
                           int h,
                           uint32_t seed,
                           float contrast = 1.0f,
                           float angleRad = 0.0f,
                           int shiftX = 0,
                           int shiftY = 0) {
    DecodedImage img;
    img.rows = h;
    img.cols = w;
    img.pixels.resize(static_cast<size_t>(w) * static_cast<size_t>(h));
    uint32_t state = seed * 747796405U + 2891336453U;
    auto next = [&state]() -> uint32_t {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        return state;
    };
    constexpr int kBlobs = 45;
    float bx[kBlobs];
    float by[kBlobs];
    float br[kBlobs];
    float ba[kBlobs];
    for (int k = 0; k < kBlobs; k++) {
        bx[k] = static_cast<float>(next() % static_cast<uint32_t>(w));
        by[k] = static_cast<float>(next() % static_cast<uint32_t>(h));
        br[k] = 1.2f + static_cast<float>(next() % 50U) / 10.0f;
        ba[k] = (next() & 1U) ? 1.0f : -1.0f;
    }
    const float ca = std::cos(angleRad);
    const float sa = std::sin(angleRad);
    const float cx = (static_cast<float>(w) - 1.0f) * 0.5f;
    const float cy = (static_cast<float>(h) - 1.0f) * 0.5f;
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            const float px = static_cast<float>(x) - cx - static_cast<float>(shiftX);
            const float py = static_cast<float>(y) - cy - static_cast<float>(shiftY);
            const float qx = ca * px + sa * py + cx;
            const float qy = -sa * px + ca * py + cy;
            float val = 0.0f;
            for (int k = 0; k < kBlobs; k++) {
                const float dx = qx - bx[k];
                const float dy = qy - by[k];
                val += ba[k] * std::exp(-(dx * dx + dy * dy) / (2.0f * br[k] * br[k]));
            }
            // Ridge structure keeps the signal fingerprint-like without
            // destroying the seeded blob geometry.
            const float ridges = 0.25f * std::sin(qx * 0.45f + std::sin(qy * 0.31f));
            const float noise = (static_cast<int>(next() & 255U) - 128) / 1000.0f;
            float v = 2048.0f + (val + ridges + noise) * 900.0f * contrast;
            if (v < 0.0f)
                v = 0.0f;
            if (v > 4095.0f)
                v = 4095.0f;
            img.pixels[static_cast<size_t>(y) * static_cast<size_t>(w) + static_cast<size_t>(x)] =
                static_cast<uint16_t>(v);
        }
    }
    return img;
}

SigfmImageInfo syntheticInfo(const std::vector<std::pair<float, float>> &points, float ratio = 0.0f) {
    const size_t n = points.size();
    SigfmImageInfo info;
    info.width = 160;
    info.height = 120;
    info.keypoints.resize(n);
    const float offset =
        ratio == 0.0f ? 0.0f : std::sqrt(2.0f * ratio * ratio / (1.0f - ratio * ratio));
    for (size_t i = 0; i < n; i++) {
        SigfmKeypoint &kp = info.keypoints[i];
        kp.x = points[i].first;
        kp.y = points[i].second;
        kp.scale = 1.0f;
        kp.angle = 0.0f;
        kp.descriptor.fill(0);
        kp.descriptor[i] = 60;
        if (offset > 0.0f)
            kp.descriptor[n + i] = static_cast<uint8_t>(std::lround(offset * 60.0f));
    }
    return info;
}

void testSyntheticGeometryScores() {
    SigfmMatcher matcher;

    const std::vector<std::pair<float, float>> scanline = {
        {0.0f, 10.0f}, {10.0f, 10.0f}, {20.0f, 10.0f},
        {30.0f, 10.0f}, {40.0f, 10.0f}, {50.0f, 10.0f}};
    const std::vector<std::pair<float, float>> scanlineShifted = {
        {3.0f, 17.0f}, {13.0f, 17.0f}, {23.0f, 17.0f},
        {33.0f, 17.0f}, {43.0f, 17.0f}, {53.0f, 17.0f}};
    const SigfmImageInfo frame = syntheticInfo(scanline);
    const SigfmImageInfo enrolled = syntheticInfo(scanlineShifted);
    EXPECT_TRUE(matcher.matchScore(frame, enrolled) >= 40U);

    const std::vector<std::pair<float, float>> rotatedFrame = {
        {0.0f, 0.0f}, {10.0f, 3.0f}, {22.0f, 8.0f},
        {35.0f, 15.0f}, {49.0f, 24.0f}, {64.0f, 35.0f}};
    const std::vector<std::pair<float, float>> rotatedEnrolled = {
        {100.0f, 20.0f}, {97.0f, 30.0f}, {92.0f, 42.0f},
        {85.0f, 55.0f}, {76.0f, 69.0f}, {65.0f, 84.0f}};
    EXPECT_TRUE(matcher.matchScore(syntheticInfo(rotatedFrame), syntheticInfo(rotatedEnrolled)) >= 40U);

    // Matches with a close runner-up pass the 0.85 ratio test; a closer
    // runner-up (0.9) is rejected.
    EXPECT_TRUE(matcher.matchScore(syntheticInfo(scanline, 0.8f), enrolled) >= 40U);
    EXPECT_EQ_U32(matcher.matchScore(syntheticInfo(scanline, 0.9f), enrolled), 0U);

    // Too few matches and too few geometric pairs score 0.
    SigfmImageInfo tiny = syntheticInfo({{0.0f, 0.0f}, {10.0f, 0.0f}, {20.0f, 0.0f}, {30.0f, 0.0f}});
    EXPECT_EQ_U32(matcher.matchScore(tiny, tiny), 0U);
}

void testExtractionAndQuality() {
    SigfmMatcher matcher;
    const DecodedImage image = makeBlobImage(176, 54, 1);

    SigfmImageInfo info;
    SigfmQualityReport quality;
    EXPECT_TRUE(matcher.extract(image, info, &quality));
    EXPECT_TRUE(quality.acceptable);
    EXPECT_TRUE(quality.rejectReason.empty());
    EXPECT_EQ_U32(info.width, 176U);
    EXPECT_EQ_U32(info.height, 54U);
    EXPECT_TRUE(info.keypoints.size() >= gxfp5130::kSigfmMinKeypoints);
    EXPECT_TRUE(quality.keypointCount == info.keypoints.size());
    EXPECT_TRUE(quality.coverageRatio > 0.4f);
    for (const SigfmKeypoint &kp : info.keypoints) {
        EXPECT_TRUE(std::isfinite(kp.x) && std::isfinite(kp.y));
        EXPECT_TRUE(kp.x >= -1.0f && kp.x <= 177.0f);
        EXPECT_TRUE(kp.y >= -1.0f && kp.y <= 55.0f);
        EXPECT_TRUE(kp.scale > 0.0f);
    }

    SigfmImageInfo blankInfo;
    SigfmQualityReport blankQuality;
    DecodedImage blank = image;
    for (uint16_t &p : blank.pixels)
        p = 2048;
    EXPECT_FALSE(matcher.extract(blank, blankInfo, &blankQuality));
    EXPECT_FALSE(blankQuality.acceptable);
    EXPECT_FALSE(blankQuality.rejectReason.empty());

    SigfmImageInfo invalidInfo;
    SigfmQualityReport invalidQuality;
    DecodedImage invalid = image;
    invalid.rows = 0;
    EXPECT_FALSE(matcher.extract(invalid, invalidInfo, &invalidQuality));
    EXPECT_FALSE(invalidQuality.acceptable);

    SigfmTemplateData tmpl;
    EXPECT_FALSE(matcher.enrollFrame(tmpl, blank, nullptr));
    EXPECT_TRUE(tmpl.samples.empty());
}

void testEnrollmentMatchingAndSerialization() {
    SigfmMatcher matcher;
    const DecodedImage image = makeBlobImage(176, 54, 1);

    SigfmTemplateData tmpl;
    for (uint32_t i = 0; i < gxfp5130::kSigfmRecommendedEnrollSamples; i++) {
        DecodedImage sample = image;
        // Slight per-sample variation mirrors repeated finger presses.
        for (size_t p = 0; p < sample.pixels.size(); p += 37) {
            int v = static_cast<int>(sample.pixels[p]) + static_cast<int>((i % 3U) * 3U) - 3;
            sample.pixels[p] = static_cast<uint16_t>(v < 0 ? 0 : (v > 4095 ? 4095 : v));
        }
        SigfmQualityReport quality;
        const bool ok = matcher.enrollFrame(tmpl, sample, &quality);
        EXPECT_TRUE(ok);
        EXPECT_TRUE(quality.acceptable);
    }
    EXPECT_EQ_U32(tmpl.enrolledSamples, gxfp5130::kSigfmRecommendedEnrollSamples);
    EXPECT_EQ_U32(tmpl.samples.size(), gxfp5130::kSigfmRecommendedEnrollSamples);
    EXPECT_TRUE(matcher.finalizeEnroll(tmpl));
    EXPECT_EQ_U32(tmpl.width, 176U);
    EXPECT_EQ_U32(tmpl.height, 54U);

    std::vector<uint8_t> bytes;
    EXPECT_TRUE(matcher.serializeTemplate(tmpl, bytes));
    EXPECT_TRUE(bytes.size() > 32U);
    // Magic "GXFM" (0x4D465847 little-endian) and version 1.
    EXPECT_EQ_U32(bytes[0], 0x47U);
    EXPECT_EQ_U32(bytes[1], 0x58U);
    EXPECT_EQ_U32(bytes[2], 0x46U);
    EXPECT_EQ_U32(bytes[3], 0x4DU);
    EXPECT_EQ_U32(bytes[4], 1U);
    std::vector<uint8_t> bytesAgain;
    EXPECT_TRUE(matcher.serializeTemplate(tmpl, bytesAgain));
    EXPECT_TRUE(bytes == bytesAgain);

    SigfmTemplateData restored;
    EXPECT_TRUE(matcher.deserializeTemplate(bytes.data(), bytes.size(), restored));
    EXPECT_EQ_U32(restored.width, tmpl.width);
    EXPECT_EQ_U32(restored.height, tmpl.height);
    EXPECT_EQ_U32(restored.enrolledSamples, tmpl.enrolledSamples);
    EXPECT_EQ_U32(restored.samples.size(), tmpl.samples.size());
    EXPECT_EQ_U32(restored.samples[0].keypoints.size(), tmpl.samples[0].keypoints.size());
    EXPECT_TRUE(restored.samples[0].keypoints[0].descriptor == tmpl.samples[0].keypoints[0].descriptor);
    EXPECT_TRUE(restored.samples[3].keypoints[4].descriptor == tmpl.samples[3].keypoints[4].descriptor);

    std::vector<SigfmGalleryEntry> gallery;
    SigfmGalleryEntry entry {};
    entry.uid = 7;
    entry.uuid[0] = 0xAB;
    entry.tmpl = &restored;
    gallery.push_back(entry);

    SigfmQualityReport matchQuality;
    SigfmMatchResult result = matcher.matchImage(image, gallery, true, &matchQuality);
    EXPECT_TRUE(result.matched);
    EXPECT_EQ_U32(result.matchedGalleryIndex, 0U);
    EXPECT_TRUE(result.score >= gxfp5130::kSigfmDefaultThreshold);
    EXPECT_TRUE(result.keypointCount >= gxfp5130::kSigfmMinKeypoints);
    EXPECT_TRUE(result.templateUpdated);
    EXPECT_TRUE(matchQuality.acceptable);
    EXPECT_EQ_U32(restored.enrolledSamples, gxfp5130::kSigfmRecommendedEnrollSamples);
    EXPECT_EQ_U32(restored.samples.size(), gxfp5130::kSigfmRecommendedEnrollSamples + 1U);

    // Repeated adaptation rotates adapted slots and never exceeds the cap.
    for (uint32_t i = 0; i < 16U; i++) {
        SigfmMatchResult adaptive = matcher.matchImage(image, gallery, true, nullptr);
        EXPECT_TRUE(adaptive.matched);
        EXPECT_TRUE(adaptive.templateUpdated);
    }
    EXPECT_EQ_U32(restored.enrolledSamples, gxfp5130::kSigfmRecommendedEnrollSamples);
    EXPECT_EQ_U32(restored.samples.size(),
                  gxfp5130::kSigfmRecommendedEnrollSamples + gxfp5130::kSigfmAdaptMaxSamples);

    std::vector<uint8_t> adaptedBytes;
    EXPECT_TRUE(matcher.serializeTemplate(restored, adaptedBytes));
    SigfmTemplateData adaptedRestored;
    EXPECT_TRUE(matcher.deserializeTemplate(adaptedBytes.data(), adaptedBytes.size(), adaptedRestored));
    EXPECT_EQ_U32(adaptedRestored.enrolledSamples, restored.enrolledSamples);
    EXPECT_EQ_U32(adaptedRestored.samples.size(), restored.samples.size());

    // Without adaptive update the template is left untouched.
    SigfmTemplateData fixed = tmpl;
    std::vector<SigfmGalleryEntry> fixedGallery;
    SigfmGalleryEntry fixedEntry {};
    fixedEntry.uid = 9;
    fixedEntry.tmpl = &fixed;
    fixedGallery.push_back(fixedEntry);
    const SigfmMatchResult fixedResult = matcher.matchImage(image, fixedGallery, false, nullptr);
    EXPECT_TRUE(fixedResult.matched);
    EXPECT_FALSE(fixedResult.templateUpdated);
    EXPECT_EQ_U32(fixed.samples.size(), tmpl.samples.size());
}

void testVariantsAndWrongFinger() {
    SigfmMatcher matcher;
    DecodedImage enrolledImage = makeBlobImage(176, 54, 1);
    SigfmTemplateData tmpl;
    EXPECT_TRUE(matcher.enrollFrame(tmpl, enrolledImage, nullptr));
    EXPECT_TRUE(matcher.finalizeEnroll(tmpl));
    EXPECT_EQ_U32(tmpl.samples.size(), 1U);

    std::vector<SigfmGalleryEntry> gallery;
    SigfmGalleryEntry entry {};
    entry.uid = 1;
    entry.tmpl = &tmpl;
    gallery.push_back(entry);

    struct Variant {
        const char *name;
        DecodedImage image;
    };
    std::vector<Variant> variants;
    variants.push_back({"low-contrast", makeBlobImage(176, 54, 1, 0.25f)});
    variants.push_back({"shifted", makeBlobImage(176, 54, 1, 1.0f, 0.0f, 6, -4)});
    variants.push_back({"rotated-10deg", makeBlobImage(176, 54, 1, 1.0f, 0.1745f)});
    for (const Variant &variant : variants) {
        SigfmQualityReport quality;
        SigfmMatchResult result = matcher.matchImage(variant.image, gallery, false, &quality);
        if (!result.matched) {
            char buf[128];
            snprintf(buf, sizeof(buf), "%s variant rejected (score=%u, kp=%u)", variant.name, result.score,
                     result.keypointCount);
            fail(__FILE__, __LINE__, buf);
        }
        EXPECT_TRUE(quality.acceptable);
        EXPECT_TRUE(result.score >= gxfp5130::kSigfmDefaultThreshold);
        EXPECT_EQ_U32(result.matchedGalleryIndex, 0U);
    }

    // A larger synthetic canvas exercises a coarse 30-degree in-plane rotation.
    DecodedImage largeEnrolled = makeBlobImage(176, 120, 5);
    SigfmTemplateData largeTmpl;
    EXPECT_TRUE(matcher.enrollFrame(largeTmpl, largeEnrolled, nullptr));
    EXPECT_TRUE(matcher.finalizeEnroll(largeTmpl));
    std::vector<SigfmGalleryEntry> largeGallery;
    SigfmGalleryEntry largeEntry {};
    largeEntry.uid = 2;
    largeEntry.tmpl = &largeTmpl;
    largeGallery.push_back(largeEntry);
    const SigfmMatchResult rotated =
        matcher.matchImage(makeBlobImage(176, 120, 5, 1.0f, 0.5236f), largeGallery, false, nullptr);
    EXPECT_TRUE(rotated.matched);
    EXPECT_TRUE(rotated.score >= gxfp5130::kSigfmDefaultThreshold);

    // Different fingers (different seeded geometry) must be rejected at the
    // default threshold.
    for (uint32_t seed : {2U, 3U, 42U}) {
        const DecodedImage wrong = makeBlobImage(176, 54, seed);
        SigfmQualityReport wrongQuality;
        const SigfmMatchResult wrongResult = matcher.matchImage(wrong, gallery, false, &wrongQuality);
        EXPECT_TRUE(wrongQuality.acceptable);
        EXPECT_FALSE(wrongResult.matched);
        EXPECT_TRUE(wrongResult.score < gxfp5130::kSigfmDefaultThreshold);
        EXPECT_TRUE(wrongResult.matchedGalleryIndex == -1);
    }
}

void testAdaptiveRejectAndEmptyGallery() {
    SigfmMatcher matcher;
    const DecodedImage image = makeBlobImage(176, 54, 1);
    SigfmImageInfo self;
    EXPECT_TRUE(matcher.extract(image, self, nullptr));

    SigfmTemplateData emptyTmpl;
    SigfmTemplateData tmpl;
    EXPECT_TRUE(matcher.enrollFrame(tmpl, image, nullptr));
    EXPECT_TRUE(matcher.finalizeEnroll(tmpl));

    // Direct adaptTemplate rejects a probe with insufficient enrolled support.
    SigfmImageInfo other;
    EXPECT_TRUE(matcher.extract(makeBlobImage(176, 54, 2), other, nullptr));
    bool updated = true;
    EXPECT_FALSE(matcher.adaptTemplate(tmpl, other, gxfp5130::kSigfmDefaultThreshold,
                                       gxfp5130::kSigfmAdaptMinSupport, gxfp5130::kSigfmAdaptMaxSamples,
                                       &updated));
    EXPECT_FALSE(updated);
    EXPECT_EQ_U32(tmpl.samples.size(), 1U);

    // Direct adaptTemplate accepts a matching probe.
    updated = false;
    EXPECT_TRUE(matcher.adaptTemplate(tmpl, self, gxfp5130::kSigfmDefaultThreshold,
                                      gxfp5130::kSigfmAdaptMinSupport, gxfp5130::kSigfmAdaptMaxSamples,
                                      &updated));
    EXPECT_TRUE(updated);
    EXPECT_EQ_U32(tmpl.samples.size(), 2U);

    // Empty gallery and empty template are handled without a match.
    const std::vector<SigfmGalleryEntry> emptyGallery;
    SigfmMatchResult result = matcher.matchImage(image, emptyGallery, false, nullptr);
    EXPECT_FALSE(result.matched);
    EXPECT_EQ_U32(result.score, 0U);

    std::vector<SigfmGalleryEntry> gallery;
    SigfmGalleryEntry entry {};
    entry.uid = 3;
    entry.tmpl = &emptyTmpl;
    gallery.push_back(entry);
    result = matcher.matchImage(image, gallery, false, nullptr);
    EXPECT_FALSE(result.matched);

    std::vector<uint8_t> bytes;
    EXPECT_FALSE(matcher.serializeTemplate(emptyTmpl, bytes));
    EXPECT_TRUE(bytes.empty());

    // Threshold override rejects an otherwise matching probe.
    SigfmTemplateData strong;
    EXPECT_TRUE(matcher.enrollFrame(strong, image, nullptr));
    EXPECT_TRUE(matcher.finalizeEnroll(strong));
    std::vector<SigfmGalleryEntry> strongGallery;
    SigfmGalleryEntry strongEntry {};
    strongEntry.uid = 4;
    strongEntry.tmpl = &strong;
    strongGallery.push_back(strongEntry);
    result = matcher.matchImage(image, strongGallery, false, nullptr, 100000000U);
    EXPECT_FALSE(result.matched);
}

void testTemplateValidation() {
    SigfmMatcher matcher;
    const DecodedImage image = makeBlobImage(176, 54, 1);

    SigfmTemplateData invalidTmpl;
    invalidTmpl.width = 0;
    invalidTmpl.height = 54;
    invalidTmpl.enrolledSamples = 1;
    SigfmImageInfo info;
    EXPECT_TRUE(matcher.extract(image, info, nullptr));
    invalidTmpl.samples.push_back(info);
    std::vector<uint8_t> bytes;
    EXPECT_FALSE(matcher.serializeTemplate(invalidTmpl, bytes));

    SigfmTemplateData tmpl;
    EXPECT_TRUE(matcher.enrollFrame(tmpl, image, nullptr));
    EXPECT_TRUE(matcher.finalizeEnroll(tmpl));
    EXPECT_TRUE(matcher.serializeTemplate(tmpl, bytes));
    const size_t goodSize = bytes.size();

    SigfmTemplateData out;

    // Corruption anywhere in the body or CRC must fail validation.
    std::vector<uint8_t> corrupt = bytes;
    corrupt[goodSize - 1U] ^= 0x5AU;
    EXPECT_FALSE(matcher.deserializeTemplate(corrupt.data(), corrupt.size(), out));
    corrupt = bytes;
    corrupt[12] ^= 0x01U;
    EXPECT_FALSE(matcher.deserializeTemplate(corrupt.data(), corrupt.size(), out));

    // Truncation, appended trailing bytes, empty and null buffers fail.
    EXPECT_FALSE(matcher.deserializeTemplate(bytes.data(), goodSize - 1U, out));
    EXPECT_FALSE(matcher.deserializeTemplate(bytes.data(), 0U, out));
    EXPECT_FALSE(matcher.deserializeTemplate(nullptr, goodSize, out));
    std::vector<uint8_t> trailing = bytes;
    trailing.push_back(0x00);
    EXPECT_FALSE(matcher.deserializeTemplate(trailing.data(), trailing.size(), out));

    // Header field validation with a valid CRC.
    std::vector<uint8_t> badMagic = bytes;
    badMagic[0] = 'X';
    refreshCrc(badMagic);
    EXPECT_FALSE(matcher.deserializeTemplate(badMagic.data(), badMagic.size(), out));

    std::vector<uint8_t> badVersion = bytes;
    writeLe32(badVersion.data() + 4, 2U);
    refreshCrc(badVersion);
    EXPECT_FALSE(matcher.deserializeTemplate(badVersion.data(), badVersion.size(), out));

    std::vector<uint8_t> noSamples = bytes;
    writeLe32(noSamples.data() + 20, 0U);
    refreshCrc(noSamples);
    EXPECT_FALSE(matcher.deserializeTemplate(noSamples.data(), noSamples.size(), out));

    std::vector<uint8_t> tooManyEnrolled = bytes;
    writeLe32(tooManyEnrolled.data() + 16, 2U);
    refreshCrc(tooManyEnrolled);
    EXPECT_FALSE(matcher.deserializeTemplate(tooManyEnrolled.data(), tooManyEnrolled.size(), out));

    std::vector<uint8_t> zeroKeypoints = bytes;
    writeLe32(zeroKeypoints.data() + 24, 0U);
    refreshCrc(zeroKeypoints);
    EXPECT_FALSE(matcher.deserializeTemplate(zeroKeypoints.data(), zeroKeypoints.size(), out));

    std::vector<uint8_t> hugeKeypoints = bytes;
    writeLe32(hugeKeypoints.data() + 24, gxfp5130::kSigfmMaxKeypointsPerSample + 1U);
    refreshCrc(hugeKeypoints);
    EXPECT_FALSE(matcher.deserializeTemplate(hugeKeypoints.data(), hugeKeypoints.size(), out));

    // Invalid keypoint fields (scale 0 and non-finite x) fail even with a valid CRC.
    std::vector<uint8_t> zeroScale = bytes;
    writeLe32(zeroScale.data() + 28 + 8, 0U); // keypoint 0 scale offset
    refreshCrc(zeroScale);
    EXPECT_FALSE(matcher.deserializeTemplate(zeroScale.data(), zeroScale.size(), out));

    std::vector<uint8_t> nanX = bytes;
    writeLe32(nanX.data() + 28, 0x7FC00000U);
    refreshCrc(nanX);
    EXPECT_FALSE(matcher.deserializeTemplate(nanX.data(), nanX.size(), out));

    // A valid blob still parses after all the mutations above.
    EXPECT_TRUE(matcher.deserializeTemplate(bytes.data(), bytes.size(), out));
    EXPECT_EQ_U32(out.samples.size(), 1U);

    // Export rejects templates exceeding per-sample or total limits.
    SigfmTemplateData hugeTmpl = tmpl;
    SigfmImageInfo hugeInfo = info;
    while (hugeInfo.keypoints.size() <= gxfp5130::kSigfmMaxKeypointsPerSample)
        hugeInfo.keypoints.push_back(info.keypoints[0]);
    hugeTmpl.samples[0] = hugeInfo;
    EXPECT_FALSE(matcher.serializeTemplate(hugeTmpl, bytes));

    SigfmTemplateData tooMany = tmpl;
    while (tooMany.samples.size() <= gxfp5130::kSigfmMaxTemplateSamples)
        tooMany.samples.push_back(info);
    EXPECT_FALSE(matcher.serializeTemplate(tooMany, bytes));
}

} // namespace

int main() {
    testSyntheticGeometryScores();
    testExtractionAndQuality();
    testEnrollmentMatchingAndSerialization();
    testVariantsAndWrongFinger();
    testAdaptiveRejectAndEmptyGallery();
    testTemplateValidation();

    if (gFailures != 0) {
        fprintf(stderr, "gxfp5130 matcher tests: %d failure(s)\n", gFailures);
        return 1;
    }
    printf("gxfp5130 matcher tests: all passed\n");
    return 0;
}
