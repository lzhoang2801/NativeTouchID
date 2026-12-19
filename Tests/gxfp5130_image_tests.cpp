//
// gxfp5130_image_tests.cpp
// NativeTouchID
//
// Synthetic image extraction, CRC32/MPEG-2, decoder and FPN tests.
//

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <string>
#include <vector>

#include "NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_image.hpp"
#include "NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_proto.hpp"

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
            char buf_[128];                                                                                   \
            snprintf(buf_, sizeof(buf_), "%s: got 0x%llx expected 0x%llx", #actual, (unsigned long long)a_,  \
                     (unsigned long long)e_);                                                                 \
            fail(__FILE__, __LINE__, buf_);                                                                   \
        }                                                                                                     \
    } while (0)

#define EXPECT_BYTES(actualVec, expectedVec)                                                                  \
    do {                                                                                                      \
        if ((actualVec) != (expectedVec))                                                                     \
            fail(__FILE__, __LINE__, std::string(#actualVec) + " != " + #expectedVec);                        \
    } while (0)

std::vector<uint8_t> withImageCrc(const std::vector<uint8_t> &bodyData) {
    std::vector<uint8_t> out = bodyData;
    const uint32_t crc = gxfp5130::crc32Mpeg2(bodyData.data(), bodyData.size());
    out.push_back(static_cast<uint8_t>((crc >> 8) & 0xFFU));  // b[-4]
    out.push_back(static_cast<uint8_t>(crc & 0xFFU));         // b[-3]
    out.push_back(static_cast<uint8_t>((crc >> 24) & 0xFFU)); // b[-2]
    out.push_back(static_cast<uint8_t>((crc >> 16) & 0xFFU)); // b[-1]
    return out;
}

std::vector<uint8_t> makeImageChunk(uint8_t hdrSeed, const std::vector<uint8_t> &bodyData) {
    std::vector<uint8_t> chunk;
    for (size_t i = 0; i < gxfp5130::kImageHeaderLen; i++)
        chunk.push_back(static_cast<uint8_t>(hdrSeed + i));
    const std::vector<uint8_t> withCrc = withImageCrc(bodyData);
    chunk.insert(chunk.end(), withCrc.begin(), withCrc.end());
    return chunk;
}

std::vector<uint8_t> makeGoodixFrame(uint8_t cmd, const std::vector<uint8_t> &payload) {
    std::vector<uint8_t> frame;
    gxfp5130::buildGoodixFrame(cmd, payload.empty() ? nullptr : payload.data(), payload.size(), frame);
    return frame;
}

void testCrc32Mpeg2() {
    const char *check = "123456789";
    EXPECT_EQ_U32(gxfp5130::crc32Mpeg2(reinterpret_cast<const uint8_t *>(check), strlen(check)), 0x0376E6E7U);
    EXPECT_EQ_U32(gxfp5130::crc32Mpeg2(nullptr, 0), 0xFFFFFFFFU);

    const std::vector<uint8_t> data {0x10, 0x20, 0x30, 0x40, 0x55};
    const std::vector<uint8_t> bodyWithCrc = withImageCrc(data);
    EXPECT_FALSE(gxfp5130::verifyImageCrc32(data.data(), data.size()));
    EXPECT_TRUE(gxfp5130::verifyImageCrc32(bodyWithCrc.data(), bodyWithCrc.size()));
    for (size_t i = 0; i < bodyWithCrc.size(); i++) {
        std::vector<uint8_t> bad = bodyWithCrc;
        if (i < data.size())
            bad[i] ^= 0x01;
        else
            bad[i] ^= 0x80;
        EXPECT_FALSE(gxfp5130::verifyImageCrc32(bad.data(), bad.size()));
    }
    EXPECT_FALSE(gxfp5130::verifyImageCrc32(nullptr, 8));
}

void testPlainImageScan() {
    const uint8_t bodyData[12] {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C};
    const std::vector<uint8_t> bodyVec(bodyData, bodyData + sizeof(bodyData));
    const std::vector<uint8_t> chunk = makeImageChunk(0x40, bodyVec);
    const std::vector<uint8_t> goodFrame = makeGoodixFrame(0x28, chunk);

    // POV image (payload[0] == 0xAA) and wrong command nibble must be ignored.
    std::vector<uint8_t> povChunk = chunk;
    povChunk[0] = 0xAA;
    const std::vector<uint8_t> povFrame = makeGoodixFrame(0x28, povChunk);
    const std::vector<uint8_t> wrongCmdFrame = makeGoodixFrame(0x38, chunk);

    // Corrupt CRC tail in another otherwise valid frame.
    std::vector<uint8_t> badCrcChunk = chunk;
    badCrcChunk.back() ^= 0x01;
    const std::vector<uint8_t> badCrcFrame = makeGoodixFrame(0x28, badCrcChunk);

    // A non-image Goodix frame before the image should be skipped as a whole.
    const std::vector<uint8_t> statusPayload {0x00, 0x02};
    const std::vector<uint8_t> statusFrame = makeGoodixFrame(0xDA, statusPayload);

    std::vector<uint8_t> plain;
    const uint8_t prefix[] {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33};
    plain.insert(plain.end(), prefix, prefix + sizeof(prefix));
    plain.insert(plain.end(), statusFrame.begin(), statusFrame.end());
    plain.insert(plain.end(), badCrcFrame.begin(), badCrcFrame.end());
    plain.insert(plain.end(), povFrame.begin(), povFrame.end());
    plain.insert(plain.end(), wrongCmdFrame.begin(), wrongCmdFrame.end());
    plain.insert(plain.end(), goodFrame.begin(), goodFrame.end());

    gxfp5130::PlainImageSink sink;
    sink.scanPlaintext(plain.data(), plain.size());
    EXPECT_TRUE(sink.hasImage());

    gxfp5130::PlainImage img;
    EXPECT_TRUE(sink.extract(img));
    EXPECT_TRUE(img.found);
    EXPECT_EQ_U32(img.header[0], 0x40);
    EXPECT_EQ_U32(img.header[4], 0x44);
    EXPECT_BYTES(img.body, withImageCrc(bodyVec));
    EXPECT_TRUE(!sink.hasImage());
    EXPECT_FALSE(sink.extract(img));
    EXPECT_TRUE(!img.found);

    // Resetting and feeding a valid chunk directly.
    sink.reset();
    EXPECT_TRUE(sink.appendChunk(chunk.data(), chunk.size()));
    EXPECT_TRUE(sink.appendChunk(chunk.data(), chunk.size()) == false);
    gxfp5130::PlainImage again;
    EXPECT_TRUE(sink.extract(again));
    EXPECT_EQ_U32(again.header[0], 0x40);
    EXPECT_TRUE(again.body == withImageCrc(bodyVec));

    // Truncated payload / too-short chunk.
    gxfp5130::PlainImageSink empty;
    empty.scanPlaintext(goodFrame.data(), 4);
    EXPECT_TRUE(!empty.hasImage());
    EXPECT_FALSE(empty.appendChunk(chunk.data(), 5));
}

void expectMilanKnownSamples(const gxfp5130::DecodedImage &img) {
    EXPECT_EQ_U32(img.rows, 54);
    EXPECT_EQ_U32(img.cols, 176);
    EXPECT_EQ_U32(img.pixels.size(), 54U * 176U);
    // First 6 bytes of column 0 encode col-major samples 0..3 (column 0, rows 0..3).
    EXPECT_EQ_U32(img.pixels[0 * 176 + 0], 0x0234);
    EXPECT_EQ_U32(img.pixels[1 * 176 + 0], 0x0781);
    EXPECT_EQ_U32(img.pixels[2 * 176 + 0], 0x0C56);
    EXPECT_EQ_U32(img.pixels[3 * 176 + 0], 0x09AB);
}

void testDecodeMilan() {
    std::vector<uint8_t> payload(0x39C0U, 0);
    const uint8_t b[6] {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC};
    memcpy(payload.data(), b, sizeof(b));
    // Second column starts at stride 84 inside payload.
    const uint8_t bCol1[6] {0x00, 0x01, 0x00, 0x02, 0x00, 0x03};
    memcpy(payload.data() + 84, bCol1, sizeof(bCol1));

    gxfp5130::DecodedImage img;
    std::string err;
    EXPECT_TRUE(gxfp5130::decodeImage(payload.data(), payload.size(), gxfp5130::ImageDecodeMode::MilanRaw, img, &err));
    expectMilanKnownSamples(img);
    // col 1 samples: s0=0x0001, s1=0x0200, s2=0x0300? compute via unpack
    // b0=0,b1=1,b2=0,b3=2,b4=0,b5=3:
    // s0=1, s1=(2<<4)|0=0x20, s2=(3<<8)|0=0x300, s3=0
    EXPECT_EQ_U32(img.pixels[0 * 176 + 1], 0x0001);
    EXPECT_EQ_U32(img.pixels[1 * 176 + 1], 0x0020);
    EXPECT_EQ_U32(img.pixels[2 * 176 + 1], 0x0300);
    EXPECT_EQ_U32(img.pixels[3 * 176 + 1], 0x0000);

    // Auto-detect with exact, +4 CRC, +5 header, +5+4 wrapper lengths.
    for (size_t prefix : {size_t(0), size_t(5)}) {
        for (size_t suffix : {size_t(0), size_t(4)}) {
            std::vector<uint8_t> wrapped(prefix + payload.size() + suffix, 0xCC);
            memcpy(wrapped.data() + prefix, payload.data(), payload.size());
            gxfp5130::ImageAutoDetectResult detected;
            EXPECT_TRUE(gxfp5130::autoDetectImage(wrapped.data(), wrapped.size(), detected, &err));
            EXPECT_TRUE(detected.mode == gxfp5130::ImageDecodeMode::MilanRaw);
            EXPECT_EQ_U32(detected.payloadLength, payload.size());
            gxfp5130::DecodedImage decoded;
            EXPECT_TRUE(gxfp5130::decodeImage(wrapped.data(), wrapped.size(), gxfp5130::ImageDecodeMode::Auto, decoded, &err));
            expectMilanKnownSamples(decoded);
        }
    }

    // Short payload and unknown length fail.
    EXPECT_FALSE(gxfp5130::decodeImage(payload.data(), payload.size() - 1, gxfp5130::ImageDecodeMode::MilanRaw, img, &err));
    EXPECT_FALSE(gxfp5130::decodeImage(payload.data(), payload.size() - 1, gxfp5130::ImageDecodeMode::Auto, img, &err));

    // MilanNav uses 54x16 and packed length 0x0540.
    std::vector<uint8_t> nav(0x0540U, 0);
    memcpy(nav.data(), b, sizeof(b));
    EXPECT_TRUE(gxfp5130::decodeImage(nav.data(), nav.size(), gxfp5130::ImageDecodeMode::MilanNav, img, &err));
    EXPECT_EQ_U32(img.rows, 54);
    EXPECT_EQ_U32(img.cols, 16);
    EXPECT_EQ_U32(img.pixels[0 * 16 + 0], 0x0234);
    EXPECT_EQ_U32(img.pixels[3 * 16 + 0], 0x09AB);
}

void testDecodeChicagoAndU16Le() {
    const uint8_t b[6] {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC};
    gxfp5130::DecodedImage img;
    std::string err;

    // ChicagoRaw 64x80, packed 0x1E00, transpose enabled (length != 0x960).
    std::vector<uint8_t> raw(0x1E00U, 0);
    memcpy(raw.data(), b, sizeof(b));
    EXPECT_TRUE(gxfp5130::decodeImage(raw.data(), raw.size(), gxfp5130::ImageDecodeMode::ChicagoRaw, img, &err));
    EXPECT_EQ_U32(img.rows, 64);
    EXPECT_EQ_U32(img.cols, 80);
    // Transposed: first samples land at row-major (row=0..3, col=0).
    EXPECT_EQ_U32(img.pixels[0 * 80 + 0], 0x0234);
    EXPECT_EQ_U32(img.pixels[1 * 80 + 0], 0x0781);
    EXPECT_EQ_U32(img.pixels[2 * 80 + 0], 0x0C56);
    EXPECT_EQ_U32(img.pixels[3 * 80 + 0], 0x09AB);

    // ChicagoNav 64x25, packed 0x0960, transpose disabled.
    std::vector<uint8_t> nav(0x0960U, 0);
    memcpy(nav.data(), b, sizeof(b));
    EXPECT_TRUE(gxfp5130::decodeImage(nav.data(), nav.size(), gxfp5130::ImageDecodeMode::ChicagoNav, img, &err));
    EXPECT_EQ_U32(img.rows, 64);
    EXPECT_EQ_U32(img.cols, 25);
    EXPECT_EQ_U32(img.pixels[0], 0x0234);
    EXPECT_EQ_U32(img.pixels[1], 0x0781);
    EXPECT_EQ_U32(img.pixels[2], 0x0C56);
    EXPECT_EQ_U32(img.pixels[3], 0x09AB);

    // U16LE variants: pixel bytes are little-endian and require exact packed length.
    std::vector<uint8_t> rawU16(0x2800U, 0);
    rawU16[0] = 0x34;
    rawU16[1] = 0x12;
    rawU16[2] = 0xBC;
    rawU16[3] = 0x0A;
    EXPECT_TRUE(gxfp5130::decodeImage(rawU16.data(), rawU16.size(), gxfp5130::ImageDecodeMode::ChicagoRawU16Le, img, &err));
    EXPECT_EQ_U32(img.rows, 64);
    EXPECT_EQ_U32(img.cols, 80);
    EXPECT_EQ_U32(img.pixels[0], 0x1234);
    EXPECT_EQ_U32(img.pixels[1], 0x0ABC);

    std::vector<uint8_t> navU16(0x0C80U, 0);
    navU16[0] = 0x01;
    navU16[1] = 0x02;
    EXPECT_TRUE(gxfp5130::decodeImage(navU16.data(), navU16.size(), gxfp5130::ImageDecodeMode::ChicagoNavU16Le, img, &err));
    EXPECT_EQ_U32(img.rows, 64);
    EXPECT_EQ_U32(img.cols, 25);
    EXPECT_EQ_U32(img.pixels[0], 0x0201);

    gxfp5130::ImageAutoDetectResult detected;
    EXPECT_TRUE(gxfp5130::autoDetectImage(rawU16.data(), rawU16.size(), detected, &err));
    EXPECT_TRUE(detected.mode == gxfp5130::ImageDecodeMode::ChicagoRawU16Le);
    EXPECT_EQ_U32(detected.payloadLength, rawU16.size());

    EXPECT_FALSE(gxfp5130::decodeImage(rawU16.data(), rawU16.size() - 2, gxfp5130::ImageDecodeMode::ChicagoRawU16Le, img, &err));
    EXPECT_FALSE(gxfp5130::decodeImage(nav.data(), 5, gxfp5130::ImageDecodeMode::ChicagoNav, img, &err));
}

void testFpnCorrection() {
    gxfp5130::DecodedImage img;
    img.rows = 5;
    img.cols = 6;
    img.pixels.assign(30, 10);
    img.pixels[0] = 0;                 // outside inner region -> clamp to 0 after stretch
    img.pixels[1] = 60;                // outside inner region -> clamp to 4095 after stretch
    img.pixels[0 * 6 + 2] = 11;        // inner min? no, row0 is outside; keep
    img.pixels[2 * 6 + 2] = 40;        // inner max
    img.pixels[1 * 6 + 1] = 11;        // inner value +1 -> 136.5 -> 137

    EXPECT_TRUE(gxfp5130::correctFpn(img, nullptr));
    EXPECT_EQ_U32(img.pixels[2 * 6 + 2], 4095);
    EXPECT_EQ_U32(img.pixels[1 * 6 + 1], 137);
    EXPECT_EQ_U32(img.pixels[1 * 6 + 2], 0);
    EXPECT_EQ_U32(img.pixels[0], 0);
    EXPECT_EQ_U32(img.pixels[1], 4095);

    // Absolute difference with dark frame.
    gxfp5130::DecodedImage img2;
    img2.rows = 3;
    img2.cols = 3;
    img2.pixels.assign(9, 100);
    img2.pixels[0] = 70;
    img2.pixels[4] = 100;
    gxfp5130::ImageDarkFrame dark;
    dark.rows = 3;
    dark.cols = 3;
    dark.pixels.assign(9, 100);
    dark.pixels[0] = 100; // abs(70-100)=30
    std::string err;
    EXPECT_TRUE(gxfp5130::correctFpn(img2, &dark, &err));
    EXPECT_EQ_U32(img2.pixels[0], 30);

    dark.cols = 4;
    EXPECT_FALSE(gxfp5130::correctFpn(img2, &dark, &err));
    gxfp5130::DecodedImage invalid;
    EXPECT_FALSE(gxfp5130::correctFpn(invalid, &dark, &err));
}

} // namespace

int main() {
    testCrc32Mpeg2();
    testPlainImageScan();
    testDecodeMilan();
    testDecodeChicagoAndU16Le();
    testFpnCorrection();

    if (gFailures != 0) {
        fprintf(stderr, "%d test assertion(s) failed\n", gFailures);
        return 1;
    }
    printf("gxfp5130 image tests: all passed\n");
    return 0;
}
