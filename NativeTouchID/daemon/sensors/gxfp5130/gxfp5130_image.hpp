//
// gxfp5130_image.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GXFP5130_IMAGE_HPP
#define GXFP5130_IMAGE_HPP

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace gxfp5130 {

constexpr size_t kImageHeaderLen = 5U;
constexpr size_t kImageCrcLen = 4U;

enum class ImageDecodeMode {
    Auto = 0,
    MilanRaw,
    MilanNav,
    ChicagoRaw,
    ChicagoNav,
    ChicagoRawU16Le,
    ChicagoNavU16Le,
};

struct DecodedImage {
    int rows {0};
    int cols {0};
    std::vector<uint16_t> pixels;

    bool valid() const {
        return rows > 0 && cols > 0 &&
               pixels.size() == static_cast<size_t>(rows) * static_cast<size_t>(cols);
    }
    void clear() {
        rows = 0;
        cols = 0;
        pixels.clear();
    }
};

struct ImageDarkFrame {
    int rows {0};
    int cols {0};
    std::vector<uint16_t> pixels;

    bool valid() const {
        return rows > 0 && cols > 0 &&
               pixels.size() == static_cast<size_t>(rows) * static_cast<size_t>(cols);
    }
};

struct PlainImage {
    bool found {false};
    uint8_t header[kImageHeaderLen] {};
    std::vector<uint8_t> body; // body + 4-byte MPEG2 CRC tail
};

// Linux-compatible CRC32/MPEG-2 (poly 0x04C11DB7, initial 0xFFFFFFFF, no final xor).
uint32_t crc32Mpeg2(const uint8_t *data, size_t length);

// Verify the image-specific 4-byte tail ordering used by GXFP5130:
// expected = b[-2]<<24 | b[-1]<<16 | b[-4]<<8 | b[-3].
bool verifyImageCrc32(const uint8_t *body, size_t length);

struct ImageAutoDetectResult {
    ImageDecodeMode mode {ImageDecodeMode::Auto};
    const uint8_t *payload {nullptr};
    size_t payloadLength {0};
};

bool autoDetectImage(const uint8_t *buf, size_t length, ImageAutoDetectResult &out, std::string *errorOut = nullptr);

bool decodeImage(const uint8_t *buf,
                 size_t length,
                 ImageDecodeMode mode,
                 DecodedImage &out,
                 std::string *errorOut = nullptr);

// Dark-frame subtraction (absolute difference) followed by a global linear
// stretch to 0..4095 based on the inner pixels [1..rows-2][1..cols-2].
// dark may be nullptr to skip subtraction and only apply the stretch.
bool correctFpn(DecodedImage &image, const ImageDarkFrame *dark, std::string *errorOut = nullptr);

// Collects the first non-POV image chunk (Goodix CMD high nibble 2,
// payload_len >= 5, payload[0] != 0xAA, valid image CRC) from TLS plaintext.
class PlainImageSink {
public:
    void reset();
    bool hasImage() const { return haveImage_; }

    bool appendChunk(const uint8_t *chunk, size_t length);
    void scanPlaintext(const uint8_t *buf, size_t length);
    bool extract(PlainImage &out);

private:
    bool haveImage_ {false};
    uint8_t header_[kImageHeaderLen] {};
    std::vector<uint8_t> body_;
};

} // namespace gxfp5130

#endif
