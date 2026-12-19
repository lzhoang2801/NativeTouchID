//
// gxfp5130_image.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "gxfp5130_image.hpp"

#include <array>
#include <errno.h>
#include <string.h>

#include "gxfp5130_proto.hpp"

namespace gxfp5130 {

namespace {

bool failWith(std::string *errorOut, const char *message) {
    if (errorOut)
        *errorOut = message;
    return false;
}

uint16_t readLe16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

const std::array<uint32_t, 256> &crc32Mpeg2Table() {
    static const std::array<uint32_t, 256> kTable = [] {
        std::array<uint32_t, 256> table {};
        for (uint32_t i = 0; i < 0x100U; i++) {
            uint32_t localC = i << 24;
            uint32_t localCrc = 0;
            for (uint32_t bit = 0; bit < 8; bit++) {
                if (((localC ^ localCrc) & 0x80000000U) == 0)
                    localCrc <<= 1;
                else
                    localCrc = (localCrc << 1) ^ 0x04C11DB7U;
                localC <<= 1;
            }
            table[i] = localCrc;
        }
        return table;
    }();
    return kTable;
}

void unpackSample4(uint8_t b0,
                   uint8_t b1,
                   uint8_t b2,
                   uint8_t b3,
                   uint8_t b4,
                   uint8_t b5,
                   uint16_t &s0,
                   uint16_t &s1,
                   uint16_t &s2,
                   uint16_t &s3) {
    s0 = static_cast<uint16_t>(((b0 & 0x0FU) << 8) | b1);
    s1 = static_cast<uint16_t>((b3 << 4) | (b0 >> 4));
    s2 = static_cast<uint16_t>(((b5 & 0x0FU) << 8) | b2);
    s3 = static_cast<uint16_t>((b4 << 4) | (b5 >> 4));
}

bool decodeMilan(const uint8_t *payload,
                 size_t payloadLength,
                 int rows,
                 int cols,
                 DecodedImage &out,
                 std::string *errorOut) {
    if (!payload || rows <= 0 || cols <= 0)
        return failWith(errorOut, "invalid Milan image arguments");

    const int stride = ((rows + 2) * 3) / 2;
    const int takePerBlock = (rows * 3) / 2 + 1;
    const size_t need = static_cast<size_t>(stride) * static_cast<size_t>(cols);
    if (payloadLength < need)
        return failWith(errorOut, "Milan image payload too short");

    const size_t puLen = static_cast<size_t>(takePerBlock) * static_cast<size_t>(cols);
    std::vector<uint8_t> pu(puLen);
    for (int c = 0; c < cols; c++) {
        const size_t srcOff = static_cast<size_t>(c) * static_cast<size_t>(stride);
        const size_t dstOff = static_cast<size_t>(c) * static_cast<size_t>(takePerBlock);
        if (srcOff + static_cast<size_t>(takePerBlock) > payloadLength ||
            dstOff + static_cast<size_t>(takePerBlock) > pu.size())
            return failWith(errorOut, "Milan image stride mismatch");
        memcpy(pu.data() + dstOff, payload + srcOff, static_cast<size_t>(takePerBlock));
    }

    const int total = rows * cols;
    std::vector<uint16_t> colMajor(static_cast<size_t>(total), 0);
    int outIdx = 0;
    size_t inIdx = 0;
    while (inIdx < pu.size() && outIdx < total) {
        if (outIdx % rows == rows - 2) {
            if (inIdx + 4 > pu.size() || outIdx + 1 >= total)
                return failWith(errorOut, "Milan image sample overrun");
            const uint8_t b0 = pu[inIdx];
            const uint8_t b1 = pu[inIdx + 1];
            const uint8_t b3 = pu[inIdx + 3];
            colMajor[static_cast<size_t>(outIdx)] = static_cast<uint16_t>(((b0 & 0x0FU) << 8) | b1);
            colMajor[static_cast<size_t>(outIdx + 1)] = static_cast<uint16_t>((b3 << 4) | (b0 >> 4));
            outIdx += 2;
            inIdx += 4;
        } else {
            if (inIdx + 6 > pu.size() || outIdx + 3 >= total)
                return failWith(errorOut, "Milan image sample overrun");
            uint16_t s0 = 0, s1 = 0, s2 = 0, s3 = 0;
            unpackSample4(pu[inIdx],
                          pu[inIdx + 1],
                          pu[inIdx + 2],
                          pu[inIdx + 3],
                          pu[inIdx + 4],
                          pu[inIdx + 5],
                          s0,
                          s1,
                          s2,
                          s3);
            colMajor[static_cast<size_t>(outIdx)] = s0;
            colMajor[static_cast<size_t>(outIdx + 1)] = s1;
            colMajor[static_cast<size_t>(outIdx + 2)] = s2;
            colMajor[static_cast<size_t>(outIdx + 3)] = s3;
            outIdx += 4;
            inIdx += 6;
        }
    }
    if (outIdx != total)
        return failWith(errorOut, "Milan image unpack incomplete");

    DecodedImage result;
    result.rows = rows;
    result.cols = cols;
    result.pixels.resize(static_cast<size_t>(total));
    for (int r = 0; r < rows; r++) {
        for (int c = 0; c < cols; c++)
            result.pixels[static_cast<size_t>(r * cols + c)] =
                colMajor[static_cast<size_t>(c * rows + r)];
    }
    out = std::move(result);
    return true;
}

bool decodeChicago(const uint8_t *payload,
                   size_t payloadLength,
                   int rows,
                   int cols,
                   bool isU16Le,
                   DecodedImage &out,
                   std::string *errorOut) {
    if (!payload || rows <= 0 || cols <= 0)
        return failWith(errorOut, "invalid Chicago image arguments");

    const int total = rows * cols;
    const size_t totalPixels = static_cast<size_t>(total);

    if (isU16Le) {
        const size_t need = totalPixels * 2U;
        if (payloadLength < need)
            return failWith(errorOut, "Chicago U16LE image payload too short");
        DecodedImage result;
        result.rows = rows;
        result.cols = cols;
        result.pixels.resize(totalPixels);
        for (size_t i = 0; i < totalPixels; i++)
            result.pixels[i] = readLe16(payload + i * 2U);
        out = std::move(result);
        return true;
    }

    if (payloadLength < 6)
        return failWith(errorOut, "Chicago image payload too short");

    std::vector<uint16_t> pixels(totalPixels, 0);
    size_t outIdx = 0;
    size_t inOff = 0;
    const bool transpose = (payloadLength != 0x960U);
    for (; inOff + 6 <= payloadLength; inOff += 6) {
        uint16_t s0 = 0, s1 = 0, s2 = 0, s3 = 0;
        unpackSample4(payload[inOff],
                      payload[inOff + 1],
                      payload[inOff + 2],
                      payload[inOff + 3],
                      payload[inOff + 4],
                      payload[inOff + 5],
                      s0,
                      s1,
                      s2,
                      s3);
        const uint16_t samples[4] {s0, s1, s2, s3};
        for (size_t off = 0; off < 4; off++) {
            const size_t i = outIdx + off;
            if (transpose) {
                const size_t dst = (i % static_cast<size_t>(rows)) * static_cast<size_t>(cols) +
                                   (i / static_cast<size_t>(rows));
                if (dst < totalPixels)
                    pixels[dst] = samples[off];
            } else if (i < totalPixels) {
                pixels[i] = samples[off];
            }
        }
        outIdx += 4;
    }
    if (outIdx != totalPixels)
        return failWith(errorOut, "Chicago image unpack incomplete");

    DecodedImage result;
    result.rows = rows;
    result.cols = cols;
    result.pixels = std::move(pixels);
    out = std::move(result);
    return true;
}

} // namespace

uint32_t crc32Mpeg2(const uint8_t *data, size_t length) {
    if (!data && length != 0)
        return 0;
    const auto &table = crc32Mpeg2Table();
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < length; i++) {
        const uint8_t b = data[i];
        crc = table[((crc >> 24) ^ static_cast<uint32_t>(b)) & 0xFFU] ^ (crc << 8);
    }
    return crc;
}

bool verifyImageCrc32(const uint8_t *body, size_t length) {
    if (!body || length < kImageCrcLen)
        return false;
    const uint32_t crc = crc32Mpeg2(body, length - kImageCrcLen);
    const uint32_t expected = (static_cast<uint32_t>(body[length - 2]) << 24) |
                              (static_cast<uint32_t>(body[length - 1]) << 16) |
                              (static_cast<uint32_t>(body[length - 4]) << 8) |
                              static_cast<uint32_t>(body[length - 3]);
    return crc == expected;
}

void PlainImageSink::reset() {
    haveImage_ = false;
    memset(header_, 0, sizeof(header_));
    body_.clear();
}

bool PlainImageSink::appendChunk(const uint8_t *chunk, size_t length) {
    if (haveImage_ || !chunk || length < kImageHeaderLen)
        return false;
    const uint8_t *body = chunk + kImageHeaderLen;
    const size_t bodyLen = length - kImageHeaderLen;
    if (!verifyImageCrc32(body, bodyLen))
        return false;
    memcpy(header_, chunk, sizeof(header_));
    body_.assign(body, body + bodyLen);
    haveImage_ = true;
    return true;
}

void PlainImageSink::scanPlaintext(const uint8_t *buf, size_t length) {
    if (!buf || length < 8 || haveImage_)
        return;

    for (size_t off = 0; off + 4 <= length;) {
        GoodixFrameView frame {};
        if (!parseGoodixFrame(buf + off, length - off, frame)) {
            off++;
            continue;
        }
        const size_t total = static_cast<size_t>(frame.payloadLength) + kGoodixHeaderLen + kGoodixTrailerLen;
        const uint8_t cmdNibble = static_cast<uint8_t>((frame.cmd >> 4) & 0x0FU);
        if (cmdNibble == 2U && frame.payloadLength >= kImageHeaderLen && frame.payload &&
            frame.payload[0] != 0xAAU) {
            (void)appendChunk(frame.payload, frame.payloadLength);
            if (haveImage_)
                return;
        }
        if (total > 0 && off + total <= length)
            off += total;
        else
            off++;
    }
}

bool PlainImageSink::extract(PlainImage &out) {
    out = PlainImage {};
    if (!haveImage_)
        return false;
    out.found = true;
    memcpy(out.header, header_, sizeof(out.header));
    out.body = std::move(body_);
    body_.clear();
    haveImage_ = false;
    memset(header_, 0, sizeof(header_));
    return true;
}

bool autoDetectImage(const uint8_t *buf, size_t length, ImageAutoDetectResult &out, std::string *errorOut) {
    out = ImageAutoDetectResult {};
    if (!buf)
        return failWith(errorOut, "null image buffer");

    struct ModeInfo {
        ImageDecodeMode mode;
        size_t packedLen;
        int rows;
        int cols;
    };
    static const ModeInfo kModes[] = {
        {ImageDecodeMode::MilanRaw, 0x39C0U, 0x36, 0xB0},
        {ImageDecodeMode::MilanNav, 0x0540U, 0x36, 0x10},
        {ImageDecodeMode::ChicagoRaw, 0x1E00U, 0x40, 0x50},
        {ImageDecodeMode::ChicagoNav, 0x0960U, 0x40, 0x19},
        {ImageDecodeMode::ChicagoRawU16Le, 0x2800U, 0x40, 0x50},
        {ImageDecodeMode::ChicagoNavU16Le, 0x0C80U, 0x40, 0x19},
    };

    for (const ModeInfo &info : kModes) {
        const size_t pl = info.packedLen;
        if (length == pl) {
            out = ImageAutoDetectResult {info.mode, buf, pl};
            return true;
        }
        if (length == pl + kImageCrcLen) {
            out = ImageAutoDetectResult {info.mode, buf, pl};
            return true;
        }
        if (length == kImageHeaderLen + pl) {
            out = ImageAutoDetectResult {info.mode, buf + kImageHeaderLen, pl};
            return true;
        }
        if (length == kImageHeaderLen + pl + kImageCrcLen) {
            out = ImageAutoDetectResult {info.mode, buf + kImageHeaderLen, pl};
            return true;
        }
    }
    return failWith(errorOut, "unsupported image length/mode");
}

bool decodeImage(const uint8_t *buf,
                 size_t length,
                 ImageDecodeMode mode,
                 DecodedImage &out,
                 std::string *errorOut) {
    out.clear();
    if (!buf)
        return failWith(errorOut, "null image buffer");

    if (mode == ImageDecodeMode::Auto) {
        ImageAutoDetectResult detected;
        if (!autoDetectImage(buf, length, detected, errorOut))
            return false;
        return decodeImage(detected.payload, detected.payloadLength, detected.mode, out, errorOut);
    }

    switch (mode) {
    case ImageDecodeMode::MilanRaw:
        return decodeMilan(buf, length, 0x36, 0xB0, out, errorOut);
    case ImageDecodeMode::MilanNav:
        return decodeMilan(buf, length, 0x36, 0x10, out, errorOut);
    case ImageDecodeMode::ChicagoRaw:
        return decodeChicago(buf, length, 0x40, 0x50, false, out, errorOut);
    case ImageDecodeMode::ChicagoNav:
        return decodeChicago(buf, length, 0x40, 0x19, false, out, errorOut);
    case ImageDecodeMode::ChicagoRawU16Le:
        return decodeChicago(buf, length, 0x40, 0x50, true, out, errorOut);
    case ImageDecodeMode::ChicagoNavU16Le:
        return decodeChicago(buf, length, 0x40, 0x19, true, out, errorOut);
    default:
        return failWith(errorOut, "unknown image decode mode");
    }
}

bool correctFpn(DecodedImage &image, const ImageDarkFrame *dark, std::string *errorOut) {
    if (!image.valid())
        return failWith(errorOut, "invalid image for FPN correction");

    const int rows = image.rows;
    const int cols = image.cols;
    const size_t total = image.pixels.size();

    if (dark) {
        if (!dark->valid() || dark->rows != rows || dark->cols != cols || dark->pixels.size() != total)
            return failWith(errorOut, "dark frame dimensions do not match image");
        for (size_t i = 0; i < total; i++) {
            const int32_t diff = static_cast<int32_t>(image.pixels[i]) - static_cast<int32_t>(dark->pixels[i]);
            image.pixels[i] = static_cast<uint16_t>(diff >= 0 ? diff : -diff);
        }
    }

    uint16_t gmin = 4095;
    uint16_t gmax = 0;
    for (int y = 1; y < rows - 1; y++) {
        for (int x = 1; x < cols - 1; x++) {
            const uint16_t v = image.pixels[static_cast<size_t>(y * cols + x)];
            if (v < gmin)
                gmin = v;
            if (v > gmax)
                gmax = v;
        }
    }

    if (gmax > gmin) {
        const double scale = 4095.0 / static_cast<double>(gmax - gmin);
        for (int y = 0; y < rows; y++) {
            for (int x = 0; x < cols; x++) {
                double v = (static_cast<double>(image.pixels[static_cast<size_t>(y * cols + x)]) -
                            static_cast<double>(gmin)) *
                           scale;
                if (v < 0.0)
                    v = 0.0;
                if (v > 4095.0)
                    v = 4095.0;
                image.pixels[static_cast<size_t>(y * cols + x)] = static_cast<uint16_t>(v + 0.5);
            }
        }
    }
    return true;
}

} // namespace gxfp5130
