//
// gxfp5130_milanl.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "gxfp5130_milanl.hpp"

#include <errno.h>
#include <string.h>

namespace gxfp5130 {

namespace {

constexpr size_t kOtpIdxTcode = 0x16U;
constexpr size_t kOtpIdxTcodeNeg = 0x17U;
constexpr size_t kOtpIdxDac = 0x1FU;
constexpr uint16_t kDefaultTcode = 0x80U;
constexpr uint16_t kDefaultFdtDelta = 0x15U;
constexpr size_t kCfgChecksumWords = 0x6FU;
constexpr size_t kCfgChecksumOff = 0xDEU;

// Byte-identical copy of the public reference config template (provenance and
// licensing caveats are recorded in docs/GXFP5130_PORT.md section 6/7).
const uint8_t kMilanlCfgTemplate[kMilanlCfgLen] = {
    0x30, 0x11, 0x64, 0x75, 0x00, 0x75, 0x2c, 0xa1, 0x1c, 0xbd, 0x18, 0xd5, 0x00, 0xd5, 0x00, 0xd5,
    0x00, 0xba, 0x00, 0x00, 0x80, 0xca, 0x00, 0x06, 0x00, 0x84, 0x00, 0xbe, 0xb2, 0x86, 0x00, 0xc5,
    0xb9, 0x88, 0x00, 0xb5, 0xad, 0x8a, 0x00, 0x9d, 0x95, 0x8c, 0x00, 0x00, 0xbe, 0x8e, 0x00, 0x00,
    0xc5, 0x90, 0x00, 0x00, 0xb5, 0x92, 0x00, 0x00, 0x9d, 0x94, 0x00, 0x00, 0xaf, 0x96, 0x00, 0x00,
    0xbf, 0x98, 0x00, 0x00, 0xb6, 0x9a, 0x00, 0x00, 0xa7, 0xd2, 0x00, 0x00, 0x00, 0xd4, 0x00, 0x00,
    0x00, 0xd6, 0x00, 0x00, 0x00, 0xd8, 0x00, 0x00, 0x00, 0x12, 0x00, 0x03, 0x04, 0xd0, 0x00, 0x00,
    0x00, 0x70, 0x00, 0x00, 0x00, 0x72, 0x00, 0x78, 0x56, 0x74, 0x00, 0x34, 0x12, 0x20, 0x00, 0x10,
    0x40, 0x20, 0x02, 0x08, 0x10, 0x2a, 0x01, 0x82, 0x03, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x14,
    0x00, 0x80, 0x00, 0x01, 0x04, 0x5c, 0x00, 0x00, 0x01, 0x56, 0x00, 0x0c, 0x24, 0x58, 0x00, 0x05,
    0x00, 0x32, 0x00, 0x08, 0x02, 0x66, 0x00, 0x00, 0x02, 0x7c, 0x00, 0x00, 0x38, 0x82, 0x00, 0x80,
    0x15, 0x2a, 0x01, 0x08, 0x00, 0x5c, 0x00, 0x80, 0x00, 0x54, 0x00, 0x00, 0x01, 0x62, 0x00, 0x38,
    0x04, 0x64, 0x00, 0x10, 0x00, 0x66, 0x00, 0x00, 0x02, 0x7c, 0x00, 0x01, 0x38, 0x2a, 0x01, 0x08,
    0x00, 0x5c, 0x00, 0x80, 0x00, 0x52, 0x00, 0x08, 0x00, 0x54, 0x00, 0x00, 0x01, 0x66, 0x00, 0x00,
    0x02, 0x7c, 0x00, 0x01, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

bool failWith(std::string *errorOut, const std::string &message) {
    if (errorOut)
        *errorOut = message;
    return false;
}

uint16_t readLe16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

void recalcChecksum(uint8_t *cfg, size_t length) {
    if (!cfg || length < kMilanlCfgLen)
        return;
    uint16_t sum = 0xA5A5U;
    for (size_t i = 0; i < kCfgChecksumWords; i++)
        sum = static_cast<uint16_t>(sum + readLe16(cfg + i * 2U));
    sum = static_cast<uint16_t>(0U - sum);
    cfg[kCfgChecksumOff] = static_cast<uint8_t>(sum & 0xFFU);
    cfg[kCfgChecksumOff + 1U] = static_cast<uint8_t>((sum >> 8) & 0xFFU);
}

bool patchReg(uint8_t *cfg, size_t length, uint16_t reg, uint16_t val, uint8_t sectionIdx, uint8_t writeMode) {
    if (!cfg || length != kMilanlCfgLen || sectionIdx > 7U)
        return false;
    const uint8_t sectionOff = cfg[1U + static_cast<size_t>(sectionIdx) * 2U];
    const uint8_t sectionLen = cfg[2U + static_cast<size_t>(sectionIdx) * 2U];
    if (static_cast<size_t>(sectionOff) + static_cast<size_t>(sectionLen) > length)
        return false;

    for (size_t step = 0; step < sectionLen; step += 4U) {
        const size_t off = static_cast<size_t>(sectionOff) + step;
        if (off + 4U > length)
            return false;
        if (readLe16(cfg + off) != reg)
            continue;
        if (writeMode == 0U || writeMode == 1U)
            cfg[off + 2U] = static_cast<uint8_t>(val & 0xFFU);
        if (writeMode == 0U || writeMode == 2U)
            cfg[off + 3U] = static_cast<uint8_t>((val >> 8) & 0xFFU);
        recalcChecksum(cfg, length);
        return true;
    }
    return false;
}

} // namespace

bool milanlParseOtp(const uint8_t *otp, size_t length, MilanlOtpConfig &out, std::string *errorOut) {
    out = MilanlOtpConfig {};
    if (!otp || length <= kOtpIdxDac)
        return failWith(errorOut, "MilanL OTP response too short");
    if (length > 0xFFFFU)
        return failWith(errorOut, "MilanL OTP response too large");

    out.tcode = kDefaultTcode;
    out.fdtDelta = kDefaultFdtDelta;
    out.dac = static_cast<uint16_t>((static_cast<uint16_t>(otp[kOtpIdxDac]) << 4) | 0x0008U);
    out.hasDac = true;

    const uint8_t rawTcode = otp[kOtpIdxTcode];
    if (rawTcode != 0U &&
        static_cast<uint8_t>(rawTcode + otp[kOtpIdxTcodeNeg]) == 0xFFU) {
        const uint16_t tcode = static_cast<uint16_t>((static_cast<uint16_t>(rawTcode >> 4) + 1U) * 0x10U);
        if (tcode != 0U) {
            const uint32_t fdtDelta =
                (((static_cast<uint32_t>(rawTcode & 0x0FU) + 2U) * 0x6400U) / tcode) / 3U >> 4;
            out.tcode = tcode;
            out.fdtDelta = static_cast<uint16_t>(fdtDelta & 0xFFFFU);
            out.hasTcodeDelta = true;
        }
    }
    return true;
}

bool milanlBuildConfig(const MilanlOtpConfig &cfg, std::vector<uint8_t> &out, std::string *errorOut) {
    out.assign(kMilanlCfgTemplate, kMilanlCfgTemplate + kMilanlCfgLen);
    if (!cfg.hasDac) {
        out.clear();
        return failWith(errorOut, "MilanL OTP config has no DAC value");
    }
    if (!patchReg(out.data(), out.size(), 0x0220U, cfg.dac, 0, 0)) {
        out.clear();
        return failWith(errorOut, "MilanL config patch 0x0220 failed");
    }
    if (cfg.hasTcodeDelta) {
        if (!patchReg(out.data(), out.size(), 0x005CU, cfg.tcode, 4, 0) ||
            !patchReg(out.data(),
                      out.size(),
                      0x0082U,
                      static_cast<uint16_t>(cfg.fdtDelta << 8),
                      2,
                      2)) {
            out.clear();
            return failWith(errorOut, "MilanL config tcode/fdt patch failed");
        }
    }
    return true;
}

} // namespace gxfp5130
