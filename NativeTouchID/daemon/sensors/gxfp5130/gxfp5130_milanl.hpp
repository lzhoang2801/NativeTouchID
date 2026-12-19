//
// gxfp5130_milanl.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GXFP5130_MILANL_HPP
#define GXFP5130_MILANL_HPP

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace gxfp5130 {

constexpr size_t kMilanlCfgLen = 0xE0U;

struct MilanlOtpConfig {
    uint16_t tcode {0x80U};
    uint16_t fdtDelta {0x15U};
    uint16_t dac {0x0008U};
    bool hasDac {false};
    bool hasTcodeDelta {false};
};

// Pure MilanL OTP/config helpers ported from the Linux userspace reference
// (algo/sensor_cfg.c). Used only for chip ID 0x2208; 0x2504 (GXFP5130) does
// not run the OTP/0x90 bootstrap at all.
bool milanlParseOtp(const uint8_t *otp, size_t length, MilanlOtpConfig &out, std::string *errorOut = nullptr);
bool milanlBuildConfig(const MilanlOtpConfig &cfg, std::vector<uint8_t> &out, std::string *errorOut = nullptr);

} // namespace gxfp5130

#endif
