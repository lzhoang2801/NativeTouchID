//
// gxfp5130_proto.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GXFP5130_PROTO_HPP
#define GXFP5130_PROTO_HPP

#include <stddef.h>
#include <stdint.h>
#include <vector>

namespace gxfp5130 {

constexpr uint8_t kMpTypeCmd = 0x0AU;
constexpr uint8_t kMpTypeTls = 0x0BU;
constexpr uint8_t kMpTypeNotice = 0x0CU;
constexpr uint32_t kMpLenMax = 0x6C00U;

constexpr uint8_t kChecksumSeed = 0xAAU;
constexpr size_t kMpHeaderLen = 4U;
constexpr size_t kGoodixHeaderLen = 3U;
constexpr size_t kGoodixTrailerLen = 1U;

constexpr uint8_t kCmdProtocolInit = 0x01U;
constexpr uint8_t kCmdNotifyPowerState = 0x0EU;
constexpr uint8_t kCmdGetImage = 0x20U;
constexpr uint8_t kCmdFdtDown = 0x32U;
constexpr uint8_t kCmdFdtUp = 0x34U;
constexpr uint8_t kCmdFdtMode = 0x36U;
constexpr uint8_t kCmdRegRead = 0x82U;
constexpr uint8_t kCmdUploadConfigMcu = 0x90U;
constexpr uint8_t kCmdReadOtp = 0xA6U;
constexpr uint8_t kCmdFirmwareVersion = 0xA8U;
constexpr uint8_t kCmdMcuStateQuery = 0xAEU;
constexpr uint8_t kCmdMcuStateTrigger = 0xAFU;
constexpr uint8_t kCmdAck = 0xB0U;
constexpr uint8_t kCmdTlsServerInit = 0xD0U;
constexpr uint8_t kCmdSleepCleanup = 0xD2U;
constexpr uint8_t kCmdTlsUnlock = 0xD4U;
constexpr uint8_t kCmdFdtStatus = 0xDAU;

constexpr size_t kMcuStateLen = 20U;
// GXFP5130 (ChicagoHS) reports 0x2504; 0x2208 is the MilanL variant that
// additionally bootstraps via OTP/0xA6.
constexpr uint16_t kExpectedChipIdGxfp5130 = 0x2504U;
constexpr uint16_t kExpectedChipIdMilanL = 0x2208U;

struct MpFrameView {
    uint8_t flags {0};
    uint8_t type {0};
    const uint8_t *payload {nullptr};
    uint16_t payloadLength {0};
};

struct GoodixFrameView {
    uint8_t cmd {0};
    uint16_t declLen {0};
    const uint8_t *payload {nullptr};
    uint16_t payloadLength {0};
    uint8_t checksum {0};
    bool checksumOk {false};
};

uint8_t goodixChecksum(uint8_t cmd, uint16_t declLen, const uint8_t *payload, size_t payloadLength);

bool parseMpFrame(const uint8_t *frame, size_t frameLen, MpFrameView &out);
bool buildMpFrame(uint8_t type, const uint8_t *payload, size_t payloadLength, std::vector<uint8_t> &out);

bool parseGoodixFrame(const uint8_t *body, size_t bodyLen, GoodixFrameView &out);
bool buildGoodixFrame(uint8_t cmd,
                      const uint8_t *payload,
                      size_t payloadLength,
                      std::vector<uint8_t> &out);

void buildRegisterReadRequest(uint16_t reg, uint16_t length, uint8_t out[5]);
bool parseChipId(const uint8_t *regData, size_t regDataLen, uint16_t &chipIdOut);
void buildMcuStateTrigger(uint64_t realtimeSec, uint64_t realtimeNsec, uint8_t out[5]);

} // namespace gxfp5130

#endif
