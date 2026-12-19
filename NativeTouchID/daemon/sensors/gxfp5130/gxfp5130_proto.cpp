//
// gxfp5130_proto.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "gxfp5130_proto.hpp"

#include <string.h>

namespace gxfp5130 {

namespace {

uint16_t readLe16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

bool isValidMpType(uint8_t type) {
    return type == kMpTypeCmd || type == kMpTypeTls || type == kMpTypeNotice;
}

} // namespace

uint8_t goodixChecksum(uint8_t cmd, uint16_t declLen, const uint8_t *payload, size_t payloadLength) {
    uint32_t sum = static_cast<uint32_t>(cmd) + static_cast<uint32_t>(declLen & 0xFFU) +
                   static_cast<uint32_t>((declLen >> 8) & 0xFFU);
    for (size_t i = 0; i < payloadLength; i++)
        sum += payload[i];
    return static_cast<uint8_t>(kChecksumSeed - static_cast<uint8_t>(sum));
}

bool parseMpFrame(const uint8_t *frame, size_t frameLen, MpFrameView &out) {
    out = MpFrameView {};
    if (!frame || frameLen < kMpHeaderLen)
        return false;

    uint8_t flags = frame[0];
    uint8_t type = static_cast<uint8_t>(flags >> 4);
    if (!isValidMpType(type))
        return false;

    uint16_t mpLen = readLe16(frame + 1);
    if (static_cast<uint32_t>(mpLen) >= kMpLenMax)
        return false;
    uint8_t expectedCk = static_cast<uint8_t>(flags + frame[1] + frame[2]);
    if (frame[3] != expectedCk)
        return false;
    size_t total = kMpHeaderLen + static_cast<size_t>(mpLen);
    if (total > frameLen)
        return false;

    out.flags = flags;
    out.type = type;
    out.payload = frame + kMpHeaderLen;
    out.payloadLength = mpLen;
    return true;
}

bool buildMpFrame(uint8_t type, const uint8_t *payload, size_t payloadLength, std::vector<uint8_t> &out) {
    if (!isValidMpType(type))
        return false;
    if (payloadLength != 0 && !payload)
        return false;
    if (payloadLength >= kMpLenMax)
        return false;

    out.assign(kMpHeaderLen + payloadLength, 0);
    uint8_t flags = static_cast<uint8_t>(type << 4);
    uint16_t mpLen = static_cast<uint16_t>(payloadLength);
    out[0] = flags;
    out[1] = static_cast<uint8_t>(mpLen & 0xFFU);
    out[2] = static_cast<uint8_t>((mpLen >> 8) & 0xFFU);
    out[3] = static_cast<uint8_t>(flags + out[1] + out[2]);
    if (payloadLength != 0)
        memcpy(out.data() + kMpHeaderLen, payload, payloadLength);
    return true;
}

bool parseGoodixFrame(const uint8_t *body, size_t bodyLen, GoodixFrameView &out) {
    out = GoodixFrameView {};
    if (!body || bodyLen < kGoodixHeaderLen + kGoodixTrailerLen)
        return false;

    uint8_t cmd = body[0];
    uint16_t declLen = readLe16(body + 1);
    if (declLen < 1U)
        return false;
    uint16_t payloadLen = static_cast<uint16_t>(declLen - 1U);
    size_t need = kGoodixHeaderLen + static_cast<size_t>(payloadLen) + kGoodixTrailerLen;
    if (need > bodyLen)
        return false;

    const uint8_t *payload = body + kGoodixHeaderLen;
    uint8_t checksum = body[kGoodixHeaderLen + payloadLen];
    out.cmd = cmd;
    out.declLen = declLen;
    out.payload = payload;
    out.payloadLength = payloadLen;
    out.checksum = checksum;
    out.checksumOk = goodixChecksum(cmd, declLen, payload, payloadLen) == checksum;
    return true;
}

bool buildGoodixFrame(uint8_t cmd, const uint8_t *payload, size_t payloadLength, std::vector<uint8_t> &out) {
    if (payloadLength != 0 && !payload)
        return false;
    if (payloadLength > 0xFF00U)
        return false;

    uint16_t declLen = static_cast<uint16_t>(1U + payloadLength);
    out.assign(kGoodixHeaderLen + payloadLength + kGoodixTrailerLen, 0);
    out[0] = cmd;
    out[1] = static_cast<uint8_t>(declLen & 0xFFU);
    out[2] = static_cast<uint8_t>((declLen >> 8) & 0xFFU);
    if (payloadLength != 0)
        memcpy(out.data() + kGoodixHeaderLen, payload, payloadLength);
    out[kGoodixHeaderLen + payloadLength] = goodixChecksum(cmd, declLen, payload, payloadLength);
    return true;
}

void buildRegisterReadRequest(uint16_t reg, uint16_t length, uint8_t out[5]) {
    out[0] = 0x00;
    out[1] = static_cast<uint8_t>(reg & 0xFFU);
    out[2] = static_cast<uint8_t>((reg >> 8) & 0xFFU);
    out[3] = static_cast<uint8_t>(length & 0xFFU);
    out[4] = static_cast<uint8_t>((length >> 8) & 0xFFU);
}

bool parseChipId(const uint8_t *regData, size_t regDataLen, uint16_t &chipIdOut) {
    if (!regData || regDataLen < 4U)
        return false;
    // gxfp_cmd_read_reg(0x0000, 4) returns the chip id in bytes 1..2 (LE).
    chipIdOut = static_cast<uint16_t>(regData[1]) | static_cast<uint16_t>(static_cast<uint16_t>(regData[2]) << 8);
    return true;
}

void buildMcuStateTrigger(uint64_t realtimeSec, uint64_t realtimeNsec, uint8_t out[5]) {
    uint16_t ts16 = static_cast<uint16_t>(((realtimeSec % 60U) * 1000ULL) + (realtimeNsec / 1000000ULL));
    out[0] = 0x55;
    out[1] = static_cast<uint8_t>(ts16 & 0xFFU);
    out[2] = static_cast<uint8_t>((ts16 >> 8) & 0xFFU);
    out[3] = 0x00;
    out[4] = 0x00;
}

} // namespace gxfp5130
