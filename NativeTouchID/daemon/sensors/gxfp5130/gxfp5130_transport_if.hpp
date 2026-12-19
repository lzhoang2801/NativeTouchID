//
// gxfp5130_transport_if.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GXFP5130_TRANSPORT_IF_HPP
#define GXFP5130_TRANSPORT_IF_HPP

#include <stddef.h>
#include <stdint.h>
#include <vector>

namespace gxfp5130 {

// Largest payload accepted by the kext SendMp bridge (4-byte MP header +
// payload must fit the 0x200 TX window after wrapper/alignment overhead).
constexpr size_t kMaxMpPayloadPerSend = 500U;

// Transport abstraction consumed by the GXFP5130 session/FDT flow. It mirrors
// the subset of Linux gxfp_dev operations used by session.c; the daemon
// implementation wraps NTIDGxfpTransport, while unit tests inject a fake.
class Transport {
public:
    virtual ~Transport() = default;

    virtual int sendMp(uint8_t type, const uint8_t *payload, size_t payloadLength) = 0;

    // Synchronous single mailbox read into the kext RX buffer. Returns 0 with
    // one complete MP frame, or a negative errno when no valid frame is ready.
    virtual int receiveFrame(std::vector<uint8_t> &frameOut) = 0;

    // Send one Goodix CMD frame (MP type CMD) asynchronously.
    virtual int sendAsyncCommand(uint8_t cmd, const uint8_t *payload, size_t payloadLength) = 0;

    // Send one Goodix command and wait for an ACK (0xB0) response.
    virtual int sendAckCommand(uint8_t cmd,
                               const uint8_t *payload,
                               size_t payloadLength,
                               uint32_t tries,
                               uint32_t retryDelayUs) = 0;

    virtual int flushRxq() = 0;
    virtual int readChipId(uint16_t &chipIdOut) = 0;
    virtual int readOtp(std::vector<uint8_t> &otpOut) = 0;
    virtual int uploadConfigMcu(const uint8_t *cfg, size_t length, uint8_t &ackStatusOut) = 0;
};

} // namespace gxfp5130

#endif
