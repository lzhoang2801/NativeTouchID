//
// ntid_gxfp_protocol.hpp
// ntidd
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_GXFP_PROTOCOL_HPP
#define NTID_GXFP_PROTOCOL_HPP

#include <IOKit/IOReturn.h>
#include <string>

#include "NTIDSPIBridge.h"

struct NTIDSPIRequest {
    uint16_t command;
    uint16_t length;
    uint8_t payload[288];
};

namespace Goodix5A8B {

constexpr char hardwareID[] = "GXFP5A8B";
constexpr char firmware[] = "GF3268_GM168SEC_APP_20011";
constexpr size_t mailboxSize = 512, handshakeSize = 2048, configSize = 256, firmwareSize = 26456;
constexpr size_t imageBody = 14334, imageWindow = 4 + imageBody + 4096;
static_assert(imageWindow + 1 <= kNTIDSPIMaxTransfer, "SPI image window");

enum Command : uint16_t {
    getImage = 0x20,
    fdtDown = 0x32,
    fdtUp = 0x34,
    fdtManual = 0x36,
    setConfig = 0x90,
    eraseApp = 0xa4,
    readOTP = 0xa6,
    getVersion = 0xa8,
    startTLS = 0xd0,
    tlsState = 0xd4,
    pskWrite = 0xe0,
    pskRead = 0xe4,
    writeFirmware = 0xf0,
    handshake = 0x100,
};

inline uint8_t fdtMode(uint16_t cmd) { return cmd == fdtDown ? 0x0c : cmd == fdtUp ? 0x0e : 0x0d; }

inline uint16_t word(const uint8_t *p) { return p[0] | (uint16_t(p[1]) << 8); }

inline uint16_t configChecksum(const uint8_t *config) {
    uint16_t sum = 0xa5a5;
    for (size_t i = 0; i < configSize - 2; i += 2)
        sum += word(config + i);
    return -sum;
}

inline void updateConfigChecksum(uint8_t *config) {
    const uint16_t checksum = configChecksum(config);
    config[configSize - 2] = static_cast<uint8_t>(checksum);
    config[configSize - 1] = checksum >> 8;
}

inline bool validHeader(const uint8_t *p) { return uint8_t(p[0] + p[1] + p[2]) == p[3]; }

struct Reply {
    uint8_t command;
    const uint8_t *payload;
    size_t length;
};

inline bool decode(const uint8_t *data, size_t size, Reply &reply) {
    if (size < 8 || data[0] != 0xa0 || !validHeader(data))
        return false;
    const size_t body = word(data + 1);
    if (body < 4 || body > size - 4 || word(data + 5) + 3U != body)
        return false;
    uint8_t sum = 0;
    for (size_t i = 4; i < body + 4; ++i)
        sum += data[i];
    if (sum != 0xaa)
        return false;
    reply = {data[4], data + 7, body - 4};
    return true;
}

template <typename Bus> IOReturn writeMailbox(Bus &bus, const NTIDSPIRequest &request) {
    if (request.length > sizeof(request.payload) || request.command > handshake)
        return kIOReturnBadArgument;
    uint8_t frame[5 + 8 + sizeof(request.payload)] {0xf0, 0x3d, 0};
    const bool tls = request.command == handshake;
    const size_t body = request.length + (tls ? 0 : 4);
    // Only the SPI count includes the alignment byte. The Goodix lengths exclude it.
    const size_t count = 4 + body + (body & 1);
    frame[3] = count >> 8;
    frame[4] = count;
    frame[5] = tls ? 0xb0 : 0xa0;
    frame[6] = body;
    frame[7] = body >> 8;
    frame[8] = frame[5] + frame[6] + frame[7];
    if (tls) {
        memcpy(frame + 9, request.payload, request.length);
    } else {
        frame[9] = request.command;
        frame[10] = request.length + 1;
        frame[11] = (request.length + 1) >> 8;
        memcpy(frame + 12, request.payload, request.length);
        uint8_t checksum = 0xaa;
        for (size_t i = 9; i < 12U + request.length; ++i)
            checksum -= frame[i];
        frame[12 + request.length] = checksum;
    }
    return bus.exchange(frame, nullptr, 5 + count);
}

template <typename Bus> IOReturn receive(Bus &bus, uint8_t *frame, size_t length) {
    if (!frame || !length || length >= kNTIDSPIMaxTransfer)
        return kIOReturnBadArgument;
    const uint8_t address[] {0xf0, 0x3b, 0};
    IOReturn ret = bus.exchange(address, nullptr, sizeof(address));
    if (ret != kIOReturnSuccess)
        return ret;
    // The read opcode starts a new CS interval. Its first RX byte is undefined.
    frame[0] = 0xf1;
    memset(frame + 1, 0, length);
    return bus.exchange(frame, frame, length + 1);
}

template <typename Bus> IOReturn readMailbox(Bus &bus, uint8_t *data) {
    uint8_t frame[mailboxSize + 1];
    IOReturn ret = receive(bus, frame, mailboxSize);
    if (ret == kIOReturnSuccess)
        memcpy(data, frame + 1, mailboxSize);
    return ret;
}

template <typename Bus> IOReturn readVersion(Bus &bus, std::string &version, bool &replyTimeout) {
    replyTimeout = false;
    static constexpr NTIDSPIRequest request {getVersion, 2, {}};
    uint8_t before[mailboxSize], current[mailboxSize];
    IOReturn ret = readMailbox(bus, before);
    if (ret != kIOReturnSuccess)
        return ret;
    ret = writeMailbox(bus, request);
    if (ret != kIOReturnSuccess)
        return ret;

    // The device retains its last reply across reads and sometimes across resets.
    Reply previous {};
    const bool repeated = decode(before, sizeof(before), previous) && previous.command == getVersion;
    bool acknowledged = false;
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        // A version check followed by capture can otherwise miss the brief ACK between identical replies.
        bus.sleepMs(repeated && attempt < 4 ? 1 : 20);
        ret = readMailbox(bus, current);
        if (ret != kIOReturnSuccess)
            return ret;
        Reply reply {};
        if (!decode(current, sizeof(current), reply))
            continue;
        if (!acknowledged && !memcmp(before, current, reply.length + 8))
            continue;
        if (reply.command == 0xb0 && reply.length && reply.payload[0] == getVersion) {
            acknowledged = true;
            continue;
        }
        if (reply.command != getVersion)
            continue;
        size_t len = 0;
        while (len < reply.length && reply.payload[len]) {
            if (reply.payload[len] < 0x21 || reply.payload[len] > 0x7e || len >= 63)
                return kIOReturnBadMedia;
            ++len;
        }
        if (len < 8)
            return kIOReturnUnsupported;
        version.assign(reinterpret_cast<const char *>(reply.payload), len);
        return kIOReturnSuccess;
    }
    replyTimeout = true;
    return kIOReturnTimeout;
}

}

#endif
