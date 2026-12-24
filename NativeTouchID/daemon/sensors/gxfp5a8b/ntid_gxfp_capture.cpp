//
// ntid_gxfp_capture.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_gxfp_capture.hpp"
#include "../goodix533c/goodix533c_proto.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <unistd.h>

namespace Goodix5A8B {

using Bytes = std::vector<uint8_t>;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

static constexpr uint8_t zeros[] {0, 0};

bool Capture::fail(const char *message) {
    error = message;
    return false;
}

bool Capture::send(Command cmd, const uint8_t *data, size_t size) {
    NTIDSPIRequest request {};
    if (size > sizeof(request.payload))
        return fail("SPI message too large");
    request.command = cmd;
    request.length = static_cast<uint16_t>(size);
    memcpy(request.payload, data, size);
    return bus.send(request, error);
}

bool Capture::command(Command cmd,
                      const uint8_t *data,
                      size_t size,
                      Bytes &reply,
                      unsigned timeoutMs,
                      const std::atomic<bool> *cancel,
                      bool *cancelled) {
    if (cancelled)
        *cancelled = false;
    uint8_t before[mailboxSize], current[mailboxSize];
    if (!bus.read(before, sizeof(before), error) || !send(cmd, data, size))
        return false;
    const auto start = Clock::now();
    const bool infiniteWait = cancel != nullptr && timeoutMs == 0 && (cmd == fdtDown || cmd == fdtUp);
    const auto limit =
        timeoutMs ? std::chrono::milliseconds(timeoutMs) : ((cmd == fdtDown || cmd == fdtUp) ? 20000ms : 2000ms);
    const auto deadline = start + limit;
    const bool requireFresh = cmd == fdtDown || cmd == fdtUp;
    bool ack = false;
    for (unsigned attempt = 0; infiniteWait || Clock::now() < deadline; ++attempt) {
        if (cancel && cancel->load()) {
            if (cancelled)
                *cancelled = true;
            return false;
        }
        usleep(cmd == writeFirmware && attempt < 4 ? 5000 : 20000);
        if (cancel && cancel->load()) {
            if (cancelled)
                *cancelled = true;
            return false;
        }
        if (!bus.read(current, sizeof(current), error))
            return false;
        Reply message {};
        if (!decode(current, sizeof(current), message))
            continue;
        bool changed = memcmp(before, current, message.length + 8) != 0;
        if (changed && message.command == 0xb0 && message.length && message.payload[0] == cmd)
            ack = true;
        if (message.command != cmd)
            continue;
        // Finger events must always be fresh, identical command replies settle after 300 ms.
        if (!changed && !ack && (requireFresh || Clock::now() - start < 300ms))
            continue;
        reply.assign(message.payload, message.payload + message.length);
        return true;
    }
    if (cmd == fdtDown || cmd == fdtUp)
        return fail(cmd == fdtDown ? "timed out waiting for finger contact" : "timed out waiting for finger lift");
    char detail[80];
    snprintf(detail, sizeof(detail), "timed out waiting for sensor command 0x%02x", unsigned(cmd));
    return fail(detail);
}

bool Capture::negotiate(const uint8_t psk[32]) {
    NTIDTlsPskServer server(psk);
    if (!server.isReady())
        return fail("could not initialize sensor TLS");
    using State = NTIDTlsPskServer::State;
    std::vector<Bytes> seen;
    uint8_t mailbox[handshakeSize];
    auto deadline = Clock::now() + 3s;
    bool started = false;
    while (Clock::now() < deadline) {
        if (!bus.read(mailbox, sizeof(mailbox), error))
            return false;

        // The mailbox can hold several packs and retain trailing packs from an earlier poll.
        for (size_t pos = 0; pos + 4 <= sizeof(mailbox);) {
            const uint8_t *pack = mailbox + pos;
            const size_t length = word(pack + 1);
            if (!validHeader(pack) ||
                length > sizeof(mailbox) - pos - 4 ||
                (pack[0] != 0xb0 && pack[0] != 0xa0 && pack[0] != 0xb2))
                break;
            pos += 4 + length;
            if (pack[0] != 0xb0 || !length)
                continue;
            Bytes flight(pack + 4, pack + 4 + length);
            if (std::find(seen.begin(), seen.end(), flight) != seen.end())
                continue;
            // ChangeCipherSpec is identical in every session.
            if (flight.front() == 20 && server.state() != State::AwaitChangeCipherSpec)
                continue;
            if (seen.size() >= 16)
                return fail("unexpected number of sensor TLS messages");
            seen.push_back(flight);
            if (!started)
                continue;
            Bytes response;
            if (!server.processInput(flight.data(), flight.size(), response, &error))
                return false;
            if (!response.empty()) {
                if (!send(handshake, response.data(), response.size()))
                    return false;
                if (server.state() == State::Established) {
                    if (!server.exportSession(session))
                        return fail("sensor TLS session unavailable");
                    return true;
                }
                deadline = Clock::now() + 4s;
                break;
            }
        }
        if (!started) {
            if (!send(startTLS, zeros, sizeof(zeros)))
                return false;
            started = true;
        }
        usleep(20000);
    }
    return fail("sensor TLS handshake timed out");
}

static bool calibrate(uint8_t *config, uint16_t code) {
    size_t offset = 0;
    while (offset + 4 <= configSize - 2 && word(config + offset) != 0x84)
        ++offset;
    bool patched = false;
    for (; offset + 4 <= configSize - 2; offset += 4) {
        if (word(config + offset) == 0x5c) {
            config[offset + 2] = static_cast<uint8_t>(code);
            config[offset + 3] = code >> 8;
            patched = true;
        }
    }
    updateConfigChecksum(config);
    return patched;
}

bool Capture::readCalibration() {
    Bytes reply;
    if (!command(readOTP, zeros, sizeof(zeros), reply))
        return false;
    if (reply.size() < 24 || reply[0x16] + reply[0x17] != 255)
        return fail("invalid GF3268 OTP calibration");
    tcode = ((reply[0x16] >> 4) + 1) << 4;
    return true;
}

static void put32LE(uint8_t *dst, uint32_t value) {
    dst[0] = static_cast<uint8_t>(value);
    dst[1] = static_cast<uint8_t>(value >> 8);
    dst[2] = static_cast<uint8_t>(value >> 16);
    dst[3] = static_cast<uint8_t>(value >> 24);
}

static uint32_t crc32Mpeg2(const uint8_t *data, size_t len) {
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0; i < len; ++i) {
        crc ^= uint32_t(data[i]) << 24;
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc & 0x80000000U) ? ((crc << 1) ^ 0x04c11db7U) : (crc << 1);
    }
    return crc;
}

bool Capture::checkPskZero(bool &matched) {
    matched = false;
    static constexpr uint8_t request[16] {32, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x02, 0xbb, 0, 0, 0, 0};
    Bytes reply;
    if (!command(pskRead, request, sizeof(request), reply))
        return false;
    matched =
        reply.size() >= 9 + 32 && reply[0] == 0 && memcmp(reply.data() + 9, goodix533c::kDefaultZeroPskSha256, 32) == 0;
    return true;
}

bool Capture::pair(const uint8_t *firmwareImage, size_t firmwareLen) {
    if (!firmwareImage || firmwareLen != firmwareSize)
        return fail("invalid GF3268 firmware image size");

    // Standard Goodix white-box encoding for the all-zero host pairing PSK.
    static constexpr uint8_t pskWhiteBox[96] {
        0xec, 0x35, 0xae, 0x3a, 0xbb, 0x45, 0xed, 0x3f, 0x12, 0xc4, 0x75, 0x1f, 0x1e, 0x5c, 0x2c, 0xc0,
        0x5b, 0x3c, 0x54, 0x52, 0xe9, 0x10, 0x4d, 0x9f, 0x2a, 0x31, 0x18, 0x64, 0x4f, 0x37, 0xa0, 0x4b,
        0x6f, 0xd6, 0x6b, 0x1d, 0x97, 0xcf, 0x80, 0xf1, 0x34, 0x5f, 0x76, 0xc8, 0x4f, 0x03, 0xff, 0x30,
        0xbb, 0x51, 0xbf, 0x30, 0x8f, 0x2a, 0x98, 0x75, 0xc4, 0x1e, 0x65, 0x92, 0xcd, 0x2a, 0x2f, 0x9e,
        0x60, 0x80, 0x9b, 0x17, 0xb5, 0x31, 0x60, 0x37, 0xb6, 0x9b, 0xb2, 0xfa, 0x5d, 0x4c, 0x8a, 0xc3,
        0x1e, 0xdb, 0x33, 0x94, 0x04, 0x6e, 0xc0, 0x6b, 0xbd, 0xac, 0xc5, 0x7d, 0xa6, 0xa7, 0x56, 0xc5,
    };
    static constexpr uint8_t pskPreFlags[10] {0x56, 0xa5, 0xbb, 0x95, 0x6b, 0x7c, 0x8d, 0x9e, 0x00, 0x00};
    constexpr uint32_t pskFlagsWrite = 0xbb010003U;

    auto bootloaderError = [&](const std::string &detail) {
        error = "sensor is in bootloader; re-run --tool pair to complete provisioning (" + detail + ")";
        return false;
    };

    std::string fw;
    bool pskMatched = false;
    if (!bus.readVersion(fw, error) || !checkPskZero(pskMatched))
        return false;
    if (fw.rfind("GF3268", 0) == 0 && pskMatched) {
        fprintf(stderr, "Sensor already runs %s with the paired key.\n", fw.c_str());
        return true;
    }

    if (fw.rfind("GF3268", 0) == 0) {
        fprintf(stderr, "Erasing sensor application to enter IAP bootloader...\n");
        static constexpr uint8_t eraseReq[2] {0x00, 50};
        Bytes reply;
        if (!command(eraseApp, eraseReq, sizeof(eraseReq), reply, 6000))
            return false;
        usleep(1000000);
        if (!bus.reset(error))
            return bootloaderError(error);
    } else {
        fprintf(stderr, "Sensor already in bootloader (%s); resuming provisioning...\n", fw.c_str());
    }

    fprintf(stderr, "Writing pairing key...\n");
    uint8_t pskReq[12 + 114] {};
    put32LE(pskReq, 114);
    put32LE(pskReq + 4, 114);
    put32LE(pskReq + 8, 0);
    memcpy(pskReq + 12, pskPreFlags, sizeof(pskPreFlags));
    put32LE(pskReq + 22, pskFlagsWrite);
    put32LE(pskReq + 26, sizeof(pskWhiteBox));
    memcpy(pskReq + 30, pskWhiteBox, sizeof(pskWhiteBox));
    Bytes reply;
    if (!command(pskWrite, pskReq, sizeof(pskReq), reply, 4000))
        return bootloaderError(error);
    if (!checkPskZero(pskMatched))
        return bootloaderError(error);
    if (!pskMatched)
        return bootloaderError("pairing key hash mismatch after write");

    fprintf(stderr, "Flashing GF3268 application firmware...\n");
    const size_t codeLen = firmwareLen - 4;
    Bytes image(12 + codeLen);
    put32LE(image.data() + 4, static_cast<uint32_t>(codeLen));
    put32LE(image.data() + 8, crc32Mpeg2(firmwareImage, codeLen));
    put32LE(image.data(), crc32Mpeg2(image.data() + 4, 8));
    memcpy(image.data() + 12, firmwareImage, codeLen);

    for (size_t offset = 0; offset < image.size(); offset += 256) {
        const size_t chunk = std::min<size_t>(256, image.size() - offset);
        uint8_t req[12 + 256];
        put32LE(req, static_cast<uint32_t>(offset));
        put32LE(req + 4, static_cast<uint32_t>(chunk));
        put32LE(req + 8, 2);
        memcpy(req + 12, image.data() + offset, chunk);
        bool wrote = false;
        for (int tries = 0; tries < 3; ++tries) {
            Bytes fwReply;
            if (command(writeFirmware, req, 12 + chunk, fwReply, 3000) && !fwReply.empty() && fwReply[0] == 1) {
                wrote = true;
                break;
            }
        }
        if (!wrote) {
            char detail[64];
            snprintf(detail, sizeof(detail), "firmware write failed at offset %zu", offset);
            return bootloaderError(detail);
        }
    }

    fprintf(stderr, "Resetting sensor to boot application...\n");
    if (!bus.reset(error))
        return bootloaderError(error);
    usleep(2000000);
    if (!bus.readVersion(fw, error) || !checkPskZero(pskMatched))
        return bootloaderError(error);
    if (fw.rfind("GF3268", 0) != 0 || !pskMatched)
        return bootloaderError("sensor failed to start GF3268 app with paired key (" + fw + ")");
    return true;
}

bool Capture::status(std::string &output) {
    if (!readCalibration())
        return false;
    Bytes reply;
    if (!command(tlsState, zeros, sizeof(zeros), reply)) {
        error = "otp=valid " + error;
        return false;
    }
    if (reply.empty())
        return fail("otp=valid empty TLS state reply");
    bool pskZero = false;
    const char *pskState = checkPskZero(pskZero) ? (pskZero ? "zero-paired" : "other") : "unreadable";
    char state[80];
    snprintf(state, sizeof(state), "otp=valid tls-state=0x%02x psk=%s", reply[0], pskState);
    output = state;
    return true;
}

bool Capture::verifyPairing(const uint8_t psk[32]) {
    if (!negotiate(psk))
        return false;

    Bytes reply;
    for (int attempt = 0; attempt < 10; ++attempt) {
        usleep(10000);
        if (!command(tlsState, zeros, sizeof(zeros), reply))
            return false;
        if (!reply.empty() && reply[0] >= 0x10)
            return true;
    }
    return fail("sensor did not confirm TLS establishment");
}

bool Capture::start(uint8_t config[configSize], const uint8_t psk[32]) {
    if (!readCalibration())
        return false;
    if (!calibrate(config, tcode))
        return fail("missing GF3268 calibration registers");
    if (!verifyPairing(psk))
        return false;
    Bytes reply;
    if (!command(setConfig, config, configSize, reply))
        return false;
    if (reply.empty() || reply[0] != 1)
        return fail("sensor rejected the GF3268 configuration");
    return true;
}

bool Capture::image(std::vector<uint16_t> &pixels) {
    constexpr uint8_t request[] {1, 0};
    if (!send(getImage, request, sizeof(request)))
        return false;
    const auto deadline = Clock::now() + 4s;
    while (Clock::now() < deadline) {
        usleep(30000);
        uint8_t head[16] {};
        if (!bus.read(head, sizeof(head), error))
            return false;
        Reply reply {};
        if (decode(head, sizeof(head), reply) && reply.command == startTLS)
            return fail("sensor requested a new TLS session");
        if (head[0] != 0xb2 || !validHeader(head))
            continue;
        if (word(head + 1) != imageBody)
            return fail("unexpected GF3268 image size");
        Bytes window(imageWindow);
        if (!bus.read(window.data(), window.size(), error))
            return false;
        if (memcmp(head, window.data(), 4))
            return fail("sensor image changed while reading");

        // The long SPI read can insert a gap ahead of the application record.
        constexpr size_t recordSize = imageBody - 9;
        const uint8_t *record = nullptr;
        for (size_t i = 4; i + recordSize <= window.size(); ++i) {
            const uint8_t *p = window.data() + i;
            if (p[0] == 23 && p[1] == 3 && p[2] == 3 && size_t((p[3] << 8) | p[4]) == recordSize - 5) {
                if (record)
                    return fail("ambiguous sensor image");
                record = p;
            }
        }
        if (!record)
            return fail("incomplete sensor image");
        Bytes plain;
        if (!session.decryptApplicationRecord(record, recordSize, plain, &error))
            return false;
        constexpr size_t packed = goodix533c::kPackedImageBytes;
        const bool ok = plain.size() == packed + 4 && goodix533c::decode12BitImage(plain.data(), packed, pixels);
        if (!plain.empty())
            (void)memset_s(plain.data(), plain.size(), 0, plain.size());
        return ok || fail("invalid GF3268 pixel data");
    }
    return fail("sensor image timed out");
}

bool Capture::background(NTIDRawFrame &frame) {
    uint8_t request[sizeof(base)] {fdtMode(fdtManual), 1};
    for (size_t i = 2; i < sizeof(request); i += 2)
        request[i] = 0x80;
    Bytes reply;
    if (!command(fdtManual, request, sizeof(request), reply))
        return false;
    if (reply.size() < 28)
        return fail("incomplete finger-detect baseline");
    double level = 0;
    for (size_t i = 0; i < 12; ++i) {
        const uint16_t channel = word(reply.data() + 4 + 2 * i);
        level += channel / 12.0;
        request[3 + 2 * i] = static_cast<uint8_t>(channel >> 1);
    }
    if (!level)
        return fail("empty finger-detect baseline");
    // A lingering finger depresses the channels. Keep the last clear reference.
    if (idleLevel && level < idleLevel - 15)
        return true;
    if (!image(frame.background16))
        return false;
    memcpy(base, request, sizeof(base));
    ++frame.backgroundGeneration;
    idleLevel = level;
    return true;
}

bool Capture::waitFinger(Command cmd, const std::atomic<bool> *cancel, bool *cancelled) {
    Bytes reply;
    base[0] = fdtMode(fdtManual);
    if (!command(fdtManual, base, sizeof(base), reply, 0, cancel, cancelled))
        return false;
    if (reply.size() < 28)
        return fail("incomplete finger-detect measurement");
    base[0] = fdtMode(cmd);
    if (!command(cmd, base, sizeof(base), reply, 0, cancel, cancelled))
        return false;
    return !reply.empty() || fail("empty finger-detect event");
}

bool Capture::sampleCancellable(NTIDRawFrame &frame,
                                bool &cancelled,
                                const std::atomic<bool> &cancel,
                                const std::function<void()> &onDown,
                                const std::function<void(const NTIDRawFrame &, bool)> &onCaptured,
                                const std::function<void()> &onUp,
                                bool captureImage) {
    cancelled = false;
    if (cancel.load()) {
        cancelled = true;
        return false;
    }
    if (!background(frame))
        return false;
    if (!waitFinger(fdtDown, &cancel, &cancelled))
        return false;
    if (onDown)
        onDown();
    if (captureImage) {
        if (!image(frame.pixels16)) {
            if (onUp)
                onUp();
            return false;
        }
        frame.tcode = tcode;
        frame.width = goodix533c::kSensorWidth;
        frame.height = goodix533c::kSensorHeight;
        int32_t delta = 0;
        for (size_t i = 0; i < frame.pixels16.size(); ++i)
            delta += int(frame.background16[i]) - int(frame.pixels16[i]);
        const double signal = double(delta) / frame.pixels16.size();
        bool usable = false;
        if (signal < -150)
            idleLevel = 0;
        else
            usable = signal >= 150;
        if (onCaptured)
            onCaptured(frame, usable);
    }
    if (!cancel.load()) {
        bool upCancelled = false;
        (void)waitFinger(fdtUp, &cancel, &upCancelled);
        if (upCancelled)
            cancelled = true;
    }
    if (onUp)
        onUp();
    return true;
}

}
