//
// ntid_sensor_goodix533c.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_sensor_goodix533c.hpp"

#include <CommonCrypto/CommonDigest.h>
#include <algorithm>
#include <chrono>
#include <ctype.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static constexpr const char *kDefaultPskFilePath = "/var/db/NativeTouchID/goodix533c.psk";
static constexpr uint32_t kDefaultCmdTimeoutMs = 1500U;
static constexpr uint32_t kEcCmdTimeoutMs = 500U;
static constexpr uint32_t kFdtPollSliceMs = 250U;
static constexpr uint32_t kCaptureRetryDelayMs = 40U;
static constexpr uint32_t kFingerUpDebounceMs = 80U;
static constexpr uint64_t kMaxBasePairMad = 150U;
static constexpr uint8_t kHvValue = 0x06U;

static bool failWith(std::string *errorOut, const std::string &message) {
    if (errorOut)
        *errorOut = message;
    return false;
}

static std::string bytesToHex(const uint8_t *data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2U);
    for (size_t i = 0; i < len; i++) {
        out.push_back(kHex[(data[i] >> 4) & 0x0FU]);
        out.push_back(kHex[data[i] & 0x0FU]);
    }
    return out;
}

static int hexNibble(char ch) {
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F')
        return 10 + (ch - 'A');
    return -1;
}

static bool readPskFile(const std::string &path, uint8_t pskOut[32], std::string *errorOut) {
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0)
        return failWith(errorOut, "unable to open PSK file: " + path);
    uint8_t buf[128] {};
    ssize_t n = ::read(fd, buf, sizeof(buf));
    ::close(fd);
    if (n < 32) {
        (void)memset_s(buf, sizeof(buf), 0, sizeof(buf));
        return failWith(errorOut, "PSK file shorter than 32 bytes");
    }

    if (n == 32) {
        memcpy(pskOut, buf, 32);
        (void)memset_s(buf, sizeof(buf), 0, sizeof(buf));
        return true;
    }

    std::string hex;
    hex.reserve(64);
    for (ssize_t i = 0; i < n; i++) {
        if (!isspace(static_cast<unsigned char>(buf[i])))
            hex.push_back(static_cast<char>(buf[i]));
    }
    (void)memset_s(buf, sizeof(buf), 0, sizeof(buf));

    bool ok = true;
    if (hex.size() != 64) {
        ok = failWith(errorOut, "PSK file must contain 32 raw bytes or 64 hex characters");
    } else {
        for (size_t i = 0; i < 32; i++) {
            int hi = hexNibble(hex[i * 2]);
            int lo = hexNibble(hex[i * 2 + 1]);
            if (hi < 0 || lo < 0) {
                ok = failWith(errorOut, "invalid hex character in PSK file");
                break;
            }
            pskOut[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
    }
    if (!hex.empty())
        (void)memset_s(&hex[0], hex.size(), 0, hex.size());
    return ok;
}

static void writeLE32(uint8_t *dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
}

static uint32_t readLE32(const uint8_t *src) {
    return static_cast<uint32_t>(src[0]) |
           (static_cast<uint32_t>(src[1]) << 8) |
           (static_cast<uint32_t>(src[2]) << 16) |
           (static_cast<uint32_t>(src[3]) << 24);
}

const NTIDSensorDescriptor &NTIDGoodix533cSensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc {"goodix533c",
                                             "Goodix GF5288/GM168SEC USB Fingerprint Sensor",
                                             "Goodix",
                                             {{goodix533c::kVendorID, goodix533c::kProductID}},
                                             kNTIDSensorCapMatchOnHost | kNTIDSensorCapEncryptedTransport,
                                             12U};
    return kDesc;
}

NTIDGoodix533cSensor::~NTIDGoodix533cSensor() {
    close();
    (void)memset_s(psk_, sizeof(psk_), 0, sizeof(psk_));
}

void NTIDGoodix533cSensor::logMsg(const char *fmt, ...) const {
    char buf[384];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (callbacks_.onLog)
        callbacks_.onLog(std::string("[goodix533c] ") + buf);
    else if (options_.verbose)
        fprintf(stderr, "[goodix533c] %s\n", buf);
}

bool NTIDGoodix533cSensor::probe(std::string *detailOut) const {
    for (const NTIDUSBMatchID &matchID : staticDescriptor().usbMatches) {
        auto devs = NTIDUSBDevice::enumerateDevices(matchID.vendorID, matchID.productID);
        if (devs.empty())
            continue;
        if (detailOut) {
            char buf[128];
            snprintf(buf,
                     sizeof(buf),
                     "USB %04x:%04x @ 0x%08x%s%s",
                     devs[0].vendorID,
                     devs[0].productID,
                     devs[0].locationID,
                     devs[0].productName.empty() ? "" : " ",
                     devs[0].productName.c_str());
            *detailOut = buf;
        }
        return true;
    }
    return false;
}

bool NTIDGoodix533cSensor::loadConfiguredPsk(std::string *errorOut) {
    const std::string configuredPath = options_.driverOption("psk-file");
    if (!configuredPath.empty()) {
        if (!readPskFile(configuredPath, psk_, errorOut))
            return false;
        pskSource_ = configuredPath;
        return true;
    }

    struct stat st {};
    if (stat(kDefaultPskFilePath, &st) == 0) {
        if (!readPskFile(kDefaultPskFilePath, psk_, errorOut))
            return false;
        pskSource_ = kDefaultPskFilePath;
        return true;
    }

    memcpy(psk_, goodix533c::kDefaultZeroPsk, sizeof(psk_));
    pskSource_ = "factory-zero";
    return true;
}

bool NTIDGoodix533cSensor::readNextPack(goodix533c::OuterPack &packOut,
                                        uint32_t timeoutMs,
                                        bool *timedOut,
                                        std::string *errorOut) {
    if (timedOut)
        *timedOut = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    for (;;) {
        bool protoErr = false;
        if (packStream_.takeNextPack(packOut, protoErr))
            return true;
        if (protoErr)
            return failWith(errorOut, "invalid Goodix wrapped pack header");

        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            if (timedOut)
                *timedOut = true;
            return false;
        }
        uint32_t remMs =
            static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (remMs == 0)
            remMs = 1;

        uint8_t chunk[16384];
        size_t got = 0;
        bool readTo = false;
        if (!usb_.bulkRead(chunk, sizeof(chunk), got, remMs, &readTo, errorOut)) {
            if (readTo && timedOut)
                *timedOut = true;
            return false;
        }
        if (got > 0)
            packStream_.push(chunk, got);
    }
}

bool NTIDGoodix533cSensor::sendCommand(uint8_t cmd,
                                       const uint8_t *payload,
                                       size_t payloadLen,
                                       bool useChecksum,
                                       bool expectReply,
                                       goodix533c::McuMessage *replyOut,
                                       uint32_t timeoutMs,
                                       std::string *errorOut) {
    std::vector<uint8_t> pkt;
    if (!goodix533c::encodeMcuUsbPacket(cmd, payload, payloadLen, useChecksum, pkt))
        return failWith(errorOut, "MCU command rejected by safety allowlist");
    if (!usb_.bulkWrite(pkt.data(), pkt.size(), timeoutMs, errorOut))
        return false;

    if (cmd == goodix533c::kCmdNop)
        return true;

    bool gotAck = false;
    bool gotReply = !expectReply;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs * 2U);

    while (!gotAck || !gotReply) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return failWith(errorOut, "timed out waiting for MCU ACK/reply");
        uint32_t remMs =
            static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        goodix533c::OuterPack pack;
        bool to = false;
        if (!readNextPack(pack, std::min(remMs, timeoutMs), &to, errorOut))
            return false;

        if ((pack.flags >> 4) != 0x0AU)
            continue;

        goodix533c::McuMessage msg;
        if (!goodix533c::decodeMcuMessage(pack.payload.data(), pack.payload.size(), true, msg))
            continue;

        if (msg.command == goodix533c::kCmdAck) {
            goodix533c::AckInfo ack {};
            if (goodix533c::decodeAck(msg, ack)) {
                if (ack.configLost)
                    configLostFlag_ = true;
                if (ack.echoedCommand == cmd)
                    gotAck = true;
            }
            continue;
        }

        if (expectReply && msg.command == cmd) {
            if (replyOut)
                *replyOut = std::move(msg);
            gotReply = true;
            // GM168SEC can send reply before ACK, so accept reply without waiting if ACK arrives late.
            if (!gotAck) {
                gotAck = true;
            }
        }
    }

    return true;
}

bool NTIDGoodix533cSensor::sendWakeNop() {
    const uint8_t zero[4] {};
    std::vector<uint8_t> pkt;
    if (!goodix533c::encodeMcuUsbPacket(goodix533c::kCmdNop, zero, sizeof(zero), false, pkt))
        return false;
    return usb_.bulkWrite(pkt.data(), pkt.size(), kEcCmdTimeoutMs);
}

bool NTIDGoodix533cSensor::setEcPowerButtonIsolation(bool enabled) {
    if (enabled == ecIsolated_)
        return true;
    const uint8_t payload[3] {
        enabled ? static_cast<uint8_t>(0x01U) : static_cast<uint8_t>(0x00U),
        0x00U,
        enabled ? static_cast<uint8_t>(0x01U) : static_cast<uint8_t>(0x00U),
    };
    bool ok =
        sendCommand(goodix533c::kCmdEcCtrl, payload, sizeof(payload), true, false, nullptr, kEcCmdTimeoutMs, nullptr);
    if (ok || !enabled)
        ecIsolated_ = enabled && ok;
    return ok;
}

bool NTIDGoodix533cSensor::queryFirmwareVersion(std::string &fwOut, std::string *errorOut) {
    const uint8_t payload[2] {0x00U, 0x00U};
    for (int attempt = 0; attempt < 2; attempt++) {
        goodix533c::McuMessage reply;
        if (sendCommand(goodix533c::kCmdFirmwareVersion,
                        payload,
                        sizeof(payload),
                        true,
                        true,
                        &reply,
                        kDefaultCmdTimeoutMs,
                        errorOut) &&
            !reply.payload.empty()) {
            size_t len = strnlen(reinterpret_cast<const char *>(reply.payload.data()), reply.payload.size());
            fwOut.assign(reinterpret_cast<const char *>(reply.payload.data()), len);
            if (goodix533c::isSupportedFirmwareString(fwOut))
                return true;
            return failWith(errorOut, "unsupported Goodix firmware platform: " + fwOut);
        }
    }
    if (errorOut && errorOut->empty())
        *errorOut = "failed to read firmware version";
    return false;
}

bool NTIDGoodix533cSensor::readPresetSlot(
    uint32_t slot, uint32_t offset, uint8_t *dst, uint32_t length, std::string *errorOut) {
    uint32_t done = 0;
    while (done < length) {
        const uint32_t count = std::min(length - done, 256U);
        uint8_t req[16] {};
        writeLE32(req + 0, count);
        writeLE32(req + 4, offset + done);
        writeLE32(req + 8, slot);
        writeLE32(req + 12, 0U);

        goodix533c::McuMessage reply;
        if (!sendCommand(
                goodix533c::kCmdPresetRead, req, sizeof(req), true, true, &reply, kDefaultCmdTimeoutMs, errorOut))
            return false;

        if (reply.payload.size() < 9U + count ||
            reply.payload[0] != 0x00U ||
            readLE32(reply.payload.data() + 1) != slot ||
            readLE32(reply.payload.data() + 5) != count)
            return failWith(errorOut, "malformed preset slot read response");
        memcpy(dst + done, reply.payload.data() + 9, count);
        done += count;
    }
    return true;
}

bool NTIDGoodix533cSensor::verifyStoredPskHash(std::string *errorOut) {
    if (!readPresetSlot(goodix533c::kSlotPskHash, 0U, devicePskHash_, sizeof(devicePskHash_), errorOut))
        return false;

    uint8_t expectedHash[32];
    CC_SHA256(psk_, sizeof(psk_), expectedHash);

    if (memcmp(devicePskHash_, expectedHash, sizeof(expectedHash)) != 0) {
        return failWith(
            errorOut,
            "sensor PSK hash mismatch (device=" +
                bytesToHex(devicePskHash_, 32) +
                ", configured=" +
                pskSource_ +
                "). If Windows Hello provisioned this sensor, run --tool extract-psk <path> to export slot 0xbb010002 "
                "read-only.");
    }
    return true;
}

bool NTIDGoodix533cSensor::resetAndVerifyChip(std::string *errorOut) {
    const uint8_t resetPayload[2] {0x05U, 0x14U};
    (void)sendCommand(
        goodix533c::kCmdReset, resetPayload, sizeof(resetPayload), true, true, nullptr, kDefaultCmdTimeoutMs, nullptr);
    usleep(12000);

    const uint8_t chipReq[5] {0x00U, 0x00U, 0x00U, 0x04U, 0x00U};
    goodix533c::McuMessage reply;
    if (!sendCommand(goodix533c::kCmdReadSensorReg,
                     chipReq,
                     sizeof(chipReq),
                     true,
                     true,
                     &reply,
                     kDefaultCmdTimeoutMs,
                     errorOut))
        return false;
    if (reply.payload.size() < 4U)
        return failWith(errorOut, "short chip ID response");

    chipID_ = (static_cast<uint32_t>(reply.payload[0]) << 8) |
              static_cast<uint32_t>(reply.payload[1]) |
              (static_cast<uint32_t>(reply.payload[2]) << 24) |
              (static_cast<uint32_t>(reply.payload[3]) << 16);
    if (chipID_ != goodix533c::kExpectedChipID) {
        char buf[96];
        snprintf(buf,
                 sizeof(buf),
                 "unexpected sensor chip ID 0x%08x (expected 0x%08x)",
                 chipID_,
                 goodix533c::kExpectedChipID);
        return failWith(errorOut, buf);
    }
    return true;
}

bool NTIDGoodix533cSensor::readAndParseOtp(std::string *errorOut) {
    const uint8_t req[2] {0x00U, 0x00U};
    goodix533c::McuMessage reply;
    if (!sendCommand(goodix533c::kCmdReadOtp, req, sizeof(req), true, true, &reply, kDefaultCmdTimeoutMs, errorOut))
        return false;
    if (!goodix533c::parseOtpCalibration(reply.payload.data(), reply.payload.size(), calib_))
        return failWith(errorOut, "GF5288 OTP verification failed");
    dynamicDac_ = goodix533c::DynamicDacState {};
    dynamicDac_.defaultDac = calib_.dacH;
    activeDacH_.store(calib_.dacH);
    return true;
}

bool NTIDGoodix533cSensor::establishTlsSession(std::string *errorOut) {
    tls_.reset();
    const uint8_t req[2] {0x00U, 0x00U};
    if (!sendCommand(
            goodix533c::kCmdRequestTls, req, sizeof(req), true, false, nullptr, kDefaultCmdTimeoutMs, errorOut))
        return false;

    NTIDTlsPskServer server(psk_);
    if (!server.isReady())
        return failWith(errorOut, "failed to initialize TLS-PSK RNG");

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (server.state() != NTIDTlsPskServer::State::Established) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return failWith(errorOut, "TLS-PSK handshake timed out");
        uint32_t remMs =
            static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());

        goodix533c::OuterPack pack;
        bool timedOut = false;
        if (!readNextPack(pack, std::min(remMs, 2000U), &timedOut, errorOut))
            return false;
        if (pack.flags != goodix533c::kPackFlagsTlsHandshake)
            continue;

        std::vector<uint8_t> outRecords;
        if (!server.processInput(pack.payload.data(), pack.payload.size(), outRecords, errorOut))
            return false;

        if (!outRecords.empty()) {
            std::vector<uint8_t> usbPkt;
            if (!goodix533c::encodeOuterPack(
                    goodix533c::kPackFlagsTlsHandshake, outRecords.data(), outRecords.size(), usbPkt))
                return failWith(errorOut, "failed to frame TLS handshake response");
            if (!usb_.bulkWrite(usbPkt.data(), usbPkt.size(), 2000U, errorOut))
                return false;
        }
    }

    if (!server.exportSession(tls_))
        return failWith(errorOut, "failed to export TLS-PSK traffic keys");

    usleep(10000);
    return true;
}

bool NTIDGoodix533cSensor::captureRaw12Frame(
    bool txEnable, bool isFinger, uint16_t dac, std::vector<uint16_t> &pixelsOut, std::string *errorOut) {
    if (!tls_.isEstablished()) {
        if (!establishTlsSession(errorOut))
            return false;
    }

    uint8_t opCode = txEnable ? 0x01U : 0x81U;
    if (isFinger)
        opCode |= 0x40U;
    const uint8_t req[4] {
        opCode,
        kHvValue,
        static_cast<uint8_t>(dac & 0xFFU),
        static_cast<uint8_t>((dac >> 8) & 0xFFU),
    };

    std::vector<uint8_t> pkt;
    if (!goodix533c::encodeMcuUsbPacket(goodix533c::kCmdMcuGetImage, req, sizeof(req), true, pkt))
        return false;
    if (!usb_.bulkWrite(pkt.data(), pkt.size(), kDefaultCmdTimeoutMs, errorOut))
        return false;

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
    for (;;) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            break;
        uint32_t remMs =
            static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (remMs == 0)
            remMs = 1;
        goodix533c::OuterPack pack;
        bool timedOut = false;
        if (!readNextPack(pack, std::min(remMs, 1500U), &timedOut, errorOut))
            return false;

        if ((pack.flags >> 4) == 0x0AU) {
            goodix533c::McuMessage msg;
            goodix533c::AckInfo ack {};
            if (goodix533c::decodeMcuMessage(pack.payload.data(), pack.payload.size(), true, msg) &&
                goodix533c::decodeAck(msg, ack) &&
                ack.configLost) {
                configLostFlag_ = true;
            }
            continue;
        }

        if (pack.flags == goodix533c::kPackFlagsTlsData) {
            if (pack.payload.size() <= goodix533c::kTlsDataPrefixLen + 5U)
                return failWith(errorOut, "truncated 0xb2 TLS image pack");
            std::vector<uint8_t> plain;
            if (!tls_.decryptApplicationRecord(pack.payload.data() + goodix533c::kTlsDataPrefixLen,
                                               pack.payload.size() - goodix533c::kTlsDataPrefixLen,
                                               plain,
                                               errorOut))
                return false;

            if (!goodix533c::verifyWrappedImageCrc(plain.data(), plain.size()))
                return failWith(errorOut, "decrypted image failed MPEG2 CRC32 verification");
            return goodix533c::decode12BitImage(plain.data(), plain.size(), pixelsOut);
        }
    }

    return failWith(errorOut, "timed out waiting for encrypted image frame");
}

bool NTIDGoodix533cSensor::sendManualFdt(uint8_t opCode, goodix533c::McuMessage &replyOut, std::string *errorOut) {
    uint8_t req[2 + goodix533c::kFdtBaseLen] {};
    req[0] = opCode;
    req[1] = 0x01U;
    memcpy(req + 2, calib_.fdtBaseManual, goodix533c::kFdtBaseLen);
    if (!sendCommand(
            goodix533c::kCmdFdtManual, req, sizeof(req), true, true, &replyOut, kDefaultCmdTimeoutMs, errorOut))
        return false;
    if (replyOut.payload.size() < goodix533c::kFdtReplyLen)
        return failWith(errorOut, "short manual FDT reply");
    return true;
}

bool NTIDGoodix533cSensor::uploadConfigAndCalibrate(std::string *errorOut) {
    uint8_t cfg[goodix533c::kConfigSize];
    goodix533c::buildPatchedConfig(calib_, cfg);

    goodix533c::McuMessage cfgReply;
    if (!sendCommand(
            goodix533c::kCmdUploadConfig, cfg, sizeof(cfg), true, true, &cfgReply, kDefaultCmdTimeoutMs, errorOut))
        return false;
    if (cfgReply.payload.empty() || cfgReply.payload[0] != 0x01U)
        return failWith(errorOut, "MCU rejected GF5288 config upload");
    configLostFlag_ = false;

    (void)setEcPowerButtonIsolation(true);

    for (int attempt = 0; attempt < 3; attempt++) {
        goodix533c::McuMessage fdtOnReply;
        if (!sendManualFdt(0x0DU, fdtOnReply, errorOut))
            return false;

        std::vector<uint16_t> txOn;
        if (!captureRaw12Frame(true, false, calib_.dacL, txOn, errorOut))
            return false;

        goodix533c::McuMessage fdtOffReply;
        if (!sendManualFdt(0x8DU, fdtOffReply, errorOut))
            return false;

        std::vector<uint16_t> txOff;
        if (!captureRaw12Frame(false, false, calib_.dacL, txOff, errorOut))
            return false;

        const bool fdtStable =
            goodix533c::isFdtBaseValid(fdtOnReply.payload.data() + 4, fdtOffReply.payload.data() + 4, calib_.deltaFdt);
        const uint64_t mad = goodix533c::computeBasePairMad(txOn, txOff);
        goodix533c::generateFdtBase(fdtOnReply.payload.data() + 4, calib_.fdtBaseDown);
        memcpy(calib_.fdtBaseManual, calib_.fdtBaseDown, goodix533c::kFdtBaseLen);

        if (fdtStable && mad < kMaxBasePairMad) {
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                backgroundFrame_ = std::move(txOn);
                backgroundGeneration_++;
            }
            if (options_.verbose)
                logMsg("calibrated reference gen=%llu mad=%llu",
                       static_cast<unsigned long long>(backgroundGeneration_),
                       static_cast<unsigned long long>(mad));
            return true;
        }

        if (options_.verbose)
            logMsg("reference calibration attempt %d rejected (fdtStable=%d mad=%llu)",
                   attempt + 1,
                   fdtStable ? 1 : 0,
                   static_cast<unsigned long long>(mad));
        if (attempt == 2) {
            std::lock_guard<std::mutex> lock(stateMutex_);
            backgroundFrame_ = std::move(txOn);
            backgroundGeneration_++;
            return true;
        }
        usleep(120000);
    }
    return false;
}

bool NTIDGoodix533cSensor::armFdtMode(uint8_t cmd,
                                      uint8_t opCode,
                                      const uint8_t base[goodix533c::kFdtBaseLen],
                                      std::string *errorOut) {
    uint8_t req[2 + goodix533c::kFdtBaseLen];
    req[0] = opCode;
    req[1] = 0x01U;
    memcpy(req + 2, base, goodix533c::kFdtBaseLen);
    return sendCommand(cmd, req, sizeof(req), true, false, nullptr, kDefaultCmdTimeoutMs, errorOut);
}

bool NTIDGoodix533cSensor::recoverSensorState(bool recheckPsk, std::string *errorOut) {
    packStream_.clear();
    (void)usb_.clearStalls();
    usb_.drainInEndpoint(50, 16);

    bool softOk = sendWakeNop();
    if (softOk) {
        usleep(10000);
        if (recheckPsk && !verifyStoredPskHash(errorOut))
            softOk = false;
        if (softOk && !establishTlsSession(errorOut))
            softOk = false;
        if (softOk && !uploadConfigAndCalibrate(errorOut))
            softOk = false;
    }
    if (softOk)
        return true;

    usb_.close();
    tls_.reset();
    packStream_.clear();
    ecIsolated_ = false;

    bool reopened = false;
    for (int attempt = 0; attempt < 10; attempt++) {
        for (int waited = 0; waited < 200; waited += 25) {
            if (stopWorker_.load() || sleeping_.load()) {
                configLostFlag_ = true;
                return false;
            }
            usleep(25000);
        }
        if (usb_.open(usbVendorID_,
                      usbProductID_,
                      goodix533c::kUSBInterface,
                      goodix533c::kEndpointOut,
                      goodix533c::kEndpointIn,
                      errorOut)) {
            reopened = true;
            break;
        }
    }
    if (!reopened) {
        configLostFlag_ = true;
        return false;
    }

    if (!runFullHardwareInit(errorOut)) {
        usb_.close();
        configLostFlag_ = true;
        return false;
    }

    configLostFlag_ = false;
    logMsg("recovered USB transport and re-initialized sensor");
    return true;
}

bool NTIDGoodix533cSensor::runFullHardwareInit(std::string *errorOut) {
    packStream_.clear();
    usb_.drainInEndpoint(80, 32);
    (void)sendWakeNop();
    usleep(10000);

    if (!queryFirmwareVersion(firmwareVersion_, errorOut))
        return false;
    logMsg("firmware=%s pskSource=%s", firmwareVersion_.c_str(), pskSource_.c_str());

    if (!verifyStoredPskHash(errorOut))
        return false;
    if (!resetAndVerifyChip(errorOut))
        return false;
    if (!readAndParseOtp(errorOut))
        return false;
    if (!establishTlsSession(errorOut))
        return false;
    if (!uploadConfigAndCalibrate(errorOut))
        return false;

    logMsg("ready chip=0x%08x tcode=0x%x dacH=0x%x dacL=0x%x deltaDown=0x%x",
           chipID_,
           calib_.tcode,
           calib_.dacH,
           calib_.dacL,
           calib_.deltaDown);
    return true;
}

bool NTIDGoodix533cSensor::open(const NTIDSensorInitOptions &options,
                                const NTIDSensorCallbacks &callbacks,
                                std::string *errorOut) {
    close();
    options_ = options;
    callbacks_ = callbacks;
    usbVendorID_ = options.matchedVendorID ? options.matchedVendorID : goodix533c::kVendorID;
    usbProductID_ = options.matchedProductID ? options.matchedProductID : goodix533c::kProductID;

    if (!loadConfiguredPsk(errorOut))
        return false;

    if (!usb_.open(usbVendorID_,
                   usbProductID_,
                   goodix533c::kUSBInterface,
                   goodix533c::kEndpointOut,
                   goodix533c::kEndpointIn,
                   errorOut))
        return false;

    if (!runFullHardwareInit(errorOut)) {
        usb_.close();
        return false;
    }

    stopWorker_.store(false);
    sleeping_.store(false);
    pendingWakeReinit_ = false;
    requestedMode_.store(CaptureMode::Idle);
    cancelCurrentWait_.store(false);
    activeOpId_.store(0);
    milanSession_.reset();
    activeGallery_.clear();
    open_.store(true);
    worker_ = std::thread(&NTIDGoodix533cSensor::workerLoop, this);
    return true;
}

void NTIDGoodix533cSensor::close() {
    if (!open_.exchange(false))
        return;

    stopWorker_.store(true);
    activeOpId_.store(0);
    requestedMode_.store(CaptureMode::Idle);
    cancelCurrentWait_.store(true);
    usb_.abortTransfers();
    stateCv_.notify_all();
    if (worker_.joinable())
        worker_.join();

    milanSession_.reset();
    activeGallery_.clear();
    (void)setEcPowerButtonIsolation(false);
    tls_.reset();
    packStream_.clear();
    usb_.close();
}

std::string NTIDGoodix533cSensor::serialNumber() const {
    std::lock_guard<std::mutex> lock(stateMutex_);
    char buf[32];
    snprintf(buf, sizeof(buf), "GDX533C-%08X", chipID_);
    return buf;
}

std::string NTIDGoodix533cSensor::statusSummary() const {
    if (!open_.load())
        return "goodix533c:closed";
    std::string fw;
    std::string pskSrc;
    uint32_t chip = 0;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        fw = firmwareVersion_;
        pskSrc = pskSource_;
        chip = chipID_;
    }
    char buf[160];
    snprintf(buf,
             sizeof(buf),
             "goodix533c:ready fw=%s chip=0x%08x psk=%s dacH=0x%x",
             fw.c_str(),
             chip,
             pskSrc.c_str(),
             activeDacH_.load());
    return buf;
}

bool NTIDGoodix533cSensor::armCaptureMode(CaptureMode mode, uint64_t opId, std::string *errorOut) {
    if (!open_.load())
        return failWith(errorOut, "Goodix 533C sensor is not open");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        activeOpId_.store(opId);
        activeGallery_.clear();
        requestedMode_.store(mode);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDGoodix533cSensor::startEnroll(uint64_t opId, uint32_t, const uint8_t[16], std::string *errorOut) {
    return armCaptureMode(CaptureMode::Enroll, opId, errorOut);
}

bool NTIDGoodix533cSensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!open_.load())
        return failWith(errorOut, "Goodix 533C sensor is not open");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (activeOpId_.load() != opId)
            return false;
        requestedMode_.store(CaptureMode::Enroll);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDGoodix533cSensor::startMatch(uint64_t opId,
                                      const std::vector<NTIDIdentityBlob> &gallery,
                                      bool,
                                      bool allowAdaptiveUpdate,
                                      std::string *errorOut) {
    if (!open_.load())
        return failWith(errorOut, "Goodix 533C sensor is not open");

    std::vector<NTIDMilanGallerySlot> decoded = milanSession_.decodeGallery(gallery);

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        activeOpId_.store(opId);
        activeGallery_ = std::move(decoded);
        allowAdaptiveUpdate_ = allowAdaptiveUpdate;
        requestedMode_.store(CaptureMode::Match);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDGoodix533cSensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    return armCaptureMode(CaptureMode::PresenceDetect, opId, errorOut);
}

void NTIDGoodix533cSensor::cancelOperation(uint64_t opId) {
    if (!open_.load())
        return;
    bool cancelled = false;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (opId == 0 || activeOpId_.load() == opId) {
            activeOpId_.store(0);
            activeGallery_.clear();
            requestedMode_.store(CaptureMode::Idle);
            cancelCurrentWait_.store(true);
            cancelled = true;
        }
    }
    if (cancelled) {
        usb_.abortTransfers();
        stateCv_.notify_all();
    }
}

void NTIDGoodix533cSensor::prepareForSleep() {
    if (!open_.load())
        return;
    logMsg("system will sleep: disarming sensor and entering MCU sleep");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping_.store(true);
        cancelCurrentWait_.store(true);
    }
    usb_.abortTransfers();
    stateCv_.notify_all();
}

void NTIDGoodix533cSensor::handleWake() {
    if (!open_.load())
        return;
    logMsg("system powered on: scheduling sensor wake recovery");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping_.store(false);
        pendingWakeReinit_ = true;
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
}

bool NTIDGoodix533cSensor::handleControlCommand(const std::string &cmd, const std::string &arg, std::string &replyOut) {
    if (cmd == "psk-info") {
        bool isZero = (memcmp(devicePskHash_, goodix533c::kDefaultZeroPskSha256, 32) == 0);
        replyOut = "sensor=goodix533c psk_source=" +
                   pskSource_ +
                   " factory_zero=" +
                   (isZero ? "1" : "0") +
                   " device_sha256=" +
                   bytesToHex(devicePskHash_, 32) +
                   "\n";
        return true;
    }
#ifdef DEBUG
    if (cmd == "capture-pgm") {
        NTIDRawFrame frameCopy {};
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            frameCopy = lastFrame_;
        }
        std::vector<uint8_t> imageU8;
        if (!milanSession_.matcher().renderPreviewU8(frameCopy, imageU8)) {
            replyOut = "error: no captured frame available or preview failed\n";
            return true;
        }
        const std::string path = arg.empty() ? "/tmp/ntid_capture.pgm" : arg;
        FILE *f = fopen(path.c_str(), "wb");
        if (!f) {
            replyOut = "error: failed to open output PGM path\n";
            return true;
        }
        fprintf(f, "P5\n%u %u\n255\n", frameCopy.width, frameCopy.height);
        bool ok = (fwrite(imageU8.data(), 1, imageU8.size(), f) == imageU8.size());
        fclose(f);
        replyOut = ok ? ("ok: wrote " + path + "\n") : "error: failed writing PGM file\n";
        return true;
    }
#else
    (void)arg;
#endif
    return false;
}

void NTIDGoodix533cSensor::processCapturedFrame(CaptureMode mode, uint64_t capturedOpId, const NTIDRawFrame &frame) {
#ifdef DEBUG
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        lastFrame_ = frame;
    }
#endif
    std::function<void(const std::string &)> logFn;
    if (options_.verbose)
        logFn = [this](const std::string &msg) { logMsg("%s", msg.c_str()); };

    if (mode == CaptureMode::Enroll) {
        auto disarm = [this, capturedOpId]() {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (activeOpId_.load() == capturedOpId)
                requestedMode_.store(CaptureMode::Idle);
        };
        milanSession_.handleEnrollFrame(
            capturedOpId, activeOpId_, staticDescriptor().enrollSamples, frame, callbacks_, disarm, logFn);
        return;
    }

    if (mode == CaptureMode::Match) {
        auto loadGallery = [this, capturedOpId](std::vector<NTIDMilanGallerySlot> &out, bool &adaptive) {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (activeOpId_.load() != capturedOpId)
                return false;
            out = activeGallery_;
            adaptive = allowAdaptiveUpdate_;
            return true;
        };
        milanSession_.handleMatchFrame(capturedOpId, activeOpId_, loadGallery, frame, callbacks_, logFn);
    }
}

void NTIDGoodix533cSensor::workerLoop() {
    while (!stopWorker_.load()) {
        CaptureMode mode = CaptureMode::Idle;
        bool doSleep = false;
        bool doWake = false;

        {
            std::unique_lock<std::mutex> lock(stateMutex_);
            if (!stopWorker_.load() &&
                !sleeping_.load() &&
                !pendingWakeReinit_ &&
                requestedMode_.load() == CaptureMode::Idle &&
                ecIsolated_) {
                lock.unlock();
                (void)setEcPowerButtonIsolation(false);
                lock.lock();
            }
            stateCv_.wait(lock, [this]() {
                return stopWorker_.load() ||
                       sleeping_.load() ||
                       pendingWakeReinit_ ||
                       requestedMode_.load() != CaptureMode::Idle;
            });
            if (stopWorker_.load())
                break;
            doSleep = sleeping_.load();
            doWake = pendingWakeReinit_;
            pendingWakeReinit_ = false;
            mode = requestedMode_.load();
        }

        if (doSleep) {
            (void)setEcPowerButtonIsolation(false);
            const uint8_t sleepReq[2] {0x01U, 0x00U};
            (void)sendCommand(
                goodix533c::kCmdSleepMode, sleepReq, sizeof(sleepReq), true, false, nullptr, kEcCmdTimeoutMs, nullptr);
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait(lock, [this]() { return stopWorker_.load() || !sleeping_.load(); });
            continue;
        }

        if (doWake) {
            std::string err;
            if (!recoverSensorState(true, &err)) {
                logMsg("wake recovery failed: %s", err.c_str());
                usleep(200000);
            }
            continue;
        }

        if (mode == CaptureMode::Idle) {
            (void)setEcPowerButtonIsolation(false);
            continue;
        }

        if (!runArmedCycle()) {
            if (!stopWorker_.load() && !sleeping_.load() && requestedMode_.load() != CaptureMode::Idle)
                usleep(150000);
        }
    }

    (void)setEcPowerButtonIsolation(false);
}

bool NTIDGoodix533cSensor::runArmedCycle() {
    std::string err;
    if (configLostFlag_ || !tls_.isEstablished()) {
        if (!recoverSensorState(configLostFlag_, &err)) {
            logMsg("sensor recovery error: %s", err.c_str());
            return false;
        }
    }

    (void)setEcPowerButtonIsolation(true);

    if (!armFdtMode(goodix533c::kCmdFdtDown, 0x0CU, calib_.fdtBaseDown, &err)) {
        logMsg("arm FDT down failed: %s", err.c_str());
        configLostFlag_ = true;
        return false;
    }

    while (!stopWorker_.load() &&
           !sleeping_.load() &&
           !cancelCurrentWait_.load() &&
           requestedMode_.load() != CaptureMode::Idle) {
        goodix533c::OuterPack pack;
        bool timedOut = false;
        if (!readNextPack(pack, kFdtPollSliceMs, &timedOut, &err)) {
            if (timedOut)
                continue;
            if (cancelCurrentWait_.load() || stopWorker_.load() || sleeping_.load())
                break;
            logMsg("FDT down read error: %s", err.c_str());
            if (!usb_.clearStalls())
                configLostFlag_ = true;
            return false;
        }

        if ((pack.flags >> 4) != 0x0AU)
            continue;

        goodix533c::McuMessage msg;
        if (!goodix533c::decodeMcuMessage(pack.payload.data(), pack.payload.size(), true, msg))
            continue;

        if (msg.command == goodix533c::kCmdRequestTls) {
            logMsg("MCU requested TLS reconnect; re-handshaking and re-arming FDT");
            if (!establishTlsSession(&err) || !armFdtMode(goodix533c::kCmdFdtDown, 0x0CU, calib_.fdtBaseDown, &err)) {
                logMsg("TLS reconnect recovery failed: %s", err.c_str());
                return false;
            }
            continue;
        }

        if (msg.command == goodix533c::kCmdAck) {
            goodix533c::AckInfo ack {};
            if (goodix533c::decodeAck(msg, ack) && ack.configLost) {
                configLostFlag_ = true;
                return false;
            }
            continue;
        }

        if (msg.command != goodix533c::kCmdFdtDown)
            continue;

        uint16_t irq = 0;
        uint16_t touchFlag = 0;
        goodix533c::FdtEventKind ev =
            goodix533c::classifyFdtEvent(msg.payload.data(), msg.payload.size(), irq, touchFlag);
        if (ev == goodix533c::FdtEventKind::Ignore)
            continue;

        if (ev == goodix533c::FdtEventKind::Reverse && msg.payload.size() >= goodix533c::kFdtReplyLen) {
            goodix533c::generateFdtBase(msg.payload.data() + 4, calib_.fdtBaseDown);
            (void)armFdtMode(goodix533c::kCmdFdtDown, 0x0CU, calib_.fdtBaseDown, nullptr);
            continue;
        }

        if (ev == goodix533c::FdtEventKind::ConfigLost) {
            logMsg("unexpected FDT IRQ 0x%04x; restoring config", irq);
            configLostFlag_ = true;
            return false;
        }

        if (ev == goodix533c::FdtEventKind::FingerDown && msg.payload.size() >= goodix533c::kFdtReplyLen) {
            if ((touchFlag & 0x0FFFU) == 0U) {
                (void)armFdtMode(goodix533c::kCmdFdtDown, 0x0CU, calib_.fdtBaseDown, nullptr);
                continue;
            }

            // Check against a manual TX-off reading to filter out false FDT-down wakes from drift.
            goodix533c::McuMessage manReply;
            if (sendManualFdt(0x8DU, manReply, nullptr) &&
                goodix533c::isFdtBaseValid(msg.payload.data() + 4, manReply.payload.data() + 4, calib_.deltaFdt)) {
                if (options_.verbose)
                    logMsg("ignoring false FDT down (within deltaFdt=%u); refreshing base", calib_.deltaFdt);
                goodix533c::generateFdtBase(msg.payload.data() + 4, calib_.fdtBaseDown);
                memcpy(calib_.fdtBaseManual, calib_.fdtBaseDown, goodix533c::kFdtBaseLen);
                (void)armFdtMode(goodix533c::kCmdFdtDown, 0x0CU, calib_.fdtBaseDown, nullptr);
                continue;
            }

            const auto downTime = std::chrono::steady_clock::now();
            if (options_.verbose)
                logMsg("fdt down irq=0x%04x touch=0x%04x", irq, touchFlag);
            uint64_t capturedOpId = 0;
            CaptureMode activeMode = CaptureMode::Idle;
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                capturedOpId = activeOpId_.load();
                activeMode = requestedMode_.load();
            }
            if (callbacks_.onFingerDown)
                callbacks_.onFingerDown();

            if (activeMode != CaptureMode::PresenceDetect && activeMode != CaptureMode::Idle) {
                std::vector<uint16_t> pixels;
                const uint16_t captureDac = calib_.dacH;
                bool captured = captureRaw12Frame(true, true, captureDac, pixels, &err);
                if (captured && !goodix533c::admitRawFingerFrame(pixels)) {
                    usleep(kCaptureRetryDelayMs * 1000U);
                    std::vector<uint16_t> retryPixels;
                    if (captureRaw12Frame(true, true, captureDac, retryPixels, nullptr) &&
                        goodix533c::admitRawFingerFrame(retryPixels))
                        pixels = std::move(retryPixels);
                }
                if (captured) {
                    std::vector<uint16_t> bgCopy;
                    uint64_t bgGen = 0;
                    {
                        std::lock_guard<std::mutex> lock(stateMutex_);
                        bgCopy = backgroundFrame_;
                        bgGen = backgroundGeneration_;
                    }
                    if (bgCopy.size() == goodix533c::kSensorPixels) {
                        goodix533c::adjustDynamicDac(dynamicDac_, calib_, pixels.data(), bgCopy.data());
                        activeDacH_.store(calib_.dacH);
                    }
                    NTIDRawFrame frame {};
                    frame.width = goodix533c::kSensorWidth;
                    frame.height = goodix533c::kSensorHeight;
                    frame.tcode = calib_.tcode;
                    frame.dacHigh = captureDac;
                    frame.dacLow = calib_.dacL;
                    frame.sensorSubtype = 12U;
                    frame.backgroundGeneration = bgGen;
                    frame.pixels16 = std::move(pixels);
                    frame.background16 = std::move(bgCopy);
                    processCapturedFrame(activeMode, capturedOpId, frame);
                } else {
                    logMsg("image capture failed: %s", err.c_str());
                    if (callbacks_.onFingerUp)
                        callbacks_.onFingerUp();
                    configLostFlag_ = true;
                    return false;
                }
            }

            goodix533c::generateFdtUpBase(msg.payload.data() + 4, touchFlag, calib_, calib_.fdtBaseUp);
            if (armFdtMode(goodix533c::kCmdFdtUp, 0x0EU, calib_.fdtBaseUp, nullptr))
                waitForFingerLift(downTime);

            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            if (!stopWorker_.load() && !sleeping_.load() && !cancelCurrentWait_.load())
                usleep(kFingerUpDebounceMs * 1000U);
            return true;
        }
    }

    if (requestedMode_.load() == CaptureMode::Idle)
        (void)setEcPowerButtonIsolation(false);
    return true;
}

void NTIDGoodix533cSensor::waitForFingerLift(const std::chrono::steady_clock::time_point &downTime) {
    while (!stopWorker_.load() &&
           !sleeping_.load() &&
           !cancelCurrentWait_.load() &&
           requestedMode_.load() != CaptureMode::Idle) {
        goodix533c::OuterPack upPack;
        bool upTo = false;
        if (!readNextPack(upPack, kFdtPollSliceMs, &upTo, nullptr)) {
            if (upTo)
                continue;
            break;
        }
        if ((upPack.flags >> 4) != 0x0AU)
            continue;
        goodix533c::McuMessage upMsg;
        if (!goodix533c::decodeMcuMessage(upPack.payload.data(), upPack.payload.size(), true, upMsg))
            continue;
        if (upMsg.command == goodix533c::kCmdRequestTls) {
            configLostFlag_ = true;
            break;
        }
        if (upMsg.command == goodix533c::kCmdAck) {
            goodix533c::AckInfo uAck {};
            if (goodix533c::decodeAck(upMsg, uAck) && uAck.configLost) {
                configLostFlag_ = true;
                break;
            }
            continue;
        }
        if (upMsg.command == goodix533c::kCmdFdtUp) {
            uint16_t uIrq = 0, uTouch = 0;
            auto uEv = goodix533c::classifyFdtEvent(upMsg.payload.data(), upMsg.payload.size(), uIrq, uTouch);
            if (uEv == goodix533c::FdtEventKind::FingerUp) {
                if (options_.verbose) {
                    auto heldMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      std::chrono::steady_clock::now() - downTime)
                                      .count();
                    logMsg("fdt up irq=0x%04x touch=0x%04x held=%lldms", uIrq, uTouch, heldMs);
                }
                break;
            }
            if (uEv == goodix533c::FdtEventKind::ConfigLost) {
                configLostFlag_ = true;
                break;
            }
        }
    }
}

bool NTIDGoodix533cSensor::openTransportAndQueryInfo(std::string &fwOut,
                                                     uint8_t pskHashOut[32],
                                                     std::string *errorOut) {
    if (!usb_.open(goodix533c::kVendorID,
                   goodix533c::kProductID,
                   goodix533c::kUSBInterface,
                   goodix533c::kEndpointOut,
                   goodix533c::kEndpointIn,
                   errorOut))
        return false;

    usb_.drainInEndpoint(80, 32);
    (void)sendWakeNop();
    usleep(10000);

    if (!queryFirmwareVersion(fwOut, errorOut) ||
        !readPresetSlot(goodix533c::kSlotPskHash, 0U, pskHashOut, 32U, errorOut)) {
        usb_.close();
        return false;
    }
    return true;
}

bool NTIDGoodix533cSensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    std::string fw;
    uint8_t hash[32] {};
    {
        NTIDGoodix533cSensor temp;
        if (!temp.openTransportAndQueryInfo(fw, hash, errorOut))
            return false;
    }

    bool isZero = (memcmp(hash, goodix533c::kDefaultZeroPskSha256, 32) == 0);
    summaryOut = "firmware=" +
                 fw +
                 " psk_sha256=" +
                 bytesToHex(hash, 32) +
                 (isZero ? " (factory all-zero PSK)" : " (Windows-provisioned custom PSK)");
    return true;
}

bool NTIDGoodix533cSensor::runStandaloneTool(const std::string &tool,
                                             const std::string &arg,
                                             std::string &outputOut,
                                             std::string *errorOut) const {
    if (tool == "extract-psk") {
        if (arg.empty())
            return failWith(errorOut, "extract-psk requires an output path");
        std::string hashHex;
        if (!extractWindowsDpapiPsk(arg, hashHex, errorOut))
            return false;
        outputOut = "wrote=" + arg + " device_psk_sha256=" + hashHex;
        return true;
    }
    return INTIDSensorDriver::runStandaloneTool(tool, arg, outputOut, errorOut);
}

bool NTIDGoodix533cSensor::extractWindowsDpapiPsk(const std::string &outputPath,
                                                  std::string &deviceHashHexOut,
                                                  std::string *errorOut) {
    std::vector<uint8_t> blob(goodix533c::kMaxDpapiSize, 0);
    uint32_t totalLen = 0;
    uint32_t signOff = 0;
    uint32_t signLen = 0;
    {
        NTIDGoodix533cSensor temp;
        std::string fw;
        uint8_t hash[32] {};
        if (!temp.openTransportAndQueryInfo(fw, hash, errorOut))
            return false;
        deviceHashHexOut = bytesToHex(hash, 32);

        if (!temp.readPresetSlot(goodix533c::kSlotSealedDpapiPsk, 0U, blob.data(), 256U, errorOut))
            return false;
        if (!goodix533c::computeDpapiBlobTotalLength(blob.data(), 256U, totalLen, signOff, signLen))
            return failWith(errorOut, "slot 0xbb010002 does not contain a valid Windows DPAPI blob");
        if (totalLen > 256U &&
            !temp.readPresetSlot(goodix533c::kSlotSealedDpapiPsk, 256U, blob.data() + 256U, totalLen - 256U, errorOut))
            return false;
    }

    if (readLE32(blob.data() + signOff) != signLen)
        return failWith(errorOut, "DPAPI blob signature length mismatch");

    int fd = ::open(outputPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return failWith(errorOut, "failed to create output file: " + outputPath);
    ssize_t written = ::write(fd, blob.data(), totalLen);
    ::close(fd);
    if (written != static_cast<ssize_t>(totalLen))
        return failWith(errorOut, "short write saving DPAPI blob");
    return true;
}
