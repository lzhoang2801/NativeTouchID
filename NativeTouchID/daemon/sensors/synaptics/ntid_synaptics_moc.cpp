//
// ntid_synaptics_moc.cpp
// NativeTouchID
//
// Native BMKT transport for the Synaptics FS7604 fingerprint sensor.
// Wire protocol behavior was cross-checked against the public libfprint
// Synaptics driver; this file is an independent C++ implementation.
//

#include "ntid_synaptics_moc.hpp"

#include <algorithm>
#include <chrono>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace {

static constexpr uint16_t kSynapticsVendorID = 0x06CBU;
static constexpr uint16_t kSynapticsProductID = 0x00DFU;
static constexpr uint8_t kSynapticsInterface = 0U;
static constexpr uint8_t kEndpointRequest = 0x01U;
static constexpr uint8_t kEndpointReply = 0x81U;
static constexpr uint8_t kEndpointInterrupt = 0x83U;

static constexpr uint8_t kFirmwareGetVersion = 0x01U;
static constexpr uint8_t kFirmwareAceCommand = 0xA7U;
static constexpr uint8_t kFirmwareAsyncRead = 0xA8U;
static constexpr uint8_t kAsyncMessagePending = 0x04U;
static constexpr uint8_t kBmktMessageHeader = 0xFEU;
static constexpr size_t kBmktHeaderSize = 4U;
static constexpr size_t kBmktMaxPayload = 255U;
static constexpr uint32_t kReplySliceMs = 250U;
static constexpr uint32_t kCancelTimeoutMs = 5000U;
static constexpr uint32_t kAsyncResponseTimeoutMs = 30000U;
static constexpr uint32_t kEnrollTargetSamples = 8U;

static constexpr uint8_t kCmdFpsInit = 0x11U;
static constexpr uint8_t kCmdCancel = 0x41U;
static constexpr uint8_t kCmdEnroll = 0x51U;
static constexpr uint8_t kCmdIdentify = 0x61U;
static constexpr uint8_t kCmdVerifyUser = 0x65U;
static constexpr uint8_t kCmdGetFpsMode = 0x21U;
static constexpr uint8_t kCmdDeleteUser = 0x81U;
static constexpr uint8_t kCmdDeleteAll = 0x84U;
static constexpr uint8_t kCmdPowerDown = 0xA1U;

static constexpr uint8_t kRspFpsInitOk = 0x13U;
static constexpr uint8_t kRspFpsMode = 0x23U;
static constexpr uint8_t kRspCancelOk = 0x42U;
static constexpr uint8_t kRspEnrollReady = 0x54U;
static constexpr uint8_t kRspEnrollReport = 0x55U;
static constexpr uint8_t kRspEnrollFail = 0x58U;
static constexpr uint8_t kRspEnrollOk = 0x59U;
static constexpr uint8_t kRspCaptureComplete = 0x60U;
static constexpr uint8_t kRspIdentifyReady = 0x62U;
static constexpr uint8_t kRspIdentifyFail = 0x63U;
static constexpr uint8_t kRspIdentifyOk = 0x64U;
static constexpr uint8_t kRspVerifyReady = 0x66U;
static constexpr uint8_t kRspVerifyFail = 0x67U;
static constexpr uint8_t kRspVerifyOk = 0x68U;
static constexpr uint8_t kRspDeleteUserOk = 0x83U;
static constexpr uint8_t kRspDeleteAllOk = 0x86U;
static constexpr uint8_t kRspDeleteProgress = 0x87U;
static constexpr uint8_t kRspFingerEvent = 0x91U;
static constexpr uint8_t kRspPowerDownReady = 0xA2U;
static constexpr uint8_t kRspGeneralError = 0xC1U;

static constexpr uint16_t kBmktSystemBusy = 102U;
static constexpr uint16_t kBmktAlreadyInitialized = 103U;
static constexpr uint16_t kBmktNoMatch = 404U;
static constexpr uint16_t kBmktDatabaseEmpty = 502U;
static constexpr uint16_t kBmktSensorStimulusError = 213U;
static constexpr uint16_t kBmktFeatureExtractFail = 301U;
static constexpr uint16_t kBmktInvalidImage = 304U;

static uint16_t readBE16(const uint8_t *p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]));
}

static uint16_t readLE16(const uint8_t *p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
}

static uint32_t readLE32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

static char hexDigit(uint8_t value) {
    static constexpr char digits[] = "0123456789ABCDEF";
    return digits[value & 0x0FU];
}

static bool parseHexDigit(char c, uint8_t &valueOut) {
    if (c >= '0' && c <= '9')
        valueOut = static_cast<uint8_t>(c - '0');
    else if (c >= 'A' && c <= 'F')
        valueOut = static_cast<uint8_t>(c - 'A' + 10);
    else if (c >= 'a' && c <= 'f')
        valueOut = static_cast<uint8_t>(c - 'a' + 10);
    else
        return false;
    return true;
}

static bool isCompleteResponse(uint8_t id) {
    switch (id) {
        case 0x02U: case 0x09U: case 0x12U: case 0x22U: case 0x32U: case 0x35U:
        case 0x43U: case 0x58U: case 0x63U: case 0x67U: case 0x79U: case 0x82U:
        case 0x85U: case 0x93U: case 0xA3U: case 0xB3U: case 0xC3U: case 0xC6U:
        case 0xD3U: case 0xE5U:
        case kRspFpsInitOk: case kRspFpsMode: case 0x33U: case 0x36U: case kRspCancelOk:
        case kRspEnrollOk: case kRspIdentifyOk: case kRspVerifyOk: case 0x76U:
        case 0x78U: case kRspDeleteUserOk: case kRspDeleteAllOk:
        case kRspPowerDownReady: case 0xB2U:
            return true;
        default:
            return false;
    }
}

}

NTIDSynapticsMocSensor::~NTIDSynapticsMocSensor() { close(); }

const NTIDSensorDescriptor &NTIDSynapticsMocSensor::staticDescriptor() {
    static const NTIDSensorDescriptor desc {"synaptics",
                                            "Synaptics FS7604 USB Fingerprint Sensor",
                                            "Synaptics",
                                            {{kSynapticsVendorID, kSynapticsProductID}},
                                            kNTIDSensorCapMatchOnChip,
                                            kEnrollTargetSamples};
    return desc;
}

const NTIDSensorDescriptor &NTIDSynapticsMocSensor::descriptor() const { return staticDescriptor(); }

bool NTIDSynapticsMocSensor::findPresentDevice(NTIDUSBDeviceInfo *infoOut) {
    const auto devices = NTIDUSBDevice::enumerateDevices(kSynapticsVendorID, kSynapticsProductID);
    if (devices.empty())
        return false;
    if (infoOut)
        *infoOut = devices.front();
    return true;
}

bool NTIDSynapticsMocSensor::probe(std::string *detailOut) const {
    NTIDUSBDeviceInfo info {};
    if (!findPresentDevice(&info))
        return false;
    if (detailOut) {
        char buf[160];
        snprintf(buf,
                 sizeof(buf),
                 "USB %04x:%04x @ 0x%08x%s%s",
                 info.vendorID,
                 info.productID,
                 info.locationID,
                 info.productName.empty() ? "" : " ",
                 info.productName.c_str());
        *detailOut = buf;
    }
    return true;
}

void NTIDSynapticsMocSensor::logMsg(const char *fmt, ...) const {
    if (!options_.verbose && !callbacks_.onLog)
        return;
    char buf[320];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (callbacks_.onLog)
        callbacks_.onLog(std::string("[synaptics] ") + buf);
    else if (options_.verbose)
        fprintf(stderr, "[synaptics] %s\n", buf);
}

std::string NTIDSynapticsMocSensor::makeUserTag(uint32_t uid, const uint8_t uuid[16]) {
    char tag[48] {};
    snprintf(tag, sizeof(tag), "NTID1-%08X-", uid);
    std::string result(tag);
    result.reserve(47U);
    for (size_t i = 0; i < 16U; i++) {
        result.push_back(hexDigit(static_cast<uint8_t>(uuid[i] >> 4)));
        result.push_back(hexDigit(uuid[i]));
    }
    return result;
}

bool NTIDSynapticsMocSensor::parseUserTag(const uint8_t *data, size_t size, uint32_t &uidOut, uint8_t uuidOut[16]) {
    static constexpr char prefix[] = "NTID1-";
    if (!data || size != 47U || memcmp(data, prefix, sizeof(prefix) - 1U) != 0 || data[14] != '-')
        return false;

    uint32_t uid = 0;
    for (size_t i = 6; i < 14; i++) {
        uint8_t nibble = 0;
        if (!parseHexDigit(static_cast<char>(data[i]), nibble))
            return false;
        uid = (uid << 4) | nibble;
    }
    uint8_t uuid[16] {};
    size_t off = 15;
    for (size_t i = 0; i < 16U; i++) {
        uint8_t hi = 0;
        uint8_t lo = 0;
        if (!parseHexDigit(static_cast<char>(data[off++]), hi) || !parseHexDigit(static_cast<char>(data[off++]), lo))
            return false;
        uuid[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    uidOut = uid;
    memcpy(uuidOut, uuid, sizeof(uuid));
    return true;
}

std::vector<uint8_t> NTIDSynapticsMocSensor::encodeTemplateBlob(uint8_t fingerID, const std::string &userTag) {
    if (userTag.empty() || userTag.size() > 100U)
        return {};
    std::vector<uint8_t> out;
    out.reserve(7U + userTag.size());
    out.insert(out.end(), {'N', 'T', 'S', 'Y', 1U, fingerID, static_cast<uint8_t>(userTag.size())});
    out.insert(out.end(), userTag.begin(), userTag.end());
    return out;
}

bool NTIDSynapticsMocSensor::decodeTemplateBlob(const std::vector<uint8_t> &blob,
                                                uint8_t &fingerIDOut,
                                                std::string &userTagOut) {
    static constexpr uint8_t magic[] {'N', 'T', 'S', 'Y', 1U};
    if (blob.size() < 7U || memcmp(blob.data(), magic, sizeof(magic)) != 0)
        return false;
    const uint8_t tagSize = blob[6];
    if (tagSize == 0 || blob.size() != 7U + tagSize)
        return false;
    fingerIDOut = blob[5];
    userTagOut.assign(reinterpret_cast<const char *>(blob.data() + 7U), tagSize);
    uint32_t uid = 0;
    uint8_t uuid[16] {};
    return parseUserTag(reinterpret_cast<const uint8_t *>(userTagOut.data()), userTagOut.size(), uid, uuid);
}

bool NTIDSynapticsMocSensor::readFirmwareVersion(std::string *errorOut) {
    uint8_t command = kFirmwareGetVersion;
    if (!usb_.bulkWrite(&command, sizeof(command), 1000U, errorOut))
        return false;

    uint8_t reply[64] {};
    size_t got = 0;
    bool timedOut = false;
    if (!usb_.bulkRead(reply, sizeof(reply), got, 1500U, &timedOut, errorOut) || got < 28U) {
        if (errorOut && errorOut->empty())
            *errorOut = timedOut ? "Synaptics firmware version query timed out" : "short Synaptics firmware version reply";
        return false;
    }
    if (readLE16(reply) != 0U) {
        if (errorOut)
            *errorOut = "Synaptics firmware rejected version query";
        return false;
    }

    char version[64] {};
    snprintf(version,
             sizeof(version),
             "%u.%u build %u",
             static_cast<unsigned int>(reply[10]),
             static_cast<unsigned int>(reply[11]),
             static_cast<unsigned int>(readLE32(reply + 6)));
    firmware_ = version;
    char serial[13] {};
    for (size_t i = 0; i < 6U; i++) {
        serial[i * 2U] = hexDigit(static_cast<uint8_t>(reply[18U + i] >> 4));
        serial[i * 2U + 1U] = hexDigit(reply[18U + i]);
    }
    serial_ = serial;
    return true;
}

bool NTIDSynapticsMocSensor::sendMessage(uint8_t messageID,
                                        const uint8_t *payload,
                                        size_t payloadSize,
                                        uint8_t &sequenceOut,
                                        std::string *errorOut) {
    if (payloadSize > kBmktMaxPayload || (payloadSize > 0 && !payload)) {
        if (errorOut)
            *errorOut = "invalid BMKT payload size";
        return false;
    }
    sequence_ = static_cast<uint8_t>(sequence_ + 1U);
    if (sequence_ == 0)
        sequence_ = 1U;
    sequenceOut = sequence_;

    std::vector<uint8_t> packet(1U + kBmktHeaderSize + payloadSize);
    packet[0] = kFirmwareAceCommand;
    packet[1] = kBmktMessageHeader;
    packet[2] = sequenceOut;
    packet[3] = messageID;
    packet[4] = static_cast<uint8_t>(payloadSize);
    if (payloadSize > 0)
        memcpy(packet.data() + 5U, payload, payloadSize);
    return usb_.bulkWrite(packet.data(), packet.size(), 1500U, errorOut);
}

bool NTIDSynapticsMocSensor::sendRawCommand(uint8_t command, std::string *errorOut) {
    return usb_.bulkWrite(&command, sizeof(command), 1000U, errorOut);
}

bool NTIDSynapticsMocSensor::readMessage(Message &messageOut,
                                         uint32_t timeoutMs,
                                         bool *timedOut,
                                         std::string *errorOut) {
    if (timedOut)
        *timedOut = false;
    uint8_t raw[512] {};
    size_t got = 0;
    bool didTimeout = false;
    if (!usb_.bulkRead(raw, sizeof(raw), got, timeoutMs, &didTimeout, errorOut)) {
        if (timedOut)
            *timedOut = didTimeout;
        return false;
    }
    if (got < 2U + kBmktHeaderSize || raw[2] != kBmktMessageHeader) {
        if (errorOut)
            *errorOut = "malformed Synaptics BMKT reply header";
        return false;
    }
    const uint8_t payloadSize = raw[5];
    if (static_cast<size_t>(payloadSize) > got - 2U - kBmktHeaderSize) {
        if (errorOut)
            *errorOut = "truncated Synaptics BMKT reply";
        return false;
    }

    messageOut = {};
    messageOut.sequence = raw[3];
    messageOut.id = raw[4];
    messageOut.payload.assign(raw + 6U, raw + 6U + payloadSize);
    messageOut.complete = isCompleteResponse(messageOut.id);
    if (!messageOut.payload.empty() && (messageOut.id == kRspEnrollFail || messageOut.id == kRspIdentifyFail ||
                                        messageOut.id == kRspVerifyFail || messageOut.id == 0x12U ||
                                        messageOut.id == 0x22U || messageOut.id == 0x32U || messageOut.id == 0x35U ||
                                        messageOut.id == 0x43U || messageOut.id == 0x79U || messageOut.id == 0x82U ||
                                        messageOut.id == 0x85U || messageOut.id == 0xA3U || messageOut.id == 0xB3U ||
                                        messageOut.id == 0xC3U || messageOut.id == 0xC6U || messageOut.id == 0xD3U ||
                                        messageOut.id == 0xE5U)) {
        if (messageOut.payload.size() != 2U) {
            if (errorOut)
                *errorOut = "malformed Synaptics BMKT error response";
            return false;
        }
        messageOut.result = readBE16(messageOut.payload.data());
    }
    if (messageOut.id == kRspGeneralError && messageOut.payload.size() >= 2U)
        messageOut.result = readBE16(messageOut.payload.data());
    return true;
}

bool NTIDSynapticsMocSensor::waitForAsyncMessage(uint64_t opId,
                                                std::string *errorOut,
                                                uint32_t timeoutMs) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    uint8_t interrupt[7] {};
    while (!stopWorker_.load() && !sleepRequested_.load() && (opId == 0 || activeOpId_.load() == opId)) {
        if (timeoutMs > 0U && std::chrono::steady_clock::now() >= deadline) {
            if (errorOut)
                *errorOut = "timed out waiting for a Synaptics asynchronous response";
            return false;
        }
        size_t got = 0;
        bool timedOut = false;
        std::string localError;
        logMsg("waiting for interrupt event op=%llu", static_cast<unsigned long long>(opId));
        if (!usb_.interruptRead(interrupt, sizeof(interrupt), got, kReplySliceMs, &timedOut, &localError)) {
            if (timedOut)
                continue;
            if (errorOut)
                *errorOut = localError.empty() ? "Synaptics interrupt read failed" : localError;
            return false;
        }
        if (got > 0U) {
            char packet[96] {};
            size_t off = 0;
            for (size_t i = 0; i < std::min(got, sizeof(interrupt)); i++)
                off += static_cast<size_t>(snprintf(packet + off, sizeof(packet) - off, "%s%02x", i ? " " : "", interrupt[i]));
            logMsg("interrupt event op=%llu bytes=%zu data=%s",
                   static_cast<unsigned long long>(opId), got, packet);
        }
        if (got > 0 && (interrupt[0] & kAsyncMessagePending) != 0U)
            return true;
    }
    return false;
}

bool NTIDSynapticsMocSensor::readMatchingResponse(uint8_t sequence,
                                                  uint64_t opId,
                                                  Message &messageOut,
                                                  std::string *errorOut) {
    for (;;) {
        if (opId != 0 && (stopWorker_.load() || sleepRequested_.load() || activeOpId_.load() != opId))
            return false;

        Message message;
        bool timedOut = false;
        std::string localError;
        if (!readMessage(message, kReplySliceMs, &timedOut, &localError)) {
            if (timedOut)
                continue;
            if (errorOut)
                *errorOut = localError.empty() ? "Synaptics BMKT reply read failed" : localError;
            return false;
        }
        logMsg("BMKT response seq=%u id=0x%02x bytes=%zu result=%u",
               message.sequence, message.id, message.payload.size(), message.result);

        if (message.id == kRspFingerEvent && message.sequence == 0U) {
            if (message.payload.size() != 1U) {
                if (errorOut)
                    *errorOut = "malformed Synaptics finger event";
                return false;
            }
            if (message.payload[0] == 1U) {
                if (callbacks_.onFingerDown)
                    callbacks_.onFingerDown();
            } else if (callbacks_.onFingerUp) {
                callbacks_.onFingerUp();
            }
            if (!waitForAsyncMessage(opId, errorOut, opId == 0 ? kAsyncResponseTimeoutMs : 0U))
                return false;
            if (!sendRawCommand(kFirmwareAsyncRead, errorOut))
                return false;
            continue;
        }
        if (message.id == kRspGeneralError && message.sequence == 0U) {
            if (errorOut) {
                char error[96];
                snprintf(error, sizeof(error), "Synaptics BMKT general error %u", message.result);
                *errorOut = error;
            }
            return false;
        }
        if (message.sequence != sequence) {
            logMsg("ignoring BMKT sequence %u while waiting for %u", message.sequence, sequence);
            if (!waitForAsyncMessage(opId, errorOut, opId == 0 ? kAsyncResponseTimeoutMs : 0U))
                return false;
            if (!sendRawCommand(kFirmwareAsyncRead, errorOut))
                return false;
            continue;
        }
        messageOut = std::move(message);
        return true;
    }
}

bool NTIDSynapticsMocSensor::requestNextResponse(uint8_t sequence,
                                                 uint64_t opId,
                                                 Message &messageOut,
                                                 std::string *errorOut) {
    if (!waitForAsyncMessage(opId, errorOut, opId == 0 ? kAsyncResponseTimeoutMs : 0U)) {
        return false;
    }
    if (!sendRawCommand(kFirmwareAsyncRead, errorOut))
        return false;
    return readMatchingResponse(sequence, opId, messageOut, errorOut);
}

bool NTIDSynapticsMocSensor::sendCancel(std::string *errorOut) {
    uint8_t sequence = 0;
    if (!sendMessage(kCmdCancel, nullptr, 0U, sequence, errorOut))
        return false;
    bool requestAsync = false;
    for (unsigned int attempt = 0; attempt < 8U; attempt++) {
        if (requestAsync) {
            if (!waitForAsyncMessage(0, errorOut, kCancelTimeoutMs) ||
                !sendRawCommand(kFirmwareAsyncRead, errorOut))
                return false;
        }
        Message response;
        bool timedOut = false;
        if (!readMessage(response, 500U, &timedOut, errorOut)) {
            if (timedOut) {
                requestAsync = true;
                continue;
            }
            return false;
        }
        if (response.sequence == 0U && response.id == kRspFingerEvent) {
            requestAsync = true;
            continue;
        }
        if (response.sequence != sequence) {
            requestAsync = true;
            continue;
        }
        if (response.id == kRspCancelOk)
            return true;
        if (errorOut)
            *errorOut = "Synaptics sensor rejected BMKT cancellation";
        return false;
    }
    if (errorOut)
        *errorOut = "Synaptics BMKT cancellation timed out";
    return false;
}

bool NTIDSynapticsMocSensor::initHardware(std::string *errorOut) {
    NTIDUSBDeviceInfo info {};
    if (!findPresentDevice(&info)) {
        if (errorOut)
            *errorOut = "Synaptics 06CB:00DF sensor not detected";
        return false;
    }
    if (!usb_.open(kSynapticsVendorID,
                   kSynapticsProductID,
                   kSynapticsInterface,
                   kEndpointRequest,
                   kEndpointReply,
                   errorOut,
                   0U,
                   kEndpointInterrupt))
        return false;

    if (!readFirmwareVersion(errorOut)) {
        usb_.close();
        return false;
    }

    uint8_t sequence = 0;
    if (!sendMessage(kCmdFpsInit, nullptr, 0U, sequence, errorOut)) {
        usb_.close();
        return false;
    }
    Message response;
    if (!readMatchingResponse(sequence, 0, response, errorOut)) {
        usb_.close();
        return false;
    }
    if (response.sequence != sequence ||
        (response.id != kRspFpsInitOk && !(response.id == 0x12U && response.result == kBmktAlreadyInitialized))) {
        if (response.id == 0x12U && response.result == kBmktSystemBusy) {
            std::string ignored;
            (void)sendCancel(&ignored);
            sequence = 0;
            if (sendMessage(kCmdFpsInit, nullptr, 0U, sequence, &ignored) &&
                readMatchingResponse(sequence, 0, response, &ignored) && response.sequence == sequence &&
                response.id == kRspFpsInitOk) {
                // Sensor was busy with an earlier incomplete operation; the retry initialized it.
            } else {
                if (errorOut)
                    *errorOut = ignored.empty() ? "Synaptics sensor initialization failed after cancelling busy operation" : ignored;
                usb_.close();
                return false;
            }
        } else {
            if (errorOut) {
                char error[128];
                snprintf(error, sizeof(error), "Synaptics sensor initialization failed (reply 0x%02x, result %u)",
                         response.id, response.result);
                *errorOut = error;
            }
            usb_.close();
            return false;
        }
    }

    return true;
}

void NTIDSynapticsMocSensor::shutdownHardware() {
    if (usb_.isOpen() && !sleepRequested_.load() && !stopWorker_.load()) {
        uint8_t sequence = 0;
        std::string err;
        if (sendMessage(kCmdPowerDown, nullptr, 0U, sequence, &err)) {
            Message response;
            bool timedOut = false;
            if (!readMessage(response, 300U, &timedOut, &err) && !timedOut)
                logMsg("power-down reply failed: %s", err.c_str());
        }
    }
    usb_.close();
}

bool NTIDSynapticsMocSensor::open(const NTIDSensorInitOptions &options,
                                  const NTIDSensorCallbacks &callbacks,
                                  std::string *errorOut) {
    if (opened_.load())
        return true;
    options_ = options;
    callbacks_ = callbacks;
    stopWorker_.store(false);
    sleepRequested_.store(false);
    needsReinit_.store(false);
    if (!initHardware(errorOut))
        return false;
    opened_.store(true);
    worker_ = std::thread(&NTIDSynapticsMocSensor::workerLoop, this);
    logMsg("opened USB %04x:%04x firmware %s", kSynapticsVendorID, kSynapticsProductID, firmware_.c_str());
    return true;
}

void NTIDSynapticsMocSensor::close() {
    if (!opened_.exchange(false) && !worker_.joinable()) {
        usb_.close();
        return;
    }
    stopWorker_.store(true);
    activeOpId_.store(0);
    activeMode_.store(OpMode::Idle);
    usb_.abortTransfers();
    opCv_.notify_all();
    if (worker_.joinable())
        worker_.join();
    {
        std::lock_guard<std::mutex> lock(usbMutex_);
        shutdownHardware();
    }
    callbacks_ = {};
}

bool NTIDSynapticsMocSensor::isOpen() const { return opened_.load(); }

std::string NTIDSynapticsMocSensor::serialNumber() const { return serial_; }

std::string NTIDSynapticsMocSensor::statusSummary() const {
    char buf[192] {};
    snprintf(buf,
             sizeof(buf),
             "Synaptics FS7604 USB %04x:%04x fw=%s",
             kSynapticsVendorID,
             kSynapticsProductID,
             firmware_.empty() ? "unknown" : firmware_.c_str());
    return buf;
}

bool NTIDSynapticsMocSensor::startEnroll(uint64_t opId,
                                         uint32_t uid,
                                         const uint8_t identityUUID[16],
                                         std::string *errorOut) {
    if (!opened_.load() || opId == 0 || !identityUUID || activeOpId_.load() != 0) {
        if (errorOut)
            *errorOut = "Synaptics sensor is not open or another operation is active";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        enrollUID_ = uid;
        memcpy(enrollUUID_, identityUUID, sizeof(enrollUUID_));
        activeMode_.store(OpMode::Enroll);
        activeOpId_.store(opId);
    }
    opCv_.notify_all();
    return true;
}

bool NTIDSynapticsMocSensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!opened_.load() || activeOpId_.load() != opId || activeMode_.load() != OpMode::Enroll) {
        if (errorOut)
            *errorOut = "no matching Synaptics enrollment operation";
        return false;
    }
    return true;
}

bool NTIDSynapticsMocSensor::startMatch(uint64_t opId,
                                        const std::vector<NTIDIdentityBlob> &gallery,
                                        bool extendEnroll,
                                        bool,
                                        std::string *errorOut) {
    if (!opened_.load() || opId == 0 || activeOpId_.load() != 0) {
        if (errorOut)
            *errorOut = "Synaptics sensor is not open or another operation is active";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        matchGallery_ = gallery;
        matchIsExtendEnroll_ = extendEnroll;
        activeMode_.store(OpMode::Match);
        activeOpId_.store(opId);
    }
    opCv_.notify_all();
    return true;
}

bool NTIDSynapticsMocSensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!opened_.load() || opId == 0 || activeOpId_.load() != 0) {
        if (errorOut)
            *errorOut = "Synaptics sensor is not open or another operation is active";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        activeMode_.store(OpMode::Presence);
        activeOpId_.store(opId);
    }
    opCv_.notify_all();
    return true;
}

void NTIDSynapticsMocSensor::cancelOperation(uint64_t opId) {
    if (opId == 0 || activeOpId_.load() == opId) {
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        needsReinit_.store(true);
        usb_.abortInterruptRead();
        opCv_.notify_all();
    }
}

void NTIDSynapticsMocSensor::onIdentityRemoved(uint32_t uid,
                                               const uint8_t uuid[16],
                                               const std::vector<uint8_t> &templateBlob) {
    if (!opened_.load() || !usb_.isOpen())
        return;
    uint8_t fingerID = 1U;
    std::string userTag;
    if (!decodeTemplateBlob(templateBlob, fingerID, userTag))
        userTag = makeUserTag(uid, uuid);
    std::vector<uint8_t> payload;
    payload.reserve(1U + userTag.size());
    payload.push_back(fingerID);
    payload.insert(payload.end(), userTag.begin(), userTag.end());
    std::lock_guard<std::mutex> lock(usbMutex_);
    uint8_t sequence = 0;
    std::string err;
    if (!sendMessage(kCmdDeleteUser, payload.data(), payload.size(), sequence, &err)) {
        logMsg("delete identity command failed: %s", err.c_str());
        return;
    }
    Message response;
    bool ok = readMatchingResponse(sequence, 0, response, &err);
    while (ok && response.sequence == sequence && response.id == kRspDeleteProgress)
        ok = requestNextResponse(sequence, 0, response, &err);
    if (!ok || response.sequence != sequence ||
        (response.id != kRspDeleteUserOk && !(response.id == 0x82U && response.result == kBmktDatabaseEmpty)))
        logMsg("delete identity response failed: %s", err.c_str());
}

void NTIDSynapticsMocSensor::onAllIdentitiesCleared() {
    if (!opened_.load() || !usb_.isOpen())
        return;
    std::lock_guard<std::mutex> lock(usbMutex_);
    uint8_t sequence = 0;
    std::string err;
    if (!sendMessage(kCmdDeleteAll, nullptr, 0U, sequence, &err)) {
        logMsg("clear storage command failed: %s", err.c_str());
        return;
    }
    Message response;
    bool ok = readMatchingResponse(sequence, 0, response, &err);
    while (ok && response.sequence == sequence && response.id == kRspDeleteProgress)
        ok = requestNextResponse(sequence, 0, response, &err);
    if (!ok || response.sequence != sequence || response.id != kRspDeleteAllOk)
        logMsg("clear storage response failed: %s", err.c_str());
}

void NTIDSynapticsMocSensor::prepareForSleep() {
    sleepRequested_.store(true);
    activeOpId_.store(0);
    activeMode_.store(OpMode::Idle);
    needsReinit_.store(false);
    usb_.abortTransfers();
    opCv_.notify_all();
}

void NTIDSynapticsMocSensor::handleWake() {
    sleepRequested_.store(false);
    needsReinit_.store(true);
    opCv_.notify_all();
}

void NTIDSynapticsMocSensor::finishOperation(uint64_t opId) {
    if (activeOpId_.load() == opId) {
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
    }
    opCv_.notify_all();
}

void NTIDSynapticsMocSensor::runEnroll(uint64_t opId) {
    uint32_t uid = 0;
    uint8_t uuid[16] {};
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        uid = enrollUID_;
        memcpy(uuid, enrollUUID_, sizeof(uuid));
    }
    const std::string userTag = makeUserTag(uid, uuid);
    std::vector<uint8_t> payload;
    payload.reserve(userTag.size() + 2U);
    payload.push_back(0U); // No backup database.
    payload.push_back(1U); // One template per NativeTouchID identity.
    payload.insert(payload.end(), userTag.begin(), userTag.end());

    std::lock_guard<std::mutex> usbLock(usbMutex_);
    uint8_t sequence = 0;
    std::string err;
    if (!sendMessage(kCmdEnroll, payload.data(), payload.size(), sequence, &err)) {
        if (callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, err);
        finishOperation(opId);
        return;
    }
    Message response;
    if (!readMatchingResponse(sequence, opId, response, &err)) {
        if (activeOpId_.load() == opId && callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, err.empty() ? "Synaptics enrollment stopped" : err);
        std::string cancelError;
        if (!sendCancel(&cancelError)) {
            needsReinit_.store(true);
            logMsg("enrollment cleanup after initial response failure failed: %s", cancelError.c_str());
        }
        finishOperation(opId);
        return;
    }

    uint32_t reportedSamples = 0;
    for (;;) {
        if (response.id == kRspEnrollReady) {
            if (callbacks_.onEnrollProgress)
                callbacks_.onEnrollProgress(opId, 0U, kEnrollTargetSamples);
        } else if (response.id == kRspEnrollReport && !response.payload.empty()) {
            const uint32_t percent = response.payload[0];
            const uint32_t completed = std::min(kEnrollTargetSamples,
                                                (percent * kEnrollTargetSamples + 99U) /
                                                    100U);
            logMsg("enroll report op=%llu progress=%u%% samples=%u/%u previous=%u",
                   static_cast<unsigned long long>(opId), percent, completed, kEnrollTargetSamples, reportedSamples);
            if (percent < 100U && completed <= reportedSamples) {
                // BMKT only exposes a percentage here. When a capture leaves
                // that percentage unchanged, ask the UI for more coverage so
                // the user is prompted to shift toward the fingerprint edges.
                if (callbacks_.onCaptureFeedback)
                    callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::InsufficientArea);
            } else if (completed > reportedSamples && callbacks_.onEnrollProgress) {
                callbacks_.onEnrollProgress(opId, completed, kEnrollTargetSamples);
            }
            reportedSamples = std::max(reportedSamples, completed);
        } else if (response.id == kRspCaptureComplete) {
            logMsg("enroll capture complete op=%llu", static_cast<unsigned long long>(opId));
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
        } else if (response.id == kRspEnrollOk) {
            if (response.payload.size() < 2U) {
                if (callbacks_.onEnrollFailed)
                    callbacks_.onEnrollFailed(opId, "Synaptics enrollment returned an invalid template record");
                break;
            }
            const uint8_t fingerID = response.payload[0];
            const std::string returnedTag(reinterpret_cast<const char *>(response.payload.data() + 1U),
                                          response.payload.size() - 1U);
            if (returnedTag != userTag) {
                if (callbacks_.onEnrollFailed)
                    callbacks_.onEnrollFailed(opId, "Synaptics enrollment returned a different identity tag");
                break;
            }
            std::vector<uint8_t> blob = encodeTemplateBlob(fingerID, userTag);
            if (blob.empty()) {
                if (callbacks_.onEnrollFailed)
                    callbacks_.onEnrollFailed(opId, "could not persist Synaptics identity mapping");
                break;
            }
            if (callbacks_.onEnrollCompleted)
                callbacks_.onEnrollCompleted(opId, blob);
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            finishOperation(opId);
            return;
        } else if (response.id == kRspEnrollFail) {
            if (response.result == kBmktSensorStimulusError || response.result == kBmktFeatureExtractFail ||
                response.result == kBmktInvalidImage) {
                if (callbacks_.onCaptureFeedback)
                    callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
            }
            if (callbacks_.onEnrollFailed) {
                char failure[128];
                snprintf(failure, sizeof(failure), "Synaptics enrollment failed (%u)", response.result);
                callbacks_.onEnrollFailed(opId, failure);
            }
            break;
        } else if (response.complete) {
            if (callbacks_.onEnrollFailed)
                callbacks_.onEnrollFailed(opId, "unexpected final response from Synaptics sensor");
            break;
        }

        if (!requestNextResponse(sequence, opId, response, &err)) {
            if (activeOpId_.load() == opId && callbacks_.onEnrollFailed)
                callbacks_.onEnrollFailed(opId, err.empty() ? "Synaptics enrollment stopped" : err);
            std::string cancelError;
            if (!sendCancel(&cancelError)) {
                needsReinit_.store(true);
                logMsg("enrollment cleanup after response wait failure failed: %s", cancelError.c_str());
            }
            finishOperation(opId);
            return;
        }
    }
    if (callbacks_.onFingerUp)
        callbacks_.onFingerUp();
    finishOperation(opId);
}

void NTIDSynapticsMocSensor::runMatch(uint64_t opId) {
    std::vector<NTIDIdentityBlob> gallery;
    bool extendEnroll = false;
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        gallery = matchGallery_;
        extendEnroll = matchIsExtendEnroll_;
    }
    if (gallery.empty()) {
        if (callbacks_.onNoMatch)
            callbacks_.onNoMatch(opId);
        finishOperation(opId);
        return;
    }

    std::string extendUserTag;
    if (extendEnroll) {
        uint8_t fingerID = 0;
        if (gallery.size() != 1U || !decodeTemplateBlob(gallery.front().data, fingerID, extendUserTag)) {
            logMsg("extend-enroll target identity has no valid Synaptics user tag");
            if (callbacks_.onNoMatch)
                callbacks_.onNoMatch(opId);
            finishOperation(opId);
            return;
        }
    }

    std::lock_guard<std::mutex> usbLock(usbMutex_);
    for (;;) {
        if (activeOpId_.load() != opId || stopWorker_.load() || sleepRequested_.load())
            break;

        uint8_t sequence = 0;
        std::string err;
        const uint8_t requestID = extendEnroll ? kCmdVerifyUser : kCmdIdentify;
        const uint8_t *requestPayload = extendEnroll
                                            ? reinterpret_cast<const uint8_t *>(extendUserTag.data())
                                            : nullptr;
        const size_t requestPayloadSize = extendEnroll ? extendUserTag.size() : 0U;
        if (!sendMessage(requestID, requestPayload, requestPayloadSize, sequence, &err)) {
            logMsg("%s request failed: %s", extendEnroll ? "extend-enroll verify" : "identify", err.c_str());
            finishOperation(opId);
            return;
        }

        Message response;
        if (!readMatchingResponse(sequence, opId, response, &err)) {
            if (activeOpId_.load() != opId)
                (void)sendCancel(nullptr);
            else
                logMsg("identify failed: %s", err.c_str());
            finishOperation(opId);
            return;
        }

        bool retryExtendEnroll = false;
        for (;;) {
            if (response.id == kRspIdentifyReady || response.id == kRspVerifyReady) {
                if (callbacks_.onFingerDown)
                    callbacks_.onFingerDown();
            } else if (response.id == kRspCaptureComplete) {
                if (callbacks_.onFingerUp)
                    callbacks_.onFingerUp();
            } else if (response.id == kRspIdentifyOk || response.id == kRspVerifyOk) {
                bool matched = false;
                if (response.payload.size() >= 4U) {
                    const uint8_t fingerID = response.payload[2];
                    const uint8_t *tagData = response.payload.data() + 3U;
                    const size_t tagSize = response.payload.size() - 3U;
                    uint32_t uid = 0;
                    uint8_t uuid[16] {};
                    if (parseUserTag(tagData, tagSize, uid, uuid)) {
                        for (const NTIDIdentityBlob &identity : gallery) {
                            if (identity.uid == uid && memcmp(identity.uuid, uuid, sizeof(uuid)) == 0) {
                                uint8_t storedFinger = 0;
                                std::string storedTag;
                                if (decodeTemplateBlob(identity.data, storedFinger, storedTag) &&
                                    storedFinger == fingerID &&
                                    storedTag == std::string(reinterpret_cast<const char *>(tagData), tagSize)) {
                                    matched = true;
                                    if (callbacks_.onMatchResult)
                                        callbacks_.onMatchResult(opId, uid, uuid, nullptr);
                                    break;
                                }
                            }
                        }
                    }
                }
                if (matched) {
                    if (callbacks_.onFingerUp)
                        callbacks_.onFingerUp();
                    if (extendEnroll) {
                        // The bridge keeps an extend-enroll match operation open
                        // until BiometricKitUI cancels it. Each accepted touch
                        // adds coverage, so keep listening after reporting this
                        // match instead of disarming after the center sample.
                        logMsg("extend-enroll sample matched; keeping operation armed op=%llu",
                               static_cast<unsigned long long>(opId));
                        retryExtendEnroll = true;
                        break;
                    }
                    finishOperation(opId);
                    return;
                }
                logMsg("identify returned an identity that is not in the active gallery");
                if (extendEnroll) {
                    if (callbacks_.onCaptureFeedback)
                        callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::InsufficientArea);
                    if (callbacks_.onFingerUp)
                        callbacks_.onFingerUp();
                    retryExtendEnroll = true;
                    break;
                }
                if (callbacks_.onNoMatch)
                    callbacks_.onNoMatch(opId);
                finishOperation(opId);
                return;
            } else if (response.id == kRspIdentifyFail || response.id == kRspVerifyFail) {
                const bool insufficientCapture = response.result == kBmktSensorStimulusError ||
                                                 response.result == kBmktFeatureExtractFail ||
                                                 response.result == kBmktInvalidImage;
                logMsg("identify failed op=%llu result=%u extendEnroll=%u",
                       static_cast<unsigned long long>(opId), response.result, extendEnroll ? 1U : 0U);
                if (extendEnroll && (response.result == kBmktNoMatch || insufficientCapture)) {
                    if (callbacks_.onCaptureFeedback) {
                        callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::InsufficientArea);
                    }
                    if (callbacks_.onFingerUp)
                        callbacks_.onFingerUp();
                    retryExtendEnroll = true;
                    break;
                }
                if (insufficientCapture && callbacks_.onCaptureFeedback)
                    callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
                if (callbacks_.onNoMatch)
                    callbacks_.onNoMatch(opId);
                if (callbacks_.onFingerUp)
                    callbacks_.onFingerUp();
                finishOperation(opId);
                return;
            }

            if (response.complete)
                break;
            if (!requestNextResponse(sequence, opId, response, &err)) {
                if (activeOpId_.load() != opId)
                    (void)sendCancel(nullptr);
                else
                    logMsg("identify response wait failed: %s", err.c_str());
                finishOperation(opId);
                return;
            }
        }

        if (!retryExtendEnroll) {
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            finishOperation(opId);
            return;
        }
        logMsg("extend-enroll verification is asking for more fingerprint coverage op=%llu",
               static_cast<unsigned long long>(opId));
    }
    finishOperation(opId);
}

void NTIDSynapticsMocSensor::runPresence(uint64_t opId) {
    bool present = false;
    std::lock_guard<std::mutex> usbLock(usbMutex_);
    while (activeOpId_.load() == opId && !stopWorker_.load() && !sleepRequested_.load()) {
        uint8_t sequence = 0;
        std::string err;
        if (!sendMessage(kCmdGetFpsMode, nullptr, 0U, sequence, &err)) {
            logMsg("finger presence query failed: %s", err.c_str());
            break;
        }
        Message response;
        if (!readMatchingResponse(sequence, opId, response, &err) || response.sequence != sequence ||
            response.id != kRspFpsMode || response.payload.size() != 4U) {
            logMsg("unexpected finger presence reply: %s", err.c_str());
            break;
        }
        const bool nowPresent = response.payload[3] != 0U;
        if (nowPresent && !present && callbacks_.onFingerDown)
            callbacks_.onFingerDown();
        if (!nowPresent && present && callbacks_.onFingerUp) {
            callbacks_.onFingerUp();
            break;
        }
        present = nowPresent;
        usleep(150000U);
    }
    if (present && callbacks_.onFingerUp)
        callbacks_.onFingerUp();
    finishOperation(opId);
}

void NTIDSynapticsMocSensor::workerLoop() {
    uint32_t backoffMs = 250U;
    while (!stopWorker_.load()) {
        if (sleepRequested_.load()) {
            {
                std::lock_guard<std::mutex> usbLock(usbMutex_);
                shutdownHardware();
            }
            std::unique_lock<std::mutex> lock(opMutex_);
            opCv_.wait_for(lock, std::chrono::milliseconds(200), [this]() {
                return stopWorker_.load() || !sleepRequested_.load();
            });
            continue;
        }

        if (needsReinit_.load() || !usb_.isOpen()) {
            std::string err;
            bool ok = false;
            {
                std::lock_guard<std::mutex> usbLock(usbMutex_);
                shutdownHardware();
                ok = initHardware(&err);
            }
            needsReinit_.store(false);
            if (!ok) {
                logMsg("reinitialize failed: %s", err.c_str());
                std::unique_lock<std::mutex> lock(opMutex_);
                opCv_.wait_for(lock, std::chrono::milliseconds(backoffMs), [this]() {
                    return stopWorker_.load() || sleepRequested_.load();
                });
                backoffMs = std::min<uint32_t>(backoffMs * 2U, 5000U);
                continue;
            }
            backoffMs = 250U;
        }

        uint64_t opId = 0;
        OpMode mode = OpMode::Idle;
        {
            std::unique_lock<std::mutex> lock(opMutex_);
            opCv_.wait_for(lock, std::chrono::milliseconds(200), [this]() {
                return stopWorker_.load() || sleepRequested_.load() || needsReinit_.load() || activeOpId_.load() != 0;
            });
            if (stopWorker_.load() || sleepRequested_.load() || needsReinit_.load())
                continue;
            opId = activeOpId_.load();
            mode = activeMode_.load();
            if (opId == 0 || mode == OpMode::Idle)
                continue;
        }
        if (mode == OpMode::Enroll)
            runEnroll(opId);
        else if (mode == OpMode::Match)
            runMatch(opId);
        else if (mode == OpMode::Presence)
            runPresence(opId);
    }
}

bool NTIDSynapticsMocSensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    NTIDUSBDeviceInfo info {};
    if (!findPresentDevice(&info)) {
        if (errorOut)
            *errorOut = "Synaptics 06CB:00DF sensor not detected";
        return false;
    }

    NTIDSynapticsMocSensor probe;
    if (!probe.usb_.open(kSynapticsVendorID,
                         kSynapticsProductID,
                         kSynapticsInterface,
                         kEndpointRequest,
                         kEndpointReply,
                         errorOut,
                         0U,
                         kEndpointInterrupt))
        return false;
    const bool versionOk = probe.readFirmwareVersion(errorOut);
    probe.usb_.close();
    if (!versionOk)
        return false;
    char summary[192] {};
    snprintf(summary,
             sizeof(summary),
             "synaptics usb=%04x:%04x fw=%s serial=%s (read-only probe)",
             info.vendorID,
             info.productID,
             probe.firmware_.c_str(),
             probe.serial_.c_str());
    summaryOut = summary;
    return true;
}

bool NTIDSynapticsMocSensor::runStandaloneTool(const std::string &tool,
                                               const std::string &,
                                               std::string &outputOut,
                                               std::string *errorOut) const {
    if (tool == "probe" || tool == "status" || tool == "version")
        return probeHardwareSummary(outputOut, errorOut);
    if (errorOut)
        *errorOut = "supported Synaptics tools: probe, status, version";
    return false;
}
