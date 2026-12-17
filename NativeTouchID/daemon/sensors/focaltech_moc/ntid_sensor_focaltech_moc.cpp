//
// ntid_sensor_focaltech_moc.cpp
// NativeTouchID
//
// Match-on-Chip driver for FocalTech FT9349 / FT9xxx USB fingerprint sensors
// (protocol compatible with upstream libfprint focaltech_moc).
//

#include "ntid_sensor_focaltech_moc.hpp"

#include <algorithm>
#include <chrono>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace {

constexpr uint8_t kFrameMagic = 0x02U;
constexpr uint8_t kRespOk = 0x04U;
constexpr uint8_t kRespFull = 0x05U;
constexpr uint8_t kRespAltOk = 0x09U;

constexpr uint8_t kCmdPollFinger = 0x80U;
constexpr uint8_t kCmdRelease = 0x82U;
constexpr uint8_t kCmdCommitEnroll = 0xA3U;
constexpr uint8_t kCmdGetEnrollTimes = 0xA5U;
constexpr uint8_t kCmdCapture = 0xA6U;
constexpr uint8_t kCmdDeleteUid = 0xA8U;
constexpr uint8_t kCmdStartEnroll = 0xA9U;
constexpr uint8_t kCmdIdentify = 0xAAU;
constexpr uint8_t kCmdGetList = 0xABU;

constexpr uint8_t kCaptureErrNone = 0U;
constexpr uint8_t kCaptureErrQuality = 1U;
constexpr uint8_t kCaptureErrShort = 2U;
constexpr uint8_t kCaptureErrLeft = 3U;
constexpr uint8_t kCaptureErrRight = 4U;
constexpr uint8_t kCaptureErrNonFinger = 5U;
constexpr uint8_t kCaptureErrNoMove = 6U;

constexpr uint32_t kDefaultCmdTimeoutMs = 1500U;
constexpr uint32_t kCaptureCmdTimeoutMs = 3000U;
constexpr uint32_t kPollIntervalMs = 50U;
constexpr uint32_t kFingerUpDebounceMs = 80U;

constexpr uint8_t kBlobMagic[4] {'F', 'T', 'M', 'C'};
constexpr uint8_t kBlobVersion = 1U;
constexpr size_t kBlobSize = 4U + 1U + 32U;

bool failWith(std::string *errorOut, const std::string &message) {
    if (errorOut)
        *errorOut = message;
    return false;
}

uint8_t computeBcc(const uint8_t *data, size_t len) {
    uint8_t bcc = 0;
    for (size_t i = 0; i < len; i++)
        bcc ^= data[i];
    return bcc;
}

std::string bytesToHex(const uint8_t *data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2U);
    for (size_t i = 0; i < len; i++) {
        out.push_back(kHex[(data[i] >> 4) & 0x0FU]);
        out.push_back(kHex[data[i] & 0x0FU]);
    }
    return out;
}

} // namespace

const NTIDSensorDescriptor &NTIDFocaltechMocSensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc {
        "focaltech_moc",
        "FocalTech Match-on-Chip USB Fingerprint Sensor",
        "FocalTech",
        {
            {0x2808U, 0xA959U}, // FT9349 ESS
            {0x2808U, 0x9E48U},
            {0x2808U, 0xD979U},
            {0x2808U, 0xA27AU},
            {0x2808U, 0xA99AU},
            {0x2808U, 0xA57AU},
            {0x2808U, 0xA78AU},
            {0x2808U, 0xA97AU},
            {0x2808U, 0x1579U},
            {0x2808U, 0x077AU},
            {0x2808U, 0x079AU},
            {0x2808U, 0x5158U},
            {0x2808U, 0x6553U},
        },
        kNTIDSensorCapMatchOnChip,
        12U,
        "FTMOC000000000000001",
    };
    return kDesc;
}

NTIDFocaltechMocSensor::~NTIDFocaltechMocSensor() { close(); }

void NTIDFocaltechMocSensor::logMsg(const char *fmt, ...) const {
    char buf[384];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (callbacks_.onLog)
        callbacks_.onLog(std::string("[focaltech_moc] ") + buf);
    else if (options_.verbose)
        fprintf(stderr, "[focaltech_moc] %s\n", buf);
}

std::vector<uint8_t> NTIDFocaltechMocSensor::encodeTemplateBlob(const uint8_t hwUid[kHwUidLen]) {
    std::vector<uint8_t> blob;
    blob.reserve(kBlobSize);
    blob.insert(blob.end(), kBlobMagic, kBlobMagic + sizeof(kBlobMagic));
    blob.push_back(kBlobVersion);
    blob.insert(blob.end(), hwUid, hwUid + kHwUidLen);
    return blob;
}

bool NTIDFocaltechMocSensor::decodeTemplateBlob(const std::vector<uint8_t> &blob, uint8_t hwUidOut[kHwUidLen]) {
    if (blob.size() != kBlobSize)
        return false;
    if (memcmp(blob.data(), kBlobMagic, sizeof(kBlobMagic)) != 0 || blob[4] != kBlobVersion)
        return false;
    memcpy(hwUidOut, blob.data() + 5, kHwUidLen);
    return true;
}

NTIDCaptureFeedback NTIDFocaltechMocSensor::mapCaptureError(uint8_t errCode) {
    switch (errCode) {
    case kCaptureErrShort:
        return NTIDCaptureFeedback::TooShort;
    case kCaptureErrLeft:
    case kCaptureErrRight:
        return NTIDCaptureFeedback::InsufficientArea;
    case kCaptureErrNoMove:
        return NTIDCaptureFeedback::Moved;
    case kCaptureErrQuality:
    case kCaptureErrNonFinger:
    default:
        return NTIDCaptureFeedback::PoorQuality;
    }
}

bool NTIDFocaltechMocSensor::probe(std::string *detailOut) const {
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

bool NTIDFocaltechMocSensor::sendCommand(uint8_t cmd,
                                         const uint8_t *payload,
                                         uint16_t payloadLen,
                                         uint8_t &respCodeOut,
                                         std::vector<uint8_t> &respPayloadOut,
                                         uint32_t timeoutMs,
                                         std::string *errorOut) {
    respCodeOut = 0;
    respPayloadOut.clear();

    const uint16_t headerLen = static_cast<uint16_t>(payloadLen + 1U);
    std::vector<uint8_t> tx(4U + headerLen, 0U);
    tx[0] = kFrameMagic;
    tx[1] = static_cast<uint8_t>((headerLen >> 8) & 0xFFU);
    tx[2] = static_cast<uint8_t>(headerLen & 0xFFU);
    tx[3] = cmd;
    if (payload && payloadLen > 0)
        memcpy(tx.data() + 4, payload, payloadLen);
    tx[4U + payloadLen] = computeBcc(tx.data() + 1, 3U + payloadLen);

    if (!usb_.bulkWrite(tx.data(), tx.size(), timeoutMs, errorOut))
        return false;

    std::vector<uint8_t> rx;
    rx.reserve(1024);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    for (;;) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return failWith(errorOut, "timed out waiting for focaltech_moc response");
        uint32_t remMs =
            static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (remMs == 0)
            remMs = 1;

        uint8_t chunk[1024];
        size_t got = 0;
        bool timedOut = false;
        if (!usb_.bulkRead(chunk, sizeof(chunk), got, remMs, &timedOut, errorOut)) {
            if (timedOut)
                return failWith(errorOut, "USB bulkRead timed out");
            return false;
        }
        if (got == 0)
            continue;

        rx.insert(rx.end(), chunk, chunk + got);
        if (rx.size() < 5U)
            continue;
        if (rx[0] != kFrameMagic)
            return failWith(errorOut, "invalid focaltech_moc magic byte");

        const uint16_t rxHeaderLen = static_cast<uint16_t>((static_cast<uint16_t>(rx[1]) << 8) | rx[2]);
        if (rxHeaderLen < 1U)
            return failWith(errorOut, "invalid focaltech_moc response length");

        const size_t needed = 4U + static_cast<size_t>(rxHeaderLen);
        if (rx.size() < needed)
            continue;

        const size_t dataLen = static_cast<size_t>(rxHeaderLen - 1U);
        const uint8_t expectedBcc = computeBcc(rx.data() + 1, 3U + dataLen);
        if (expectedBcc != rx[4U + dataLen])
            return failWith(errorOut, "focaltech_moc BCC checksum mismatch");

        respCodeOut = rx[3];
        if (dataLen > 0)
            respPayloadOut.assign(rx.begin() + 4, rx.begin() + 4 + static_cast<ptrdiff_t>(dataLen));
        return true;
    }
}

bool NTIDFocaltechMocSensor::cmdGetEnrollTimes(uint32_t &stagesOut, std::string *errorOut) {
    uint8_t code = 0;
    std::vector<uint8_t> payload;
    if (!sendCommand(kCmdGetEnrollTimes, nullptr, 0, code, payload, kDefaultCmdTimeoutMs, errorOut))
        return false;
    if (code != kRespOk || payload.empty())
        return failWith(errorOut, "GET_ENROLL_TIMES failed");
    stagesOut = static_cast<uint32_t>(payload[0]) + 1U;
    if (stagesOut < 1U || stagesOut > 32U)
        stagesOut = 12U;
    return true;
}

bool NTIDFocaltechMocSensor::cmdReleaseFinger(std::string *errorOut) {
    const uint8_t arg = 0x78U;
    uint8_t code = 0;
    std::vector<uint8_t> payload;
    if (!sendCommand(kCmdRelease, &arg, 1, code, payload, kDefaultCmdTimeoutMs, errorOut))
        return false;
    if (code != kRespOk && code != kRespAltOk)
        return failWith(errorOut, "RELEASE_FINGER failed");
    return true;
}

bool NTIDFocaltechMocSensor::cmdPollFinger(bool &fingerDownOut, std::string *errorOut) {
    fingerDownOut = false;
    const uint8_t arg = 0x02U;
    uint8_t code = 0;
    std::vector<uint8_t> payload;
    if (!sendCommand(kCmdPollFinger, &arg, 1, code, payload, kDefaultCmdTimeoutMs, errorOut))
        return false;
    if (code != kRespOk || payload.empty())
        return false;
    fingerDownOut = (payload[0] == 0x01U);
    return true;
}

bool NTIDFocaltechMocSensor::cmdCapture(uint8_t &captureErrOut, uint8_t &remainOut, std::string *errorOut) {
    captureErrOut = 0xFFU;
    remainOut = 0xFFU;
    uint8_t code = 0;
    std::vector<uint8_t> payload;
    if (!sendCommand(kCmdCapture, nullptr, 0, code, payload, kCaptureCmdTimeoutMs, errorOut))
        return false;
    if (code != kRespOk || payload.size() < 2U)
        return failWith(errorOut, "CAPTURE failed");
    captureErrOut = payload[0];
    remainOut = payload[1];
    return true;
}

bool NTIDFocaltechMocSensor::cmdStartEnroll(uint8_t hwUidOut[kHwUidLen], bool &storageFullOut, std::string *errorOut) {
    storageFullOut = false;
    uint8_t code = 0;
    std::vector<uint8_t> payload;
    if (!sendCommand(kCmdStartEnroll, nullptr, 0, code, payload, kDefaultCmdTimeoutMs, errorOut))
        return false;
    if (code == kRespFull) {
        storageFullOut = true;
        return failWith(errorOut, "sensor slot storage is full (all 10 slots used)");
    }
    if (code != kRespOk || payload.size() < kHwUidLen)
        return failWith(errorOut, "START_ENROLL failed");
    memcpy(hwUidOut, payload.data(), kHwUidLen);
    return true;
}

bool NTIDFocaltechMocSensor::cmdCommitEnroll(const uint8_t hwUid[kHwUidLen], std::string *errorOut) {
    uint8_t code = 0;
    std::vector<uint8_t> payload;
    if (!sendCommand(kCmdCommitEnroll, hwUid, kHwUidLen, code, payload, kDefaultCmdTimeoutMs, errorOut))
        return false;
    if (code != kRespOk && code != kRespAltOk)
        return failWith(errorOut, "COMMIT_ENROLL failed");
    return true;
}

bool NTIDFocaltechMocSensor::cmdIdentify(bool &matchedOut, uint8_t hwUidOut[kHwUidLen], std::string *errorOut) {
    matchedOut = false;
    memset(hwUidOut, 0, kHwUidLen);
    uint8_t code = 0;
    std::vector<uint8_t> payload;
    if (!sendCommand(kCmdIdentify, nullptr, 0, code, payload, kCaptureCmdTimeoutMs, errorOut))
        return false;
    if (code == kRespOk && payload.size() >= kHwUidLen) {
        memcpy(hwUidOut, payload.data(), kHwUidLen);
        matchedOut = true;
    }
    return true;
}

bool NTIDFocaltechMocSensor::cmdDeleteUid(const uint8_t hwUid[kHwUidLen], std::string *errorOut) {
    uint8_t code = 0;
    std::vector<uint8_t> payload;
    if (!sendCommand(kCmdDeleteUid, hwUid, kHwUidLen, code, payload, kDefaultCmdTimeoutMs, errorOut))
        return false;
    if (code != kRespOk && code != kRespAltOk)
        return failWith(errorOut, "DELETE_UID failed");
    return true;
}

bool NTIDFocaltechMocSensor::cmdGetEnrolledList(uint32_t &usedSlotsOut,
                                                std::vector<std::array<uint8_t, kHwUidLen>> *uidsOut,
                                                std::string *errorOut) {
    usedSlotsOut = 0;
    if (uidsOut)
        uidsOut->clear();
    uint8_t code = 0;
    std::vector<uint8_t> payload;
    if (!sendCommand(kCmdGetList, nullptr, 0, code, payload, kDefaultCmdTimeoutMs, errorOut))
        return false;
    if (code == kRespAltOk)
        return true;
    if (code != kRespOk || payload.size() < kMaxChipSlots + kMaxChipSlots * kHwUidLen)
        return failWith(errorOut, "GET_ENROLLED_LIST failed");

    for (size_t i = 0; i < kMaxChipSlots; i++) {
        if (payload[i] != 0) {
            usedSlotsOut++;
            if (uidsOut) {
                std::array<uint8_t, kHwUidLen> entry {};
                memcpy(entry.data(), payload.data() + kMaxChipSlots + i * kHwUidLen, kHwUidLen);
                uidsOut->push_back(entry);
            }
        }
    }
    return true;
}

bool NTIDFocaltechMocSensor::openTransportAndInit(uint16_t vendorID, uint16_t productID, std::string *errorOut) {
    if (!usb_.open(vendorID, productID, kUSBInterface, kEndpointOut, kEndpointIn, errorOut))
        return false;
    usb_.drainInEndpoint(80, 16);

    uint32_t stages = 12U;
    if (!cmdGetEnrollTimes(stages, errorOut)) {
        usb_.close();
        return false;
    }
    enrollStages_ = stages;

    (void)cmdReleaseFinger(nullptr);

    uint32_t used = 0;
    std::vector<std::array<uint8_t, kHwUidLen>> uids;
    if (cmdGetEnrolledList(used, &uids, nullptr)) {
        chipUsedSlots_.store(used);
        std::lock_guard<std::mutex> lock(stateMutex_);
        chipSlots_ = std::move(uids);
    }
    return true;
}

bool NTIDFocaltechMocSensor::open(const NTIDSensorInitOptions &options,
                                  const NTIDSensorCallbacks &callbacks,
                                  std::string *errorOut) {
    close();
    options_ = options;
    callbacks_ = callbacks;

    uint16_t vid = options.matchedVendorID;
    uint16_t pid = options.matchedProductID;
    if (vid == 0 || pid == 0) {
        for (const NTIDUSBMatchID &matchID : staticDescriptor().usbMatches) {
            auto devs = NTIDUSBDevice::enumerateDevices(matchID.vendorID, matchID.productID);
            if (!devs.empty()) {
                vid = devs[0].vendorID;
                pid = devs[0].productID;
                break;
            }
        }
    }
    if (vid == 0 || pid == 0)
        return failWith(errorOut, "FocalTech MoC USB sensor not found");

    if (!openTransportAndInit(vid, pid, errorOut))
        return false;

    usbVendorID_ = vid;
    usbProductID_ = pid;
    stopWorker_.store(false);
    sleeping_.store(false);
    requestedMode_.store(CaptureMode::Idle);
    cancelCurrentWait_.store(false);
    activeOpId_.store(0);
    pendingWakeReinit_ = false;
    workerEnrollOpId_ = 0;
    enrollActiveOnChip_ = false;
    pendingEnrollCompleted_ = 0;
    workerMatchOpId_ = 0;
    matchChipResetDone_ = false;

    open_.store(true);
    worker_ = std::thread(&NTIDFocaltechMocSensor::workerLoop, this);
    logMsg("opened USB %04x:%04x stages=%u chip_slots=%u/%zu",
           usbVendorID_,
           usbProductID_,
           enrollStages_,
           chipUsedSlots_.load(),
           kMaxChipSlots);
    return true;
}

void NTIDFocaltechMocSensor::close() {
    if (!open_.exchange(false) && !worker_.joinable()) {
        usb_.close();
        return;
    }
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        stopWorker_.store(true);
        requestedMode_.store(CaptureMode::Idle);
        cancelCurrentWait_.store(true);
        activeOpId_.store(0);
    }
    usb_.abortTransfers();
    stateCv_.notify_all();
    if (worker_.joinable())
        worker_.join();
    if (usb_.isOpen()) {
        (void)cmdReleaseFinger(nullptr);
        usb_.close();
    }
}

std::string NTIDFocaltechMocSensor::serialNumber() const {
    char buf[32];
    snprintf(buf, sizeof(buf), "FTMOC%04X%04X%08X", usbVendorID_, usbProductID_, usb_.locationID());
    return buf;
}

std::string NTIDFocaltechMocSensor::statusSummary() const {
    char buf[160];
    snprintf(buf,
             sizeof(buf),
             "focaltech_moc(%04x:%04x open=%d stages=%u slots=%u/%zu)",
             usbVendorID_,
             usbProductID_,
             open_.load() ? 1 : 0,
             enrollStages_,
             chipUsedSlots_.load(),
             kMaxChipSlots);
    return buf;
}

bool NTIDFocaltechMocSensor::startEnroll(uint64_t opId,
                                         uint32_t uid,
                                         const uint8_t identityUUID[16],
                                         std::string *errorOut) {
    (void)uid;
    (void)identityUUID;
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        activeOpId_.store(opId);
        requestedMode_.store(CaptureMode::Enroll);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDFocaltechMocSensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");
    if (activeOpId_.load() != opId)
        return false;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        requestedMode_.store(CaptureMode::Enroll);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDFocaltechMocSensor::startMatch(uint64_t opId,
                                        const std::vector<NTIDIdentityBlob> &gallery,
                                        bool extendEnroll,
                                        bool allowAdaptiveUpdate,
                                        std::string *errorOut) {
    (void)extendEnroll;
    (void)allowAdaptiveUpdate;
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");

    std::vector<MatchGallerySlot> parsed;
    parsed.reserve(gallery.size());
    for (const NTIDIdentityBlob &item : gallery) {
        MatchGallerySlot slot {};
        slot.uid = item.uid;
        memcpy(slot.uuid, item.uuid, 16);
        if (decodeTemplateBlob(item.data, slot.hwUid.data())) {
            parsed.push_back(slot);
        }
    }

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        for (const MatchGallerySlot &slot : parsed) {
            if (std::find(knownMacUids_.begin(), knownMacUids_.end(), slot.hwUid) == knownMacUids_.end())
                knownMacUids_.push_back(slot.hwUid);
        }
        activeGallery_ = std::move(parsed);
        activeOpId_.store(opId);
        requestedMode_.store(CaptureMode::Match);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDFocaltechMocSensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        activeOpId_.store(opId);
        requestedMode_.store(CaptureMode::PresenceDetect);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
    return true;
}

void NTIDFocaltechMocSensor::cancelOperation(uint64_t opId) {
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
    if (cancelled)
        stateCv_.notify_all();
}

void NTIDFocaltechMocSensor::queueDeleteUid(const std::array<uint8_t, kHwUidLen> &hwUid) {
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        pendingDeletes_.push_back(hwUid);
        knownMacUids_.erase(std::remove(knownMacUids_.begin(), knownMacUids_.end(), hwUid), knownMacUids_.end());
    }
    stateCv_.notify_all();
}

void NTIDFocaltechMocSensor::onIdentityRemoved(uint32_t uid,
                                               const uint8_t uuid[16],
                                               const std::vector<uint8_t> &templateBlob) {
    (void)uid;
    (void)uuid;
    std::array<uint8_t, kHwUidLen> hwUid {};
    if (decodeTemplateBlob(templateBlob, hwUid.data())) {
        logMsg("queuing chip slot deletion for uid=%s", bytesToHex(hwUid.data(), 8).c_str());
        queueDeleteUid(hwUid);
    }
}

void NTIDFocaltechMocSensor::onAllIdentitiesCleared() {
    // Only delete macOS-owned UIDs; never issue 0xAC mass-erase so Windows Hello / Linux prints stay intact.
    std::lock_guard<std::mutex> lock(stateMutex_);
    for (const auto &hwUid : knownMacUids_)
        pendingDeletes_.push_back(hwUid);
    knownMacUids_.clear();
    if (!pendingDeletes_.empty())
        stateCv_.notify_all();
}

void NTIDFocaltechMocSensor::prepareForSleep() {
    if (!open_.load())
        return;
    logMsg("system will sleep: pausing focaltech_moc polling");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping_.store(true);
        cancelCurrentWait_.store(true);
    }
    usb_.abortTransfers();
    stateCv_.notify_all();
}

void NTIDFocaltechMocSensor::handleWake() {
    if (!open_.load())
        return;
    logMsg("system woke: scheduling focaltech_moc USB recovery");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping_.store(false);
        pendingWakeReinit_ = true;
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
}

bool NTIDFocaltechMocSensor::handleControlCommand(const std::string &cmd,
                                                  const std::string &arg,
                                                  std::string &replyOut) {
    if (cmd == "slots") {
        std::vector<std::array<uint8_t, kHwUidLen>> slotsCopy;
        std::vector<std::array<uint8_t, kHwUidLen>> macCopy;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            slotsCopy = chipSlots_;
            macCopy = knownMacUids_;
        }
        char buf[160];
        snprintf(buf,
                 sizeof(buf),
                 "sensor=focaltech_moc usb=%04x:%04x stages=%u chip_slots_used=%zu/%zu free=%zu\n",
                 usbVendorID_,
                 usbProductID_,
                 enrollStages_,
                 slotsCopy.size(),
                 kMaxChipSlots,
                 slotsCopy.size() < kMaxChipSlots ? (kMaxChipSlots - slotsCopy.size()) : 0U);
        replyOut = buf;
        for (size_t i = 0; i < slotsCopy.size(); i++) {
            bool isMac = std::find(macCopy.begin(), macCopy.end(), slotsCopy[i]) != macCopy.end();
            replyOut += "  [" + std::to_string(i) + "] hwUid=" + bytesToHex(slotsCopy[i].data(), 8) +
                        (isMac ? " (macos)\n" : " (other/untracked)\n");
        }
        return true;
    }
    if (cmd == "delete-slot") {
        if (arg.empty()) {
            replyOut = "usage: delete-slot <hex-prefix>[,...] | keep:<hex-prefix>[,...]\n";
            return true;
        }
        bool keepMode = (arg.rfind("keep:", 0) == 0);
        std::string listArg = keepMode ? arg.substr(5) : arg;
        std::vector<std::string> prefixes;
        size_t pos = 0;
        while (pos < listArg.size()) {
            size_t comma = listArg.find(',', pos);
            std::string tok = (comma == std::string::npos) ? listArg.substr(pos) : listArg.substr(pos, comma - pos);
            for (char &c : tok) {
                if (c >= 'A' && c <= 'F')
                    c = static_cast<char>(c - 'A' + 'a');
            }
            if (tok.size() >= 6)
                prefixes.push_back(tok);
            if (comma == std::string::npos)
                break;
            pos = comma + 1;
        }
        if (prefixes.empty()) {
            replyOut = "error: provide hex prefix(es) of at least 6 hex chars\n";
            return true;
        }
        std::vector<std::array<uint8_t, kHwUidLen>> toDelete;
        uint64_t targetGen = 0;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            for (const auto &slot : chipSlots_) {
                std::string hex = bytesToHex(slot.data(), kHwUidLen);
                bool matchedPref = false;
                for (const std::string &pref : prefixes) {
                    if (hex.rfind(pref, 0) == 0) {
                        matchedPref = true;
                        break;
                    }
                }
                if (keepMode ? !matchedPref : matchedPref)
                    toDelete.push_back(slot);
            }
            if (toDelete.empty()) {
                replyOut = "error: no active chip slot matched prefix(es)\n";
                return true;
            }
            targetGen = deleteDoneGen_.load() + 1;
            for (const auto &u : toDelete) {
                pendingDeletes_.push_back(u);
                knownMacUids_.erase(std::remove(knownMacUids_.begin(), knownMacUids_.end(), u), knownMacUids_.end());
            }
        }
        stateCv_.notify_all();
        for (int i = 0; i < 80; i++) {
            if (deleteDoneGen_.load() >= targetGen)
                break;
            usleep(50000);
        }
        char buf[128];
        snprintf(buf,
                 sizeof(buf),
                 "ok: deleted %zu chip slot(s); remaining=%u/%zu\n",
                 toDelete.size(),
                 chipUsedSlots_.load(),
                 kMaxChipSlots);
        replyOut = buf;
        return true;
    }
    return false;
}

bool NTIDFocaltechMocSensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    uint16_t vid = 0;
    uint16_t pid = 0;
    std::string prodName;
    for (const NTIDUSBMatchID &matchID : staticDescriptor().usbMatches) {
        auto devs = NTIDUSBDevice::enumerateDevices(matchID.vendorID, matchID.productID);
        if (!devs.empty()) {
            vid = devs[0].vendorID;
            pid = devs[0].productID;
            prodName = devs[0].productName;
            break;
        }
    }
    if (vid == 0 || pid == 0)
        return failWith(errorOut, "FocalTech MoC USB sensor not found");

    NTIDFocaltechMocSensor temp;
    if (!temp.openTransportAndInit(vid, pid, errorOut))
        return false;

    uint32_t used = 0;
    (void)temp.cmdGetEnrolledList(used, nullptr, nullptr);
    temp.usb_.close();

    char buf[256];
    snprintf(buf,
             sizeof(buf),
             "usb=%04x:%04x name=\"%s\" mode=Match-on-Chip enroll_stages=%u chip_slots=%u/%zu free=%zu",
             vid,
             pid,
             prodName.c_str(),
             temp.enrollStages_,
             used,
             kMaxChipSlots,
             used < kMaxChipSlots ? (kMaxChipSlots - used) : 0U);
    summaryOut = buf;
    return true;
}

void NTIDFocaltechMocSensor::processPendingDeletes() {
    std::vector<std::array<uint8_t, kHwUidLen>> batch;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (pendingDeletes_.empty())
            return;
        batch.swap(pendingDeletes_);
    }
    for (const auto &hwUid : batch) {
        std::string err;
        if (cmdDeleteUid(hwUid.data(), &err)) {
            logMsg("deleted chip slot uid=%s", bytesToHex(hwUid.data(), 8).c_str());
        } else {
            logMsg("delete chip slot uid=%s failed: %s", bytesToHex(hwUid.data(), 8).c_str(), err.c_str());
        }
    }
    uint32_t used = 0;
    std::vector<std::array<uint8_t, kHwUidLen>> uids;
    if (cmdGetEnrolledList(used, &uids, nullptr)) {
        chipUsedSlots_.store(used);
        std::lock_guard<std::mutex> lock(stateMutex_);
        chipSlots_ = std::move(uids);
    }
    deleteDoneGen_.fetch_add(1);
}

void NTIDFocaltechMocSensor::waitForFingerLift(uint64_t expectedOpId) {
    while (!stopWorker_.load() && !sleeping_.load() && !cancelCurrentWait_.load()) {
        if (expectedOpId != 0 && activeOpId_.load() != expectedOpId)
            break;
        bool down = false;
        if (!cmdPollFinger(down, nullptr) || !down)
            break;
        usleep(kPollIntervalMs * 1000U);
    }
    if (callbacks_.onFingerUp)
        callbacks_.onFingerUp();
    if (!stopWorker_.load() && !sleeping_.load() && !cancelCurrentWait_.load())
        usleep(kFingerUpDebounceMs * 1000U);
}

bool NTIDFocaltechMocSensor::recoverAfterWake() {
    usb_.close();
    usleep(300000);
    for (int attempt = 0; attempt < 5 && !stopWorker_.load() && !sleeping_.load(); attempt++) {
        std::string err;
        if (openTransportAndInit(usbVendorID_, usbProductID_, &err)) {
            logMsg("wake USB recovery succeeded");
            enrollActiveOnChip_ = false;
            workerEnrollOpId_ = 0;
            matchChipResetDone_ = false;
            return true;
        }
        logMsg("wake USB recovery attempt %d failed: %s", attempt + 1, err.c_str());
        usleep(300000);
    }
    return false;
}

void NTIDFocaltechMocSensor::runEnrollStep(uint64_t opId) {
    if (workerEnrollOpId_ != opId || !enrollActiveOnChip_) {
        (void)cmdReleaseFinger(nullptr);
        bool full = false;
        std::string err;
        if (!cmdStartEnroll(pendingEnrollHwUid_.data(), full, &err)) {
            logMsg("START_ENROLL failed: %s", err.c_str());
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                if (activeOpId_.load() == opId)
                    requestedMode_.store(CaptureMode::Idle);
            }
            if (callbacks_.onEnrollFailed)
                callbacks_.onEnrollFailed(opId, err);
            return;
        }
        workerEnrollOpId_ = opId;
        pendingEnrollCompleted_ = 0;
        enrollActiveOnChip_ = true;
        logMsg("enrollment started op=%llu hwUid=%s target=%u",
               static_cast<unsigned long long>(opId),
               bytesToHex(pendingEnrollHwUid_.data(), 8).c_str(),
               enrollStages_);
    }

    bool fingerDown = false;
    std::string err;
    if (!cmdPollFinger(fingerDown, &err)) {
        if (!cancelCurrentWait_.load() && !stopWorker_.load() && !sleeping_.load()) {
            logMsg("enroll poll error: %s", err.c_str());
            usleep(100000);
        }
        return;
    }
    if (!fingerDown) {
        usleep(kPollIntervalMs * 1000U);
        return;
    }
    if (activeOpId_.load() != opId)
        return;

    if (callbacks_.onFingerDown)
        callbacks_.onFingerDown();

    // Let finger pad settle flat on the capacitive sensor before capturing.
    usleep(55000);
    if (activeOpId_.load() != opId) {
        waitForFingerLift(0);
        return;
    }

    uint8_t capErr = 0xFFU;
    uint8_t remain = 0xFFU;
    if (!cmdCapture(capErr, remain, &err)) {
        logMsg("enroll capture error: %s", err.c_str());
        waitForFingerLift(opId);
        return;
    }

    if (activeOpId_.load() != opId) {
        waitForFingerLift(0);
        return;
    }

    if (capErr == kCaptureErrNone) {
        pendingEnrollCompleted_++;
        if (options_.verbose)
            logMsg("enroll capture ok: %u/%u (chip remain=%u)", pendingEnrollCompleted_, enrollStages_, remain);
        if (callbacks_.onEnrollProgress)
            callbacks_.onEnrollProgress(opId, pendingEnrollCompleted_, enrollStages_);

        if (pendingEnrollCompleted_ >= enrollStages_ || remain == 0U) {
            if (!cmdCommitEnroll(pendingEnrollHwUid_.data(), &err)) {
                logMsg("COMMIT_ENROLL failed: %s", err.c_str());
                enrollActiveOnChip_ = false;
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    if (activeOpId_.load() == opId)
                        requestedMode_.store(CaptureMode::Idle);
                }
                if (callbacks_.onEnrollFailed)
                    callbacks_.onEnrollFailed(opId, err);
            } else {
                enrollActiveOnChip_ = false;
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    if (std::find(knownMacUids_.begin(), knownMacUids_.end(), pendingEnrollHwUid_) ==
                        knownMacUids_.end())
                        knownMacUids_.push_back(pendingEnrollHwUid_);
                    if (activeOpId_.load() == opId)
                        requestedMode_.store(CaptureMode::Idle);
                }
                uint32_t used = 0;
                std::vector<std::array<uint8_t, kHwUidLen>> uids;
                if (cmdGetEnrolledList(used, &uids, nullptr)) {
                    chipUsedSlots_.store(used);
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    chipSlots_ = std::move(uids);
                }

                auto blob = encodeTemplateBlob(pendingEnrollHwUid_.data());
                logMsg("enrollment committed op=%llu hwUid=%s chip_slots=%u/%zu",
                       static_cast<unsigned long long>(opId),
                       bytesToHex(pendingEnrollHwUid_.data(), 8).c_str(),
                       chipUsedSlots_.load(),
                       kMaxChipSlots);
                if (callbacks_.onEnrollCompleted)
                    callbacks_.onEnrollCompleted(opId, blob);
            }
        }
    } else {
        if (options_.verbose)
            logMsg("enroll capture retry err=%u remain=%u", capErr, remain);
        if (callbacks_.onCaptureFeedback)
            callbacks_.onCaptureFeedback(opId, mapCaptureError(capErr));
    }

    waitForFingerLift(opId);
}

void NTIDFocaltechMocSensor::runMatchStep(uint64_t opId) {
    if (workerMatchOpId_ != opId || !matchChipResetDone_) {
        (void)cmdReleaseFinger(nullptr);
        workerMatchOpId_ = opId;
        matchChipResetDone_ = true;
    }

    bool fingerDown = false;
    std::string err;
    if (!cmdPollFinger(fingerDown, &err)) {
        if (!cancelCurrentWait_.load() && !stopWorker_.load() && !sleeping_.load()) {
            logMsg("match poll error: %s", err.c_str());
            usleep(100000);
        }
        return;
    }
    if (!fingerDown) {
        usleep(kPollIntervalMs * 1000U);
        return;
    }
    if (activeOpId_.load() != opId)
        return;

    if (callbacks_.onFingerDown)
        callbacks_.onFingerDown();

    // Let finger pad settle flat on the capacitive sensor before capturing.
    usleep(55000);
    if (activeOpId_.load() != opId) {
        waitForFingerLift(0);
        matchChipResetDone_ = false;
        return;
    }

    bool foundInGallery = false;
    bool chipMatched = false;
    uint32_t hitUid = 0;
    uint8_t hitUuid[16] {};
    uint8_t matchedHwUid[kHwUidLen] {};
    uint8_t lastCapErr = kCaptureErrNone;

    for (int attempt = 0; attempt < 2; attempt++) {
        if (attempt > 0) {
            bool stillDown = false;
            if (!cmdPollFinger(stillDown, nullptr) || !stillDown || activeOpId_.load() != opId)
                break;
            (void)cmdReleaseFinger(nullptr);
            usleep(35000);
            if (activeOpId_.load() != opId)
                break;
        }

        uint8_t capErr = 0xFFU;
        uint8_t remain = 0xFFU;
        if (!cmdCapture(capErr, remain, &err)) {
            logMsg("match capture error (attempt %d): %s", attempt + 1, err.c_str());
            lastCapErr = 0xFFU;
            continue;
        }
        lastCapErr = capErr;
        if (activeOpId_.load() != opId) {
            waitForFingerLift(0);
            matchChipResetDone_ = false;
            return;
        }
        if (capErr != kCaptureErrNone) {
            if (options_.verbose)
                logMsg("match capture feedback err=%u (attempt %d)", capErr, attempt + 1);
            continue;
        }

        bool matched = false;
        memset(matchedHwUid, 0, sizeof(matchedHwUid));
        uint8_t idCode = 0;
        std::vector<uint8_t> idPayload;
        if (!sendCommand(kCmdIdentify, nullptr, 0, idCode, idPayload, kCaptureCmdTimeoutMs, &err)) {
            logMsg("identify error (attempt %d): %s", attempt + 1, err.c_str());
            continue;
        }
        if (idCode == kRespOk && idPayload.size() >= kHwUidLen) {
            memcpy(matchedHwUid, idPayload.data(), kHwUidLen);
            matched = true;
        } else if (options_.verbose) {
            logMsg("identify resp (attempt %d): code=0x%02x payloadLen=%zu capErr=%u remain=%u",
                   attempt + 1,
                   idCode,
                   idPayload.size(),
                   capErr,
                   remain);
        }
        chipMatched = matched;
        if (activeOpId_.load() != opId) {
            waitForFingerLift(0);
            matchChipResetDone_ = false;
            return;
        }

        if (matched) {
            std::lock_guard<std::mutex> lock(stateMutex_);
            for (const MatchGallerySlot &slot : activeGallery_) {
                if (memcmp(slot.hwUid.data(), matchedHwUid, kHwUidLen) == 0) {
                    foundInGallery = true;
                    hitUid = slot.uid;
                    memcpy(hitUuid, slot.uuid, 16);
                    break;
                }
            }
        }
        if (foundInGallery)
            break;
    }

    if (foundInGallery) {
        logMsg("match hit op=%llu macUid=%u hwUid=%s",
               static_cast<unsigned long long>(opId),
               hitUid,
               bytesToHex(matchedHwUid, 8).c_str());
        if (callbacks_.onMatchResult)
            callbacks_.onMatchResult(opId, hitUid, hitUuid, nullptr);
    } else if (lastCapErr != kCaptureErrNone && lastCapErr != 0xFFU) {
        if (callbacks_.onCaptureFeedback)
            callbacks_.onCaptureFeedback(opId, mapCaptureError(lastCapErr));
    } else {
        if (options_.verbose)
            logMsg("no match op=%llu (chip_matched=%d%s%s)",
                   static_cast<unsigned long long>(opId),
                   chipMatched ? 1 : 0,
                   chipMatched ? " hwUid=" : "",
                   chipMatched ? bytesToHex(matchedHwUid, 8).c_str() : "");
        if (callbacks_.onNoMatch)
            callbacks_.onNoMatch(opId);
    }

    waitForFingerLift(opId);
    // Reset chip state before every subsequent match attempt (matching libfprint focaltech_moc).
    matchChipResetDone_ = false;
}

void NTIDFocaltechMocSensor::runPresenceStep(uint64_t opId) {
    bool fingerDown = false;
    if (!cmdPollFinger(fingerDown, nullptr)) {
        usleep(100000);
        return;
    }
    if (!fingerDown) {
        usleep(kPollIntervalMs * 1000U);
        return;
    }
    if (activeOpId_.load() != opId)
        return;
    if (callbacks_.onFingerDown)
        callbacks_.onFingerDown();
    waitForFingerLift(opId);
}

void NTIDFocaltechMocSensor::workerLoop() {
    while (!stopWorker_.load()) {
        CaptureMode mode = CaptureMode::Idle;
        uint64_t opId = 0;
        bool doSleep = false;
        bool doWake = false;
        bool hasDeletes = false;

        {
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait(lock, [this]() {
                return stopWorker_.load() ||
                       sleeping_.load() ||
                       pendingWakeReinit_ ||
                       !pendingDeletes_.empty() ||
                       requestedMode_.load() != CaptureMode::Idle;
            });
            if (stopWorker_.load())
                break;
            doSleep = sleeping_.load();
            doWake = pendingWakeReinit_;
            pendingWakeReinit_ = false;
            hasDeletes = !pendingDeletes_.empty();
            mode = requestedMode_.load();
            opId = activeOpId_.load();
        }

        if (doSleep) {
            if (enrollActiveOnChip_) {
                (void)cmdReleaseFinger(nullptr);
                enrollActiveOnChip_ = false;
                workerEnrollOpId_ = 0;
            }
            if (usb_.isOpen()) {
                (void)cmdReleaseFinger(nullptr);
                usb_.close();
            }
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait(lock, [this]() { return stopWorker_.load() || !sleeping_.load(); });
            continue;
        }

        if (doWake || !usb_.isOpen()) {
            if (!recoverAfterWake()) {
                usleep(500000);
                continue;
            }
        }

        if (hasDeletes)
            processPendingDeletes();

        if (mode == CaptureMode::Idle || opId == 0) {
            if (enrollActiveOnChip_) {
                (void)cmdReleaseFinger(nullptr);
                enrollActiveOnChip_ = false;
                workerEnrollOpId_ = 0;
            }
            matchChipResetDone_ = false;
            continue;
        }

        if (mode == CaptureMode::Enroll) {
            matchChipResetDone_ = false;
            runEnrollStep(opId);
        } else if (mode == CaptureMode::Match) {
            if (enrollActiveOnChip_) {
                (void)cmdReleaseFinger(nullptr);
                enrollActiveOnChip_ = false;
                workerEnrollOpId_ = 0;
            }
            runMatchStep(opId);
        } else if (mode == CaptureMode::PresenceDetect) {
            if (enrollActiveOnChip_) {
                (void)cmdReleaseFinger(nullptr);
                enrollActiveOnChip_ = false;
                workerEnrollOpId_ = 0;
            }
            runPresenceStep(opId);
        }
    }
}
