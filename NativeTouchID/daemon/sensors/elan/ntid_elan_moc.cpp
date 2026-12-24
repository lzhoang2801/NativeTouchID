//
// ntid_elan_moc.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_elan_moc.hpp"

#include <algorithm>
#include <chrono>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace {

static constexpr uint16_t kElanVendorID = 0x04F3U;
static constexpr uint8_t kElanInterface = 0U;
static constexpr uint8_t kElanEpCmdOut = 0x01U;
static constexpr uint8_t kElanEpCmdIn = 0x83U;
static constexpr uint8_t kElanEpMocIn = 0x84U;

static constexpr size_t kElanMaxUserIdLen = 92U;
static constexpr size_t kElanUserDataSize = kElanMaxUserIdLen + 3U;
static constexpr uint8_t kElanMaxEnrolled = 9U;
static constexpr uint32_t kCmdTimeoutMs = 4000U;
static constexpr uint32_t kWaitSliceMs = 500U;

static constexpr uint8_t kMsgOk = 0x00U;
static constexpr uint8_t kMsgVerifyErr = 0xFDU;
static constexpr uint8_t kMsgDirty = 0xFBU;
static constexpr uint8_t kMsgAreaNotEnough = 0xFEU;
static constexpr uint8_t kMsgTooHigh = 0x41U;
static constexpr uint8_t kMsgTooLeft = 0x42U;
static constexpr uint8_t kMsgTooLow = 0x43U;
static constexpr uint8_t kMsgTooRight = 0x44U;

static const uint16_t kElanMocProductIDs[] {
    0x0C7DU,
    0x0C7EU,
    0x0C82U,
    0x0C88U,
    0x0C8CU,
    0x0C8DU,
    0x0C98U,
    0x0C99U,
    0x0C9CU,
    0x0C9DU,
    0x0C9FU,
    0x0CA3U,
    0x0CA7U,
    0x0CA8U,
    0x0CB0U,
    0x0CB2U,
    0x0CB5U,
    0x0CB6U,
};

static bool isSupportedElanMocPID(uint16_t pid) {
    for (uint16_t p : kElanMocProductIDs) {
        if (p == pid)
            return true;
    }
    return false;
}

static NTIDCaptureFeedback mapMocFeedback(uint8_t status) {
    switch (status) {
    case kMsgAreaNotEnough:
        return NTIDCaptureFeedback::InsufficientArea;
    case kMsgTooHigh:
    case kMsgTooLeft:
    case kMsgTooLow:
    case kMsgTooRight:
        return NTIDCaptureFeedback::Moved;
    case kMsgDirty:
    default:
        return NTIDCaptureFeedback::PoorQuality;
    }
}

}

NTIDElanMocSensor::~NTIDElanMocSensor() { close(); }

bool NTIDElanMocSensor::findPresentDevice(uint16_t &productOut, NTIDUSBDeviceInfo *infoOut) {
    auto devices = NTIDUSBDevice::enumerateDevices(kElanVendorID, 0);
    for (const auto &dev : devices) {
        if (isSupportedElanMocPID(dev.productID)) {
            productOut = dev.productID;
            if (infoOut)
                *infoOut = dev;
            return true;
        }
    }
    return false;
}

uint32_t NTIDElanMocSensor::enrollStagesForProduct(uint16_t productID) {
    switch (productID) {
    case 0x0C8CU:
        return 11U;
    case 0x0C99U:
        return 14U;
    case 0x0C8DU:
        return 17U;
    default:
        return 9U;
    }
}

std::vector<uint8_t> NTIDElanMocSensor::makeUserRecord(uint32_t uid, const uint8_t uuid[16]) {
    std::vector<uint8_t> rec(kElanUserDataSize, 0);
    char tag[80];
    int n = snprintf(tag,
                     sizeof(tag),
                     "ntid:%u:%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
                     uid,
                     uuid[0],
                     uuid[1],
                     uuid[2],
                     uuid[3],
                     uuid[4],
                     uuid[5],
                     uuid[6],
                     uuid[7],
                     uuid[8],
                     uuid[9],
                     uuid[10],
                     uuid[11],
                     uuid[12],
                     uuid[13],
                     uuid[14],
                     uuid[15]);
    if (n <= 0)
        return rec;
    size_t len = std::min(static_cast<size_t>(n), kElanMaxUserIdLen);
    rec[0] = 0;
    rec[1] = 0;
    rec[2] = static_cast<uint8_t>(len);
    memcpy(rec.data() + 3, tag, len);
    return rec;
}

bool NTIDElanMocSensor::parseUserRecord(const uint8_t *buf, size_t len, uint32_t &uidOut, uint8_t uuidOut[16]) {
    if (!buf || len < 3U)
        return false;
    size_t idLen = buf[2];
    if (idLen == 0 || 3U + idLen > len)
        return false;

    std::string tag(reinterpret_cast<const char *>(buf + 3), idLen);
    if (tag.rfind("ntid:", 0) != 0)
        return false;
    size_t sep = tag.find(':', 5);
    if (sep == std::string::npos || tag.size() - (sep + 1) != 32U)
        return false;

    unsigned long parsedUid = 0;
    try {
        parsedUid = std::stoul(tag.substr(5, sep - 5));
    } catch (...) {
        return false;
    }

    const char *hex = tag.c_str() + sep + 1;
    uint8_t uuid[16] {};
    for (int i = 0; i < 16; i++) {
        unsigned int byteVal = 0;
        if (sscanf(hex + i * 2, "%2x", &byteVal) != 1)
            return false;
        uuid[i] = static_cast<uint8_t>(byteVal);
    }

    uidOut = static_cast<uint32_t>(parsedUid);
    memcpy(uuidOut, uuid, 16);
    return true;
}

const NTIDSensorDescriptor &NTIDElanMocSensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc = []() {
        NTIDSensorDescriptor d {};
        d.id = "elanmoc";
        d.displayName = "ELAN Match-on-Chip USB Fingerprint Sensor";
        d.vendor = "ELAN";
        d.usbMatches.reserve(sizeof(kElanMocProductIDs) / sizeof(kElanMocProductIDs[0]));
        for (uint16_t pid : kElanMocProductIDs)
            d.usbMatches.push_back({kElanVendorID, pid});
        d.capabilities = kNTIDSensorCapMatchOnChip;
        d.enrollSamples = 9U;
        return d;
    }();
    return kDesc;
}

const NTIDSensorDescriptor &NTIDElanMocSensor::descriptor() const { return staticDescriptor(); }

bool NTIDElanMocSensor::probe(std::string *detailOut) const {
    uint16_t pid = 0;
    NTIDUSBDeviceInfo info {};
    if (!findPresentDevice(pid, &info))
        return false;
    if (detailOut) {
        char buf[128];
        snprintf(buf,
                 sizeof(buf),
                 "usb=%04x:%04x loc=0x%x%s%s",
                 info.vendorID,
                 info.productID,
                 info.locationID,
                 info.productName.empty() ? "" : " ",
                 info.productName.c_str());
        *detailOut = buf;
    }
    return true;
}

void NTIDElanMocSensor::logMsg(const char *fmt, ...) const {
    if (!initOpts_.verbose && !callbacks_.onLog)
        return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (callbacks_.onLog)
        callbacks_.onLog(std::string("[elanmoc] ") + buf);
    else if (initOpts_.verbose)
        fprintf(stderr, "[elanmoc] %s\n", buf);
}

bool NTIDElanMocSensor::xferCmd(const uint8_t *cmd,
                                size_t cmdLen,
                                uint8_t *resp,
                                size_t respLen,
                                bool useMocPipe,
                                uint32_t timeoutMs,
                                bool *timedOut,
                                std::string *errorOut) {
    if (timedOut)
        *timedOut = false;
    if (!usb_.bulkWrite(cmd, cmdLen, kCmdTimeoutMs, errorOut))
        return false;
    if (!resp || respLen == 0)
        return true;

    size_t got = 0;
    bool ok = useMocPipe ? usb_.bulkReadAlt(resp, respLen, got, timeoutMs, timedOut, errorOut)
                         : usb_.bulkRead(resp, respLen, got, timeoutMs, timedOut, errorOut);
    if (!ok)
        return false;
    if (got < respLen) {
        if (errorOut)
            *errorOut = "short ELAN MOC USB response";
        return false;
    }
    return true;
}

void NTIDElanMocSensor::sendAbortCmd() {
    if (!usb_.isOpen())
        return;
    const uint8_t abortCmd[3] {0x40U, 0xFFU, 0x02U};
    (void)usb_.bulkWrite(abortCmd, sizeof(abortCmd), 500U);
    usb_.abortAltIn();
}

bool NTIDElanMocSensor::getEnrolledCount(uint8_t &countOut) {
    const uint8_t cmd[3] {0x40U, 0xFFU, 0x04U};
    uint8_t resp[2] {};
    if (!xferCmd(cmd, sizeof(cmd), resp, sizeof(resp), false, kCmdTimeoutMs))
        return false;
    if (resp[0] != 0x40U)
        return false;
    countOut = resp[1];
    enrolledCount_ = resp[1];
    return true;
}

bool NTIDElanMocSensor::setMocMode() {
    const uint8_t cmd[4] {0x40U, 0xFFU, 0x14U, 0x03U};
    uint8_t resp[2] {};
    if (!xferCmd(cmd, sizeof(cmd), resp, sizeof(resp), false, kCmdTimeoutMs))
        return false;
    return resp[0] == 0x40U || resp[1] == 0x00U;
}

bool NTIDElanMocSensor::readSlotUserRecord(uint8_t slotIndex, std::vector<uint8_t> &recordOut) {
    recordOut.clear();
    const uint8_t cmd[3] {0x43U, 0x21U, slotIndex};
    uint8_t resp[97] {};
    if (!xferCmd(cmd, sizeof(cmd), resp, sizeof(resp), false, kCmdTimeoutMs))
        return false;
    if (resp[0] != 0x43U || resp[1] != kMsgOk)
        return false;
    uint8_t idLen = resp[4];
    if (idLen == 0 || static_cast<size_t>(idLen) > kElanMaxUserIdLen)
        return false;
    recordOut.assign(kElanUserDataSize, 0);
    recordOut[0] = resp[2];
    recordOut[1] = resp[3];
    recordOut[2] = idLen;
    memcpy(recordOut.data() + 3, resp + 5, idLen);
    return true;
}

bool NTIDElanMocSensor::deleteUserRecord(const std::vector<uint8_t> &record) {
    if (record.size() < 3U)
        return false;
    uint8_t cmd[128] {};
    cmd[0] = 0x40U;
    cmd[1] = 0xFFU;
    cmd[2] = 0x13U;
    size_t copyLen = std::min(record.size(), kElanUserDataSize);
    memcpy(cmd + 3, record.data(), copyLen);
    uint8_t resp[2] {};
    if (!xferCmd(cmd, sizeof(cmd), resp, sizeof(resp), false, kCmdTimeoutMs))
        return false;
    return resp[0] == 0x40U && resp[1] == kMsgOk;
}

bool NTIDElanMocSensor::initHardware(std::string *errorOut) {
    uint16_t pid = initOpts_.matchedProductID;
    if (pid == 0) {
        if (!findPresentDevice(pid)) {
            if (errorOut)
                *errorOut = "no supported ELAN MOC USB fingerprint sensor detected";
            return false;
        }
    } else if (!isSupportedElanMocPID(pid)) {
        if (errorOut)
            *errorOut = "unsupported ELAN MOC USB product ID";
        return false;
    }

    productID_ = pid;
    maxEnrollStages_ = enrollStagesForProduct(pid);

    if (!usb_.open(kElanVendorID, pid, kElanInterface, kElanEpCmdOut, kElanEpCmdIn, errorOut, kElanEpMocIn))
        return false;

    usb_.clearStalls();
    usb_.drainInEndpoint(40U, 8U);
    usb_.drainAltInEndpoint(40U, 8U);

    // Wait for on-chip calibration readiness (0x40 0xFF 0x00 -> resp[1] == 0x03).
    const uint8_t calCmd[3] {0x40U, 0xFFU, 0x00U};
    bool ready = false;
    for (int i = 0; i < 200 && !stopWorker_.load(); i++) {
        uint8_t resp[2] {};
        if (!xferCmd(calCmd, sizeof(calCmd), resp, sizeof(resp), false, kCmdTimeoutMs, nullptr, errorOut)) {
            usb_.close();
            return false;
        }
        if (resp[1] == 0x03U) {
            ready = true;
            break;
        }
        usleep(10000U);
    }
    if (!ready) {
        if (errorOut)
            *errorOut = "ELAN MOC sensor did not report calibration ready";
        usb_.close();
        return false;
    }

    if (!setMocMode()) {
        if (errorOut)
            *errorOut = "failed to enter ELAN MOC mode";
        usb_.close();
        return false;
    }

    const uint8_t verCmd[2] {0x40U, 0x19U};
    uint8_t verResp[2] {};
    if (xferCmd(verCmd, sizeof(verCmd), verResp, sizeof(verResp), false, kCmdTimeoutMs))
        fwVersion_ = static_cast<uint16_t>((static_cast<uint16_t>(verResp[0]) << 8) | verResp[1]);

    const uint8_t dimCmd[2] {0x00U, 0x0CU};
    uint8_t dimResp[4] {};
    if (xferCmd(dimCmd, sizeof(dimCmd), dimResp, sizeof(dimResp), false, kCmdTimeoutMs)) {
        xTrace_ = dimResp[0];
        yTrace_ = dimResp[2];
    }

    (void)getEnrolledCount(enrolledCount_);

    char serialBuf[48];
    snprintf(serialBuf, sizeof(serialBuf), "ELANMOC-%04X-%04X-%08X", productID_, fwVersion_, usb_.locationID());
    serial_ = serialBuf;

    logMsg("ready pid=0x%04x fw=0x%04x dim=%ux%u enrolled=%u stages=%u",
           productID_,
           fwVersion_,
           xTrace_,
           yTrace_,
           enrolledCount_,
           maxEnrollStages_);
    return true;
}

void NTIDElanMocSensor::shutdownHardware() {
    sendAbortCmd();
    usb_.close();
}

bool NTIDElanMocSensor::open(const NTIDSensorInitOptions &options,
                             const NTIDSensorCallbacks &callbacks,
                             std::string *errorOut) {
    close();
    initOpts_ = options;
    callbacks_ = callbacks;
    stopWorker_.store(false);
    sleepRequested_.store(false);
    needsReinit_.store(false);
    activeOpId_.store(0);
    activeMode_.store(OpMode::Idle);

    if (!initHardware(errorOut))
        return false;

    opened_.store(true);
    worker_ = std::thread(&NTIDElanMocSensor::workerLoop, this);
    return true;
}

void NTIDElanMocSensor::close() {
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
    opened_.store(false);
}

bool NTIDElanMocSensor::isOpen() const { return opened_.load(); }

std::string NTIDElanMocSensor::serialNumber() const { return serial_; }

std::string NTIDElanMocSensor::statusSummary() const {
    char buf[160];
    snprintf(buf,
             sizeof(buf),
             "elanmoc:%s pid=0x%04x fw=0x%04x enrolled=%u",
             opened_.load() ? "ready" : "closed",
             productID_,
             fwVersion_,
             enrolledCount_);
    return buf;
}

bool NTIDElanMocSensor::startEnroll(uint64_t opId,
                                    uint32_t uid,
                                    const uint8_t identityUUID[16],
                                    std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "ELAN MOC sensor is not open";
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

bool NTIDElanMocSensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!opened_.load() || opId == 0 || activeOpId_.load() != opId) {
        if (errorOut)
            *errorOut = "no matching ELAN MOC enroll operation";
        return false;
    }
    return true;
}

bool NTIDElanMocSensor::startMatch(
    uint64_t opId, const std::vector<NTIDIdentityBlob> &gallery, bool, bool, std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "ELAN MOC sensor is not open";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        matchGallery_ = gallery;
        activeMode_.store(OpMode::Match);
        activeOpId_.store(opId);
    }
    opCv_.notify_all();
    return true;
}

bool NTIDElanMocSensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "ELAN MOC sensor is not open";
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

void NTIDElanMocSensor::cancelOperation(uint64_t opId) {
    if (opId == 0 || activeOpId_.load() == opId) {
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        usb_.abortAltIn();
        opCv_.notify_all();
    }
}

void NTIDElanMocSensor::onIdentityRemoved(uint32_t, const uint8_t[16], const std::vector<uint8_t> &templateBlob) {
    if (!opened_.load() || templateBlob.size() < 3U)
        return;
    std::lock_guard<std::mutex> lock(usbMutex_);
    if (!usb_.isOpen())
        return;
    (void)deleteUserRecord(templateBlob);
    (void)getEnrolledCount(enrolledCount_);
}

void NTIDElanMocSensor::onAllIdentitiesCleared() {
    if (!opened_.load())
        return;
    std::lock_guard<std::mutex> lock(usbMutex_);
    if (!usb_.isOpen())
        return;
    // Delete only NativeTouchID-owned slots so any Windows Hello slots remain intact.
    for (uint8_t slot = 0; slot <= kElanMaxEnrolled; slot++) {
        std::vector<uint8_t> rec;
        uint32_t uid = 0;
        uint8_t uuid[16] {};
        if (readSlotUserRecord(slot, rec) && parseUserRecord(rec.data(), rec.size(), uid, uuid))
            (void)deleteUserRecord(rec);
    }
    (void)getEnrolledCount(enrolledCount_);
}

void NTIDElanMocSensor::prepareForSleep() {
    sleepRequested_.store(true);
    usb_.abortTransfers();
    opCv_.notify_all();
}

void NTIDElanMocSensor::handleWake() {
    sleepRequested_.store(false);
    needsReinit_.store(true);
    opCv_.notify_all();
}

void NTIDElanMocSensor::runEnroll(uint64_t opId) {
    uint32_t uid = 0;
    uint8_t uuid[16] {};
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        uid = enrollUID_;
        memcpy(uuid, enrollUUID_, sizeof(uuid));
    }

    auto userRec = makeUserRecord(uid, uuid);
    std::lock_guard<std::mutex> lock(usbMutex_);

    uint8_t enrolledNum = 0;
    if (!getEnrolledCount(enrolledNum)) {
        needsReinit_.store(true);
        return;
    }

    uint8_t reenrollCmd[3 + kElanUserDataSize] {};
    reenrollCmd[0] = 0x40U;
    reenrollCmd[1] = 0xFFU;
    reenrollCmd[2] = 0x22U;
    memcpy(reenrollCmd + 3, userRec.data(), userRec.size());
    uint8_t reenrollResp[2] {};
    if (!xferCmd(reenrollCmd, sizeof(reenrollCmd), reenrollResp, sizeof(reenrollResp), false, kCmdTimeoutMs) ||
        reenrollResp[0] != 0x40U) {
        if (callbacks_.onEnrollFailed && activeOpId_.load() == opId)
            callbacks_.onEnrollFailed(opId, "ELAN MOC re-enroll check failed");
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        return;
    }

    if (enrolledNum > kElanMaxEnrolled && reenrollResp[1] == 0x00U) {
        if (callbacks_.onEnrollFailed && activeOpId_.load() == opId)
            callbacks_.onEnrollFailed(opId, "ELAN MOC on-chip template storage full");
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        return;
    }

    uint32_t stage = 0;
    while (stage < maxEnrollStages_ && !stopWorker_.load() && !sleepRequested_.load() && activeOpId_.load() == opId) {
        uint8_t enrollCmd[7] {0x40U,
                              0xFFU,
                              0x01U,
                              enrolledNum,
                              static_cast<uint8_t>(maxEnrollStages_),
                              static_cast<uint8_t>(stage),
                              0x00U};
        if (!usb_.bulkWrite(enrollCmd, sizeof(enrollCmd), kCmdTimeoutMs)) {
            needsReinit_.store(true);
            return;
        }

        uint8_t resp[2] {};
        bool gotResp = false;
        while (!stopWorker_.load() && !sleepRequested_.load() && activeOpId_.load() == opId) {
            size_t got = 0;
            bool timedOut = false;
            if (usb_.bulkReadAlt(resp, sizeof(resp), got, kWaitSliceMs, &timedOut) && got >= 2U) {
                gotResp = true;
                break;
            }
            if (!timedOut)
                break;
        }

        if (!gotResp) {
            sendAbortCmd();
            return;
        }

        if (callbacks_.onFingerDown)
            callbacks_.onFingerDown();

        if (resp[0] == 0x40U && resp[1] == kMsgOk) {
            stage++;
            if (callbacks_.onEnrollProgress && activeOpId_.load() == opId)
                callbacks_.onEnrollProgress(opId, stage, maxEnrollStages_);
        } else {
            if (callbacks_.onCaptureFeedback && activeOpId_.load() == opId)
                callbacks_.onCaptureFeedback(opId, mapMocFeedback(resp[1]));
        }

        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
    }

    if (stage < maxEnrollStages_ || activeOpId_.load() != opId) {
        sendAbortCmd();
        return;
    }

    uint8_t commitCmd[128] {};
    commitCmd[0] = 0x40U;
    commitCmd[1] = 0xFFU;
    commitCmd[2] = 0x11U;
    memcpy(commitCmd + 5, userRec.data(), userRec.size());
    uint8_t commitResp[2] {};
    bool committed = xferCmd(commitCmd, sizeof(commitCmd), commitResp, sizeof(commitResp), false, kCmdTimeoutMs) &&
                     (commitResp[0] == 0x40U || commitResp[1] == kMsgOk);
    (void)getEnrolledCount(enrolledCount_);

    activeOpId_.store(0);
    activeMode_.store(OpMode::Idle);
    if (committed) {
        if (callbacks_.onEnrollCompleted)
            callbacks_.onEnrollCompleted(opId, userRec);
    } else if (callbacks_.onEnrollFailed) {
        callbacks_.onEnrollFailed(opId, "ELAN MOC commit failed");
    }
}

void NTIDElanMocSensor::runMatch(uint64_t opId) {
    std::lock_guard<std::mutex> lock(usbMutex_);
    if (!setMocMode()) {
        needsReinit_.store(true);
        return;
    }

    const uint8_t verifyCmd[5] {0x40U, 0xFFU, 0x73U, 0x00U, 0x00U};
    if (!usb_.bulkWrite(verifyCmd, sizeof(verifyCmd), kCmdTimeoutMs)) {
        needsReinit_.store(true);
        return;
    }

    uint8_t resp[2] {};
    bool gotResp = false;
    while (!stopWorker_.load() && !sleepRequested_.load() && activeOpId_.load() == opId) {
        size_t got = 0;
        bool timedOut = false;
        if (usb_.bulkReadAlt(resp, sizeof(resp), got, kWaitSliceMs, &timedOut) && got >= 2U) {
            gotResp = true;
            break;
        }
        if (!timedOut)
            break;
    }

    if (!gotResp) {
        sendAbortCmd();
        return;
    }

    if (callbacks_.onFingerDown)
        callbacks_.onFingerDown();

    if (activeOpId_.load() != opId) {
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        return;
    }

    if (resp[1] <= kElanMaxEnrolled) {
        std::vector<uint8_t> rec;
        uint32_t matchedUid = 0;
        uint8_t matchedUuid[16] {};
        if (readSlotUserRecord(resp[1], rec) && parseUserRecord(rec.data(), rec.size(), matchedUid, matchedUuid)) {
            bool inGallery = false;
            {
                std::lock_guard<std::mutex> gLock(opMutex_);
                for (const auto &entry : matchGallery_) {
                    if (entry.uid == matchedUid && memcmp(entry.uuid, matchedUuid, 16) == 0) {
                        inGallery = true;
                        break;
                    }
                }
            }
            if (inGallery) {
                if (callbacks_.onMatchResult)
                    callbacks_.onMatchResult(opId, matchedUid, matchedUuid, nullptr);
            } else if (callbacks_.onNoMatch) {
                callbacks_.onNoMatch(opId);
            }
        } else if (callbacks_.onNoMatch) {
            callbacks_.onNoMatch(opId);
        }
    } else if (resp[1] == kMsgVerifyErr) {
        if (callbacks_.onNoMatch)
            callbacks_.onNoMatch(opId);
    } else {
        if (callbacks_.onCaptureFeedback)
            callbacks_.onCaptureFeedback(opId, mapMocFeedback(resp[1]));
    }

    if (callbacks_.onFingerUp)
        callbacks_.onFingerUp();
}

void NTIDElanMocSensor::workerLoop() {
    uint32_t backoffMs = 250U;
    while (!stopWorker_.load()) {
        if (sleepRequested_.load()) {
            {
                std::lock_guard<std::mutex> lock(usbMutex_);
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
                std::lock_guard<std::mutex> lock(usbMutex_);
                shutdownHardware();
                ok = initHardware(&err);
            }
            if (ok) {
                needsReinit_.store(false);
                backoffMs = 250U;
            } else {
                logMsg("reinit failed: %s", err.c_str());
                std::unique_lock<std::mutex> lock(opMutex_);
                opCv_.wait_for(lock, std::chrono::milliseconds(backoffMs), [this]() {
                    return stopWorker_.load() || sleepRequested_.load();
                });
                backoffMs = std::min(backoffMs * 2U, 5000U);
                continue;
            }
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

        if (mode == OpMode::Enroll) {
            runEnroll(opId);
        } else if (mode == OpMode::Match) {
            runMatch(opId);
        } else if (mode == OpMode::Presence) {
            usleep(100000U);
        }
    }
}

bool NTIDElanMocSensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    NTIDElanMocSensor tmp;
    if (!tmp.initHardware(errorOut))
        return false;
    char buf[192];
    snprintf(buf,
             sizeof(buf),
             "elanmoc usb=%04x:%04x fw=0x%04x dim=%ux%u enrolled=%u stages=%u",
             kElanVendorID,
             tmp.productID_,
             tmp.fwVersion_,
             tmp.xTrace_,
             tmp.yTrace_,
             tmp.enrolledCount_,
             tmp.maxEnrollStages_);
    summaryOut = buf;
    tmp.shutdownHardware();
    return true;
}

bool NTIDElanMocSensor::runStandaloneTool(const std::string &tool,
                                          const std::string &,
                                          std::string &outputOut,
                                          std::string *errorOut) const {
    if (tool == "probe" || tool == "status" || tool == "version")
        return probeHardwareSummary(outputOut, errorOut);
    if (errorOut)
        *errorOut = "supported ELAN MOC tools: probe, status";
    return false;
}
