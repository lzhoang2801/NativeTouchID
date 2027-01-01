//
// ntid_elan_usb.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_elan_usb.hpp"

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
static constexpr uint8_t kElanEpImgIn = 0x82U;
static constexpr uint8_t kElanEpCmdIn = 0x83U;

static constexpr uint8_t kCmdGetDim[2] {0x00U, 0x0CU};
static constexpr uint8_t kCmdGetFwVer[2] {0x40U, 0x19U};
static constexpr uint8_t kCmdActivate0907[2] {0x40U, 0x2AU};
static constexpr uint8_t kCmdTriggerImage[2] {0x40U, 0x13U};
static constexpr uint8_t kCmdGetImage[2] {0x00U, 0x09U};
static constexpr uint8_t kCmdGetCalibStatus[2] {0x40U, 0x23U};
static constexpr uint8_t kCmdGetCalibMean[2] {0x40U, 0x24U};
static constexpr uint8_t kCmdLedOn[2] {0x40U, 0x31U};
static constexpr uint8_t kCmdPreScan[2] {0x40U, 0x3FU};
static constexpr uint8_t kCmdStop[2] {0x00U, 0x0BU};

static constexpr uint16_t kMinCalibrationFw = 0x0138U;
static constexpr uint32_t kCalibrationMaxDelta = 500U;
static constexpr uint32_t kCmdTimeoutMs = 3000U;
static constexpr uint32_t kPreScanSliceMs = 4000U;
static constexpr uint32_t kEnrollTargetSamples = 10U;
static constexpr uint32_t kFingerSettleUs = 35000U;
static constexpr uint32_t kMinContactDeltaMean = 180U;

static constexpr uint32_t kPressBgFrames = 12U;
static constexpr uint32_t kPressCaptureFrames = 3U;
static constexpr uint32_t kPressTouchPixelDelta = 1200U;
static constexpr uint32_t kPressTouchDownPct = 12U;
static constexpr uint32_t kPressTouchHoldPct = 8U;
static constexpr uint32_t kPressTouchLiftPct = 6U;
static constexpr uint32_t kPressPollIntervalUs = 12000U;

static const uint16_t kElanProductIDs[] {
    0x0903U, 0x0907U, 0x0C01U, 0x0C02U, 0x0C03U, 0x0C04U, 0x0C05U, 0x0C06U, 0x0C07U, 0x0C08U, 0x0C09U, 0x0C0AU, 0x0C0BU,
    0x0C0CU, 0x0C0DU, 0x0C0EU, 0x0C0FU, 0x0C10U, 0x0C11U, 0x0C12U, 0x0C13U, 0x0C14U, 0x0C15U, 0x0C16U, 0x0C17U, 0x0C18U,
    0x0C19U, 0x0C1AU, 0x0C1BU, 0x0C1CU, 0x0C1DU, 0x0C1EU, 0x0C1FU, 0x0C20U, 0x0C21U, 0x0C22U, 0x0C23U, 0x0C24U, 0x0C25U,
    0x0C26U, 0x0C27U, 0x0C28U, 0x0C29U, 0x0C2AU, 0x0C2BU, 0x0C2CU, 0x0C2DU, 0x0C2EU, 0x0C2FU, 0x0C30U, 0x0C31U, 0x0C32U,
    0x0C33U, 0x0C3DU, 0x0C42U, 0x0C4BU, 0x0C4DU, 0x0C4FU, 0x0C58U, 0x0C63U, 0x0C6EU, 0x0C70U,
};

static bool isSupportedElanPID(uint16_t pid) {
    for (uint16_t p : kElanProductIDs) {
        if (p == pid)
            return true;
    }
    return false;
}

static void normalizeThirds(const std::vector<uint16_t> &diff16, std::vector<uint8_t> &out8) {
    const size_t n = diff16.size();
    out8.assign(n, 0);
    if (n == 0)
        return;

    std::vector<uint16_t> sorted = diff16;
    std::sort(sorted.begin(), sorted.end());
    uint32_t lvl0 = sorted[0];
    uint32_t lvl1 = sorted[(n * 3U) / 10U];
    uint32_t lvl2 = sorted[(n * 65U) / 100U];
    uint32_t lvl3 = sorted[n - 1U];

    if (lvl3 <= lvl0)
        return;
    if (lvl1 <= lvl0)
        lvl1 = lvl0 + 1U;
    if (lvl2 <= lvl1)
        lvl2 = lvl1 + 1U;
    if (lvl3 <= lvl2)
        lvl3 = lvl2 + 1U;

    for (size_t i = 0; i < n; i++) {
        uint32_t px = diff16[i];
        uint32_t v = 0;
        if (px < lvl1) {
            v = ((px - lvl0) * 99U) / (lvl1 - lvl0);
        } else if (px < lvl2) {
            v = 99U + (((px - lvl1) * 56U) / (lvl2 - lvl1));
        } else {
            uint32_t clamped = std::min(px, lvl3);
            v = 155U + (((clamped - lvl2) * 100U) / (lvl3 - lvl2));
        }
        out8[i] = static_cast<uint8_t>(std::min(v, 255U));
    }
}

static uint32_t frameMean16(const std::vector<uint16_t> &frame) {
    if (frame.empty())
        return 0;
    uint64_t sum = 0;
    for (uint16_t px : frame)
        sum += px;
    return static_cast<uint32_t>(sum / frame.size());
}

static uint32_t frameDiffMean(const std::vector<uint16_t> &a, const std::vector<uint16_t> &b) {
    if (a.empty() || a.size() != b.size())
        return 0;
    uint64_t sum = 0;
    for (size_t i = 0; i < a.size(); i++)
        sum += (a[i] > b[i]) ? static_cast<uint64_t>(a[i] - b[i]) : static_cast<uint64_t>(b[i] - a[i]);
    return static_cast<uint32_t>(sum / a.size());
}

}

NTIDElanUSBSensor::~NTIDElanUSBSensor() { close(); }

uint32_t NTIDElanUSBSensor::quirksForProduct(uint16_t productID) {
    switch (productID) {
    case 0x0907U:
        return kQuirk0907;
    case 0x0C03U:
        return kQuirkNotRotated;
    case 0x0C42U:
        return kQuirk0C42;
    case 0x0C58U:
        return kQuirk0C58;
    case 0x0C70U:
        return kQuirkPressPolling;
    default:
        return kQuirkNone;
    }
}

bool NTIDElanUSBSensor::findPresentDevice(uint16_t &productOut, NTIDUSBDeviceInfo *infoOut) {
    auto devices = NTIDUSBDevice::enumerateDevices(kElanVendorID, 0);
    for (const auto &dev : devices) {
        if (isSupportedElanPID(dev.productID)) {
            productOut = dev.productID;
            if (infoOut)
                *infoOut = dev;
            return true;
        }
    }
    return false;
}

const NTIDSensorDescriptor &NTIDElanUSBSensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc = []() {
        NTIDSensorDescriptor d {};
        d.id = "elan";
        d.displayName = "ELAN USB Fingerprint Sensor";
        d.vendor = "ELAN";
        d.usbMatches.reserve(sizeof(kElanProductIDs) / sizeof(kElanProductIDs[0]));
        for (uint16_t pid : kElanProductIDs)
            d.usbMatches.push_back({kElanVendorID, pid});
        d.capabilities = kNTIDSensorCapMatchOnHost;
        d.enrollSamples = kEnrollTargetSamples;
        return d;
    }();
    return kDesc;
}

const NTIDSensorDescriptor &NTIDElanUSBSensor::descriptor() const { return staticDescriptor(); }

bool NTIDElanUSBSensor::probe(std::string *detailOut) const {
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

void NTIDElanUSBSensor::logMsg(const char *fmt, ...) const {
    if (!initOpts_.verbose && !callbacks_.onLog)
        return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (callbacks_.onLog)
        callbacks_.onLog(std::string("[elan] ") + buf);
    else if (initOpts_.verbose)
        fprintf(stderr, "[elan] %s\n", buf);
}

bool NTIDElanUSBSensor::sendCmd(
    const uint8_t cmd[2], uint8_t *resp, size_t respLen, uint32_t timeoutMs, bool *timedOut, std::string *errorOut) {
    if (timedOut)
        *timedOut = false;
    if (!usb_.bulkWrite(cmd, 2U, timeoutMs, errorOut))
        return false;
    if (!resp || respLen == 0)
        return true;

    // ELAN 0x0C42 returns 2 bytes for 1-byte command responses.
    size_t wireLen = respLen;
    uint8_t tmp[8] {};
    if ((quirks_ & kQuirk0C42) != 0U && respLen == 1U)
        wireLen = 2U;

    size_t got = 0;
    uint8_t *dst = (wireLen != respLen && wireLen <= sizeof(tmp)) ? tmp : resp;
    if (!usb_.bulkRead(dst, wireLen, got, timeoutMs, timedOut, errorOut))
        return false;
    if (got < respLen) {
        if (errorOut)
            *errorOut = "short USB command response from ELAN sensor";
        return false;
    }
    if (dst == tmp)
        memcpy(resp, tmp, respLen);
    return true;
}

void NTIDElanUSBSensor::sendStopCmd() {
    if (!usb_.isOpen())
        return;
    (void)usb_.bulkWrite(kCmdStop, sizeof(kCmdStop), 500U);
}

bool NTIDElanUSBSensor::readRawFrame(std::vector<uint16_t> &out16, std::string *errorOut) {
    const size_t pixelCount = static_cast<size_t>(width_) * static_cast<size_t>(height_);
    const size_t totalBytes = pixelCount * sizeof(uint16_t);
    if (pixelCount == 0 || totalBytes > 512U * 512U * 2U) {
        if (errorOut)
            *errorOut = "invalid ELAN sensor frame size";
        return false;
    }

    if ((quirks_ & kQuirkPressPolling) != 0U) {
        uint8_t st = 0;
        if (!sendCmd(kCmdTriggerImage, &st, 1U, kCmdTimeoutMs, nullptr, errorOut))
            return false;
    }

    if (!usb_.bulkWrite(kCmdGetImage, sizeof(kCmdGetImage), kCmdTimeoutMs, errorOut))
        return false;

    std::vector<uint8_t> raw(totalBytes, 0);
    size_t offset = 0;
    while (offset < totalBytes) {
        size_t chunk = 0;
        bool timedOut = false;
        if (!usb_.bulkReadAlt(raw.data() + offset, totalBytes - offset, chunk, kCmdTimeoutMs, &timedOut, errorOut))
            return false;
        if (chunk == 0) {
            if (errorOut)
                *errorOut = "zero-length USB image read from ELAN sensor";
            return false;
        }
        offset += chunk;
    }

    out16.resize(pixelCount);
    const bool notRotated = (quirks_ & kQuirkNotRotated) != 0U;
    for (uint32_t y = 0; y < height_; y++) {
        for (uint32_t x = 0; x < width_; x++) {
            size_t rawIdx = notRotated ? (static_cast<size_t>(y) * width_ + x) : (static_cast<size_t>(x) * height_ + y);
            size_t bOff = rawIdx * 2U;
            uint16_t px = static_cast<uint16_t>(raw[bOff]) | (static_cast<uint16_t>(raw[bOff + 1U]) << 8);
            out16[static_cast<size_t>(y) * width_ + x] = px;
        }
    }
    return true;
}

bool NTIDElanUSBSensor::frameHasTouch(const std::vector<uint16_t> &frame, uint32_t minCoveragePct) const {
    if (frame.empty() || frame.size() != background_.size())
        return false;
    size_t covered = 0;
    for (size_t i = 0; i < frame.size(); i++) {
        if (frame[i] > background_[i] &&
            static_cast<uint32_t>(frame[i] - background_[i]) >= kPressTouchPixelDelta) {
            covered++;
        }
    }
    return covered * 100U >= frame.size() * minCoveragePct;
}

bool NTIDElanUSBSensor::captureBackground(std::string *errorOut) {
    if ((quirks_ & kQuirkPressPolling) != 0U) {
        const size_t pixelCount = static_cast<size_t>(width_) * static_cast<size_t>(height_);
        const bool hadCleanBg = (background_.size() == pixelCount);
        const uint32_t oldBgMean = hadCleanBg ? frameMean16(background_) : 0U;

        std::vector<uint64_t> sum(pixelCount, 0);
        std::vector<uint16_t> frame;
        for (uint32_t i = 0; i < kPressBgFrames; i++) {
            if (!readRawFrame(frame, errorOut))
                return false;
            if (frame.size() != pixelCount)
                return false;
            for (size_t j = 0; j < pixelCount; j++)
                sum[j] += frame[j];
            if (i + 1U < kPressBgFrames)
                usleep(5000U);
        }
        std::vector<uint16_t> cand(pixelCount, 0);
        for (size_t j = 0; j < pixelCount; j++)
            cand[j] = static_cast<uint16_t>(sum[j] / kPressBgFrames);
        const uint32_t candMean = frameMean16(cand);

        // Guard against calibrating while a finger is resting on a power-button sensor
        // (e.g. during post-wake re-init right after unlocking).
        if (hadCleanBg && (frameHasTouch(cand, kPressTouchLiftPct) || candMean > oldBgMean + 350U)) {
            logMsg("touch detected during background calibration (candMean=%u vs bgMean=%u); preserving previous background",
                   candMean,
                   oldBgMean);
            return true;
        }

        background_ = std::move(cand);
        logMsg("press-polling background calibrated (%u frames, bgMean=%u)", kPressBgFrames, candMean);
        return true;
    }

    std::vector<uint16_t> bg;
    if (!readRawFrame(bg, errorOut))
        return false;
    background_ = std::move(bg);
    return true;
}

bool NTIDElanUSBSensor::runCalibrationIfSupported(std::string *errorOut) {
    if (!captureBackground(errorOut))
        return false;

    if ((quirks_ & kQuirkPressPolling) != 0U)
        return true;

    const bool supportsCalib = ((quirks_ & kQuirk0C42) != 0U) || (fwVersion_ >= kMinCalibrationFw);
    if (!supportsCalib)
        return true;

    uint8_t meanBuf[2] {};
    if (!sendCmd(kCmdGetCalibMean, meanBuf, sizeof(meanBuf), kCmdTimeoutMs, nullptr, errorOut))
        return false;
    calibMean_ = static_cast<uint16_t>(static_cast<uint32_t>(meanBuf[0]) * 0xFFU + meanBuf[1]);

    uint64_t sum = 0;
    for (uint16_t px : background_)
        sum += px;
    uint32_t bgMean = background_.empty() ? 0U : static_cast<uint32_t>(sum / background_.size());
    uint32_t delta = (bgMean > calibMean_) ? (bgMean - calibMean_) : (calibMean_ - bgMean);

    bool needCalib = delta > kCalibrationMaxDelta;
    if ((quirks_ & kQuirk0C42) != 0U && (calibMean_ > 5500U || calibMean_ < 2500U))
        needCalib = true;

    logMsg("calibMean=%u bgMean=%u delta=%u needCalib=%d", calibMean_, bgMean, delta, needCalib ? 1 : 0);
    if (!needCalib)
        return true;

    const uint32_t maxAttempts = (quirks_ & kQuirk0C58) != 0U ? 30U : 15U;
    uint8_t seenStatus = 0;
    for (uint32_t i = 0; i < maxAttempts && !stopWorker_.load(); i++) {
        uint8_t st = 0;
        if (!sendCmd(kCmdGetCalibStatus, &st, 1U, kCmdTimeoutMs, nullptr, errorOut))
            return false;
        if (st == 0x03U && (seenStatus == 0x01U || i >= 2U)) {
            logMsg("calibration ready (status=0x03 attempt=%u)", i + 1U);
            return captureBackground(errorOut);
        }
        if (seenStatus == 0U && st == 0x01U)
            seenStatus = 0x01U;
        usleep(50000U);
    }

    return captureBackground(errorOut);
}

bool NTIDElanUSBSensor::initHardware(std::string *errorOut) {
    uint16_t pid = initOpts_.matchedProductID;
    if (pid == 0) {
        if (!findPresentDevice(pid)) {
            if (errorOut)
                *errorOut = "no supported ELAN USB fingerprint sensor detected";
            return false;
        }
    } else if (!isSupportedElanPID(pid)) {
        if (errorOut)
            *errorOut = "unsupported ELAN USB product ID";
        return false;
    }

    productID_ = pid;
    quirks_ = quirksForProduct(pid);

    if (!usb_.open(kElanVendorID, pid, kElanInterface, kElanEpCmdOut, kElanEpCmdIn, errorOut, kElanEpImgIn))
        return false;

    usb_.clearStalls();
    usb_.drainInEndpoint(40U, 8U);
    usb_.drainAltInEndpoint(40U, 8U);
    sendStopCmd();

    if ((quirks_ & kQuirkPressPolling) != 0U) {
        fwVersion_ = 0U;
    } else {
        uint8_t fwBuf[2] {};
        if (!sendCmd(kCmdGetFwVer, fwBuf, sizeof(fwBuf), kCmdTimeoutMs, nullptr, errorOut)) {
            usb_.close();
            return false;
        }
        fwVersion_ = static_cast<uint16_t>((static_cast<uint16_t>(fwBuf[0]) << 8) | fwBuf[1]);
    }

    uint8_t dimBuf[4] {};
    if (!sendCmd(kCmdGetDim, dimBuf, sizeof(dimBuf), kCmdTimeoutMs, nullptr, errorOut)) {
        usb_.close();
        return false;
    }

    uint32_t w = (quirks_ & kQuirkNotRotated) != 0U ? dimBuf[0] : dimBuf[2];
    uint32_t h = (quirks_ & kQuirkNotRotated) != 0U ? dimBuf[2] : dimBuf[0];
    // Some ELAN revisions report zero-based max indices (odd values) instead of pixel counts.
    if ((w & 1U) != 0U && (h & 1U) != 0U) {
        w++;
        h++;
    }
    if (w < 40U || h < 40U || w > 512U || h > 512U) {
        if (errorOut) {
            char msg[128];
            snprintf(msg, sizeof(msg), "unexpected ELAN sensor dimensions %ux%u", w, h);
            *errorOut = msg;
        }
        usb_.close();
        return false;
    }
    width_ = w;
    height_ = h;

    if ((quirks_ & kQuirk0907) != 0U) {
        uint8_t dummy[2] {};
        (void)sendCmd(kCmdActivate0907, dummy, sizeof(dummy), kCmdTimeoutMs);
    }

    if (!runCalibrationIfSupported(errorOut)) {
        usb_.close();
        return false;
    }

    char serialBuf[48];
    snprintf(serialBuf, sizeof(serialBuf), "ELAN-%04X-%04X-%08X", productID_, fwVersion_, usb_.locationID());
    serial_ = serialBuf;

    logMsg("ready pid=0x%04x fw=0x%04x dim=%ux%u quirks=0x%x", productID_, fwVersion_, width_, height_, quirks_);
    return true;
}

void NTIDElanUSBSensor::shutdownHardware() {
    sendStopCmd();
    usb_.close();
}

bool NTIDElanUSBSensor::waitForFingerDown(uint64_t opId, bool &recalibrateNeeded, std::string *errorOut) {
    recalibrateNeeded = false;

    if ((quirks_ & kQuirkPressPolling) != 0U) {
        std::vector<uint16_t> probe16;
        std::vector<uint32_t> healSum;
        uint32_t healCount = 0;
        uint32_t bgMean = frameMean16(background_);
        while (!stopWorker_.load() && !sleepRequested_.load() && activeOpId_.load() == opId) {
            std::string err;
            if (!readRawFrame(probe16, &err)) {
                if (errorOut)
                    *errorOut = err;
                return false;
            }
            if (frameHasTouch(probe16, kPressTouchDownPct))
                return true;

            // Self-heal if initial calibration happened while a finger was touching the sensor:
            // touching always raises pixel values on ELAN capacitive sensors, so sustained lower
            // empty frames indicate a cleaner baseline.
            if (probe16.size() == background_.size() && !probe16.empty() &&
                !frameHasTouch(probe16, kPressTouchLiftPct)) {
                uint32_t probeMean = frameMean16(probe16);
                if (probeMean + 300U < bgMean) {
                    if (healCount == 0)
                        healSum.assign(probe16.size(), 0);
                    for (size_t i = 0; i < probe16.size(); i++)
                        healSum[i] += probe16[i];
                    if (++healCount >= 3U) {
                        for (size_t i = 0; i < background_.size(); i++)
                            background_[i] = static_cast<uint16_t>(healSum[i] / healCount);
                        uint32_t newMean = frameMean16(background_);
                        logMsg("press-polling background self-healed (bgMean %u -> %u)", bgMean, newMean);
                        bgMean = newMean;
                        healCount = 0;
                    }
                } else {
                    healCount = 0;
                }
            } else {
                healCount = 0;
            }
            usleep(kPressPollIntervalUs);
        }
        return false;
    }

    usb_.drainInEndpoint(15U, 4U);
    (void)usb_.bulkWrite(kCmdLedOn, sizeof(kCmdLedOn), kCmdTimeoutMs);

    while (!stopWorker_.load() && !sleepRequested_.load() && activeOpId_.load() == opId) {
        uint8_t status = 0;
        bool timedOut = false;
        std::string err;
        if (!sendCmd(kCmdPreScan, &status, 1U, kPreScanSliceMs, &timedOut, &err)) {
            if (timedOut) {
                sendStopCmd();
                continue;
            }
            if (errorOut)
                *errorOut = err;
            return false;
        }
        if (status == 0x55U)
            return true;
        if (status == 0xFFU) {
            recalibrateNeeded = true;
            return false;
        }
        if (status == 0x00U || status == 0xAFU || status == 0xCAU) {
            usleep(20000U);
            continue;
        }
        logMsg("unexpected pre_scan status 0x%02x, retrying", status);
        sendStopCmd();
        usleep(40000U);
    }
    sendStopCmd();
    return false;
}

void NTIDElanUSBSensor::waitForFingerLift(uint64_t opId) {
    sendStopCmd();
    if (opId != 0 && activeOpId_.load() != opId)
        return;

    if ((quirks_ & kQuirkPressPolling) != 0U) {
        usleep(40000U);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
        while (!stopWorker_.load() && !sleepRequested_.load() && std::chrono::steady_clock::now() < deadline) {
            if (opId != 0 && activeOpId_.load() != opId)
                break;
            std::vector<uint16_t> probe16;
            if (!readRawFrame(probe16))
                break;
            if (!frameHasTouch(probe16, kPressTouchLiftPct))
                break;
            usleep(40000U);
        }
        sendStopCmd();
        return;
    }

    usleep(60000U);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1800);
    while (!stopWorker_.load() && !sleepRequested_.load() && std::chrono::steady_clock::now() < deadline) {
        if (opId != 0 && activeOpId_.load() != opId)
            break;
        std::vector<uint16_t> probe16;
        if (!readRawFrame(probe16))
            break;
        uint32_t diff = frameDiffMean(probe16, background_);
        if (diff < 220U)
            break;
        usleep(60000U);
    }
    sendStopCmd();
}

bool NTIDElanUSBSensor::captureNormalizedFrame(NTIDGrayFrame &frameOut, bool &weakContactOut, std::string *errorOut) {
    weakContactOut = false;
    std::vector<uint16_t> raw16;

    if ((quirks_ & kQuirkPressPolling) != 0U) {
        const size_t pixelCount = static_cast<size_t>(width_) * static_cast<size_t>(height_);
        if (background_.size() != pixelCount) {
            if (errorOut)
                *errorOut = "ELAN background reference frame is not calibrated";
            return false;
        }
        std::vector<uint32_t> sum(pixelCount, 0);
        uint32_t used = 0;
        std::vector<uint16_t> frame;
        for (uint32_t i = 0; i < kPressCaptureFrames; i++) {
            if (!readRawFrame(frame, errorOut))
                return false;
            if (!frameHasTouch(frame, kPressTouchHoldPct))
                break;
            for (size_t j = 0; j < pixelCount; j++)
                sum[j] += frame[j];
            used++;
        }
        if (used == 0) {
            weakContactOut = true;
            return true;
        }
        raw16.resize(pixelCount);
        for (size_t j = 0; j < pixelCount; j++)
            raw16[j] = static_cast<uint16_t>(sum[j] / used);
    } else {
        if (!readRawFrame(raw16, errorOut))
            return false;
        if (background_.size() != raw16.size()) {
            if (errorOut)
                *errorOut = "ELAN background reference frame is not calibrated";
            return false;
        }
    }

    std::vector<uint16_t> sub(raw16.size(), 0);
    uint64_t posSum = 0;
    for (size_t i = 0; i < raw16.size(); i++) {
        uint16_t d = (raw16[i] > background_[i]) ? static_cast<uint16_t>(raw16[i] - background_[i]) : 0U;
        sub[i] = d;
        posSum += d;
    }

    // Reject empty or grazing frames before contrast stretching so noise never counts as a failed match.
    if (sub.empty() || (posSum / sub.size()) < kMinContactDeltaMean) {
        weakContactOut = true;
        return true;
    }

    frameOut.width = width_;
    frameOut.height = height_;
    normalizeThirds(sub, frameOut.pixels);
    return true;
}

bool NTIDElanUSBSensor::open(const NTIDSensorInitOptions &options,
                             const NTIDSensorCallbacks &callbacks,
                             std::string *errorOut) {
    close();
    initOpts_ = options;
    callbacks_ = callbacks;
    press_.reset();
    stopWorker_.store(false);
    sleepRequested_.store(false);
    needsReinit_.store(false);
    activeOpId_.store(0);
    activeMode_.store(OpMode::Idle);

    if (!initHardware(errorOut))
        return false;

    opened_.store(true);
    worker_ = std::thread(&NTIDElanUSBSensor::workerLoop, this);
    return true;
}

void NTIDElanUSBSensor::close() {
    stopWorker_.store(true);
    activeOpId_.store(0);
    activeMode_.store(OpMode::Idle);
    usb_.abortTransfers();
    opCv_.notify_all();
    if (worker_.joinable())
        worker_.join();
    shutdownHardware();
    press_.reset();
    opened_.store(false);
}

bool NTIDElanUSBSensor::isOpen() const { return opened_.load(); }

std::string NTIDElanUSBSensor::serialNumber() const { return serial_; }

std::string NTIDElanUSBSensor::statusSummary() const {
    char buf[160];
    snprintf(buf,
             sizeof(buf),
             "elan:%s pid=0x%04x fw=0x%04x dim=%ux%u",
             opened_.load() ? "ready" : "closed",
             productID_,
             fwVersion_,
             width_,
             height_);
    return buf;
}

bool NTIDElanUSBSensor::startEnroll(uint64_t opId, uint32_t, const uint8_t[16], std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "ELAN sensor is not open";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        pendingGallery_.clear();
        activeMode_.store(OpMode::Enroll);
        activeOpId_.store(opId);
    }
    opCv_.notify_all();
    return true;
}

bool NTIDElanUSBSensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!opened_.load() || opId == 0 || activeOpId_.load() != opId) {
        if (errorOut)
            *errorOut = "no matching enroll operation";
        return false;
    }
    opCv_.notify_all();
    return true;
}

bool NTIDElanUSBSensor::startMatch(uint64_t opId,
                                   const std::vector<NTIDIdentityBlob> &gallery,
                                   bool,
                                   bool allowAdaptiveUpdate,
                                   std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "ELAN sensor is not open";
        return false;
    }
    auto decoded = press_.decodeGallery(gallery);
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        pendingGallery_ = std::move(decoded);
        pendingAllowAdaptive_ = allowAdaptiveUpdate;
        activeMode_.store(OpMode::Match);
        activeOpId_.store(opId);
    }
    opCv_.notify_all();
    return true;
}

bool NTIDElanUSBSensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "ELAN sensor is not open";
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

void NTIDElanUSBSensor::cancelOperation(uint64_t opId) {
    if (opId == 0 || activeOpId_.load() == opId) {
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        if ((quirks_ & kQuirkPressPolling) == 0U)
            usb_.abortTransfers();
        opCv_.notify_all();
    }
}

void NTIDElanUSBSensor::prepareForSleep() {
    sleepRequested_.store(true);
    usb_.abortTransfers();
    opCv_.notify_all();
}

void NTIDElanUSBSensor::handleWake() {
    sleepRequested_.store(false);
    needsReinit_.store(true);
    opCv_.notify_all();
}

void NTIDElanUSBSensor::workerLoop() {
    uint32_t backoffMs = 250U;
    while (!stopWorker_.load()) {
        if (sleepRequested_.load()) {
            shutdownHardware();
            std::unique_lock<std::mutex> lock(opMutex_);
            opCv_.wait_for(lock, std::chrono::milliseconds(200), [this]() {
                return stopWorker_.load() || !sleepRequested_.load();
            });
            continue;
        }

        if (needsReinit_.load() || !usb_.isOpen()) {
            shutdownHardware();
            std::string err;
            if (initHardware(&err)) {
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

        bool recalib = false;
        std::string err;
        if (!waitForFingerDown(opId, recalib, &err)) {
            if (recalib) {
                sendStopCmd();
                if (!runCalibrationIfSupported(&err)) {
                    logMsg("recalibration failed: %s", err.c_str());
                    needsReinit_.store(true);
                }
                continue;
            }
            if (!err.empty() && activeOpId_.load() == opId && !stopWorker_.load() && !sleepRequested_.load()) {
                logMsg("USB wait error: %s", err.c_str());
                needsReinit_.store(true);
            }
            continue;
        }

        if (activeOpId_.load() != opId) {
            sendStopCmd();
            continue;
        }

        if (callbacks_.onFingerDown)
            callbacks_.onFingerDown();

        if (mode == OpMode::Presence) {
            waitForFingerLift(opId);
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            continue;
        }

        usleep(kFingerSettleUs);
        if (activeOpId_.load() != opId) {
            sendStopCmd();
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            continue;
        }

        NTIDGrayFrame frame {};
        bool weakContact = false;
        bool captured = captureNormalizedFrame(frame, weakContact, &err);
        if (!captured) {
            logMsg("capture failed: %s", err.c_str());
            sendStopCmd();
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            needsReinit_.store(true);
            continue;
        }

        if (weakContact) {
            logMsg("weak finger contact, requesting retry");
            if (callbacks_.onCaptureFeedback && activeOpId_.load() == opId)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::InsufficientArea);
            waitForFingerLift(opId);
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            continue;
        }

        if (mode == OpMode::Enroll) {
            press_.handleEnrollFrame(
                opId,
                activeOpId_,
                kEnrollTargetSamples,
                frame,
                callbacks_,
                [this]() {
                    activeOpId_.store(0);
                    activeMode_.store(OpMode::Idle);
                },
                [this](const std::string &m) { logMsg("%s", m.c_str()); });
        } else if (mode == OpMode::Match) {
            press_.handleMatchFrame(
                opId,
                activeOpId_,
                [this, opId](std::vector<NTIDPressGallerySlot> &outGallery, bool &allowAdaptive) {
                    std::lock_guard<std::mutex> lock(opMutex_);
                    if (activeOpId_.load() != opId)
                        return false;
                    outGallery = pendingGallery_;
                    allowAdaptive = pendingAllowAdaptive_;
                    return true;
                },
                frame,
                callbacks_,
                [this](const std::string &m) { logMsg("%s", m.c_str()); });
        }

        waitForFingerLift(opId);
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
    }
}

bool NTIDElanUSBSensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    NTIDElanUSBSensor tmp;
    NTIDSensorInitOptions opts {};
    tmp.initOpts_ = opts;
    if (!tmp.initHardware(errorOut))
        return false;
    char buf[192];
    snprintf(buf,
             sizeof(buf),
             "elan usb=%04x:%04x fw=0x%04x dim=%ux%u calibMean=%u quirks=0x%x",
             kElanVendorID,
             tmp.productID_,
             tmp.fwVersion_,
             tmp.width_,
             tmp.height_,
             tmp.calibMean_,
             tmp.quirks_);
    summaryOut = buf;
    tmp.shutdownHardware();
    return true;
}

bool NTIDElanUSBSensor::runStandaloneTool(const std::string &tool,
                                          const std::string &,
                                          std::string &outputOut,
                                          std::string *errorOut) const {
    if (tool == "probe" || tool == "status" || tool == "version")
        return probeHardwareSummary(outputOut, errorOut);

    if (tool != "capture") {
        if (errorOut)
            *errorOut = "supported ELAN tools: probe, capture";
        return false;
    }

    NTIDElanUSBSensor tmp;
    tmp.initOpts_.verbose = true;
    if (!tmp.initHardware(errorOut))
        return false;

    fprintf(stderr, "Place your finger on the ELAN sensor (%ux%u)...\n", tmp.width_, tmp.height_);
    tmp.activeOpId_.store(1U);
    bool recalib = false;
    bool gotDown = false;
    for (int attempt = 0; attempt < 3 && !gotDown; attempt++) {
        gotDown = tmp.waitForFingerDown(1U, recalib, errorOut);
        if (!gotDown && recalib) {
            if (!tmp.runCalibrationIfSupported(errorOut))
                break;
        } else if (!gotDown) {
            break;
        }
    }
    if (!gotDown) {
        tmp.shutdownHardware();
        return false;
    }

    usleep(kFingerSettleUs);
    NTIDGrayFrame frame {};
    bool weakContact = false;
    if (!tmp.captureNormalizedFrame(frame, weakContact, errorOut)) {
        tmp.shutdownHardware();
        return false;
    }
    tmp.waitForFingerLift(1U);
    tmp.shutdownHardware();

    if (weakContact) {
        if (errorOut)
            *errorOut = "weak finger contact (press flat on sensor)";
        return false;
    }

    NTIDPressView view {};
    std::string reason;
    NTIDPressMatcher matcher;
    bool ok = matcher.extractView(frame, view, &reason);
    char buf[192];
    snprintf(buf,
             sizeof(buf),
             "elan usb=%04x:%04x captured %ux%u keypoints=%zu quality=%s%s%s",
             kElanVendorID,
             tmp.productID_,
             frame.width,
             frame.height,
             view.keypoints.size(),
             ok ? "accepted" : "rejected",
             reason.empty() ? "" : " reason=",
             reason.c_str());
    outputOut = buf;
    return true;
}
