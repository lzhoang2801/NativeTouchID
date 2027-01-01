//
// ntid_elan70.cpp
// NativeTouchID
//
// ELAN 04f3:0C70 USB fingerprint sensor driver.
// Protocol / thresholds ported from the verified hack-fpc ELAN 0c70 implementation:
//   handshake 9a 10 -> 40 9a 10 00, config 46 07 80 01 04 40 00 00 00,
//   poll 40 31 + 40 3f -> 55, frame 00 09 -> 12800B on EP 0x82, abort 00 0b.
//

#include "ntid_elan70.hpp"

#include <algorithm>
#include <chrono>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace {

constexpr uint16_t kElanVendorID = 0x04F3U;
constexpr uint16_t kElan70ProductID = 0x0C70U;
constexpr uint8_t kElanInterface = 0U;
constexpr uint8_t kEpCmdOut = 0x01U;
constexpr uint8_t kEpImgIn = 0x82U;
constexpr uint8_t kEpStatIn = 0x83U;

constexpr uint8_t kCmdHandshake[2] {0x9AU, 0x10U};
constexpr uint8_t kCmdConfig[9] {0x46U, 0x07U, 0x80U, 0x01U, 0x04U, 0x40U, 0x00U, 0x00U, 0x00U};
constexpr uint8_t kCmdPoll1[2] {0x40U, 0x31U};
constexpr uint8_t kCmdPoll2[2] {0x40U, 0x3FU};
constexpr uint8_t kCmdGetImage[2] {0x00U, 0x09U};
constexpr uint8_t kCmdAbort[2] {0x00U, 0x0BU};

constexpr uint8_t kRespFingerPresent = 0x55U;

constexpr uint32_t kCmdTimeoutMs = 1000U;
constexpr uint32_t kPollTimeoutMs = 300U;
constexpr uint32_t kImageTimeoutMs = 2000U;

constexpr uint32_t kEnrollTargetSamples = 10U;
constexpr uint32_t kMaxViewsPerTemplate = 16U;
// Measured on the 04f3:0c70 (12 frames ~18ms apart after finger detect):
// frame 0 ridge ~0.21, frame 1 ~0.77, peak ~0.86 around 105-140ms.
// 8 frames (~140ms) reliably covers the peak.
constexpr uint32_t kBurstFrames = 8U;

// Calibrated on the ELAN 0c70 implementation: genuine presses 0.747..0.930,
// impostor presses 0.438..0.581, midpoint 0.664 -> 0.66.
constexpr double kMatchThreshold = 0.66;

constexpr double kMinQualityMatch = 0.40;
constexpr double kMinQualityEnroll = 0.60;
constexpr double kMinRidgeEnroll = 0.50;
constexpr double kAutoLearnCeiling = 0.90;

// Same-finger held frames have MAE 1.6..6.5, distinct presses 26..78.
constexpr double kSameFrameMae = 15.0;

constexpr size_t kPixels = static_cast<size_t>(ntid_elan70::kPixelCount);

constexpr char kBlobMagic[8] = {'N', 'T', 'I', 'D', 'E', 'L', '7', '0'};
constexpr uint32_t kBlobVersion = 1U;

void appendU32(std::vector<uint8_t> &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFU));
}

uint32_t readU32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

double frameMae(const std::vector<uint8_t> &a, const std::vector<uint8_t> &b) {
    if (a.size() != b.size() || a.empty())
        return 255.0;
    uint64_t acc = 0;
    for (size_t i = 0; i < a.size(); i++)
        acc += (a[i] > b[i]) ? static_cast<uint64_t>(a[i] - b[i]) : static_cast<uint64_t>(b[i] - a[i]);
    return static_cast<double>(acc) / static_cast<double>(a.size());
}

} // namespace

NTIDElan70Sensor::~NTIDElan70Sensor() { close(); }

const NTIDSensorDescriptor &NTIDElan70Sensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc = []() {
        NTIDSensorDescriptor d {};
        d.id = "elan70";
        d.displayName = "ELAN 0C70 USB Fingerprint Sensor";
        d.vendor = "ELAN";
        d.usbMatches.push_back({kElanVendorID, kElan70ProductID});
        d.capabilities = kNTIDSensorCapMatchOnHost;
        d.enrollSamples = kEnrollTargetSamples;
        return d;
    }();
    return kDesc;
}

const NTIDSensorDescriptor &NTIDElan70Sensor::descriptor() const { return staticDescriptor(); }

bool NTIDElan70Sensor::findPresentDevice(uint16_t &productOut, NTIDUSBDeviceInfo *infoOut) {
    auto devices = NTIDUSBDevice::enumerateDevices(kElanVendorID, kElan70ProductID);
    if (devices.empty())
        return false;
    productOut = devices.front().productID;
    if (infoOut)
        *infoOut = devices.front();
    return true;
}

bool NTIDElan70Sensor::probe(std::string *detailOut) const {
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

void NTIDElan70Sensor::logMsg(const char *fmt, ...) const {
    if (!initOpts_.verbose && !callbacks_.onLog)
        return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (callbacks_.onLog)
        callbacks_.onLog(std::string("[elan70] ") + buf);
    else if (initOpts_.verbose)
        fprintf(stderr, "[elan70] %s\n", buf);
}

bool NTIDElan70Sensor::serializeBlob(const NTIDElan70Template &tmpl, std::vector<uint8_t> &blobOut) {
    if (tmpl.width != ntid_elan70::kImageWidth || tmpl.height != ntid_elan70::kImageHeight || tmpl.views.empty() ||
        tmpl.views.size() > kMaxViewsPerTemplate)
        return false;
    for (const auto &view : tmpl.views) {
        if (view.size() != kPixels)
            return false;
    }
    blobOut.clear();
    blobOut.reserve(24U + tmpl.views.size() * kPixels * sizeof(float));
    blobOut.insert(blobOut.end(), kBlobMagic, kBlobMagic + sizeof(kBlobMagic));
    appendU32(blobOut, kBlobVersion);
    appendU32(blobOut, tmpl.width);
    appendU32(blobOut, tmpl.height);
    appendU32(blobOut, static_cast<uint32_t>(tmpl.views.size()));
    for (const auto &view : tmpl.views) {
        for (size_t i = 0; i < kPixels; i++) {
            uint32_t bits = 0;
            memcpy(&bits, &view[i], sizeof(bits));
            appendU32(blobOut, bits);
        }
    }
    return true;
}

bool NTIDElan70Sensor::deserializeBlob(const uint8_t *data, size_t len, NTIDElan70Template &tmplOut) {
    if (!data || len < 24U || memcmp(data, kBlobMagic, sizeof(kBlobMagic)) != 0)
        return false;
    uint32_t version = readU32(data + 8);
    uint32_t width = readU32(data + 12);
    uint32_t height = readU32(data + 16);
    uint32_t count = readU32(data + 20);
    if (version != kBlobVersion || width != ntid_elan70::kImageWidth || height != ntid_elan70::kImageHeight ||
        count == 0 || count > kMaxViewsPerTemplate)
        return false;
    size_t perView = kPixels * sizeof(float);
    if (len != 24U + static_cast<size_t>(count) * perView)
        return false;

    NTIDElan70Template tmpl {};
    tmpl.width = width;
    tmpl.height = height;
    tmpl.views.reserve(count);
    const uint8_t *p = data + 24;
    for (uint32_t v = 0; v < count; v++) {
        std::vector<float> view(kPixels);
        for (size_t i = 0; i < kPixels; i++) {
            uint32_t bits = readU32(p);
            memcpy(&view[i], &bits, sizeof(float));
            p += 4;
        }
        tmpl.views.push_back(std::move(view));
    }
    tmplOut = std::move(tmpl);
    return true;
}

bool NTIDElan70Sensor::initHardware(std::string *errorOut) {
    uint16_t pid = initOpts_.matchedProductID;
    if (pid == 0) {
        if (!findPresentDevice(pid)) {
            if (errorOut)
                *errorOut = "no ELAN 0C70 USB fingerprint sensor detected";
            return false;
        }
    } else if (pid != kElan70ProductID) {
        if (errorOut)
            *errorOut = "unsupported ELAN 0C70 product ID";
        return false;
    }

    if (!usb_.open(kElanVendorID, kElan70ProductID, kElanInterface, kEpCmdOut, kEpStatIn, errorOut, kEpImgIn))
        return false;

    usb_.clearStalls();

    char serialBuf[48];
    snprintf(serialBuf, sizeof(serialBuf), "ELAN70-0C70-%08X", usb_.locationID());
    serial_ = serialBuf;

    logMsg("ready pid=0x%04x dim=%ux%u loc=0x%08x",
           kElan70ProductID,
           ntid_elan70::kImageWidth,
           ntid_elan70::kImageHeight,
           usb_.locationID());
    return true;
}

void NTIDElan70Sensor::shutdownHardware() {
    sendAbort();
    usb_.close();
}

void NTIDElan70Sensor::sendAbort() {
    if (!usb_.isOpen())
        return;
    (void)usb_.bulkWrite(kCmdAbort, sizeof(kCmdAbort), 500U);
}

bool NTIDElan70Sensor::sessionBegin(std::string *errorOut) {
    if (!usb_.isOpen()) {
        if (errorOut)
            *errorOut = "ELAN70 sensor is not open";
        return false;
    }
    if (!usb_.bulkWrite(kCmdHandshake, sizeof(kCmdHandshake), kCmdTimeoutMs, errorOut))
        return false;

    uint8_t resp[8] {};
    size_t got = 0;
    bool timedOut = false;
    std::string readErr;
    if (!usb_.bulkRead(resp, sizeof(resp), got, kCmdTimeoutMs, &timedOut, &readErr)) {
        if (errorOut) {
            if (timedOut) {
                usb_.abortInPipe();
                usb_.clearStallInPipe();
                *errorOut = "ELAN70 handshake response timeout";
            } else {
                *errorOut = readErr.empty() ? "ELAN70 handshake read failed" : readErr;
            }
        }
        return false;
    }
    if (got < 2 || resp[0] != 0x40 || resp[1] != 0x9A) {
        if (errorOut) {
            char msg[96];
            snprintf(msg, sizeof(msg), "unexpected ELAN70 handshake response (got=%zu first=0x%02x)", got,
                     got > 0 ? resp[0] : 0);
            *errorOut = msg;
        }
        return false;
    }

    if (!usb_.bulkWrite(kCmdConfig, sizeof(kCmdConfig), kCmdTimeoutMs, errorOut))
        return false;
    return true;
}

bool NTIDElan70Sensor::sessionRecover() {
    if (!usb_.isOpen())
        return false;
    usb_.abortTransfers();
    usleep(50000U);
    usb_.clearStalls();
    usleep(20000U);
    if (sessionBegin(nullptr))
        return true;
    usleep(200000U);
    usb_.abortTransfers();
    usb_.clearStalls();
    usleep(50000U);
    return sessionBegin(nullptr);
}

bool NTIDElan70Sensor::sessionBeginWithRetry(std::string *errorOut) {
    std::string lastErr;
    for (int i = 0; i < 4 && !stopWorker_.load(); i++) {
        if (sessionBegin(&lastErr))
            return true;
        usleep(400000U);
        if (sessionRecover())
            return true;
    }
    if (errorOut)
        *errorOut = lastErr.empty() ? "ELAN70 session reset failed" : lastErr;
    return false;
}

NTIDElan70Sensor::PollResult NTIDElan70Sensor::pollFingerOnce(std::string *errorOut) {
    if (!usb_.isOpen()) {
        if (errorOut)
            *errorOut = "ELAN70 sensor is not open";
        return PollResult::Error;
    }
    if (!usb_.bulkWrite(kCmdPoll1, sizeof(kCmdPoll1), kCmdTimeoutMs, errorOut))
        return PollResult::Error;
    if (!usb_.bulkWrite(kCmdPoll2, sizeof(kCmdPoll2), kCmdTimeoutMs, errorOut))
        return PollResult::Error;

    uint8_t status = 0;
    size_t got = 0;
    bool timedOut = false;
    std::string readErr;
    if (!usb_.bulkRead(&status, 1U, got, kPollTimeoutMs, &timedOut, &readErr)) {
        if (timedOut) {
            // No response means no finger yet. Abort the pending IN transaction so the
            // next poll is not eaten by a stale transfer.
            usb_.abortInPipe();
            usb_.clearStallInPipe();
            return PollResult::Absent;
        }
        if (errorOut)
            *errorOut = readErr.empty() ? "ELAN70 poll read failed" : readErr;
        return PollResult::Error;
    }
    if (got >= 1 && status == kRespFingerPresent)
        return PollResult::Present;
    return PollResult::Absent;
}

bool NTIDElan70Sensor::waitForFinger(uint64_t opId, std::string *errorOut) {
    while (!stopWorker_.load() && !sleepRequested_.load() && activeOpId_.load() == opId) {
        std::string err;
        PollResult res = pollFingerOnce(&err);
        if (res == PollResult::Present)
            return true;
        if (res == PollResult::Error) {
            if (activeOpId_.load() == opId && !stopWorker_.load() && !sleepRequested_.load()) {
                if (errorOut)
                    *errorOut = err;
            }
            return false;
        }
    }
    return false;
}

void NTIDElan70Sensor::waitForFingerLift(uint64_t opId) {
    sendAbort();
    if (opId != 0 && activeOpId_.load() != opId)
        return;
    usleep(60000U);
    int absent = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
    while (!stopWorker_.load() && !sleepRequested_.load() &&
           (opId == 0 || activeOpId_.load() == opId) && std::chrono::steady_clock::now() < deadline) {
        PollResult res = pollFingerOnce(nullptr);
        if (res == PollResult::Present) {
            absent = 0;
            usleep(60000U);
            continue;
        }
        if (res == PollResult::Error)
            break;
        absent++;
        if (absent >= 2)
            break;
        usleep(50000U);
    }
    sendAbort();
}

bool NTIDElan70Sensor::grabFrame(std::vector<uint8_t> &rawOut, std::string *errorOut) {
    if (!usb_.bulkWrite(kCmdGetImage, sizeof(kCmdGetImage), kCmdTimeoutMs, errorOut))
        return false;

    std::vector<uint8_t> raw(ntid_elan70::kRawFrameBytes, 0);
    size_t got = 0;
    bool timedOut = false;
    std::string readErr;
    if (!usb_.bulkReadAlt(raw.data(), raw.size(), got, kImageTimeoutMs, &timedOut, &readErr)) {
        if (errorOut) {
            if (timedOut) {
                usb_.abortAltIn();
                *errorOut = "ELAN70 image read timeout";
            } else {
                *errorOut = readErr.empty() ? "ELAN70 image read failed" : readErr;
            }
        }
        return false;
    }
    if (got != raw.size()) {
        if (errorOut) {
            char msg[96];
            snprintf(msg, sizeof(msg), "ELAN70 short image frame (%zu/%zu bytes)", got, raw.size());
            *errorOut = msg;
        }
        return false;
    }
    rawOut.swap(raw);
    return true;
}

bool NTIDElan70Sensor::captureBurst(std::vector<uint8_t> &rawBestOut, double &ridgeOut, std::string *errorOut) {
    bool gotAny = false;
    double bestRidge = -1.0;
    std::vector<uint8_t> bestRaw;
    std::vector<uint8_t> raw;
    std::string lastErr;

    for (uint32_t i = 0; i < kBurstFrames; i++) {
        if (stopWorker_.load() || sleepRequested_.load())
            break;
        if (!grabFrame(raw, &lastErr)) {
            logMsg("frame grab failed: %s", lastErr.c_str());
            if (!sessionRecover())
                break;
            continue;
        }
        double rs = ntid_elan70::ridgeScore(raw.data());
        if (!gotAny || rs > bestRidge) {
            bestRidge = rs;
            bestRaw = raw;
            gotAny = true;
        }
    }
    if (!gotAny) {
        if (errorOut)
            *errorOut = lastErr.empty() ? "ELAN70 captured no valid frame" : lastErr;
        return false;
    }
    rawBestOut = std::move(bestRaw);
    ridgeOut = bestRidge;
    return true;
}

bool NTIDElan70Sensor::open(const NTIDSensorInitOptions &options,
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
    enrollOpId_ = 0;
    pendingEnroll_ = {};
    pendingGallery_.clear();
    havePrevFrame_ = false;
    prevFrame_.clear();

    if (!initHardware(errorOut))
        return false;

    opened_.store(true);
    worker_ = std::thread(&NTIDElan70Sensor::workerLoop, this);
    return true;
}

void NTIDElan70Sensor::close() {
    stopWorker_.store(true);
    activeOpId_.store(0);
    activeMode_.store(OpMode::Idle);
    usb_.abortTransfers();
    opCv_.notify_all();
    if (worker_.joinable())
        worker_.join();
    shutdownHardware();
    pendingGallery_.clear();
    opened_.store(false);
}

bool NTIDElan70Sensor::isOpen() const { return opened_.load(); }

std::string NTIDElan70Sensor::serialNumber() const { return serial_; }

std::string NTIDElan70Sensor::statusSummary() const {
    char buf[160];
    snprintf(buf,
             sizeof(buf),
             "elan70:%s pid=0x%04x dim=%ux%u",
             opened_.load() ? "ready" : "closed",
             kElan70ProductID,
             ntid_elan70::kImageWidth,
             ntid_elan70::kImageHeight);
    return buf;
}

bool NTIDElan70Sensor::startEnroll(uint64_t opId, uint32_t, const uint8_t[16], std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "ELAN70 sensor is not open";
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

bool NTIDElan70Sensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!opened_.load() || opId == 0 || activeOpId_.load() != opId) {
        if (errorOut)
            *errorOut = "no matching enroll operation";
        return false;
    }
    opCv_.notify_all();
    return true;
}

bool NTIDElan70Sensor::startMatch(uint64_t opId,
                                  const std::vector<NTIDIdentityBlob> &gallery,
                                  bool extendEnroll,
                                  bool allowAdaptiveUpdate,
                                  std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "ELAN70 sensor is not open";
        return false;
    }
    std::vector<NTIDElan70GallerySlot> decoded;
    decoded.reserve(gallery.size());
    for (const auto &blob : gallery) {
        NTIDElan70Template tmpl {};
        if (!deserializeBlob(blob.data.data(), blob.data.size(), tmpl))
            continue;
        NTIDElan70GallerySlot slot {};
        slot.uid = blob.uid;
        memcpy(slot.uuid, blob.uuid, sizeof(slot.uuid));
        slot.tmpl = std::move(tmpl);
        decoded.push_back(std::move(slot));
    }
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        pendingGallery_ = std::move(decoded);
        pendingExtendEnroll_ = extendEnroll;
        pendingAllowAdaptive_ = allowAdaptiveUpdate;
        activeMode_.store(OpMode::Match);
        activeOpId_.store(opId);
    }
    opCv_.notify_all();
    return true;
}

bool NTIDElan70Sensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "ELAN70 sensor is not open";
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

void NTIDElan70Sensor::cancelOperation(uint64_t opId) {
    if (opId == 0 || activeOpId_.load() == opId) {
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        usb_.abortTransfers();
        opCv_.notify_all();
    }
}

void NTIDElan70Sensor::prepareForSleep() {
    sleepRequested_.store(true);
    usb_.abortTransfers();
    opCv_.notify_all();
}

void NTIDElan70Sensor::handleWake() {
    sleepRequested_.store(false);
    needsReinit_.store(true);
    opCv_.notify_all();
}

void NTIDElan70Sensor::processActiveOp(uint64_t opId, OpMode mode) {
    std::string err;
    if (!sessionBeginWithRetry(&err)) {
        if (activeOpId_.load() == opId && !stopWorker_.load() && !sleepRequested_.load()) {
            logMsg("session reset failed: %s", err.c_str());
            needsReinit_.store(true);
        }
        return;
    }
    if (activeOpId_.load() != opId)
        return;

    if (!waitForFinger(opId, &err)) {
        if (activeOpId_.load() == opId && !stopWorker_.load() && !sleepRequested_.load())
            needsReinit_.store(true);
        return;
    }
    if (activeOpId_.load() != opId)
        return;

    if (callbacks_.onFingerDown)
        callbacks_.onFingerDown();

    if (mode == OpMode::Presence) {
        waitForFingerLift(opId);
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        return;
    }

    std::vector<uint8_t> bestRaw;
    double ridge = 0.0;
    if (!captureBurst(bestRaw, ridge, &err)) {
        logMsg("capture failed: %s", err.c_str());
        sendAbort();
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        if (activeOpId_.load() == opId)
            needsReinit_.store(true);
        return;
    }
    sendAbort();
    if (activeOpId_.load() != opId) {
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        return;
    }

    std::vector<uint8_t> gray(kPixels);
    ntid_elan70::normalizeRawFrame(bestRaw.data(), gray.data());
    double qStd = 0.0;
    double q = ntid_elan70::quality(gray.data(), &qStd);

    if (havePrevFrame_) {
        double mae = frameMae(gray, prevFrame_);
        if (mae < kSameFrameMae) {
            logMsg("duplicate latched frame ignored (MAE %.2f)", mae);
            waitForFingerLift(opId);
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            return;
        }
    }
    prevFrame_ = gray;
    havePrevFrame_ = true;

    if (q < kMinQualityMatch) {
        logMsg("low quality %.3f (ridge %.3f, std %.1f), requesting retry", q, ridge, qStd);
        if (callbacks_.onCaptureFeedback && activeOpId_.load() == opId)
            callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
        waitForFingerLift(opId);
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        return;
    }

    if (mode == OpMode::Enroll) {
        if (ridge < kMinRidgeEnroll || q < kMinQualityEnroll) {
            logMsg("enroll sample rejected quality=%.3f ridge=%.3f", q, ridge);
            if (callbacks_.onCaptureFeedback && activeOpId_.load() == opId) {
                callbacks_.onCaptureFeedback(
                    opId, ridge < kMinRidgeEnroll ? NTIDCaptureFeedback::InsufficientArea
                                                   : NTIDCaptureFeedback::PoorQuality);
            }
            waitForFingerLift(opId);
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            return;
        }

        if (enrollOpId_ != opId) {
            enrollOpId_ = opId;
            pendingEnroll_ = {};
        }
        if (pendingEnroll_.width == 0) {
            pendingEnroll_.width = ntid_elan70::kImageWidth;
            pendingEnroll_.height = ntid_elan70::kImageHeight;
        }
        if (pendingEnroll_.views.size() < kMaxViewsPerTemplate) {
            std::vector<float> tpl(kPixels);
            ntid_elan70::preprocess(gray.data(), tpl.data());
            pendingEnroll_.views.push_back(std::move(tpl));
        }
        const uint32_t count = static_cast<uint32_t>(pendingEnroll_.views.size());
        logMsg("enroll sample accepted count=%u/%u quality=%.3f ridge=%.3f",
               count,
               kEnrollTargetSamples,
               q,
               ridge);
        if (callbacks_.onEnrollProgress && activeOpId_.load() == opId)
            callbacks_.onEnrollProgress(opId, count, kEnrollTargetSamples);

        if (count >= kEnrollTargetSamples) {
            std::vector<uint8_t> blob;
            bool ok = serializeBlob(pendingEnroll_, blob);
            pendingEnroll_ = {};
            enrollOpId_ = 0;
            activeOpId_.store(0);
            activeMode_.store(OpMode::Idle);
            if (ok) {
                if (callbacks_.onEnrollCompleted)
                    callbacks_.onEnrollCompleted(opId, blob);
            } else if (callbacks_.onEnrollFailed) {
                callbacks_.onEnrollFailed(opId, "failed to serialize ELAN70 template");
            }
        }
        waitForFingerLift(opId);
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        return;
    }

    if (mode == OpMode::Match) {
        std::vector<NTIDElan70GallerySlot> gallery;
        bool extend = false;
        bool allowAdaptive = true;
        {
            std::lock_guard<std::mutex> lock(opMutex_);
            if (activeOpId_.load() != opId)
                return;
            gallery = pendingGallery_;
            extend = pendingExtendEnroll_;
            allowAdaptive = pendingAllowAdaptive_;
        }

        if (gallery.empty()) {
            if (callbacks_.onNoMatch)
                callbacks_.onNoMatch(opId);
            waitForFingerLift(opId);
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            return;
        }

        std::vector<float> probe(kPixels);
        ntid_elan70::preprocess(gray.data(), probe.data());

        double bestScore = 0.0;
        size_t bestSlot = gallery.size();
        for (size_t i = 0; i < gallery.size(); i++) {
            for (const auto &view : gallery[i].tmpl.views) {
                if (view.size() != kPixels)
                    continue;
                ntid_elan70::MatchResult m = ntid_elan70::matchWide(view.data(), probe.data());
                if (m.score > bestScore) {
                    bestScore = m.score;
                    bestSlot = i;
                }
            }
        }

        if (bestSlot < gallery.size() && bestScore >= kMatchThreshold) {
            const NTIDElan70GallerySlot &slot = gallery[bestSlot];
            std::vector<uint8_t> updatedBlob;
            if (extend && allowAdaptive && bestScore < kAutoLearnCeiling) {
                NTIDElan70Template updated = slot.tmpl;
                if (updated.views.size() < kMaxViewsPerTemplate) {
                    updated.views.push_back(probe);
                    if (serializeBlob(updated, updatedBlob))
                        logMsg("extend-enroll added view score=%.4f views=%zu",
                               bestScore,
                               updated.views.size());
                }
            }
            logMsg("match accepted score=%.4f uid=%u views=%zu", bestScore, slot.uid, slot.tmpl.views.size());
            if (callbacks_.onMatchResult)
                callbacks_.onMatchResult(opId, slot.uid, slot.uuid, updatedBlob.empty() ? nullptr : &updatedBlob);
        } else {
            logMsg("match rejected best=%.4f (quality %.3f, ridge %.3f)", bestScore, q, ridge);
            if (callbacks_.onNoMatch)
                callbacks_.onNoMatch(opId);
        }

        waitForFingerLift(opId);
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        return;
    }
}

void NTIDElan70Sensor::workerLoop() {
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

        processActiveOp(opId, mode);
    }
}

bool NTIDElan70Sensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    NTIDElan70Sensor tmp;
    tmp.initOpts_ = NTIDSensorInitOptions {};
    if (!tmp.initHardware(errorOut))
        return false;
    char buf[192];
    snprintf(buf,
             sizeof(buf),
             "elan70 usb=%04x:%04x dim=%ux%u loc=0x%08x",
             kElanVendorID,
             kElan70ProductID,
             ntid_elan70::kImageWidth,
             ntid_elan70::kImageHeight,
             tmp.usb_.locationID());
    summaryOut = buf;
    tmp.shutdownHardware();
    return true;
}

bool NTIDElan70Sensor::runStandaloneTool(const std::string &tool,
                                         const std::string &,
                                         std::string &outputOut,
                                         std::string *errorOut) const {
    if (tool == "probe" || tool == "status" || tool == "version")
        return probeHardwareSummary(outputOut, errorOut);

    if (tool != "capture") {
        if (errorOut)
            *errorOut = "supported ELAN70 tools: probe, capture";
        return false;
    }

    NTIDElan70Sensor tmp;
    tmp.initOpts_.verbose = true;
    if (!tmp.initHardware(errorOut))
        return false;

    if (!tmp.sessionBeginWithRetry(errorOut)) {
        tmp.shutdownHardware();
        return false;
    }

    fprintf(stderr, "Place your finger on the ELAN 0C70 sensor (%ux%u)...\n",
            ntid_elan70::kImageWidth,
            ntid_elan70::kImageHeight);
    tmp.activeOpId_.store(1U);

    bool present = false;
    std::string err;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (std::chrono::steady_clock::now() < deadline) {
        PollResult res = tmp.pollFingerOnce(&err);
        if (res == PollResult::Present) {
            present = true;
            break;
        }
        if (res == PollResult::Error) {
            if (errorOut)
                *errorOut = err;
            break;
        }
    }
    if (!present) {
        if (errorOut && errorOut->empty())
            *errorOut = "no finger detected within 15 seconds";
        tmp.shutdownHardware();
        return false;
    }

    std::vector<uint8_t> bestRaw;
    double ridge = 0.0;
    if (!tmp.captureBurst(bestRaw, ridge, errorOut)) {
        tmp.shutdownHardware();
        return false;
    }
    tmp.sendAbort();
    tmp.waitForFingerLift(1U);
    tmp.shutdownHardware();

    std::vector<uint8_t> gray(kPixels);
    ntid_elan70::normalizeRawFrame(bestRaw.data(), gray.data());
    double qStd = 0.0;
    double q = ntid_elan70::quality(gray.data(), &qStd);
    char buf[192];
    snprintf(buf,
             sizeof(buf),
             "elan70 usb=%04x:%04x captured %ux%u ridge=%.3f quality=%.3f std=%.1f",
             kElanVendorID,
             kElan70ProductID,
             ntid_elan70::kImageWidth,
             ntid_elan70::kImageHeight,
             ridge,
             q,
             qStd);
    outputOut = buf;
    return true;
}
