//
// ntid_gxfp5a8b.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_gxfp5a8b.hpp"
#include "ntid_gxfp_capture.hpp"
#include "../goodix533c/goodix533c_proto.hpp"
#include "../../transport/ntid_spi_iokit.hpp"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <unistd.h>

namespace {

bool fail(std::string *error, const std::string &message) {
    if (error)
        *error = message;
    return false;
}

class GoodixSPIMailbox final : public Goodix5A8B::Mailbox {
public:
    bool open(std::string *error) { return spi_.open(Goodix5A8B::hardwareID, error); }
    void close() { spi_.close(); }
    bool resetAvailable() const { return spi_.resetAvailable(); }
    bool noReply() const { return replyTimeout_; }
    std::string description() const { return std::string("gxfp5a8b ") + spi_.summary(); }
    void setCSHigh(bool high) { csHigh_ = high; }

    IOReturn exchange(const uint8_t *tx, uint8_t *rx, size_t length) {
        return spi_.transfer(tx, rx, length, kNTIDSPIMaxHz, 0, csHigh_);
    }

    void sleepMs(unsigned ms) { usleep(ms * 1000); }

    bool send(const NTIDSPIRequest &request, std::string &error) override {
        return check(Goodix5A8B::writeMailbox(*this, request), &error);
    }

    bool read(uint8_t *buffer, size_t size, std::string &error) override {
        if (!buffer || !size || size >= kNTIDSPIMaxTransfer)
            return fail(&error, "invalid SPI read size");
        std::vector<uint8_t> frame(size + 1);
        if (!check(Goodix5A8B::receive(*this, frame.data(), size), &error))
            return false;
        memcpy(buffer, frame.data() + 1, size);
        return true;
    }

    bool reset(std::string &error) override { return spi_.reset(true, 10, 420, &error); }

    bool readVersion(std::string &output, std::string &error) override { return version(csHigh_, output, &error); }

    bool version(bool high, std::string &output, std::string *error) {
        csHigh_ = high;
        const IOReturn ret = Goodix5A8B::readVersion(*this, output, replyTimeout_);
        if (replyTimeout_)
            return fail(error, "timeout waiting for a fresh firmware reply");
        if (ret == kIOReturnTimeout)
            return fail(error, "SPI controller transfer timed out");
        return check(ret, error);
    }

private:
    static bool check(IOReturn ret, std::string *error) {
        if (ret == kIOReturnSuccess)
            return true;
        char detail[80];
        snprintf(detail, sizeof(detail), "GXFP5A8B SPI request failed (0x%x)", ret);
        return fail(error, detail);
    }

    NTIDSPIDevice spi_;
    bool csHigh_ {true};
    bool replyTimeout_ {false};
};

}

struct NTIDGxfp5a8b::SessionState {
    GoodixSPIMailbox bus;
    std::string error;
    std::unique_ptr<Goodix5A8B::Capture> capture;
    NTIDRawFrame frame {};
};

const NTIDSensorDescriptor &NTIDGxfp5a8b::staticDescriptor() {
    static const NTIDSensorDescriptor desc {
        "gxfp5a8b",
        "Goodix GF3268/GM168SEC SPI Fingerprint Sensor",
        "Goodix",
        {},
        kNTIDSensorCapMatchOnHost | kNTIDSensorCapEncryptedTransport,
        12U,
        {Goodix5A8B::hardwareID},
    };
    return desc;
}

std::string NTIDGxfp5a8b::describe() { return NTIDSPIDevice::describeACPI(Goodix5A8B::hardwareID); }

NTIDGxfp5a8b::NTIDGxfp5a8b() = default;

NTIDGxfp5a8b::~NTIDGxfp5a8b() { close(); }

void NTIDGxfp5a8b::logMsg(const char *fmt, ...) const {
    if (!callbacks_.onLog)
        return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    callbacks_.onLog(std::string("[gxfp5a8b] ") + buf);
}

bool NTIDGxfp5a8b::probe(std::string *detailOut) const {
    return NTIDSPIDevice::isBridgePresent(Goodix5A8B::hardwareID, detailOut);
}

bool NTIDGxfp5a8b::initHardware(std::string *errorOut) {
    auto state = std::make_unique<SessionState>();
    if (!state->bus.open(errorOut))
        return false;

    const std::string csOpt = options_.driverOption("cs");
    std::vector<bool> polarities;
    if (csOpt == "high")
        polarities = {true};
    else if (csOpt == "low")
        polarities = {false};
    else
        polarities = {true, false};

    std::string version, lastErr;
    bool gotVersion = false;
    bool activeHigh = true;
    for (unsigned pass = 0; pass < 2 && !gotVersion; ++pass) {
        if (pass) {
            if (!state->bus.resetAvailable() || !state->bus.reset(lastErr))
                break;
        }
        for (bool high : polarities) {
            if (state->bus.version(high, version, &lastErr)) {
                activeHigh = high;
                gotVersion = true;
                break;
            }
            if (!state->bus.noReply())
                return fail(errorOut, lastErr);
        }
    }
    if (!gotVersion)
        return fail(errorOut, lastErr.empty() ? "no firmware reply from GXFP5A8B" : lastErr);

    state->bus.setCSHigh(activeHigh);
    state->capture = std::make_unique<Goodix5A8B::Capture>(state->bus, state->error);

    const bool usingZeroPsk = (memcmp(psk_, goodix533c::kDefaultZeroPsk, sizeof(psk_)) == 0);
    bool pskMatched = false;
    const bool pskReadable = state->capture->checkPskZero(pskMatched);
    const bool needsRepair = (version != Goodix5A8B::firmware) || (usingZeroPsk && (!pskReadable || !pskMatched));
    if (needsRepair && usingZeroPsk && state->bus.resetAvailable() && !autoRepairAttempted_) {
        std::vector<uint8_t> fwImage;
        std::string fwErr;
        if (Goodix5A8B::loadVerifiedFirmware(fwImage, fwErr)) {
            autoRepairAttempted_ = true;
            logMsg("pairing mismatch or bootloader detected (fw=%s); auto-repairing sensor pairing", version.c_str());
            if (!state->capture->pair(fwImage.data(), fwImage.size()))
                return fail(errorOut, state->error.empty() ? "GXFP5A8B auto-repair failed" : state->error);
            if (!state->bus.version(activeHigh, version, &lastErr))
                return fail(errorOut, lastErr);
        }
    }

    if (version != Goodix5A8B::firmware)
        return fail(errorOut, "unexpected GXFP5A8B firmware: " + version);

    std::vector<uint8_t> cfgCopy = configTemplate_;
    if (cfgCopy.size() != Goodix5A8B::configSize || !state->capture->start(cfgCopy.data(), psk_))
        return fail(errorOut, state->error.empty() ? "GXFP5A8B capture start failed" : state->error);

    autoRepairAttempted_ = false;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        csHigh_ = activeHigh;
        firmwareVersion_ = version;
    }
    hw_ = std::move(state);
    return true;
}

bool NTIDGxfp5a8b::open(const NTIDSensorInitOptions &options,
                        const NTIDSensorCallbacks &callbacks,
                        std::string *errorOut) {
    close();
    options_ = options;
    callbacks_ = callbacks;
    autoRepairAttempted_ = false;

    std::string err;
    if (!Goodix5A8B::loadRuntimeAssets(configTemplate_, psk_, options.driverOption("psk-file"), err))
        return fail(errorOut, err);

    if (!initHardware(errorOut)) {
        (void)memset_s(psk_, sizeof(psk_), 0, sizeof(psk_));
        configTemplate_.clear();
        return false;
    }

    stopWorker_.store(false);
    sleeping_.store(false);
    requestedMode_.store(CaptureMode::Idle);
    cancelCurrentWait_.store(false);
    activeOpId_.store(0);
    pendingReinit_ = false;
    open_.store(true);
    worker_ = std::thread(&NTIDGxfp5a8b::workerLoop, this);
    return true;
}

void NTIDGxfp5a8b::close() {
    open_.store(false);
    stopWorker_.store(true);
    cancelCurrentWait_.store(true);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        activeOpId_.store(0);
        requestedMode_.store(CaptureMode::Idle);
        activeGallery_.clear();
    }
    stateCv_.notify_all();
    if (worker_.joinable())
        worker_.join();
    hw_.reset();
    (void)memset_s(psk_, sizeof(psk_), 0, sizeof(psk_));
    configTemplate_.clear();
    milanSession_.reset();
}

std::string NTIDGxfp5a8b::serialNumber() const { return "NTIDGXFP5A8B00000001"; }

std::string NTIDGxfp5a8b::statusSummary() const {
    if (!open_.load())
        return "gxfp5a8b:closed";
    std::lock_guard<std::mutex> lock(stateMutex_);
    return "gxfp5a8b:ready fw=" + firmwareVersion_ + " cs=" + (csHigh_ ? "high" : "low");
}

bool NTIDGxfp5a8b::armCaptureMode(CaptureMode mode, uint64_t opId, std::string *errorOut) {
    if (!open_.load())
        return fail(errorOut, "GXFP5A8B sensor is not open");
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

bool NTIDGxfp5a8b::startEnroll(uint64_t opId, uint32_t, const uint8_t[16], std::string *errorOut) {
    return armCaptureMode(CaptureMode::Enroll, opId, errorOut);
}

bool NTIDGxfp5a8b::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!open_.load())
        return fail(errorOut, "GXFP5A8B sensor is not open");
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

bool NTIDGxfp5a8b::startMatch(uint64_t opId,
                              const std::vector<NTIDIdentityBlob> &gallery,
                              bool,
                              bool allowAdaptiveUpdate,
                              std::string *errorOut) {
    if (!open_.load())
        return fail(errorOut, "GXFP5A8B sensor is not open");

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

bool NTIDGxfp5a8b::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    return armCaptureMode(CaptureMode::PresenceDetect, opId, errorOut);
}

void NTIDGxfp5a8b::cancelOperation(uint64_t opId) {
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
    if (cancelled)
        stateCv_.notify_all();
}

void NTIDGxfp5a8b::prepareForSleep() {
    if (!open_.load())
        return;
    logMsg("system will sleep: pausing SPI polling");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping_.store(true);
        cancelCurrentWait_.store(true);
    }
    stateCv_.notify_all();
}

void NTIDGxfp5a8b::handleWake() {
    if (!open_.load())
        return;
    logMsg("system woke: scheduling SPI sensor re-init");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping_.store(false);
        pendingReinit_ = true;
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
}

bool NTIDGxfp5a8b::handleControlCommand(const std::string &cmd, const std::string &arg, std::string &replyOut) {
    (void)arg;
    if (cmd == "psk-info") {
        const bool isZero = (memcmp(psk_, goodix533c::kDefaultZeroPsk, sizeof(psk_)) == 0);
        replyOut = "sensor=gxfp5a8b psk_source=/var/db/NativeTouchID/gxfp5a8b/sensor.psk factory_zero=" +
                   std::string(isZero ? "1" : "0") +
                   "\n";
        return true;
    }
    return false;
}

void NTIDGxfp5a8b::processCapturedFrame(CaptureMode mode,
                                        uint64_t capturedOpId,
                                        const NTIDRawFrame &frame,
                                        bool usable) {
    if (capturedOpId == 0 || activeOpId_.load() != capturedOpId)
        return;

    if (!usable) {
        if (mode == CaptureMode::Enroll && callbacks_.onCaptureFeedback)
            callbacks_.onCaptureFeedback(capturedOpId, NTIDCaptureFeedback::PoorQuality);
        else if (mode == CaptureMode::Match && callbacks_.onNoMatch)
            callbacks_.onNoMatch(capturedOpId);
        return;
    }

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

void NTIDGxfp5a8b::workerLoop() {
    unsigned reinitBackoffMs = 250;
    while (!stopWorker_.load()) {
        CaptureMode mode = CaptureMode::Idle;
        uint64_t opId = 0;
        bool doSleep = false;
        bool doReinit = false;

        {
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait(lock, [this]() {
                return stopWorker_.load() ||
                       sleeping_.load() ||
                       pendingReinit_ ||
                       requestedMode_.load() != CaptureMode::Idle;
            });
            if (stopWorker_.load())
                break;
            doSleep = sleeping_.load();
            doReinit = pendingReinit_;
            pendingReinit_ = false;
            mode = requestedMode_.load();
            opId = activeOpId_.load();
        }

        if (doSleep) {
            reinitBackoffMs = 250;
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait(lock, [this]() { return stopWorker_.load() || !sleeping_.load(); });
            continue;
        }

        if (doReinit || !hw_) {
            std::string err;
            hw_.reset();
            if (initHardware(&err)) {
                reinitBackoffMs = 250;
            } else {
                logMsg("sensor re-init failed: %s (retrying in %u ms)", err.c_str(), reinitBackoffMs);
                usleep(reinitBackoffMs * 1000U);
                reinitBackoffMs = std::min(reinitBackoffMs * 2U, 5000U);
                std::lock_guard<std::mutex> lock(stateMutex_);
                if (!stopWorker_.load() && !sleeping_.load())
                    pendingReinit_ = true;
            }
            continue;
        }

        if (mode == CaptureMode::Idle || opId == 0)
            continue;

        bool cancelled = false;
        const bool captureImage = (mode != CaptureMode::PresenceDetect);
        auto onDown = [this]() {
            if (callbacks_.onFingerDown)
                callbacks_.onFingerDown();
        };
        auto onUp = [this]() {
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
        };
        auto onCaptured = [this, mode, opId](const NTIDRawFrame &frame, bool usable) {
            processCapturedFrame(mode, opId, frame, usable);
        };

        if (!hw_->capture->sampleCancellable(
                hw_->frame, cancelled, cancelCurrentWait_, onDown, onCaptured, onUp, captureImage)) {
            if (!cancelled && !stopWorker_.load() && !sleeping_.load()) {
                logMsg("capture cycle error: %s; scheduling re-init", hw_->error.c_str());
                std::lock_guard<std::mutex> lock(stateMutex_);
                pendingReinit_ = true;
                usleep(150000);
            }
            continue;
        }

        if (!stopWorker_.load() && !sleeping_.load() && !cancelCurrentWait_.load())
            usleep(150000);
    }
}

bool NTIDGxfp5a8b::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    GoodixSPIMailbox bus;
    if (!bus.open(errorOut))
        return false;
    for (unsigned pass = 0; pass < 2; ++pass) {
        if (pass) {
            if (!bus.resetAvailable())
                break;
            std::string resetErr;
            if (!bus.reset(resetErr))
                return fail(errorOut, resetErr);
        }
        for (bool high : {true, false}) {
            std::string version, detail;
            if (bus.version(high, version, &detail)) {
                summaryOut = bus.description() + " cs-active=" + (high ? "high" : "low") + " firmware=" + version;
                return true;
            }
            if (!bus.noReply())
                return fail(errorOut, detail);
        }
    }
    return fail(errorOut, "no fresh firmware reply on either CS polarity");
}

bool NTIDGxfp5a8b::runStandaloneTool(const std::string &tool,
                                     const std::string &arg,
                                     std::string &outputOut,
                                     std::string *errorOut) const {
    if (tool == "extract-config" || tool == "install-config") {
        std::string error;
        return Goodix5A8B::prepareConfig(arg, tool == "install-config", outputOut, error) || fail(errorOut, error);
    }
    if (tool == "extract-firmware" || tool == "install-firmware") {
        std::string error;
        return Goodix5A8B::prepareFirmware(arg, tool == "install-firmware", outputOut, error) || fail(errorOut, error);
    }
    if (tool != "pair" && tool != "status")
        return INTIDSensorDriver::runStandaloneTool(tool, arg, outputOut, errorOut);
    if (!arg.empty() && arg != "high" && arg != "low")
        return fail(errorOut, "optional CS polarity argument must be 'high' or 'low'");

    GoodixSPIMailbox bus;
    if (!bus.open(errorOut))
        return false;
    if (tool == "pair" && !bus.resetAvailable())
        return fail(errorOut, "pairing requires GPIO reset (reset=available)");

    std::vector<bool> polarities;
    if (arg == "high")
        polarities = {true};
    else if (arg == "low")
        polarities = {false};
    else
        polarities = {true, false};

    std::string version, lastErr;
    bool gotVersion = false;
    for (bool high : polarities) {
        if (bus.version(high, version, &lastErr)) {
            gotVersion = true;
            break;
        }
        if (!bus.noReply())
            return fail(errorOut, lastErr);
    }
    if (!gotVersion)
        return fail(errorOut, lastErr.empty() ? "no firmware reply from GXFP5A8B" : lastErr);
    if (tool != "pair" && version != Goodix5A8B::firmware)
        return fail(errorOut, std::string("expected ") + Goodix5A8B::firmware + " firmware, got " + version);

    std::string error;
    return Goodix5A8B::runTool(bus, tool, outputOut, error) || fail(errorOut, error);
}
