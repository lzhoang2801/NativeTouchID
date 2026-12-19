//
// ntid_sensor_gxfp5130.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_sensor_gxfp5130.hpp"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>

#include "../../transport/ntid_gxfp_transport.hpp"
#include "gxfp5130_image.hpp"
#include "gxfp5130_psk.hpp"
#include "gxfp5130_session.hpp"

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

static std::string formatIoReturn(IOReturn err) {
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%x", err);
    return buf;
}

static std::string bridgeActionError(int rc, const char *action) {
    if (rc == -EPERM)
        return std::string("GXFP5130 ") + action + " requires administrator privileges";
    if (rc == -ENODEV)
        return std::string("GXFP5130 ") + action + " bridge not ready (MMIO/GPIO unavailable)";
    if (rc == -ENOTSUP)
        return std::string("GXFP5130 ") + action + " bridge not supported by loaded NativeTouchID.kext";
    return std::string("GXFP5130 ") + action + " failed: " + strerror(-rc);
}

static uint32_t mcuStateFlagsFromRaw(uint8_t rawStateFlags) {
    uint32_t flags = 0;
    if (rawStateFlags & 0x01U)
        flags |= kNTIDGxfpMcuPovValid;
    if (rawStateFlags & 0x02U)
        flags |= kNTIDGxfpMcuTlsConnected;
    if (rawStateFlags & 0x04U)
        flags |= kNTIDGxfpMcuTlsUsed;
    if (rawStateFlags & 0x08U)
        flags |= kNTIDGxfpMcuLocked;
    return flags;
}

static std::string openErrorText(IOReturn err) {
    if (err == kIOReturnNotFound)
        return "GXFP5130 kernel service not found (NativeTouchID.kext not loaded or service did not match)";
    return "failed to open GXFP5130 service (" + formatIoReturn(err) + ")";
}

static std::string pinDiagText(const NTIDGxfpPinDiag &diag) {
    char buf[512];
    snprintf(buf,
             sizeof(buf),
             "raw=%u enc=0x%08x owned=%u in=%u out=%u pad0=0x%08x pad1=0x%08x mask=0x%x "
             "ret=[0x%x,0x%x,0x%x,0x%x,0x%x] val=[0x%x,0x%x,0x%x,0x%x,0x%x]",
             diag.rawPin,
             diag.encodedPin,
             diag.hostOwned,
             diag.inputLevel,
             diag.outputLatch,
             diag.padCfg0,
             diag.padCfg1,
             diag.methodMask,
             static_cast<uint32_t>(diag.methodRet[0]),
             static_cast<uint32_t>(diag.methodRet[1]),
             static_cast<uint32_t>(diag.methodRet[2]),
             static_cast<uint32_t>(diag.methodRet[3]),
             static_cast<uint32_t>(diag.methodRet[4]),
             diag.methodValue[0],
             diag.methodValue[1],
             diag.methodValue[2],
             diag.methodValue[3],
             diag.methodValue[4]);
    return buf;
}

static std::string mcuFlagsText(uint32_t flags) {
    std::string out;
    if (flags & kNTIDGxfpMcuPovValid)
        out += "pov_valid";
    if (flags & kNTIDGxfpMcuTlsConnected)
        out += out.empty() ? "tls_connected" : "|tls_connected";
    if (flags & kNTIDGxfpMcuTlsUsed)
        out += out.empty() ? "tls_used" : "|tls_used";
    if (flags & kNTIDGxfpMcuLocked)
        out += out.empty() ? "locked" : "|locked";
    if (out.empty())
        out = "none";
    return out;
}

static bool openClient(NTIDGxfpClient &client, std::string *errorOut) {
    IOReturn err = kIOReturnSuccess;
    if (!client.open(&err))
        return failWith(errorOut, openErrorText(err));
    return true;
}

static bool parseU32(const std::string &text, uint32_t &out, std::string *errorOut) {
    if (text.empty())
        return failWith(errorOut, "empty numeric argument");
    errno = 0;
    char *end = nullptr;
    unsigned long value = strtoul(text.c_str(), &end, 0);
    if (errno != 0 || !end || *end != '\0' || value > 0xFFFFFFFFUL)
        return failWith(errorOut, "invalid numeric argument '" + text + "'");
    out = static_cast<uint32_t>(value);
    return true;
}

static void secureZero(void *ptr, size_t length) {
    volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
    while (length--)
        *p++ = 0;
}

static int64_t monotonicNowMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

static bool pathHasRawSuffix(const std::string &path) {
    if (path.size() < 4U)
        return false;
    std::string tail = path.substr(path.size() - 4U);
    for (char &ch : tail)
        ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    return tail == ".raw";
}

static bool writeDecodedImageFile(const std::string &path,
                                  const gxfp5130::DecodedImage &image,
                                  std::string &formatOut,
                                  std::string *errorOut) {
    if (path.empty())
        return failWith(errorOut, "capture requires an explicit output path");
    if (!image.valid())
        return failWith(errorOut, "refusing to write an invalid decoded image");

    const bool raw = pathHasRawSuffix(path);
    formatOut = raw ? "raw16le" : "pgm16";
    FILE *f = fopen(path.c_str(), "wb");
    if (!f)
        return failWith(errorOut, "unable to open output image '" + path + "' (" + strerror(errno) + ")");

    bool ok = true;
    if (raw) {
        std::vector<uint8_t> bytes;
        bytes.reserve(image.pixels.size() * 2U);
        for (uint16_t value : image.pixels) {
            bytes.push_back(static_cast<uint8_t>(value & 0xFFU));
            bytes.push_back(static_cast<uint8_t>((value >> 8) & 0xFFU));
        }
        if (fwrite(bytes.data(), 1, bytes.size(), f) != bytes.size())
            ok = false;
    } else {
        if (fprintf(f, "P5\n%d %d\n4095\n", image.cols, image.rows) < 0) {
            ok = false;
        } else {
            std::vector<uint8_t> bytes(image.pixels.size() * 2U);
            for (size_t i = 0; i < image.pixels.size(); i++) {
                bytes[i * 2U] = static_cast<uint8_t>((image.pixels[i] >> 8) & 0xFFU);
                bytes[i * 2U + 1U] = static_cast<uint8_t>(image.pixels[i] & 0xFFU);
            }
            if (fwrite(bytes.data(), 1, bytes.size(), f) != bytes.size())
                ok = false;
        }
    }
    if (fclose(f) != 0)
        ok = false;
    if (!ok) {
        unlink(path.c_str());
        return failWith(errorOut, "failed to write output image '" + path + "'");
    }
    return true;
}

static std::string resolvePskPath(const NTIDSensorInitOptions &options) {
    const std::string configured = options.driverOption("psk-file");
    return configured.empty() ? std::string(gxfp5130::kDefaultPskFilePath) : configured;
}

static std::string tlsPhaseText(gxfp5130::TlsPhase phase) {
    switch (phase) {
    case gxfp5130::TlsPhase::Init:
        return "init";
    case gxfp5130::TlsPhase::Connecting:
        return "connecting";
    case gxfp5130::TlsPhase::Connected:
        return "connected";
    case gxfp5130::TlsPhase::Capturing:
        return "capturing";
    case gxfp5130::TlsPhase::Done:
        return "done";
    case gxfp5130::TlsPhase::Error:
        return "error";
    }
    return "unknown";
}

static std::string sessionModeText(gxfp5130::SessionMode mode) {
    switch (mode) {
    case gxfp5130::SessionMode::Closed:
        return "closed";
    case gxfp5130::SessionMode::Ready:
        return "ready";
    case gxfp5130::SessionMode::ActivatingTls:
        return "activating_tls";
    case gxfp5130::SessionMode::ActivatingWaitUp:
        return "activating_wait_up";
    case gxfp5130::SessionMode::ActivatingDarkCapture:
        return "activating_dark_capture";
    case gxfp5130::SessionMode::Idle:
        return "idle";
    case gxfp5130::SessionMode::WaitFingerDown:
        return "wait_finger_down";
    case gxfp5130::SessionMode::Capturing:
        return "capturing";
    case gxfp5130::SessionMode::WaitFingerUp:
        return "wait_finger_up";
    case gxfp5130::SessionMode::Failed:
        return "failed";
    }
    return "unknown";
}

const NTIDSensorDescriptor &NTIDGxfp5130Sensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc {"gxfp5130",
                                             "Goodix GXFP5130 ACPI/eSPI Fingerprint Sensor",
                                             "Goodix",
                                             {},
                                             kNTIDSensorCapMatchOnHost | kNTIDSensorCapEncryptedTransport,
                                             16U,
                                             "GXFP5130-000000000001",
                                             NTID_GXFP_SERVICE_NAME};
    return kDesc;
}

NTIDGxfp5130Sensor::NTIDGxfp5130Sensor() = default;

NTIDGxfp5130Sensor::~NTIDGxfp5130Sensor() { close(); }

bool NTIDGxfp5130Sensor::probe(std::string *detailOut) const {
    NTIDGxfpClient client;
    IOReturn err = kIOReturnSuccess;
    if (!client.open(&err))
        return false;

    NTIDGxfpInfoOut info {};
    if (client.getInfo(info) != kIOReturnSuccess)
        return false;
    const uint32_t required = kNTIDGxfpInfoCrsParsed | kNTIDGxfpInfoMmioMapped;
    if ((info.flags & required) != required)
        return false;

    if (detailOut) {
        char buf[192];
        snprintf(buf,
                 sizeof(buf),
                 "ACPI %s mailbox=0x%08x/0x%x gpio=%s",
                 info.providerName[0] ? info.providerName : "SPBA",
                 info.mailboxPhysical,
                 info.mailboxSize,
                 (info.flags & kNTIDGxfpInfoGpioReady) ? "ready" : "not-ready");
        *detailOut = buf;
    }
    return true;
}

void NTIDGxfp5130Sensor::logMsg(const char *fmt, ...) const {
    if (!options_.verbose)
        return;
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    const std::string msg = std::string("[gxfp5130] ") + buf + "\n";
    if (callbacks_.onLog)
        callbacks_.onLog(msg);
    else
        fputs(msg.c_str(), stderr);
}

bool NTIDGxfp5130Sensor::open(const NTIDSensorInitOptions &options,
                              const NTIDSensorCallbacks &callbacks,
                              std::string *errorOut) {
    close();
    std::lock_guard<std::mutex> lifecycle(lifecycleMutex_);
    if (open_.load())
        return true;

    auto client = std::make_unique<NTIDGxfpClient>();
    if (!openClient(*client, errorOut))
        return false;

    NTIDGxfpInfoOut info {};
    IOReturn ret = client->getInfo(info);
    if (ret != kIOReturnSuccess)
        return failWith(errorOut, "GXFP5130 getInfo failed (" + formatIoReturn(ret) + ")");

    const std::string pskPath = resolvePskPath(options);
    uint8_t psk[gxfp5130::kPskLen] {};
    std::string pskErr;
    if (!gxfp5130::loadPskFile(pskPath, psk, &pskErr)) {
        secureZero(psk, sizeof(psk));
        return failWith(errorOut, "GXFP5130 PSK unavailable from '" + pskPath + "': " + pskErr);
    }

    auto transport = std::make_unique<NTIDGxfpTransport>(*client);
    auto session = std::make_unique<gxfp5130::Session>(*transport);
    uint16_t chipId = 0;
    std::string sessionErr;
    int rc = session->open(psk, monotonicNowMs(), chipId, &sessionErr);
    secureZero(psk, sizeof(psk));
    if (rc != 0) {
        session->shutdown(false);
        return failWith(errorOut, "GXFP5130 session open failed: " + sessionErr);
    }
    rc = session->activate(monotonicNowMs(), &sessionErr);
    if (rc != 0) {
        session->shutdown(true);
        return failWith(errorOut, "GXFP5130 activation failed: " + sessionErr);
    }

    options_ = options;
    callbacks_ = callbacks;
    client_ = std::move(client);
    transport_ = std::move(transport);
    session_ = std::move(session);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        info_ = info;
        haveInfo_ = true;
        pskPath_ = pskPath;
        pskSource_ = pskPath;
        pskLoaded_ = true;
        chipId_ = chipId;
        sleeping_ = false;
        activated_ = false;
        sessionFailed_ = false;
        sessionMode_ = static_cast<int>(session_->mode());
        tlsPhase_ = static_cast<int>(session_->tlsPhase());
        lastError_.clear();
        pendingRequest_.reset();
        activeRequest_.reset();
    }
    stopWorker_.store(false);
    open_.store(true);
    worker_ = std::thread(&NTIDGxfp5130Sensor::workerLoop, this);
    logMsg("opened chip=0x%04x psk_source=%s", chipId, pskPath.c_str());
    return true;
}

void NTIDGxfp5130Sensor::close() {
    std::lock_guard<std::mutex> lifecycle(lifecycleMutex_);
    if (!open_.exchange(false)) {
        // Even if never marked open, release any partial resources defensively.
        if (session_) {
            session_->shutdown(true);
            session_.reset();
        }
        transport_.reset();
        if (client_) {
            client_->close();
            client_.reset();
        }
        clearActiveRequest(activeRequest_);
        std::lock_guard<std::mutex> lock(stateMutex_);
        resetOperationStateLocked();
        pendingRequest_.reset();
        activeRequest_.reset();
        workerEnrollOpId_ = 0;
        pendingEnrollTemplate_ = gxfp5130::SigfmTemplateData {};
        workerMatchOpId_ = 0;
        workerGallery_.clear();
        workerAllowAdaptiveUpdate_ = false;
        return;
    }

    stopWorkerLocked();
    if (session_) {
        session_->shutdown(true);
        session_.reset();
    }
    transport_.reset();
    if (client_) {
        client_->close();
        client_.reset();
    }
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        haveInfo_ = false;
        memset(&info_, 0, sizeof(info_));
        pskLoaded_ = false;
        pskSource_.clear();
        pskPath_.clear();
        chipId_ = 0;
        sleeping_ = false;
        activated_ = false;
        sessionFailed_ = false;
        sessionMode_ = static_cast<int>(gxfp5130::SessionMode::Closed);
        tlsPhase_ = static_cast<int>(gxfp5130::TlsPhase::Init);
        lastError_.clear();
        resetOperationStateLocked();
        workerEnrollOpId_ = 0;
        pendingEnrollTemplate_ = gxfp5130::SigfmTemplateData {};
        workerMatchOpId_ = 0;
        workerGallery_.clear();
        workerAllowAdaptiveUpdate_ = false;
        callbacks_ = {};
    }
}

void NTIDGxfp5130Sensor::stopWorkerLocked() {
    stopWorker_.store(true);
    stateCv_.notify_all();
    if (worker_.joinable() && worker_.get_id() != std::this_thread::get_id())
        worker_.join();
}

std::string NTIDGxfp5130Sensor::serialNumber() const {
    return staticDescriptor().serialFallback;
}

std::string NTIDGxfp5130Sensor::statusSummary() const {
    if (!open_.load())
        return "gxfp5130:closed";

    bool sleeping = false;
    bool activated = false;
    bool failed = false;
    bool haveInfo = false;
    int mode = 0;
    int tls = 0;
    uint16_t chipId = 0;
    NTIDGxfpInfoOut info {};
    std::string lastErr;
    std::string pskSource;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping = sleeping_;
        activated = activated_;
        failed = sessionFailed_;
        haveInfo = haveInfo_;
        mode = sessionMode_;
        tls = tlsPhase_;
        lastErr = lastError_;
        pskSource = pskSource_;
        chipId = chipId_;
        info = info_;
    }
    const char *state = sleeping ? "sleeping" : (failed ? "failed" : (activated ? "ready" : "activating"));
    char buf[512];
    snprintf(buf,
             sizeof(buf),
             "gxfp5130:%s chip_id=0x%04x psk_source=%s tls=%s mode=%s",
             state,
             chipId,
             pskSource.empty() ? "none" : pskSource.c_str(),
             tlsPhaseText(static_cast<gxfp5130::TlsPhase>(tls)).c_str(),
             sessionModeText(static_cast<gxfp5130::SessionMode>(mode)).c_str());
    std::string out = buf;
    if (haveInfo) {
        char infoBuf[128];
        snprintf(infoBuf,
                 sizeof(infoBuf),
                 " gpio=%s flags=0x%x",
                 (info.flags & kNTIDGxfpInfoGpioReady) ? "ready" : "not-ready",
                 info.flags);
        out += infoBuf;
    }
    if (!lastErr.empty())
        out += " last_error=\"" + lastErr + "\"";
    return out;
}

namespace {

struct SessionCleanupGuard {
    gxfp5130::Session &session;
    ~SessionCleanupGuard() { session.shutdown(true); }
};

} // namespace

void NTIDGxfp5130Sensor::finishCaptureRequest(const std::shared_ptr<CaptureRequest> &request,
                                              bool ok,
                                              const std::string &message) {
    if (!request)
        return;
    bool notify = false;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (activeRequest_ == request)
            activeRequest_.reset();
        if (!request->done) {
            request->ok = ok;
            request->message = message;
            request->done = true;
            notify = true;
        }
    }
    if (notify)
        stateCv_.notify_all();
}

void NTIDGxfp5130Sensor::clearActiveRequest(const std::shared_ptr<CaptureRequest> &request) {
    if (!request)
        return;
    std::lock_guard<std::mutex> lock(stateMutex_);
    if (activeRequest_ == request)
        activeRequest_.reset();
}

void NTIDGxfp5130Sensor::resetOperationStateLocked() {
    activeOpId_ = 0;
    requestedMode_ = CaptureMode::Idle;
    activeGallery_.clear();
    allowAdaptiveUpdate_ = false;
}

void NTIDGxfp5130Sensor::workerLoop() {
    enum class FingerFlow {
        Idle = 0,
        WaitDown,
        Capturing,
        WaitUp,
    };

    FingerFlow fingerFlow = FingerFlow::Idle;
    uint64_t flowOpId = 0;
    CaptureMode flowMode = CaptureMode::Idle;
    bool fingerDownLatched = false;
    int64_t nextFlowRetryMs = 0;
    std::shared_ptr<CaptureRequest> current;
    bool captureStarted = false;

    auto notifyFingerUpIfLatched = [this, &fingerDownLatched]() {
        if (!fingerDownLatched)
            return;
        fingerDownLatched = false;
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
    };
    auto resetFlow = [&fingerFlow, &flowOpId, &flowMode]() {
        fingerFlow = FingerFlow::Idle;
        flowOpId = 0;
        flowMode = CaptureMode::Idle;
    };

    for (;;) {
        if (stopWorker_.load())
            break;

        uint64_t topOpId = 0;
        CaptureMode topMode = CaptureMode::Idle;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (!current && pendingRequest_) {
                current = pendingRequest_;
                pendingRequest_.reset();
                activeRequest_ = current;
                captureStarted = false;
            }
            if (current && current->cancelled && !captureStarted) {
                if (activeRequest_ == current)
                    activeRequest_.reset();
                current.reset();
            }
            topOpId = activeOpId_;
            topMode = requestedMode_;
        }
        const bool topActive = topOpId != 0 && topMode != CaptureMode::Idle;
        if (session_ && fingerFlow == FingerFlow::WaitDown && (!topActive || flowOpId != topOpId)) {
            // Operation was cancelled/replaced before a finger-down event:
            // drop the local FDT flow without sending a device command.
            session_->disarmFingerDetection();
            resetFlow();
        } else if (session_ && fingerFlow == FingerFlow::WaitUp && (!topActive || flowOpId != topOpId)) {
            // Operation ended/cancelled while waiting for finger-up. Balance
            // the already emitted onFingerDown and return the local FDT flow
            // to Idle without issuing device commands; no FDT retry/timeout is
            // left running for an inactive operation.
            session_->disarmFingerDetection();
            notifyFingerUpIfLatched();
            resetFlow();
        }

        gxfp5130::SessionEvents events {};
        int rc = 0;
        const int64_t now = monotonicNowMs();
        bool failed = false;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            failed = sessionFailed_;
        }
        if (session_ && !failed) {
            rc = session_->pump(now, events);
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                sessionMode_ = static_cast<int>(session_->mode());
                tlsPhase_ = static_cast<int>(session_->tlsPhase());
            }
            if (rc != 0 || events.error) {
                std::string message = events.errorMessage;
                if (message.empty()) {
                    if (rc != 0)
                        message = strerror(rc < 0 ? -rc : rc);
                    else
                        message = "GXFP5130 session error";
                }
                uint64_t failedOpId = 0;
                CaptureMode failedMode = CaptureMode::Idle;
                std::shared_ptr<CaptureRequest> failedPending;
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    sessionFailed_ = true;
                    lastError_ = message;
                    activated_ = false;
                    failedOpId = activeOpId_;
                    failedMode = requestedMode_;
                    resetOperationStateLocked();
                    failedPending = pendingRequest_;
                    pendingRequest_.reset();
                }

                // Clear the UI finger-down state before reporting the fatal
                // operation error, preserving callback ordering.
                resetFlow();
                notifyFingerUpIfLatched();
                logMsg("session failed: %s", message.c_str());

                if (session_) {
                    // Best-effort 0x0E + 0xD2 cleanup (never reset commands);
                    // errors are intentionally ignored.
                    session_->shutdown(true);
                }
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    sessionMode_ = static_cast<int>(gxfp5130::SessionMode::Failed);
                    tlsPhase_ = static_cast<int>(gxfp5130::TlsPhase::Error);
                }

                if (failedOpId != 0 && failedMode != CaptureMode::Idle) {
                    if (callbacks_.onOperationFailed)
                        callbacks_.onOperationFailed(failedOpId, "GXFP5130 session failed: " + message);
                }

                if (current) {
                    finishCaptureRequest(current, false, "GXFP5130 session failed: " + message);
                    current.reset();
                    captureStarted = false;
                }
                finishCaptureRequest(failedPending, false, "GXFP5130 session failed: " + message);
                workerEnrollOpId_ = 0;
                pendingEnrollTemplate_ = gxfp5130::SigfmTemplateData {};
                workerMatchOpId_ = 0;
                workerGallery_.clear();
                workerAllowAdaptiveUpdate_ = false;
                nextFlowRetryMs = now + 200;
            } else {
                if (events.activateComplete) {
                    {
                        std::lock_guard<std::mutex> lock(stateMutex_);
                        activated_ = true;
                    }
                    const gxfp5130::ImageDarkFrame &dark = session_->darkFrame();
                    logMsg("activation complete: dark_frame=%dx%d", dark.rows, dark.cols);
                }

                uint64_t opId = 0;
                CaptureMode mode = CaptureMode::Idle;
                bool isActivated = false;
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    opId = activeOpId_;
                    mode = requestedMode_;
                    isActivated = activated_;
                }
                const bool opActive = opId != 0 && mode != CaptureMode::Idle;

                if (events.fingerDown && fingerFlow == FingerFlow::WaitDown) {
                    if (!opActive || opId != flowOpId) {
                        session_->disarmFingerDetection();
                        resetFlow();
                    } else {
                        flowMode = mode;
                        if (callbacks_.onFingerDown)
                            callbacks_.onFingerDown();
                        fingerDownLatched = true;
                        std::string armErr;
                        if (mode == CaptureMode::PresenceDetect) {
                            if (session_->armFingerUp(now, &armErr) == 0) {
                                fingerFlow = FingerFlow::WaitUp;
                            } else {
                                logMsg("FDT WAIT_UP arm failed: %s", armErr.c_str());
                                notifyFingerUpIfLatched();
                                session_->disarmFingerDetection();
                                resetFlow();
                                nextFlowRetryMs = now + 200;
                            }
                        } else {
                            std::string requestErr;
                            if (session_->requestCapture(now, &requestErr) == 0) {
                                fingerFlow = FingerFlow::Capturing;
                            } else {
                                logMsg("GXFP5130 operation capture request failed: %s", requestErr.c_str());
                                notifyFingerUpIfLatched();
                                session_->disarmFingerDetection();
                                resetFlow();
                                nextFlowRetryMs = now + 200;
                            }
                        }
                    }
                }

                if (events.imageReady) {
                    gxfp5130::DecodedImage image;
                    const bool gotImage = session_->takeImage(image);
                    if (fingerFlow == FingerFlow::Capturing) {
                        const uint64_t capturedOpId = flowOpId;
                        const CaptureMode capturedMode = flowMode;
                        bool stillActive = false;
                        {
                            std::lock_guard<std::mutex> lock(stateMutex_);
                            stillActive = capturedOpId != 0 && activeOpId_ == capturedOpId &&
                                          requestedMode_ == capturedMode;
                        }
                        if (!stillActive) {
                            logMsg("discarding image for inactive operation op=%llu",
                                   static_cast<unsigned long long>(capturedOpId));
                        } else if (!gotImage) {
                            logMsg("GXFP5130 operation capture completed without a decoded image");
                            if (capturedMode == CaptureMode::Enroll && callbacks_.onCaptureFeedback)
                                callbacks_.onCaptureFeedback(capturedOpId, NTIDCaptureFeedback::PoorQuality);
                        } else {
                            processOperationImage(capturedMode, capturedOpId, image);
                        }

                        if (!stillActive) {
                            // The operation was cancelled/replaced while the
                            // capture was in flight. Balance the finger state
                            // and reset the local FDT flow without sending
                            // WAIT_UP for an operation nobody owns.
                            notifyFingerUpIfLatched();
                            session_->disarmFingerDetection();
                            resetFlow();
                        } else {
                            std::string armErr;
                            if (session_->armFingerUp(now, &armErr) == 0) {
                                fingerFlow = FingerFlow::WaitUp;
                            } else {
                                logMsg("FDT WAIT_UP arm failed: %s", armErr.c_str());
                                notifyFingerUpIfLatched();
                                session_->disarmFingerDetection();
                                resetFlow();
                                nextFlowRetryMs = now + 200;
                                uint64_t activeId = 0;
                                {
                                    std::lock_guard<std::mutex> lock(stateMutex_);
                                    if (requestedMode_ != CaptureMode::Idle)
                                        activeId = activeOpId_;
                                    if (activeId != 0)
                                        resetOperationStateLocked();
                                }
                                if (activeId != 0 && callbacks_.onOperationFailed)
                                    callbacks_.onOperationFailed(activeId, "GXFP5130 FDT WAIT_UP arm failed: " + armErr);
                            }
                        }
                    } else if (current) {
                        const std::shared_ptr<CaptureRequest> request = current;
                        current.reset();
                        captureStarted = false;
                        if (request->cancelled) {
                            clearActiveRequest(request);
                        } else if (!gotImage) {
                            finishCaptureRequest(request, false, "capture completed without a decoded image");
                        } else {
                            std::string format;
                            std::string writeErr;
                            if (!writeDecodedImageFile(request->path, image, format, &writeErr)) {
                                finishCaptureRequest(request, false, writeErr);
                            } else {
                                char msg[512];
                                snprintf(msg,
                                         sizeof(msg),
                                         "wrote=%s format=%s rows=%d cols=%d",
                                         request->path.c_str(),
                                         format.c_str(),
                                         image.rows,
                                         image.cols);
                                finishCaptureRequest(request, true, msg);
                            }
                        }
                    }
                }

                if (events.fingerUp && fingerFlow == FingerFlow::WaitUp) {
                    notifyFingerUpIfLatched();
                    // Local only: return the session/FDT helper flow to Idle
                    // after the touch ends without sending a device command.
                    // A later operation re-arms WAIT_DOWN from scratch.
                    if (session_)
                        session_->disarmFingerDetection();
                    resetFlow();
                }

                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    opId = activeOpId_;
                    mode = requestedMode_;
                    isActivated = activated_;
                }
                const bool stillActive = opId != 0 && mode != CaptureMode::Idle;

                if (session_ && isActivated && now >= nextFlowRetryMs) {
                    if (stillActive) {
                        if (fingerFlow == FingerFlow::Idle) {
                            std::string armErr;
                            if (session_->armFingerDown(now, &armErr) == 0) {
                                fingerFlow = FingerFlow::WaitDown;
                                flowOpId = opId;
                                flowMode = mode;
                            } else {
                                logMsg("FDT WAIT_DOWN arm failed: %s", armErr.c_str());
                                nextFlowRetryMs = now + 200;
                            }
                        } else if (fingerFlow == FingerFlow::WaitDown &&
                                   (flowOpId != opId || flowMode != mode)) {
                            session_->disarmFingerDetection();
                            resetFlow();
                        }
                    } else if (fingerFlow == FingerFlow::WaitDown) {
                        session_->disarmFingerDetection();
                        resetFlow();
                    }
                }

                if (current && !captureStarted && isActivated && !current->cancelled && session_ &&
                    !stillActive && session_->mode() == gxfp5130::SessionMode::Idle) {
                    std::string requestErr;
                    const int reqRc = session_->requestCapture(now, &requestErr);
                    if (reqRc != 0) {
                        finishCaptureRequest(current, false, "capture request failed: " + requestErr);
                        current.reset();
                        captureStarted = false;
                    } else {
                        captureStarted = true;
                    }
                }
            }
        }

        {
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait_for(lock, std::chrono::milliseconds(10), [this]() {
                return stopWorker_.load() || pendingRequest_ != nullptr;
            });
        }
    }

    resetFlow();
    notifyFingerUpIfLatched();
    if (current) {
        finishCaptureRequest(current, false, "GXFP5130 sensor is closing");
        current.reset();
    }
    std::shared_ptr<CaptureRequest> pending;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        pending = pendingRequest_;
        pendingRequest_.reset();
        if (activeRequest_ && activeRequest_ != current)
            activeRequest_.reset();
    }
    finishCaptureRequest(pending, false, "GXFP5130 sensor is closing");
    workerEnrollOpId_ = 0;
    pendingEnrollTemplate_ = gxfp5130::SigfmTemplateData {};
    workerMatchOpId_ = 0;
    workerGallery_.clear();
    workerAllowAdaptiveUpdate_ = false;
}

void NTIDGxfp5130Sensor::processOperationImage(CaptureMode mode,
                                              uint64_t capturedOpId,
                                              const gxfp5130::DecodedImage &image) {
    if (capturedOpId == 0 || mode == CaptureMode::Idle)
        return;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (activeOpId_ != capturedOpId || requestedMode_ == CaptureMode::Idle)
            return;
    }

    if (mode == CaptureMode::Enroll) {
        if (workerEnrollOpId_ != capturedOpId) {
            pendingEnrollTemplate_ = gxfp5130::SigfmTemplateData {};
            workerEnrollOpId_ = capturedOpId;
        }
        gxfp5130::SigfmQualityReport quality;
        if (!matcher_.enrollFrame(pendingEnrollTemplate_, image, &quality)) {
            if (options_.verbose) {
                logMsg("enroll sample rejected: %s (kp=%u cov=%.2f)",
                       quality.rejectReason.empty() ? "retry" : quality.rejectReason.c_str(),
                       quality.keypointCount,
                       quality.coverageRatio);
            }
            bool stillActive = false;
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                stillActive = activeOpId_ == capturedOpId && requestedMode_ == CaptureMode::Enroll;
            }
            if (stillActive && callbacks_.onCaptureFeedback) {
                const NTIDCaptureFeedback fb = quality.coverageRatio < 0.35f
                                                   ? NTIDCaptureFeedback::InsufficientArea
                                                   : NTIDCaptureFeedback::PoorQuality;
                callbacks_.onCaptureFeedback(capturedOpId, fb);
            }
            return;
        }

        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (activeOpId_ != capturedOpId || requestedMode_ != CaptureMode::Enroll)
                return;
        }

        const uint32_t target = staticDescriptor().enrollSamples
                                    ? staticDescriptor().enrollSamples
                                    : matcher_.recommendedEnrollSamples();
        const uint32_t count = static_cast<uint32_t>(pendingEnrollTemplate_.samples.size());
        if (callbacks_.onEnrollProgress)
            callbacks_.onEnrollProgress(capturedOpId, count, target);

        if (count >= target) {
            std::vector<uint8_t> serialized;
            const bool ok = matcher_.finalizeEnroll(pendingEnrollTemplate_) &&
                            matcher_.serializeTemplate(pendingEnrollTemplate_, serialized) &&
                            !serialized.empty();
            pendingEnrollTemplate_ = gxfp5130::SigfmTemplateData {};
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                if (activeOpId_ == capturedOpId)
                    requestedMode_ = CaptureMode::Idle;
            }
            if (ok) {
                if (callbacks_.onEnrollCompleted)
                    callbacks_.onEnrollCompleted(capturedOpId, serialized);
            } else {
                if (callbacks_.onEnrollFailed)
                    callbacks_.onEnrollFailed(capturedOpId, "failed to finalize GXFP5130 template");
            }
        }
        return;
    }

    if (mode == CaptureMode::Match) {
        if (workerMatchOpId_ != capturedOpId) {
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                if (activeOpId_ != capturedOpId || requestedMode_ != CaptureMode::Match)
                    return;
                workerGallery_ = activeGallery_;
                workerAllowAdaptiveUpdate_ = allowAdaptiveUpdate_;
                workerMatchOpId_ = capturedOpId;
            }
        }

        std::vector<gxfp5130::SigfmGalleryEntry> galleryView;
        galleryView.reserve(workerGallery_.size());
        for (GallerySlot &slot : workerGallery_) {
            gxfp5130::SigfmGalleryEntry entry {};
            entry.uid = slot.uid;
            memcpy(entry.uuid, slot.uuid, 16);
            entry.tmpl = &slot.tmpl;
            galleryView.push_back(entry);
        }

        gxfp5130::SigfmQualityReport quality;
        const gxfp5130::SigfmMatchResult result =
            matcher_.matchImage(image, galleryView, workerAllowAdaptiveUpdate_, &quality);
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (activeOpId_ != capturedOpId || requestedMode_ != CaptureMode::Match)
                return;
        }

        if (options_.verbose) {
            logMsg("match verify matched=%d score=%u kp=%u matched_kp=%u gallery=%zu",
                   result.matched ? 1 : 0,
                   result.score,
                   result.keypointCount,
                   result.matchedKeypoints,
                   galleryView.size());
        }

        if (result.matched && result.matchedGalleryIndex >= 0 &&
            static_cast<size_t>(result.matchedGalleryIndex) < workerGallery_.size()) {
            const GallerySlot &hit = workerGallery_[static_cast<size_t>(result.matchedGalleryIndex)];
            std::vector<uint8_t> updatedBlob;
            if (result.templateUpdated) {
                (void)matcher_.serializeTemplate(
                    workerGallery_[static_cast<size_t>(result.matchedGalleryIndex)].tmpl, updatedBlob);
            }
            if (callbacks_.onMatchResult) {
                callbacks_.onMatchResult(capturedOpId,
                                         hit.uid,
                                         hit.uuid,
                                         updatedBlob.empty() ? nullptr : &updatedBlob);
            }
        } else {
            if (callbacks_.onNoMatch)
                callbacks_.onNoMatch(capturedOpId);
        }
    }
}

bool NTIDGxfp5130Sensor::captureWithFreshSession(const std::string &outputPath,
                                                 const std::string &pskPath,
                                                 std::string &outputOut,
                                                 std::string *errorOut) const {
    if (outputPath.empty())
        return failWith(errorOut, "GXFP5130 capture requires an explicit output path");

    const std::string resolvedPskPath = pskPath.empty() ? resolvePskPath(options_) : pskPath;
    uint8_t psk[gxfp5130::kPskLen] {};
    std::string pskErr;
    if (!gxfp5130::loadPskFile(resolvedPskPath, psk, &pskErr)) {
        secureZero(psk, sizeof(psk));
        return failWith(errorOut, "GXFP5130 PSK unavailable from '" + resolvedPskPath + "': " + pskErr);
    }

    NTIDGxfpClient client;
    if (!openClient(client, errorOut)) {
        secureZero(psk, sizeof(psk));
        return false;
    }

    NTIDGxfpTransport transport(client);
    gxfp5130::Session session(transport);
    SessionCleanupGuard cleanup {session};

    uint16_t chipId = 0;
    std::string err;
    int rc = session.open(psk, monotonicNowMs(), chipId, &err);
    secureZero(psk, sizeof(psk));
    if (rc != 0)
        return failWith(errorOut, "GXFP5130 session open failed: " + err);

    rc = session.activate(monotonicNowMs(), &err);
    if (rc != 0)
        return failWith(errorOut, "GXFP5130 activation failed: " + err);

    constexpr int64_t kActivationDeadlineMs = 40000;
    constexpr int64_t kCaptureDeadlineMs = 25000;
    const int64_t activationDeadline = monotonicNowMs() + kActivationDeadlineMs;
    bool activated = false;
    while (monotonicNowMs() < activationDeadline) {
        gxfp5130::SessionEvents events {};
        rc = session.pump(monotonicNowMs(), events);
        if (rc != 0 || events.error) {
            std::string message = events.errorMessage;
            if (message.empty())
                message = (rc != 0) ? strerror(rc < 0 ? -rc : rc) : "unknown error";
            return failWith(errorOut, "GXFP5130 activation failed: " + message);
        }
        if (events.activateComplete) {
            activated = true;
            break;
        }
        usleep(10000);
    }
    if (!activated)
        return failWith(errorOut, "GXFP5130 activation timed out waiting for TLS handshake and dark capture");

    const int64_t now = monotonicNowMs();
    rc = session.requestCapture(now, &err);
    if (rc != 0)
        return failWith(errorOut, "GXFP5130 capture request failed: " + err);

    const int64_t captureDeadline = monotonicNowMs() + kCaptureDeadlineMs;
    gxfp5130::DecodedImage image;
    bool gotImage = false;
    while (monotonicNowMs() < captureDeadline) {
        gxfp5130::SessionEvents events {};
        rc = session.pump(monotonicNowMs(), events);
        if (rc != 0 || events.error) {
            std::string message = events.errorMessage;
            if (message.empty())
                message = (rc != 0) ? strerror(rc < 0 ? -rc : rc) : "unknown error";
            return failWith(errorOut, "GXFP5130 capture failed: " + message);
        }
        if (events.imageReady) {
            if (!session.takeImage(image))
                return failWith(errorOut, "GXFP5130 capture finished without a decoded image");
            gotImage = true;
            break;
        }
        usleep(10000);
    }
    if (!gotImage)
        return failWith(errorOut, "GXFP5130 capture timed out waiting for encrypted image data");

    std::string format;
    if (!writeDecodedImageFile(outputPath, image, format, errorOut))
        return false;

    char buf[512];
    snprintf(buf,
             sizeof(buf),
             "wrote=%s format=%s rows=%d cols=%d chip_id=0x%04x psk_source=%s",
             outputPath.c_str(),
             format.c_str(),
             image.rows,
             image.cols,
             chipId,
             resolvedPskPath.c_str());
    outputOut = buf;
    return true;
}

bool NTIDGxfp5130Sensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    NTIDGxfpClient client;
    if (!openClient(client, errorOut))
        return false;

    NTIDGxfpInfoOut info {};
    IOReturn ret = client.getInfo(info);
    if (ret != kIOReturnSuccess)
        return failWith(errorOut, "GXFP5130 getInfo failed (" + formatIoReturn(ret) + ")");

    char head[384];
    snprintf(head,
             sizeof(head),
             "abi=%u flags=0x%08x provider=%s hid=%s mailbox=0x%08x/0x%x acpi_path=%u gpio_ready=%u bridge_ready=%u",
             info.abiVersion,
             info.flags,
             info.providerName[0] ? info.providerName : "?",
             info.providerHid[0] ? info.providerHid : "?",
             info.mailboxPhysical,
             info.mailboxSize,
             info.acpiPathMode,
             (info.flags & kNTIDGxfpInfoGpioReady) ? 1U : 0U,
             (info.flags & kNTIDGxfpInfoBridgeReady) ? 1U : 0U);
    std::string out = head;
    out += " write_done{";
    out += pinDiagText(info.writeDone);
    out += "} read_done{";
    out += pinDiagText(info.readDone);
    out += "} irq{";
    out += pinDiagText(info.irq);
    out += "}";
    {
        const NTIDGxfpAcpiProbe &p = info.acpiProbe;
        char probeBuf[512];
        snprintf(probeBuf,
                 sizeof(probeBuf),
                 " acpi_probe{scope=%u name=%s ghp=0x%x(%u) ggrp=0x%x(%u) ginf=0x%x(0x%x) "
                 "gadr=0x%x(0x%x) gpcl=0x%x(type=%u count=%u) sta=0x%x(%u)}",
                 p.scopeResolved,
                 p.scopeName[0] ? p.scopeName : "?",
                 static_cast<uint32_t>(p.evalGhp),
                 p.evalGhpValue,
                 static_cast<uint32_t>(p.evalGgrp),
                 p.evalGgrpValue,
                 static_cast<uint32_t>(p.evalGinf),
                 p.evalGinfValue,
                 static_cast<uint32_t>(p.evalGadr),
                 p.evalGadrValue,
                 static_cast<uint32_t>(p.evalGpcl),
                 p.evalGpclType,
                 p.evalGpclCount,
                 static_cast<uint32_t>(p.evalSta),
                 p.evalStaValue);
        out += probeBuf;
    }

    const bool gpioReady = (info.flags & kNTIDGxfpInfoGpioReady) != 0;
    if (!gpioReady) {
        out += " version=unavailable(gpio_not_ready) mcu_state=unavailable(gpio_not_ready)";
        summaryOut = out;
        return true;
    }

    NTIDGxfpVersionOut version {};
    ret = client.getVersion(version);
    if (ret == kIOReturnSuccess) {
        char verBuf[96];
        snprintf(verBuf,
                 sizeof(verBuf),
                 " version=\"%s\" version_raw_len=%u",
                 version.asciiValid ? version.ascii : "",
                 version.rawLength);
        out += verBuf;
    } else {
        out += " version_status=" + formatIoReturn(ret);
    }

    NTIDGxfpMcuStateOut mcu {};
    ret = client.queryMcuState(mcu);
    if (ret == kIOReturnSuccess) {
        char mcuBuf[256];
        snprintf(mcuBuf,
                 sizeof(mcuBuf),
                 " mcu_version=%u mcu_state_raw=0x%02x mcu_flags=0x%x(%s) mcu_payload_len=%u mcu_reserved=%s",
                 mcu.version,
                 mcu.rawStateFlags,
                 mcu.flags,
                 mcuFlagsText(mcu.flags).c_str(),
                 mcu.payloadLength,
                 bytesToHex(mcu.stateReserved, sizeof(mcu.stateReserved)).c_str());
        out += mcuBuf;
    } else {
        out += " mcu_state_status=" + formatIoReturn(ret);
    }

    summaryOut = out;
    return true;
}

bool NTIDGxfp5130Sensor::runStandaloneTool(const std::string &tool,
                                           const std::string &arg,
                                           std::string &outputOut,
                                           std::string *errorOut) const {
    if (tool == "info")
        return probeHardwareSummary(outputOut, errorOut);

    if (tool == "version") {
        NTIDGxfpClient client;
        if (!openClient(client, errorOut))
            return false;
        NTIDGxfpVersionOut version {};
        IOReturn ret = client.getVersion(version);
        if (ret != kIOReturnSuccess)
            return failWith(errorOut, "GXFP5130 getVersion failed (" + formatIoReturn(ret) + ")");
        uint32_t rawLen = version.rawLength;
        if (rawLen > sizeof(version.raw))
            rawLen = sizeof(version.raw);
        char head[128];
        snprintf(head,
                 sizeof(head),
                 "firmware=%s ascii_valid=%u raw_len=%u raw=",
                 version.asciiValid ? version.ascii : "",
                 version.asciiValid,
                 version.rawLength);
        outputOut = head + bytesToHex(version.raw, rawLen);
        return true;
    }

    if (tool == "mcu-state") {
        NTIDGxfpClient client;
        if (!openClient(client, errorOut))
            return false;
        NTIDGxfpMcuStateOut mcu {};
        IOReturn ret = client.queryMcuState(mcu);
        if (ret != kIOReturnSuccess)
            return failWith(errorOut, "GXFP5130 queryMcuState failed (" + formatIoReturn(ret) + ")");
        uint32_t rawLen = mcu.rawLength;
        if (rawLen > sizeof(mcu.raw))
            rawLen = sizeof(mcu.raw);
        char head[320];
        snprintf(head,
                 sizeof(head),
                 "version=%u state_raw=0x%02x flags=0x%x(%s) payload_len=%u reserved=%s raw=",
                 mcu.version,
                 mcu.rawStateFlags,
                 mcu.flags,
                 mcuFlagsText(mcu.flags).c_str(),
                 mcu.payloadLength,
                 bytesToHex(mcu.stateReserved, sizeof(mcu.stateReserved)).c_str());
        outputOut = head + bytesToHex(mcu.raw, rawLen);
        return true;
    }

    if (tool == "read-raw") {
        uint32_t offset = 0;
        uint32_t length = 8;
        if (!arg.empty()) {
            size_t sep = arg.find_first_of(":,");
            if (sep == std::string::npos) {
                if (!parseU32(arg, offset, errorOut))
                    return false;
            } else {
                if (!parseU32(arg.substr(0, sep), offset, errorOut) ||
                    !parseU32(arg.substr(sep + 1), length, errorOut))
                    return false;
            }
        }
        NTIDGxfpClient client;
        if (!openClient(client, errorOut))
            return false;
        NTIDGxfpRawReadOut data {};
        IOReturn ret = client.readRaw(offset, length, data);
        if (ret == kIOReturnNotPrivileged)
            return failWith(errorOut, "GXFP5130 read-raw requires administrator privileges");
        if (ret != kIOReturnSuccess)
            return failWith(errorOut, "GXFP5130 readRaw failed (" + formatIoReturn(ret) + ")");
        uint32_t dataLen = data.length;
        if (dataLen > sizeof(data.data))
            dataLen = sizeof(data.data);
        char head[96];
        snprintf(head, sizeof(head), "offset=0x%x length=0x%x data=", offset, dataLen);
        outputOut = head + bytesToHex(data.data, dataLen);
        return true;
    }

    if (tool == "mp-version") {
        NTIDGxfpClient client;
        if (!openClient(client, errorOut))
            return false;
        NTIDGxfpTransport transport(client);
        std::vector<uint8_t> raw;
        int rc = transport.readFirmwareVersion(raw);
        if (rc != 0)
            return failWith(errorOut, bridgeActionError(rc, "mp-version"));
        if (raw.size() > NTID_GXFP_VERSION_RAW_MAX)
            return failWith(errorOut, "GXFP5130 mp-version response too large");
        char ascii[NTID_GXFP_VERSION_ASCII_MAX] {};
        size_t asciiLen = 0;
        while (asciiLen + 1U < sizeof(ascii) && asciiLen < raw.size()) {
            uint8_t ch = raw[asciiLen];
            if (ch == 0 || ch < 0x20U || ch > 0x7EU)
                break;
            ascii[asciiLen] = static_cast<char>(ch);
            asciiLen++;
        }
        char head[160];
        snprintf(head,
                 sizeof(head),
                 "via=bridge firmware=\"%s\" ascii_valid=%u raw_len=%zu raw=",
                 asciiLen ? ascii : "",
                 asciiLen ? 1U : 0U,
                 raw.size());
        outputOut = head + bytesToHex(raw.data(), raw.size());
        return true;
    }

    if (tool == "mp-mcu-state") {
        NTIDGxfpClient client;
        if (!openClient(client, errorOut))
            return false;
        NTIDGxfpTransport transport(client);
        std::vector<uint8_t> state;
        int rc = transport.queryMcuState(state);
        if (rc != 0)
            return failWith(errorOut, bridgeActionError(rc, "mp-mcu-state"));
        uint8_t rawStateFlags = state.size() > 1U ? state[1] : 0U;
        uint32_t flags = mcuStateFlagsFromRaw(rawStateFlags);
        std::string reservedHex =
            state.size() > 2U ? bytesToHex(state.data() + 2, state.size() < NTID_GXFP_MCU_STATE_LEN ? state.size() - 2U
                                                                                                   : NTID_GXFP_MCU_STATE_LEN - 2U)
                              : std::string();
        char head[320];
        snprintf(head,
                 sizeof(head),
                 "via=bridge version=%u state_raw=0x%02x flags=0x%x(%s) payload_len=%zu reserved=%s raw=",
                 state.empty() ? 0U : state[0],
                 rawStateFlags,
                 flags,
                 mcuFlagsText(flags).c_str(),
                 state.size(),
                 reservedHex.c_str());
        outputOut = head + bytesToHex(state.data(), state.size());
        return true;
    }

    if (tool == "reg-read") {
        uint32_t reg = 0;
        uint32_t len = 4;
        if (!arg.empty()) {
            size_t sep = arg.find_first_of(":,");
            if (sep == std::string::npos) {
                if (!parseU32(arg, reg, errorOut))
                    return false;
            } else {
                if (!parseU32(arg.substr(0, sep), reg, errorOut) ||
                    !parseU32(arg.substr(sep + 1), len, errorOut))
                    return false;
            }
        }
        if (reg > 0xFFFFU)
            return failWith(errorOut, "GXFP5130 reg-read register must fit in 16 bits");
        if (len == 0 || len > 64U)
            return failWith(errorOut, "GXFP5130 reg-read length must be 1..64 bytes");
        NTIDGxfpClient client;
        if (!openClient(client, errorOut))
            return false;
        NTIDGxfpTransport transport(client);
        std::vector<uint8_t> data(len);
        int rc = transport.readRegister(static_cast<uint16_t>(reg), data.data(), static_cast<uint16_t>(len));
        if (rc != 0)
            return failWith(errorOut, bridgeActionError(rc, "reg-read"));
        char head[96];
        snprintf(head, sizeof(head), "via=bridge reg=0x%04x len=%u data=", reg, len);
        outputOut = head + bytesToHex(data.data(), data.size());
        return true;
    }

    if (tool == "chip-id") {
        NTIDGxfpClient client;
        if (!openClient(client, errorOut))
            return false;
        NTIDGxfpTransport transport(client);
        uint16_t chipId = 0;
        int rc = transport.readChipId(chipId);
        if (rc != 0)
            return failWith(errorOut, bridgeActionError(rc, "chip-id"));
        char buf[160];
        snprintf(buf,
                 sizeof(buf),
                 "via=bridge chip_id=0x%04x expected_gxfp5130=0x%04x match=%u expected_milanl=0x%04x milanl_match=%u",
                 chipId,
                 gxfp5130::kExpectedChipIdGxfp5130,
                 chipId == gxfp5130::kExpectedChipIdGxfp5130 ? 1U : 0U,
                 gxfp5130::kExpectedChipIdMilanL,
                 chipId == gxfp5130::kExpectedChipIdMilanL ? 1U : 0U);
        outputOut = buf;
        return true;
    }

    if (tool == "read-otp") {
        NTIDGxfpClient client;
        if (!openClient(client, errorOut))
            return false;
        NTIDGxfpTransport transport(client);
        std::vector<uint8_t> otp;
        int rc = transport.readOtp(otp);
        if (rc != 0)
            return failWith(errorOut, bridgeActionError(rc, "read-otp"));
        char head[96];
        snprintf(head, sizeof(head), "via=bridge otp_len=%zu raw=", otp.size());
        outputOut = head + bytesToHex(otp.data(), otp.size());
        return true;
    }

    if (tool == "capture" || tool == "capture-pgm") {
        if (arg.empty())
            return failWith(errorOut, tool + " requires an explicit output path (PGM or .raw)");
        return captureWithFreshSession(arg, std::string(), outputOut, errorOut);
    }

    return INTIDSensorDriver::runStandaloneTool(tool, arg, outputOut, errorOut);
}

bool NTIDGxfp5130Sensor::armCaptureMode(CaptureMode mode,
                                         uint64_t opId,
                                         const std::vector<GallerySlot> *gallery,
                                         bool allowAdaptiveUpdate,
                                         std::string *errorOut) {
    if (!open_.load())
        return failWith(errorOut, "GXFP5130 sensor is not open");
    if (opId == 0)
        return failWith(errorOut, "GXFP5130 operation requires a non-zero op id");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (sleeping_)
            return failWith(errorOut, "GXFP5130 sensor is sleeping");
        if (sessionFailed_)
            return failWith(errorOut, "GXFP5130 session failed: " + lastError_);
        if (stopWorker_.load())
            return failWith(errorOut, "GXFP5130 sensor worker is not running");
        if (pendingRequest_ || (activeRequest_ && !activeRequest_->done))
            return failWith(errorOut, "GXFP5130 capture already in progress");
        activeOpId_ = opId;
        requestedMode_ = mode;
        activeGallery_.clear();
        if (gallery)
            activeGallery_ = *gallery;
        allowAdaptiveUpdate_ = allowAdaptiveUpdate;
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDGxfp5130Sensor::startEnroll(uint64_t opId,
                                     uint32_t uid,
                                     const uint8_t identityUUID[16],
                                     std::string *errorOut) {
    (void)uid;
    (void)identityUUID;
    return armCaptureMode(CaptureMode::Enroll, opId, nullptr, false, errorOut);
}

bool NTIDGxfp5130Sensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!open_.load())
        return failWith(errorOut, "GXFP5130 sensor is not open");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (activeOpId_ != opId)
            return failWith(errorOut, "GXFP5130 enroll operation is not active");
        if (sleeping_)
            return failWith(errorOut, "GXFP5130 sensor is sleeping");
        if (sessionFailed_)
            return failWith(errorOut, "GXFP5130 session failed: " + lastError_);
        if (stopWorker_.load())
            return failWith(errorOut, "GXFP5130 sensor worker is not running");
        requestedMode_ = CaptureMode::Enroll;
        activeGallery_.clear();
        allowAdaptiveUpdate_ = false;
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDGxfp5130Sensor::startMatch(uint64_t opId,
                                    const std::vector<NTIDIdentityBlob> &gallery,
                                    bool extendEnroll,
                                    bool allowAdaptiveUpdate,
                                    std::string *errorOut) {
    (void)extendEnroll;
    if (!open_.load())
        return failWith(errorOut, "GXFP5130 sensor is not open");

    std::vector<GallerySlot> decoded;
    decoded.reserve(gallery.size());
    for (const NTIDIdentityBlob &item : gallery) {
        if (item.data.empty())
            continue;
        GallerySlot slot {};
        if (!matcher_.deserializeTemplate(item.data.data(), item.data.size(), slot.tmpl))
            continue;
        slot.uid = item.uid;
        memcpy(slot.uuid, item.uuid, 16);
        decoded.push_back(std::move(slot));
    }
    return armCaptureMode(CaptureMode::Match, opId, &decoded, allowAdaptiveUpdate, errorOut);
}

bool NTIDGxfp5130Sensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    return armCaptureMode(CaptureMode::PresenceDetect, opId, nullptr, false, errorOut);
}

void NTIDGxfp5130Sensor::cancelOperation(uint64_t opId) {
    if (!open_.load())
        return;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (opId == 0 || activeOpId_ == opId)
            resetOperationStateLocked();
    }
    stateCv_.notify_all();
}

void NTIDGxfp5130Sensor::prepareForSleep() {
    std::lock_guard<std::mutex> lifecycle(lifecycleMutex_);
    if (!open_.load())
        return;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (sleeping_)
            return;
        sleeping_ = true;
    }
    logMsg("system will sleep: cleaning up GXFP5130 session (no reset)");
    stopWorkerLocked();
    uint64_t sleepOpId = 0;
    CaptureMode sleepMode = CaptureMode::Idle;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleepOpId = activeOpId_;
        sleepMode = requestedMode_;
        activated_ = false;
        sessionFailed_ = false;
        sessionMode_ = static_cast<int>(gxfp5130::SessionMode::Closed);
        tlsPhase_ = static_cast<int>(gxfp5130::TlsPhase::Init);
        lastError_.clear();
        resetOperationStateLocked();
        pendingRequest_.reset();
        activeRequest_.reset();
        workerEnrollOpId_ = 0;
        pendingEnrollTemplate_ = gxfp5130::SigfmTemplateData {};
        workerMatchOpId_ = 0;
        workerGallery_.clear();
        workerAllowAdaptiveUpdate_ = false;
    }
    if (session_) {
        session_->shutdown(true);
        session_.reset();
    }
    if (sleepOpId != 0 && sleepMode != CaptureMode::Idle && callbacks_.onOperationFailed)
        callbacks_.onOperationFailed(sleepOpId, "GXFP5130 sensor is sleeping");
}

void NTIDGxfp5130Sensor::handleWake() {
    std::lock_guard<std::mutex> lifecycle(lifecycleMutex_);
    if (!open_.load())
        return;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (!sleeping_)
            return;
        sleeping_ = false;
    }
    logMsg("system powered on: reinitializing GXFP5130 session");

    auto markWakeFailed = [this](const std::string &message) {
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            sessionFailed_ = true;
            lastError_ = message;
            sessionMode_ = static_cast<int>(gxfp5130::SessionMode::Closed);
            tlsPhase_ = static_cast<int>(gxfp5130::TlsPhase::Init);
        }
        logMsg("wake recovery failed: %s", message.c_str());
    };

    if (!client_ || !client_->isOpen() || !transport_) {
        markWakeFailed("GXFP5130 transport is not available after wake");
        return;
    }

    const std::string pskPath = pskPath_.empty() ? resolvePskPath(options_) : pskPath_;
    uint8_t psk[gxfp5130::kPskLen] {};
    std::string pskErr;
    if (!gxfp5130::loadPskFile(pskPath, psk, &pskErr)) {
        secureZero(psk, sizeof(psk));
        markWakeFailed("GXFP5130 PSK unavailable from '" + pskPath + "': " + pskErr);
        return;
    }

    auto session = std::make_unique<gxfp5130::Session>(*transport_);
    uint16_t chipId = 0;
    std::string err;
    int rc = session->open(psk, monotonicNowMs(), chipId, &err);
    secureZero(psk, sizeof(psk));
    if (rc != 0) {
        session->shutdown(false);
        markWakeFailed("GXFP5130 wake session open failed: " + err);
        return;
    }
    rc = session->activate(monotonicNowMs(), &err);
    if (rc != 0) {
        session->shutdown(true);
        markWakeFailed("GXFP5130 wake activation failed: " + err);
        return;
    }

    session_ = std::move(session);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        pskPath_ = pskPath;
        pskSource_ = pskPath;
        pskLoaded_ = true;
        chipId_ = chipId;
        activated_ = false;
        sessionFailed_ = false;
        sessionMode_ = static_cast<int>(session_->mode());
        tlsPhase_ = static_cast<int>(session_->tlsPhase());
        lastError_.clear();
        resetOperationStateLocked();
        workerEnrollOpId_ = 0;
        pendingEnrollTemplate_ = gxfp5130::SigfmTemplateData {};
        workerMatchOpId_ = 0;
        workerGallery_.clear();
        workerAllowAdaptiveUpdate_ = false;
    }
    stopWorker_.store(false);
    worker_ = std::thread(&NTIDGxfp5130Sensor::workerLoop, this);
}

bool NTIDGxfp5130Sensor::handleControlCommand(const std::string &cmd,
                                              const std::string &arg,
                                              std::string &replyOut) {
    if (cmd == "info") {
        replyOut = statusSummary() + "\n";
        return true;
    }

    if (cmd == "psk-info") {
        std::string pskSource;
        std::string lastErr;
        bool pskLoaded = false;
        bool sleeping = false;
        bool failed = false;
        int tls = 0;
        uint16_t chipId = 0;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            pskSource = pskSource_;
            lastErr = lastError_;
            pskLoaded = pskLoaded_;
            sleeping = sleeping_;
            failed = sessionFailed_;
            tls = tlsPhase_;
            chipId = chipId_;
        }
        char buf[384];
        snprintf(buf,
                 sizeof(buf),
                 "sensor=gxfp5130 psk_source=%s psk_loaded=%u chip_id=0x%04x sleeping=%u failed=%u tls=%s\n",
                 pskSource.empty() ? "none" : pskSource.c_str(),
                 pskLoaded ? 1U : 0U,
                 chipId,
                 sleeping ? 1U : 0U,
                 failed ? 1U : 0U,
                 tlsPhaseText(static_cast<gxfp5130::TlsPhase>(tls)).c_str());
        replyOut = buf;
        if (!lastErr.empty())
            replyOut += "last_error=" + lastErr + "\n";
        return true;
    }

    if (cmd == "capture" || cmd == "capture-pgm") {
        if (arg.empty()) {
            replyOut = "error: capture requires an explicit output path (PGM or .raw)\n";
            return true;
        }
        if (!open_.load()) {
            replyOut = "error: GXFP5130 sensor is not open\n";
            return true;
        }
        auto request = std::make_shared<CaptureRequest>();
        request->path = arg;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (sleeping_) {
                replyOut = "error: GXFP5130 sensor is sleeping\n";
                return true;
            }
            if (sessionFailed_) {
                replyOut = "error: GXFP5130 session failed: " + lastError_ + "\n";
                return true;
            }
            if (stopWorker_.load()) {
                replyOut = "error: GXFP5130 sensor worker is not running\n";
                return true;
            }
            if (requestedMode_ != CaptureMode::Idle || activeOpId_ != 0) {
                replyOut = "error: GXFP5130 operation already in progress\n";
                return true;
            }
            if (pendingRequest_ || (activeRequest_ && !activeRequest_->done)) {
                replyOut = "error: GXFP5130 capture already in progress\n";
                return true;
            }
            pendingRequest_ = request;
        }
        stateCv_.notify_all();

        std::unique_lock<std::mutex> lock(stateMutex_);
        constexpr auto kRequestWait = std::chrono::seconds(45);
        const bool completed = stateCv_.wait_for(lock, kRequestWait, [&request]() { return request->done; });
        if (!completed && !request->done) {
            request->cancelled = true;
            request->ok = false;
            request->message = "capture request timed out waiting for the sensor";
            request->done = true;
            if (pendingRequest_ == request)
                pendingRequest_.reset();
        }
        const bool ok = request->ok;
        const std::string message = request->message;
        lock.unlock();
        replyOut = (ok ? "ok: " : "error: ") + message + "\n";
        return true;
    }

    return false;
}
