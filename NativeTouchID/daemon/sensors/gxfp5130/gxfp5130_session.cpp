//
// gxfp5130_session.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "gxfp5130_session.hpp"

#include <errno.h>
#include <string.h>

#include <algorithm>

#include "gxfp5130_milanl.hpp"
#include "gxfp5130_psk.hpp"

namespace gxfp5130 {

namespace {

constexpr size_t kMaxPlainCarry = kMpLenMax + 8U;

void secureZero(void *ptr, size_t length) {
    volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
    while (length--)
        *p++ = 0;
}

} // namespace

Session::Session(Transport &transport) : transport_(transport) {}

Session::~Session() { shutdown(false); }

FdtFlow::SendFn Session::sendFn() {
    return [this](uint8_t cmd, const uint8_t *payload, size_t length) {
        return transport_.sendAsyncCommand(cmd, payload, length);
    };
}

int Session::failOpen(int rc, std::string *errorOut, const std::string &message) {
    if (errorOut)
        *errorOut = message;
    return rc ? rc : -EIO;
}

int Session::fail(SessionEvents &events, int rc, const std::string &message) {
    events.error = true;
    events.errorCode = rc ? rc : -EIO;
    events.errorMessage = message;
    if (tlsPhase_ == TlsPhase::Connecting || tlsPhase_ == TlsPhase::Capturing)
        tlsPhase_ = TlsPhase::Error;
    mode_ = SessionMode::Failed;
    return events.errorCode;
}

int Session::beginTls(int64_t nowMs, std::string *errorOut) {
    if (!server_ || !server_->restart(psk_))
        return failOpen(-EIO, errorOut, "failed to initialize TLS-PSK server RNG");

    tlsSession_.reset();
    sink_.reset();
    plainCarry_.clear();
    pendingCapture_ = false;
    captureSent_ = false;
    tlsPhase_ = TlsPhase::Connecting;
    tlsStartMs_ = nowMs;
    lastPlainMs_ = nowMs;
    lastTlsRxMs_ = nowMs;

    int rc = transport_.flushRxq();
    if (rc != 0)
        return failOpen(rc, errorOut, "failed to flush RX queue before TLS init");

    const uint8_t payload[2] {0x00, 0x00};
    rc = transport_.sendAsyncCommand(kCmdTlsServerInit, payload, sizeof(payload));
    if (rc != 0)
        return failOpen(rc, errorOut, "0xD0 TLS server init send failed");
    return 0;
}

int Session::open(const uint8_t psk[kPskLen],
                  int64_t nowMs,
                  uint16_t &chipIdOut,
                  std::string *errorOut) {
    chipIdOut = 0;
    shutdown(false);
    if (!psk)
        return failOpen(-EINVAL, errorOut, "missing 32-byte PSK");

    memcpy(psk_, psk, sizeof(psk_));
    fdtRuntimeOffset_ = 0;

    int rc = transport_.flushRxq();
    if (rc != 0) {
        shutdown(false);
        return failOpen(rc, errorOut, "failed to flush RX queue on session open");
    }
    deviceOpen_ = true;

    uint16_t chipId = 0;
    rc = transport_.readChipId(chipId);
    if (rc != 0) {
        shutdown(false);
        return failOpen(rc, errorOut, "failed to read chip ID");
    }
    chipIdOut = chipId;
    chipId_ = chipId;

    if (chipId == kExpectedChipIdMilanL) {
        std::vector<uint8_t> otp;
        rc = transport_.readOtp(otp);
        if (rc != 0) {
            shutdown(false);
            return failOpen(rc, errorOut, "MilanL OTP read (0xA6) failed");
        }
        MilanlOtpConfig otpCfg;
        std::string parseErr;
        if (!milanlParseOtp(otp.data(), otp.size(), otpCfg, &parseErr)) {
            shutdown(false);
            return failOpen(-EBADMSG, errorOut, "MilanL OTP parse failed: " + parseErr);
        }
        std::vector<uint8_t> cfg;
        if (!milanlBuildConfig(otpCfg, cfg, &parseErr)) {
            shutdown(false);
            return failOpen(-EBADMSG, errorOut, "MilanL config build failed: " + parseErr);
        }
        uint8_t ackStatus = 0xFFU;
        rc = transport_.uploadConfigMcu(cfg.data(), cfg.size(), ackStatus);
        if (rc != 0) {
            shutdown(false);
            return failOpen(rc, errorOut, "MilanL config upload (0x90) failed");
        }
        if (ackStatus != 0x00U && ackStatus != 0x01U) {
            shutdown(false);
            return failOpen(-EIO, errorOut, "MilanL config upload rejected by MCU");
        }
        fdtRuntimeOffset_ = otpCfg.hasTcodeDelta ? static_cast<int16_t>(otpCfg.fdtDelta) : 0;
    }

    server_ = std::make_unique<NTIDTlsPskServer>(psk_);
    if (!server_->isReady()) {
        shutdown(false);
        return failOpen(-EIO, errorOut, "failed to initialize TLS-PSK RNG");
    }

    rc = beginTls(nowMs, errorOut);
    if (rc != 0) {
        shutdown(false);
        return rc;
    }

    fdt_.init();
    fdt_.setRuntime(0, 0, 0, fdtRuntimeOffset_);
    mode_ = SessionMode::Ready;
    return 0;
}

int Session::activate(int64_t nowMs, std::string *errorOut) {
    if (!deviceOpen_)
        return failOpen(-ENODEV, errorOut, "GXFP5130 session is not open");
    if (mode_ == SessionMode::Failed)
        mode_ = SessionMode::Ready;

    if (tlsPhase_ != TlsPhase::Connecting && tlsPhase_ != TlsPhase::Connected &&
        tlsPhase_ != TlsPhase::Capturing && tlsPhase_ != TlsPhase::Done) {
        int rc = beginTls(nowMs, errorOut);
        if (rc != 0)
            return rc;
    }

    fdt_.init();
    fdt_.setRuntime(0, 0, 0, fdtRuntimeOffset_);
    mode_ = SessionMode::ActivatingTls;
    return 0;
}

int Session::armFingerDown(int64_t nowMs, std::string *errorOut) {
    if (!deviceOpen_)
        return failOpen(-ENODEV, errorOut, "GXFP5130 session is not open");
    int rc = fdt_.setMode(FdtMode::WaitDown, sendFn(), nowMs);
    if (rc != 0)
        return failOpen(rc, errorOut, "FDT WAIT_DOWN arm failed");
    mode_ = SessionMode::WaitFingerDown;
    return 0;
}

int Session::armFingerUp(int64_t nowMs, std::string *errorOut) {
    if (!deviceOpen_)
        return failOpen(-ENODEV, errorOut, "GXFP5130 session is not open");
    int rc = fdt_.setMode(FdtMode::WaitUp, sendFn(), nowMs);
    if (rc != 0)
        return failOpen(rc, errorOut, "FDT WAIT_UP arm failed");
    mode_ = SessionMode::WaitFingerUp;
    return 0;
}

void Session::disarmFingerDetection() {
    if (mode_ == SessionMode::Closed || mode_ == SessionMode::Failed)
        return;
    // Local only: FdtFlow::setMode(Idle) drops the armed state without
    // sending FDT_MODE/FDT_DOWN/FDT_UP to the device. Also reset the FDT
    // flow when the session is Idle/Capturing so a later arm re-sends the
    // full mode/down sequence instead of trusting stale armed state.
    (void)fdt_.setMode(FdtMode::Idle, sendFn(), 0);
    if (mode_ == SessionMode::WaitFingerDown || mode_ == SessionMode::WaitFingerUp)
        mode_ = SessionMode::Idle;
}

int Session::requestCaptureInternal() {
    if (tlsPhase_ != TlsPhase::Connected && tlsPhase_ != TlsPhase::Done)
        return -EBUSY;
    if (tlsPhase_ == TlsPhase::Done)
        tlsPhase_ = TlsPhase::Connected;
    pendingCapture_ = true;
    captureSent_ = false;
    sink_.reset();
    plainCarry_.clear();
    return 0;
}

int Session::requestCapture(int64_t nowMs, std::string *errorOut) {
    (void)nowMs;
    if (!deviceOpen_)
        return failOpen(-ENODEV, errorOut, "GXFP5130 session is not open");
    int rc = requestCaptureInternal();
    if (rc != 0)
        return failOpen(rc, errorOut, "capture request rejected (TLS not connected)");
    mode_ = SessionMode::Capturing;
    return 0;
}

int Session::sendTlsBytes(const uint8_t *data, size_t length) {
    if (length != 0 && !data)
        return -EINVAL;
    size_t off = 0;
    while (off < length) {
        const size_t chunk = std::min(length - off, kMaxMpPayloadPerSend);
        int rc = transport_.sendMp(kMpTypeTls, data + off, chunk);
        if (rc != 0)
            return rc;
        off += chunk;
    }
    return 0;
}

int Session::handleTlsCipher(const uint8_t *data, size_t length, int64_t nowMs, SessionEvents &events) {
    if (!data || length == 0)
        return 0;
    lastTlsRxMs_ = nowMs;

    if (tlsPhase_ == TlsPhase::Connecting) {
        std::vector<uint8_t> outRecords;
        std::string tlsErr;
        if (!server_ || !server_->processInput(data, length, outRecords, &tlsErr))
            return fail(events,
                        -EBADMSG,
                        "TLS handshake failed: " + (tlsErr.empty() ? std::string("protocol error") : tlsErr));
        if (!outRecords.empty()) {
            int rc = sendTlsBytes(outRecords.data(), outRecords.size());
            if (rc != 0)
                return fail(events, rc, "failed to send TLS handshake response");
        }
        if (server_->state() == NTIDTlsPskServer::State::Established) {
            if (!server_->exportSession(tlsSession_))
                return fail(events, -EIO, "failed to export TLS-PSK traffic keys");
            tlsPhase_ = TlsPhase::Connected;
        }
        return 0;
    }

    if (tlsPhase_ == TlsPhase::Connected || tlsPhase_ == TlsPhase::Capturing || tlsPhase_ == TlsPhase::Done) {
        std::string tlsErr;
        if (!tlsSession_.feedCipher(data, length, &tlsErr))
            return fail(events, -EBADMSG, "TLS application record failed: " + tlsErr);
        return 0;
    }

    if (tlsPhase_ == TlsPhase::Error)
        return fail(events, -EIO, "TLS phase is in error state");
    return fail(events, -EPROTO, "unexpected TLS record before 0xD0 init");
}

int Session::feedFrame(const std::vector<uint8_t> &frame, int64_t nowMs, SessionEvents &events) {
    MpFrameView mp {};
    if (!parseMpFrame(frame.data(), frame.size(), mp))
        return fail(events, -EBADMSG, "invalid MP frame");

    if (mp.type == kMpTypeCmd || mp.type == kMpTypeNotice) {
        uint32_t fdtEvents = 0;
        int rc = fdt_.feedRecord(mp.type, mp.payload, mp.payloadLength, sendFn(), fdtEvents);
        if (rc != 0 && rc != -EAGAIN)
            return fail(events, rc, "FDT re-arm command failed");
        if (fdtEvents & kFdtEventDown)
            events.fingerDown = true;
        if (fdtEvents & kFdtEventUp)
            events.fingerUp = true;
        if (mode_ == SessionMode::ActivatingWaitUp && (fdtEvents & kFdtEventUp)) {
            rc = requestCaptureInternal();
            if (rc != 0)
                return fail(events, rc, "dark capture request rejected");
            mode_ = SessionMode::ActivatingDarkCapture;
        }
    } else if (mp.type == kMpTypeTls) {
        int rc = handleTlsCipher(mp.payload, mp.payloadLength, nowMs, events);
        if (rc != 0)
            return rc;
    }
    return 0;
}

int Session::processPlaintext(int64_t nowMs, SessionEvents &events) {
    for (;;) {
        std::vector<uint8_t> plain;
        std::string tlsErr;
        NTIDTlsPskSession::PullResult pr = tlsSession_.pullPlaintext(plain, &tlsErr);
        if (pr == NTIDTlsPskSession::PullResult::NeedMore)
            break;
        if (pr == NTIDTlsPskSession::PullResult::Error)
            return fail(events, -EBADMSG, "TLS plaintext pull failed: " + tlsErr);

        lastPlainMs_ = nowMs;
        if (plainCarry_.size() + plain.size() > kMaxPlainCarry) {
            size_t drop = plainCarry_.size() + plain.size() - kMaxPlainCarry;
            if (drop >= plainCarry_.size()) {
                plainCarry_.clear();
                drop -= plainCarry_.size();
                if (drop < plain.size())
                    plainCarry_.insert(plainCarry_.end(), plain.begin() + static_cast<ptrdiff_t>(drop), plain.end());
            } else {
                plainCarry_.erase(plainCarry_.begin(), plainCarry_.begin() + static_cast<ptrdiff_t>(drop));
                plainCarry_.insert(plainCarry_.end(), plain.begin(), plain.end());
            }
        } else {
            plainCarry_.insert(plainCarry_.end(), plain.begin(), plain.end());
        }
        sink_.scanPlaintext(plainCarry_.data(), plainCarry_.size());
        if (sink_.hasImage()) {
            plainCarry_.clear();
            return 0;
        }
    }
    return 0;
}

int Session::finalizeCapture(int64_t nowMs, SessionEvents &events) {
    PlainImage plain;
    if (!sink_.extract(plain))
        return fail(events, -EIO, "capture finished but no image");

    DecodedImage img;
    std::string decodeErr;
    if (!decodeImage(plain.body.data(), plain.body.size(), ImageDecodeMode::Auto, img, &decodeErr))
        return fail(events, -EBADMSG, "image decode failed: " + decodeErr);

    if (mode_ == SessionMode::ActivatingDarkCapture) {
        dark_.rows = img.rows;
        dark_.cols = img.cols;
        dark_.pixels = std::move(img.pixels);
        (void)nowMs;
        (void)fdt_.setMode(FdtMode::Idle, sendFn(), nowMs);
        mode_ = SessionMode::Idle;
        events.activateComplete = true;
        return 0;
    }

    if (mode_ == SessionMode::Capturing) {
        if (dark_.valid()) {
            std::string fpnErr;
            if (!correctFpn(img, &dark_, &fpnErr))
                return fail(events, -EIO, "FPN correction failed: " + fpnErr);
        }
        pendingImage_ = std::move(img);
        pendingImageReady_ = true;
        mode_ = SessionMode::Idle;
        events.imageReady = true;
        return 0;
    }
    return 0;
}

int Session::step(int64_t nowMs, SessionEvents &events) {
    if (mode_ == SessionMode::Failed)
        return events.errorCode ? events.errorCode : -EIO;

    if (tlsPhase_ == TlsPhase::Connecting) {
        if (nowMs - tlsStartMs_ > static_cast<int64_t>(kHandshakeTimeoutMs))
            return fail(events, -ETIMEDOUT, "TLS-PSK handshake timed out");
        return 0;
    }

    if (mode_ == SessionMode::ActivatingTls &&
        (tlsPhase_ == TlsPhase::Connected || tlsPhase_ == TlsPhase::Capturing || tlsPhase_ == TlsPhase::Done)) {
        int rc = fdt_.setMode(FdtMode::WaitUp, sendFn(), nowMs);
        if (rc != 0)
            return fail(events, rc, "FDT WAIT_UP arm failed");
        mode_ = SessionMode::ActivatingWaitUp;
    }

    if (tlsPhase_ == TlsPhase::Connected && pendingCapture_ && !captureSent_) {
        const uint8_t payload[2] {0x01, 0x00};
        int rc = transport_.sendAsyncCommand(kCmdGetImage, payload, sizeof(payload));
        if (rc != 0)
            return fail(events, rc, "GET_IMAGE (0x20) send failed");
        pendingCapture_ = false;
        captureSent_ = true;
        tlsPhase_ = TlsPhase::Capturing;
        lastPlainMs_ = nowMs;
        lastTlsRxMs_ = nowMs;
        sink_.reset();
        plainCarry_.clear();
    }

    if (tlsPhase_ == TlsPhase::Capturing) {
        int rc = processPlaintext(nowMs, events);
        if (rc != 0)
            return rc;
        if (sink_.hasImage()) {
            tlsPhase_ = TlsPhase::Done;
        } else if (nowMs - lastPlainMs_ > static_cast<int64_t>(kCaptureTimeoutMs) &&
                   nowMs - lastTlsRxMs_ > static_cast<int64_t>(kCaptureTimeoutMs)) {
            return fail(events, -ETIMEDOUT, "encrypted image capture timed out");
        }
    }

    if (mode_ == SessionMode::WaitFingerUp || mode_ == SessionMode::ActivatingWaitUp) {
        int rc = fdt_.poll(nowMs, sendFn());
        if (rc < 0)
            return fail(events, rc, "FDT WAIT_UP retry failed");
    }

    if ((mode_ == SessionMode::ActivatingDarkCapture || mode_ == SessionMode::Capturing) &&
        tlsPhase_ == TlsPhase::Done) {
        int rc = finalizeCapture(nowMs, events);
        if (rc != 0)
            return rc;
    }
    return 0;
}

int Session::pump(int64_t nowMs, SessionEvents &events) {
    for (int i = 0; i < 64; i++) {
        std::vector<uint8_t> frame;
        int rc = transport_.receiveFrame(frame);
        if (rc == 0) {
            rc = feedFrame(frame, nowMs, events);
            if (rc != 0)
                return rc;
            continue;
        }
        if (rc == -EBADMSG || rc == -EMSGSIZE || rc == -ENODATA || rc == -EAGAIN || rc == -ETIMEDOUT)
            break;
        return fail(events, rc, "GXFP5130 transport receive failed");
    }
    return step(nowMs, events);
}

bool Session::takeImage(DecodedImage &out) {
    if (!pendingImageReady_)
        return false;
    out = std::move(pendingImage_);
    pendingImage_.clear();
    pendingImageReady_ = false;
    return true;
}

void Session::shutdown(bool sendCleanup) {
    if (sendCleanup && deviceOpen_) {
        const uint8_t powerState = 0x01U;
        (void)transport_.sendAckCommand(kCmdNotifyPowerState, &powerState, 1U, 1U, 0U);
        const uint8_t sleepReq[2] {0x00, 0x00};
        (void)transport_.sendAckCommand(kCmdSleepCleanup, sleepReq, sizeof(sleepReq), 1U, 0U);
    }

    tlsSession_.reset();
    server_.reset();
    sink_.reset();
    plainCarry_.clear();
    dark_ = ImageDarkFrame {};
    pendingImage_.clear();
    pendingImageReady_ = false;
    fdt_.init();
    secureZero(psk_, sizeof(psk_));
    chipId_ = 0;
    deviceOpen_ = false;
    mode_ = SessionMode::Closed;
    tlsPhase_ = TlsPhase::Init;
    pendingCapture_ = false;
    captureSent_ = false;
    tlsStartMs_ = 0;
    lastPlainMs_ = 0;
    lastTlsRxMs_ = 0;
}

} // namespace gxfp5130
