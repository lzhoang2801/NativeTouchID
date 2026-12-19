//
// gxfp5130_session.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GXFP5130_SESSION_HPP
#define GXFP5130_SESSION_HPP

#include <stdint.h>

#include <memory>
#include <string>
#include <vector>

#include "gxfp5130_fdt.hpp"
#include "gxfp5130_image.hpp"
#include "gxfp5130_proto.hpp"
#include "gxfp5130_psk.hpp"
#include "gxfp5130_transport_if.hpp"
#include "../../transport/ntid_tls_psk.hpp"

namespace gxfp5130 {

constexpr uint32_t kHandshakeTimeoutMs = 20000U;
constexpr uint32_t kCaptureTimeoutMs = 20000U;

enum class SessionMode {
    Closed,
    Ready,
    ActivatingTls,
    ActivatingWaitUp,
    ActivatingDarkCapture,
    Idle,
    WaitFingerDown,
    Capturing,
    WaitFingerUp,
    Failed,
};

enum class TlsPhase {
    Init,
    Connecting,
    Connected,
    Capturing,
    Done,
    Error,
};

struct SessionEvents {
    bool fingerDown {false};
    bool fingerUp {false};
    bool activateComplete {false};
    bool imageReady {false};
    bool error {false};
    int errorCode {0};
    std::string errorMessage;
};

// GXFP5130 session/FDT/image flow, mirroring the Linux userspace flow/session.c
// plus tls/tls_service.c state machine. Keeps no global state and never logs
// PSK or plaintext/key material. Device I/O is provided through Transport.
class Session {
public:
    explicit Session(Transport &transport);
    ~Session();

    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    // flush rxq -> chip ID -> (only chip 0x2208) OTP/0x90 config bootstrap ->
    // 0xD0 TLS server init. Starts with tls phase Connecting.
    int open(const uint8_t psk[kPskLen], int64_t nowMs, uint16_t &chipIdOut, std::string *errorOut = nullptr);

    int activate(int64_t nowMs, std::string *errorOut = nullptr);
    int armFingerDown(int64_t nowMs, std::string *errorOut = nullptr);
    int armFingerUp(int64_t nowMs, std::string *errorOut = nullptr);
    // Disarms the local FDT flow without sending any device command. Used
    // when an operation is cancelled between touches; a later arm re-sends
    // the full FDT mode/down sequence.
    void disarmFingerDetection();
    int requestCapture(int64_t nowMs, std::string *errorOut = nullptr);

    // Drains available MP frames from the transport and runs one state step.
    int pump(int64_t nowMs, SessionEvents &events);
    int step(int64_t nowMs, SessionEvents &events);
    int feedFrame(const std::vector<uint8_t> &frame, int64_t nowMs, SessionEvents &events);

    // Local cleanup of TLS/FDT/image state. If sendCleanup is true, performs
    // NOTIFY_POWER_STATE(1) and SET_SLEEP_MODE (0xD2) with ACK expectation,
    // never any reset command. Errors from best-effort cleanup are ignored.
    void shutdown(bool sendCleanup = true);

    bool takeImage(DecodedImage &out);
    bool pendingImageReady() const { return pendingImageReady_; }
    const ImageDarkFrame &darkFrame() const { return dark_; }
    bool hasDarkFrame() const { return dark_.valid(); }

    SessionMode mode() const { return mode_; }
    TlsPhase tlsPhase() const { return tlsPhase_; }
    uint16_t chipId() const { return chipId_; }
    const FdtFlow &fdt() const { return fdt_; }
    const NTIDTlsPskSession &tlsSession() const { return tlsSession_; }

private:
    using SendFn = FdtFlow::SendFn;

    int fail(SessionEvents &events, int rc, const std::string &message);
    int failOpen(int rc, std::string *errorOut, const std::string &message);
    int beginTls(int64_t nowMs, std::string *errorOut);
    int sendTlsBytes(const uint8_t *data, size_t length);
    int handleTlsCipher(const uint8_t *data, size_t length, int64_t nowMs, SessionEvents &events);
    int processPlaintext(int64_t nowMs, SessionEvents &events);
    int requestCaptureInternal();
    int finalizeCapture(int64_t nowMs, SessionEvents &events);
    SendFn sendFn();

    Transport &transport_;
    std::unique_ptr<NTIDTlsPskServer> server_;
    NTIDTlsPskSession tlsSession_;
    FdtFlow fdt_;
    PlainImageSink sink_;
    std::vector<uint8_t> plainCarry_;

    uint8_t psk_[kPskLen] {};
    uint16_t chipId_ {0};
    bool deviceOpen_ {false};
    int16_t fdtRuntimeOffset_ {0};

    SessionMode mode_ {SessionMode::Closed};
    TlsPhase tlsPhase_ {TlsPhase::Init};
    int64_t tlsStartMs_ {0};
    int64_t lastPlainMs_ {0};
    int64_t lastTlsRxMs_ {0};
    bool pendingCapture_ {false};
    bool captureSent_ {false};

    ImageDarkFrame dark_;
    DecodedImage pendingImage_;
    bool pendingImageReady_ {false};
};

} // namespace gxfp5130

#endif
