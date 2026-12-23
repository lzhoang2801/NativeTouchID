//
// ntid_sensor_controlvault3.hpp
// NativeTouchID
//
// Native Match-on-Chip driver for Broadcom ControlVault 3 / 3+ USB fingerprint
// sensors (0A5C:5840-5845, 5864-5867 on Dell Latitude / Precision / XPS).
//
// Uses pure IOKit USB + self-contained NIST P-256 ECDH + CommonCrypto
// (AES-128-CBC / HMAC-SHA256 / SHA-1) with zero external library dependencies.
//
// Protocol heritage: Broadcom ControlVault 3 ECDH P-256 secure channel and
// host-timestamp interrupt sync (0x05 -> 0x0D), adapted from MIT-licensed
// controlvault3-fingerprint / Hackintosh-Windows-Hello-Support (cvfp_tool.c).
//

#ifndef NTID_SENSOR_CONTROLVAULT3_HPP
#define NTID_SENSOR_CONTROLVAULT3_HPP

#include <array>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <stdint.h>
#include <string>
#include <thread>
#include <vector>

#include "../../transport/ntid_usb_iokit.hpp"
#include "../ntid_sensor.hpp"

class NTIDControlVault3Sensor final : public INTIDSensorDriver {
public:
    static const NTIDSensorDescriptor &staticDescriptor();

    NTIDControlVault3Sensor() = default;
    ~NTIDControlVault3Sensor() override;

    const NTIDSensorDescriptor &descriptor() const override { return staticDescriptor(); }

    bool probe(std::string *detailOut = nullptr) const override;
    bool open(const NTIDSensorInitOptions &options,
              const NTIDSensorCallbacks &callbacks,
              std::string *errorOut = nullptr) override;
    void close() override;
    bool isOpen() const override { return open_.load(); }

    std::string serialNumber() const override;
    std::string statusSummary() const override;

    bool startEnroll(uint64_t opId,
                     uint32_t uid,
                     const uint8_t identityUUID[16],
                     std::string *errorOut = nullptr) override;
    bool continueEnroll(uint64_t opId, std::string *errorOut = nullptr) override;
    bool startMatch(uint64_t opId,
                    const std::vector<NTIDIdentityBlob> &gallery,
                    bool extendEnroll,
                    bool allowAdaptiveUpdate,
                    std::string *errorOut = nullptr) override;
    bool startPresenceDetect(uint64_t opId, std::string *errorOut = nullptr) override;
    void cancelOperation(uint64_t opId) override;

    void prepareForSleep() override;
    void handleWake() override;

    bool handleControlCommand(const std::string &cmd, const std::string &arg, std::string &replyOut) override;
    bool probeHardwareSummary(std::string &summaryOut, std::string *errorOut = nullptr) const override;

private:
    static constexpr uint16_t kVendorBroadcom = 0x0A5CU;
    static constexpr uint8_t kUSBInterface = 0U;
    static constexpr uint8_t kEndpointOut = 0x01U;
    static constexpr uint8_t kEndpointIn = 0x81U;
    static constexpr uint8_t kEndpointInt = 0x85U;
    static constexpr size_t kMaxFrameBytes = 8192U;
    static constexpr size_t kTemplateIdLen = 20U;
    static constexpr uint32_t kEnrollTargetSamples = 12U;

    enum class CaptureMode : uint32_t { Idle = 0, Enroll = 1, Match = 2, PresenceDetect = 3 };

    struct MatchGalleryEntry {
        uint32_t uid {0};
        uint8_t uuid[16] {};
        uint32_t handle {0};
        std::array<uint8_t, kTemplateIdLen> templateId {};
        bool hasTemplateId {false};
    };

    static std::vector<uint8_t> encodeTemplateBlob(uint32_t handle, const uint8_t templateId[kTemplateIdLen]);
    static bool decodeTemplateBlob(const std::vector<uint8_t> &blob,
                                   uint32_t &handleOut,
                                   uint8_t templateIdOut[kTemplateIdLen],
                                   bool &hasTemplateIdOut);

    void logMsg(const char *fmt, ...) const __attribute__((format(printf, 2, 3)));

    bool generateHostKey(std::string *errorOut);
    void freeHostKey();
    bool computeECDH(const uint8_t devPub64[64], uint8_t secretOut[32], std::string *errorOut) const;
    bool aesCbc(bool encrypt,
                const uint8_t iv[16],
                const uint8_t *in,
                size_t inLen,
                uint8_t *out,
                size_t outCap,
                size_t &outLen) const;

    int buildWrappedFrame(uint8_t *out,
                          size_t outCap,
                          uint16_t cmd,
                          uint8_t attr,
                          uint32_t handle,
                          const uint8_t *tlv,
                          size_t tlvLen,
                          uint32_t macSeq) const;
    int unwrapResponse(uint8_t *pt, size_t ptCap, size_t *outDlen = nullptr) const;

    int handleInterruptPacket(const uint8_t *ib, size_t ilen);
    bool readInterruptSkipHostEvents(uint8_t *ib, size_t ibCap, size_t &outLen, uint32_t timeoutMs, bool *timedOut = nullptr);
    void drainInterrupts();
    int xfer(const uint8_t *frame, size_t len, uint32_t intrTimeoutMs);
    void quickSend(const uint8_t *frame, size_t len);
    void disarmCapture();
    void teardownSession();

    bool openAndHandshake(uint16_t vendorID, uint16_t productID, std::string *errorOut);
    int armCapture(uint32_t mode, uint8_t *outHash20);
    int waitFingerEvent(uint32_t timeoutMs, uint64_t expectedOpId);
    int runVerifyCmd(const std::vector<uint32_t> &handles, const uint8_t *tid20, uint32_t &matchedHandleOut);

    void workerLoop();
    void runEnrollOp(uint64_t opId);
    void runMatchOp(uint64_t opId);
    void runPresenceOp(uint64_t opId);
    bool recoverAfterWake();

    NTIDSensorInitOptions options_ {};
    NTIDSensorCallbacks callbacks_ {};

    NTIDUSBDevice usb_;
    uint16_t usbVendorID_ {kVendorBroadcom};
    uint16_t usbProductID_ {0x5843U};

    uint8_t hostPriv_[32] {};
    uint8_t hostPub_[64] {};
    uint8_t master_[20] {};
    uint8_t sessionKey_[16] {};
    uint32_t sessionHandle_ {0};
    uint32_t wrapSeq_ {0};
    bool armed_ {false};
    uint8_t rxBuf_[kMaxFrameBytes] {};
    size_t rxLen_ {0};

    mutable std::mutex stateMutex_;
    std::condition_variable stateCv_;
    std::thread worker_;
    std::atomic<bool> open_ {false};
    std::atomic<bool> stopWorker_ {false};
    std::atomic<bool> sleeping_ {false};
    std::atomic<CaptureMode> requestedMode_ {CaptureMode::Idle};
    std::atomic<bool> cancelCurrentWait_ {false};
    std::atomic<uint64_t> activeOpId_ {0};
    bool pendingWakeReinit_ {false};

    std::vector<MatchGalleryEntry> activeGallery_;
};

#endif
