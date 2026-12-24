//
// ntid_gxfp5a8b.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_GXFP5A8B_HPP
#define NTID_GXFP5A8B_HPP

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "../../matcher/milan/ntid_milan_session.hpp"
#include "../ntid_sensor.hpp"

class NTIDGxfp5a8b final : public INTIDSensorDriver {
public:
    static const NTIDSensorDescriptor &staticDescriptor();
    static std::string describe();

    NTIDGxfp5a8b();
    ~NTIDGxfp5a8b() override;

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
    bool runStandaloneTool(const std::string &tool,
                           const std::string &arg,
                           std::string &outputOut,
                           std::string *errorOut = nullptr) const override;

private:
    enum class CaptureMode : uint32_t { Idle = 0, Enroll = 1, Match = 2, PresenceDetect = 3 };

    struct SessionState;

    void logMsg(const char *fmt, ...) const __attribute__((format(printf, 2, 3)));
    bool armCaptureMode(CaptureMode mode, uint64_t opId, std::string *errorOut);
    bool initHardware(std::string *errorOut);
    void workerLoop();
    void processCapturedFrame(CaptureMode mode, uint64_t capturedOpId, const NTIDRawFrame &frame, bool usable);

    NTIDSensorInitOptions options_ {};
    NTIDSensorCallbacks callbacks_ {};
    NTIDMilanSession milanSession_;

    std::unique_ptr<SessionState> hw_;
    std::vector<uint8_t> configTemplate_;
    uint8_t psk_[32] {};
    bool csHigh_ {true};
    bool autoRepairAttempted_ {false};
    std::string firmwareVersion_;

    mutable std::mutex stateMutex_;
    std::condition_variable stateCv_;
    std::thread worker_;
    std::atomic<bool> open_ {false};
    std::atomic<bool> stopWorker_ {false};
    std::atomic<bool> sleeping_ {false};
    std::atomic<CaptureMode> requestedMode_ {CaptureMode::Idle};
    std::atomic<bool> cancelCurrentWait_ {false};
    std::atomic<uint64_t> activeOpId_ {0};
    bool pendingReinit_ {false};
    std::vector<NTIDMilanGallerySlot> activeGallery_;
    bool allowAdaptiveUpdate_ {true};
};

#endif
