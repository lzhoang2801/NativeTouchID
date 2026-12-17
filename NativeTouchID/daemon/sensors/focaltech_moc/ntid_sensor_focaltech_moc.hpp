//
// ntid_sensor_focaltech_moc.hpp
// NativeTouchID
//
// Match-on-Chip driver for FocalTech FT9349 / FT9xxx USB fingerprint sensors
// (protocol compatible with upstream libfprint focaltech_moc).
//

#ifndef NTID_SENSOR_FOCALTECH_MOC_HPP
#define NTID_SENSOR_FOCALTECH_MOC_HPP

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

class NTIDFocaltechMocSensor final : public INTIDSensorDriver {
public:
    static const NTIDSensorDescriptor &staticDescriptor();

    NTIDFocaltechMocSensor() = default;
    ~NTIDFocaltechMocSensor() override;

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

    void onIdentityRemoved(uint32_t uid, const uint8_t uuid[16], const std::vector<uint8_t> &templateBlob) override;
    void onAllIdentitiesCleared() override;

    void prepareForSleep() override;
    void handleWake() override;

    bool handleControlCommand(const std::string &cmd, const std::string &arg, std::string &replyOut) override;
    bool probeHardwareSummary(std::string &summaryOut, std::string *errorOut = nullptr) const override;

private:
    static constexpr size_t kHwUidLen = 32U;
    static constexpr size_t kMaxChipSlots = 10U;
    static constexpr uint8_t kUSBInterface = 0U;
    static constexpr uint8_t kEndpointOut = 0x02U;
    static constexpr uint8_t kEndpointIn = 0x81U;

    enum class CaptureMode : uint32_t { Idle = 0, Enroll = 1, Match = 2, PresenceDetect = 3 };

    struct MatchGallerySlot {
        uint32_t uid {0};
        uint8_t uuid[16] {};
        std::array<uint8_t, kHwUidLen> hwUid {};
    };

    static std::vector<uint8_t> encodeTemplateBlob(const uint8_t hwUid[kHwUidLen]);
    static bool decodeTemplateBlob(const std::vector<uint8_t> &blob, uint8_t hwUidOut[kHwUidLen]);
    static NTIDCaptureFeedback mapCaptureError(uint8_t errCode);

    void logMsg(const char *fmt, ...) const __attribute__((format(printf, 2, 3)));

    bool openTransportAndInit(uint16_t vendorID, uint16_t productID, std::string *errorOut);
    bool sendCommand(uint8_t cmd,
                     const uint8_t *payload,
                     uint16_t payloadLen,
                     uint8_t &respCodeOut,
                     std::vector<uint8_t> &respPayloadOut,
                     uint32_t timeoutMs,
                     std::string *errorOut);

    bool cmdGetEnrollTimes(uint32_t &stagesOut, std::string *errorOut);
    bool cmdReleaseFinger(std::string *errorOut = nullptr);
    bool cmdPollFinger(bool &fingerDownOut, std::string *errorOut);
    bool cmdCapture(uint8_t &captureErrOut, uint8_t &remainOut, std::string *errorOut);
    bool cmdStartEnroll(uint8_t hwUidOut[kHwUidLen], bool &storageFullOut, std::string *errorOut);
    bool cmdCommitEnroll(const uint8_t hwUid[kHwUidLen], std::string *errorOut);
    bool cmdIdentify(bool &matchedOut, uint8_t hwUidOut[kHwUidLen], std::string *errorOut);
    bool cmdDeleteUid(const uint8_t hwUid[kHwUidLen], std::string *errorOut);
    bool cmdGetEnrolledList(uint32_t &usedSlotsOut, std::vector<std::array<uint8_t, kHwUidLen>> *uidsOut, std::string *errorOut);

    void queueDeleteUid(const std::array<uint8_t, kHwUidLen> &hwUid);
    void processPendingDeletes();
    void waitForFingerLift(uint64_t expectedOpId);
    void workerLoop();
    void runEnrollStep(uint64_t opId);
    void runMatchStep(uint64_t opId);
    void runPresenceStep(uint64_t opId);
    bool recoverAfterWake();

    NTIDSensorInitOptions options_ {};
    NTIDSensorCallbacks callbacks_ {};

    NTIDUSBDevice usb_;
    uint16_t usbVendorID_ {0x2808U};
    uint16_t usbProductID_ {0xA959U};
    uint32_t enrollStages_ {12U};
    std::atomic<uint32_t> chipUsedSlots_ {0};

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

    std::vector<MatchGallerySlot> activeGallery_;
    std::vector<std::array<uint8_t, kHwUidLen>> knownMacUids_;
    std::vector<std::array<uint8_t, kHwUidLen>> chipSlots_;
    std::vector<std::array<uint8_t, kHwUidLen>> pendingDeletes_;
    std::atomic<uint64_t> deleteDoneGen_ {0};

    // Worker-only state
    uint64_t workerEnrollOpId_ {0};
    bool enrollActiveOnChip_ {false};
    uint32_t pendingEnrollCompleted_ {0};
    std::array<uint8_t, kHwUidLen> pendingEnrollHwUid_ {};
    uint64_t workerMatchOpId_ {0};
    bool matchChipResetDone_ {false};
};

#endif
