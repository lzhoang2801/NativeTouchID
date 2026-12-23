//
// ntid_sensor_libfprint.hpp
// NativeTouchID
//
// Optional runtime-loaded libfprint-2 backend (via dlopen, zero compile-time
// GLib/libfprint dependency). Registered after native drivers so native drivers
// always take priority while enabling ~260+ USB fingerprint sensors when
// libfprint-2.2.dylib is present on the host.
//

#ifndef NTID_SENSOR_LIBFPRINT_HPP
#define NTID_SENSOR_LIBFPRINT_HPP

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <stdint.h>
#include <string>
#include <thread>
#include <vector>

#include "../ntid_sensor.hpp"

class NTIDLibfprintSensor final : public INTIDSensorDriver {
public:
    static const NTIDSensorDescriptor &staticDescriptor();

    NTIDLibfprintSensor() = default;
    ~NTIDLibfprintSensor() override;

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
    enum class CaptureMode : uint32_t { Idle = 0, Enroll = 1, Match = 2, PresenceDetect = 3 };

    struct MatchGalleryEntry {
        uint32_t uid {0};
        uint8_t uuid[16] {};
        std::vector<uint8_t> serializedPrint;
    };

    static std::vector<uint8_t> encodeTemplateBlob(const std::string &driver,
                                                   const std::string &deviceId,
                                                   const uint8_t *rawData,
                                                   size_t rawLen);
    static bool decodeTemplateBlob(const std::vector<uint8_t> &blob,
                                   std::string &driverOut,
                                   std::string &deviceIdOut,
                                   std::vector<uint8_t> &rawOut);

    void logMsg(const char *fmt, ...) const __attribute__((format(printf, 2, 3)));
    void cancelActiveCancellable();
    void setActiveCancellable(void *cancellable);
    void processPendingDeletes();
    bool openDeviceInternal(std::string *errorOut);
    void closeDeviceInternal();
    void workerLoop();
    void runEnrollOp(uint64_t opId, uint32_t uid, const uint8_t uuid[16]);
    void runMatchOp(uint64_t opId);
    void runPresenceOp(uint64_t opId);

    NTIDSensorInitOptions options_ {};
    NTIDSensorCallbacks callbacks_ {};

    void *fpContext_ {nullptr};
    void *fpDevice_ {nullptr};
    std::string fpDriverName_;
    std::string fpDeviceId_;
    std::string fpDeviceName_;
    uint32_t enrollStages_ {8U};
    bool hasIdentify_ {false};
    bool hasStorage_ {false};
    bool hasStorageDelete_ {false};
    bool hasStorageList_ {false};
    bool isSwipe_ {false};

    mutable std::mutex stateMutex_;
    std::condition_variable stateCv_;
    std::mutex cancelMutex_;
    void *activeCancellable_ {nullptr};

    std::thread worker_;
    std::atomic<bool> open_ {false};
    std::atomic<bool> stopWorker_ {false};
    std::atomic<bool> sleeping_ {false};
    std::atomic<CaptureMode> requestedMode_ {CaptureMode::Idle};
    std::atomic<uint64_t> activeOpId_ {0};
    bool pendingWakeReopen_ {false};

    uint32_t enrollUid_ {0};
    uint8_t enrollUuid_[16] {};
    std::vector<MatchGalleryEntry> activeGallery_;
    std::vector<std::vector<uint8_t>> pendingDeletes_;
};

#endif
