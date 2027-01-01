//
// ntid_elan70.hpp
// NativeTouchID
//
// ELAN 04f3:0C70 USB fingerprint sensor driver (raw image stream, host-side matching).
//

#ifndef NTID_ELAN70_HPP
#define NTID_ELAN70_HPP

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <stdint.h>
#include <string>
#include <thread>
#include <vector>

#include "../../transport/ntid_usb_iokit.hpp"
#include "../ntid_sensor.hpp"
#include "ntid_elan70_matcher.hpp"

struct NTIDElan70Template {
    uint32_t width {0};
    uint32_t height {0};
    std::vector<std::vector<float>> views;
};

struct NTIDElan70GallerySlot {
    uint32_t uid {0};
    uint8_t uuid[16] {};
    NTIDElan70Template tmpl;
};

class NTIDElan70Sensor final : public INTIDSensorDriver {
public:
    NTIDElan70Sensor() = default;
    ~NTIDElan70Sensor() override;

    static const NTIDSensorDescriptor &staticDescriptor();
    const NTIDSensorDescriptor &descriptor() const override;

    bool probe(std::string *detailOut = nullptr) const override;
    bool open(const NTIDSensorInitOptions &options,
              const NTIDSensorCallbacks &callbacks,
              std::string *errorOut = nullptr) override;
    void close() override;
    bool isOpen() const override;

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

    bool probeHardwareSummary(std::string &summaryOut, std::string *errorOut = nullptr) const override;
    bool runStandaloneTool(const std::string &tool,
                           const std::string &arg,
                           std::string &outputOut,
                           std::string *errorOut = nullptr) const override;

private:
    enum class OpMode : uint32_t { Idle = 0, Enroll = 1, Match = 2, Presence = 3 };
    enum class PollResult : uint32_t { Absent = 0, Present = 1, Error = 2 };

    static bool findPresentDevice(uint16_t &productOut, NTIDUSBDeviceInfo *infoOut = nullptr);
    static bool serializeBlob(const NTIDElan70Template &tmpl, std::vector<uint8_t> &blobOut);
    static bool deserializeBlob(const uint8_t *data, size_t len, NTIDElan70Template &tmplOut);

    void logMsg(const char *fmt, ...) const;
    bool initHardware(std::string *errorOut);
    void shutdownHardware();
    bool sessionBegin(std::string *errorOut);
    bool sessionRecover();
    bool sessionBeginWithRetry(std::string *errorOut);
    PollResult pollFingerOnce(std::string *errorOut);
    bool waitForFinger(uint64_t opId, std::string *errorOut);
    void waitForFingerLift(uint64_t opId);
    bool grabFrame(std::vector<uint8_t> &rawOut, std::string *errorOut);
    bool captureBurst(std::vector<uint8_t> &rawBestOut, double &ridgeOut, std::string *errorOut);
    void sendAbort();
    void processActiveOp(uint64_t opId, OpMode mode);

    void workerLoop();

    NTIDUSBDevice usb_;
    NTIDSensorInitOptions initOpts_ {};
    NTIDSensorCallbacks callbacks_ {};
    std::string serial_;

    NTIDElan70Template pendingEnroll_;
    uint64_t enrollOpId_ {0};
    std::vector<NTIDElan70GallerySlot> pendingGallery_;
    bool pendingExtendEnroll_ {false};
    bool pendingAllowAdaptive_ {true};

    std::vector<uint8_t> prevFrame_;
    bool havePrevFrame_ {false};

    std::atomic<bool> opened_ {false};
    std::atomic<bool> stopWorker_ {false};
    std::atomic<bool> sleepRequested_ {false};
    std::atomic<bool> needsReinit_ {false};
    std::atomic<uint64_t> activeOpId_ {0};
    std::atomic<OpMode> activeMode_ {OpMode::Idle};

    std::mutex opMutex_;
    std::condition_variable opCv_;

    std::thread worker_;
};

#endif
