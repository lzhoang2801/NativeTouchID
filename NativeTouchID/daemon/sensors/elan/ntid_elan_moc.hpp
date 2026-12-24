//
// ntid_elan_moc.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_ELAN_MOC_HPP
#define NTID_ELAN_MOC_HPP

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <stdint.h>
#include <string>
#include <thread>
#include <vector>

#include "../../transport/ntid_usb_iokit.hpp"
#include "../ntid_sensor.hpp"

class NTIDElanMocSensor final : public INTIDSensorDriver {
public:
    NTIDElanMocSensor() = default;
    ~NTIDElanMocSensor() override;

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

    void onIdentityRemoved(uint32_t uid, const uint8_t uuid[16], const std::vector<uint8_t> &templateBlob) override;
    void onAllIdentitiesCleared() override;

    void prepareForSleep() override;
    void handleWake() override;

    bool probeHardwareSummary(std::string &summaryOut, std::string *errorOut = nullptr) const override;
    bool runStandaloneTool(const std::string &tool,
                           const std::string &arg,
                           std::string &outputOut,
                           std::string *errorOut = nullptr) const override;

private:
    enum class OpMode : uint32_t { Idle = 0, Enroll = 1, Match = 2, Presence = 3 };

    static bool findPresentDevice(uint16_t &productOut, NTIDUSBDeviceInfo *infoOut = nullptr);
    static uint32_t enrollStagesForProduct(uint16_t productID);
    static std::vector<uint8_t> makeUserRecord(uint32_t uid, const uint8_t uuid[16]);
    static bool parseUserRecord(const uint8_t *buf, size_t len, uint32_t &uidOut, uint8_t uuidOut[16]);

    void logMsg(const char *fmt, ...) const;
    bool initHardware(std::string *errorOut);
    void shutdownHardware();
    bool xferCmd(const uint8_t *cmd,
                 size_t cmdLen,
                 uint8_t *resp,
                 size_t respLen,
                 bool useMocPipe,
                 uint32_t timeoutMs,
                 bool *timedOut = nullptr,
                 std::string *errorOut = nullptr);
    void sendAbortCmd();
    bool getEnrolledCount(uint8_t &countOut);
    bool setMocMode();
    bool readSlotUserRecord(uint8_t slotIndex, std::vector<uint8_t> &recordOut);
    bool deleteUserRecord(const std::vector<uint8_t> &record);

    void runEnroll(uint64_t opId);
    void runMatch(uint64_t opId);
    void workerLoop();

    NTIDUSBDevice usb_;
    std::mutex usbMutex_;
    NTIDSensorInitOptions initOpts_ {};
    NTIDSensorCallbacks callbacks_ {};

    uint16_t productID_ {0};
    uint16_t fwVersion_ {0};
    uint8_t xTrace_ {0};
    uint8_t yTrace_ {0};
    uint8_t enrolledCount_ {0};
    uint32_t maxEnrollStages_ {9};
    std::string serial_;

    std::atomic<bool> opened_ {false};
    std::atomic<bool> stopWorker_ {false};
    std::atomic<bool> sleepRequested_ {false};
    std::atomic<bool> needsReinit_ {false};
    std::atomic<uint64_t> activeOpId_ {0};
    std::atomic<OpMode> activeMode_ {OpMode::Idle};

    std::mutex opMutex_;
    std::condition_variable opCv_;
    uint32_t enrollUID_ {0};
    uint8_t enrollUUID_[16] {};
    std::vector<NTIDIdentityBlob> matchGallery_;

    std::thread worker_;
};

#endif
