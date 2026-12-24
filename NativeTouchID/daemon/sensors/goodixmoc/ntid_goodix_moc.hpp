//
// ntid_goodix_moc.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_GOODIX_MOC_HPP
#define NTID_GOODIX_MOC_HPP

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <stdint.h>
#include <string>
#include <thread>
#include <vector>

#include "../../transport/ntid_usb_iokit.hpp"
#include "../ntid_sensor.hpp"

class NTIDGoodixMocSensor final : public INTIDSensorDriver {
public:
    NTIDGoodixMocSensor() = default;
    ~NTIDGoodixMocSensor() override;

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

    static uint8_t calcCRC8(const uint8_t *data, size_t len);
    static uint32_t calcCRC32(const uint8_t *data, size_t len);
    static bool buildPacket(uint8_t cmd0,
                            uint8_t cmd1,
                            uint8_t seq,
                            const uint8_t *payload,
                            size_t payloadLen,
                            std::vector<uint8_t> &packetOut);
    static bool parsePacket(
        const uint8_t *buf, size_t len, uint8_t &cmd0Out, uint8_t &cmd1Out, std::vector<uint8_t> &bodyOut);
    static std::string formatUserTag(uint32_t uid, const uint8_t uuid[16]);
    static bool parseUserTag(const uint8_t *buf, size_t len, uint32_t &uidOut, uint8_t uuidOut[16]);
    static std::vector<uint8_t> encodeFingerID(const uint8_t tid[32], const std::string &userTag);

private:
    enum class OpMode : uint32_t { Idle = 0, Enroll = 1, Match = 2, Presence = 3 };

    struct TemplateEntry {
        uint8_t type {0};
        uint8_t fingerIndex {0};
        uint8_t accountID[32] {};
        uint8_t tid[32] {};
        std::vector<uint8_t> payload;
    };

    static bool findPresentDevice(uint16_t &productOut, NTIDUSBDeviceInfo *infoOut = nullptr);
    static uint32_t enrollStagesForProduct(uint16_t productID);
    static void initSensorConfig(uint8_t cfgOut[128], uint32_t enrollStages);
    static bool parseTemplateEntry(const uint8_t *buf, size_t len, TemplateEntry &out);

    void logMsg(const char *fmt, ...) const;
    bool initHardware(std::string *errorOut);
    void shutdownHardware();
    bool readPacket(uint32_t timeoutMs,
                    uint8_t &cmd0Out,
                    uint8_t &cmd1Out,
                    std::vector<uint8_t> &bodyOut,
                    bool *timedOut = nullptr,
                    std::string *errorOut = nullptr);
    bool sendCommand(uint8_t cmd0,
                     uint8_t cmd1,
                     const uint8_t *payload,
                     size_t payloadLen,
                     std::vector<uint8_t> &respBodyOut,
                     bool waitCancelable,
                     uint64_t opId,
                     std::string *errorOut = nullptr);
    bool setPowerButtonShield(bool enable);
    bool waitForFingerUp(uint64_t opId);
    bool queryFingerList(std::vector<TemplateEntry> &listOut, std::string *errorOut = nullptr);
    bool deleteEncodedTemplate(const std::vector<uint8_t> &encodedFid, std::string *errorOut = nullptr);

    void runEnroll(uint64_t opId);
    void runMatch(uint64_t opId);
    void workerLoop();

    NTIDUSBDevice usb_;
    std::mutex usbMutex_;
    NTIDSensorInitOptions initOpts_ {};
    NTIDSensorCallbacks callbacks_ {};

    uint16_t productID_ {0};
    uint8_t seq_ {0};
    uint8_t sensorCfg_[128] {};
    uint32_t maxEnrollStages_ {8};
    uint8_t maxStoredPrints_ {20};
    uint8_t enrolledCount_ {0};
    bool powerShieldOn_ {false};
    std::string fwVersion_;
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
