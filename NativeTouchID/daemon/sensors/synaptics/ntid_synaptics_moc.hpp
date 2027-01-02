//
// ntid_synaptics_moc.hpp
// NativeTouchID
//
// Copyright © 2027 NativeTouchID contributors.
//

#ifndef NTID_SYNAPTICS_MOC_HPP
#define NTID_SYNAPTICS_MOC_HPP

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <thread>
#include <vector>

#include "../../transport/ntid_usb_iokit.hpp"
#include "../ntid_sensor.hpp"

class NTIDSynapticsMocSensor final : public INTIDSensorDriver {
public:
    NTIDSynapticsMocSensor() = default;
    ~NTIDSynapticsMocSensor() override;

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

    struct Message {
        uint8_t sequence {0};
        uint8_t id {0};
        std::vector<uint8_t> payload;
        uint16_t result {0};
        bool complete {false};
    };

    static bool findPresentDevice(NTIDUSBDeviceInfo *infoOut = nullptr);
    static std::string makeUserTag(uint32_t uid, const uint8_t uuid[16]);
    static bool parseUserTag(const uint8_t *data, size_t size, uint32_t &uidOut, uint8_t uuidOut[16]);
    static std::vector<uint8_t> encodeTemplateBlob(uint8_t fingerID, const std::string &userTag);
    static bool decodeTemplateBlob(const std::vector<uint8_t> &blob, uint8_t &fingerIDOut, std::string &userTagOut);

    void logMsg(const char *fmt, ...) const;
    bool initHardware(std::string *errorOut);
    void shutdownHardware();
    bool readFirmwareVersion(std::string *errorOut);
    bool sendMessage(uint8_t messageID,
                     const uint8_t *payload,
                     size_t payloadSize,
                     uint8_t &sequenceOut,
                     std::string *errorOut);
    bool sendRawCommand(uint8_t command, std::string *errorOut);
    bool readMessage(Message &messageOut,
                     uint32_t timeoutMs,
                     bool *timedOut = nullptr,
                     std::string *errorOut = nullptr);
    bool readMatchingResponse(uint8_t sequence,
                              uint64_t opId,
                              Message &messageOut,
                              std::string *errorOut);
    bool requestNextResponse(uint8_t sequence, uint64_t opId, Message &messageOut, std::string *errorOut);
    bool waitForAsyncMessage(uint64_t opId, std::string *errorOut, uint32_t timeoutMs = 0U);
    bool sendCancel(std::string *errorOut);

    void runEnroll(uint64_t opId);
    void runMatch(uint64_t opId);
    void runPresence(uint64_t opId);
    void finishOperation(uint64_t opId);
    void workerLoop();

    NTIDUSBDevice usb_;
    NTIDSensorInitOptions options_ {};
    NTIDSensorCallbacks callbacks_ {};

    uint8_t sequence_ {0};
    std::string firmware_;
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
    bool matchIsExtendEnroll_ {false};
    std::mutex usbMutex_;

    std::thread worker_;
};

#endif
