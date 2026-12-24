//
// ntid_sensor_goodix533c.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_SENSOR_GOODIX533C_HPP
#define NTID_SENSOR_GOODIX533C_HPP

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "../../matcher/milan/ntid_milan_session.hpp"
#include "../../transport/ntid_tls_psk.hpp"
#include "../../transport/ntid_usb_iokit.hpp"
#include "../ntid_sensor.hpp"
#include "goodix533c_proto.hpp"

class NTIDGoodix533cSensor final : public INTIDSensorDriver {
public:
    static const NTIDSensorDescriptor &staticDescriptor();

    NTIDGoodix533cSensor() = default;
    ~NTIDGoodix533cSensor() override;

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
    static bool extractWindowsDpapiPsk(const std::string &outputPath,
                                       std::string &deviceHashHexOut,
                                       std::string *errorOut = nullptr);
    void logMsg(const char *fmt, ...) const __attribute__((format(printf, 2, 3)));
    bool loadConfiguredPsk(std::string *errorOut);

    bool readNextPack(goodix533c::OuterPack &packOut, uint32_t timeoutMs, bool *timedOut, std::string *errorOut);
    bool sendCommand(uint8_t cmd,
                     const uint8_t *payload,
                     size_t payloadLen,
                     bool useChecksum,
                     bool expectReply,
                     goodix533c::McuMessage *replyOut,
                     uint32_t timeoutMs,
                     std::string *errorOut);

    bool sendWakeNop();
    bool setEcPowerButtonIsolation(bool enabled);
    bool queryFirmwareVersion(std::string &fwOut, std::string *errorOut);
    bool readPresetSlot(uint32_t slot, uint32_t offset, uint8_t *dst, uint32_t length, std::string *errorOut);
    bool verifyStoredPskHash(std::string *errorOut);
    bool resetAndVerifyChip(std::string *errorOut);
    bool readAndParseOtp(std::string *errorOut);
    bool establishTlsSession(std::string *errorOut);
    bool uploadConfigAndCalibrate(std::string *errorOut);
    bool captureRaw12Frame(
        bool txEnable, bool isFinger, uint16_t dac, std::vector<uint16_t> &pixelsOut, std::string *errorOut);
    bool armFdtMode(uint8_t cmd, uint8_t opCode, const uint8_t base[goodix533c::kFdtBaseLen], std::string *errorOut);
    bool sendManualFdt(uint8_t opCode, goodix533c::McuMessage &replyOut, std::string *errorOut);
    bool openTransportAndQueryInfo(std::string &fwOut, uint8_t pskHashOut[32], std::string *errorOut);
    bool recoverSensorState(bool recheckPsk, std::string *errorOut);
    bool runFullHardwareInit(std::string *errorOut);

    enum class CaptureMode : uint32_t { Idle = 0, Enroll = 1, Match = 2, PresenceDetect = 3 };

    bool armCaptureMode(CaptureMode mode, uint64_t opId, std::string *errorOut);
    void workerLoop();
    bool runArmedCycle();
    void waitForFingerLift(const std::chrono::steady_clock::time_point &downTime);
    void processCapturedFrame(CaptureMode mode, uint64_t capturedOpId, const NTIDRawFrame &frame);

    NTIDSensorInitOptions options_ {};
    NTIDSensorCallbacks callbacks_ {};

    NTIDUSBDevice usb_;
    uint16_t usbVendorID_ {goodix533c::kVendorID};
    uint16_t usbProductID_ {goodix533c::kProductID};
    goodix533c::PackStream packStream_;
    NTIDTlsPskSession tls_;
    NTIDMilanSession milanSession_;

    uint8_t psk_[32] {};
    uint8_t devicePskHash_[32] {};
    std::string pskSource_ {"factory-zero"};
    std::string firmwareVersion_;
    uint32_t chipID_ {0};
    goodix533c::CalibrationParams calib_ {};
    goodix533c::DynamicDacState dynamicDac_ {};
    std::vector<uint16_t> backgroundFrame_;
    uint64_t backgroundGeneration_ {0};
    std::atomic<uint16_t> activeDacH_ {0x97U};
    bool configLostFlag_ {false};
    bool ecIsolated_ {false};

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
    std::vector<NTIDMilanGallerySlot> activeGallery_;
    bool allowAdaptiveUpdate_ {true};

#ifdef DEBUG
    NTIDRawFrame lastFrame_ {};
#endif
};

#endif
