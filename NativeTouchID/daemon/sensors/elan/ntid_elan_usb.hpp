//
// ntid_elan_usb.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_ELAN_USB_HPP
#define NTID_ELAN_USB_HPP

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <stdint.h>
#include <string>
#include <thread>
#include <vector>

#include "../../matcher/press/ntid_press_session.hpp"
#include "../../transport/ntid_usb_iokit.hpp"
#include "../ntid_sensor.hpp"

class NTIDElanUSBSensor final : public INTIDSensorDriver {
public:
    NTIDElanUSBSensor() = default;
    ~NTIDElanUSBSensor() override;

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

    enum QuirkFlags : uint32_t {
        kQuirkNone = 0U,
        kQuirk0907 = 1U << 0,
        kQuirkNotRotated = 1U << 1,
        kQuirk0C42 = 1U << 2,
        kQuirk0C58 = 1U << 3,
        kQuirkPressPolling = 1U << 4
    };

    static uint32_t quirksForProduct(uint16_t productID);
    static bool findPresentDevice(uint16_t &productOut, NTIDUSBDeviceInfo *infoOut = nullptr);

    void logMsg(const char *fmt, ...) const;
    bool initHardware(std::string *errorOut);
    void shutdownHardware();
    bool sendCmd(const uint8_t cmd[2],
                 uint8_t *resp,
                 size_t respLen,
                 uint32_t timeoutMs,
                 bool *timedOut = nullptr,
                 std::string *errorOut = nullptr);
    bool readRawFrame(std::vector<uint16_t> &out16, std::string *errorOut = nullptr);
    bool frameHasTouch(const std::vector<uint16_t> &frame, uint32_t minCoveragePct) const;
    bool captureBackground(std::string *errorOut = nullptr);
    bool runCalibrationIfSupported(std::string *errorOut = nullptr);
    bool waitForFingerDown(uint64_t opId, bool &recalibrateNeeded, std::string *errorOut = nullptr);
    void waitForFingerLift(uint64_t opId);
    bool captureNormalizedFrame(NTIDGrayFrame &frameOut, bool &weakContactOut, std::string *errorOut = nullptr);
    void sendStopCmd();

    void workerLoop();

    NTIDUSBDevice usb_;
    NTIDSensorInitOptions initOpts_ {};
    NTIDSensorCallbacks callbacks_ {};

    uint16_t productID_ {0};
    uint32_t quirks_ {kQuirkNone};
    uint16_t fwVersion_ {0};
    uint32_t width_ {0};
    uint32_t height_ {0};
    uint16_t calibMean_ {0};
    std::vector<uint16_t> background_;
    std::string serial_;

    NTIDPressSession press_;

    std::atomic<bool> opened_ {false};
    std::atomic<bool> stopWorker_ {false};
    std::atomic<bool> sleepRequested_ {false};
    std::atomic<bool> needsReinit_ {false};
    std::atomic<uint64_t> activeOpId_ {0};
    std::atomic<OpMode> activeMode_ {OpMode::Idle};

    std::mutex opMutex_;
    std::condition_variable opCv_;
    std::vector<NTIDPressGallerySlot> pendingGallery_;
    bool pendingAllowAdaptive_ {true};

    std::thread worker_;
};

#endif
