//
// ntid_sensor_gxfp5130.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_SENSOR_GXFP5130_HPP
#define NTID_SENSOR_GXFP5130_HPP

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "../../core/ntid_gxfp_client.hpp"
#include "../../matcher/gxfp5130/gxfp5130_matcher.hpp"
#include "../ntid_sensor.hpp"

namespace gxfp5130 {
class Session;
}

class NTIDGxfpTransport;

class NTIDGxfp5130Sensor final : public INTIDSensorDriver {
public:
    static const NTIDSensorDescriptor &staticDescriptor();

    NTIDGxfp5130Sensor();
    ~NTIDGxfp5130Sensor() override;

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
    void setDriverOptions(const NTIDSensorInitOptions &options) override { options_ = options; }

    bool probeHardwareSummary(std::string &summaryOut, std::string *errorOut = nullptr) const override;
    bool runStandaloneTool(const std::string &tool,
                           const std::string &arg,
                           std::string &outputOut,
                           std::string *errorOut = nullptr) const override;

private:
    struct CaptureRequest {
        std::string path;
        bool done {false};
        bool ok {false};
        bool cancelled {false};
        std::string message;
    };

    enum class CaptureMode {
        Idle = 0,
        Enroll,
        Match,
        PresenceDetect,
    };

    struct GallerySlot {
        uint32_t uid {0};
        uint8_t uuid[16] {};
        gxfp5130::SigfmTemplateData tmpl;
    };

    void workerLoop();
    void finishCaptureRequest(const std::shared_ptr<CaptureRequest> &request, bool ok, const std::string &message);
    void clearActiveRequest(const std::shared_ptr<CaptureRequest> &request);
    void stopWorkerLocked();
    void logMsg(const char *fmt, ...) const __attribute__((format(printf, 2, 3)));
    bool captureWithFreshSession(const std::string &outputPath,
                                 const std::string &pskPath,
                                 std::string &outputOut,
                                 std::string *errorOut) const;
    bool armCaptureMode(CaptureMode mode,
                        uint64_t opId,
                        const std::vector<GallerySlot> *gallery,
                        bool allowAdaptiveUpdate,
                        std::string *errorOut);
    void processOperationImage(CaptureMode mode, uint64_t opId, const gxfp5130::DecodedImage &image);
    void resetOperationStateLocked();

    NTIDSensorInitOptions options_ {};
    NTIDSensorCallbacks callbacks_ {};
    std::unique_ptr<NTIDGxfpClient> client_;
    std::unique_ptr<NTIDGxfpTransport> transport_;
    std::unique_ptr<gxfp5130::Session> session_;
    NTIDGxfpInfoOut info_ {};
    bool haveInfo_ {false};
    bool pskLoaded_ {false};
    std::string pskSource_;
    std::string pskPath_;
    uint16_t chipId_ {0};
    std::atomic<bool> open_ {false};

    std::mutex lifecycleMutex_;
    mutable std::mutex stateMutex_;
    std::condition_variable stateCv_;
    std::thread worker_;
    std::atomic<bool> stopWorker_ {false};
    bool sleeping_ {false};
    bool activated_ {false};
    bool sessionFailed_ {false};
    int sessionMode_ {0};
    int tlsPhase_ {0};
    std::string lastError_;
    std::shared_ptr<CaptureRequest> pendingRequest_;
    std::shared_ptr<CaptureRequest> activeRequest_;

    gxfp5130::SigfmMatcher matcher_;
    uint64_t activeOpId_ {0};
    CaptureMode requestedMode_ {CaptureMode::Idle};
    std::vector<GallerySlot> activeGallery_;
    bool allowAdaptiveUpdate_ {false};

    // Worker-thread-only operation state (reset when opId changes/completes).
    uint64_t workerEnrollOpId_ {0};
    gxfp5130::SigfmTemplateData pendingEnrollTemplate_;
    uint64_t workerMatchOpId_ {0};
    std::vector<GallerySlot> workerGallery_;
    bool workerAllowAdaptiveUpdate_ {false};
};

#endif
