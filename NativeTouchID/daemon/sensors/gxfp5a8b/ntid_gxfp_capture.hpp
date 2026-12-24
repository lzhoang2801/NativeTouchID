//
// ntid_gxfp_capture.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_GXFP_CAPTURE_HPP
#define NTID_GXFP_CAPTURE_HPP

#include <atomic>
#include <functional>

#include "ntid_gxfp_protocol.hpp"
#include "../../matcher/milan/ntid_milan_matcher.hpp"
#include "../../transport/ntid_tls_psk.hpp"

namespace Goodix5A8B {

class Mailbox {
public:
    virtual ~Mailbox() = default;
    virtual bool send(const NTIDSPIRequest &request, std::string &error) = 0;
    virtual bool read(uint8_t *buffer, size_t size, std::string &error) = 0;
    virtual bool reset(std::string &error) = 0;
    virtual bool readVersion(std::string &version, std::string &error) = 0;
};

class Capture {
public:
    Capture(Mailbox &bus, std::string &error) : bus(bus), error(error) {}
    bool status(std::string &output);
    bool checkPskZero(bool &matched);
    bool pair(const uint8_t *firmwareImage, size_t firmwareLen);
    bool verifyPairing(const uint8_t psk[32]);
    bool start(uint8_t config[configSize], const uint8_t psk[32]);
    bool sampleCancellable(NTIDRawFrame &frame,
                           bool &cancelled,
                           const std::atomic<bool> &cancel,
                           const std::function<void()> &onDown,
                           const std::function<void(const NTIDRawFrame &, bool)> &onCaptured,
                           const std::function<void()> &onUp,
                           bool captureImage);

private:
    bool send(Command cmd, const uint8_t *data, size_t size);
    bool command(Command cmd,
                 const uint8_t *data,
                 size_t size,
                 std::vector<uint8_t> &reply,
                 unsigned timeoutMs = 0,
                 const std::atomic<bool> *cancel = nullptr,
                 bool *cancelled = nullptr);
    bool readCalibration();
    bool negotiate(const uint8_t psk[32]);
    bool image(std::vector<uint16_t> &pixels);
    bool background(NTIDRawFrame &frame);
    bool waitFinger(Command cmd, const std::atomic<bool> *cancel = nullptr, bool *cancelled = nullptr);
    bool fail(const char *message);

    Mailbox &bus;
    std::string &error;
    NTIDTlsPskSession session;
    uint8_t base[26] {};
    uint16_t tcode {0};
    double idleLevel {0};
};

bool loadRuntimeAssets(std::vector<uint8_t> &configOut,
                       uint8_t pskOut[32],
                       const std::string &pskPathOverride,
                       std::string &error);
bool loadVerifiedFirmware(std::vector<uint8_t> &fwOut, std::string &error);
bool prepareConfig(const std::string &source, bool install, std::string &output, std::string &error);
bool prepareFirmware(const std::string &source, bool install, std::string &output, std::string &error);
bool runTool(Mailbox &bus, const std::string &tool, std::string &output, std::string &error);

}

#endif
