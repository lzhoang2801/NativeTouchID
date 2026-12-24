//
// ntid_spi_iokit.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_SPI_IOKIT_HPP
#define NTID_SPI_IOKIT_HPP

#include <IOKit/IOKitLib.h>
#include <stdint.h>
#include <string>

#include "NTIDSPIBridge.h"

class NTIDSPIDevice {
public:
    NTIDSPIDevice() = default;
    ~NTIDSPIDevice() { close(); }
    NTIDSPIDevice(const NTIDSPIDevice &) = delete;
    NTIDSPIDevice &operator=(const NTIDSPIDevice &) = delete;

    static CFMutableDictionaryRef createBridgeMatching(const char *acpiHardwareID);
    static bool isBridgePresent(const char *acpiHardwareID, std::string *detailOut = nullptr);
    static std::string describeACPI(const char *acpiHardwareID);

    bool open(const char *acpiHardwareID, std::string *errorOut = nullptr);
    void close();
    bool isOpen() const { return client_ != IO_OBJECT_NULL; }

    const NTIDSPIInfo &info() const { return info_; }
    bool resetAvailable() const { return (info_.flags & kNTIDSPIResetAvailable) != 0; }
    std::string summary() const;

    IOReturn transfer(
        const uint8_t *tx, uint8_t *rx, size_t length, uint32_t speedHz, uint8_t spiMode, bool csHigh) const;
    bool reset(bool activeHigh, uint32_t pulseMs, uint32_t settleMs, std::string *errorOut = nullptr) const;

private:
    io_connect_t client_ {IO_OBJECT_NULL};
    NTIDSPIInfo info_ {};
};

#endif
