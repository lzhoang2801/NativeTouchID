//
// NTIDSPIBridge.h
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_SPI_BRIDGE_H
#define NTID_SPI_BRIDGE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define NTID_SPI_SERVICE_CLASS "NTIDSPIBridge"
#define NTID_SPI_PROP_HARDWARE_ID "NTIDSPIHardwareID"
#define NTID_SPI_PROP_ACPI_PATH "NTIDSPIACPIPath"
#define NTID_SPI_PROP_RESET_AVAILABLE "NTIDSPIResetAvailable"
#define NTID_SPI_CLIENT_TYPE 0x53504904U

enum NTIDSPICommand : uint32_t {
    kNTIDSPIInfo = 0,
    kNTIDSPITransfer = 1,
    kNTIDSPIReset = 2,
};

constexpr uint32_t kNTIDSPIMaxHz = 4000000U;
constexpr size_t kNTIDSPIMaxTransfer = 24U * 1024U;
constexpr uint32_t kNTIDSPIResetMaxPulseMs = 100U;

enum NTIDSPITransferFlags : uint32_t {
    kNTIDSPICSHigh = (1U << 0),
    kNTIDSPIModeMask = (3U << 1),
    kNTIDSPIModeShift = 1U,
};

enum NTIDSPIResetFlags : uint32_t {
    kNTIDSPIResetActiveHigh = (1U << 0),
};

enum NTIDSPIInfoFlags : uint8_t {
    kNTIDSPIFromCRS = (1U << 0),
    kNTIDSPIDefaultHigh = (1U << 1),
    kNTIDSPIResetAvailable = (1U << 2),
};

struct NTIDSPIInfo {
    uint32_t pciID;
    uint32_t maxClockHz;
    uint32_t resetPad;
    uint16_t outputPin;
    uint16_t interruptPin;
    uint8_t chipSelect;
    uint8_t spiMode;
    uint8_t flags;
    uint8_t reserved;
    char acpiID[16];
    char acpiPath[256];
};

static_assert(sizeof(NTIDSPIInfo) == 292, "SPI bridge client ABI");

// One CS interval clocks max(tx, rx) bytes, zero-filling the tail of TX.
inline bool ntidValidSPITransfer(uint64_t flags, uint64_t speed, uint64_t tx, uint64_t rx) {
    return !(flags & ~uint64_t(kNTIDSPICSHigh | kNTIDSPIModeMask)) &&
           speed &&
           speed <= kNTIDSPIMaxHz &&
           tx &&
           tx <= kNTIDSPIMaxTransfer &&
           rx <= kNTIDSPIMaxTransfer;
}

inline bool ntidValidSPIReset(uint64_t flags, uint64_t pulseMs) {
    return !(flags & ~uint64_t(kNTIDSPIResetActiveHigh)) && pulseMs >= 1 && pulseMs <= kNTIDSPIResetMaxPulseMs;
}

// AppleACPIPlatform publishes _HID as name and _CID as a list of NUL-terminated strings.
inline bool ntidACPIContainsID(const void *bytes, size_t size, const char *id) {
    if (!bytes || !id || !*id)
        return false;
    const auto *data = static_cast<const char *>(bytes);
    const size_t length = strlen(id);
    while (size) {
        const auto *end = static_cast<const char *>(memchr(data, 0, size));
        if (!end)
            return false;
        const size_t count = static_cast<size_t>(end - data);
        if (count == length && !memcmp(data, id, count))
            return true;
        size -= count + 1;
        data = end + 1;
    }
    return false;
}

#endif
