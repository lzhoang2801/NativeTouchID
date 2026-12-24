//
// NTIDIntelLpssSPI.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_INTEL_LPSS_SPI_HPP
#define NTID_INTEL_LPSS_SPI_HPP

#include <IOKit/IOReturn.h>
#include <stdint.h>

#include "NTIDSPIBridge.h"

namespace NTIDLPSS {

inline uint32_t baseClockHz(uint32_t pciID) {
    if ((pciID & 0xffffU) != 0x8086U)
        return 0;
    const uint16_t deviceID = static_cast<uint16_t>(pciID >> 16);
    static constexpr uint16_t k120MHz[] {
        0x02aa, 0x02ab, 0x02fb, 0x06aa, 0x06ab, 0x06fb, 0x34aa, 0x34ab, 0x34fb, 0x4daa, 0x4dab, 0x4dfb, 0x9daa,
        0x9dab, 0x9dfb, 0xa0aa, 0xa0ab, 0xa0de, 0xa0df, 0xa0fb, 0xa0fd, 0xa0fe, 0xa32a, 0xa32b, 0xa37b,
    };
    for (uint16_t id : k120MHz)
        if (id == deviceID)
            return 120000000U;

    static constexpr uint16_t k100MHz[] {
        0x43aa,
        0x43ab,
        0x43fb,
        0x43fd,
        0x51aa,
        0x51ab,
        0x51fb,
        0x54aa,
        0x54ab,
        0x54fb,
        0x7a2a,
        0x7a2b,
        0x7a79,
        0x7a7b,
        0x7aaa,
        0x7aab,
        0x7af9,
        0x7afb,
    };
    for (uint16_t id : k100MHz)
        if (id == deviceID)
            return 100000000U;
    return 0;
}

template <typename Port> class SPIController {
public:
    explicit SPIController(Port &port) : io(port) {}
    SPIController(const SPIController &) = delete;
    SPIController &operator=(const SPIController &) = delete;

    ~SPIController() {
        if (!prepared || !present())
            return;
        if (configured) {
            io.write(kSelect, idle);
            io.write(kControl0, 0);
            io.write(kControl1, savedControl1);
            io.write(kTimeout, savedTimeout);
            io.write(kProtocol, savedProtocol);
            io.write(kSelect, savedSelect);
            io.write(kControl0, savedControl0);
            io.write(kGate, savedGate);
        }
        if (clockChanged)
            io.write(kClock, savedClock);
        if ((savedReset & 3U) != 3U)
            io.write(kReset, savedReset);
    }

    IOReturn prepare(uint32_t baseHz, uint32_t speedHz, uint8_t chipSelect, uint8_t spiMode, bool activeHigh) {
        if (!baseHz || !speedHz || speedHz > kNTIDSPIMaxHz || chipSelect > 3 || spiMode > 3)
            return kIOReturnBadArgument;
        if (prepared)
            return kIOReturnNotReady;
        csMask = 1U << (9 + chipSelect);
        if (!present())
            return kIOReturnNotReady;
        savedClock = io.read(kClock);
        savedReset = io.read(kReset);
        if (savedClock == kOffline || savedReset == kOffline)
            return kIOReturnNoDevice;

        // Honor the fractional LPSS clock and round the SPI divisor up to stay at or below speedHz.
        uint32_t m = (savedClock >> 1) & 0x7fffU;
        uint32_t n = (savedClock >> 16) & 0x7fffU;
        if (!m && !n)
            m = n = 1;
        if (!n || !m || m > n)
            return kIOReturnUnsupported;
        const uint64_t numerator = uint64_t(baseHz) * m;
        const uint64_t denominator = uint64_t(speedHz) * n;
        const uint64_t divisor = (numerator + denominator - 1) / denominator;
        if (divisor > 4096)
            return kIOReturnUnsupported;
        actualHz = static_cast<uint32_t>(numerator / (divisor * n));
        if (!actualHz)
            return kIOReturnUnsupported;
        const uint32_t ratio = (n << 16) | (m << 1);
        if ((savedReset & 3U) == 3U && (savedClock & 1U) && (io.read(kState) & kBusy))
            return kIOReturnBusy;

        prepared = true;
        if ((savedReset & 3U) != 3U)
            io.write(kReset, savedReset | 3U);
        clockChanged = (savedClock & 0x7fffffffU) != (ratio | 1U);
        if (clockChanged)
            io.write(kClock, ratio | 0x80000001U);
        io.delayUs(10);
        const uint32_t rst = io.read(kReset);
        if (rst == kOffline || (rst & 3U) != 3U || (io.read(kClock) & 0x7fffffffU) != (ratio | 1U))
            return kIOReturnNotReady;
        const uint32_t status = io.read(kState);
        if (status == kOffline)
            return kIOReturnNoDevice;
        if (status & kBusy)
            return kIOReturnBusy;

        savedControl0 = io.read(kControl0);
        savedControl1 = io.read(kControl1);
        savedTimeout = io.read(kTimeout);
        savedProtocol = io.read(kProtocol);
        savedGate = io.read(kGate);
        savedSelect = io.read(kSelect);
        if (savedGate == kOffline ||
            savedSelect == kOffline ||
            savedControl0 == kOffline ||
            savedControl1 == kOffline ||
            savedTimeout == kOffline ||
            savedProtocol == kOffline)
            return kIOReturnNoDevice;

        idle = (savedSelect & ~0x303U) | (uint32_t(chipSelect) << 8) | (activeHigh ? 1U : 3U);
        configured = true;
        // On CNL+ SSP a gated clock can defer software CS changes until the next byte.
        io.write(kGate, savedGate | 3U);
        io.write(kControl0, 0);
        io.write(kSelect, idle);
        const uint32_t c1 = ((spiMode & 2U) ? (1U << 3) : 0U) | ((spiMode & 1U) ? (1U << 4) : 0U);
        io.write(kControl1, c1);
        io.write(kTimeout, 0);
        io.write(kProtocol, 0);
        io.write(kState, kErrors);
        const uint32_t settings = (static_cast<uint32_t>(divisor - 1) << 8) | 0x87U;
        io.write(kControl0, settings);
        io.delayUs(1);
        if (io.read(kControl0) != settings ||
            io.read(kControl1) != c1 ||
            io.read(kTimeout) ||
            io.read(kProtocol) ||
            (io.read(kSelect) & 0x303U) != (idle & 0x303U))
            return kIOReturnIOError;
        ready = true;
        return kIOReturnSuccess;
    }

    IOReturn exchange(const uint8_t *tx, uint8_t *rx, size_t length) {
        if (!ready || !present())
            return kIOReturnNotReady;
        if (!tx || !length || length > kNTIDSPIMaxTransfer)
            return kIOReturnBadArgument;
        const uint64_t wireUs = (uint64_t(length) * 8000000ULL + actualHz - 1) / actualHz;
        if (wireUs > 125000ULL)
            return kIOReturnUnsupported;
        const uint64_t end = io.deadlineUs(5000U + 2U * static_cast<unsigned>(wireUs));
        for (unsigned count = 0;; ++count) {
            const uint32_t status = io.read(kState);
            if (status == kOffline)
                return kIOReturnNoDevice;
            if (status & kBusy)
                return kIOReturnBusy;
            if (!(status & kRxReady))
                break;
            if (count == 256)
                return kIOReturnIOError;
            (void)io.read(kData);
        }
        io.write(kSelect, idle ^ 2U);
        IOReturn result = kIOReturnIOError;
        if ((io.read(kSelect) & 0x303U) == ((idle ^ 2U) & 0x303U))
            result = pump(tx, rx, length, end);
        if (!present())
            return kIOReturnNoDevice;
        io.write(kSelect, idle);
        if ((io.read(kSelect) & 0x303U) != (idle & 0x303U))
            return kIOReturnIOError;
        return result;
    }

private:
    enum : uint32_t {
        kControl0 = 0x00,
        kControl1 = 0x04,
        kState = 0x08,
        kData = 0x10,
        kTimeout = 0x28,
        kProtocol = 0x2c,
        kClock = 0x200,
        kReset = 0x204,
        kSelect = 0x224,
        kGate = 0x238,
        kCapabilities = 0x2fc,
        kTxReady = 1U << 2,
        kRxReady = 1U << 3,
        kBusy = 1U << 4,
        kErrors = (1U << 7) | (1U << 19) | (1U << 23),
        kOffline = 0xffffffffU,
    };

    bool present() const {
        const uint32_t caps = io.read(kCapabilities);
        return (caps & 0xf0U) == 0x20U && (caps & csMask) != 0;
    }

    IOReturn pump(const uint8_t *tx, uint8_t *rx, size_t length, uint64_t end) {
        size_t sent = 0, received = 0;
        for (size_t polls = 100000 + 128 * length; polls && !io.expired(end); --polls) {
            const uint32_t status = io.read(kState);
            if (status == kOffline)
                return kIOReturnNoDevice;
            if (status & kErrors)
                return kIOReturnIOError;
            if (status & kRxReady) {
                if (received == sent)
                    return kIOReturnIOError;
                const uint8_t byte = static_cast<uint8_t>(io.read(kData));
                if (rx)
                    rx[received] = byte;
                ++received;
            } else if (received == length && !(status & kBusy)) {
                return kIOReturnSuccess;
            }
            // Leave RX FIFO headroom even if the CPU is preempted during PIO.
            if (sent < length && sent - received < 16 && (status & kTxReady))
                io.write(kData, tx[sent++]);
        }
        return kIOReturnTimeout;
    }

    Port &io;
    uint32_t csMask {}, actualHz {};
    bool prepared {false}, clockChanged {false}, configured {false}, ready {false};
    uint32_t savedReset {}, savedClock {}, savedGate {}, savedSelect {}, idle {};
    uint32_t savedControl0 {}, savedControl1 {}, savedTimeout {}, savedProtocol {};
};

}

#endif
