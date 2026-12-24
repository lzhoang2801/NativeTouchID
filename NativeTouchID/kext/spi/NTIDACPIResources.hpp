//
// NTIDACPIResources.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_ACPI_RESOURCES_HPP
#define NTID_ACPI_RESOURCES_HPP

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "NTIDSPIBridge.h"

namespace NTIDACPI {

struct ResourceSources {
    const char *scope;
    const char *bridge;
    const char *spi;
    const char *gpio;
};

inline uint16_t readWordLE(const uint8_t *p) { return static_cast<uint16_t>(p[0] | (uint16_t(p[1]) << 8)); }

// ResourceSource uses 4-character ACPI NameSegs, IORegistry names may omit trailing underscores.
inline bool matchesResourceSource(
    const uint8_t *source, size_t size, const char *scope, const char *bridge, const char *device) {
    if (size < 2 || *source != '\\' || source[size - 1] != 0)
        return false;
    const uint8_t *end = source + size - 1;
    ++source;
    auto segment = [&](const char *name) {
        if (!name || !*name || source == end || !*source || *source == '.')
            return false;
        for (unsigned i = 0; i < 4; ++i) {
            char a = *name ? *name++ : '_';
            char b = *source && *source != '.' ? *source++ : '_';
            if (a != b)
                return false;
        }
        return !*name;
    };
    if (!segment(scope) || *source != '.')
        return false;
    ++source;
    if (bridge) {
        if (!segment(bridge) || *source != '.')
            return false;
        ++source;
    }
    return segment(device) && source == end;
}

inline bool parseSPISerialBus(const uint8_t *data, size_t length, const ResourceSources &names, NTIDSPIInfo &out) {
    if (!names.bridge ||
        length <= 21 ||
        (data[3] != 1 && data[3] != 2) ||
        data[4] ||
        data[5] != 2 ||
        data[6] != 2 ||
        (readWordLE(data + 7) & ~2U) ||
        data[9] != 1 ||
        readWordLE(data + 10) != 9 ||
        data[16] != 8 ||
        data[17] > 1 ||
        data[18] > 1 ||
        readWordLE(data + 19) > 3 ||
        !matchesResourceSource(data + 21, length - 21, names.scope, names.bridge, names.spi))
        return false;
    out.maxClockHz = readWordLE(data + 12) | (uint32_t(readWordLE(data + 14)) << 16);
    out.chipSelect = data[19];
    out.spiMode = static_cast<uint8_t>((data[17] << 1) | data[18]);
    out.flags = kNTIDSPIFromCRS | (data[7] & 2 ? kNTIDSPIDefaultHigh : 0);
    return out.maxClockHz != 0;
}

inline uint16_t parseGPIOPin(const uint8_t *data, size_t length, const ResourceSources &names, bool requireOutput) {
    if (length < 23 || data[3] != 1 || readWordLE(data + 5) != 1 || data[16] || readWordLE(data + 21))
        return UINT16_MAX;
    if (requireOutput && readWordLE(data + 7) != 2)
        return UINT16_MAX;
    const size_t pins = readWordLE(data + 14);
    const size_t source = readWordLE(data + 17);
    if (pins < 23 ||
        source != pins + 2 ||
        source >= length ||
        (readWordLE(data + 19) && readWordLE(data + 19) != length))
        return UINT16_MAX;
    if (names.gpio && !matchesResourceSource(data + source, length - source, names.scope, nullptr, names.gpio))
        return UINT16_MAX;
    return readWordLE(data + pins);
}

inline bool parseResources(const uint8_t *data, size_t size, const ResourceSources &names, NTIDSPIInfo &out) {
    out.outputPin = UINT16_MAX;
    out.interruptPin = UINT16_MAX;
    out.resetPad = UINT32_MAX;
    out.flags = 0;
    out.maxClockHz = kNTIDSPIMaxHz;
    out.chipSelect = 0;
    out.spiMode = 0;

    // A failed AML _CRS evaluation supplies no buffer, keep safe bus defaults.
    if (!data)
        return !size;

    bool outputSeen = false;
    bool irqSeen = false;
    while (size >= 2) {
        if (data[0] == 0x79)
            return size == 2 && (out.flags & kNTIDSPIFromCRS);
        if (size < 3)
            return false;
        const size_t length = (data[0] & 0x80) ? 3U + readWordLE(data + 1) : 1U + (data[0] & 7);
        if (length > size)
            return false;
        if (data[0] == 0x8e) {
            if ((out.flags & kNTIDSPIFromCRS) || !parseSPISerialBus(data, length, names, out))
                return false;
        } else if (data[0] == 0x8c && length >= 5) {
            if (data[4] == 1) {
                out.outputPin = outputSeen ? UINT16_MAX : parseGPIOPin(data, length, names, true);
                outputSeen = true;
            } else if (data[4] == 0) {
                out.interruptPin = irqSeen ? UINT16_MAX : parseGPIOPin(data, length, names, false);
                irqSeen = true;
            }
        }
        data += length;
        size -= length;
    }
    return false;
}

}

#endif
