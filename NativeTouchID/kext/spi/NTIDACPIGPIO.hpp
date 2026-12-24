//
// NTIDACPIGPIO.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_ACPI_GPIO_HPP
#define NTID_ACPI_GPIO_HPP

#include <IOKit/IOLib.h>
#include <IOKit/acpi/IOACPIPlatformDevice.h>
#include <string.h>

#include "NTIDACPIResources.hpp"

namespace NTIDACPI {

inline bool resolveGPIOPad(IOACPIPlatformDevice *scope, uint16_t line, UInt32 &padOut) {
    if (!scope)
        return false;
    OSObject *package = nullptr;
    const IOReturn ret = scope->evaluateObject("GPCL", &package);
    auto *groups = OSDynamicCast(OSArray, package);
    bool found = false;
    if (ret == kIOReturnSuccess && groups && groups->getCount() <= 256) {
        for (unsigned i = 0; i < groups->getCount(); ++i) {
            auto *group = OSDynamicCast(OSArray, groups->getObject(i));
            if (!group || group->getCount() < 7)
                continue;
            auto *size = OSDynamicCast(OSNumber, group->getObject(1));
            auto *base = OSDynamicCast(OSNumber, group->getObject(6));
            if (!base || !size || base->unsigned64BitValue() > line || size->unsigned64BitValue() > 32)
                continue;
            const unsigned offset = line - base->unsigned32BitValue();
            if (offset < size->unsigned32BitValue()) {
                if (found) {
                    found = false;
                    break;
                }
                padOut = (i << 16) | offset;
                found = true;
            }
        }
    }
    OSSafeReleaseNULL(package);
    return found;
}

inline bool resolveFallbackResetPin(IOACPIPlatformDevice *scope, const char *fieldName, NTIDSPIInfo &info) {
    if (!scope || !fieldName || !*fieldName)
        return false;
    if (*fieldName == '\\')
        ++fieldName;
    const size_t nameLen = strlen(fieldName);
    if (nameLen == 0 || nameLen > 4)
        return false;
    UInt64 rawPad = 0;
    if (scope->evaluateInteger(fieldName, &rawPad) != kIOReturnSuccess || !rawPad || rawPad >= UINT32_MAX)
        return false;
    auto *pad = OSNumber::withNumber(rawPad, 32);
    if (!pad)
        return false;
    OSObject *args[] {pad};
    UInt32 line = 0;
    UInt32 encoded = 0;
    const IOReturn status = scope->evaluateInteger("GNUM", &line, args, 1);
    pad->release();
    // GNUM uses the low 24 bits, verify round-trip through GPCL to prevent pad aliasing.
    if (status != kIOReturnSuccess ||
        line >= UINT16_MAX ||
        !resolveGPIOPad(scope, static_cast<uint16_t>(line), encoded) ||
        encoded != (rawPad & 0xffffffU))
        return false;
    info.outputPin = static_cast<uint16_t>(line);
    info.resetPad = encoded;
    return true;
}

inline bool canPulseReset(IOACPIPlatformDevice *scope, OSNumber *pad, uint16_t pin) {
    if (!scope || !pad)
        return false;
    OSObject *args[] {pad};
    UInt32 value = 0;
    auto read = [&](const char *method) { return scope->evaluateInteger(method, &value, args, 1) == kIOReturnSuccess; };
    // SGOV changes only the output latch, require host-owned output pin with readable latch.
    return read("GNUM") &&
           value == pin &&
           read("GGPO") &&
           !value &&
           read("GHPO") &&
           value == 1 &&
           read("GPC0") &&
           (value & 0x3f01U) == 0x200U &&
           read("GGOV") &&
           scope->validateObject("SGOV") == kIOReturnSuccess;
}

inline IOReturn pulseReset(IOACPIPlatformDevice *scope, OSNumber *pad, bool activeHigh, uint32_t pulseMs) {
    const uint32_t assertLevel = activeHigh ? 1U : 0U;
    const uint32_t idleLevel = activeHigh ? 0U : 1U;
    OSNumber *assertVal = OSNumber::withNumber(assertLevel, 32);
    OSNumber *idleVal = OSNumber::withNumber(idleLevel, 32);
    IOReturn ret = kIOReturnNoMemory;
    if (assertVal && idleVal) {
        OSObject *args[] {pad, assertVal};
        UInt32 level = 0;
        if (scope->evaluateInteger("GGOV", &level, args, 1) != kIOReturnSuccess || level != idleLevel) {
            ret = kIOReturnNotReady;
        } else {
            ret = scope->evaluateObject("SGOV", nullptr, args, 2);
            const bool asserted = ret == kIOReturnSuccess &&
                                  scope->evaluateInteger("GGOV", &level, args, 1) == kIOReturnSuccess &&
                                  level == assertLevel;
            IOSleep(pulseMs);
            args[1] = idleVal;
            ret = scope->evaluateObject("SGOV", nullptr, args, 2);
            if (ret != kIOReturnSuccess ||
                scope->evaluateInteger("GGOV", &level, args, 1) != kIOReturnSuccess ||
                level != idleLevel)
                ret = kIOReturnIOError;
            else if (!asserted)
                ret = kIOReturnNotReady;
        }
    }
    OSSafeReleaseNULL(idleVal);
    OSSafeReleaseNULL(assertVal);
    return ret;
}

}

#endif
