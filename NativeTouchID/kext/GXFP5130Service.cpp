//
// GXFP5130Service.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "GXFP5130Service.hpp"

#include <Headers/kern_util.hpp>
#include <Headers/kern_version.hpp>
#include <Headers/plugin_start.hpp>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <libkern/OSByteOrder.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <string.h>

namespace {

constexpr uint32_t kMailboxMinSize = NTID_GXFP_MAILBOX_SIZE;
constexpr uint32_t kRxOffset = NTID_GXFP_RX_OFFSET;
constexpr uint32_t kChunkMax = NTID_GXFP_READ_CHUNK_MAX;
constexpr uint32_t kTxMax = NTID_GXFP_TX_BUFFER_SIZE;
constexpr uint32_t kFrameAlign = 8U;
constexpr uint32_t kMpLenMax = NTID_GXFP_MP_LEN_MAX;
constexpr uint32_t kGoodixPayloadMax = 0xFF00U;

constexpr uint8_t kCmdFirmwareVersion = 0xA8U;
constexpr uint8_t kCmdTriggerMcuState = 0xAFU;
constexpr uint8_t kCmdQueryMcuState = 0xAEU;

constexpr uint8_t kMpTypeA = 0x0AU;
constexpr uint8_t kMpTypeB = 0x0BU;
constexpr uint8_t kMpTypeC = 0x0CU;
constexpr uint8_t kEsptWrapperMagic = 0xF0U; // matches Linux GXFP_ESPI_WRAPPER_MAGIC
constexpr uint16_t kSeq16Init = 0x8881U;

constexpr uint32_t kDefaultRetryCount = 8U;
constexpr uint32_t kDefaultRetryDelayUs = 15000U;
constexpr uint32_t kXferWaitUs = 1000U;
constexpr uint32_t kPulseHighUs = 4000U;
constexpr uint32_t kPulsePreUs = 50U;
constexpr uint32_t kReadDoneHighUs = 50U;
constexpr uint32_t kClearDelayUs = 200U;

constexpr uint32_t kPinsKnownIrq = 0x0902000BU;
constexpr uint32_t kPinsKnownWriteDone = 0x090C0010U;
constexpr uint32_t kPinsKnownReadDone = 0x090C000DU;

struct ParsedCrs {
    bool haveMemory {false};
    uint32_t mailboxBase {0};
    uint32_t mailboxLength {0};
    bool haveIrq {false};
    uint16_t irqPin {0};
    bool haveWriteDone {false};
    uint16_t writeDonePin {0};
    bool haveReadDone {false};
    uint16_t readDonePin {0};
};

void copyPropertyString(IOService *provider, const char *key, char *out, size_t outSize) {
    if (!out || outSize == 0)
        return;
    out[0] = '\0';
    if (!provider || !key)
        return;
    OSObject *obj = provider->getProperty(key);
    if (!obj)
        return;

    const char *src = nullptr;
    size_t srcLen = 0;
    if (OSString *str = OSDynamicCast(OSString, obj)) {
        src = str->getCStringNoCopy();
        srcLen = src ? strlen(src) : 0;
    } else if (OSData *data = OSDynamicCast(OSData, obj)) {
        src = static_cast<const char *>(data->getBytesNoCopy());
        srcLen = data->getLength();
    }
    if (!src)
        return;

    size_t n = 0;
    while (n < srcLen && n + 1 < outSize) {
        unsigned char ch = static_cast<unsigned char>(src[n]);
        if (ch == 0)
            break;
        if (ch < 0x20 || ch > 0x7E)
            break;
        out[n++] = static_cast<char>(ch);
    }
    out[n] = '\0';
}

uint16_t readLe16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

uint32_t readLe32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint8_t goodixChecksum(uint8_t cmd, uint16_t declLen, const uint8_t *payload, uint32_t payloadLen) {
    uint32_t sum = static_cast<uint32_t>(cmd) +
                   static_cast<uint32_t>(declLen & 0xFFU) +
                   static_cast<uint32_t>((declLen >> 8) & 0xFFU);
    for (uint32_t i = 0; i < payloadLen; i++)
        sum += payload[i];
    return static_cast<uint8_t>(0xAAU - static_cast<uint8_t>(sum));
}

bool buildGoodixFrame(uint8_t cmd,
                      const uint8_t *payload,
                      uint32_t payloadLen,
                      uint8_t *out,
                      uint32_t outCap,
                      uint32_t *outLen) {
    if (!out || outCap < 4 || (payloadLen && !payload) || payloadLen > kGoodixPayloadMax)
        return false;
    uint16_t declLen = static_cast<uint16_t>(1U + payloadLen);
    uint32_t total = 1U + 2U + payloadLen + 1U;
    if (total > outCap)
        return false;
    out[0] = cmd;
    out[1] = static_cast<uint8_t>(declLen & 0xFFU);
    out[2] = static_cast<uint8_t>((declLen >> 8) & 0xFFU);
    if (payloadLen)
        memcpy(out + 3, payload, payloadLen);
    out[3 + payloadLen] = goodixChecksum(cmd, declLen, payload, payloadLen);
    if (outLen)
        *outLen = total;
    return true;
}

bool buildMpFrame(uint8_t type,
                  const uint8_t *payload,
                  uint32_t payloadLen,
                  uint8_t *out,
                  uint32_t outCap,
                  uint32_t *outLen) {
    if (!out || outCap < 4 || (payloadLen && !payload) || payloadLen >= kMpLenMax)
        return false;
    if (type != kMpTypeA && type != kMpTypeB && type != kMpTypeC)
        return false;
    uint32_t total = 4U + payloadLen;
    if (total > outCap)
        return false;
    uint8_t flags = static_cast<uint8_t>(type << 4);
    out[0] = flags;
    out[1] = static_cast<uint8_t>(payloadLen & 0xFFU);
    out[2] = static_cast<uint8_t>((payloadLen >> 8) & 0xFFU);
    out[3] = static_cast<uint8_t>(flags + out[1] + out[2]);
    if (payloadLen)
        memcpy(out + 4, payload, payloadLen);
    if (outLen)
        *outLen = total;
    return true;
}

} // namespace

OSDefineMetaClassAndStructors(GXFP5130Service, IOService)

IOService *GXFP5130Service::probe(IOService *provider, SInt32 *score) {
    setProperty("VersionInfo", kextVersion);
    if (!ADDPR(startSuccess))
        return nullptr;
    if (!OSDynamicCast(IOACPIPlatformDevice, provider)) {
        SYSLOG("gxfp", "provider is not an IOACPIPlatformDevice");
        return nullptr;
    }
    return IOService::probe(provider, score);
}

bool GXFP5130Service::start(IOService *provider) {
    if (!IOService::start(provider)) {
        SYSLOG("gxfp", "failed to start IOService superclass");
        return false;
    }
    if (!ADDPR(startSuccess)) {
        IOService::stop(provider);
        return false;
    }

    acpiDevice = OSDynamicCast(IOACPIPlatformDevice, provider);
    if (!acpiDevice) {
        SYSLOG("gxfp", "provider is not an IOACPIPlatformDevice");
        IOService::stop(provider);
        return false;
    }
    resolveAcpiScope();

    resourcesReleased = false;
    sequence16 = kSeq16Init;
    rxFrameLength = 0;
    transportLock = IOLockAlloc();
    txWrapperBuf = static_cast<uint8_t *>(IOMallocZero(kTxMax));
    mpFrameBuf = static_cast<uint8_t *>(IOMallocZero(kTxMax));
    goodixBodyBuf = static_cast<uint8_t *>(IOMallocZero(kTxMax));
    rxBuf = static_cast<uint8_t *>(IOMallocZero(kMailboxMinSize));
    rxTmpBuf = static_cast<uint8_t *>(IOMallocZero(kChunkMax));
    rxFrameBuf = static_cast<uint8_t *>(IOMallocZero(NTID_GXFP_MP_FRAME_MAX));
    if (!transportLock || !txWrapperBuf || !mpFrameBuf || !goodixBodyBuf || !rxBuf || !rxTmpBuf ||
        !rxFrameBuf) {
        SYSLOG("gxfp", "failed to allocate transport resources");
        releaseResources();
        IOService::stop(provider);
        return false;
    }

    const char *providerCName = provider->getName();
    strlcpy(providerName, providerCName ? providerCName : "acpi", sizeof(providerName));
    copyPropertyString(provider, "_HID", providerHid, sizeof(providerHid));
    if (providerHid[0] == '\0')
        copyPropertyString(provider, "name", providerHid, sizeof(providerHid));
    if (providerHid[0] == '\0')
        copyPropertyString(provider, "compatible", providerHid, sizeof(providerHid));
    strlcpy(providerHid, providerHid[0] ? providerHid : (providerCName ? providerCName : "unknown"),
            sizeof(providerHid));

    if (parseCrs())
        flags |= kNTIDGxfpInfoCrsParsed;
    if (mapMailbox())
        flags |= kNTIDGxfpInfoMmioMapped;
    probeAcpiGpio();
    probeAcpiMethods();
    if (gpioReady && (flags & kNTIDGxfpInfoMmioMapped) && rxFrameBuf)
        flags |= kNTIDGxfpInfoBridgeReady;
    else
        flags &= ~kNTIDGxfpInfoBridgeReady;

    registerService();
    DBGLOG("gxfp", "GXFP5130Service registered (provider=%s crs=%u mmio=%u gpioReady=%u flags=0x%x)",
           providerName,
           (flags & kNTIDGxfpInfoCrsParsed) ? 1U : 0U,
           (flags & kNTIDGxfpInfoMmioMapped) ? 1U : 0U,
           gpioReady ? 1U : 0U,
           flags);
    return true;
}

void GXFP5130Service::releaseResources() {
    if (resourcesReleased)
        return;
    resourcesReleased = true;
    if (mmioMap) {
        mmioMap->release();
        mmioMap = nullptr;
    }
    mmioBase = nullptr;
    if (txWrapperBuf) {
        IOFree(txWrapperBuf, kTxMax);
        txWrapperBuf = nullptr;
    }
    if (mpFrameBuf) {
        IOFree(mpFrameBuf, kTxMax);
        mpFrameBuf = nullptr;
    }
    if (goodixBodyBuf) {
        IOFree(goodixBodyBuf, kTxMax);
        goodixBodyBuf = nullptr;
    }
    if (rxBuf) {
        IOFree(rxBuf, kMailboxMinSize);
        rxBuf = nullptr;
    }
    if (rxTmpBuf) {
        IOFree(rxTmpBuf, kChunkMax);
        rxTmpBuf = nullptr;
    }
    if (rxFrameBuf) {
        IOFree(rxFrameBuf, NTID_GXFP_MP_FRAME_MAX);
        rxFrameBuf = nullptr;
    }
    rxFrameLength = 0;
    if (transportLock) {
        IOLockFree(transportLock);
        transportLock = nullptr;
    }
    acpiDevice = nullptr;
    acpiScopeDevice = nullptr;
}

void GXFP5130Service::stop(IOService *provider) {
    if (transportLock)
        IOLockLock(transportLock);
    gpioReady = false;
    if (transportLock)
        IOLockUnlock(transportLock);
    releaseResources();
    IOService::stop(provider);
}

void GXFP5130Service::free() {
    releaseResources();
    IOService::free();
}

bool GXFP5130Service::parseCrs() {
    if (!acpiDevice)
        return false;
    OSObject *result = nullptr;
    IOReturn ret = acpiDevice->evaluateObject("_CRS", &result);
    if (ret != kIOReturnSuccess || !result) {
        SYSLOG("gxfp", "_CRS evaluate failed: 0x%x", ret);
        if (result)
            result->release();
        return false;
    }
    OSData *data = OSDynamicCast(OSData, result);
    if (!data) {
        SYSLOG("gxfp", "_CRS did not return OSData");
        result->release();
        return false;
    }

    const uint8_t *bytes = static_cast<const uint8_t *>(data->getBytesNoCopy());
    uint32_t len = data->getLength();
    ParsedCrs parsed {};
    uint32_t off = 0;
    while (bytes && off + 2 <= len) {
        uint8_t tag = bytes[off];
        if (tag & 0x80U) {
            if (off + 3 > len)
                break;
            uint8_t opcode = tag;
            uint16_t dlen = readLe16(bytes + off + 1);
            uint32_t total = 3U + dlen;
            if (total < 3U || off + total > len)
                break;
            const uint8_t *d = bytes + off;
            if (opcode == 0x86U && dlen >= 9U) {
                uint32_t base = readLe32(d + 4);
                uint32_t mlen = readLe32(d + 8);
                if (!parsed.haveMemory && mlen > 0) {
                    parsed.haveMemory = true;
                    parsed.mailboxBase = base;
                    parsed.mailboxLength = mlen;
                }
            } else if (opcode == 0x8CU && dlen >= 23U) {
                uint8_t connType = d[4];
                uint16_t pinTableOff = readLe16(d + 14);
                uint16_t resSourceOff = readLe16(d + 17);
                uint16_t pinCount = 0;
                if (pinTableOff + 2U <= total) {
                    if (resSourceOff > pinTableOff && resSourceOff <= total)
                        pinCount = static_cast<uint16_t>((resSourceOff - pinTableOff) / 2U);
                    else if (total > pinTableOff)
                        pinCount = static_cast<uint16_t>((total - pinTableOff) / 2U);
                }
                if (pinCount > 0) {
                    uint16_t pin = readLe16(d + pinTableOff);
                    if (connType == 0U && !parsed.haveIrq) {
                        parsed.haveIrq = true;
                        parsed.irqPin = pin;
                    } else if (connType == 1U) {
                        if (!parsed.haveWriteDone) {
                            parsed.haveWriteDone = true;
                            parsed.writeDonePin = pin;
                        } else if (!parsed.haveReadDone) {
                            parsed.haveReadDone = true;
                            parsed.readDonePin = pin;
                        }
                    }
                }
            }
            off += total;
        } else {
            if ((tag >> 3) == 0x0FU)
                break; // End tag
            uint32_t total = 1U + (tag & 0x07U);
            if (off + total > len)
                break;
            off += total;
        }
    }
    result->release();

    if (!parsed.haveMemory)
        SYSLOG("gxfp", "_CRS: Memory32Fixed not found");
    if (!parsed.haveIrq)
        SYSLOG("gxfp", "_CRS: GpioInt not found");
    if (!parsed.haveWriteDone || !parsed.haveReadDone)
        SYSLOG("gxfp", "_CRS: expected two GpioIo resources (found write=%u read=%u)",
               parsed.haveWriteDone ? 1U : 0U,
               parsed.haveReadDone ? 1U : 0U);

    if (parsed.haveMemory) {
        crsMailboxBase = parsed.mailboxBase;
        crsMailboxLen = parsed.mailboxLength;
    }
    if (parsed.haveIrq) {
        irqPin.rawPin = parsed.irqPin;
        irqPin.valid = mapPin(parsed.irqPin, irqPin);
    }
    if (parsed.haveWriteDone) {
        writeDonePin.rawPin = parsed.writeDonePin;
        writeDonePin.valid = mapPin(parsed.writeDonePin, writeDonePin);
    }
    if (parsed.haveReadDone) {
        readDonePin.rawPin = parsed.readDonePin;
        readDonePin.valid = mapPin(parsed.readDonePin, readDonePin);
    }

    SYSLOG("gxfp",
           "_CRS: mem=0x%x/0x%x irq=%u(0x%x) writeDone=%u(0x%x) readDone=%u(0x%x)",
           parsed.mailboxBase,
           parsed.mailboxLength,
           parsed.irqPin,
           irqPin.encodedPin,
           parsed.writeDonePin,
           writeDonePin.encodedPin,
           parsed.readDonePin,
           readDonePin.encodedPin);
    return parsed.haveMemory && parsed.haveIrq && parsed.haveWriteDone && parsed.haveReadDone &&
           irqPin.valid && writeDonePin.valid && readDonePin.valid;
}

bool GXFP5130Service::resolveAcpiScope() {
    acpiScopeDevice = nullptr;
    if (!acpiDevice)
        return false;
    // SPBA is a Device inside Scope (_SB). The G* methods and the GPCL package
    // are siblings under \_SB, and Apple's evaluateObject only accepts 4-char
    // names relative to the device scope, so resolve the \_SB ACPI device and
    // evaluate those names through it.
    IORegistryEntry *parent = acpiDevice->getParentEntry(gIOACPIPlane);
    if (!parent) {
        SYSLOG("gxfp", "ACPI parent of provider is unavailable");
        return false;
    }
    const char *parentName = parent->getName();
    acpiScopeDevice = OSDynamicCast(IOACPIPlatformDevice, parent);
    if (!acpiScopeDevice) {
        SYSLOG("gxfp", "ACPI parent '%s' is not an IOACPIPlatformDevice",
               parentName ? parentName : "?");
        return false;
    }
    SYSLOG("gxfp", "ACPI scope device resolved: %s", parentName ? parentName : "?");
    return true;
}

bool GXFP5130Service::mapPin(uint16_t rawPin, PinMapEntry &out) {
    out.rawPin = rawPin;
    out.encodedPin = 0;
    out.valid = false;
    if (!acpiScopeDevice)
        return false;

    // Prefer the DSDT GPCL package (group table) exported under \_SB so
    // encoded pin numbers are derived from ACPI rather than hard-coded.
    OSObject *obj = nullptr;
    IOReturn ret = acpiScopeDevice->evaluateObject("GPCL", &obj);
    if (ret != kIOReturnSuccess || !obj) {
        if (obj)
            obj->release();
        obj = nullptr;
        ret = kIOReturnError;
    }
    if (ret == kIOReturnSuccess && obj) {
        OSArray *groups = OSDynamicCast(OSArray, obj);
        if (groups) {
            unsigned int groupCount = groups->getCount();
            if (groupCount > 64)
                groupCount = 64;
            for (unsigned int g = 0; g < groupCount; g++) {
                OSArray *group = OSDynamicCast(OSArray, groups->getObject(g));
                if (!group || group->getCount() < 9)
                    continue;
                OSNumber *numPinsObj = OSDynamicCast(OSNumber, group->getObject(1));
                OSNumber *baseObj = OSDynamicCast(OSNumber, group->getObject(8));
                if (!numPinsObj || !baseObj)
                    continue;
                uint32_t npins = numPinsObj->unsigned32BitValue();
                uint32_t base = baseObj->unsigned32BitValue();
                if (rawPin >= base && rawPin < base + npins) {
                    // The DSDT encodes GPIO arguments with a 0x09 marker in bits 24..31
                    // (GGRP only extracts bits 16..23, GNMB bits 0..15).
                    out.encodedPin = 0x09000000U | (g << 16) | (rawPin - base);
                    out.valid = true;
                    flags |= kNTIDGxfpInfoPinMapGpcl;
                    break;
                }
            }
        }
        obj->release();
    }
    if (out.valid)
        return true;

    // Fallback for the confirmed Huawei MateBook DSDT pin layout.
    if (rawPin == 75) {
        out.encodedPin = kPinsKnownIrq;
        out.valid = true;
    } else if (rawPin == 304) {
        out.encodedPin = kPinsKnownWriteDone;
        out.valid = true;
    } else if (rawPin == 301) {
        out.encodedPin = kPinsKnownReadDone;
        out.valid = true;
    }
    return out.valid;
}

bool GXFP5130Service::mapMailbox() {
    if (!acpiDevice)
        return false;
    uint32_t phys = 0;
    uint32_t len = 0;
    IODeviceMemory *mem = acpiDevice->getDeviceMemoryWithIndex(0);
    if (mem) {
        phys = static_cast<uint32_t>(mem->getPhysicalAddress());
        len = static_cast<uint32_t>(mem->getLength());
    }
    if (phys == 0 && crsMailboxBase != 0) {
        phys = crsMailboxBase;
        len = crsMailboxLen;
    }
    mailboxPhysical = phys;

    mmioMap = acpiDevice->mapDeviceMemoryWithIndex(0);
    if (!mmioMap) {
        SYSLOG("gxfp", "failed to map device memory index 0 (phys=0x%x len=0x%x)", phys, len);
        return false;
    }
    mmioBase = reinterpret_cast<volatile uint8_t *>(mmioMap->getVirtualAddress());
    mailboxSize = static_cast<uint32_t>(mmioMap->getLength());
    if (!mmioBase || mailboxSize < kMailboxMinSize) {
        SYSLOG("gxfp", "unexpected mailbox mapping: base=%p size=0x%x (need 0x%x)",
               const_cast<void *>(reinterpret_cast<const volatile void *>(mmioBase)),
               mailboxSize,
               kMailboxMinSize);
        return false;
    }
    SYSLOG("gxfp", "mailbox mapped: phys=0x%x len=0x%x", mailboxPhysical, mailboxSize);
    return true;
}

IOReturn GXFP5130Service::acpiEvalInt(const char *method,
                                      UInt64 arg0,
                                      bool hasArg1,
                                      UInt64 arg1,
                                      UInt64 *out) {
    if (!acpiScopeDevice || !method || !out)
        return kIOReturnNotReady;
    OSObject *params[2] {nullptr, nullptr};
    params[0] = OSNumber::withNumber(static_cast<unsigned long long>(arg0), 32);
    if (!params[0])
        return kIOReturnNoMemory;
    if (hasArg1) {
        params[1] = OSNumber::withNumber(static_cast<unsigned long long>(arg1), 32);
        if (!params[1]) {
            params[0]->release();
            return kIOReturnNoMemory;
        }
    }
    IOItemCount count = hasArg1 ? 2U : 1U;

    UInt64 value = 0;
    IOReturn ret = acpiScopeDevice->evaluateInteger(method, &value, params, count);

    if (params[0])
        params[0]->release();
    if (params[1])
        params[1]->release();
    if (ret == kIOReturnSuccess) {
        *out = value;
        if (acpiPathMode == kNTIDGxfpAcpiPathNone)
            acpiPathMode = kNTIDGxfpAcpiPathSbScope;
    }
    return ret;
}

IOReturn GXFP5130Service::acpiEvalVoid(const char *method, UInt64 arg0, bool hasArg1, UInt64 arg1) {
    if (!acpiScopeDevice || !method)
        return kIOReturnNotReady;
    OSObject *params[2] {nullptr, nullptr};
    params[0] = OSNumber::withNumber(static_cast<unsigned long long>(arg0), 32);
    if (!params[0])
        return kIOReturnNoMemory;
    if (hasArg1) {
        params[1] = OSNumber::withNumber(static_cast<unsigned long long>(arg1), 32);
        if (!params[1]) {
            params[0]->release();
            return kIOReturnNoMemory;
        }
    }
    IOItemCount count = hasArg1 ? 2U : 1U;

    IOReturn ret = acpiScopeDevice->evaluateObject(method, nullptr, params, count);

    if (params[0])
        params[0]->release();
    if (params[1])
        params[1]->release();
    if (ret == kIOReturnSuccess && acpiPathMode == kNTIDGxfpAcpiPathNone)
        acpiPathMode = kNTIDGxfpAcpiPathSbScope;
    return ret;
}

void GXFP5130Service::probeAcpiMethods() {
    memset(&acpiProbe, 0, sizeof(acpiProbe));
    if (!acpiScopeDevice)
        return;

    acpiProbe.scopeResolved = 1;
    const char *scopeName = acpiScopeDevice->getName();
    strlcpy(acpiProbe.scopeName, scopeName ? scopeName : "?", sizeof(acpiProbe.scopeName));

    const UInt64 pin = kPinsKnownWriteDone;
    UInt64 value = 0;
    acpiProbe.evalGhp = acpiEvalInt("GHPO", pin, false, 0, &value);
    if (acpiProbe.evalGhp == kIOReturnSuccess)
        acpiProbe.evalGhpValue = static_cast<uint32_t>(value);

    value = 0;
    acpiProbe.evalGgrp = acpiEvalInt("GGRP", pin, false, 0, &value);
    if (acpiProbe.evalGgrp == kIOReturnSuccess)
        acpiProbe.evalGgrpValue = static_cast<uint32_t>(value);

    value = 0;
    acpiProbe.evalGinf = acpiEvalInt("GINF", 12U, true, 0U, &value);
    if (acpiProbe.evalGinf == kIOReturnSuccess)
        acpiProbe.evalGinfValue = static_cast<uint32_t>(value);

    value = 0;
    acpiProbe.evalGadr = acpiEvalInt("GADR", 12U, true, 2U, &value);
    if (acpiProbe.evalGadr == kIOReturnSuccess)
        acpiProbe.evalGadrValue = static_cast<uint32_t>(value);

    OSObject *gpcl = nullptr;
    acpiProbe.evalGpcl = acpiScopeDevice->evaluateObject("GPCL", &gpcl, nullptr, 0);
    if (acpiProbe.evalGpcl == kIOReturnSuccess && gpcl) {
        if (OSArray *groups = OSDynamicCast(OSArray, gpcl)) {
            acpiProbe.evalGpclType = 1U;
            acpiProbe.evalGpclCount = groups->getCount();
        } else {
            acpiProbe.evalGpclType = 2U;
        }
    }
    if (gpcl)
        gpcl->release();

    value = 0;
    acpiProbe.evalSta = acpiDevice->evaluateInteger("_STA", &value, nullptr, 0);
    if (acpiProbe.evalSta == kIOReturnSuccess)
        acpiProbe.evalStaValue = static_cast<uint32_t>(value);
}

void GXFP5130Service::probePinReadOnly(uint32_t rawPin, uint32_t encodedPin, NTIDGxfpPinDiag *diag) {
    if (!diag)
        return;
    memset(diag, 0, sizeof(*diag));
    diag->rawPin = rawPin;
    diag->encodedPin = encodedPin;
    if (!encodedPin)
        return;

    static const char *const kMethods[5] {"GHPO", "GGIV", "GGOV", "GPC0", "GPC1"};
    static const uint32_t kBits[5] {kNTIDGxfpPinGhpOk,
                                    kNTIDGxfpPinGgivOk,
                                    kNTIDGxfpPinGgovOk,
                                    kNTIDGxfpPinGpc0Ok,
                                    kNTIDGxfpPinGpc1Ok};
    for (uint32_t i = 0; i < 5U; i++) {
        UInt64 value = 0;
        IOReturn ret = acpiEvalInt(kMethods[i], encodedPin, false, 0, &value);
        diag->methodRet[i] = static_cast<int32_t>(ret);
        if (ret != kIOReturnSuccess)
            continue;
        diag->methodValue[i] = static_cast<uint32_t>(value);
        diag->methodMask |= kBits[i];
        switch (i) {
        case 0: diag->hostOwned = value ? 1U : 0U; break;
        case 1: diag->inputLevel = value ? 1U : 0U; break;
        case 2: diag->outputLatch = value ? 1U : 0U; break;
        case 3: diag->padCfg0 = static_cast<uint32_t>(value); break;
        case 4: diag->padCfg1 = static_cast<uint32_t>(value); break;
        default: break;
        }
    }
}

void GXFP5130Service::probeAcpiGpio() {
    gpioMethodsAvailable = false;
    writeDoneHostOwned = false;
    readDoneHostOwned = false;
    gpioReady = false;
    flags &= ~(kNTIDGxfpInfoAcpiGpioMethods | kNTIDGxfpInfoWriteDoneHostOwned | kNTIDGxfpInfoReadDoneHostOwned);
    if (!writeDonePin.valid || !readDonePin.valid) {
        SYSLOG("gxfp", "GPIO probe skipped: _CRS pins are unavailable");
        return;
    }

    NTIDGxfpPinDiag writeDiag {};
    NTIDGxfpPinDiag readDiag {};
    NTIDGxfpPinDiag irqDiag {};
    probePinReadOnly(writeDonePin.rawPin, writeDonePin.encodedPin, &writeDiag);
    probePinReadOnly(readDonePin.rawPin, readDonePin.encodedPin, &readDiag);
    if (irqPin.valid)
        probePinReadOnly(irqPin.rawPin, irqPin.encodedPin, &irqDiag);

    uint32_t requiredMask = kNTIDGxfpPinGhpOk | kNTIDGxfpPinGgivOk | kNTIDGxfpPinGgovOk;
    bool readMethodsOk = (writeDiag.methodMask & requiredMask) == requiredMask &&
                         (readDiag.methodMask & requiredMask) == requiredMask;
    writeDoneHostOwned = (writeDiag.methodMask & kNTIDGxfpPinGhpOk) && writeDiag.hostOwned != 0;
    readDoneHostOwned = (readDiag.methodMask & kNTIDGxfpPinGhpOk) && readDiag.hostOwned != 0;

    if (writeDoneHostOwned)
        flags |= kNTIDGxfpInfoWriteDoneHostOwned;
    if (readDoneHostOwned)
        flags |= kNTIDGxfpInfoReadDoneHostOwned;
    if (readMethodsOk)
        flags |= kNTIDGxfpInfoAcpiGpioMethods;

    // Probe stage is intentionally read-only: verify ownership and the read
    // methods here, and use SGOV only when a diagnostic command is actually
    // sent. This keeps --probe-only free of GPIO writes if no command runs.
    gpioMethodsAvailable = readMethodsOk;
    gpioReady = readMethodsOk && writeDoneHostOwned && readDoneHostOwned;
    if (gpioReady)
        flags |= kNTIDGxfpInfoGpioReady;

    SYSLOG("gxfp",
           "GPIO probe: path=%u write{raw=%u enc=0x%x owned=%u in=%u out=%u pad0=0x%x pad1=0x%x mask=0x%x} "
           "read{raw=%u enc=0x%x owned=%u in=%u out=%u pad0=0x%x pad1=0x%x mask=0x%x} "
           "irq{raw=%u enc=0x%x owned=%u mask=0x%x} ready=%u",
           acpiPathMode,
           writeDiag.rawPin,
           writeDiag.encodedPin,
           writeDiag.hostOwned,
           writeDiag.inputLevel,
           writeDiag.outputLatch,
           writeDiag.padCfg0,
           writeDiag.padCfg1,
           writeDiag.methodMask,
           readDiag.rawPin,
           readDiag.encodedPin,
           readDiag.hostOwned,
           readDiag.inputLevel,
           readDiag.outputLatch,
           readDiag.padCfg0,
           readDiag.padCfg1,
           readDiag.methodMask,
           irqDiag.rawPin,
           irqDiag.encodedPin,
           irqDiag.hostOwned,
           irqDiag.methodMask,
           gpioReady ? 1U : 0U);
}

void GXFP5130Service::delayUs(uint32_t us) const {
    if (!us)
        return;
    if (us <= 2000U)
        IODelay(us);
    else
        IOSleep((us + 999U) / 1000U);
}

IOReturn GXFP5130Service::setGpioValue(uint32_t encodedPin, bool value) {
    if (!gpioReady || !encodedPin)
        return kIOReturnNotReady;
    IOReturn ret = acpiEvalVoid("SGOV", encodedPin, true, value ? 1U : 0U);
    return ret == kIOReturnSuccess ? kIOReturnSuccess : ret;
}

IOReturn GXFP5130Service::writeReadDone(bool value) {
    IOReturn ret = setGpioValue(readDonePin.encodedPin, value);
    if (ret != kIOReturnSuccess)
        return ret;
    if (!value)
        delayUs(kClearDelayUs);
    return kIOReturnSuccess;
}

IOReturn GXFP5130Service::pulseWriteDone() {
    if (!gpioReady)
        return kIOReturnNotReady;
    IOReturn ret = setGpioValue(writeDonePin.encodedPin, false);
    if (ret != kIOReturnSuccess)
        return ret;
    delayUs(kPulsePreUs);
    ret = setGpioValue(writeDonePin.encodedPin, true);
    if (ret != kIOReturnSuccess)
        return ret;
    delayUs(kPulseHighUs);
    ret = setGpioValue(writeDonePin.encodedPin, false);
    if (ret != kIOReturnSuccess)
        return ret;
    delayUs(kClearDelayUs);
    return kIOReturnSuccess;
}

IOReturn GXFP5130Service::pulseReadDone() {
    IOReturn ret = writeReadDone(true);
    if (ret != kIOReturnSuccess)
        return ret;
    delayUs(kReadDoneHighUs);
    return writeReadDone(false);
}

IOReturn GXFP5130Service::prepareGpiosForXfer() {
    if (!gpioReady)
        return kIOReturnNotReady;
    IOReturn ret = writeReadDone(false);
    if (ret != kIOReturnSuccess)
        return ret;
    return setGpioValue(writeDonePin.encodedPin, false);
}

IOReturn GXFP5130Service::mmioWriteQwords(uint32_t offset, const uint8_t *buf, uint32_t len) {
    if (!mmioBase || !buf)
        return kIOReturnNotReady;
    if ((offset & 7U) || (len & 7U) || len == 0 || offset > mailboxSize || len > mailboxSize - offset)
        return kIOReturnBadArgument;
    uint32_t qwords = len / 8U;
    for (uint32_t i = 0; i < qwords; i++) {
        uint64_t v = 0;
        memcpy(&v, buf + i * 8U, 8);
        OSWriteLittleInt64(mmioBase, offset + i * 8U, v);
    }
    __sync_synchronize();
    return kIOReturnSuccess;
}

IOReturn GXFP5130Service::mmioReadQwords(uint32_t offset, uint8_t *buf, uint32_t len) {
    if (!mmioBase || !buf)
        return kIOReturnNotReady;
    if ((offset & 7U) || (len & 7U) || len == 0 || offset > mailboxSize || len > mailboxSize - offset)
        return kIOReturnBadArgument;
    uint32_t qwords = len / 8U;
    for (uint32_t i = 0; i < qwords; i++) {
        uint64_t v = OSReadLittleInt64(mmioBase, offset + i * 8U);
        memcpy(buf + i * 8U, &v, 8);
    }
    __sync_synchronize();
    return kIOReturnSuccess;
}

IOReturn GXFP5130Service::espiWrite(const uint8_t *mp, uint32_t mpLen) {
    if (!mmioBase || mailboxSize < kMailboxMinSize || !txWrapperBuf)
        return kIOReturnNotReady;
    if (!mp || mpLen == 0)
        return kIOReturnBadArgument;
    uint32_t pad = (kFrameAlign - (mpLen & (kFrameAlign - 1U))) & (kFrameAlign - 1U);
    uint32_t txLen = 8U + mpLen + pad;
    if (txLen > kTxMax)
        return kIOReturnMessageTooLarge;

    memset(txWrapperBuf, 0, txLen);
    txWrapperBuf[0] = kEsptWrapperMagic;
    txWrapperBuf[1] = static_cast<uint8_t>(mpLen & 0xFFU);
    txWrapperBuf[2] = static_cast<uint8_t>((mpLen >> 8) & 0xFFU);
    txWrapperBuf[3] = static_cast<uint8_t>(txWrapperBuf[0] + txWrapperBuf[1] + txWrapperBuf[2]);
    sequence16 = static_cast<uint16_t>(sequence16 + 1U);
    txWrapperBuf[4] = static_cast<uint8_t>(sequence16 & 0xFFU);
    txWrapperBuf[5] = static_cast<uint8_t>((sequence16 >> 8) & 0xFFU);
    txWrapperBuf[6] = 0;
    txWrapperBuf[7] = 0;
    memcpy(txWrapperBuf + 8, mp, mpLen);

    IOReturn ret = mmioWriteQwords(0, txWrapperBuf, txLen);
    if (ret != kIOReturnSuccess)
        return ret;
    return pulseWriteDone();
}

IOReturn GXFP5130Service::espiRead(uint8_t *dst, uint32_t dstCap, uint32_t *outLen) {
    if (outLen)
        *outLen = 0;
    if (!mmioBase || !rxTmpBuf || mailboxSize < kRxOffset + kChunkMax)
        return kIOReturnNotReady;
    if (!dst || dstCap < kChunkMax)
        return kIOReturnBadArgument;

    memset(dst, 0, dstCap);
    IOReturn ret = mmioReadQwords(kRxOffset, dst, kChunkMax);
    if (ret != kIOReturnSuccess)
        return ret;

    uint16_t mpLen = readLe16(dst + 1);
    uint32_t total = 4U + static_cast<uint32_t>(mpLen);
    if (total == 0U || total > dstCap)
        return kIOReturnMessageTooLarge;

    uint32_t firstChunk = total < kChunkMax ? total : kChunkMax;
    uint32_t off = firstChunk;
    while (off < total) {
        uint32_t remain = total - off;
        uint32_t chunk = remain < kChunkMax ? remain : kChunkMax;
        if (off + chunk > dstCap)
            return kIOReturnMessageTooLarge;
        ret = mmioReadQwords(kRxOffset, rxTmpBuf, kChunkMax);
        if (ret != kIOReturnSuccess)
            return ret;
        memcpy(dst + off, rxTmpBuf, chunk);
        off += chunk;
        if (off < total) {
            ret = pulseReadDone();
            if (ret != kIOReturnSuccess)
                return ret;
            delayUs(kDefaultRetryDelayUs);
        }
    }
    ret = pulseReadDone();
    if (ret != kIOReturnSuccess)
        return ret;
    if (outLen)
        *outLen = total;
    return kIOReturnSuccess;
}

IOReturn GXFP5130Service::espiXfer(const uint8_t *mp,
                                   uint32_t mpLen,
                                   uint8_t *rx,
                                   uint32_t rxCap,
                                   uint32_t *outLen) {
    IOReturn ret = espiWrite(mp, mpLen);
    if (ret != kIOReturnSuccess)
        return ret;
    delayUs(kXferWaitUs);
    return espiRead(rx, rxCap, outLen);
}

IOReturn GXFP5130Service::cmdXfer(uint8_t reqCmd,
                                  const uint8_t *reqPayload,
                                  uint32_t reqPayloadLen,
                                  uint8_t expectCmd,
                                  uint8_t *respPayload,
                                  uint32_t respCap,
                                  uint32_t *outRespLen,
                                  uint32_t tries,
                                  uint32_t retryDelayUs) {
    if ((reqPayloadLen && !reqPayload) || (!respPayload && respCap) || (respPayload && respCap == 0))
        return kIOReturnBadArgument;
    if (!goodixBodyBuf || !mpFrameBuf || !rxBuf)
        return kIOReturnNotReady;

    uint32_t bodyLen = 0;
    if (!buildGoodixFrame(reqCmd, reqPayload, reqPayloadLen, goodixBodyBuf, kTxMax, &bodyLen))
        return kIOReturnMessageTooLarge;
    uint32_t mpLen = 0;
    if (!buildMpFrame(kMpTypeA, goodixBodyBuf, bodyLen, mpFrameBuf, kTxMax, &mpLen))
        return kIOReturnMessageTooLarge;

    uint32_t attempts = tries ? tries : 1U;
    for (uint32_t attempt = 0; attempt < attempts; attempt++) {
        uint32_t rxLen = 0;
        IOReturn ret = espiXfer(mpFrameBuf, mpLen, rxBuf, kMailboxMinSize, &rxLen);
        if (ret == kIOReturnSuccess && rxLen >= 4U) {
            uint8_t flagsByte = rxBuf[0];
            uint8_t type = static_cast<uint8_t>(flagsByte >> 4);
            uint16_t mpPayloadLen = readLe16(rxBuf + 1);
            uint8_t expectedCk = static_cast<uint8_t>(flagsByte + rxBuf[1] + rxBuf[2]);
            bool mpOk = (type == kMpTypeA || type == kMpTypeB || type == kMpTypeC) &&
                        static_cast<uint32_t>(mpPayloadLen) < kMpLenMax && rxBuf[3] == expectedCk &&
                        (4U + static_cast<uint32_t>(mpPayloadLen)) <= rxLen;
            if (mpOk) {
                const uint8_t *mpPayload = rxBuf + 4;
                uint32_t mpPayloadLen32 = mpPayloadLen;
                if (mpPayloadLen32 >= 4U) {
                    uint8_t cmd = mpPayload[0];
                    uint16_t declLen = readLe16(mpPayload + 1);
                    if (declLen >= 1U) {
                        uint32_t payloadLen = static_cast<uint32_t>(declLen - 1U);
                        uint64_t need = 3ULL + payloadLen + 1ULL;
                        if (need <= mpPayloadLen32) {
                            const uint8_t *payload = mpPayload + 3;
                            uint8_t protoCk = mpPayload[3 + payloadLen];
                            uint8_t calcCk = goodixChecksum(cmd, declLen, payload, payloadLen);
                            if (calcCk == protoCk && cmd == expectCmd) {
                                if (payloadLen > respCap)
                                    return kIOReturnMessageTooLarge;
                                if (payloadLen && respPayload)
                                    memcpy(respPayload, payload, payloadLen);
                                if (outRespLen)
                                    *outRespLen = payloadLen;
                                return kIOReturnSuccess;
                            }
                        }
                    }
                }
            }
        }
        if (attempt + 1U < attempts && retryDelayUs)
            delayUs(retryDelayUs);
    }
    return kIOReturnTimeout;
}

IOReturn GXFP5130Service::getInfo(NTIDGxfpInfoOut *out) {
    if (!out)
        return kIOReturnBadArgument;
    memset(out, 0, sizeof(*out));
    out->abiVersion = NTID_GXFP_ABI_VERSION;
    if (!transportLock)
        return kIOReturnNotReady;

    IOLockLock(transportLock);
    out->mailboxPhysical = mailboxPhysical;
    out->mailboxSize = mailboxSize;
    out->acpiPathMode = acpiPathMode;
    strlcpy(out->providerName, providerName, sizeof(out->providerName));
    strlcpy(out->providerHid, providerHid, sizeof(out->providerHid));

    NTIDGxfpPinDiag writeDiag {};
    NTIDGxfpPinDiag readDiag {};
    NTIDGxfpPinDiag irqDiag {};
    if (writeDonePin.valid)
        probePinReadOnly(writeDonePin.rawPin, writeDonePin.encodedPin, &writeDiag);
    if (readDonePin.valid)
        probePinReadOnly(readDonePin.rawPin, readDonePin.encodedPin, &readDiag);
    if (irqPin.valid)
        probePinReadOnly(irqPin.rawPin, irqPin.encodedPin, &irqDiag);
    out->writeDone = writeDiag;
    out->readDone = readDiag;
    out->irq = irqDiag;
    out->acpiProbe = acpiProbe;

    uint32_t f = flags;
    f &= ~(kNTIDGxfpInfoWriteDoneHostOwned | kNTIDGxfpInfoReadDoneHostOwned |
           kNTIDGxfpInfoWriteDoneOutputLatch | kNTIDGxfpInfoReadDoneOutputLatch | kNTIDGxfpInfoGpioReady);
    if ((writeDiag.methodMask & kNTIDGxfpPinGhpOk) && writeDiag.hostOwned)
        f |= kNTIDGxfpInfoWriteDoneHostOwned;
    if ((readDiag.methodMask & kNTIDGxfpPinGhpOk) && readDiag.hostOwned)
        f |= kNTIDGxfpInfoReadDoneHostOwned;
    if ((writeDiag.methodMask & kNTIDGxfpPinGgovOk) && writeDiag.outputLatch)
        f |= kNTIDGxfpInfoWriteDoneOutputLatch;
    if ((readDiag.methodMask & kNTIDGxfpPinGgovOk) && readDiag.outputLatch)
        f |= kNTIDGxfpInfoReadDoneOutputLatch;
    if (gpioReady && (writeDiag.methodMask & kNTIDGxfpPinGhpOk) && writeDiag.hostOwned &&
        (readDiag.methodMask & kNTIDGxfpPinGhpOk) && readDiag.hostOwned)
        f |= kNTIDGxfpInfoGpioReady;
    out->flags = f;
    IOLockUnlock(transportLock);
    return kIOReturnSuccess;
}

IOReturn GXFP5130Service::getVersion(NTIDGxfpVersionOut *out) {
    if (!out)
        return kIOReturnBadArgument;
    memset(out, 0, sizeof(*out));
    if (!transportLock)
        return kIOReturnNotReady;

    IOLockLock(transportLock);
    if (!mmioBase || mailboxSize < kMailboxMinSize || !gpioReady) {
        IOLockUnlock(transportLock);
        return kIOReturnNotReady;
    }
    IOReturn gpioRet = prepareGpiosForXfer();
    if (gpioRet != kIOReturnSuccess) {
        IOLockUnlock(transportLock);
        return gpioRet;
    }
    uint8_t reqPayload[] {0x01};
    uint8_t payload[NTID_GXFP_VERSION_RAW_MAX] {};
    uint32_t payloadLen = 0;
    IOReturn ret = cmdXfer(kCmdFirmwareVersion,
                           reqPayload,
                           sizeof(reqPayload),
                           kCmdFirmwareVersion,
                           payload,
                           sizeof(payload),
                           &payloadLen,
                           kDefaultRetryCount,
                           kDefaultRetryDelayUs);
    if (ret == kIOReturnSuccess) {
        if (payloadLen > sizeof(out->raw))
            payloadLen = sizeof(out->raw);
        out->rawLength = payloadLen;
        memcpy(out->raw, payload, payloadLen);
        uint32_t j = 0;
        while (j + 1U < sizeof(out->ascii)) {
            uint8_t ch = j < payloadLen ? payload[j] : 0U;
            if (ch == 0 || ch < 0x20U || ch > 0x7EU)
                break;
            out->ascii[j] = static_cast<char>(ch);
            j++;
        }
        out->ascii[j] = '\0';
        out->asciiLength = j;
        out->asciiValid = j ? 1U : 0U;
    }
    IOLockUnlock(transportLock);
    return ret;
}

IOReturn GXFP5130Service::queryMcuState(NTIDGxfpMcuStateOut *out) {
    if (!out)
        return kIOReturnBadArgument;
    memset(out, 0, sizeof(*out));
    if (!transportLock)
        return kIOReturnNotReady;

    clock_sec_t secs = 0;
    clock_nsec_t nsecs = 0;
    clock_get_calendar_nanotime(&secs, &nsecs);
    uint16_t ts16 = static_cast<uint16_t>(
        (static_cast<uint64_t>(secs % 60U) * 1000ULL) + (static_cast<uint64_t>(nsecs) / 1000000ULL));
    uint8_t trigger[5] {
        0x55,
        static_cast<uint8_t>(ts16 & 0xFFU),
        static_cast<uint8_t>((ts16 >> 8) & 0xFFU),
        0x00,
        0x00,
    };
    uint8_t payload[NTID_GXFP_MCU_STATE_PAYLOAD_MAX] {};
    uint32_t payloadLen = 0;

    IOLockLock(transportLock);
    if (!mmioBase || mailboxSize < kMailboxMinSize || !gpioReady) {
        IOLockUnlock(transportLock);
        return kIOReturnNotReady;
    }
    IOReturn gpioRet = prepareGpiosForXfer();
    if (gpioRet != kIOReturnSuccess) {
        IOLockUnlock(transportLock);
        return gpioRet;
    }
    IOReturn ret = cmdXfer(kCmdTriggerMcuState,
                           trigger,
                           sizeof(trigger),
                           kCmdQueryMcuState,
                           payload,
                           sizeof(payload),
                           &payloadLen,
                           kDefaultRetryCount,
                           kDefaultRetryDelayUs);
    if (ret == kIOReturnSuccess) {
        out->payloadLength = payloadLen;
        uint32_t rawLen = payloadLen < sizeof(out->raw) ? payloadLen : static_cast<uint32_t>(sizeof(out->raw));
        out->rawLength = rawLen;
        memcpy(out->raw, payload, rawLen);
        if (payloadLen < NTID_GXFP_MCU_STATE_LEN) {
            ret = kIOReturnBadArgument;
        } else {
            out->version = payload[0];
            out->rawStateFlags = payload[1];
            uint32_t stateFlags = 0;
            if (payload[1] & 0x01U)
                stateFlags |= kNTIDGxfpMcuPovValid;
            if (payload[1] & 0x02U)
                stateFlags |= kNTIDGxfpMcuTlsConnected;
            if (payload[1] & 0x04U)
                stateFlags |= kNTIDGxfpMcuTlsUsed;
            if (payload[1] & 0x08U)
                stateFlags |= kNTIDGxfpMcuLocked;
            out->flags = stateFlags;
            memcpy(out->stateReserved, payload + 2, sizeof(out->stateReserved));
        }
    }
    IOLockUnlock(transportLock);
    return ret;
}

IOReturn GXFP5130Service::readRaw(const NTIDGxfpRawReadIn *in, NTIDGxfpRawReadOut *out) {
    if (!in || !out)
        return kIOReturnBadArgument;
    memset(out, 0, sizeof(*out));
    if (!transportLock)
        return kIOReturnNotReady;
    uint32_t offset = in->offset;
    uint32_t length = in->length;
    if ((offset & 7U) || (length & 7U) || length == 0 || length > NTID_GXFP_RAW_CHUNK_MAX)
        return kIOReturnBadArgument;

    IOLockLock(transportLock);
    if (!mmioBase || offset > mailboxSize || length > mailboxSize - offset) {
        IOLockUnlock(transportLock);
        return kIOReturnBadArgument;
    }
    IOReturn ret = mmioReadQwords(offset, out->data, length);
    if (ret == kIOReturnSuccess)
        out->length = length;
    IOLockUnlock(transportLock);
    return ret;
}

IOReturn GXFP5130Service::writeRaw(const NTIDGxfpRawWriteIn *in) {
    if (!in)
        return kIOReturnBadArgument;
    if (!transportLock)
        return kIOReturnNotReady;
    uint32_t offset = in->offset;
    uint32_t length = in->length;
    if ((offset & 7U) || (length & 7U) || length == 0 || length > kTxMax || offset > kTxMax ||
        length > kTxMax - offset)
        return kIOReturnBadArgument;

    IOLockLock(transportLock);
    if (!mmioBase || offset > mailboxSize || length > mailboxSize - offset) {
        IOLockUnlock(transportLock);
        return kIOReturnBadArgument;
    }
    // Diagnostic TX-window write only: intentionally does not pulse write-done or talk to the sensor.
    IOReturn ret = mmioWriteQwords(offset, in->data, length);
    IOLockUnlock(transportLock);
    return ret;
}

IOReturn GXFP5130Service::sendMp(const NTIDGxfpSendMpIn *in) {
    if (!in)
        return kIOReturnBadArgument;
    if (in->payloadLength > NTID_GXFP_MP_TX_PAYLOAD_MAX || in->mpType > 0xFFU)
        return kIOReturnBadArgument;
    if (!transportLock)
        return kIOReturnNotReady;

    IOLockLock(transportLock);
    if (!mmioBase || mailboxSize < kMailboxMinSize || !gpioReady || !mpFrameBuf) {
        IOLockUnlock(transportLock);
        return kIOReturnNotReady;
    }
    uint32_t mpLen = 0;
    if (!buildMpFrame(static_cast<uint8_t>(in->mpType),
                      in->payload,
                      in->payloadLength,
                      mpFrameBuf,
                      kTxMax,
                      &mpLen)) {
        IOLockUnlock(transportLock);
        return kIOReturnBadArgument;
    }
    IOReturn ret = prepareGpiosForXfer();
    if (ret == kIOReturnSuccess)
        ret = espiWrite(mpFrameBuf, mpLen);
    IOLockUnlock(transportLock);
    return ret;
}

IOReturn GXFP5130Service::receiveMp(NTIDGxfpReceiveMpOut *out) {
    if (!out)
        return kIOReturnBadArgument;
    memset(out, 0, sizeof(*out));
    if (!transportLock || !rxFrameBuf)
        return kIOReturnNotReady;

    IOLockLock(transportLock);
    if (!mmioBase || mailboxSize < kMailboxMinSize || !gpioReady) {
        IOLockUnlock(transportLock);
        return kIOReturnNotReady;
    }
    uint32_t frameLen = 0;
    IOReturn ret = espiRead(rxFrameBuf, NTID_GXFP_MP_FRAME_MAX, &frameLen);
    if (ret == kIOReturnSuccess) {
        if (frameLen < 4U) {
            ret = kIOReturnBadMessageID;
        } else {
            uint8_t flagsByte = rxFrameBuf[0];
            uint8_t type = static_cast<uint8_t>(flagsByte >> 4);
            uint16_t mpLen = readLe16(rxFrameBuf + 1);
            uint8_t expectedCk = static_cast<uint8_t>(flagsByte + rxFrameBuf[1] + rxFrameBuf[2]);
            bool headOk = (type == kMpTypeA || type == kMpTypeB || type == kMpTypeC) &&
                          static_cast<uint32_t>(mpLen) < kMpLenMax && rxFrameBuf[3] == expectedCk &&
                          (4U + static_cast<uint32_t>(mpLen)) == frameLen;
            if (!headOk) {
                ret = kIOReturnBadMessageID;
            } else {
                rxFrameLength = frameLen;
                out->flags = flagsByte;
                out->mpType = type;
                out->mpLength = mpLen;
                out->frameLength = frameLen;
            }
        }
        if (ret != kIOReturnSuccess)
            rxFrameLength = 0;
    } else {
        rxFrameLength = 0;
    }
    IOLockUnlock(transportLock);
    return ret;
}

IOReturn GXFP5130Service::readRx(const NTIDGxfpReadRxIn *in, NTIDGxfpReadRxOut *out) {
    if (!in || !out)
        return kIOReturnBadArgument;
    memset(out, 0, sizeof(*out));
    if (!transportLock || !rxFrameBuf)
        return kIOReturnNotReady;
    uint32_t offset = in->offset;
    uint32_t length = in->length;
    if (length == 0 || length > NTID_GXFP_READ_CHUNK_MAX)
        return kIOReturnBadArgument;

    IOLockLock(transportLock);
    if (rxFrameLength == 0 || offset > rxFrameLength || length > rxFrameLength - offset) {
        IOLockUnlock(transportLock);
        return kIOReturnBadArgument;
    }
    memcpy(out->data, rxFrameBuf + offset, length);
    out->length = length;
    IOLockUnlock(transportLock);
    return kIOReturnSuccess;
}

IOReturn GXFP5130Service::flushRx() {
    if (!transportLock || !rxFrameBuf)
        return kIOReturnNotReady;
    IOLockLock(transportLock);
    memset(rxFrameBuf, 0, NTID_GXFP_MP_FRAME_MAX);
    rxFrameLength = 0;
    IOLockUnlock(transportLock);
    return kIOReturnSuccess;
}
