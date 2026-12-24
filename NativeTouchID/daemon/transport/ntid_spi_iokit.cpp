//
// ntid_spi_iokit.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_spi_iokit.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <sys/sysctl.h>
#include <unistd.h>

#include "NativeTouchIDShared.h"
#include "../core/ntid_cf_util.hpp"

namespace {

constexpr char kACPIPlane[] = "IOACPIPlane";

bool fail(std::string *errorOut, const std::string &message) {
    if (errorOut)
        *errorOut = message;
    return false;
}

bool readPCIIdentifier(io_service_t device, CFStringRef key, uint16_t &out) {
    CFRef<CFTypeRef> value(IORegistryEntryCreateCFProperty(device, key, kCFAllocatorDefault, 0));
    if (!value || CFGetTypeID(value.get()) != CFDataGetTypeID())
        return false;
    auto data = static_cast<CFDataRef>(value.get());
    if (CFDataGetLength(data) != sizeof(uint32_t))
        return false;
    uint32_t id = 0;
    memcpy(&id, CFDataGetBytePtr(data), sizeof(id));
    if (id > UINT16_MAX)
        return false;
    out = static_cast<uint16_t>(id);
    return true;
}

bool entryMatchesACPIID(io_registry_entry_t entry, const char *acpiID) {
    auto matches = [&](CFStringRef key) {
        CFRef<CFTypeRef> value(IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0));
        if (!value || CFGetTypeID(value.get()) != CFDataGetTypeID())
            return false;
        auto data = static_cast<CFDataRef>(value.get());
        return ntidACPIContainsID(CFDataGetBytePtr(data), static_cast<size_t>(CFDataGetLength(data)), acpiID);
    };
    return matches(CFSTR("name")) || matches(CFSTR("compatible"));
}

std::string defaultPCIDriver(io_service_t device) {
    io_iterator_t children = IO_OBJECT_NULL;
    if (IORegistryEntryGetChildIterator(device, kIOServicePlane, &children) != KERN_SUCCESS || !children)
        return "unknown";
    std::string driver = "none";
    while (io_registry_entry_t child = IOIteratorNext(children)) {
        CFRef<CFTypeRef> category(IORegistryEntryCreateCFProperty(child, CFSTR(kIOMatchCategoryKey), nullptr, 0));
        if (category && CFEqual(category.get(), CFSTR(kIODefaultMatchCategoryKey))) {
            io_name_t name {};
            driver = IOObjectGetClass(child, name) == KERN_SUCCESS ? name : "unknown";
            IOObjectRelease(child);
            break;
        }
        IOObjectRelease(child);
    }
    if (!IOIteratorIsValid(children))
        driver = "unknown";
    IOObjectRelease(children);
    return driver;
}

std::string describePCIParent(io_registry_entry_t entry) {
    io_registry_entry_t controller = IO_OBJECT_NULL;
    if (IORegistryEntryGetParentEntry(entry, kACPIPlane, &controller) != KERN_SUCCESS || !controller)
        return {};
    io_string_t path {};
    const bool hasPath = IORegistryEntryGetPath(controller, kACPIPlane, path) == KERN_SUCCESS;
    CFRef<CFTypeRef> adr(IORegistryEntryCreateCFProperty(controller, CFSTR("_ADR"), kCFAllocatorDefault, 0));
    IOObjectRelease(controller);

    std::string result;
    char info[48];
    int64_t address = 0;
    if (cfGetInt64(adr.get(), address) && address >= 0 && address <= UINT32_MAX) {
        snprintf(info, sizeof(info), " _ADR=0x%08x", unsigned(address));
        result = info;
    }
    if (!hasPath)
        return result;

    auto parent = cfString(path);
    auto properties = cfMutableDict();
    CFRef<CFMutableDictionaryRef> match(IOServiceMatching("IOPCIDevice"));
    if (!parent || !properties || !match)
        return result;
    CFDictionarySetValue(properties.get(), CFSTR("acpi-path"), parent.get());
    CFDictionarySetValue(match.get(), CFSTR(kIOPropertyMatchKey), properties.get());
    io_service_t pci = IOServiceGetMatchingService(kIOMainPortDefault, match.release());
    if (!pci)
        return result;

    uint16_t vendor = 0, device = 0;
    if (readPCIIdentifier(pci, CFSTR("vendor-id"), vendor) && readPCIIdentifier(pci, CFSTR("device-id"), device)) {
        snprintf(info, sizeof(info), " parent-pci=%04x:%04x", vendor, device);
        result += info;
        uint16_t subVendor = 0, subDevice = 0;
        if (readPCIIdentifier(pci, CFSTR("subsystem-vendor-id"), subVendor) &&
            readPCIIdentifier(pci, CFSTR("subsystem-id"), subDevice)) {
            snprintf(info, sizeof(info), " subsystem=0x%04x%04x", subDevice, subVendor);
            result += info;
        }
        result += " driver=" + defaultPCIDriver(pci);
    }
    IOObjectRelease(pci);
    return result;
}

std::string missingBridgeDiagnostic(const char *acpiHardwareID) {
    std::string description = NTIDSPIDevice::describeACPI(acpiHardwareID);
    if (description.empty())
        return std::string(acpiHardwareID) + " not detected in ACPI";

    description += " - " NTID_SPI_SERVICE_CLASS " unavailable";
    CFRef<CFStringRef> spi(IOObjectCopyBundleIdentifierForClass(CFSTR(NTID_SPI_SERVICE_CLASS)));
    if (!spi) {
        CFRef<CFStringRef> core(IOObjectCopyBundleIdentifierForClass(CFSTR(NTID_SERVICE_NAME)));
        description +=
            core ? ", SPI bridge class missing (update NativeTouchID.kext)" : ", NativeTouchID.kext not loaded";
    }

    char args[1024];
    size_t size = sizeof(args);
    if (sysctlbyname("kern.bootargs", args, &size, nullptr, 0) == 0 && size && memchr(args, 0, size)) {
        char *state = nullptr;
        for (char *arg = strtok_r(args, " \t", &state); arg; arg = strtok_r(nullptr, " \t", &state)) {
            if (!strcmp(arg, "-ntidoff"))
                return description + ", disabled by -ntidoff";
        }
    }
    return description;
}

}

CFMutableDictionaryRef NTIDSPIDevice::createBridgeMatching(const char *acpiHardwareID) {
    CFRef<CFMutableDictionaryRef> matching(IOServiceMatching(NTID_SPI_SERVICE_CLASS));
    if (!matching)
        return nullptr;
    if (acpiHardwareID && acpiHardwareID[0]) {
        auto props = cfMutableDict();
        auto idStr = cfString(acpiHardwareID);
        if (!props || !idStr)
            return nullptr;
        CFDictionarySetValue(props.get(), CFSTR(NTID_SPI_PROP_HARDWARE_ID), idStr.get());
        CFDictionarySetValue(matching.get(), CFSTR(kIOPropertyMatchKey), props.get());
    }
    return matching.release();
}

std::string NTIDSPIDevice::describeACPI(const char *acpiHardwareID) {
    if (!acpiHardwareID || !acpiHardwareID[0])
        return {};
    io_iterator_t iter = IO_OBJECT_NULL;
    if (IORegistryCreateIterator(kIOMainPortDefault, kACPIPlane, kIORegistryIterateRecursively, &iter) !=
            KERN_SUCCESS ||
        !iter)
        return {};

    std::string info;
    while (io_registry_entry_t entry = IOIteratorNext(iter)) {
        if (!entryMatchesACPIID(entry, acpiHardwareID) || !IOObjectConformsTo(entry, "IOACPIPlatformDevice")) {
            IOObjectRelease(entry);
            continue;
        }
        int64_t status = 0;
        CFRef<CFTypeRef> sta(IORegistryEntryCreateCFProperty(entry, CFSTR("_STA"), kCFAllocatorDefault, 0));
        io_string_t path {};
        info = std::string("ACPI ") + acpiHardwareID;
        const bool active = !cfGetInt64(sta.get(), status) || (status & 3) == 3;
        if (!active)
            info += (status & 1) ? " (disabled in ACPI)" : " (absent in ACPI)";
        if (IORegistryEntryGetPath(entry, kACPIPlane, path) == KERN_SUCCESS)
            info += std::string(" path=") + path;
        info += describePCIParent(entry);
        IOObjectRelease(entry);
        if (active)
            break;
    }
    IOObjectRelease(iter);
    return info;
}

bool NTIDSPIDevice::isBridgePresent(const char *acpiHardwareID, std::string *detailOut) {
    if (detailOut)
        *detailOut = describeACPI(acpiHardwareID);
    CFMutableDictionaryRef matching = createBridgeMatching(acpiHardwareID);
    if (!matching)
        return false;
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, matching);
    if (!svc)
        return false;
    IOObjectRelease(svc);
    return true;
}

bool NTIDSPIDevice::open(const char *acpiHardwareID, std::string *errorOut) {
    close();
    if (geteuid() != 0)
        return fail(errorOut, "SPI transport requires root privileges");
    CFMutableDictionaryRef matching = createBridgeMatching(acpiHardwareID);
    if (!matching)
        return fail(errorOut, "could not create SPI bridge matching dictionary");

    io_iterator_t devices = IO_OBJECT_NULL;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, matching, &devices) != KERN_SUCCESS)
        return fail(errorOut, "could not enumerate SPI bridge services");
    if (!devices)
        return fail(errorOut, missingBridgeDiagnostic(acpiHardwareID));

    io_service_t service = IOIteratorNext(devices);
    io_service_t extra = service ? IOIteratorNext(devices) : IO_OBJECT_NULL;
    const bool valid = IOIteratorIsValid(devices);
    IOObjectRelease(devices);
    if (extra || !valid) {
        if (extra)
            IOObjectRelease(extra);
        if (service)
            IOObjectRelease(service);
        return fail(errorOut,
                    extra ? "multiple matching " NTID_SPI_SERVICE_CLASS " services found"
                          : "SPI bridge services changed during enumeration, retry");
    }
    if (!service)
        return fail(errorOut, missingBridgeDiagnostic(acpiHardwareID));

    IOReturn ret = IOServiceOpen(service, mach_task_self(), NTID_SPI_CLIENT_TYPE, &client_);
    IOObjectRelease(service);
    if (ret == kIOReturnUnsupported || ret == kIOReturnBadArgument) {
        client_ = IO_OBJECT_NULL;
        return fail(errorOut,
                    "SPI transport ABI mismatch; ensure ntidd and NativeTouchID.kext are from the same build");
    }
    if (ret != kIOReturnSuccess) {
        client_ = IO_OBJECT_NULL;
        char buf[80];
        snprintf(buf, sizeof(buf), "failed to open SPI bridge client (0x%x)", ret);
        return fail(errorOut, buf);
    }

    size_t size = sizeof(info_);
    ret = IOConnectCallMethod(client_, kNTIDSPIInfo, nullptr, 0, nullptr, 0, nullptr, nullptr, &info_, &size);
    if (ret != kIOReturnSuccess ||
        size != sizeof(info_) ||
        !info_.maxClockHz ||
        info_.chipSelect > 3 ||
        info_.spiMode > 3 ||
        !memchr(info_.acpiID, 0, sizeof(info_.acpiID)) ||
        !memchr(info_.acpiPath, 0, sizeof(info_.acpiPath))) {
        close();
        char buf[80];
        snprintf(buf, sizeof(buf), "invalid SPI bridge info reply (0x%x)", ret);
        return fail(errorOut, buf);
    }
    return true;
}

void NTIDSPIDevice::close() {
    if (client_ != IO_OBJECT_NULL) {
        IOServiceClose(client_);
        client_ = IO_OBJECT_NULL;
    }
    info_ = NTIDSPIInfo {};
}

std::string NTIDSPIDevice::summary() const {
    char text[512];
    snprintf(text,
             sizeof(text),
             "acpi=%s spi=%04x:%04x path=%s source=%s mode=%u cs=%u default=%s max-hz=%u speed-hz=%u",
             info_.acpiID,
             info_.pciID & 0xffffU,
             info_.pciID >> 16,
             info_.acpiPath,
             (info_.flags & kNTIDSPIFromCRS) ? "_CRS" : "fallback",
             unsigned(info_.spiMode),
             unsigned(info_.chipSelect),
             (info_.flags & kNTIDSPIDefaultHigh) ? "high" : "low",
             info_.maxClockHz,
             std::min(info_.maxClockHz, kNTIDSPIMaxHz));
    std::string out(text);
    if (info_.outputPin != UINT16_MAX)
        out += " output=" + std::to_string(info_.outputPin);
    if (info_.interruptPin != UINT16_MAX)
        out += " irq=" + std::to_string(info_.interruptPin);
    if (info_.resetPad != UINT32_MAX) {
        snprintf(text, sizeof(text), " pad=0x%06x", info_.resetPad);
        out += text;
    }
    return out + (resetAvailable() ? " reset=available" : " reset=unavailable");
}

IOReturn NTIDSPIDevice::transfer(
    const uint8_t *tx, uint8_t *rx, size_t length, uint32_t speedHz, uint8_t spiMode, bool csHigh) const {
    if (client_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    const uint32_t capped = std::min({speedHz ? speedHz : kNTIDSPIMaxHz, info_.maxClockHz, kNTIDSPIMaxHz});
    const uint64_t flags = (csHigh ? kNTIDSPICSHigh : 0U) | (uint64_t(spiMode & 3U) << kNTIDSPIModeShift);
    const uint64_t scalars[] {flags, capped};
    size_t received = rx ? length : 0;
    const IOReturn ret =
        IOConnectCallMethod(client_, kNTIDSPITransfer, scalars, 2, tx, length, nullptr, nullptr, rx, &received);
    if (ret == kIOReturnSuccess && rx && received != length)
        return kIOReturnUnderrun;
    return ret;
}

bool NTIDSPIDevice::reset(bool activeHigh, uint32_t pulseMs, uint32_t settleMs, std::string *errorOut) const {
    if (client_ == IO_OBJECT_NULL)
        return fail(errorOut, "SPI transport is not open");
    if (!resetAvailable())
        return fail(errorOut, "GPIO reset unavailable");
    const uint64_t scalars[] {activeHigh ? kNTIDSPIResetActiveHigh : 0ULL, pulseMs};
    const IOReturn ret =
        IOConnectCallMethod(client_, kNTIDSPIReset, scalars, 2, nullptr, 0, nullptr, nullptr, nullptr, nullptr);
    if (ret != kIOReturnSuccess) {
        char buf[80];
        snprintf(buf, sizeof(buf), "SPI GPIO reset failed (0x%x)", ret);
        return fail(errorOut, buf);
    }
    if (settleMs)
        usleep(settleMs * 1000U);
    return true;
}
