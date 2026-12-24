//
// NTIDSPIBridge.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "NTIDSPIBridge.hpp"

#include <Headers/plugin_start.hpp>
#include <IOKit/IODeviceTreeSupport.h>
#include <kern/clock.h>
#include <kern/task.h>
#include <libkern/OSByteOrder.h>

#include "NTIDACPIGPIO.hpp"
#include "NTIDACPIResources.hpp"
#include "NTIDIntelLpssSPI.hpp"

namespace {

bool rejectSPI(IOService *provider, const char *reason, IOReturn status) {
    SYSLOG("spi", "SPI bridge on %s: %s (0x%x)", provider->getName(), reason, status);
    return false;
}

struct MMIOPort {
    volatile void *address;
    uint32_t read(uint32_t offset) const { return OSReadLittleInt32(address, offset); }
    void write(uint32_t offset, uint32_t value) { OSWriteLittleInt32(address, offset, value); }
    void delayUs(unsigned us) { IODelay(us); }
    uint64_t deadlineUs(unsigned us) const {
        uint64_t end;
        clock_interval_to_deadline(us, kMicrosecondScale, &end);
        return end;
    }
    bool expired(uint64_t end) const { return mach_absolute_time() >= end; }
};

bool deviceHasACPIID(IOACPIPlatformDevice *device, const char *id) {
    auto matches = [&](const char *key) {
        auto *data = OSDynamicCast(OSData, device->getProperty(key));
        return data && ntidACPIContainsID(data->getBytesNoCopy(), data->getLength(), id);
    };
    return matches("name") || matches("compatible");
}

bool deviceMatchesAnyID(IOACPIPlatformDevice *device, OSArray *ids) {
    if (!ids)
        return false;
    const unsigned count = ids->getCount();
    for (unsigned i = 0; i < count; ++i) {
        auto *hid = OSDynamicCast(OSString, ids->getObject(i));
        if (hid && deviceHasACPIID(device, hid->getCStringNoCopy()))
            return true;
    }
    return false;
}

bool matchConfiguredSensor(IOACPIPlatformDevice *device,
                           OSDictionary *sensors,
                           char *matchedID,
                           size_t matchedIDSize,
                           char *fallbackField,
                           size_t fallbackFieldSize) {
    if (!sensors)
        return false;
    OSCollectionIterator *iter = OSCollectionIterator::withCollection(sensors);
    if (!iter)
        return false;
    bool found = false;
    while (auto *key = OSDynamicCast(OSSymbol, iter->getNextObject())) {
        const char *acpiID = key->getCStringNoCopy();
        if (!acpiID || !acpiID[0] || !deviceHasACPIID(device, acpiID))
            continue;
        strlcpy(matchedID, acpiID, matchedIDSize);
        fallbackField[0] = 0;
        if (auto *entry = OSDynamicCast(OSDictionary, sensors->getObject(key))) {
            if (auto *field = OSDynamicCast(OSString, entry->getObject("FallbackResetField")))
                strlcpy(fallbackField, field->getCStringNoCopy(), fallbackFieldSize);
        }
        found = true;
        break;
    }
    iter->release();
    return found;
}

template <typename Match>
IOACPIPlatformDevice *copyUniqueChild(IOACPIPlatformDevice *bus, Match matches, bool exclusive = false) {
    OSIterator *iterator = bus->getChildIterator(gIOACPIPlane);
    if (!iterator)
        return nullptr;
    IOACPIPlatformDevice *found = nullptr;
    while (OSObject *obj = iterator->getNextObject()) {
        auto *child = OSDynamicCast(IOACPIPlatformDevice, obj);
        if (!child)
            continue;
        const bool match = matches(child);
        if (!match && !exclusive)
            continue;
        if (!match || found) {
            OSSafeReleaseNULL(found);
            break;
        }
        found = child;
        found->retain();
    }
    if (!iterator->isValid())
        OSSafeReleaseNULL(found);
    iterator->release();
    return found;
}

}

OSDefineMetaClassAndStructors(NTIDSPIBridge, IOService)

    bool NTIDSPIBridge::locate(IOPCIDevice *controller) {
    auto *sensors = OSDynamicCast(OSDictionary, getProperty("NTIDSPISensors"));
    if (!sensors)
        return false;
    config.pciID = controller->configRead32(kIOPCIConfigVendorID);
    baseHz = NTIDLPSS::baseClockHz(config.pciID);
    if (!baseHz)
        return false;
    auto *spi = OSDynamicCast(IOACPIPlatformDevice, controller->getProperty("acpi-device"));
    if (!spi)
        return false;
    char matchedID[sizeof(config.acpiID)] {};
    char resetField[sizeof(fallbackResetField)] {};
    sensor = copyUniqueChild(
        spi,
        [&](IOACPIPlatformDevice *dev) {
            return matchConfiguredSensor(dev, sensors, matchedID, sizeof(matchedID), resetField, sizeof(resetField));
        },
        true);
    if (!sensor || !matchedID[0])
        return false;

    strlcpy(config.acpiID, matchedID, sizeof(config.acpiID));
    strlcpy(fallbackResetField, resetField, sizeof(fallbackResetField));
    const IOReturn ret = configure();
    return ret == kIOReturnSuccess || rejectSPI(controller, "invalid or disabled ACPI sensor", ret);
}

IOReturn NTIDSPIBridge::configure() {
    auto *spi = sensor->getParentEntry(gIOACPIPlane);
    auto *bridge = spi ? spi->getParentEntry(gIOACPIPlane) : nullptr;
    if (!bridge)
        return kIOReturnNoDevice;
    auto *parent = OSDynamicCast(IOACPIPlatformDevice, bridge->getParentEntry(gIOACPIPlane));
    if (!scope && parent) {
        scope = parent;
        scope->retain();
    }
    if (parent != scope)
        return kIOReturnNoDevice;
    if (sensor->validateObject("_STA") == kIOReturnSuccess) {
        UInt32 status = 0;
        if (sensor->evaluateInteger("_STA", &status) != kIOReturnSuccess || (status & 3U) != 3U)
            return kIOReturnNotReady;
    }
    int length = sizeof(config.acpiPath);
    if (!sensor->getPath(config.acpiPath, &length, gIOACPIPlane))
        return kIOReturnNoSpace;

    OSObject *obj = nullptr;
    const IOReturn ret = sensor->evaluateObject("_CRS", &obj);
    auto *data = ret == kIOReturnSuccess ? OSDynamicCast(OSData, obj) : nullptr;
    auto *gpioIDs = OSDynamicCast(OSArray, getProperty("NTIDGPIOControllers"));
    auto *gpio =
        data && scope
            ? copyUniqueChild(scope, [&](IOACPIPlatformDevice *dev) { return deviceMatchesAnyID(dev, gpioIDs); })
            : nullptr;
    NTIDACPI::ResourceSources names {scope ? scope->getName(gIOACPIPlane) : nullptr,
                                     bridge->getName(gIOACPIPlane),
                                     spi->getName(gIOACPIPlane),
                                     gpio ? gpio->getName(gIOACPIPlane) : nullptr};
    const auto *bytes = data ? static_cast<const uint8_t *>(data->getBytesNoCopy()) : nullptr;
    const bool valid = (ret != kIOReturnSuccess || bytes) &&
                       NTIDACPI::parseResources(bytes, data ? data->getLength() : 0, names, config);
    OSSafeReleaseNULL(gpio);
    OSSafeReleaseNULL(obj);
    configured = valid;
    return valid ? kIOReturnSuccess : kIOReturnBadMedia;
}

IOReturn NTIDSPIBridge::queryResetInfo(NTIDSPIInfo *info, uint32_t resetFlags, uint32_t pulseMs) {
    NTIDSPIInfo current = config;
    if (scope) {
        if (!(current.flags & kNTIDSPIFromCRS) && fallbackResetField[0])
            NTIDACPI::resolveFallbackResetPin(scope, fallbackResetField, current);
        else if (current.outputPin != UINT16_MAX) {
            UInt32 encoded = 0;
            if (NTIDACPI::resolveGPIOPad(scope, current.outputPin, encoded))
                current.resetPad = encoded;
        }
    }
    OSNumber *pad = current.resetPad == UINT32_MAX ? nullptr : OSNumber::withNumber(current.resetPad, 32);
    if (NTIDACPI::canPulseReset(scope, pad, current.outputPin))
        current.flags |= kNTIDSPIResetAvailable;
    IOReturn ret = kIOReturnSuccess;
    if (info) {
        eligiblePad = (current.flags & kNTIDSPIResetAvailable) ? current.resetPad : UINT32_MAX;
        *info = current;
    } else if ((current.flags & kNTIDSPIResetAvailable) && current.resetPad == eligiblePad) {
        ret = NTIDACPI::pulseReset(scope, pad, (resetFlags & kNTIDSPIResetActiveHigh) != 0, pulseMs);
    } else {
        ret = kIOReturnNotPermitted;
    }
    OSSafeReleaseNULL(pad);
    return ret;
}

IOService *NTIDSPIBridge::probe(IOService *provider, SInt32 *score) {
    auto *controller = OSDynamicCast(IOPCIDevice, provider);
    if (!controller || !ADDPR(startSuccess))
        return nullptr;
    DBGLOG("spi",
           "SPI bridge probe on PCI %02x:%02x.%x",
           controller->getBusNumber(),
           controller->getDeviceNumber(),
           controller->getFunctionNumber());
    if (!locate(controller))
        return nullptr;
    return IOService::probe(provider, score);
}

bool NTIDSPIBridge::start(IOService *provider) {
    auto *controller = OSDynamicCast(IOPCIDevice, provider);
    if (!controller || !sensor || !config.acpiID[0] || !IOService::start(provider))
        return rejectSPI(provider, "cannot start SPI bridge", kIOReturnNotReady);
    lock = IOLockAlloc();
    if (!lock || !provider->open(this)) {
        IOService::stop(provider);
        return rejectSPI(provider, "cannot open PCI controller", lock ? kIOReturnBusy : kIOReturnNoMemory);
    }
    pci = controller;
    static IOPMPowerState states[] {
        {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
        {1, kIOPMPowerOn | kIOPMDeviceUsable, kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0},
    };
    PMinit();
    provider->joinPMtree(this);
    const IOReturn status = registerPowerDriver(this, states, 2);
    if (status != kIOReturnSuccess) {
        stop(provider);
        return rejectSPI(provider, "power registration failed", status);
    }

    setProperty(NTID_SPI_PROP_HARDWARE_ID, config.acpiID);
    setProperty(NTID_SPI_PROP_ACPI_PATH, config.acpiPath);
    NTIDSPIInfo initial {};
    if (queryResetInfo(&initial) == kIOReturnSuccess)
        setProperty(NTID_SPI_PROP_RESET_AVAILABLE, (initial.flags & kNTIDSPIResetAvailable) != 0);
    registerService();
    return true;
}

void NTIDSPIBridge::stop(IOService *provider) {
    IOLockLock(lock);
    pci = nullptr;
    awake = false;
    IOLockUnlock(lock);
    PMstop();
    provider->close(this);
    IOService::stop(provider);
}

void NTIDSPIBridge::free() {
    OSSafeReleaseNULL(sensor);
    OSSafeReleaseNULL(scope);
    if (lock)
        IOLockFree(lock);
    IOService::free();
}

IOReturn NTIDSPIBridge::setPowerState(unsigned long state, IOService *device) {
    if (device == this) {
        IOLockLock(lock);
        awake = state != 0 && pci;
        if (!awake) {
            eligiblePad = UINT32_MAX;
            configured = false;
            ++generation;
        }
        IOLockUnlock(lock);
    }
    return kIOPMAckImplied;
}

IOReturn NTIDSPIBridge::perform(uint64_t &clientGeneration, NTIDSPIOperation &op) {
    if (!IOLockTryLock(lock))
        return kIOReturnBusy;
    IOReturn ret = kIOReturnNotReady;
    if (awake && pci && !isInactive()) {
        if (op.selector == kNTIDSPIInfo) {
            ret = configured ? kIOReturnSuccess : configure();
            if (ret == kIOReturnSuccess) {
                clientGeneration = generation;
                ret = queryResetInfo(op.info);
            }
        } else if (configured && clientGeneration == generation) {
            if (op.selector == kNTIDSPIReset)
                ret = queryResetInfo(nullptr, op.flags, op.speed);
            else if (op.speed > config.maxClockHz)
                ret = kIOReturnBadArgument;
            else
                ret = transfer(op);
        }
    }
    IOLockUnlock(lock);
    return ret;
}

IOReturn NTIDSPIBridge::transfer(const NTIDSPIOperation &op) {
    IOByteCount pm = 0;
    if (pci->extendedFindPCICapability(kIOPCIPowerManagementCapability, &pm) &&
        (pci->extendedConfigRead16(pm + 4) & kPCIPMCSPowerStateMask) != kPCIPMCSPowerStateD0)
        return kIOReturnNotReady;
    const UInt16 command = pci->configRead16(kIOPCIConfigCommand);
    if (command == 0xffffU || pci->configRead32(kIOPCIConfigVendorID) != config.pciID)
        return kIOReturnNoDevice;
    if (!(command & kIOPCICommandMemorySpace))
        pci->setMemoryEnable(true);
    IOReturn ret = kIOReturnNotReady;
    const UInt16 enabled = pci->configRead16(kIOPCIConfigCommand);
    auto *mapping = (enabled != 0xffffU && (enabled & kIOPCICommandMemorySpace))
                        ? pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress0, kIOMapInhibitCache)
                        : nullptr;
    if (mapping && mapping->getLength() >= 0x300 && mapping->getVirtualAddress()) {
        MMIOPort io {reinterpret_cast<volatile void *>(mapping->getVirtualAddress())};
        NTIDLPSS::SPIController<MMIOPort> bus(io);
        const uint8_t mode = static_cast<uint8_t>((op.flags & kNTIDSPIModeMask) >> kNTIDSPIModeShift);
        ret = bus.prepare(baseHz, op.speed, config.chipSelect, mode, (op.flags & kNTIDSPICSHigh) != 0);
        if (ret == kIOReturnSuccess)
            ret = bus.exchange(op.buffer, op.buffer, op.size);
    }
    OSSafeReleaseNULL(mapping);
    if (!(command & kIOPCICommandMemorySpace))
        pci->setMemoryEnable(false);
    return ret;
}

OSDefineMetaClassAndStructors(NTIDSPIBridgeClient, IOUserClient)

    bool NTIDSPIBridgeClient::initWithTask(task_t task, void *security, UInt32 type, OSDictionary *properties) {
    return task &&
           type == NTID_SPI_CLIENT_TYPE &&
           clientHasPrivilege(task, kIOClientPrivilegeAdministrator) == kIOReturnSuccess &&
           IOUserClient::initWithTask(task, security, type, properties);
}

bool NTIDSPIBridgeClient::start(IOService *provider) {
    if (!IOUserClient::start(provider))
        return false;
    if (provider->open(this))
        return true;
    IOUserClient::stop(provider);
    return false;
}

void NTIDSPIBridgeClient::stop(IOService *provider) {
    provider->close(this);
    IOUserClient::stop(provider);
}

IOReturn NTIDSPIBridgeClient::clientClose() {
    if (!isInactive())
        terminate();
    return kIOReturnSuccess;
}

IOReturn NTIDSPIBridgeClient::externalMethod(
    uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *, OSObject *, void *) {
    static const IOExternalMethodDispatch methods[] {
        {invoke, 0, 0, 0, sizeof(NTIDSPIInfo)},
        {invoke, 2, kIOUCVariableStructureSize, 0, kIOUCVariableStructureSize},
        {invoke, 2, 0, 0, 0},
    };
    if (selector >= arrsize(methods))
        return kIOReturnUnsupported;
    return IOUserClient::externalMethod(
        selector, args, const_cast<IOExternalMethodDispatch *>(&methods[selector]), this, nullptr);
}

IOReturn NTIDSPIBridgeClient::invoke(OSObject *target, void *, IOExternalMethodArguments *args) {
    auto *client = OSDynamicCast(NTIDSPIBridgeClient, target);
    if (!client || client->isInactive() || !args)
        return kIOReturnBadArgument;
    NTIDSPIOperation op {args->selector};
    NTIDSPIInfo info {};
    auto *input = args->structureInputDescriptor;
    auto *output = args->structureOutputDescriptor;
    size_t rxSize = 0;

    if (op.selector == kNTIDSPIInfo) {
        if (!args->structureOutput)
            return kIOReturnBadArgument;
        op.info = &info;
    } else if (op.selector == kNTIDSPIReset) {
        if (!ntidValidSPIReset(args->scalarInput[0], args->scalarInput[1]))
            return kIOReturnBadArgument;
        op.flags = static_cast<uint32_t>(args->scalarInput[0]);
        op.speed = static_cast<uint32_t>(args->scalarInput[1]);
    } else if (op.selector == kNTIDSPITransfer) {
        const size_t txSize = input ? input->getLength() : args->structureInputSize;
        rxSize = output ? output->getLength() : args->structureOutputSize;
        if ((!input && !args->structureInput) ||
            (rxSize && !output && !args->structureOutput) ||
            !ntidValidSPITransfer(args->scalarInput[0], args->scalarInput[1], txSize, rxSize))
            return kIOReturnBadArgument;
        op.flags = static_cast<uint32_t>(args->scalarInput[0]);
        op.speed = static_cast<uint32_t>(args->scalarInput[1]);
        op.size = txSize > rxSize ? txSize : rxSize;
        op.buffer = static_cast<uint8_t *>(IOMalloc(op.size));
        if (!op.buffer)
            return kIOReturnNoMemory;
        if (txSize < op.size)
            memset(op.buffer + txSize, 0, op.size - txSize);
        if (input) {
            IOReturn prep = input->prepare();
            if (prep != kIOReturnSuccess) {
                IOFree(op.buffer, op.size);
                return prep;
            }
            const bool copied = input->readBytes(0, op.buffer, txSize) == txSize;
            prep = input->complete();
            if (!copied || prep != kIOReturnSuccess) {
                IOFree(op.buffer, op.size);
                return copied ? prep : kIOReturnIOError;
            }
        } else {
            memcpy(op.buffer, args->structureInput, txSize);
        }
    }

    IORegistryEntry *entry = client->copyParentEntry(gIOServicePlane);
    auto *owner = OSDynamicCast(NTIDSPIBridge, entry);
    IOReturn ret = owner ? owner->perform(client->generation, op) : kIOReturnNoDevice;
    OSSafeReleaseNULL(entry);

    if (op.buffer) {
        if (ret == kIOReturnSuccess && rxSize) {
            if (output) {
                ret = output->prepare();
                if (ret == kIOReturnSuccess) {
                    const bool copied = output->writeBytes(0, op.buffer, rxSize) == rxSize;
                    ret = output->complete();
                    if (!copied)
                        ret = kIOReturnIOError;
                    args->structureOutputDescriptorSize = copied ? static_cast<uint32_t>(rxSize) : 0;
                }
            } else {
                memcpy(args->structureOutput, op.buffer, rxSize);
            }
        }
        IOFree(op.buffer, op.size);
    } else if (ret == kIOReturnSuccess && op.info) {
        memcpy(args->structureOutput, &info, sizeof(info));
    }
    return ret;
}
