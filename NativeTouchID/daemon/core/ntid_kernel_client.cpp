//
// ntid_kernel_client.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_kernel_client.hpp"

#include <string.h>

NTIDKernelClient::~NTIDKernelClient() { close(); }

bool NTIDKernelClient::open(IOReturn *errOut) {
    if (errOut)
        *errOut = kIOReturnSuccess;
    if (connect_ != IO_OBJECT_NULL)
        return true;

    CFMutableDictionaryRef matching = IOServiceMatching(NTID_SERVICE_NAME);
    if (!matching) {
        if (errOut)
            *errOut = kIOReturnNoMemory;
        return false;
    }

    io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, matching);
    if (service == IO_OBJECT_NULL) {
        if (errOut)
            *errOut = kIOReturnNotFound;
        return false;
    }

    kern_return_t kr = IOServiceOpen(service, mach_task_self(), NTID_USER_CLIENT_TYPE, &connect_);
    IOObjectRelease(service);
    if (kr != KERN_SUCCESS) {
        connect_ = IO_OBJECT_NULL;
        if (errOut)
            *errOut = kr;
        return false;
    }
    return true;
}

void NTIDKernelClient::close() {
    if (connect_ != IO_OBJECT_NULL) {
        IOServiceClose(connect_);
        connect_ = IO_OBJECT_NULL;
    }
}

IOReturn NTIDKernelClient::getStatus(NativeTouchIDStatusOut &out) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    size_t outSize = sizeof(out);
    return IOConnectCallStructMethod(connect_, kNTIDMethodGetStatus, nullptr, 0, &out, &outSize);
}

IOReturn NTIDKernelClient::setAvailability(bool available, uint32_t biometryType) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    NativeTouchIDAvailabilityIn in {};
    in.available = available ? 1U : 0U;
    in.biometryType = biometryType;
    return IOConnectCallStructMethod(connect_, kNTIDMethodSetAvailability, &in, sizeof(in), nullptr, nullptr);
}

IOReturn NTIDKernelClient::grantMatchCredential(const NativeTouchIDMatchGrantIn &req, NativeTouchIDMatchGrantOut &out) {
    memset(&out, 0, sizeof(out));
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    size_t outSize = sizeof(out);
    return IOConnectCallStructMethod(connect_, kNTIDMethodGrantMatchCredential, &req, sizeof(req), &out, &outSize);
}

IOReturn NTIDKernelClient::publishEOSBridge(const char *bsdName, const uint8_t mac[6]) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    if (!bsdName || !mac)
        return kIOReturnBadArgument;
    NativeTouchIDEOSBridgeIn in {};
    memcpy(in.macAddress, mac, sizeof(in.macAddress));
    strlcpy(in.bsdName, bsdName, sizeof(in.bsdName));
    return IOConnectCallStructMethod(connect_, kNTIDMethodPublishEOSBridge, &in, sizeof(in), nullptr, nullptr);
}

IOReturn NTIDKernelClient::unpublishEOSBridge() {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    return IOConnectCallStructMethod(connect_, kNTIDMethodUnpublishEOSBridge, nullptr, 0, nullptr, nullptr);
}

IOReturn NTIDKernelClient::clearKeybagCache() {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    return IOConnectCallStructMethod(connect_, kNTIDMethodClearKeybagCache, nullptr, 0, nullptr, nullptr);
}
