//
// ntid_gxfp_client.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_gxfp_client.hpp"

#include <string.h>

NTIDGxfpClient::~NTIDGxfpClient() { close(); }

bool NTIDGxfpClient::open(IOReturn *errOut) {
    if (errOut)
        *errOut = kIOReturnSuccess;
    if (connect_ != IO_OBJECT_NULL)
        return true;

    CFMutableDictionaryRef matching = IOServiceMatching(NTID_GXFP_SERVICE_NAME);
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

    kern_return_t kr = IOServiceOpen(service, mach_task_self(), NTID_GXFP_USER_CLIENT_TYPE, &connect_);
    IOObjectRelease(service);
    if (kr != KERN_SUCCESS) {
        connect_ = IO_OBJECT_NULL;
        if (errOut)
            *errOut = kr;
        return false;
    }
    return true;
}

void NTIDGxfpClient::close() {
    if (connect_ != IO_OBJECT_NULL) {
        IOServiceClose(connect_);
        connect_ = IO_OBJECT_NULL;
    }
}

IOReturn NTIDGxfpClient::getInfo(NTIDGxfpInfoOut &out) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    memset(&out, 0, sizeof(out));
    size_t outSize = sizeof(out);
    kern_return_t kr = IOConnectCallStructMethod(connect_, kNTIDGxfpMethodGetInfo, nullptr, 0, &out, &outSize);
    if (kr != KERN_SUCCESS)
        return kr;
    if (outSize != sizeof(out) || out.abiVersion != NTID_GXFP_ABI_VERSION)
        return kIOReturnUnsupported;
    return kIOReturnSuccess;
}

IOReturn NTIDGxfpClient::getVersion(NTIDGxfpVersionOut &out) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    memset(&out, 0, sizeof(out));
    size_t outSize = sizeof(out);
    kern_return_t kr = IOConnectCallStructMethod(connect_, kNTIDGxfpMethodGetVersion, nullptr, 0, &out, &outSize);
    if (kr != KERN_SUCCESS)
        return kr;
    if (outSize != sizeof(out))
        return kIOReturnUnsupported;
    return kIOReturnSuccess;
}

IOReturn NTIDGxfpClient::queryMcuState(NTIDGxfpMcuStateOut &out) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    memset(&out, 0, sizeof(out));
    size_t outSize = sizeof(out);
    kern_return_t kr = IOConnectCallStructMethod(connect_, kNTIDGxfpMethodQueryMcuState, nullptr, 0, &out, &outSize);
    if (kr != KERN_SUCCESS)
        return kr;
    if (outSize != sizeof(out))
        return kIOReturnUnsupported;
    return kIOReturnSuccess;
}

IOReturn NTIDGxfpClient::readRaw(uint32_t offset, uint32_t length, NTIDGxfpRawReadOut &out) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    NTIDGxfpRawReadIn in {};
    in.offset = offset;
    in.length = length;
    memset(&out, 0, sizeof(out));
    size_t outSize = sizeof(out);
    kern_return_t kr = IOConnectCallStructMethod(
        connect_, kNTIDGxfpMethodReadRaw, &in, sizeof(in), &out, &outSize);
    if (kr != KERN_SUCCESS)
        return kr;
    if (outSize != sizeof(out))
        return kIOReturnUnsupported;
    return kIOReturnSuccess;
}

IOReturn NTIDGxfpClient::writeRaw(const NTIDGxfpRawWriteIn &in) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    return IOConnectCallStructMethod(connect_, kNTIDGxfpMethodWriteRaw, &in, sizeof(in), nullptr, nullptr);
}

IOReturn NTIDGxfpClient::sendMp(uint32_t mpType, const uint8_t *payload, uint32_t payloadLength) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    if (payloadLength > NTID_GXFP_MP_TX_PAYLOAD_MAX || (payloadLength != 0 && !payload))
        return kIOReturnBadArgument;
    NTIDGxfpSendMpIn in {};
    in.mpType = mpType;
    in.payloadLength = payloadLength;
    if (payloadLength != 0)
        memcpy(in.payload, payload, payloadLength);
    return IOConnectCallStructMethod(connect_, kNTIDGxfpMethodSendMp, &in, sizeof(in), nullptr, nullptr);
}

IOReturn NTIDGxfpClient::receiveMp(NTIDGxfpReceiveMpOut &out) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    memset(&out, 0, sizeof(out));
    size_t outSize = sizeof(out);
    kern_return_t kr =
        IOConnectCallStructMethod(connect_, kNTIDGxfpMethodReceiveMp, nullptr, 0, &out, &outSize);
    if (kr != KERN_SUCCESS)
        return kr;
    if (outSize != sizeof(out))
        return kIOReturnUnsupported;
    return kIOReturnSuccess;
}

IOReturn NTIDGxfpClient::readRx(uint32_t offset, uint32_t length, NTIDGxfpReadRxOut &out) {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    if (length == 0 || length > NTID_GXFP_READ_CHUNK_MAX)
        return kIOReturnBadArgument;
    NTIDGxfpReadRxIn in {};
    in.offset = offset;
    in.length = length;
    memset(&out, 0, sizeof(out));
    size_t outSize = sizeof(out);
    kern_return_t kr =
        IOConnectCallStructMethod(connect_, kNTIDGxfpMethodReadRx, &in, sizeof(in), &out, &outSize);
    if (kr != KERN_SUCCESS)
        return kr;
    if (outSize != sizeof(out))
        return kIOReturnUnsupported;
    return kIOReturnSuccess;
}

IOReturn NTIDGxfpClient::flushRx() {
    if (connect_ == IO_OBJECT_NULL)
        return kIOReturnNotOpen;
    return IOConnectCallStructMethod(connect_, kNTIDGxfpMethodFlushRx, nullptr, 0, nullptr, nullptr);
}
