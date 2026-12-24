//
// ntid_kernel_client.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_KERNEL_CLIENT_HPP
#define NTID_KERNEL_CLIENT_HPP

#include <IOKit/IOKitLib.h>
#include <stdint.h>

#include "NativeTouchIDShared.h"

class NTIDKernelClient {
public:
    NTIDKernelClient() = default;
    ~NTIDKernelClient();

    NTIDKernelClient(const NTIDKernelClient &) = delete;
    NTIDKernelClient &operator=(const NTIDKernelClient &) = delete;

    bool open(IOReturn *errOut = nullptr);
    void close();
    bool isOpen() const { return connect_ != IO_OBJECT_NULL; }

    IOReturn getStatus(NativeTouchIDStatusOut &out);
    IOReturn setAvailability(bool available, uint32_t biometryType = 1);
    IOReturn grantMatchCredential(const NativeTouchIDMatchGrantIn &req, NativeTouchIDMatchGrantOut &out);
    IOReturn publishEOSBridge(const char *bsdName, const uint8_t mac[6]);
    IOReturn unpublishEOSBridge();
    IOReturn clearKeybagCache();

private:
    io_connect_t connect_ {IO_OBJECT_NULL};
};

#endif
