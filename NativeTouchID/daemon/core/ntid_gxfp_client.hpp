//
// ntid_gxfp_client.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_GXFP_CLIENT_HPP
#define NTID_GXFP_CLIENT_HPP

#include <IOKit/IOKitLib.h>
#include <stdint.h>

#include "NativeTouchIDGxfpShared.h"

class NTIDGxfpClient {
public:
    NTIDGxfpClient() = default;
    ~NTIDGxfpClient();

    NTIDGxfpClient(const NTIDGxfpClient &) = delete;
    NTIDGxfpClient &operator=(const NTIDGxfpClient &) = delete;

    bool open(IOReturn *errOut = nullptr);
    void close();
    bool isOpen() const { return connect_ != IO_OBJECT_NULL; }

    IOReturn getInfo(NTIDGxfpInfoOut &out);
    IOReturn getVersion(NTIDGxfpVersionOut &out);
    IOReturn queryMcuState(NTIDGxfpMcuStateOut &out);
    IOReturn readRaw(uint32_t offset, uint32_t length, NTIDGxfpRawReadOut &out);
    IOReturn writeRaw(const NTIDGxfpRawWriteIn &in);
    IOReturn sendMp(uint32_t mpType, const uint8_t *payload, uint32_t payloadLength);
    IOReturn receiveMp(NTIDGxfpReceiveMpOut &out);
    IOReturn readRx(uint32_t offset, uint32_t length, NTIDGxfpReadRxOut &out);
    IOReturn flushRx();

private:
    io_connect_t connect_ {IO_OBJECT_NULL};
};

#endif
