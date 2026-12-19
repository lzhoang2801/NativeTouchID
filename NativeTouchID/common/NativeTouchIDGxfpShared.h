//
// NativeTouchIDGxfpShared.h
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NATIVE_TOUCHID_GXFP_SHARED_H
#define NATIVE_TOUCHID_GXFP_SHARED_H

#include <stdint.h>

#define NTID_GXFP_SERVICE_NAME "GXFP5130Service"
#define NTID_GXFP_USER_CLIENT_TYPE 0x47584650U
#define NTID_GXFP_ABI_VERSION 1U

#define NTID_GXFP_MAILBOX_SIZE 0x1000U
#define NTID_GXFP_RX_OFFSET 0x200U
#define NTID_GXFP_READ_CHUNK_MAX 0xE00U
#define NTID_GXFP_TX_BUFFER_SIZE 0x200U
#define NTID_GXFP_MP_LEN_MAX 0x6C00U
#define NTID_GXFP_VERSION_RAW_MAX 512U
#define NTID_GXFP_VERSION_ASCII_MAX 32U
#define NTID_GXFP_MCU_STATE_PAYLOAD_MAX 256U
#define NTID_GXFP_MCU_STATE_LEN 20U
#define NTID_GXFP_RAW_CHUNK_MAX NTID_GXFP_READ_CHUNK_MAX
// 4-byte MP header + payload must fit in the 0x200 TX window together with
// the 8-byte eSPI wrapper and 8-byte frame alignment.
#define NTID_GXFP_MP_TX_PAYLOAD_MAX 500U
#define NTID_GXFP_MP_FRAME_MAX (4U + NTID_GXFP_MP_LEN_MAX)

enum NTIDGxfpMethod : uint32_t {
    kNTIDGxfpMethodGetInfo = 0,
    kNTIDGxfpMethodGetVersion = 1,
    kNTIDGxfpMethodQueryMcuState = 2,
    kNTIDGxfpMethodReadRaw = 3,
    kNTIDGxfpMethodWriteRaw = 4,
    // Stage 3 bridge (added to ABI v1 without changing methods 0..4):
    // SendMp writes one MP frame to the mailbox and pulses write-done;
    // ReceiveMp performs one synchronous RX read into the kext frame buffer;
    // ReadRx copies the last received MP frame in <= NTID_GXFP_READ_CHUNK_MAX
    // chunks; FlushRx discards the buffered frame state.
    kNTIDGxfpMethodSendMp = 5,
    kNTIDGxfpMethodReceiveMp = 6,
    kNTIDGxfpMethodReadRx = 7,
    kNTIDGxfpMethodFlushRx = 8,
    kNTIDGxfpMethodCount
};

enum NTIDGxfpInfoFlags : uint32_t {
    kNTIDGxfpInfoCrsParsed = 1U << 0,
    kNTIDGxfpInfoMmioMapped = 1U << 1,
    kNTIDGxfpInfoAcpiGpioMethods = 1U << 2,
    kNTIDGxfpInfoWriteDoneHostOwned = 1U << 3,
    kNTIDGxfpInfoReadDoneHostOwned = 1U << 4,
    kNTIDGxfpInfoGpioReady = 1U << 5,
    kNTIDGxfpInfoPinMapGpcl = 1U << 6,
    kNTIDGxfpInfoWriteDoneOutputLatch = 1U << 7,
    kNTIDGxfpInfoReadDoneOutputLatch = 1U << 8,
    kNTIDGxfpInfoBridgeReady = 1U << 9
};

enum NTIDGxfpAcpiPathMode : uint32_t {
    kNTIDGxfpAcpiPathNone = 0,
    // Apple's IOACPIPlatformDevice::evaluateObject accepts only a 4-character
    // ACPI name relative to the device scope. GXFP5130 GPIO methods live under
    // \_SB, so they are evaluated through the \_SB IOACPIPlatformDevice.
    kNTIDGxfpAcpiPathSbScope = 1
};

enum NTIDGxfpPinMethodFlags : uint32_t {
    kNTIDGxfpPinGhpOk = 1U << 0,
    kNTIDGxfpPinGgivOk = 1U << 1,
    kNTIDGxfpPinGgovOk = 1U << 2,
    kNTIDGxfpPinGpc0Ok = 1U << 3,
    kNTIDGxfpPinGpc1Ok = 1U << 4
};

struct NTIDGxfpPinDiag {
    uint32_t rawPin;
    uint32_t encodedPin;
    uint32_t hostOwned;
    uint32_t inputLevel;
    uint32_t outputLatch;
    uint32_t padCfg0;
    uint32_t padCfg1;
    uint32_t methodMask;
    int32_t methodRet[5];
    uint32_t methodValue[5];
};

struct NTIDGxfpAcpiProbe {
    uint32_t scopeResolved;
    char scopeName[16];
    int32_t evalGhp;
    uint32_t evalGhpValue;
    int32_t evalGgrp;
    uint32_t evalGgrpValue;
    int32_t evalGinf;
    uint32_t evalGinfValue;
    int32_t evalGadr;
    uint32_t evalGadrValue;
    int32_t evalGpcl;
    uint32_t evalGpclType;
    uint32_t evalGpclCount;
    int32_t evalSta;
    uint32_t evalStaValue;
};

struct NTIDGxfpInfoOut {
    uint32_t abiVersion;
    uint32_t flags;
    uint32_t mailboxPhysical;
    uint32_t mailboxSize;
    uint32_t acpiPathMode;
    uint32_t reserved[3];
    NTIDGxfpPinDiag writeDone;
    NTIDGxfpPinDiag readDone;
    NTIDGxfpPinDiag irq;
    NTIDGxfpAcpiProbe acpiProbe;
    char providerName[16];
    char providerHid[16];
};

struct NTIDGxfpVersionOut {
    uint32_t rawLength;
    uint32_t asciiLength;
    uint32_t asciiValid;
    uint32_t reserved;
    uint8_t raw[NTID_GXFP_VERSION_RAW_MAX];
    char ascii[NTID_GXFP_VERSION_ASCII_MAX];
};

enum NTIDGxfpMcuStateFlags : uint32_t {
    kNTIDGxfpMcuPovValid = 1U << 0,
    kNTIDGxfpMcuTlsConnected = 1U << 1,
    kNTIDGxfpMcuTlsUsed = 1U << 2,
    kNTIDGxfpMcuLocked = 1U << 3
};

struct NTIDGxfpMcuStateOut {
    uint32_t version;
    uint32_t rawStateFlags;
    uint32_t flags;
    uint32_t payloadLength;
    uint32_t rawLength;
    uint8_t stateReserved[18];
    uint8_t raw[NTID_GXFP_MCU_STATE_PAYLOAD_MAX];
};

struct NTIDGxfpRawReadIn {
    uint32_t offset;
    uint32_t length;
};

struct NTIDGxfpRawReadOut {
    uint32_t length;
    uint32_t reserved;
    uint8_t data[NTID_GXFP_RAW_CHUNK_MAX];
};

struct NTIDGxfpRawWriteIn {
    uint32_t offset;
    uint32_t length;
    uint8_t data[NTID_GXFP_TX_BUFFER_SIZE];
};

struct NTIDGxfpSendMpIn {
    uint32_t mpType;
    uint32_t payloadLength;
    uint32_t reserved;
    uint8_t payload[NTID_GXFP_MP_TX_PAYLOAD_MAX];
};

struct NTIDGxfpReceiveMpOut {
    uint32_t flags;
    uint32_t mpType;
    uint32_t mpLength;
    uint32_t frameLength;
    uint32_t reserved[4];
};

struct NTIDGxfpReadRxIn {
    uint32_t offset;
    uint32_t length;
};

struct NTIDGxfpReadRxOut {
    uint32_t length;
    uint32_t reserved;
    uint8_t data[NTID_GXFP_READ_CHUNK_MAX];
};

#endif
