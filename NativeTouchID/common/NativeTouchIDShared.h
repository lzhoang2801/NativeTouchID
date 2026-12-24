//
// NativeTouchIDShared.h
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NATIVE_TOUCHID_SHARED_H
#define NATIVE_TOUCHID_SHARED_H

#include <stdint.h>

#define NTID_SERVICE_NAME "NativeTouchID"
#define NTID_USER_CLIENT_TYPE 0x4E544944U
#define NTID_ABI_VERSION 3U

#define NTID_MAX_ACM_CONTEXT_LEN 64U
#define NTID_UUID_LEN 16U
#define NTID_DB_HASH_LEN 32U
#define NTID_IF_NAME_MAX 16U

enum NativeTouchIDMethod : uint32_t {
    kNTIDMethodGetStatus = 0,
    kNTIDMethodSetAvailability = 1,
    kNTIDMethodGrantMatchCredential = 2,
    kNTIDMethodPublishEOSBridge = 3,
    kNTIDMethodUnpublishEOSBridge = 4,
    kNTIDMethodClearKeybagCache = 5,
    kNTIDMethodCount
};

enum NativeTouchIDStatusFlags : uint32_t {
    kNTIDStatusACMPatched = 1U << 0,
    kNTIDStatusACMSymbolsReady = 1U << 1,
    kNTIDStatusBiometryEnabled = 1U << 2,
    kNTIDStatusEOSPropertySet = 1U << 3,
    kNTIDStatusEOSNubPublished = 1U << 4,
    kNTIDStatusAKSHooked = 1U << 5
};

enum NativeTouchIDGrantRequestFlags : uint32_t { kNTIDGrantFlagUnlock = 1U << 0 };

enum NativeTouchIDGrantResultFlags : uint32_t {
    kNTIDGrantResultCredAdded = 1U << 0,
    kNTIDGrantResultKeybagUnlocked = 1U << 1
};

struct NativeTouchIDStatusOut {
    uint32_t abiVersion;
    uint32_t flags;
    uint32_t matchGrantCount;
    uint32_t lastAcmError;
    char bridgeInterface[NTID_IF_NAME_MAX];
};

struct NativeTouchIDAvailabilityIn {
    uint32_t available;
    uint32_t biometryType;
};

struct NativeTouchIDMatchGrantIn {
    uint32_t acmContextLength;
    uint32_t matchFlags;
    uint32_t uid;
    uint32_t requestFlags;
    uint8_t acmContext[NTID_MAX_ACM_CONTEXT_LEN];
    uint8_t identityUUID[NTID_UUID_LEN];
    uint8_t keybagUUID[NTID_UUID_LEN];
    uint8_t catacombUUID[NTID_UUID_LEN];
    uint8_t dbHash[NTID_DB_HASH_LEN];
};

struct NativeTouchIDMatchGrantOut {
    uint32_t resultFlags;
};

struct NativeTouchIDEOSBridgeIn {
    uint8_t macAddress[6];
    uint8_t reserved[2];
    char bsdName[NTID_IF_NAME_MAX];
};

#endif
