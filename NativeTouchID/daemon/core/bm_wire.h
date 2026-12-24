//
// bm_wire.h
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef BM_WIRE_H
#define BM_WIRE_H

#include <stdint.h>

#define BM_PACKET_MAGIC 0x4D42U

#define BRIDGEXPC_FRAME_MAGIC 0xB892U
#define BRIDGEXPC_FRAME_VERSION 1U
#define BRIDGEXPC_MSG_HELO 1U
#define BRIDGEXPC_MSG_DATA 2U
#define BRIDGEXPC_MAX_BODY_LEN (4U * 1024U * 1024U)

typedef struct __attribute__((packed)) {
    uint16_t magic;
    uint16_t version;
    uint32_t msgType;
    uint64_t bodyLen;
} BridgeXPCFrameHeader;

#define BM_STATUS_ENVELOPE_OUTER 0xE3FF8000U
#define BM_STATUS_MESSAGE 0xE3FF8001U
#define BM_STATUS_MATCH_RESULT 0xE3FF8002U
#define BM_STATUS_ENROLL_RESULT 0xE3FF8003U
#define BM_STATUS_REINIT_SENSOR 0xE3FF800DU

#define BM_ORDINAL_MATCH_DONE 0x3AU
#define BM_ORDINAL_FINGER_ON 0x3FU
#define BM_ORDINAL_FINGER_OFF 0x40U
#define BM_ORDINAL_ENROLL_CANCELLED 0x42U
#define BM_ORDINAL_IMAGE_REJECTED 0x46U
#define BM_ORDINAL_REQUEST_FINGER_OFF 0x4AU
#define BM_ORDINAL_SCAN_TOO_SHORT 0x4EU
#define BM_ORDINAL_MATCH_CANCELLED 0x50U
#define BM_ORDINAL_CAPTURE_ERROR_SMALL_COVERAGE 0x55U
#define BM_ORDINAL_IMAGE_REJECTED_MOVEMENT 0x62U
#define BM_ORDINAL_PRESENCE_DETECT_CANCELLED 0x63U
#define BM_ORDINAL_ENROLL_PROGRESS_BASE 100U
#define BM_ENROLL_PROGRESS_MAX 255U

#define BM_MATCH_INIT_FLAG_UNLOCK (1U << 0)
#define BM_MATCH_INIT_FLAG_EXTEND_ENROLL (1U << 1)

#define BM_CATACOMB_MASTER_UID 0xFFFFFFFFU
#define BM_CATACOMB_STATE_PRESENT (1U << 0)
#define BM_CATACOMB_STATE_LOADED (1U << 1)
#define BM_CATACOMB_STATE_DIRTY (1U << 2)

#define BM_MATCH_FLAG_UNLOCKED (1U << 5)
#define BM_MATCH_FLAG_CREDENTIAL_ADDED (1U << 6)

#define BM_BRIDGE_NO_REPLY_UUID "d4161201-daf5-4bbd-ae4f-9bf319fabbe0"
#define BM_EOS_INTERFACE_NAME "lo0"
#define BM_EOS_BIOMETRIC_PORT 52032U
#define BM_EOS_LINK_LOCAL_ADDR "fe80::aede:48ff:fe33:4455"

enum BMBridgeMethod : uint32_t {
    kBMMethodGetBridgeVersion = 0,
    kBMMethodGetServiceOpened = 1,
    kBMMethodGetSystemBootTime = 2,
    kBMMethodPerformCommand = 3,
    kBMMethodSetIORegistryProperty = 4,
    kBMMethodCalibrationDataFromEEPROM = 5,
    kBMMethodMachContinuousTime = 6,
    kBMMethodGetMachTimebaseInfo = 7,
    kBMMethodGetOSVersion = 8,
    kBMMethodServiceStatus = 9,
    kBMMethodSetBridgeClientVersion = 10,
    kBMMethodCalibrationDataFromFDR = 11,
    kBMMethodSetOSTransactionRetained = 12
};

enum BMCommandOpcode : uint16_t {
    kBMCmdGetCommProtocolVersion = 1,
    kBMCmdResetSensor = 2,
    kBMCmdEnroll = 3,
    kBMCmdMatch = 4,
    kBMCmdPullAlignmentData = 8,
    kBMCmdCancel = 12,
    kBMCmdRemoveIdentity = 13,
    kBMCmdEnrollContinue = 14,
    kBMCmdGetMaxIdentityCount = 15,
    kBMCmdGetProvisioningState = 16,
    kBMCmdGetNodeTopologyForIdentity = 17,
    kBMCmdGetCalibrationStatus = 29,
    kBMCmdGetModuleSerialNumber = 34,
    kBMCmdPresenceDetect = 38,
    kBMCmdGetSKSLockState = 39,
    kBMCmdGetBiometrickitdInfo = 40,
    kBMCmdLoggingType = 42,
    kBMCmdRequestMessageData = 43,
    kBMCmdGetProtectedConfig = 46,
    kBMCmdSetProtectedConfig = 47,
    kBMCmdGetEnabledForUnlock = 48,
    kBMCmdGetTemplatesValidity = 50,
    kBMCmdGetSensorInfo = 53,
    kBMCmdGetCatacombUUID = 56,
    kBMCmdGetCatacombHash = 58,
    kBMCmdGetCatacombState = 60,
    kBMCmdPrepareSaveCatacomb = 61,
    kBMCmdCompleteSaveCatacomb = 62,
    kBMCmdConfirmSaveCatacomb = 63,
    kBMCmdLoadCatacomb = 64,
    kBMCmdGetFreeIdentityCount = 65,
    kBMCmdGetIdentitiesList = 66,
    kBMCmdGetSystemProtectedConfig = 67,
    kBMCmdSetSystemProtectedConfig = 68,
    kBMCmdRemoveUserData = 72,
    kBMCmdIsXARTAvailable = 76,
    kBMCmdGetCatacombGroupState = 80,
    kBMCmdGetBioDeviceList = 82,
    kBMCmdCheckSensorReadiness = 83,
    kBMCmdGetAccessoryInfo = 84
};

typedef struct __attribute__((packed)) {
    uint16_t magic;
    uint16_t command;
    uint16_t version;
    uint16_t inValue;
} BMCommandHeader;

typedef struct __attribute__((packed)) {
    uint64_t messageID;
    uint32_t status;
    uint32_t version;
    uint64_t timestamp;
    uint64_t ordinal;
    uint64_t dataSize;
} BMServiceStatusEnvelope;

typedef struct __attribute__((packed)) {
    uint32_t flags;
    uint32_t userID;
    uint32_t acmContextLen;
    uint8_t acmContext[32];
    uint8_t extendData[24];
} BMMatchInitData;

typedef struct __attribute__((packed)) {
    uint32_t userID;
    uint8_t identityUUID[16];
    uint32_t flags;
    uint8_t reserved18[2];
    uint8_t imageMeta[0x4a];
    uint8_t topology[0xc08];
    uint32_t lotlItems;
} BMMatchResultV1;

typedef struct __attribute__((packed)) {
    uint32_t reserved;
    uint32_t userID;
    uint8_t authData[40];
} BMEnrollInitDataV1;

typedef struct __attribute__((packed)) {
    uint32_t userID;
    uint8_t identityUUID[16];
} BMEnrollResultV1;

typedef struct __attribute__((packed)) {
    uint32_t userID;
    uint8_t identityUUID[16];
} BMIdentityEntryV1;

typedef struct __attribute__((packed)) {
    uint32_t userID;
    uint8_t identityUUID[16];
} BMRemoveIdentityIn;

typedef struct __attribute__((packed)) {
    int32_t unlockEnabled;
    int32_t identificationEnabled;
    int32_t loginEnabled;
    int32_t applePayEnabled;
} BMUserProtectedConfigHalf;

typedef struct __attribute__((packed)) {
    BMUserProtectedConfigHalf setCfg;
    BMUserProtectedConfigHalf effectiveCfg;
} BMUserProtectedConfigOut;

typedef struct __attribute__((packed)) {
    uint32_t unlockTokenMaxLifetime;
    uint32_t reserved04;
    uint32_t reserved08;
    int32_t biometryEnabled;
    int32_t unlockEnabled;
    int32_t identificationEnabled;
    int32_t loginEnabled;
} BMSystemProtectedConfigV1;

typedef struct __attribute__((packed)) {
    uint32_t unlockTokenMaxLifetime;
    uint32_t reserved04;
    uint32_t reserved08;
    int32_t biometryEnabled;
    int32_t unlockEnabled;
    int32_t identificationEnabled;
    int32_t loginEnabled;
    int32_t bioMatchLifespan;
    int32_t passcodeInputLifespan;
} BMSystemProtectedConfigV2;

typedef struct __attribute__((packed)) {
    uint8_t prefix;
    uint8_t sha256[32];
} BMCatacombHashOut;

typedef struct __attribute__((packed)) {
    uint32_t userID;
    uint32_t state;
} BMCatacombStateEntry;

typedef struct __attribute__((packed)) {
    uint32_t maxTemplatesPerUser;
    uint32_t maxSupportedUsers;
    uint8_t reserved[15];
} BMBiometrickitdInfo;

typedef struct __attribute__((packed)) {
    uint32_t type;
    uint8_t deviceUUID[16];
    uint32_t reserved14;
    uint8_t groupUUID[16];
    uint32_t flags;
} BMBioDeviceRecord;

typedef struct __attribute__((packed)) {
    uint8_t raw[0x53];
} BMAccessoryInfoOut;

typedef struct __attribute__((packed)) {
    uint8_t raw[0x71];
} BMStatusMessageV1;

typedef struct __attribute__((packed)) {
    uint8_t raw[0xc80];
} BMEnrollProgressV1;

#endif
