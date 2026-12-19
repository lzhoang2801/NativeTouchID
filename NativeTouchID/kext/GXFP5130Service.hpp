//
// GXFP5130Service.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GXFP5130_SERVICE_HPP
#define GXFP5130_SERVICE_HPP

#include <IOKit/IOLocks.h>
#include <IOKit/IOService.h>
#include <IOKit/IOTypes.h>
#include <IOKit/acpi/IOACPIPlatformDevice.h>

#include "NativeTouchIDGxfpShared.h"

class GXFP5130UserClient;

class GXFP5130Service : public IOService {
    OSDeclareDefaultStructors(GXFP5130Service)

public:
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;

    IOReturn getInfo(NTIDGxfpInfoOut *out);
    IOReturn getVersion(NTIDGxfpVersionOut *out);
    IOReturn queryMcuState(NTIDGxfpMcuStateOut *out);
    IOReturn readRaw(const NTIDGxfpRawReadIn *in, NTIDGxfpRawReadOut *out);
    IOReturn writeRaw(const NTIDGxfpRawWriteIn *in);
    IOReturn sendMp(const NTIDGxfpSendMpIn *in);
    IOReturn receiveMp(NTIDGxfpReceiveMpOut *out);
    IOReturn readRx(const NTIDGxfpReadRxIn *in, NTIDGxfpReadRxOut *out);
    IOReturn flushRx();

private:
    friend class GXFP5130UserClient;

    struct PinMapEntry {
        uint16_t rawPin {0};
        uint32_t encodedPin {0};
        bool valid {false};
    };

    bool parseCrs();
    bool resolveAcpiScope();
    bool mapMailbox();
    bool mapPin(uint16_t rawPin, PinMapEntry &out);
    void probeAcpiGpio();
    void probeAcpiMethods();
    void probePinReadOnly(uint32_t rawPin, uint32_t encodedPin, NTIDGxfpPinDiag *diag);
    void releaseResources();

    IOReturn acpiEvalInt(const char *method,
                         UInt64 arg0,
                         bool hasArg1,
                         UInt64 arg1,
                         UInt64 *out);
    IOReturn acpiEvalVoid(const char *method, UInt64 arg0, bool hasArg1, UInt64 arg1);
    IOReturn setGpioValue(uint32_t encodedPin, bool value);
    IOReturn writeReadDone(bool value);
    IOReturn prepareGpiosForXfer();
    IOReturn pulseWriteDone();
    IOReturn pulseReadDone();
    void delayUs(uint32_t us) const;

    IOReturn mmioWriteQwords(uint32_t offset, const uint8_t *buf, uint32_t len);
    IOReturn mmioReadQwords(uint32_t offset, uint8_t *buf, uint32_t len);
    IOReturn espiWrite(const uint8_t *mp, uint32_t mpLen);
    IOReturn espiRead(uint8_t *dst, uint32_t dstCap, uint32_t *outLen);
    IOReturn espiXfer(const uint8_t *mp, uint32_t mpLen, uint8_t *rx, uint32_t rxCap, uint32_t *outLen);
    IOReturn cmdXfer(uint8_t reqCmd,
                     const uint8_t *reqPayload,
                     uint32_t reqPayloadLen,
                     uint8_t expectCmd,
                     uint8_t *respPayload,
                     uint32_t respCap,
                     uint32_t *outRespLen,
                     uint32_t tries,
                     uint32_t retryDelayUs);

    IOACPIPlatformDevice *acpiDevice {nullptr};
    IOACPIPlatformDevice *acpiScopeDevice {nullptr};
    IOMemoryMap *mmioMap {nullptr};
    volatile uint8_t *mmioBase {nullptr};
    uint32_t mailboxPhysical {0};
    uint32_t mailboxSize {0};
    uint32_t crsMailboxBase {0};
    uint32_t crsMailboxLen {0};
    IOLock *transportLock {nullptr};

    uint8_t *txWrapperBuf {nullptr};
    uint8_t *mpFrameBuf {nullptr};
    uint8_t *goodixBodyBuf {nullptr};
    uint8_t *rxBuf {nullptr};
    uint8_t *rxTmpBuf {nullptr};
    uint8_t *rxFrameBuf {nullptr};
    uint32_t rxFrameLength {0};

    uint16_t sequence16 {0x8881U};
    uint32_t flags {0};
    uint32_t acpiPathMode {kNTIDGxfpAcpiPathNone};
    NTIDGxfpAcpiProbe acpiProbe {};

    PinMapEntry irqPin {};
    PinMapEntry writeDonePin {};
    PinMapEntry readDonePin {};
    bool gpioMethodsAvailable {false};
    bool writeDoneHostOwned {false};
    bool readDoneHostOwned {false};
    bool gpioReady {false};
    bool resourcesReleased {false};

    char providerName[16] {};
    char providerHid[16] {};
};

#endif
