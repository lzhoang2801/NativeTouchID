//
// NTIDSPIBridge.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_SPI_BRIDGE_HPP
#define NTID_SPI_BRIDGE_HPP

#include <Headers/kern_util.hpp>
#include <IOKit/IOLocks.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/acpi/IOACPIPlatformDevice.h>
#include <IOKit/pci/IOPCIDevice.h>

#include "NTIDSPIBridge.h"

struct NTIDSPIOperation {
    uint32_t selector {0};
    uint32_t flags {0};
    uint32_t speed {0};
    NTIDSPIInfo *info {nullptr};
    uint8_t *buffer {nullptr};
    size_t size {0};
};

class EXPORT NTIDSPIBridge : public IOService {
OSDeclareDefaultStructors(NTIDSPIBridge)

    public : IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    IOReturn setPowerState(unsigned long state, IOService *device) override;
    IOReturn perform(uint64_t &clientGeneration, NTIDSPIOperation &op);

private:
    bool locate(IOPCIDevice *controller);
    IOReturn configure();
    IOReturn queryResetInfo(NTIDSPIInfo *info, uint32_t resetFlags = 0, uint32_t pulseMs = 0);
    IOReturn transfer(const NTIDSPIOperation &op);

    NTIDSPIInfo config {};
    char fallbackResetField[32] {};
    uint32_t baseHz {0};
    uint32_t eligiblePad {UINT32_MAX};
    IOACPIPlatformDevice *scope {nullptr};
    IOACPIPlatformDevice *sensor {nullptr};
    IOPCIDevice *pci {nullptr};
    IOLock *lock {nullptr};
    bool awake {false};
    bool configured {false};
    uint64_t generation {1};
};

class EXPORT NTIDSPIBridgeClient : public IOUserClient {
OSDeclareDefaultStructors(NTIDSPIBridgeClient)

    public : bool initWithTask(task_t task, void *security, UInt32 type, OSDictionary *properties) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    IOReturn clientClose() override;
    IOReturn externalMethod(uint32_t selector,
                            IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *dispatch,
                            OSObject *target,
                            void *reference) override;

private:
    static IOReturn invoke(OSObject *target, void *reference, IOExternalMethodArguments *args);

    uint64_t generation {0};
};

#endif
