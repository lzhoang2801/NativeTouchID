//
// GXFP5130UserClient.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "GXFP5130UserClient.hpp"

#include <string.h>

#include "NativeTouchIDGxfpShared.h"

OSDefineMetaClassAndStructors(GXFP5130UserClient, IOUserClient)

bool GXFP5130UserClient::initWithTask(task_t owningTask,
                                      void *securityID,
                                      UInt32 type,
                                      OSDictionary *properties) {
    if (!IOUserClient::initWithTask(owningTask, securityID, type, properties))
        return false;
    if (!owningTask)
        return false;
    if (type != NTID_GXFP_USER_CLIENT_TYPE)
        return false;
    isAdmin = (clientHasPrivilege(owningTask, kIOClientPrivilegeAdministrator) == kIOReturnSuccess);
    return true;
}

bool GXFP5130UserClient::start(IOService *provider) {
    owner = OSDynamicCast(GXFP5130Service, provider);
    if (!owner)
        return false;
    if (!IOUserClient::start(provider)) {
        owner = nullptr;
        return false;
    }
    if (!owner->open(this)) {
        IOUserClient::stop(provider);
        owner = nullptr;
        return false;
    }
    return true;
}

void GXFP5130UserClient::stop(IOService *provider) {
    if (owner) {
        if (owner->isOpen(this))
            owner->close(this);
        owner = nullptr;
    }
    IOUserClient::stop(provider);
}

void GXFP5130UserClient::free() {
    owner = nullptr;
    IOUserClient::free();
}

IOReturn GXFP5130UserClient::clientClose() {
    if (owner && owner->isOpen(this))
        owner->close(this);
    owner = nullptr;
    if (!isInactive())
        terminate();
    return kIOReturnSuccess;
}

IOReturn GXFP5130UserClient::externalMethod(uint32_t selector,
                                            IOExternalMethodArguments *args,
                                            IOExternalMethodDispatch *dispatch,
                                            OSObject *target,
                                            void *reference) {
    static const IOExternalMethodDispatch kMethodDispatch[kNTIDGxfpMethodCount] {
        {sDispatchMethod, 0, 0, 0, sizeof(NTIDGxfpInfoOut)},
        {sDispatchMethod, 0, 0, 0, sizeof(NTIDGxfpVersionOut)},
        {sDispatchMethod, 0, 0, 0, sizeof(NTIDGxfpMcuStateOut)},
        {sDispatchMethod, 0, sizeof(NTIDGxfpRawReadIn), 0, sizeof(NTIDGxfpRawReadOut)},
        {sDispatchMethod, 0, sizeof(NTIDGxfpRawWriteIn), 0, 0},
        {sDispatchMethod, 0, sizeof(NTIDGxfpSendMpIn), 0, 0},
        {sDispatchMethod, 0, 0, 0, sizeof(NTIDGxfpReceiveMpOut)},
        {sDispatchMethod, 0, sizeof(NTIDGxfpReadRxIn), 0, sizeof(NTIDGxfpReadRxOut)},
        {sDispatchMethod, 0, 0, 0, 0},
    };

    if (selector >= kNTIDGxfpMethodCount)
        return kIOReturnUnsupported;
    dispatch = const_cast<IOExternalMethodDispatch *>(&kMethodDispatch[selector]);
    target = this;
    reference = reinterpret_cast<void *>(static_cast<uintptr_t>(selector));
    return IOUserClient::externalMethod(selector, args, dispatch, target, reference);
}

IOReturn GXFP5130UserClient::sDispatchMethod(OSObject *target, void *reference, IOExternalMethodArguments *args) {
    auto *self = OSDynamicCast(GXFP5130UserClient, target);
    if (!self || !args)
        return kIOReturnBadArgument;
    return self->dispatchMethod(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(reference)), args);
}

IOReturn GXFP5130UserClient::dispatchMethod(uint32_t selector, IOExternalMethodArguments *args) {
    if (!owner || !owner->isOpen(this))
        return kIOReturnNotOpen;

    switch (selector) {
    case kNTIDGxfpMethodGetInfo: {
        if (!args->structureOutput || args->structureOutputSize < sizeof(NTIDGxfpInfoOut))
            return kIOReturnBadArgument;
        IOReturn ret = owner->getInfo(static_cast<NTIDGxfpInfoOut *>(args->structureOutput));
        if (ret == kIOReturnSuccess)
            args->structureOutputSize = sizeof(NTIDGxfpInfoOut);
        return ret;
    }
    case kNTIDGxfpMethodGetVersion: {
        if (!args->structureOutput || args->structureOutputSize < sizeof(NTIDGxfpVersionOut))
            return kIOReturnBadArgument;
        IOReturn ret = owner->getVersion(static_cast<NTIDGxfpVersionOut *>(args->structureOutput));
        if (ret == kIOReturnSuccess)
            args->structureOutputSize = sizeof(NTIDGxfpVersionOut);
        return ret;
    }
    case kNTIDGxfpMethodQueryMcuState: {
        if (!args->structureOutput || args->structureOutputSize < sizeof(NTIDGxfpMcuStateOut))
            return kIOReturnBadArgument;
        IOReturn ret = owner->queryMcuState(static_cast<NTIDGxfpMcuStateOut *>(args->structureOutput));
        if (ret == kIOReturnSuccess)
            args->structureOutputSize = sizeof(NTIDGxfpMcuStateOut);
        return ret;
    }
    case kNTIDGxfpMethodReadRaw: {
        if (!isAdmin)
            return kIOReturnNotPrivileged;
        if (!args->structureInput || args->structureInputSize != sizeof(NTIDGxfpRawReadIn) ||
            !args->structureOutput || args->structureOutputSize < sizeof(NTIDGxfpRawReadOut))
            return kIOReturnBadArgument;
        IOReturn ret = owner->readRaw(static_cast<const NTIDGxfpRawReadIn *>(args->structureInput),
                                      static_cast<NTIDGxfpRawReadOut *>(args->structureOutput));
        if (ret == kIOReturnSuccess)
            args->structureOutputSize = sizeof(NTIDGxfpRawReadOut);
        return ret;
    }
    case kNTIDGxfpMethodWriteRaw: {
        if (!isAdmin)
            return kIOReturnNotPrivileged;
        if (!args->structureInput || args->structureInputSize != sizeof(NTIDGxfpRawWriteIn))
            return kIOReturnBadArgument;
        return owner->writeRaw(static_cast<const NTIDGxfpRawWriteIn *>(args->structureInput));
    }
    case kNTIDGxfpMethodSendMp: {
        if (!isAdmin)
            return kIOReturnNotPrivileged;
        if (!args->structureInput || args->structureInputSize != sizeof(NTIDGxfpSendMpIn))
            return kIOReturnBadArgument;
        return owner->sendMp(static_cast<const NTIDGxfpSendMpIn *>(args->structureInput));
    }
    case kNTIDGxfpMethodReceiveMp: {
        if (!isAdmin)
            return kIOReturnNotPrivileged;
        if (!args->structureOutput || args->structureOutputSize < sizeof(NTIDGxfpReceiveMpOut))
            return kIOReturnBadArgument;
        IOReturn ret = owner->receiveMp(static_cast<NTIDGxfpReceiveMpOut *>(args->structureOutput));
        if (ret == kIOReturnSuccess)
            args->structureOutputSize = sizeof(NTIDGxfpReceiveMpOut);
        return ret;
    }
    case kNTIDGxfpMethodReadRx: {
        if (!isAdmin)
            return kIOReturnNotPrivileged;
        if (!args->structureInput || args->structureInputSize != sizeof(NTIDGxfpReadRxIn) ||
            !args->structureOutput || args->structureOutputSize < sizeof(NTIDGxfpReadRxOut))
            return kIOReturnBadArgument;
        IOReturn ret = owner->readRx(static_cast<const NTIDGxfpReadRxIn *>(args->structureInput),
                                     static_cast<NTIDGxfpReadRxOut *>(args->structureOutput));
        if (ret == kIOReturnSuccess)
            args->structureOutputSize = sizeof(NTIDGxfpReadRxOut);
        return ret;
    }
    case kNTIDGxfpMethodFlushRx: {
        if (!isAdmin)
            return kIOReturnNotPrivileged;
        return owner->flushRx();
    }
    default:
        return kIOReturnUnsupported;
    }
}
