//
// kern_aks.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef KERN_AKS_HPP
#define KERN_AKS_HPP

#include <IOKit/IOLocks.h>
#include <IOKit/IOService.h>
#include <stdint.h>

class NativeTouchIDAKS {
public:
    void init();
    void attachToService(IOService *aks);
    void detach();

    bool isHooked() const;
    bool unlockKeybagForUID(uint32_t uid);
    void clearCachedSecrets();

private:
    using DeliverMsgFn = int (*)(void *ctx, uint32_t msgId, void *args);

    static constexpr size_t kMaxCachedKeybags = 4U;
    static constexpr size_t kMaxSecretLen = 256U;

    struct CachedKeybag {
        bool valid {false};
        int32_t handle {0};
        uint64_t session {0};
        uint32_t secretLen {0};
        uint8_t maskedSecret[kMaxSecretLen] {};
    };

    static int deliverMsgHook(void *ctx, uint32_t msgId, void *args);
    static int handleTrackedMsg(DeliverMsgFn orig, void *ctx, uint32_t msgId, void *args) __attribute__((noinline));

    bool locateDeliverSlot(IOService *aks, DeliverMsgFn *&slotOut, DeliverMsgFn &origOut);
    void storeSecretLocked(int32_t handle, uint64_t session, const uint8_t *secret, uint32_t len);
    void clearHandleLocked(int32_t handle);
    void clearAllLocked();

    IOLock *lock {nullptr};
    DeliverMsgFn *deliverSlot {nullptr};
    bool hooked {false};
    uint32_t inFlight {0};
    uint8_t bootMask[kMaxSecretLen] {};
    CachedKeybag slots[kMaxCachedKeybags] {};

    static DeliverMsgFn origDeliverMsg;
};

extern NativeTouchIDAKS gNTIDAKS;

#endif
