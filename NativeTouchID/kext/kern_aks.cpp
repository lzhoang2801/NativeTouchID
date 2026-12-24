//
// kern_aks.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "kern_aks.hpp"

#include <Headers/kern_disasm.hpp>
#include <Headers/kern_util.hpp>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <string.h>

NativeTouchIDAKS gNTIDAKS;
NativeTouchIDAKS::DeliverMsgFn NativeTouchIDAKS::origDeliverMsg = nullptr;

static constexpr size_t kMaxStartScanBytes = 0x800U;
static constexpr size_t kMaxInsnBytes = 15U;
static constexpr size_t kMinSlotOffset = 0x80U;
static constexpr size_t kMaxSlotOffset = 0x400U;

static constexpr uint32_t kAKSMsgChangeLockState = 0x04U;
static constexpr uint32_t kAKSMsgUnloadKeybag = 0x05U;
static constexpr uint32_t kAKSMsgChangeSecret = 0x07U;
static constexpr uint32_t kAKSMsgDeviceStateTransition = 0x18U;
static constexpr uint32_t kAKSMsgUnloadSessionKeybags = 0x30U;
static constexpr uint32_t kAKSMsgInvalidateKeybag = 0x49U;

static constexpr uint32_t kAKSActionUnlock = 0U;
static constexpr uint64_t kAKSOptSecretIsACM = 0x100ULL;
static constexpr size_t kAKSIpcArgsSize = 0xF8U;

static constexpr size_t kAKSHdrVerOffset = 0x10U;
static constexpr size_t kAKSHdrTimestampOffset = 0x14U;
static constexpr size_t kAKSMsgVerOffset = 0x50U;
static constexpr size_t kAKSMsgSessionOffset = 0x58U;
static constexpr size_t kAKSMsgHandleOffset = 0x60U;
static constexpr size_t kAKSMsgActionOffset = 0x64U;
static constexpr size_t kAKSTransitionOptsOffset = 0x68U;
static constexpr size_t kAKSTransitionSecretPtrOffset = 0x70U;
static constexpr size_t kAKSTransitionSecretLenOffset = 0x78U;
static constexpr size_t kAKSLockStateSecretPtrOffset = 0x68U;
static constexpr size_t kAKSLockStateSecretLenOffset = 0x70U;
static constexpr size_t kAKSLockStateOptsOffset = 0x78U;

template <typename T> static T readField(const uint8_t *base, size_t offset) {
    T value {};
    memcpy(&value, base + offset, sizeof(value));
    return value;
}

template <typename T> static void writeField(uint8_t *base, size_t offset, const T &value) {
    memcpy(base + offset, &value, sizeof(value));
}

static void secureZero(void *ptr, size_t len) {
    if (!ptr || len == 0)
        return;
    volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
    for (size_t i = 0; i < len; i++)
        p[i] = 0;
}

static bool decodeRipRelLea(
    const hde64s &hs, mach_vm_address_t pc, size_t insnLen, uint8_t &dstReg, mach_vm_address_t &targetOut) {
    if (hs.opcode != 0x8D || (hs.flags & F_MODRM) == 0 || (hs.flags & F_DISP32) == 0)
        return false;
    if (hs.rex_w == 0 || hs.modrm_mod != 0 || hs.modrm_rm != 5)
        return false;
    dstReg = static_cast<uint8_t>((hs.rex_r << 3) | hs.modrm_reg);
    targetOut = pc + insnLen + static_cast<int64_t>(static_cast<int32_t>(hs.disp.disp32));
    return true;
}

static bool decodeMovRegToBaseDisp(const hde64s &hs, uint8_t &srcReg, uint8_t &baseReg, int32_t &disp) {
    if (hs.opcode != 0x89 || (hs.flags & F_MODRM) == 0 || hs.rex_w == 0 || hs.modrm_rm == 4)
        return false;
    if (hs.modrm_mod == 2 && (hs.flags & F_DISP32))
        disp = static_cast<int32_t>(hs.disp.disp32);
    else if (hs.modrm_mod == 1 && (hs.flags & F_DISP8))
        disp = static_cast<int8_t>(hs.disp.disp8);
    else
        return false;
    srcReg = static_cast<uint8_t>((hs.rex_r << 3) | hs.modrm_reg);
    baseReg = static_cast<uint8_t>((hs.rex_b << 3) | hs.modrm_rm);
    return true;
}

static bool getIOServiceStartVtableOffset(size_t &offsetOut) {
    using StartFn = bool (IOService::*)(IOService *);
    struct MemberFnPtr {
        uintptr_t ptr;
        ptrdiff_t adj;
    };
    static_assert(sizeof(StartFn) == sizeof(MemberFnPtr), "unexpected member pointer size");

    StartFn fn = &IOService::start;
    MemberFnPtr mfp {};
    memcpy(&mfp, &fn, sizeof(mfp));
    // Itanium x86_64 ABI encodes virtual member pointers as (vtableByteOffset | 1).
    if ((mfp.ptr & 1U) == 0 || mfp.adj != 0)
        return false;
    offsetOut = mfp.ptr - 1U;
    return (offsetOut & (sizeof(uintptr_t) - 1U)) == 0;
}

static uint64_t monotonicUsec() {
    uint64_t absTime = 0;
    uint64_t ns = 0;
    clock_get_uptime(&absTime);
    absolutetime_to_nanoseconds(absTime, &ns);
    return ns / 1000ULL;
}

void NativeTouchIDAKS::init() {
    if (!lock)
        lock = IOLockAlloc();
    uint64_t t0 = 0;
    clock_get_uptime(&t0);
    uint64_t seed = t0 ^ mach_absolute_time() ^ reinterpret_cast<uintptr_t>(this) ^ reinterpret_cast<uintptr_t>(&seed);
    for (size_t i = 0; i < sizeof(bootMask); i++) {
        seed += 0x9E3779B97F4A7C15ULL;
        uint64_t z = seed;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        z ^= (z >> 31);
        bootMask[i] = static_cast<uint8_t>(z & 0xFFU);
    }
}

bool NativeTouchIDAKS::locateDeliverSlot(IOService *aks, DeliverMsgFn *&slotOut, DeliverMsgFn &origOut) {
    size_t startVtableOff = 0;
    if (!aks || !getIOServiceStartVtableOffset(startVtableOff))
        return false;

    const auto *vtable = *reinterpret_cast<const uintptr_t *const *>(aks);
    if (!vtable)
        return false;
    mach_vm_address_t startFn = vtable[startVtableOff / sizeof(uintptr_t)];
    if (!startFn)
        return false;

    for (size_t off = 0; off + kMaxInsnBytes <= kMaxStartScanBytes;) {
        hde64s hs1 {};
        size_t len1 = Disassembler::hdeDisasm(startFn + off, &hs1);
        if (len1 == 0 || (hs1.flags & F_ERROR))
            break;

        const size_t nextOff = off + len1;
        uint8_t leaReg = 0;
        mach_vm_address_t candFn = 0;
        if (!decodeRipRelLea(hs1, startFn + off, len1, leaReg, candFn) ||
            nextOff + kMaxInsnBytes > kMaxStartScanBytes) {
            off = nextOff;
            continue;
        }

        hde64s hs2 {};
        size_t len2 = Disassembler::hdeDisasm(startFn + nextOff, &hs2);
        uint8_t src1 = 0;
        uint8_t base1 = 0;
        int32_t disp1 = 0;
        if (len2 == 0 ||
            (hs2.flags & F_ERROR) != 0 ||
            !decodeMovRegToBaseDisp(hs2, src1, base1, disp1) ||
            src1 != leaReg ||
            disp1 < static_cast<int32_t>(kMinSlotOffset) ||
            disp1 > static_cast<int32_t>(kMaxSlotOffset) ||
            (disp1 & 7) != 0) {
            off = nextOff;
            continue;
        }

        const size_t off3 = nextOff + len2;
        if (off3 + kMaxInsnBytes > kMaxStartScanBytes) {
            off = nextOff;
            continue;
        }

        hde64s hs3 {};
        size_t len3 = Disassembler::hdeDisasm(startFn + off3, &hs3);
        uint8_t src2 = 0;
        uint8_t base2 = 0;
        int32_t disp2 = 0;
        if (len3 == 0 ||
            (hs3.flags & F_ERROR) != 0 ||
            !decodeMovRegToBaseDisp(hs3, src2, base2, disp2) ||
            src2 != leaReg ||
            base2 != base1 ||
            disp2 != disp1 + static_cast<int32_t>(sizeof(uintptr_t))) {
            off = nextOff;
            continue;
        }

        // Verify both adjacent software-dispatch slots match candFn, then hook
        // only the first (control IPC) slot so FileVault/FS I/O stays untouched.
        auto *s0 = reinterpret_cast<DeliverMsgFn *>(reinterpret_cast<uint8_t *>(aks) + disp1);
        auto *s1 = reinterpret_cast<DeliverMsgFn *>(reinterpret_cast<uint8_t *>(aks) + disp2);
        auto cur0 = __atomic_load_n(s0, __ATOMIC_ACQUIRE);
        auto cur1 = __atomic_load_n(s1, __ATOMIC_ACQUIRE);
        if (reinterpret_cast<mach_vm_address_t>(cur0) == candFn &&
            reinterpret_cast<mach_vm_address_t>(cur1) == candFn) {
            slotOut = s0;
            origOut = cur0;
            return true;
        }

        off = nextOff;
    }
    return false;
}

void NativeTouchIDAKS::attachToService(IOService *aks) {
    if (!aks || !lock)
        return;

    IOLockLock(lock);
    if (__atomic_load_n(&hooked, __ATOMIC_RELAXED)) {
        IOLockUnlock(lock);
        return;
    }

    DeliverMsgFn *slot = nullptr;
    DeliverMsgFn orig = nullptr;
    if (!locateDeliverSlot(aks, slot, orig)) {
        IOLockUnlock(lock);
        DBGLOG("aks", "AppleKeyStore software deliver hook skipped");
        return;
    }

    __atomic_store_n(&origDeliverMsg, orig, __ATOMIC_RELEASE);
    deliverSlot = slot;
    __atomic_store_n(&hooked, true, __ATOMIC_RELEASE);
    __atomic_store_n(deliverSlot, &NativeTouchIDAKS::deliverMsgHook, __ATOMIC_RELEASE);
    IOLockUnlock(lock);

    DBGLOG("aks", "hooked AppleKeyStore control IPC dispatch");
}

void NativeTouchIDAKS::detach() {
    if (!lock)
        return;

    IOLockLock(lock);
    if (__atomic_load_n(&hooked, __ATOMIC_RELAXED)) {
        DeliverMsgFn orig = __atomic_load_n(&origDeliverMsg, __ATOMIC_ACQUIRE);
        if (orig && deliverSlot)
            __atomic_store_n(deliverSlot, orig, __ATOMIC_RELEASE);
        deliverSlot = nullptr;
        __atomic_store_n(&hooked, false, __ATOMIC_RELEASE);
    }
    IOLockUnlock(lock);

    for (int i = 0; i < 200 && __atomic_load_n(&inFlight, __ATOMIC_ACQUIRE) != 0; i++)
        IOSleep(1);

    IOLockLock(lock);
    clearAllLocked();
    secureZero(bootMask, sizeof(bootMask));
    IOLockUnlock(lock);
}

bool NativeTouchIDAKS::isHooked() const { return __atomic_load_n(&hooked, __ATOMIC_ACQUIRE); }

void NativeTouchIDAKS::storeSecretLocked(int32_t handle, uint64_t session, const uint8_t *secret, uint32_t len) {
    if (handle >= -1 || session == 0 || !secret || len == 0 || len > kMaxSecretLen)
        return;

    size_t target = kMaxCachedKeybags;
    for (size_t i = 0; i < kMaxCachedKeybags; i++) {
        if (slots[i].valid && slots[i].handle == handle) {
            target = i;
            break;
        }
        if (!slots[i].valid && target == kMaxCachedKeybags)
            target = i;
    }
    if (target == kMaxCachedKeybags)
        target = 0;

    secureZero(slots[target].maskedSecret, sizeof(slots[target].maskedSecret));
    slots[target].valid = true;
    slots[target].handle = handle;
    slots[target].session = session;
    slots[target].secretLen = len;
    for (uint32_t i = 0; i < len; i++)
        slots[target].maskedSecret[i] = secret[i] ^ bootMask[i];
}

void NativeTouchIDAKS::clearHandleLocked(int32_t handle) {
    for (size_t i = 0; i < kMaxCachedKeybags; i++) {
        if (slots[i].valid && slots[i].handle == handle)
            secureZero(&slots[i], sizeof(slots[i]));
    }
}

void NativeTouchIDAKS::clearAllLocked() {
    for (size_t i = 0; i < kMaxCachedKeybags; i++)
        secureZero(&slots[i], sizeof(slots[i]));
}

void NativeTouchIDAKS::clearCachedSecrets() {
    if (!lock)
        return;
    IOLockLock(lock);
    clearAllLocked();
    IOLockUnlock(lock);
}

int NativeTouchIDAKS::handleTrackedMsg(DeliverMsgFn orig, void *ctx, uint32_t msgId, void *args) {
    bool captureUnlock = false;
    bool clearHandle = false;
    bool clearAll = false;
    int32_t handle = 0;
    uint64_t session = 0;
    uint32_t secretLen = 0;
    uint8_t captured[kMaxSecretLen] {};

    if (args) {
        const auto *p = static_cast<const uint8_t *>(args);
        if (msgId == kAKSMsgDeviceStateTransition) {
            const uint32_t ver = readField<uint32_t>(p, kAKSMsgVerOffset);
            session = readField<uint64_t>(p, kAKSMsgSessionOffset);
            handle = readField<int32_t>(p, kAKSMsgHandleOffset);
            const uint32_t action = readField<uint32_t>(p, kAKSMsgActionOffset);
            const uint64_t opts = readField<uint64_t>(p, kAKSTransitionOptsOffset);
            const auto *secPtr = readField<const uint8_t *>(p, kAKSTransitionSecretPtrOffset);
            secretLen = readField<uint32_t>(p, kAKSTransitionSecretLenOffset);
            if (ver == 0 &&
                action == kAKSActionUnlock &&
                handle < -1 &&
                session != 0 &&
                (opts & kAKSOptSecretIsACM) == 0 &&
                secPtr &&
                secretLen > 0 &&
                secretLen <= kMaxSecretLen) {
                memcpy(captured, secPtr, secretLen);
                captureUnlock = true;
            }
        } else if (msgId == kAKSMsgChangeLockState) {
            const uint32_t ver = readField<uint32_t>(p, kAKSMsgVerOffset);
            session = readField<uint64_t>(p, kAKSMsgSessionOffset);
            handle = readField<int32_t>(p, kAKSMsgHandleOffset);
            const uint32_t lockFlag = readField<uint32_t>(p, kAKSMsgActionOffset);
            const auto *secPtr = readField<const uint8_t *>(p, kAKSLockStateSecretPtrOffset);
            secretLen = readField<uint32_t>(p, kAKSLockStateSecretLenOffset);
            const uint64_t opts = (ver == 1) ? readField<uint64_t>(p, kAKSLockStateOptsOffset) : 0ULL;
            if (ver <= 1 &&
                lockFlag == 0 &&
                handle < -1 &&
                session != 0 &&
                (opts & kAKSOptSecretIsACM) == 0 &&
                secPtr &&
                secretLen > 0 &&
                secretLen <= kMaxSecretLen) {
                memcpy(captured, secPtr, secretLen);
                captureUnlock = true;
            }
        } else if (msgId == kAKSMsgUnloadKeybag) {
            const uint32_t ver = readField<uint32_t>(p, kAKSMsgVerOffset);
            handle = readField<int32_t>(p, kAKSMsgHandleOffset);
            if (ver == 0 && handle < -1)
                clearHandle = true;
        } else if (msgId == kAKSMsgChangeSecret) {
            const uint32_t ver = readField<uint32_t>(p, kAKSMsgVerOffset);
            handle = readField<int32_t>(p, kAKSMsgHandleOffset);
            if (ver <= 3 && handle < -1)
                clearHandle = true;
        } else if (msgId == kAKSMsgUnloadSessionKeybags || msgId == kAKSMsgInvalidateKeybag) {
            clearAll = true;
        }
    }

    int ret = orig(ctx, msgId, args);

    if (ret == 0 && gNTIDAKS.lock) {
        if (captureUnlock) {
            IOLockLock(gNTIDAKS.lock);
            if (__atomic_load_n(&gNTIDAKS.hooked, __ATOMIC_RELAXED))
                gNTIDAKS.storeSecretLocked(handle, session, captured, secretLen);
            IOLockUnlock(gNTIDAKS.lock);
            DBGLOG("aks", "cached boot unlock token for keybag %d", handle);
        } else if (clearHandle) {
            IOLockLock(gNTIDAKS.lock);
            gNTIDAKS.clearHandleLocked(handle);
            IOLockUnlock(gNTIDAKS.lock);
            DBGLOG("aks", "cleared boot unlock token for keybag %d", handle);
        } else if (clearAll) {
            IOLockLock(gNTIDAKS.lock);
            gNTIDAKS.clearAllLocked();
            IOLockUnlock(gNTIDAKS.lock);
            DBGLOG("aks", "cleared all boot unlock tokens");
        }
    }

    secureZero(captured, sizeof(captured));
    return ret;
}

int NativeTouchIDAKS::deliverMsgHook(void *ctx, uint32_t msgId, void *args) {
    DeliverMsgFn orig = __atomic_load_n(&origDeliverMsg, __ATOMIC_ACQUIRE);
    if (!orig)
        return -1;

    // Fast path: pass all unrelated AKS IPC messages straight through without touching stack buffers.
    switch (msgId) {
    case kAKSMsgDeviceStateTransition:
    case kAKSMsgChangeLockState:
    case kAKSMsgUnloadKeybag:
    case kAKSMsgChangeSecret:
    case kAKSMsgUnloadSessionKeybags:
    case kAKSMsgInvalidateKeybag:
        break;
    default:
        return orig(ctx, msgId, args);
    }

    __atomic_add_fetch(&gNTIDAKS.inFlight, 1U, __ATOMIC_ACQ_REL);
    int ret = handleTrackedMsg(orig, ctx, msgId, args);
    __atomic_sub_fetch(&gNTIDAKS.inFlight, 1U, __ATOMIC_ACQ_REL);
    return ret;
}

bool NativeTouchIDAKS::unlockKeybagForUID(uint32_t uid) {
    if (!lock || uid == 0 || uid > 0x7FFFFFFEU)
        return false;

    DeliverMsgFn orig = __atomic_load_n(&origDeliverMsg, __ATOMIC_ACQUIRE);
    if (!orig)
        return false;

    int32_t handle = -static_cast<int32_t>(uid);
    uint64_t session = 0;
    uint32_t secretLen = 0;
    uint8_t secret[kMaxSecretLen] {};
    bool found = false;

    IOLockLock(lock);
    if (__atomic_load_n(&hooked, __ATOMIC_RELAXED)) {
        for (size_t i = 0; i < kMaxCachedKeybags; i++) {
            if (slots[i].valid &&
                slots[i].handle == handle &&
                slots[i].secretLen > 0 &&
                slots[i].secretLen <= kMaxSecretLen) {
                session = slots[i].session;
                secretLen = slots[i].secretLen;
                for (uint32_t b = 0; b < secretLen; b++)
                    secret[b] = slots[i].maskedSecret[b] ^ bootMask[b];
                found = true;
                break;
            }
        }
    }
    IOLockUnlock(lock);

    if (!found) {
        DBGLOG("aks", "no cached unlock token for uid=%u", uid);
        return false;
    }

    uint8_t ipcArgs[kAKSIpcArgsSize] {};
    writeField<uint32_t>(ipcArgs, kAKSHdrVerOffset, 0U);
    writeField<uint64_t>(ipcArgs, kAKSHdrTimestampOffset, monotonicUsec());
    writeField<uint32_t>(ipcArgs, kAKSMsgVerOffset, 0U);
    writeField<uint64_t>(ipcArgs, kAKSMsgSessionOffset, session);
    writeField<int32_t>(ipcArgs, kAKSMsgHandleOffset, handle);
    writeField<uint32_t>(ipcArgs, kAKSMsgActionOffset, kAKSActionUnlock);
    writeField<uint64_t>(ipcArgs, kAKSTransitionOptsOffset, 0ULL);
    writeField<const void *>(ipcArgs, kAKSTransitionSecretPtrOffset, secret);
    writeField<uint32_t>(ipcArgs, kAKSTransitionSecretLenOffset, secretLen);

    int ret = orig(nullptr, kAKSMsgDeviceStateTransition, ipcArgs);

    secureZero(secret, sizeof(secret));
    secureZero(ipcArgs, sizeof(ipcArgs));

    if (ret != 0) {
        SYSLOG("aks", "unlock keybag %d failed: %d", handle, ret);
        if (ret == -5) {
            IOLockLock(lock);
            clearHandleLocked(handle);
            IOLockUnlock(lock);
        }
        return false;
    }

    DBGLOG("aks", "unlocked keybag %d for uid=%u", handle, uid);
    return true;
}
