/*
 * X280Fingerprint — userspace USB transport bridge (C shim).
 *
 * ---------------------------------------------------------------------------
 * WHY A C SHIM AT ALL
 * ---------------------------------------------------------------------------
 * Swift imports a C struct's function-pointer members as *optional closures*
 * (because a null pointer is representable), and IOKit's COM interfaces are
 * reached through TWO levels of pointer. Calling one from Swift therefore looks
 * like
 *
 *     if let f = dev.pointee.pointee.USBDeviceOpen { kr = f(dev) }
 *
 * which is both noisy and easy to get subtly wrong — and getting it wrong here
 * means calling an arbitrary function pointer on a real device. Every vtable
 * access is therefore funnelled through a named C function below, so the Swift
 * side sees plain functions and never touches a raw slot.
 *
 * ---------------------------------------------------------------------------
 * THE DOUBLE INDIRECTION — read this before touching a vtable call
 * ---------------------------------------------------------------------------
 * QueryInterface hands back a T**, not a T*. `h->plugin` is
 * IOCFPlugInInterface**; `h->dev` and `h->intf` must likewise be
 * X280FP_DevVtbl** and X280FP_IntfVtbl**. Every call is therefore
 *
 *     (*h->dev)->USBDeviceOpen(h->dev);
 *      ^^^^^^^^                  ^^^^^^
 *      vtable lookup             self is the T** itself, NOT *h->dev
 *
 * Declaring the field as a single pointer and writing `h->dev->USBDeviceOpen`
 * COMPILES CLEANLY and then crashes: the field actually points at one 8-byte
 * pointer followed by unrelated heap, so reading the slot at offset N yields
 * garbage and the call jumps to it. This happened for real — EXC_BAD_ACCESS at
 * the USBDeviceOpen line, with Xcode stopped in x280usb_open. No compile-only
 * test can catch it, because the types are satisfied by the cast.
 *
 * The `(*obj)->` form is also what libusb does (darwin_usb.c), and it is the
 * same convention X280_QI already used for h->plugin — the bug was that dev and
 * intf did not follow it.
 *
 * Design rules this file follows:
 *   - It is a TRANSPORT, not a protocol. Nothing here knows what a Synaptics
 *     command looks like; it moves bytes and reports IOReturns verbatim.
 *   - It never guesses. If QueryInterface for a given version fails, it falls
 *     back to an older version and records which one answered.
 *   - It is fail-loud. Every step returns a distinct negative sentinel or an
 *     IOReturn so the caller can say exactly where it stopped.
 *   - It never calls ResetDevice / USBDeviceReEnumerate / factory-reset style
 *     operations. Those are not exposed. (docs/01 §3.3: a factory reset would
 *     destroy the sensor's Windows-era pairing, which we may still need.)
 *
 * ---------------------------------------------------------------------------
 * CALL SEQUENCE (Phase 1)
 * ---------------------------------------------------------------------------
 * Strictly ordered; each step resolves one more interface. See the header's
 * REQUIRED CALL ORDER block for which function needs which.
 *
 *   x280usb_find(vid, pid, &h)            -> service + IOCFPlugInInterface  (h->plugin)
 *   x280usb_open(h)                       -> QueryInterface + USBDeviceOpen (h->dev)
 *   x280usb_get_identity(h, &id)          -> VID/PID/class/speed/locationID
 *   x280usb_copy_config_descriptor(h, ..) -> raw descriptor bytes
 *   x280usb_claim_interface(h, 0)         -> CreateInterfaceIterator +
 *                                            USBInterfaceOpen              (h->intf)
 *   x280usb_scan_pipes(h, pipes, n, &cnt) -> GetPipeProperties for every pipeRef
 *   x280usb_write(h, pipeRef, buf, len, ...)      -> WritePipeTO
 *   x280usb_read (h, pipeRef, buf, cap, &n, ...)  -> ReadPipeTO   (bulk only!)
 *   x280usb_read_int(h, pipeRef, buf, cap, &n, t) -> ReadPipe + AbortPipe
 *                                                    (interrupt pipes)
 *   x280usb_close(h) / x280usb_release(h)
 */

/* Feature-test macros. MUST precede every include.
 *
 * x280usb_read_int() uses clock_gettime()/pthread_cond_timedwait(), which are
 * POSIX, and a strict `-std=c11` compile hides them on glibc: the offline test
 * suite failed with "implicit declaration of function 'clock_gettime'" until
 * this was added. macOS exposes them either way, so this changes nothing on the
 * target — it just makes the requirement explicit instead of toolchain-luck.
 * _DARWIN_C_SOURCE is the macOS equivalent of _GNU_SOURCE and keeps the full
 * Darwin namespace visible when the strict-ANSI switch is on. */
#if !defined(_POSIX_C_SOURCE) || (_POSIX_C_SOURCE < 200809L)
#  undef  _POSIX_C_SOURCE
#  define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DARWIN_C_SOURCE
#  define _DARWIN_C_SOURCE 1
#endif

#include "X280USBBridge.h"            /* public: shims, sentinels, uintN_t API */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <errno.h>      /* ETIMEDOUT, for the interrupt-read deadline      */
#include <pthread.h>    /* worker thread behind x280usb_read_int()          */
#include <time.h>       /* clock_gettime -> pthread_cond_timedwait deadline */

#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFPlugIn.h>
#include <CoreFoundation/CoreFoundation.h>

/* -------------------------------------------------------------------------- */
/* Matching-dictionary keys                                                   */
/* -------------------------------------------------------------------------- */
/*
 * These two are NOT reliably provided by the SDK headers reachable from this
 * file, and the failure mode is confusing enough to be worth writing down.
 *
 * CFSTR is not a function. It expands to a string-literal CONCATENATION:
 *
 *     #define CFSTR(s)  ((CFStringRef) __builtin___CFStringMakeConstantString("" s ""))
 *
 * So CFSTR(kUSBVendorId) only compiles if kUSBVendorId is itself a macro
 * expanding to a string literal. If it is undefined, the preprocessor leaves
 * the bare identifier in place and clang sees:
 *
 *     "" kUSBVendorId ""
 *
 * which is a syntax error reported as "Expected ')'" pointing at the
 * identifier -- not "use of undeclared identifier", which is what you would
 * go looking for. That is exactly the error this file produced under Xcode
 * against the macOS 26 SDK at the two CFDictionarySetValue calls below.
 *
 * It compiled fine under the test stubs because tests/stubs/IOKit/IOKitKeys.h
 * defines both. A stub that is more generous than the real SDK is worse than
 * no stub: it turns a compile error into a false pass. The #ifndef fallbacks
 * make the real header authoritative when it does provide them, and remove the
 * dependency when it does not.
 *
 * The literal values are the IORegistry property names as they actually appear
 * in the device tree, confirmed on the target X280 with
 * `ioreg -p IOUSB -l -w 0` (idVendor = 1739, idProduct = 154).
 */
#ifndef kUSBVendorId
#define kUSBVendorId  "idVendor"
#endif
#ifndef kUSBProductId
#define kUSBProductId "idProduct"
#endif
/* Registry key used by x280usb_get_serial(). Keep this project-owned symbol
   rather than wrapping Apple's `kUSBSerialNumberString`: Tahoe SDK headers may
   define that token as a macro whose expansion is already a CF string, making
   application of `CFSTR` to that SDK macro an ambiguous nested macro expansion.
   The literal is the IORegistry property name observed on this X280 and is not an
   ABI value from IOUSBLib. */
#define X280USBRegistrySerialProperty "USB Serial Number"

/* -------------------------------------------------------------------------- */
/* Which IOUSBLib declarations do we get?                                     */
/* -------------------------------------------------------------------------- */
/*
 * IMPORTANT DISTINCTION, and the reason probe v1 failed while this file may
 * not:
 *
 *   probe v1 error:   "No such module 'IOUSBLib'"
 *                     ^^^^^^^^^^^^^^ a SWIFT MODULE error. Swift could not find
 *                     a Clang module by that name. That says nothing about
 *                     whether the C header still ships in the SDK.
 *
 *   this file needs:  the C header <IOKit/usb/IOUSBLib.h>
 *                     libusb still includes exactly that path unconditionally
 *                     (libusb/os/darwin_usb.h:33) and libusb works on macOS 26 —
 *                     its only Tahoe fix (PR #1700) was a property *name*
 *                     change, not a missing header.
 *
 * So: use Apple's real header when the SDK still provides it, and fall back to
 * the vendored declarations only when it does not. Scripts/check-usb-userspace.sh
 * §2 compile-tests this exact include and prints which branch was taken.
 *
 * Either way the struct member NAMES are the same (the vendored copy is
 * verbatim Apple), so every `->USBDeviceOpen(...)` below compiles unchanged.
 * The difference is which typedef we point at, hence the two alias macros.
 */
#if defined(__has_include)
#  if __has_include(<IOKit/usb/IOUSBLib.h>)
#    include <IOKit/usb/IOUSBLib.h>
#    define X280FP_USING_APPLE_HEADER 1
#  endif
#endif

#if !defined(X280FP_USING_APPLE_HEADER)
#  include "X280FP_IOUSBLibVendored.h"
#  define X280FP_USING_APPLE_HEADER 0
#endif

#if X280FP_USING_APPLE_HEADER
   typedef IOUSBDeviceInterface300      X280FP_DevVtbl;
   typedef IOUSBInterfaceInterface190   X280FP_IntfVtbl;
#else
   typedef X280FP_IOUSBDeviceInterface300    X280FP_DevVtbl;
   typedef X280FP_IOUSBInterfaceInterface190 X280FP_IntfVtbl;
#endif

const char *x280usb_header_source(void)
{
#if X280FP_USING_APPLE_HEADER
    return "Apple's <IOKit/usb/IOUSBLib.h> from this SDK";
#else
    return "vendored X280FP_IOUSBLibVendored.h (Apple's header is absent from this SDK)";
#endif
}

/* Optional diagnostic sink.
 *
 * Deliberately NOT variadic: Swift cannot call (or be called through) a C
 * variadic function pointer. The .c formats into a local buffer with vsnprintf
 * and hands Swift a finished NUL-terminated line. NULL is fine and default. */
void (*x280usb_log)(const char *line) = NULL;

static void x280usb_vlog(const char *fmt, ...)
{
    if (!x280usb_log) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    x280usb_log(buf);
}

/* -------------------------------------------------------------------------- */
/* Internals                                                                  */
/* -------------------------------------------------------------------------- */

struct X280USBHandle {
    io_service_t              service;        /* IOUSBHostDevice              */
    io_service_t              intfServiceHeld;/* one ref, kept until release  */
    IOCFPlugInInterface     **plugin;         /* from IOCreatePlugInInterface */
    X280FP_DevVtbl **dev;                 /* QueryInterface result (T**)    */
    X280FP_IntfVtbl **intf;               /* claimed interface (T**)        */
    io_iterator_t             intfIterator;
    int                       deviceVersion;  /* 300 / 197 / 182: which answered */
    int                       interfaceVersion;
    int                       deviceOpened;
    int                       interfaceOpened;
    int                       matchCount;     /* services that matched vid/pid   */
    UInt16                    vid;
    UInt16                    pid;
    /* pipeRef (1..N) -> endpoint address, filled by x280usb_scan_pipes */
    UInt8                     pipeToEndpoint[32];
    UInt8                     pipeCount;
};

/* UInt8/UInt16/UInt32 are Carbon aliases for uint8_t/uint16_t/uint32_t. These
   asserts fail the build rather than silently passing mismatched pointers to a
   vtable function if that ever stops being true. */
typedef char x280fp_assert_u8 [(sizeof(UInt8)  == sizeof(uint8_t))  ? 1 : -1];
typedef char x280fp_assert_u16[(sizeof(UInt16) == sizeof(uint16_t)) ? 1 : -1];
typedef char x280fp_assert_u32[(sizeof(UInt32) == sizeof(uint32_t)) ? 1 : -1];

/* Convenience: the IUnknown slot 0. Kept as a macro so there is exactly one
   place that spells the STDMETHODCALLTYPE dance. */
/* obj is a T**; (*obj) is the vtable; `self` is obj itself. This is verbatim
   libusb's pattern (darwin_usb.c:674), which is the best evidence available
   that IUNKNOWN_C_GUTS puts QueryInterface at offset 0 with no reserved slot:
   if there were a reserved slot, libusb would be calling through it. */
/* Argument convention, derived from libusb (darwin_usb.c:674) which compiles
   against Apple's real headers:
     self  = the interface pointer itself (obj, of type T**), NOT (void*)obj
     iid   = CFUUIDBytes BY VALUE, so REFIID is a value type
     ppv   = LPVOID* i.e. void**, so the out-param is cast to (LPVOID *)
   Getting any of these three wrong is a silent crash at run time, not a
   compile error, because the vtable is reached through a function pointer. */
#define X280_QI(obj, uuidBytes, outPtr) \
    ((*(obj))->QueryInterface((obj), (uuidBytes), (LPVOID *)(outPtr)))

/* -------------------------------------------------------------------------- */
/* find                                                                       */
/* -------------------------------------------------------------------------- */

int x280usb_find(UInt16 vid, UInt16 pid, X280USBHandle **outHandle)
{
    if (!outHandle) return X280USB_ERR_ARG;
    *outHandle = NULL;

    X280USBHandle *h = (X280USBHandle *)calloc(1, sizeof(X280USBHandle));
    if (!h) return X280USB_ERR_ALLOC;
    h->intfIterator  = IO_OBJECT_NULL;
    h->intfServiceHeld = IO_OBJECT_NULL;
    h->service = IO_OBJECT_NULL;
    h->matchCount = 0;
    h->vid = vid;
    h->pid = pid;

    /* Match on the USB *device* (not the interface). IOServiceMatching takes a
       plain C string and returns a consumed-on-call CFMutableDictionaryRef. */
    CFMutableDictionaryRef matching = IOServiceMatching("IOUSBHostDevice");
    if (!matching) {
        /* Older/alternate class name; harmless to try. */
        matching = IOServiceMatching("IOUSBDevice");
    }
    if (!matching) { free(h); return X280USB_ERR_MATCHING; }

    CFNumberRef vidNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt16Type, &vid);
    CFNumberRef pidNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt16Type, &pid);
    if (!vidNum || !pidNum) {
        if (vidNum) CFRelease(vidNum);
        if (pidNum) CFRelease(pidNum);
        free(h); return X280USB_ERR_ALLOC;
    }
    CFDictionarySetValue(matching, CFSTR(kUSBVendorId),  vidNum);
    CFDictionarySetValue(matching, CFSTR(kUSBProductId), pidNum);
    CFRelease(vidNum);
    CFRelease(pidNum);

    io_iterator_t iter = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceGetMatchingServices(x280fpMainPort(), matching, &iter);
    /* matching is consumed by IOServiceGetMatchingServices even on failure. */
    if (kr != KERN_SUCCESS) { free(h); return (int)kr; }

    io_service_t svc = IOIteratorNext(iter);
    if (svc == IO_OBJECT_NULL) {
        IOObjectRelease(iter);
        free(h);
        return X280USB_ERR_NOT_FOUND;
    }

    /* If several matched, take the first but report how many there were. */
    int matches = 1;
    io_service_t extra;
    while ((extra = IOIteratorNext(iter)) != IO_OBJECT_NULL) { matches++; IOObjectRelease(extra); }
    IOObjectRelease(iter);
    h->matchCount = matches;

    /* Now the plug-in. This is the call that dlopens IOUSBLib.bundle. */
    SInt32 score = 0;
    kr = IOCreatePlugInInterfaceForService(svc,
                                           kIOUSBDeviceUserClientTypeID,
                                           kIOCFPlugInInterfaceID,
                                           &h->plugin,
                                           &score);
    if (kr != KERN_SUCCESS || !h->plugin) {
        IOObjectRelease(svc);
        free(h);
        /* Distinguish "no plugin advertised" from other failures: the caller
           uses this to decide whether userspace is available at all. */
        return (kr == KERN_SUCCESS) ? X280USB_ERR_NO_PLUGIN : (int)kr;
    }

    h->service = svc;
    *outHandle = h;
    return X280USB_OK;
}

int x280usb_match_count(X280USBHandle *h)
{
    return h ? h->matchCount : 0;
}

/* -------------------------------------------------------------------------- */
/* Registry string properties                                                 */
/* -------------------------------------------------------------------------- */

/*
 * x280usb_get_serial - the factory serial number, e.g. f621b486e6c3.
 *
 * WHY THIS READS THE REGISTRY AND NOT THE DEVICE
 * ----------------------------------------------
 * The serial is the USB iSerialNumber STRING descriptor. Reading it from the
 * device means a GET_DESCRIPTOR control transfer, which needs an open device and
 * would mean adding a control-transfer path this shim does not otherwise have -
 * everything below is bulk and interrupt traffic on pipes. The kernel already
 * performed that transfer at enumeration and published the result as the
 * "USB Serial Number" property of the IOUSBHostDevice node: the same value
 * `ioreg -p IOUSB -l -w 0` prints, and the same one the Phase-1 diagnostics
 * recorded for this sensor. Reading it therefore needs no device access at all,
 * which is what makes it usable for two things a control transfer could not do:
 * answering immediately after find(), and answering while ANOTHER process holds
 * the interface (the daemon can name the sensor it could not open).
 *
 * Deliberately not folded into X280USBIdentity: that struct is compared
 * field-by-field against the vendored IOUSBLib layout by tests/abi_compare.c, and
 * growing it would change its size for no benefit.
 *
 * Returns X280USB_OK when a non-empty serial was copied into buf (always
 * NUL-terminated). X280USB_ERR_NOT_FOUND means the property is absent or is not
 * a string - the honest answer for a device that shipped without a serial
 * descriptor, and NOT a transport failure: the caller must report "unknown
 * serial", not "cannot talk to the sensor". X280USB_ERR_TRUNCATED means it did
 * not fit in bufCap; X280USB_ERR_ARG means bad arguments or no find() yet.
 */
int x280usb_get_serial(X280USBHandle *h, char *buf, int bufCap)
{
    if (!buf || bufCap <= 0) return X280USB_ERR_ARG;
    buf[0] = '\0';
    if (!h || h->service == IO_OBJECT_NULL) return X280USB_ERR_ARG;

    CFTypeRef v = IORegistryEntryCreateCFProperty(h->service,
                                                  CFSTR(X280USBRegistrySerialProperty),
                                                  kCFAllocatorDefault, 0);
    if (!v) return X280USB_ERR_NOT_FOUND;

    int rc = X280USB_ERR_NOT_FOUND;
    if (CFGetTypeID(v) == CFStringGetTypeID()) {
        CFStringRef str = (CFStringRef)v;
        if (CFStringGetCString(str, buf, (CFIndex)bufCap, kCFStringEncodingUTF8)) {
            rc = (buf[0] != '\0') ? X280USB_OK : X280USB_ERR_NOT_FOUND;
        } else {
            /* Either it does not fit or it is not representable in UTF-8. Tell
               the two apart rather than reporting both as "absent". */
            CFIndex need = CFStringGetMaximumSizeForEncoding(CFStringGetLength(str),
                                                             kCFStringEncodingUTF8) + 1;
            rc = (need > (CFIndex)bufCap) ? X280USB_ERR_TRUNCATED
                                          : X280USB_ERR_NOT_FOUND;
            buf[0] = '\0';
        }
    }
    CFRelease(v);
    return rc;
}

/* -------------------------------------------------------------------------- */
/* QueryInterface cascade + open                                              */
/* -------------------------------------------------------------------------- */

int x280usb_open(X280USBHandle *h)
{
    if (!h || !h->plugin) return X280USB_ERR_ARG;
    if (h->dev) return X280USB_OK;   /* idempotent */

    void *cfPlug = NULL;

    /* Try newest first. Slots 0..37 are identical in 182/197/300 (verified by
       enumerating Apple's header), so one struct declaration serves all three;
       the version only decides what QueryInterface will hand back. */
    if (X280_QI(h->plugin, CFUUIDGetUUIDBytes(kIOUSBDeviceInterfaceID300), &cfPlug) == S_OK && cfPlug) {
        h->dev = (X280FP_DevVtbl **)cfPlug;
        h->deviceVersion = 300;
    } else if (X280_QI(h->plugin, CFUUIDGetUUIDBytes(kIOUSBDeviceInterfaceID197), &cfPlug) == S_OK && cfPlug) {
        h->dev = (X280FP_DevVtbl **)cfPlug;
        h->deviceVersion = 197;
    } else if (X280_QI(h->plugin, CFUUIDGetUUIDBytes(kIOUSBDeviceInterfaceID182), &cfPlug) == S_OK && cfPlug) {
        h->dev = (X280FP_DevVtbl **)cfPlug;
        h->deviceVersion = 182;
    } else {
        return X280USB_ERR_QI_FAILED;
    }

    IOReturn kr = (*h->dev)->USBDeviceOpen(h->dev);
    if (kr != kIOReturnSuccess) {
        /* kIOReturnExclusiveAccess means something else already has it. Report
           it distinctly: that is a real, actionable finding, not a bug. */
        return (kr == kIOReturnExclusiveAccess) ? X280USB_ERR_EXCLUSIVE : (int)kr;
    }
    h->deviceOpened = 1;
    return X280USB_OK;
}

/* -------------------------------------------------------------------------- */
/* identity + descriptors                                                     */
/* -------------------------------------------------------------------------- */

int x280usb_get_identity(X280USBHandle *h, X280USBIdentity *out)
{
    if (!h || !h->dev || !out) return X280USB_ERR_ARG;
    memset(out, 0, sizeof(*out));

    out->deviceInterfaceVersion = h->deviceVersion;

    UInt16 v16; UInt8 v8; UInt32 v32; USBDeviceAddress addr = 0;

    if ((*h->dev)->GetDeviceVendor(h->dev, &v16) == kIOReturnSuccess)  out->idVendor  = v16;
    if ((*h->dev)->GetDeviceProduct(h->dev, &v16) == kIOReturnSuccess) out->idProduct = v16;
    if ((*h->dev)->GetDeviceClass(h->dev, &v8) == kIOReturnSuccess)    out->bDeviceClass = v8;
    if ((*h->dev)->GetDeviceSubClass(h->dev, &v8) == kIOReturnSuccess) out->bDeviceSubClass = v8;
    if ((*h->dev)->GetDeviceProtocol(h->dev, &v8) == kIOReturnSuccess) out->bDeviceProtocol = v8;
    if ((*h->dev)->GetDeviceSpeed(h->dev, &v8) == kIOReturnSuccess)    out->deviceSpeed = v8;
    if ((*h->dev)->GetDeviceAddress(h->dev, &addr) == kIOReturnSuccess) out->deviceAddress = (uint32_t)addr;
    if ((*h->dev)->GetLocationID(h->dev, &v32) == kIOReturnSuccess)    out->locationID = v32;
    if ((*h->dev)->GetNumberOfConfigurations(h->dev, &v8) == kIOReturnSuccess) out->numConfigurations = v8;
    if ((*h->dev)->GetConfiguration(h->dev, &v8) == kIOReturnSuccess)  out->currentConfiguration = v8;
    return X280USB_OK;
}

int x280usb_copy_config_descriptor(X280USBHandle *h, UInt8 configIndex,
                                   void *buf, UInt32 bufCap, UInt32 *outLen)
{
    if (!h || !h->dev || !buf || bufCap == 0) return X280USB_ERR_ARG;
    if (outLen) *outLen = 0;

    IOUSBConfigurationDescriptorPtr desc = NULL;
    IOReturn kr = (*h->dev)->GetConfigurationDescriptorPtr(h->dev, configIndex, &desc);
    if (kr != kIOReturnSuccess || !desc) return (int)kr;

    /* How long is the whole thing?
     *
     * The obvious answer, USBToHostWord(desc->wTotalLength), is NOT safe on its
     * own: whether the kernel hands this blob back in USB (little-endian) or
     * host byte order is not documented, and a wrong guess yields either a
     * byte-swapped length or a plausible-looking nonsense one.
     *
     * The chain walk is also not safe on its own: it discovers the length of
     * the descriptor chain but has no idea how big the backing allocation is,
     * so on a truncated blob it would keep walking into whatever follows.
     *
     * So use both and require them to agree. Every USB descriptor starts with
     * bLength then bDescriptorType — both single bytes, hence byte-order free —
     * so the walk is unambiguous; and wTotalLength read in both byte orders
     * gives two candidates. Exactly one of the three should match the walk.
     */
    const UInt8 *raw = (const UInt8 *)desc;
    const UInt32 hardCap = 4096;   /* config descriptors cannot approach this */
    const UInt32 minCfg  = (UInt32)sizeof(IOUSBConfigurationDescriptor);

    UInt32 walked = 0;
    while (walked < hardCap) {
        UInt8 bLength = raw[walked];
        if (bLength < 2) break;                    /* 0 or 1 = malformed / end */
        if (walked + bLength > hardCap) break;
        walked += bLength;
        /* Stop if the blob ends exactly here: reading raw[walked] in that case
           would be a one-byte read past the cached descriptor. Not
           hypothetical — an exactly-sized blob with no trailing padding hits
           it. (Caught by testing the walk against such a blob.) */
        if (walked >= hardCap) break;
        if (raw[walked] < 2) break;
    }

    UInt32 le = (UInt32)(raw[2] | ((UInt32)raw[3] << 8));
    UInt32 be = (UInt32)(((UInt32)raw[2] << 8) | raw[3]);

    UInt32 total = 0;
    if (walked >= minCfg && (walked == le || walked == be)) {
        total = walked;                     /* both methods agree: certain    */
    } else if (le >= minCfg && le <= hardCap && le == walked) {
        total = le;
    } else if (walked >= minCfg) {
        total = walked;                     /* walk sane, wTotalLength is not */
    } else if (le >= minCfg && le <= hardCap) {
        total = le;                         /* walk failed, trust LE          */
    } else if (be >= minCfg && be <= hardCap) {
        total = be;
    } else {
        return X280USB_ERR_TRUNCATED;       /* neither method produced a size */
    }

    x280usb_vlog("config[%u] size: chain-walk=%u wTotalLength(LE)=%u (BE)=%u -> using %u%s",
                 (unsigned)configIndex, (unsigned)walked, (unsigned)le, (unsigned)be,
                 (unsigned)total,
                 (total == walked && (walked == le || walked == be)) ? " (confirmed)" : " (UNCONFIRMED)");

    UInt32 n = (total < bufCap) ? total : bufCap;
    memcpy(buf, desc, n);
    if (outLen) *outLen = n;
    return (n < total) ? X280USB_ERR_TRUNCATED : X280USB_OK;
}

/* -------------------------------------------------------------------------- */
/* configuration                                                              */
/* -------------------------------------------------------------------------- */

/* IOUSBDeviceInterface::SetConfiguration (slot 22, _Static_assert'ed in
   X280FP_IOUSBLibVendored.h).

   WHY THIS EXISTS. GetConfiguration() == 0 means "no configuration selected":
   USB 2.0 puts a device that has been addressed but not configured in exactly
   that state. With nothing selected the kernel instantiates NO
   IOUSBHostInterface objects, so CreateInterfaceIterator() legitimately finds
   nothing and x280usb_claim_interface() returns X280USB_ERR_NO_SUCH_INTERFACE
   (-8). That -8 is an accurate report, not an iterator bug -- there is nothing
   to iterate.

   python-validity always calls usb.set_configuration(), because libusb requires
   it before claiming. The IOKit port originally skipped it on the assumption
   that the kernel had already selected configuration 1. That holds after a
   normal enumeration, but NOT after the sensor has been told to reboot itself
   (sensor.py:reboot(), cmd 05 02 00): a warm firmware reset can leave the
   device attached at the same address with its configuration dropped and no
   re-enumeration event for the kernel to react to.

   Refuses if an interface is already claimed -- SetConfiguration would tear the
   interfaces down underneath us. configNum 0 is refused for the same reason the
   spec makes it meaningless here: it would deconfigure the device. */
int x280usb_set_configuration(X280USBHandle *h, UInt8 configNum)
{
    if (!h || !h->dev) return X280USB_ERR_ARG;
    if (h->intf) return X280USB_ERR_ARG;      /* never reconfigure under a claim */
    if (configNum == 0) return X280USB_ERR_ARG;

    /* Drop any iterator a previous failed claim left behind, or we leak a
       reference and keep holding a stale (empty) interface list. */
    if (h->intfIterator != IO_OBJECT_NULL) {
        IOObjectRelease(h->intfIterator);
        h->intfIterator = IO_OBJECT_NULL;
    }

    IOReturn kr = (*h->dev)->SetConfiguration(h->dev, configNum);
    return kr == kIOReturnSuccess ? X280USB_OK : (int)kr;
}

/* -------------------------------------------------------------------------- */
/* claim interface                                                            */
/* -------------------------------------------------------------------------- */

int x280usb_claim_interface(X280USBHandle *h, UInt8 interfaceNumber)
{
    if (!h || !h->dev) return X280USB_ERR_ARG;
    if (h->intf) return X280USB_OK;   /* idempotent */

    /* A previous FAILED claim stored an iterator here. Release it before making
       a new one: retries are now a real path (the caller retries while the
       kernel finishes creating interface objects after SetConfiguration), and
       each retry would otherwise leak a reference and keep the stale, empty
       iterator alive. */
    if (h->intfIterator != IO_OBJECT_NULL) {
        IOObjectRelease(h->intfIterator);
        h->intfIterator = IO_OBJECT_NULL;
    }

    IOUSBFindInterfaceRequest req;
    memset(&req, 0, sizeof(req));
    /* kIOUSBFindInterfaceDontCare is ((UInt16)-1) in Apple's USB.h. Using the
       literal keeps this compiling even if the constant is renamed. */
    req.bInterfaceClass    = kIOUSBFindInterfaceDontCare;
    req.bInterfaceSubClass = kIOUSBFindInterfaceDontCare;
    req.bInterfaceProtocol = kIOUSBFindInterfaceDontCare;
    req.bAlternateSetting  = kIOUSBFindInterfaceDontCare;

    io_iterator_t iter = IO_OBJECT_NULL;
    IOReturn kr = (*h->dev)->CreateInterfaceIterator(h->dev, &req, &iter);
    if (kr != kIOReturnSuccess) return (int)kr;
    h->intfIterator = iter;

    io_service_t intfService = IO_OBJECT_NULL;
    int sawTarget = 0;
    while ((intfService = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
        IOCFPlugInInterface **plug = NULL;
        SInt32 score = 0;
        kr = IOCreatePlugInInterfaceForService(intfService,
                                               kIOUSBInterfaceUserClientTypeID,
                                               kIOCFPlugInInterfaceID,
                                               &plug, &score);
        if (kr != kIOReturnSuccess || !plug) { IOObjectRelease(intfService); continue; }

        void *cf = NULL;
        X280FP_IntfVtbl **iface = NULL;
        int ver = 0;
        if (X280_QI(plug, CFUUIDGetUUIDBytes(kIOUSBInterfaceInterfaceID197), &cf) == S_OK && cf) {
            iface = (X280FP_IntfVtbl **)cf; ver = 197;
        } else if (X280_QI(plug, CFUUIDGetUUIDBytes(kIOUSBInterfaceInterfaceID190), &cf) == S_OK && cf) {
            iface = (X280FP_IntfVtbl **)cf; ver = 190;
        } else if (X280_QI(plug, CFUUIDGetUUIDBytes(kIOUSBInterfaceInterfaceID182), &cf) == S_OK && cf) {
            iface = (X280FP_IntfVtbl **)cf; ver = 182;
        }
        /* plug itself must be released; the QueryInterface'd object is separate. */
        ULONG rel = (*plug)->Release(plug);
        (void)rel;

        if (!iface) { IOObjectRelease(intfService); continue; }

        UInt8 thisIntf = 0xFF;
        (*iface)->GetInterfaceNumber(iface, &thisIntf);
        if (thisIntf != interfaceNumber) {
            (*iface)->Release(iface);
            IOObjectRelease(intfService);
            continue;
        }

        sawTarget = 1;
        kr = (*iface)->USBInterfaceOpen(iface);
        if (kr != kIOReturnSuccess) {
            (*iface)->Release(iface);
            IOObjectRelease(intfService);
            return (kr == kIOReturnExclusiveAccess) ? X280USB_ERR_EXCLUSIVE : (int)kr;
        }
        h->intf = iface;
        h->interfaceVersion = ver;
        h->interfaceOpened = 1;
        h->intfServiceHeld = intfService;   /* keep one ref until release */
        return X280USB_OK;
    }

    return sawTarget ? X280USB_ERR_OPEN_FAILED : X280USB_ERR_NO_SUCH_INTERFACE;
}

/* -------------------------------------------------------------------------- */
/* pipes                                                                      */
/* -------------------------------------------------------------------------- */

int x280usb_scan_pipes(X280USBHandle *h, X280USBPipe *outPipes, int maxPipes, int *outCount)
{
    if (!h || !h->intf) return X280USB_ERR_ARG;
    if (outCount) *outCount = 0;

    UInt8 nEp = 0;
    IOReturn kr = (*h->intf)->GetNumEndpoints(h->intf, &nEp);
    if (kr != kIOReturnSuccess) return (int)kr;

    memset(h->pipeToEndpoint, 0xFF, sizeof(h->pipeToEndpoint));
    h->pipeCount = 0;

    int n = 0;
    /* pipeRef 0 is the default control pipe; 1..nEp are the interface's. */
    for (UInt8 pipeRef = 0; pipeRef <= nEp && n < maxPipes; pipeRef++) {
        UInt8 direction = 0, number = 0, transferType = 0, interval = 0;
        UInt16 maxPacketSize = 0;
        kr = (*h->intf)->GetPipeProperties(h->intf, pipeRef, &direction, &number,
                                        &transferType, &maxPacketSize, &interval);
        if (kr != kIOReturnSuccess) continue;

        if (pipeRef > 0 && pipeRef < 32) {
            UInt8 addr = (UInt8)((direction == kUSBIn) ? (0x80 | number) : number);
            h->pipeToEndpoint[pipeRef] = addr;
            if (pipeRef > h->pipeCount) h->pipeCount = pipeRef;
        }

        if (outPipes) {
            outPipes[n].pipeRef      = pipeRef;
            outPipes[n].direction    = direction;
            outPipes[n].endpointNumber = number;
            outPipes[n].transferType = transferType;
            outPipes[n].maxPacketSize = maxPacketSize;
            outPipes[n].interval     = interval;
            outPipes[n].endpointAddress = (UInt8)((direction == kUSBIn) ? (0x80 | number) : number);
        }
        n++;
    }
    if (outCount) *outCount = n;
    return X280USB_OK;
}

/* Endpoint address (e.g. 0x83) -> pipeRef (1..N). Returns 0 if not mapped. */
UInt8 x280usb_pipe_for_endpoint(X280USBHandle *h, UInt8 endpointAddress)
{
    if (!h) return 0;
    for (UInt8 p = 1; p <= h->pipeCount && p < 32; p++) {
        if (h->pipeToEndpoint[p] == endpointAddress) return p;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* transfers                                                                  */
/* -------------------------------------------------------------------------- */

int x280usb_write(X280USBHandle *h, UInt8 pipeRef, const void *buf, UInt32 len,
                  UInt32 noDataTimeoutMs, UInt32 completionTimeoutMs)
{
    if (!h || !h->intf || (!buf && len)) return X280USB_ERR_ARG;
    if (pipeRef == 0 || pipeRef > 31) return X280USB_ERR_ARG;

    /* WritePipeTO takes the buffer by void*, not const void*. The USB stack
       does not modify an OUT buffer, but we must cast away const to call it. */
    IOReturn kr = (*h->intf)->WritePipeTO(h->intf, pipeRef, (void *)buf, len,
                                       noDataTimeoutMs, completionTimeoutMs);
    return (int)kr;
}

/* BULK-IN / CONTROL read with kernel-enforced timeouts.

   DO NOT USE THIS ON AN INTERRUPT PIPE. ReadPipeTO answers a non-zero timeout
   on an interrupt pipe with kIOReturnBadArgument (0xe00002c2) — Apple's header
   says so explicitly: "Timeouts do not apply to interrupt pipes, so you should
   use the ReadPipe API." Observed on the real X280 when polling EP 0x83.
   Use x280usb_read_int() there. */
int x280usb_read(X280USBHandle *h, UInt8 pipeRef, void *buf, UInt32 capacity,
                 UInt32 *outLen, UInt32 noDataTimeoutMs, UInt32 completionTimeoutMs)
{
    if (!h || !h->intf || !buf || capacity == 0) return X280USB_ERR_ARG;
    if (pipeRef == 0 || pipeRef > 31) return X280USB_ERR_ARG;

    UInt32 size = capacity;
    IOReturn kr = (*h->intf)->ReadPipeTO(h->intf, pipeRef, buf, &size,
                                      noDataTimeoutMs, completionTimeoutMs);
    if (outLen) *outLen = (kr == kIOReturnSuccess || kr == kIOReturnUnderrun) ? size : 0;
    /* kIOReturnTimeout / kIOReturnUnderrun are normal for a bulk pipe whose
       device had nothing more to send; the caller decides whether that is an
       error. We pass them through unchanged rather than hiding them. */
    return (int)kr;
}

/* -------------------------------------------------------------------------- */
/* interrupt-pipe read with a bounded wait                                    */
/* -------------------------------------------------------------------------- */
/*
 * The problem, precisely:
 *
 *   ReadPipeTO  + timeout  -> kIOReturnBadArgument (0xe00002c2) on an
 *                             interrupt pipe. Rejected by design, see above.
 *   ReadPipeTO  + 0/0      -> allowed, but then there is NO timeout at all:
 *                             the call blocks until the sensor reports an
 *                             event, which may be never.
 *   ReadPipe               -> same as ReadPipeTO with 0/0.
 *
 * So the only sanctioned interrupt call blocks indefinitely, and a wait-on-
 * event pipe must be bounded. The standard way out — the one libusb's darwin
 * backend uses (ReadPipeAsync + CFRunLoopRunInMode(timeout) + AbortPipe) — is
 * to start the read somewhere cancellable and cancel it when the deadline
 * passes. AbortPipe is documented to complete outstanding transactions with
 * kIOReturnAborted, so it is a real cancellation point, not a hint.
 *
 * This file already owns a CF-less design, so instead of a run loop the read
 * goes on a worker thread:
 *
 *   worker: ReadPipe(pipeRef, buf, &size)   -> blocks
 *   caller: pthread_cond_timedwait(deadline)
 *             done in time  -> copy the result out, join
 *             deadline hit  -> AbortPipe(pipeRef), join, return ERR_TIMEOUT
 *
 * The join is unconditional and that is deliberate: buf belongs to the caller,
 * and returning while a ReadPipe into it is still outstanding would be a
 * use-after-return the moment the caller reuses or frees the buffer. Joining
 * is safe here because the worker is only ever blocked inside a live pipe —
 * if the interface or pipe were invalid, ReadPipe would already have returned
 * an error rather than blocking, and AbortPipe would have nothing to cancel.
 *
 * One packet per call: an interrupt pipe delivers at most wMaxPacketSize bytes
 * per service interval, so `capacity` should be the endpoint's max packet size
 * (8 for EP 0x83). Asking for more than the pipe has reserved bandwidth for is
 * how kIOReturnNoBandwidth (0xe00002e3) happens — see SetPipePolicy's docs in
 * IOUSBLib.h.
 */

typedef struct {
    X280FP_IntfVtbl **intf;     /* borrowed from the handle for the worker */
    UInt8   pipeRef;
    void   *buf;
    UInt32  capacity;
    UInt32  len;                /* valid only once done == 1               */
    int     kr;                 /* ditto                                   */
    int     done;
    pthread_mutex_t lock;
    pthread_cond_t  cv;
} x280_int_read;

static void *x280_int_read_worker(void *arg)
{
    x280_int_read *r = (x280_int_read *)arg;
    UInt32 size = r->capacity;

    /* The blocking call. No timeout parameter exists for interrupt pipes. */
    IOReturn kr = (*r->intf)->ReadPipe(r->intf, r->pipeRef, r->buf, &size);

    pthread_mutex_lock(&r->lock);
    r->kr   = (int)kr;
    r->len  = (kr == kIOReturnSuccess || kr == kIOReturnUnderrun) ? size : 0;
    r->done = 1;
    pthread_cond_signal(&r->cv);
    pthread_mutex_unlock(&r->lock);
    return NULL;
}

int x280usb_read_int(X280USBHandle *h, UInt8 pipeRef, void *buf, UInt32 capacity,
                     UInt32 *outLen, UInt32 timeoutMs)
{
    if (!h || !h->intf || !buf || capacity == 0) return X280USB_ERR_ARG;
    if (pipeRef == 0 || pipeRef > 31) return X280USB_ERR_ARG;

    /* A ZERO TIMEOUT CANNOT BE HONOURED ON AN INTERRUPT PIPE, AND PRETENDING
       OTHERWISE HANGS THE CALLER.
     *
     * Measured consequence (2026-09-21, real X280): a caller that passed 0 meant
     * "do not wait" and got the opposite. The deadline below is then already in
     * the past, this function aborts immediately — possibly before the worker has
     * reached the USB stack, in which case AbortPipe has nothing to cancel — and
     * the unconditional join then waits for the worker's blocking ReadPipe to
     * return, which on an idle sensor means waiting for a finger. The read that
     * was supposed to cost nothing costs minutes, and it costs them outside
     * whatever loop would have noticed a deadline.
     *
     * One millisecond is not a wait; it is the minimum that guarantees the
     * transfer is actually submitted before the abort can be attempted, which is
     * what makes AbortPipe a real cancellation point. Callers with a real budget
     * (sensor.py uses 100 ms) are unaffected. */
    if (timeoutMs == 0) timeoutMs = 1;

    x280_int_read r;
    memset(&r, 0, sizeof(r));
    r.intf     = h->intf;
    r.pipeRef  = pipeRef;
    r.buf      = buf;
    r.capacity = capacity;

    if (pthread_mutex_init(&r.lock, NULL) != 0) return X280USB_ERR_ALLOC;
    if (pthread_cond_init(&r.cv, NULL) != 0) {
        pthread_mutex_destroy(&r.lock);
        return X280USB_ERR_ALLOC;
    }

    pthread_t th;
    if (pthread_create(&th, NULL, x280_int_read_worker, &r) != 0) {
        pthread_mutex_destroy(&r.lock);
        pthread_cond_destroy(&r.cv);
        return X280USB_ERR_ALLOC;
    }

    /* CLOCK_REALTIME is what pthread_cond_timedwait uses by default. A wall-
       clock jump mid-poll would shorten or lengthen one 200 ms wait; harmless
       here, and it keeps the shim off a macOS-version-dependent condattr. */
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec  += (time_t)(timeoutMs / 1000);
    deadline.tv_nsec += (long)(timeoutMs % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec  += 1;
        deadline.tv_nsec -= 1000000000L;
    }

    int timedOut = 0;
    pthread_mutex_lock(&r.lock);
    while (!r.done) {
        /* Spurious wakeups are allowed, hence the loop; only ETIMEDOUT with
           done still clear counts as a real deadline hit. */
        if (pthread_cond_timedwait(&r.cv, &r.lock, &deadline) == ETIMEDOUT && !r.done) {
            timedOut = 1;
            break;
        }
    }
    int kr  = r.kr;
    UInt32 n = r.len;
    pthread_mutex_unlock(&r.lock);

    if (timedOut) {
        /* Cancel the outstanding transaction, then join so the worker cannot
           still be holding buf when we return. */
        IOReturn akr = (*h->intf)->AbortPipe(h->intf, pipeRef);
        if (akr != kIOReturnSuccess && x280usb_log) {
            x280usb_vlog("read_int: AbortPipe(pipeRef %u) after deadline -> 0x%08x",
                         (unsigned)pipeRef, (unsigned)akr);
        }
        pthread_join(th, NULL);
        pthread_mutex_destroy(&r.lock);
        pthread_cond_destroy(&r.cv);
        if (outLen) *outLen = 0;
        return X280USB_ERR_TIMEOUT;
    }

    pthread_join(th, NULL);
    pthread_mutex_destroy(&r.lock);
    pthread_cond_destroy(&r.cv);
    if (outLen) *outLen = n;
    return kr;
}

int x280usb_clear_stall(X280USBHandle *h, UInt8 pipeRef)
{
    if (!h || !h->intf || pipeRef == 0 || pipeRef > 31) return X280USB_ERR_ARG;
    return (int)(*h->intf)->ClearPipeStallBothEnds(h->intf, pipeRef);
}

int x280usb_abort_pipe(X280USBHandle *h, UInt8 pipeRef)
{
    if (!h || !h->intf || pipeRef > 31) return X280USB_ERR_ARG;
    return (int)(*h->intf)->AbortPipe(h->intf, pipeRef);
}

/* Control transfer on the default pipe (pipeRef 0). Used for GET_DESCRIPTOR
   and similar, and as the safest possible first contact with the sensor. */
int x280usb_control_request(X280USBHandle *h, UInt8 bmRequestType, UInt8 bRequest,
                            UInt16 wValue, UInt16 wIndex,
                            void *data, UInt32 *dataLen, UInt32 timeoutMs)
{
    if (!h || !h->dev) return X280USB_ERR_ARG;

    IOUSBDevRequestTO req;
    memset(&req, 0, sizeof(req));
    req.bmRequestType = bmRequestType;
    req.bRequest      = bRequest;
    req.wValue        = wValue;
    req.wIndex        = wIndex;
    req.wLength       = dataLen ? (UInt16)*dataLen : 0;
    req.pData         = data;
    req.noDataTimeout = timeoutMs;
    req.completionTimeout = timeoutMs;

    IOReturn kr = (*h->dev)->DeviceRequestTO(h->dev, &req);
    if (dataLen) *dataLen = req.wLenDone;
    return (int)kr;
}

/* -------------------------------------------------------------------------- */
/* teardown                                                                   */
/* -------------------------------------------------------------------------- */

int x280usb_close(X280USBHandle *h)
{
    if (!h) return X280USB_ERR_ARG;
    if (h->intf && h->interfaceOpened) {
        (*h->intf)->USBInterfaceClose(h->intf);
        h->interfaceOpened = 0;
    }
    if (h->dev && h->deviceOpened) {
        (*h->dev)->USBDeviceClose(h->dev);
        h->deviceOpened = 0;
    }
    return X280USB_OK;
}

void x280usb_release(X280USBHandle *h)
{
    if (!h) return;
    x280usb_close(h);
    if (h->intf)          { (*h->intf)->Release(h->intf); h->intf = NULL; }
    if (h->dev)           { (*h->dev)->Release(h->dev);   h->dev  = NULL; }
    if (h->intfIterator != IO_OBJECT_NULL) { IOObjectRelease(h->intfIterator); h->intfIterator = IO_OBJECT_NULL; }
    if (h->intfServiceHeld != IO_OBJECT_NULL) { IOObjectRelease(h->intfServiceHeld); h->intfServiceHeld = IO_OBJECT_NULL; }
    if (h->plugin)        { (*h->plugin)->Release(h->plugin); h->plugin = NULL; }
    if (h->service != IO_OBJECT_NULL) { IOObjectRelease(h->service); h->service = IO_OBJECT_NULL; }
    free(h);
}

/* -------------------------------------------------------------------------- */
/* error string                                                               */
/* -------------------------------------------------------------------------- */

/* -------------------------------------------------------------------------- */
/* IOReturn decode table                                                      */
/* -------------------------------------------------------------------------- */
/*
 * Written as literals with an X280FP_ prefix, NOT as Apple's macros, for two
 * concrete reasons:
 *
 *   1. Availability. The generic codes live in <IOKit/IOReturn.h> and the USB
 *      ones in <IOKit/usb/USB.h>, and the offline stub tree only supplies part
 *      of them. Worse, Apple's kIOUSB* macros expand through sys_iokit /
 *      sub_iokit_usb from <mach/error.h>, which the strict-header test config
 *      does not provide: using `case kIOUSBTransactionTimeout:` there failed to
 *      compile with "'sys_iokit' undeclared". A decode helper that only compiles
 *      on some header sets is worse than none.
 *   2. Collisions. tests/run-all.sh asserts our header does not #define any
 *      name Apple declares. An X280FP_ prefix cannot collide.
 *
 * Values are from xnu's iokit/IOKit/IOReturn.h (iokit_common_err(x) =
 * 0xe0000000|x) and from Apple's <IOKit/usb/USB.h> (iokit_usb_err(x) =
 * 0xe0004000|x, per its own comment on line 378). The one that started this
 * table, 0xe00002c2, is independently confirmed by Apple's QA1075, which uses
 * exactly that value as its worked example for kIOReturnBadArgument.
 */
#define X280FP_KR(x) ((int)(0xe0000000u | (x)))

/* generic IOKit (sub_iokit_common) */
#define X280FP_KR_ERROR            X280FP_KR(0x2bc)  /* kIOReturnError           */
#define X280FP_KR_NO_MEMORY        X280FP_KR(0x2bd)  /* kIOReturnNoMemory        */
#define X280FP_KR_NO_RESOURCES     X280FP_KR(0x2be)  /* kIOReturnNoResources     */
#define X280FP_KR_IPC_ERROR        X280FP_KR(0x2bf)  /* kIOReturnIPCError        */
#define X280FP_KR_NO_DEVICE        X280FP_KR(0x2c0)  /* kIOReturnNoDevice        */
#define X280FP_KR_NOT_PRIVILEGED   X280FP_KR(0x2c1)  /* kIOReturnNotPrivileged   */
#define X280FP_KR_BAD_ARGUMENT     X280FP_KR(0x2c2)  /* kIOReturnBadArgument     */
#define X280FP_KR_EXCLUSIVE_ACCESS X280FP_KR(0x2c5)  /* kIOReturnExclusiveAccess */
#define X280FP_KR_UNSUPPORTED      X280FP_KR(0x2c7)  /* kIOReturnUnsupported     */
#define X280FP_KR_INTERNAL_ERROR   X280FP_KR(0x2c9)  /* kIOReturnInternalError   */
#define X280FP_KR_IO_ERROR         X280FP_KR(0x2ca)  /* kIOReturnIOError         */
#define X280FP_KR_NOT_OPEN         X280FP_KR(0x2cd)  /* kIOReturnNotOpen         */
#define X280FP_KR_BUSY             X280FP_KR(0x2d5)  /* kIOReturnBusy            */
#define X280FP_KR_TIMEOUT          X280FP_KR(0x2d6)  /* kIOReturnTimeout         */
#define X280FP_KR_NOT_READY        X280FP_KR(0x2d8)  /* kIOReturnNotReady        */
#define X280FP_KR_NOT_ATTACHED     X280FP_KR(0x2d9)  /* kIOReturnNotAttached     */
#define X280FP_KR_OVERRUN          X280FP_KR(0x2e8)  /* kIOReturnOverrun         */
#define X280FP_KR_UNDERRUN         X280FP_KR(0x2e7)  /* kIOReturnUnderrun        */
#define X280FP_KR_DEVICE_ERROR     X280FP_KR(0x2e9)  /* kIOReturnDeviceError     */
#define X280FP_KR_ABORTED          X280FP_KR(0x2eb)  /* kIOReturnAborted         */
#define X280FP_KR_NO_BANDWIDTH     X280FP_KR(0x2ec)  /* kIOReturnNoBandwidth     */
#define X280FP_KR_NOT_RESPONDING   X280FP_KR(0x2ed)  /* kIOReturnNotResponding   */
#define X280FP_KR_NOT_FOUND        X280FP_KR(0x2f0)  /* kIOReturnNotFound        */
/* legacy IOUSBFamily (sub_iokit_usb) — 0xe0004xxx, see USB.h:378 */
#define X280FP_KR_USB_PIPE_STALLED      X280FP_KR(0x404f) /* kIOUSBPipeStalled          */
#define X280FP_KR_USB_TX_RETURNED       X280FP_KR(0x4050) /* kIOUSBTransactionReturned  */
#define X280FP_KR_USB_TX_TIMEOUT        X280FP_KR(0x4051) /* kIOUSBTransactionTimeout   */
#define X280FP_KR_USB_PORT_SUSPENDED    X280FP_KR(0x4052) /* kIOUSBPortWasSuspended     */
#define X280FP_KR_USB_ENDPOINT_NOT_FOUND X280FP_KR(0x4057)/* kIOUSBEndpointNotFound     */
#define X280FP_KR_USB_UNKNOWN_PIPE      X280FP_KR(0x4061) /* kIOUSBUnknownPipeErr       */
/* IOUSBHostFamily group — 0xe0005xxx (IOUSBHostFamilyDefinitions.h:69) */
#define X280FP_KR_USBHOST_PIPE_STALLED  ((int)0xe0005000) /* kUSBHostReturnPipeStalled  */
#define X280FP_KR_USBHOST_NO_POWER      ((int)0xe0005001) /* kUSBHostReturnNoPower      */

const char *x280usb_strerror(int code)
{
    switch (code) {
    case X280USB_OK:                    return "ok";
    case X280USB_ERR_ARG:               return "bad argument";
    case X280USB_ERR_ALLOC:             return "allocation failed";
    case X280USB_ERR_MATCHING:          return "IOServiceMatching returned NULL";
    case X280USB_ERR_NOT_FOUND:         return "no IOUSBHostDevice matched that VID/PID";
    case X280USB_ERR_NO_PLUGIN:         return "IOCreatePlugInInterfaceForService returned success but no plugin";
    case X280USB_ERR_QI_FAILED:         return "QueryInterface failed for device interface 300/197/182";
    case X280USB_ERR_EXCLUSIVE:         return "kIOReturnExclusiveAccess - something else already owns the device";
    case X280USB_ERR_NO_SUCH_INTERFACE: return "CreateInterfaceIterator found no interface with that number";
    case X280USB_ERR_OPEN_FAILED:       return "USBInterfaceOpen failed";
    case X280USB_ERR_TRUNCATED:         return "caller buffer smaller than descriptor";
    case X280USB_ERR_TIMEOUT:           return "interrupt-pipe deadline expired with no event (normal when idle)";

    /* --- raw IOReturn / kern_return_t, decoded ------------------------ */
    case X280FP_KR_ERROR:            return "kIOReturnError - general error";
    case X280FP_KR_NO_MEMORY:        return "kIOReturnNoMemory";
    case X280FP_KR_NO_RESOURCES:     return "kIOReturnNoResources";
    case X280FP_KR_IPC_ERROR:        return "kIOReturnIPCError - error during the IOKit user-client call";
    case X280FP_KR_NO_DEVICE:        return "kIOReturnNoDevice - device went away / no connection to the IOService";
    case X280FP_KR_NOT_PRIVILEGED:   return "kIOReturnNotPrivileged";
    case X280FP_KR_BAD_ARGUMENT:     return "kIOReturnBadArgument - on a read this almost always means a timeout "
                                            "was passed to ReadPipeTO for an INTERRUPT pipe; use x280usb_read_int";
    case X280FP_KR_EXCLUSIVE_ACCESS: return "kIOReturnExclusiveAccess - something else already owns it";
    case X280FP_KR_UNSUPPORTED:      return "kIOReturnUnsupported";
    case X280FP_KR_INTERNAL_ERROR:   return "kIOReturnInternalError";
    case X280FP_KR_IO_ERROR:         return "kIOReturnIOError";
    case X280FP_KR_NOT_OPEN:         return "kIOReturnNotOpen - interface not open for exclusive access";
    case X280FP_KR_BUSY:             return "kIOReturnBusy - device busy";
    case X280FP_KR_TIMEOUT:          return "kIOReturnTimeout - I/O timeout";
    case X280FP_KR_NOT_READY:        return "kIOReturnNotReady";
    case X280FP_KR_NOT_ATTACHED:     return "kIOReturnNotAttached - device not attached";
    case X280FP_KR_UNDERRUN:         return "kIOReturnUnderrun - short packet, fewer bytes than requested";
    case X280FP_KR_OVERRUN:          return "kIOReturnOverrun - device sent more than the buffer holds";
    case X280FP_KR_DEVICE_ERROR:     return "kIOReturnDeviceError - the device is not working properly";
    case X280FP_KR_ABORTED:          return "kIOReturnAborted - transfer cancelled (AbortPipe / interrupted thread)";
    case X280FP_KR_NO_BANDWIDTH:     return "kIOReturnNoBandwidth - pipe has zero reserved bandwidth; SetPipePolicy "
                                            "is needed, or the request was larger than the interrupt pipe's wMaxPacketSize";
    case X280FP_KR_NOT_RESPONDING:   return "kIOReturnNotResponding - device not responding, endpoint likely halted";
    case X280FP_KR_NOT_FOUND:        return "kIOReturnNotFound";
    case X280FP_KR_USB_PIPE_STALLED: return "kIOUSBPipeStalled - endpoint STALLed, ClearPipeStallBothEnds needed";
    case X280FP_KR_USB_TX_RETURNED:  return "kIOUSBTransactionReturned - transaction returned to the caller";
    case X280FP_KR_USB_TX_TIMEOUT:   return "kIOUSBTransactionTimeout - the transaction timed out";
    case X280FP_KR_USB_PORT_SUSPENDED: return "kIOUSBPortWasSuspended - the port was suspended mid-transaction";
    case X280FP_KR_USB_ENDPOINT_NOT_FOUND: return "kIOUSBEndpointNotFound - pipeRef does not exist on this interface";
    case X280FP_KR_USB_UNKNOWN_PIPE: return "kIOUSBUnknownPipeErr - pipeRef not recognized";
    case X280FP_KR_USBHOST_PIPE_STALLED: return "kUSBHostReturnPipeStalled - endpoint STALLed, ClearPipeStallBothEnds needed";
    case X280FP_KR_USBHOST_NO_POWER: return "kUSBHostReturnNoPower - configuration needs more bus power than available";
    default: {
        /* Anything else is a raw IOReturn / kern_return_t. Render it. */
        static __thread char buf[96];
        snprintf(buf, sizeof(buf), "IOReturn/kern_return 0x%08x", (unsigned)code);
        return buf;
    }
    }
}

int x280usb_reset_device(X280USBHandle *dev) { if (!dev || !dev->dev) return -1; return (int)(*dev->dev)->USBDeviceReEnumerate(dev->dev, 0); }
