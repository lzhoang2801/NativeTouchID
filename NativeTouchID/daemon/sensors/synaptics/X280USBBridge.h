/*
 * X280Fingerprint — userspace USB transport bridge, public surface.
 *
 * This is the only header Swift needs to see. Opaque handle + plain functions;
 * no vtable pointers cross the boundary (see the rationale in X280USBBridge.c).
 *
 * Error convention: 0 == success, negative == a X280USB_ERR_* sentinel defined
 * below, positive == a raw IOReturn / kern_return_t passed through untouched so
 * it can be read with `ioreg`-style hex and looked up in IOKit/IOReturn.h.
 */

#ifndef X280FP_USB_BRIDGE_H
#define X280FP_USB_BRIDGE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------- */
/* Portability shims                                                          */
/* -------------------------------------------------------------------------- */

/* Which main port does this SDK give us?
 *
 * Three generations exist, and the macOS 26 SDK has moved past both constants:
 *   <= 11.x : kIOMasterPort   (a constant, MACH_PORT_NULL)
 *   12 .. 25: kIOMainPort     (renamed constant, same value)
 *   26      : NEITHER. Both removed. `IOMainPort` is now a FUNCTION:
 *             kern_return_t IOMainPort(mach_port_t bootstrap, mach_port_t *mainPort)
 *
 * Observed on the target machine (MacOSX26.5.sdk, Xcode 26):
 *   error: use of undeclared identifier 'kIOMainPort'; did you mean 'IOMainPort'?
 *
 * So a constant-based shim is not enough; call the function when it exists.
 * Passing MACH_PORT_NULL as the bootstrap port is the documented equivalent of
 * what the old constants did. */
#include <IOKit/IOKitLib.h>   /* brings mach_port_t / MACH_PORT_NULL with it */

static inline mach_port_t x280fpMainPort(void)
{
#if defined(kIOMainPort)
    return kIOMainPort;
#elif defined(kIOMasterPort)
    return kIOMasterPort;
#else
    mach_port_t p = MACH_PORT_NULL;
    (void)IOMainPort(0, &p);
    return p;
#endif
}

/* kIOUSBFindInterfaceDontCare fallback.
 *
 * This used to be guarded with `#ifndef kIOUSBFindInterfaceDontCare`, which
 * CANNOT work: Apple declares it as an ENUM MEMBER in <IOKit/usb/USB.h>, and
 * enum members are invisible to the preprocessor. So the #ifndef was always
 * true, the macro was always defined, and Apple's own declaration then
 * expanded to `((uint16_t)0xFFFF) = 0xFFFF` -> "expected identifier before '('
 * token". The build broke precisely on the SDK-26.5 path, i.e. the one this
 * machine actually uses, because that is the path where Apple's real USB.h is
 * present. It was invisible in testing because the offline stub USB.h did not
 * declare that enum - a stub that is more permissive than the real header
 * hides exactly this class of bug.
 *
 * Correct guard: only define it when Apple's header is genuinely absent, which
 * is the vendored-header path. __has_include sees the file, not the symbol, so
 * it is not fooled by the enum/macro distinction.
 */
#if !__has_include(<IOKit/usb/USB.h>)
#define kIOUSBFindInterfaceDontCare ((uint16_t)0xFFFF)
#endif

/* -------------------------------------------------------------------------- */
/* Error sentinels                                                            */
/* -------------------------------------------------------------------------- */

enum {
    X280USB_OK                    =    0,
    X280USB_ERR_ARG               =   -1,
    X280USB_ERR_ALLOC             =   -2,
    X280USB_ERR_MATCHING          =   -3,
    X280USB_ERR_NOT_FOUND         =   -4,
    X280USB_ERR_NO_PLUGIN         =   -5,
    X280USB_ERR_QI_FAILED         =   -6,
    X280USB_ERR_EXCLUSIVE         =   -7,
    X280USB_ERR_NO_SUCH_INTERFACE =   -8,
    X280USB_ERR_OPEN_FAILED       =   -9,
    X280USB_ERR_TRUNCATED         =  -10,
    /* Only x280usb_read_int() can produce this one: the deadline expired while
       the interrupt pipe still had nothing to report. That is a NORMAL outcome
       for a wait-on-event pipe, not a fault — see the read_int comment. */
    X280USB_ERR_TIMEOUT           =  -11,
};

/* -------------------------------------------------------------------------- */
/* Types                                                                      */
/* -------------------------------------------------------------------------- */

typedef struct X280USBHandle X280USBHandle;   /* opaque; defined in the .c */

typedef struct {
    uint16_t idVendor;
    uint16_t idProduct;
    uint8_t  bDeviceClass;
    uint8_t  bDeviceSubClass;
    uint8_t  bDeviceProtocol;
    uint8_t  deviceSpeed;          /* 1 = Low, 2 = Full, 3 = High (kUSB*Speed) */
    uint8_t  numConfigurations;
    uint8_t  currentConfiguration;
    uint32_t deviceAddress;
    uint32_t locationID;
    int      deviceInterfaceVersion;   /* 300 / 197 / 182 — which one answered */
} X280USBIdentity;

typedef struct {
    uint8_t  pipeRef;          /* 0 = default control pipe, 1..N = interface */
    uint8_t  direction;        /* kUSBOut=0, kUSBIn=1                        */
    uint8_t  endpointNumber;   /* 0..15                                      */
    uint8_t  endpointAddress;  /* direction<<7 | endpointNumber, e.g. 0x83   */
    uint8_t  transferType;     /* 0 control, 1 isoc, 2 bulk, 3 interrupt     */
    uint8_t  interval;
    uint16_t maxPacketSize;
} X280USBPipe;

/* -------------------------------------------------------------------------- */
/* REQUIRED CALL ORDER                                                        */
/* -------------------------------------------------------------------------- */
/*
 *   find  ->  open  ->  claim_interface  ->  scan_pipes  ->  write / read
 *
 * These calls are strictly ordered and the failure mode for calling them out of
 * order is unhelpful: X280USB_ERR_ARG (-1, "bad argument"), which does not say
 * which precondition you missed.
 *
 * The reason there is a ladder at all is that each step resolves a different
 * COM-style interface, and the handle only holds the pointers for the steps
 * completed so far:
 *
 *   x280usb_find            creates the IOCFPlugInInterface      -> h->plugin
 *   x280usb_open            QueryInterface for IOUSBDeviceInterface
 *                           and calls USBDeviceOpen              -> h->dev
 *   x280usb_claim_interface CreateInterfaceIterator +
 *                           USBInterfaceOpen                     -> h->intf
 *
 * So the guards, and what each one requires:
 *
 *   needs h->dev   (call x280usb_open first)
 *       x280usb_get_identity
 *       x280usb_copy_config_descriptor
 *       x280usb_claim_interface
 *       x280usb_control_request
 *
 *   needs h->intf  (call x280usb_claim_interface first)
 *       x280usb_scan_pipes
 *       x280usb_write
 *       x280usb_read
 *       x280usb_read_int
 *       x280usb_clear_stall
 *       x280usb_abort_pipe
 *       x280usb_pipe_for_endpoint
 *
 * Note in particular that get_identity is NOT a pre-open query, even though
 * reading a device's VID/PID feels like something you should be able to do
 * before opening it. It is not: the values come through the
 * IOUSBDeviceInterface vtable. Reading identity before open returns ERR_ARG.
 *
 * x280usb_match_count, x280usb_close, x280usb_release and x280usb_strerror
 * have no precondition beyond a successful find (and the last two tolerate
 * NULL).
 */

/* -------------------------------------------------------------------------- */
/* Lifecycle                                                                  */
/* -------------------------------------------------------------------------- */

/* Locate the device and create the IOCFPlugIn interface for it. Does NOT open
   it — x280usb_find succeeding already proves the userspace plug-in path
   exists on this machine, which is the Phase 1 question.

   After this call only h->plugin is valid. See REQUIRED CALL ORDER above. */
int  x280usb_find(uint16_t vid, uint16_t pid, X280USBHandle **outHandle);

/* How many services matched (1 is normal; >1 means a hub or a duplicate). */
int  x280usb_match_count(X280USBHandle *h);

/* The factory serial number (the USB iSerialNumber string descriptor) exactly as
   the kernel published it in the IORegistry - no device access, so it works
   right after x280usb_find() and even while another process holds the interface.
   buf is filled NUL-terminated; pass 64 for a comfortable cap.
   X280USB_ERR_NOT_FOUND means "this device advertises no serial", which is not a
   transport failure and must not be reported as one. See the .c for why this is
   a registry read rather than a GET_DESCRIPTOR control transfer. */
int  x280usb_get_serial(X280USBHandle *h, char *buf, int bufCap);

/* QueryInterface (cascading 300 -> 197 -> 182) then USBDeviceOpen. */
int  x280usb_open(X280USBHandle *h);

/* Close interface + device. Safe to call more than once. */
int  x280usb_close(X280USBHandle *h);

/* Close, release every IOKit/CF reference, and free the handle. The handle is
   invalid afterwards. Always pair with a successful x280usb_find. */
void x280usb_release(X280USBHandle *h);

/* -------------------------------------------------------------------------- */
/* Introspection                                                              */
/* -------------------------------------------------------------------------- */

/* REQUIRES x280usb_open() to have succeeded — see REQUIRED CALL ORDER. The
   fields come from the IOUSBDeviceInterface vtable (GetDeviceVendor,
   GetLocationID, ...), which does not exist until open resolves it. */
int  x280usb_get_identity(X280USBHandle *h, X280USBIdentity *out);

/* Copy the kernel's cached configuration descriptor (raw bytes, USB byte
   order). configIndex is 0-based. Returns X280USB_ERR_TRUNCATED if bufCap was
   too small, in which case outLen is still the number of bytes copied. */
int  x280usb_copy_config_descriptor(X280USBHandle *h, uint8_t configIndex,
                                    void *buf, uint32_t bufCap, uint32_t *outLen);

/* -------------------------------------------------------------------------- */
/* Configuration                                                              */
/* -------------------------------------------------------------------------- */

/* IOUSBDeviceInterface::SetConfiguration. Needed when GetConfiguration()
   reports 0 (nothing selected), because with no configuration the kernel
   creates no interfaces and x280usb_claim_interface() cannot succeed.
   Refuses if an interface is already claimed, and refuses configNum 0.
   REQUIRES x280usb_open() first. */
int  x280usb_set_configuration(X280USBHandle *h, uint8_t configNum);

/* -------------------------------------------------------------------------- */
/* Interface + pipes                                                          */
/* -------------------------------------------------------------------------- */

/* CreateInterfaceIterator + USBInterfaceOpen on the given bInterfaceNumber.
   REQUIRES x280usb_open() first. */
int  x280usb_claim_interface(X280USBHandle *h, uint8_t interfaceNumber);

/* Enumerate pipeRef 0..GetNumEndpoints(). Pass outPipes=NULL to just count.
   REQUIRES x280usb_claim_interface() first. */
int  x280usb_scan_pipes(X280USBHandle *h, X280USBPipe *outPipes,
                        int maxPipes, int *outCount);

/* Map an endpoint address such as 0x83 to its pipeRef. 0 if not present. */
uint8_t x280usb_pipe_for_endpoint(X280USBHandle *h, uint8_t endpointAddress);

/* -------------------------------------------------------------------------- */
/* Transfers                                                                  */
/* -------------------------------------------------------------------------- */

/* Timeouts are milliseconds and map onto WritePipeTO/ReadPipeTO's
   noDataTimeout / completionTimeout. Use 0 for "no timeout" per Apple's
   convention, but for a WOE interrupt pipe that means blocking forever, so
   pass a real value there. */
int  x280usb_write(X280USBHandle *h, uint8_t pipeRef, const void *buf, uint32_t len,
                   uint32_t noDataTimeoutMs, uint32_t completionTimeoutMs);

int  x280usb_read(X280USBHandle *h, uint8_t pipeRef, void *buf, uint32_t capacity,
                  uint32_t *outLen,
                  uint32_t noDataTimeoutMs, uint32_t completionTimeoutMs);

/* INTERRUPT-pipe read with a bounded wait. Use this instead of x280usb_read
   for any pipe whose transferType is kUSBInterrupt (3).

   WHY x280usb_read CANNOT be used on EP 0x83: ReadPipeTO rejects a non-zero
   timeout on an interrupt pipe. From Apple's own header (IOUSBLib.h,
   IOUSBInterfaceInterface182::ReadPipeTO):

       "Timeouts do not apply to interrupt pipes, so you should use the ReadPipe
        API to perform a read from an interrupt pipe."
       "Returns kIOReturnBadArgument if timeout values are specified for an
        interrupt pipe."

   kIOReturnBadArgument is 0xe00002c2, which is exactly what a 200 ms poll of
   EP 0x83 returned on the real X280. So the only sanctioned call is ReadPipe,
   which blocks with NO timeout at all — unusable for an event pipe that may
   legitimately stay silent for minutes.

   This function therefore issues the blocking ReadPipe on a worker thread and
   bounds the wait the same way libusb's darwin backend does (ReadPipeAsync +
   CFRunLoopRunInMode + AbortPipe): when the deadline expires it calls
   AbortPipe(pipeRef), which completes the outstanding transaction with
   kIOReturnAborted, and then joins the worker so nothing can write into buf
   after this call returns.

   Returns X280USB_OK with *outLen set on success, X280USB_ERR_TIMEOUT when the
   deadline expired with no event (retry — this is the normal idle outcome), or
   the raw IOReturn the kernel gave ReadPipe for anything else.

   capacity should be the pipe's wMaxPacketSize (8 for EP 0x83): an interrupt
   pipe delivers at most one packet per service interval, and asking for more
   than the pipe's reserved bandwidth is how kIOReturnNoBandwidth (0xe00002e3)
   happens. */
int  x280usb_read_int(X280USBHandle *h, uint8_t pipeRef, void *buf, uint32_t capacity,
                      uint32_t *outLen, uint32_t timeoutMs);

int  x280usb_clear_stall(X280USBHandle *h, uint8_t pipeRef);
int  x280usb_abort_pipe(X280USBHandle *h, uint8_t pipeRef);

/* Control transfer on the default pipe. dataLen is in/out: caller sets the
   buffer length, callee overwrites it with wLenDone. */
int  x280usb_control_request(X280USBHandle *h, uint8_t bmRequestType, uint8_t bRequest,
                             uint16_t wValue, uint16_t wIndex,
                             void *data, uint32_t *dataLen, uint32_t timeoutMs);

/* -------------------------------------------------------------------------- */
/* Diagnostics                                                                */
/* -------------------------------------------------------------------------- */

/* Optional sink for transport diagnostics: one finished line per call, no
   formatting needed on the Swift side. Assign NULL to silence.

   This is a plain (non-variadic) function pointer on purpose — Swift cannot
   bridge a C variadic function pointer, so the formatting happens inside the
   .c and Swift just receives the string. */
extern void (*x280usb_log)(const char *line);

/* -------------------------------------------------------------------------- */

/* Which IOUSBLib declarations this build ended up using: Apple's real header
   from the current SDK, or the vendored fallback. Print this in the report —
   it tells us whether Apple only removed the Swift *module* or the C header
   too, which is the single most useful fact for the transport decision. */
const char *x280usb_header_source(void);

/* Human-readable text for a X280USB_ERR_*, or a hex rendering of a raw
   IOReturn. The returned pointer is only valid until the next call on the
   same thread; copy it if you need to keep it. */
const char *x280usb_strerror(int code);

#ifdef __cplusplus
}
#endif

#endif /* X280FP_USB_BRIDGE_H */
