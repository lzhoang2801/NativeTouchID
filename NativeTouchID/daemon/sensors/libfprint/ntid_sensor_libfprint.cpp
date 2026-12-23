//
// ntid_sensor_libfprint.cpp
// NativeTouchID
//
// Runtime dlopen() backend for libfprint-2 (LGPL-2.1+ library loaded dynamically
// only if installed on the host; NativeTouchID remains BSD 3-Clause with zero
// compile-time dependency on GLib or libfprint).
//

#include "ntid_sensor_libfprint.hpp"

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <mutex>

namespace {

// Minimal GLib / libfprint-2 C ABI definitions (verified against libfprint-2 headers).
struct NTIDGError {
    uint32_t domain;
    int32_t code;
    char *message;
};

struct NTIDGPtrArray {
    void **pdata;
    uint32_t len;
};

using GDestroyNotify = void (*)(void *);
using FpEnrollProgressCb = void (*)(void *dev, int completedStages, void *print, void *userData, NTIDGError *err);
using FpMatchCb = void (*)(void *dev, void *match, void *print, void *userData, NTIDGError *err);

constexpr uint32_t kFpFeatureCapture = (1U << 0);
constexpr uint32_t kFpFeatureIdentify = (1U << 1);
constexpr uint32_t kFpFeatureStorage = (1U << 3);
constexpr uint32_t kFpFeatureStorageList = (1U << 4);
constexpr uint32_t kFpFeatureStorageDelete = (1U << 5);

constexpr int32_t kFpScanTypeSwipe = 0;

constexpr int32_t kFpRetryGeneral = 0;
constexpr int32_t kFpRetryTooShort = 1;
constexpr int32_t kFpRetryCenterFinger = 2;
constexpr int32_t kFpRetryRemoveFinger = 3;
constexpr int32_t kFpRetryTooFast = 4;

constexpr int32_t kFpFingerRightIndex = 7;

constexpr uint8_t kBlobMagic[4] {'L', 'F', 'P', 'T'};
constexpr uint8_t kBlobVersion = 1U;
constexpr size_t kMaxSerializedPrint = 256U * 1024U;

struct LibfprintAPI {
    bool loaded {false};
    std::string loadedPath;
    void *fpHandle {nullptr};

    // GLib / GObject / GIO
    void (*g_object_unref)(void *) {nullptr};
    void (*g_free)(void *) {nullptr};
    void (*g_error_free)(NTIDGError *) {nullptr};
    void *(*g_cancellable_new)(void) {nullptr};
    void (*g_cancellable_cancel)(void *) {nullptr};
    int (*g_cancellable_is_cancelled)(void *) {nullptr};
    NTIDGPtrArray *(*g_ptr_array_new_with_free_func)(GDestroyNotify) {nullptr};
    void (*g_ptr_array_add)(NTIDGPtrArray *, void *) {nullptr};
    void (*g_ptr_array_unref)(NTIDGPtrArray *) {nullptr};

    // libfprint-2
    void *(*fp_context_new)(void) {nullptr};
    void (*fp_context_enumerate)(void *) {nullptr};
    NTIDGPtrArray *(*fp_context_get_devices)(void *) {nullptr};

    const char *(*fp_device_get_driver)(void *) {nullptr};
    const char *(*fp_device_get_device_id)(void *) {nullptr};
    const char *(*fp_device_get_name)(void *) {nullptr};
    int (*fp_device_get_nr_enroll_stages)(void *) {nullptr};
    int (*fp_device_get_scan_type)(void *) {nullptr};
    int (*fp_device_has_feature)(void *, uint32_t) {nullptr};
    uint32_t (*fp_device_retry_quark)(void) {nullptr};

    int (*fp_device_open_sync)(void *, void *, NTIDGError **) {nullptr};
    int (*fp_device_close_sync)(void *, void *, NTIDGError **) {nullptr};
    void *(*fp_device_enroll_sync)(void *, void *, void *, FpEnrollProgressCb, void *, NTIDGError **) {nullptr};
    int (*fp_device_identify_sync)(void *, NTIDGPtrArray *, void *, FpMatchCb, void *, void **, void **, NTIDGError **) {
        nullptr};
    int (*fp_device_verify_sync)(void *, void *, void *, FpMatchCb, void *, int *, void **, NTIDGError **) {nullptr};
    int (*fp_device_delete_print_sync)(void *, void *, void *, NTIDGError **) {nullptr};
    NTIDGPtrArray *(*fp_device_list_prints_sync)(void *, void *, NTIDGError **) {nullptr};
    int (*fp_device_suspend_sync)(void *, void *, NTIDGError **) {nullptr};
    int (*fp_device_resume_sync)(void *, void *, NTIDGError **) {nullptr};

    void *(*fp_print_new)(void *) {nullptr};
    void (*fp_print_set_finger)(void *, int) {nullptr};
    void (*fp_print_set_username)(void *, const char *) {nullptr};
    void (*fp_print_set_description)(void *, const char *) {nullptr};
    const char *(*fp_print_get_driver)(void *) {nullptr};
    const char *(*fp_print_get_device_id)(void *) {nullptr};
    int (*fp_print_compatible)(void *, void *) {nullptr};
    int (*fp_print_equal)(void *, void *) {nullptr};
    int (*fp_print_serialize)(void *, uint8_t **, size_t *, NTIDGError **) {nullptr};
    void *(*fp_print_deserialize)(const uint8_t *, size_t, NTIDGError **) {nullptr};
};

std::mutex gApiMutex;
LibfprintAPI gApi;

template <typename Fn>
bool resolveSym(void *primary, const char *name, Fn &out, bool required = true) {
    void *sym = primary ? dlsym(primary, name) : nullptr;
    if (!sym)
        sym = dlsym(RTLD_DEFAULT, name);
    out = reinterpret_cast<Fn>(sym);
    return !required || out != nullptr;
}

std::string executableDir() {
    uint32_t sz = 0;
    (void)_NSGetExecutablePath(nullptr, &sz);
    if (sz == 0 || sz > 4096)
        return {};
    std::string path(sz, '\0');
    if (_NSGetExecutablePath(&path[0], &sz) != 0)
        return {};
    size_t slash = path.find_last_of('/');
    return slash != std::string::npos ? path.substr(0, slash) : std::string();
}

const LibfprintAPI *loadLibfprintAPI(const std::string &customPath, std::string *errorOut = nullptr) {
    std::lock_guard<std::mutex> lock(gApiMutex);
    if (gApi.loaded)
        return &gApi;

    std::vector<std::string> candidates;
    if (!customPath.empty())
        candidates.push_back(customPath);
    if (const char *envPath = getenv("NTID_LIBFPRINT_PATH"); envPath && envPath[0])
        candidates.push_back(envPath);
    const std::string exeDir = executableDir();
    if (!exeDir.empty()) {
        candidates.push_back(exeDir + "/libfprint-2.2.dylib");
        candidates.push_back(exeDir + "/lib/libfprint-2.2.dylib");
    }
    candidates.push_back("/Library/Application Support/NativeTouchID/libfprint-2.2.dylib");
    candidates.push_back("/usr/local/lib/libfprint-2.2.dylib");
    candidates.push_back("/opt/homebrew/lib/libfprint-2.2.dylib");
    candidates.push_back("libfprint-2.2.dylib");

    void *handle = nullptr;
    std::string chosenPath;
    for (const std::string &path : candidates) {
        if (path.empty())
            continue;
        handle = dlopen(path.c_str(), RTLD_NOW | RTLD_GLOBAL);
        if (handle) {
            chosenPath = path;
            break;
        }
    }
    if (!handle) {
        if (errorOut)
            *errorOut = "libfprint-2.2.dylib not found (install via Homebrew or pass --opt libfprint_path=...)";
        return nullptr;
    }

    // Ensure GLib/GObject/GIO symbols are globally visible if libfprint did not re-export them.
    size_t slash = chosenPath.find_last_of('/');
    if (slash != std::string::npos) {
        const std::string libDir = chosenPath.substr(0, slash);
        (void)dlopen((libDir + "/libglib-2.0.0.dylib").c_str(), RTLD_NOW | RTLD_GLOBAL);
        (void)dlopen((libDir + "/libgobject-2.0.0.dylib").c_str(), RTLD_NOW | RTLD_GLOBAL);
        (void)dlopen((libDir + "/libgio-2.0.0.dylib").c_str(), RTLD_NOW | RTLD_GLOBAL);
    }

    LibfprintAPI api {};
    api.fpHandle = handle;
    api.loadedPath = chosenPath;

    bool ok = true;
    ok &= resolveSym(handle, "g_object_unref", api.g_object_unref);
    ok &= resolveSym(handle, "g_free", api.g_free);
    ok &= resolveSym(handle, "g_error_free", api.g_error_free);
    ok &= resolveSym(handle, "g_cancellable_new", api.g_cancellable_new);
    ok &= resolveSym(handle, "g_cancellable_cancel", api.g_cancellable_cancel);
    ok &= resolveSym(handle, "g_cancellable_is_cancelled", api.g_cancellable_is_cancelled);
    ok &= resolveSym(handle, "g_ptr_array_new_with_free_func", api.g_ptr_array_new_with_free_func);
    ok &= resolveSym(handle, "g_ptr_array_add", api.g_ptr_array_add);
    ok &= resolveSym(handle, "g_ptr_array_unref", api.g_ptr_array_unref);

    ok &= resolveSym(handle, "fp_context_new", api.fp_context_new);
    ok &= resolveSym(handle, "fp_context_enumerate", api.fp_context_enumerate);
    ok &= resolveSym(handle, "fp_context_get_devices", api.fp_context_get_devices);

    ok &= resolveSym(handle, "fp_device_get_driver", api.fp_device_get_driver);
    ok &= resolveSym(handle, "fp_device_get_device_id", api.fp_device_get_device_id);
    ok &= resolveSym(handle, "fp_device_get_name", api.fp_device_get_name);
    ok &= resolveSym(handle, "fp_device_get_nr_enroll_stages", api.fp_device_get_nr_enroll_stages);
    ok &= resolveSym(handle, "fp_device_get_scan_type", api.fp_device_get_scan_type);
    ok &= resolveSym(handle, "fp_device_has_feature", api.fp_device_has_feature);
    ok &= resolveSym(handle, "fp_device_retry_quark", api.fp_device_retry_quark);

    ok &= resolveSym(handle, "fp_device_open_sync", api.fp_device_open_sync);
    ok &= resolveSym(handle, "fp_device_close_sync", api.fp_device_close_sync);
    ok &= resolveSym(handle, "fp_device_enroll_sync", api.fp_device_enroll_sync);
    ok &= resolveSym(handle, "fp_device_identify_sync", api.fp_device_identify_sync);
    ok &= resolveSym(handle, "fp_device_verify_sync", api.fp_device_verify_sync);
    ok &= resolveSym(handle, "fp_device_delete_print_sync", api.fp_device_delete_print_sync, false);
    ok &= resolveSym(handle, "fp_device_list_prints_sync", api.fp_device_list_prints_sync, false);
    ok &= resolveSym(handle, "fp_device_suspend_sync", api.fp_device_suspend_sync, false);
    ok &= resolveSym(handle, "fp_device_resume_sync", api.fp_device_resume_sync, false);

    ok &= resolveSym(handle, "fp_print_new", api.fp_print_new);
    ok &= resolveSym(handle, "fp_print_set_finger", api.fp_print_set_finger);
    ok &= resolveSym(handle, "fp_print_set_username", api.fp_print_set_username);
    ok &= resolveSym(handle, "fp_print_set_description", api.fp_print_set_description);
    ok &= resolveSym(handle, "fp_print_get_driver", api.fp_print_get_driver);
    ok &= resolveSym(handle, "fp_print_get_device_id", api.fp_print_get_device_id);
    ok &= resolveSym(handle, "fp_print_compatible", api.fp_print_compatible);
    ok &= resolveSym(handle, "fp_print_equal", api.fp_print_equal);
    ok &= resolveSym(handle, "fp_print_serialize", api.fp_print_serialize);
    ok &= resolveSym(handle, "fp_print_deserialize", api.fp_print_deserialize);

    if (!ok) {
        // Never dlclose GLib/libfprint once mapped (GType static registration).
        if (errorOut)
            *errorOut = "loaded libfprint-2.2.dylib is missing required symbols";
        return nullptr;
    }

    api.loaded = true;
    gApi = api;
    return &gApi;
}

bool failWith(std::string *errorOut, const std::string &msg) {
    if (errorOut)
        *errorOut = msg;
    return false;
}

void putLE16(std::vector<uint8_t> &out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
}

void putLE32(std::vector<uint8_t> &out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFU));
}

uint16_t getLE16(const uint8_t *p) { return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8)); }

uint32_t getLE32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t fnv1a64(const std::string &s) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

NTIDCaptureFeedback mapRetryCode(int32_t code) {
    switch (code) {
    case kFpRetryTooShort:
        return NTIDCaptureFeedback::TooShort;
    case kFpRetryCenterFinger:
        return NTIDCaptureFeedback::InsufficientArea;
    case kFpRetryRemoveFinger:
        return NTIDCaptureFeedback::LiftFinger;
    case kFpRetryTooFast:
        return NTIDCaptureFeedback::Moved;
    case kFpRetryGeneral:
    default:
        return NTIDCaptureFeedback::PoorQuality;
    }
}

void *selectLibfprintDevice(const LibfprintAPI *api,
                            void *ctx,
                            const std::string &driverFilter,
                            const std::string &deviceFilter) {
    NTIDGPtrArray *devs = api->fp_context_get_devices(ctx);
    if (!devs || devs->len == 0)
        return nullptr;

    for (uint32_t i = 0; i < devs->len; i++) {
        void *d = devs->pdata[i];
        if (!d)
            continue;
        const char *drv = api->fp_device_get_driver(d);
        const char *did = api->fp_device_get_device_id(d);
        if (!driverFilter.empty() && (!drv || driverFilter != drv))
            continue;
        if (!deviceFilter.empty() && (!did || deviceFilter != did))
            continue;
        return d;
    }
    return nullptr;
}

struct EnrollProgressBridge {
    const LibfprintAPI *api {nullptr};
    const NTIDSensorCallbacks *callbacks {nullptr};
    uint64_t opId {0};
    uint32_t totalStages {8U};
};

void onLibfprintEnrollProgress(void * /*dev*/, int completed, void * /*print*/, void *userData, NTIDGError *err) {
    auto *b = static_cast<EnrollProgressBridge *>(userData);
    if (!b || !b->callbacks)
        return;

    if (err) {
        if (b->api && err->domain == b->api->fp_device_retry_quark()) {
            if (b->callbacks->onFingerDown)
                b->callbacks->onFingerDown();
            if (b->callbacks->onCaptureFeedback)
                b->callbacks->onCaptureFeedback(b->opId, mapRetryCode(err->code));
            if (b->callbacks->onFingerUp)
                b->callbacks->onFingerUp();
        }
        return;
    }

    if (b->callbacks->onFingerDown)
        b->callbacks->onFingerDown();
    if (b->callbacks->onEnrollProgress) {
        uint32_t done = completed > 0 ? static_cast<uint32_t>(completed) : 1U;
        uint32_t total = b->totalStages > 0 ? b->totalStages : done;
        b->callbacks->onEnrollProgress(b->opId, done, total);
    }
    if (b->callbacks->onFingerUp)
        b->callbacks->onFingerUp();
}

struct MatchProgressBridge {
    const LibfprintAPI *api {nullptr};
    const NTIDSensorCallbacks *callbacks {nullptr};
    uint64_t opId {0};
};

void onLibfprintMatchCallback(void * /*dev*/, void * /*match*/, void * /*print*/, void *userData, NTIDGError *err) {
    auto *b = static_cast<MatchProgressBridge *>(userData);
    if (!b || !b->callbacks || !err)
        return;
    if (b->api && err->domain == b->api->fp_device_retry_quark()) {
        if (b->callbacks->onFingerDown)
            b->callbacks->onFingerDown();
        if (b->callbacks->onCaptureFeedback)
            b->callbacks->onCaptureFeedback(b->opId, mapRetryCode(err->code));
        if (b->callbacks->onFingerUp)
            b->callbacks->onFingerUp();
    }
}

} // namespace

const NTIDSensorDescriptor &NTIDLibfprintSensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc {
        "libfprint",
        "libfprint-2 Generic USB Fingerprint Backend (opt-in dlopen)",
        "libfprint",
        {}, // Dynamic discovery via libfprint-2.2.dylib; native drivers always win first.
        kNTIDSensorCapMatchOnHost | kNTIDSensorCapMatchOnChip,
        8U,
        "LFPR0000000000000001",
    };
    return kDesc;
}

NTIDLibfprintSensor::~NTIDLibfprintSensor() { close(); }

void NTIDLibfprintSensor::logMsg(const char *fmt, ...) const {
    char buf[384];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (callbacks_.onLog)
        callbacks_.onLog(std::string("[libfprint] ") + buf);
    else if (options_.verbose)
        fprintf(stderr, "[libfprint] %s\n", buf);
}

std::vector<uint8_t> NTIDLibfprintSensor::encodeTemplateBlob(const std::string &driver,
                                                             const std::string &deviceId,
                                                             const uint8_t *rawData,
                                                             size_t rawLen) {
    std::vector<uint8_t> out;
    out.reserve(13U + driver.size() + deviceId.size() + rawLen);
    out.insert(out.end(), kBlobMagic, kBlobMagic + sizeof(kBlobMagic));
    out.push_back(kBlobVersion);
    putLE16(out, static_cast<uint16_t>(driver.size()));
    putLE16(out, static_cast<uint16_t>(deviceId.size()));
    putLE32(out, static_cast<uint32_t>(rawLen));
    out.insert(out.end(), driver.begin(), driver.end());
    out.insert(out.end(), deviceId.begin(), deviceId.end());
    if (rawData && rawLen > 0)
        out.insert(out.end(), rawData, rawData + rawLen);
    return out;
}

bool NTIDLibfprintSensor::decodeTemplateBlob(const std::vector<uint8_t> &blob,
                                             std::string &driverOut,
                                             std::string &deviceIdOut,
                                             std::vector<uint8_t> &rawOut) {
    if (blob.size() < 13U)
        return false;
    if (memcmp(blob.data(), kBlobMagic, sizeof(kBlobMagic)) != 0 || blob[4] != kBlobVersion)
        return false;
    const uint16_t drvLen = getLE16(blob.data() + 5);
    const uint16_t devLen = getLE16(blob.data() + 7);
    const uint32_t dataLen = getLE32(blob.data() + 9);
    if (dataLen == 0 || dataLen > kMaxSerializedPrint)
        return false;
    if (13U + static_cast<size_t>(drvLen) + static_cast<size_t>(devLen) + static_cast<size_t>(dataLen) != blob.size())
        return false;

    const size_t drvOff = 13U;
    const size_t devOff = drvOff + drvLen;
    const size_t dataOff = devOff + devLen;
    driverOut.assign(reinterpret_cast<const char *>(blob.data() + drvOff), drvLen);
    deviceIdOut.assign(reinterpret_cast<const char *>(blob.data() + devOff), devLen);
    rawOut.assign(blob.begin() + static_cast<ptrdiff_t>(dataOff), blob.end());
    return true;
}

bool NTIDLibfprintSensor::probe(std::string *detailOut) const {
    const LibfprintAPI *api = loadLibfprintAPI(options_.driverOption("libfprint_path"), nullptr);
    if (!api)
        return false;

    void *ctx = api->fp_context_new();
    if (!ctx)
        return false;
    api->fp_context_enumerate(ctx);
    void *dev =
        selectLibfprintDevice(api, ctx, options_.driverOption("libfprint_driver"), options_.driverOption("libfprint_device"));
    if (!dev) {
        api->g_object_unref(ctx);
        return false;
    }

    if (detailOut) {
        const char *drv = api->fp_device_get_driver(dev);
        const char *name = api->fp_device_get_name(dev);
        const char *did = api->fp_device_get_device_id(dev);
        char buf[256];
        snprintf(buf,
                 sizeof(buf),
                 "%s (%s) id=%s",
                 drv ? drv : "unknown",
                 name ? name : "USB sensor",
                 did ? did : "0");
        *detailOut = buf;
    }
    api->g_object_unref(ctx);
    return true;
}

bool NTIDLibfprintSensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    const LibfprintAPI *api = loadLibfprintAPI(options_.driverOption("libfprint_path"), errorOut);
    if (!api)
        return false;

    void *ctx = api->fp_context_new();
    if (!ctx)
        return failWith(errorOut, "fp_context_new failed");
    api->fp_context_enumerate(ctx);
    void *dev =
        selectLibfprintDevice(api, ctx, options_.driverOption("libfprint_driver"), options_.driverOption("libfprint_device"));
    if (!dev) {
        api->g_object_unref(ctx);
        return failWith(errorOut, "no libfprint-supported USB fingerprint sensor detected");
    }

    const char *drv = api->fp_device_get_driver(dev);
    const char *name = api->fp_device_get_name(dev);
    const char *did = api->fp_device_get_device_id(dev);
    const int stages = api->fp_device_get_nr_enroll_stages(dev);
    const bool moc = api->fp_device_has_feature(dev, kFpFeatureStorage) != 0 ||
                     api->fp_device_has_feature(dev, kFpFeatureCapture) == 0;
    const bool identify = api->fp_device_has_feature(dev, kFpFeatureIdentify) != 0;

    char buf[384];
    snprintf(buf,
             sizeof(buf),
             "libfprint driver=%s name=\"%s\" device_id=%s mode=%s identify=%d enroll_stages=%d lib=\"%s\"",
             drv ? drv : "unknown",
             name ? name : "unknown",
             did ? did : "0",
             moc ? "Match-on-Chip" : "Match-on-Host",
             identify ? 1 : 0,
             stages > 0 ? stages : 8,
             api->loadedPath.c_str());
    summaryOut = buf;
    api->g_object_unref(ctx);
    return true;
}

bool NTIDLibfprintSensor::openDeviceInternal(std::string *errorOut) {
    closeDeviceInternal();
    const LibfprintAPI *api = loadLibfprintAPI(options_.driverOption("libfprint_path"), errorOut);
    if (!api)
        return false;

    void *ctx = api->fp_context_new();
    if (!ctx)
        return failWith(errorOut, "fp_context_new failed");
    api->fp_context_enumerate(ctx);

    void *dev =
        selectLibfprintDevice(api, ctx, options_.driverOption("libfprint_driver"), options_.driverOption("libfprint_device"));
    if (!dev) {
        api->g_object_unref(ctx);
        return failWith(errorOut, "no compatible libfprint USB sensor found");
    }

    NTIDGError *gerr = nullptr;
    if (!api->fp_device_open_sync(dev, nullptr, &gerr)) {
        std::string msg = gerr && gerr->message ? gerr->message : "fp_device_open_sync failed";
        if (gerr)
            api->g_error_free(gerr);
        api->g_object_unref(ctx);
        return failWith(errorOut, msg);
    }

    fpContext_ = ctx;
    fpDevice_ = dev;
    const char *drv = api->fp_device_get_driver(dev);
    const char *did = api->fp_device_get_device_id(dev);
    const char *name = api->fp_device_get_name(dev);
    fpDriverName_ = drv ? drv : "unknown";
    fpDeviceId_ = did ? did : "0";
    fpDeviceName_ = name ? name : "libfprint USB sensor";

    int stages = api->fp_device_get_nr_enroll_stages(dev);
    enrollStages_ = (stages > 0 && stages <= 32) ? static_cast<uint32_t>(stages) : 8U;
    hasIdentify_ = api->fp_device_has_feature(dev, kFpFeatureIdentify) != 0;
    hasStorage_ = api->fp_device_has_feature(dev, kFpFeatureStorage) != 0;
    hasStorageDelete_ = api->fp_device_has_feature(dev, kFpFeatureStorageDelete) != 0;
    hasStorageList_ = api->fp_device_has_feature(dev, kFpFeatureStorageList) != 0;
    isSwipe_ = api->fp_device_get_scan_type(dev) == kFpScanTypeSwipe;
    return true;
}

void NTIDLibfprintSensor::closeDeviceInternal() {
    const LibfprintAPI *api = loadLibfprintAPI(options_.driverOption("libfprint_path"), nullptr);
    if (api && fpDevice_) {
        NTIDGError *gerr = nullptr;
        (void)api->fp_device_close_sync(fpDevice_, nullptr, &gerr);
        if (gerr)
            api->g_error_free(gerr);
        fpDevice_ = nullptr;
    }
    if (api && fpContext_) {
        api->g_object_unref(fpContext_);
        fpContext_ = nullptr;
    }
}

bool NTIDLibfprintSensor::open(const NTIDSensorInitOptions &options,
                               const NTIDSensorCallbacks &callbacks,
                               std::string *errorOut) {
    close();
    options_ = options;
    callbacks_ = callbacks;

    if (!openDeviceInternal(errorOut))
        return false;

    stopWorker_.store(false);
    sleeping_.store(false);
    requestedMode_.store(CaptureMode::Idle);
    activeOpId_.store(0);
    pendingWakeReopen_ = false;
    open_.store(true);

    worker_ = std::thread(&NTIDLibfprintSensor::workerLoop, this);
    logMsg("opened driver=%s name=\"%s\" id=%s stages=%u identify=%d storage=%d",
           fpDriverName_.c_str(),
           fpDeviceName_.c_str(),
           fpDeviceId_.c_str(),
           enrollStages_,
           hasIdentify_ ? 1 : 0,
           hasStorage_ ? 1 : 0);
    return true;
}

void NTIDLibfprintSensor::setActiveCancellable(void *cancellable) {
    std::lock_guard<std::mutex> lock(cancelMutex_);
    activeCancellable_ = cancellable;
}

void NTIDLibfprintSensor::cancelActiveCancellable() {
    std::lock_guard<std::mutex> lock(cancelMutex_);
    if (activeCancellable_) {
        const LibfprintAPI *api = loadLibfprintAPI(options_.driverOption("libfprint_path"), nullptr);
        if (api)
            api->g_cancellable_cancel(activeCancellable_);
    }
}

void NTIDLibfprintSensor::close() {
    if (!open_.exchange(false) && !worker_.joinable()) {
        closeDeviceInternal();
        return;
    }
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        stopWorker_.store(true);
        requestedMode_.store(CaptureMode::Idle);
        activeOpId_.store(0);
    }
    cancelActiveCancellable();
    stateCv_.notify_all();
    if (worker_.joinable())
        worker_.join();
    closeDeviceInternal();
}

std::string NTIDLibfprintSensor::serialNumber() const {
    const uint64_t h = fnv1a64(fpDriverName_ + ":" + fpDeviceId_);
    char buf[32];
    snprintf(buf, sizeof(buf), "LFPR%016llX", static_cast<unsigned long long>(h));
    return buf;
}

std::string NTIDLibfprintSensor::statusSummary() const {
    char buf[224];
    snprintf(buf,
             sizeof(buf),
             "libfprint(%s id=%s open=%d stages=%u identify=%d storage=%d)",
             fpDriverName_.empty() ? "none" : fpDriverName_.c_str(),
             fpDeviceId_.empty() ? "0" : fpDeviceId_.c_str(),
             open_.load() ? 1 : 0,
             enrollStages_,
             hasIdentify_ ? 1 : 0,
             hasStorage_ ? 1 : 0);
    return buf;
}

bool NTIDLibfprintSensor::startEnroll(uint64_t opId,
                                      uint32_t uid,
                                      const uint8_t identityUUID[16],
                                      std::string *errorOut) {
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        enrollUid_ = uid;
        if (identityUUID)
            memcpy(enrollUuid_, identityUUID, 16);
        else
            memset(enrollUuid_, 0, 16);
        activeOpId_.store(opId);
        requestedMode_.store(CaptureMode::Enroll);
    }
    cancelActiveCancellable();
    stateCv_.notify_all();
    return true;
}

bool NTIDLibfprintSensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");
    return activeOpId_.load() == opId;
}

bool NTIDLibfprintSensor::startMatch(uint64_t opId,
                                     const std::vector<NTIDIdentityBlob> &gallery,
                                     bool extendEnroll,
                                     bool allowAdaptiveUpdate,
                                     std::string *errorOut) {
    (void)extendEnroll;
    (void)allowAdaptiveUpdate;
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");

    std::vector<MatchGalleryEntry> parsed;
    parsed.reserve(gallery.size());
    for (const NTIDIdentityBlob &item : gallery) {
        std::string drv, did;
        std::vector<uint8_t> raw;
        if (!decodeTemplateBlob(item.data, drv, did, raw))
            continue;
        if (drv != fpDriverName_ || did != fpDeviceId_)
            continue;
        MatchGalleryEntry entry {};
        entry.uid = item.uid;
        memcpy(entry.uuid, item.uuid, 16);
        entry.serializedPrint = std::move(raw);
        parsed.push_back(std::move(entry));
    }

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        activeGallery_ = std::move(parsed);
        activeOpId_.store(opId);
        requestedMode_.store(CaptureMode::Match);
    }
    cancelActiveCancellable();
    stateCv_.notify_all();
    return true;
}

bool NTIDLibfprintSensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        activeOpId_.store(opId);
        requestedMode_.store(CaptureMode::PresenceDetect);
    }
    cancelActiveCancellable();
    stateCv_.notify_all();
    return true;
}

void NTIDLibfprintSensor::cancelOperation(uint64_t opId) {
    bool cancelled = false;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (opId == 0 || activeOpId_.load() == opId) {
            activeOpId_.store(0);
            activeGallery_.clear();
            requestedMode_.store(CaptureMode::Idle);
            cancelled = true;
        }
    }
    if (cancelled) {
        cancelActiveCancellable();
        stateCv_.notify_all();
    }
}

void NTIDLibfprintSensor::onIdentityRemoved(uint32_t /*uid*/,
                                            const uint8_t /*uuid*/[16],
                                            const std::vector<uint8_t> &templateBlob) {
    if (!hasStorageDelete_)
        return;
    std::string drv, did;
    std::vector<uint8_t> raw;
    if (!decodeTemplateBlob(templateBlob, drv, did, raw))
        return;
    if (drv != fpDriverName_ || did != fpDeviceId_)
        return;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        pendingDeletes_.push_back(std::move(raw));
    }
    stateCv_.notify_all();
}

void NTIDLibfprintSensor::onAllIdentitiesCleared() {
    // Deliberately do not wipe entire chip storage to preserve dual-boot Windows Hello templates.
}

void NTIDLibfprintSensor::prepareForSleep() {
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping_.store(true);
        pendingWakeReopen_ = true;
    }
    cancelActiveCancellable();
    stateCv_.notify_all();
}

void NTIDLibfprintSensor::handleWake() {
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping_.store(false);
    }
    stateCv_.notify_all();
}

bool NTIDLibfprintSensor::handleControlCommand(const std::string &cmd, const std::string & /*arg*/, std::string &replyOut) {
    if (cmd == "slots") {
        char buf[256];
        snprintf(buf,
                 sizeof(buf),
                 "sensor=libfprint driver=%s device_id=%s name=\"%s\" stages=%u storage=%d delete=%d identify=%d",
                 fpDriverName_.c_str(),
                 fpDeviceId_.c_str(),
                 fpDeviceName_.c_str(),
                 enrollStages_,
                 hasStorage_ ? 1 : 0,
                 hasStorageDelete_ ? 1 : 0,
                 hasIdentify_ ? 1 : 0);
        replyOut = buf;
        return true;
    }
    return false;
}

void NTIDLibfprintSensor::processPendingDeletes() {
    const LibfprintAPI *api = loadLibfprintAPI(options_.driverOption("libfprint_path"), nullptr);
    if (!api || !fpDevice_ || !hasStorageDelete_ || !api->fp_device_delete_print_sync)
        return;

    std::vector<std::vector<uint8_t>> batch;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (pendingDeletes_.empty())
            return;
        batch.swap(pendingDeletes_);
    }

    for (const auto &raw : batch) {
        NTIDGError *gerr = nullptr;
        void *fp = api->fp_print_deserialize(raw.data(), raw.size(), &gerr);
        if (gerr) {
            api->g_error_free(gerr);
            gerr = nullptr;
        }
        if (!fp)
            continue;
        if (!api->fp_device_delete_print_sync(fpDevice_, fp, nullptr, &gerr)) {
            logMsg("delete_print_sync failed: %s", gerr && gerr->message ? gerr->message : "unknown");
            if (gerr)
                api->g_error_free(gerr);
        } else {
            logMsg("deleted print from chip storage");
        }
        api->g_object_unref(fp);
    }
}

void NTIDLibfprintSensor::runEnrollOp(uint64_t opId, uint32_t uid, const uint8_t uuid[16]) {
    const LibfprintAPI *api = loadLibfprintAPI(options_.driverOption("libfprint_path"), nullptr);
    if (!api || !fpDevice_) {
        if (callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, "libfprint device not open");
        return;
    }

    void *tmpl = api->fp_print_new(fpDevice_);
    if (!tmpl) {
        if (callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, "fp_print_new failed");
        return;
    }
    api->fp_print_set_finger(tmpl, kFpFingerRightIndex);
    char userBuf[32];
    snprintf(userBuf, sizeof(userBuf), "uid%u", uid);
    api->fp_print_set_username(tmpl, userBuf);
    char descBuf[48];
    snprintf(descBuf, sizeof(descBuf), "ntid-%02x%02x%02x%02x", uuid[0], uuid[1], uuid[2], uuid[3]);
    api->fp_print_set_description(tmpl, descBuf);

    void *cancellable = api->g_cancellable_new();
    setActiveCancellable(cancellable);

    EnrollProgressBridge bridge {};
    bridge.api = api;
    bridge.callbacks = &callbacks_;
    bridge.opId = opId;
    bridge.totalStages = enrollStages_;

    NTIDGError *gerr = nullptr;
    void *enrolled =
        api->fp_device_enroll_sync(fpDevice_, tmpl, cancellable, &onLibfprintEnrollProgress, &bridge, &gerr);

    const bool wasCancelled = api->g_cancellable_is_cancelled(cancellable) != 0 || activeOpId_.load() != opId;
    setActiveCancellable(nullptr);
    api->g_object_unref(cancellable);

    if (!enrolled) {
        std::string reason = gerr && gerr->message ? gerr->message : "enrollment failed";
        if (gerr)
            api->g_error_free(gerr);
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (activeOpId_.load() == opId)
                requestedMode_.store(CaptureMode::Idle);
        }
        if (!wasCancelled && !stopWorker_.load() && !sleeping_.load() && callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, reason);
        return;
    }

    uint8_t *rawBlob = nullptr;
    size_t rawLen = 0;
    NTIDGError *serErr = nullptr;
    bool serOk = api->fp_print_serialize(enrolled, &rawBlob, &rawLen, &serErr) != 0 && rawBlob && rawLen > 0;
    api->g_object_unref(enrolled);

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (activeOpId_.load() == opId)
            requestedMode_.store(CaptureMode::Idle);
    }

    if (!serOk) {
        std::string reason = serErr && serErr->message ? serErr->message : "fp_print_serialize failed";
        if (serErr)
            api->g_error_free(serErr);
        if (rawBlob)
            api->g_free(rawBlob);
        if (!wasCancelled && callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, reason);
        return;
    }

    std::vector<uint8_t> encoded = encodeTemplateBlob(fpDriverName_, fpDeviceId_, rawBlob, rawLen);
    api->g_free(rawBlob);

    logMsg("enrollment completed op=%llu bytes=%zu", static_cast<unsigned long long>(opId), encoded.size());
    if (!wasCancelled && callbacks_.onEnrollCompleted)
        callbacks_.onEnrollCompleted(opId, encoded);
}

void NTIDLibfprintSensor::runMatchOp(uint64_t opId) {
    const LibfprintAPI *api = loadLibfprintAPI(options_.driverOption("libfprint_path"), nullptr);
    if (!api || !fpDevice_)
        return;

    std::vector<MatchGalleryEntry> galleryCopy;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        galleryCopy = activeGallery_;
    }

    if (galleryCopy.empty()) {
        std::unique_lock<std::mutex> lock(stateMutex_);
        stateCv_.wait_for(lock, std::chrono::milliseconds(150), [this, opId]() {
            return stopWorker_.load() || sleeping_.load() || activeOpId_.load() != opId ||
                   requestedMode_.load() != CaptureMode::Match;
        });
        return;
    }

    NTIDGPtrArray *prints = api->g_ptr_array_new_with_free_func(api->g_object_unref);
    std::vector<size_t> indexMap;
    for (size_t i = 0; i < galleryCopy.size(); i++) {
        NTIDGError *derr = nullptr;
        void *fp = api->fp_print_deserialize(galleryCopy[i].serializedPrint.data(),
                                             galleryCopy[i].serializedPrint.size(),
                                             &derr);
        if (derr)
            api->g_error_free(derr);
        if (!fp)
            continue;
        if (!api->fp_print_compatible(fp, fpDevice_)) {
            api->g_object_unref(fp);
            continue;
        }
        api->g_ptr_array_add(prints, fp);
        indexMap.push_back(i);
    }

    if (prints->len == 0) {
        api->g_ptr_array_unref(prints);
        std::unique_lock<std::mutex> lock(stateMutex_);
        stateCv_.wait_for(lock, std::chrono::milliseconds(200), [this, opId]() {
            return stopWorker_.load() || sleeping_.load() || activeOpId_.load() != opId ||
                   requestedMode_.load() != CaptureMode::Match;
        });
        return;
    }

    void *cancellable = api->g_cancellable_new();
    setActiveCancellable(cancellable);

    MatchProgressBridge mbridge {};
    mbridge.api = api;
    mbridge.callbacks = &callbacks_;
    mbridge.opId = opId;

    int matchedIdx = -1;
    bool transportErr = false;

    if (hasIdentify_) {
        void *matched = nullptr;
        void *scanned = nullptr;
        NTIDGError *gerr = nullptr;
        int ok = api->fp_device_identify_sync(
            fpDevice_, prints, cancellable, &onLibfprintMatchCallback, &mbridge, &matched, &scanned, &gerr);
        if (scanned)
            api->g_object_unref(scanned);
        if (ok && matched) {
            for (uint32_t j = 0; j < prints->len; j++) {
                if (matched == prints->pdata[j] || api->fp_print_equal(matched, prints->pdata[j])) {
                    matchedIdx = static_cast<int>(indexMap[j]);
                    break;
                }
            }
            api->g_object_unref(matched);
        } else {
            if (matched)
                api->g_object_unref(matched);
            if (gerr) {
                const bool isRetry = gerr->domain == api->fp_device_retry_quark();
                if (!isRetry && !api->g_cancellable_is_cancelled(cancellable)) {
                    logMsg("identify_sync error: %s", gerr->message ? gerr->message : "unknown");
                    transportErr = true;
                }
                api->g_error_free(gerr);
            }
        }
    } else {
        for (uint32_t j = 0; j < prints->len; j++) {
            if (api->g_cancellable_is_cancelled(cancellable) || activeOpId_.load() != opId)
                break;
            int didMatch = 0;
            void *scanned = nullptr;
            NTIDGError *gerr = nullptr;
            int ok = api->fp_device_verify_sync(
                fpDevice_, prints->pdata[j], cancellable, &onLibfprintMatchCallback, &mbridge, &didMatch, &scanned, &gerr);
            if (scanned)
                api->g_object_unref(scanned);
            if (ok && didMatch) {
                matchedIdx = static_cast<int>(indexMap[j]);
                break;
            }
            if (gerr) {
                const bool isRetry = gerr->domain == api->fp_device_retry_quark();
                if (!isRetry && !api->g_cancellable_is_cancelled(cancellable)) {
                    logMsg("verify_sync error: %s", gerr->message ? gerr->message : "unknown");
                    transportErr = true;
                }
                api->g_error_free(gerr);
                if (transportErr)
                    break;
            }
        }
    }

    const bool wasCancelled = api->g_cancellable_is_cancelled(cancellable) != 0 || activeOpId_.load() != opId;
    setActiveCancellable(nullptr);
    api->g_object_unref(cancellable);
    api->g_ptr_array_unref(prints);

    if (wasCancelled || stopWorker_.load() || sleeping_.load())
        return;

    if (matchedIdx >= 0) {
        const MatchGalleryEntry &hit = galleryCopy[static_cast<size_t>(matchedIdx)];
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (activeOpId_.load() == opId)
                requestedMode_.store(CaptureMode::Idle);
        }
        if (callbacks_.onFingerDown)
            callbacks_.onFingerDown();
        if (callbacks_.onMatchResult)
            callbacks_.onMatchResult(opId, hit.uid, hit.uuid, nullptr);
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
    } else if (transportErr) {
        usleep(200000);
    } else {
        if (callbacks_.onFingerDown)
            callbacks_.onFingerDown();
        if (callbacks_.onNoMatch)
            callbacks_.onNoMatch(opId);
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        usleep(120000);
    }
}

void NTIDLibfprintSensor::runPresenceOp(uint64_t opId) {
    // libfprint has no standalone non-matching presence-only API across all drivers; wait cleanly until cancelled.
    std::unique_lock<std::mutex> lock(stateMutex_);
    stateCv_.wait_for(lock, std::chrono::milliseconds(150), [this, opId]() {
        return stopWorker_.load() || sleeping_.load() || activeOpId_.load() != opId ||
               requestedMode_.load() != CaptureMode::PresenceDetect;
    });
}

void NTIDLibfprintSensor::workerLoop() {
    while (!stopWorker_.load()) {
        if (sleeping_.load()) {
            if (fpDevice_)
                closeDeviceInternal();
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait(lock, [this]() { return stopWorker_.load() || !sleeping_.load(); });
            continue;
        }

        if (pendingWakeReopen_) {
            pendingWakeReopen_ = false;
            usleep(350000);
            for (int attempt = 0; attempt < 5 && !stopWorker_.load() && !sleeping_.load(); attempt++) {
                std::string err;
                if (openDeviceInternal(&err)) {
                    logMsg("wake recovery succeeded");
                    break;
                }
                logMsg("wake recovery attempt %d failed: %s", attempt + 1, err.c_str());
                usleep(350000);
            }
        }

        processPendingDeletes();

        CaptureMode mode = CaptureMode::Idle;
        uint64_t opId = 0;
        uint32_t eUid = 0;
        uint8_t eUuid[16] {};
        {
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait_for(lock, std::chrono::milliseconds(150), [this]() {
                return stopWorker_.load() || sleeping_.load() || pendingWakeReopen_ || !pendingDeletes_.empty() ||
                       requestedMode_.load() != CaptureMode::Idle;
            });
            if (stopWorker_.load() || sleeping_.load() || pendingWakeReopen_)
                continue;
            mode = requestedMode_.load();
            opId = activeOpId_.load();
            eUid = enrollUid_;
            memcpy(eUuid, enrollUuid_, 16);
        }

        if (mode == CaptureMode::Idle || opId == 0)
            continue;

        if (!fpDevice_) {
            std::string err;
            if (!openDeviceInternal(&err)) {
                usleep(300000);
                continue;
            }
        }

        switch (mode) {
        case CaptureMode::Enroll:
            runEnrollOp(opId, eUid, eUuid);
            break;
        case CaptureMode::Match:
            runMatchOp(opId);
            break;
        case CaptureMode::PresenceDetect:
            runPresenceOp(opId);
            break;
        case CaptureMode::Idle:
        default:
            break;
        }
    }
}
