//
// ntid_gxfp_tools.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_gxfp_capture.hpp"
#include "../goodix533c/goodix533c_proto.hpp"

#include <CommonCrypto/CommonDigest.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Goodix5A8B {

namespace {

constexpr char configName[] = "sensor-config.bin";
constexpr char configDigest[] = "1d661034be3adda17e7c017389ec4fb12a574f52e2f16dc36a234e3fd0b4bda5";
constexpr char firmwareName[] = "firmware.bin";
constexpr char firmwareDigest[] = "226f0173ba2c61ba6df92f3d1ee15d3e2096646e78752c1a2d3314ccbda0c92f";

struct File {
    explicit File(int descriptor) : fd(descriptor) {}
    ~File() {
        if (fd >= 0)
            close(fd);
    }
    File(const File &) = delete;
    File &operator=(const File &) = delete;
    int fd;
};

int privateDirectory(int parent, const char *name, bool create) {
    if (create && mkdirat(parent, name, 0700) && errno != EEXIST)
        return -1;
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st {};
    if (fstat(fd, &st) || st.st_uid != 0 || (st.st_mode & 0777) != 0700) {
        close(fd);
        return -1;
    }
    return fd;
}

int sensorDirectory(bool create) {
    File parent(privateDirectory(AT_FDCWD, "/private/var/db/NativeTouchID", create));
    return parent.fd < 0 ? -1 : privateDirectory(parent.fd, "gxfp5a8b", create);
}

bool readBytes(int fd, size_t size, std::vector<uint8_t> &bytes) {
    bytes.resize(size);
    size_t offset = 0;
    while (offset < bytes.size()) {
        auto n = read(fd, bytes.data() + offset, bytes.size() - offset);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        offset += static_cast<size_t>(n);
    }
    return true;
}

bool readPrivate(int dir, const char *name, std::vector<uint8_t> &bytes, size_t expected = 0, uid_t owner = 0) {
    File file(openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    struct stat st {};
    if (file.fd < 0 ||
        fstat(file.fd, &st) ||
        !S_ISREG(st.st_mode) ||
        st.st_uid != owner ||
        (st.st_mode & 0777) != 0600 ||
        st.st_nlink != 1 ||
        st.st_size <= 0 ||
        st.st_size > 1024 * 1024 + 20 ||
        (expected && size_t(st.st_size) != expected))
        return false;
    return readBytes(file.fd, static_cast<size_t>(st.st_size), bytes);
}

bool savePrivate(int dir, const char *name, const std::vector<uint8_t> &bytes, bool replace = false) {
    char temp[48];
    snprintf(temp, sizeof(temp), ".%s-%d", name, getpid());
    File file(openat(dir, temp, O_WRONLY | O_NOFOLLOW | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (file.fd < 0)
        return false;
    size_t offset = 0;
    while (offset < bytes.size()) {
        auto n = write(file.fd, bytes.data() + offset, bytes.size() - offset);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        offset += static_cast<size_t>(n);
    }
    const int renamed = replace ? renameat(dir, temp, dir, name) : renameatx_np(dir, temp, dir, name, RENAME_EXCL);
    if (offset == bytes.size() && !fchmod(file.fd, 0600) && !fsync(file.fd) && !renamed)
        return true;
    unlinkat(dir, temp, 0);
    return false;
}

bool matchesDigest(const std::vector<uint8_t> &bytes, const char *expected) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes.data(), static_cast<CC_LONG>(bytes.size()), digest);
    char hex[2 * sizeof(digest) + 1];
    for (size_t i = 0; i < sizeof(digest); ++i)
        snprintf(hex + i * 2, 3, "%02x", unsigned(digest[i]));
    return !strcmp(hex, expected);
}

bool loadVerified(const std::string &path, size_t size, const char *digest, std::vector<uint8_t> &bytes) {
    File file(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW));
    struct stat st {};
    return file.fd >= 0 &&
           !fstat(file.fd, &st) &&
           S_ISREG(st.st_mode) &&
           st.st_size == static_cast<off_t>(size) &&
           readBytes(file.fd, size, bytes) &&
           matchesDigest(bytes, digest);
}

bool extractConfig(const std::string &path, std::vector<uint8_t> &config) {
    // The register table is tied to this exact Goodix 3.1.100.320 DLL.
    constexpr size_t driverSize = 1971408, offset = 0x11a6c0;
    constexpr char driverDigest[] = "7437c02cabd69f25eaeced55f901b965625b9fcbb7fb45ebd2c32a5d9e4e609a";
    static_assert(offset + configSize <= driverSize);
    std::vector<uint8_t> bytes;
    if (!loadVerified(path, driverSize, driverDigest, bytes))
        return false;

    config.assign(bytes.begin() + offset, bytes.begin() + offset + configSize);
    // Correct the vendor table's stale checksum before per-device OTP calibration.
    updateConfigChecksum(config.data());
    return matchesDigest(config, configDigest);
}

bool extractFirmware(const std::string &path, std::vector<uint8_t> &fw) {
    constexpr size_t driverSize = 1971408, offset = 0xf86fa;
    constexpr char driverDigest[] = "7437c02cabd69f25eaeced55f901b965625b9fcbb7fb45ebd2c32a5d9e4e609a";
    static_assert(offset + firmwareSize <= driverSize);
    std::vector<uint8_t> bytes;
    if (!loadVerified(path, driverSize, driverDigest, bytes))
        return false;
    fw.assign(bytes.begin() + offset, bytes.begin() + offset + firmwareSize);
    return matchesDigest(fw, firmwareDigest);
}

}

bool loadRuntimeAssets(std::vector<uint8_t> &configOut,
                       uint8_t pskOut[32],
                       const std::string &pskPathOverride,
                       std::string &error) {
    File dir(sensorDirectory(false));
    if (dir.fd < 0) {
        error = "missing /var/db/NativeTouchID/gxfp5a8b; run ./install_daemon.sh";
        return false;
    }
    if (!readPrivate(dir.fd, configName, configOut, configSize) ||
        word(configOut.data() + configSize - 2) != configChecksum(configOut.data())) {
        error = "missing or invalid GF3268 sensor-config.bin; run ./install_daemon.sh";
        return false;
    }
    std::vector<uint8_t> psk;
    bool ok = false;
    if (!pskPathOverride.empty()) {
        File file(open(pskPathOverride.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
        struct stat st {};
        ok = file.fd >= 0 &&
             !fstat(file.fd, &st) &&
             S_ISREG(st.st_mode) &&
             st.st_size == 32 &&
             readBytes(file.fd, 32, psk);
    } else {
        ok = readPrivate(dir.fd, "sensor.psk", psk, 32);
    }
    if (!ok || psk.size() != 32) {
        if (!psk.empty())
            (void)memset_s(psk.data(), psk.size(), 0, psk.size());
        error = "missing paired sensor.psk; run sudo ./ntidd --sensor gxfp5a8b --tool pair";
        return false;
    }
    memcpy(pskOut, psk.data(), 32);
    (void)memset_s(psk.data(), psk.size(), 0, psk.size());
    return true;
}

bool loadVerifiedFirmware(std::vector<uint8_t> &fwOut, std::string &error) {
    File dir(sensorDirectory(false));
    if (dir.fd < 0 ||
        !readPrivate(dir.fd, firmwareName, fwOut, firmwareSize) ||
        !matchesDigest(fwOut, firmwareDigest)) {
        error = "missing or invalid GF3268 firmware.bin";
        return false;
    }
    return true;
}

bool prepareConfig(const std::string &source, bool install, std::string &output, std::string &error) {
    if (install && geteuid() != 0) {
        error = "install-config requires root";
        return false;
    }
    std::vector<uint8_t> config;
    if (install) {
        if (!loadVerified(source, configSize, configDigest, config)) {
            error = "expected the verified 256-byte GF3268 sensor-config.bin";
            return false;
        }
    } else if (!extractConfig(source, config)) {
        error = "expected the original Wbdi.dll from Goodix 3.1.100.320";
        return false;
    }
    File dir(install ? sensorDirectory(true) : open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dir.fd < 0) {
        error = install ? "cannot open the root-owned NativeTouchID and gxfp5a8b directories (0700)"
                        : "cannot open the output directory";
        return false;
    }
    std::string path = install ? "/var/db/NativeTouchID/gxfp5a8b/" : "./";
    path += configName;
    if (savePrivate(dir.fd, configName, config)) {
        output = "Saved " + path;
        return true;
    }
    std::vector<uint8_t> existing;
    if (readPrivate(dir.fd, configName, existing, configSize, geteuid()) && existing == config) {
        output = "Already configured at " + path;
        return true;
    }
    error = "could not create " + path + " (existing files are never replaced)";
    return false;
}

bool prepareFirmware(const std::string &source, bool install, std::string &output, std::string &error) {
    if (install && geteuid() != 0) {
        error = "install-firmware requires root";
        return false;
    }
    std::vector<uint8_t> fw;
    if (install) {
        if (!loadVerified(source, firmwareSize, firmwareDigest, fw)) {
            error = "expected the verified 26456-byte GF3268 firmware.bin";
            return false;
        }
    } else if (!extractFirmware(source, fw)) {
        error = "expected the original Wbdi.dll from Goodix 3.1.100.320";
        return false;
    }
    File dir(install ? sensorDirectory(true) : open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dir.fd < 0) {
        error = install ? "cannot open the root-owned NativeTouchID and gxfp5a8b directories (0700)"
                        : "cannot open the output directory";
        return false;
    }
    std::string path = install ? "/var/db/NativeTouchID/gxfp5a8b/" : "./";
    path += firmwareName;
    if (savePrivate(dir.fd, firmwareName, fw)) {
        output = "Saved " + path;
        return true;
    }
    std::vector<uint8_t> existing;
    if (readPrivate(dir.fd, firmwareName, existing, firmwareSize, geteuid()) && existing == fw) {
        output = "Already configured at " + path;
        return true;
    }
    error = "could not create " + path + " (existing files are never replaced)";
    return false;
}

bool runTool(Mailbox &bus, const std::string &tool, std::string &output, std::string &error) {
    Capture capture(bus, error);
    if (tool == "status") {
        if (!capture.status(output))
            return false;
        File dir(sensorDirectory(false));
        std::vector<uint8_t> config, fw, psk;
        const bool cfgOk =
            dir.fd >= 0 && readPrivate(dir.fd, configName, config, configSize) && matchesDigest(config, configDigest);
        const bool fwOk =
            dir.fd >= 0 && readPrivate(dir.fd, firmwareName, fw, firmwareSize) && matchesDigest(fw, firmwareDigest);
        const bool pskOk = dir.fd >= 0 && readPrivate(dir.fd, "sensor.psk", psk, 32);
        if (!psk.empty())
            (void)memset_s(psk.data(), psk.size(), 0, psk.size());
        output += cfgOk ? " local-config=verified" : " local-config=missing-or-invalid";
        output += fwOk ? " local-firmware=verified" : " local-firmware=missing";
        output += pskOk ? " local-psk=present" : " local-psk=missing";
        return true;
    }
    if (tool != "pair") {
        error = "unknown GXFP5A8B tool";
        return false;
    }
    File dir(sensorDirectory(true));
    if (dir.fd < 0) {
        error = "expected /var/db/NativeTouchID/gxfp5a8b owned by root (0700)";
        return false;
    }
    std::vector<uint8_t> fw;
    if (!readPrivate(dir.fd, firmwareName, fw, firmwareSize) || !matchesDigest(fw, firmwareDigest)) {
        error = "missing or invalid GF3268 firmware.bin; run ./install_daemon.sh";
        return false;
    }
    if (!capture.pair(fw.data(), fw.size()))
        return false;
    std::vector<uint8_t> psk(goodix533c::kDefaultZeroPsk, goodix533c::kDefaultZeroPsk + 32);
    const bool saved = savePrivate(dir.fd, "sensor.psk", psk, true);
    (void)memset_s(psk.data(), psk.size(), 0, psk.size());
    if (!saved) {
        error = "paired sensor, but failed to save /var/db/NativeTouchID/gxfp5a8b/sensor.psk";
        return false;
    }
    if (!capture.verifyPairing(goodix533c::kDefaultZeroPsk))
        return false;
    output = "gxfp5a8b paired and TLS 1.2 PSK handshake verified";
    return true;
}

}
