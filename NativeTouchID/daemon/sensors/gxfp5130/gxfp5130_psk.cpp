//
// gxfp5130_psk.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "gxfp5130_psk.hpp"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace gxfp5130 {

namespace {

bool failWith(std::string *errorOut, const std::string &message) {
    if (errorOut)
        *errorOut = message;
    return false;
}

void secureZero(void *ptr, size_t length) {
    volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
    while (length--)
        *p++ = 0;
}

int hexNibble(char ch) {
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F')
        return 10 + (ch - 'A');
    return -1;
}

} // namespace

bool parsePskBlob(const uint8_t *data, size_t length, uint8_t out[kPskLen], std::string *errorOut) {
    if (!out)
        return failWith(errorOut, "invalid PSK output buffer");
    memset(out, 0, kPskLen);
    if (!data || length == 0)
        return failWith(errorOut, "PSK data is empty");

    if (length == kPskLen) {
        memcpy(out, data, kPskLen);
        return true;
    }

    char hex[2 * kPskLen] {};
    size_t hexLen = 0;
    for (size_t i = 0; i < length; i++) {
        char ch = static_cast<char>(data[i]);
        if (isspace(static_cast<unsigned char>(ch)))
            continue;
        if (hexLen >= sizeof(hex))
            return failWith(errorOut, "PSK file must contain 32 raw bytes or 64 hex characters");
        hex[hexLen++] = ch;
    }
    if (hexLen != sizeof(hex)) {
        secureZero(hex, sizeof(hex));
        return failWith(errorOut, "PSK file must contain 32 raw bytes or 64 hex characters");
    }

    for (size_t i = 0; i < kPskLen; i++) {
        int hi = hexNibble(hex[i * 2U]);
        int lo = hexNibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            secureZero(hex, sizeof(hex));
            secureZero(out, kPskLen);
            return failWith(errorOut, "invalid hex character in PSK file");
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    secureZero(hex, sizeof(hex));
    return true;
}

bool loadPskFile(const std::string &path, uint8_t out[kPskLen], std::string *errorOut) {
    if (!out)
        return failWith(errorOut, "invalid PSK output buffer");
    memset(out, 0, kPskLen);
    if (path.empty())
        return failWith(errorOut, "empty PSK file path");

    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        int saved = errno;
        if (saved == ELOOP)
            return failWith(errorOut, "PSK path must be a regular file (symlinks are rejected)");
        return failWith(errorOut, "unable to open PSK file: " + path + " (" + strerror(saved) + ")");
    }

    struct stat st {};
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        ::close(fd);
        return failWith(errorOut, "unable to stat PSK file (" + std::string(strerror(saved)) + ")");
    }
    if (!S_ISREG(st.st_mode)) {
        ::close(fd);
        return failWith(errorOut, "PSK path must be a regular file");
    }
    if ((st.st_mode & 077) != 0) {
        ::close(fd);
        return failWith(errorOut, "PSK file permissions are too broad (expected 0600)");
    }
    if (st.st_size <= 0 || st.st_size > 4096) {
        ::close(fd);
        return failWith(errorOut, "PSK file has an invalid size");
    }

    uint8_t buf[4096] {};
    size_t got = 0;
    while (got < sizeof(buf)) {
        ssize_t n = ::read(fd, buf + got, sizeof(buf) - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int saved = errno;
            secureZero(buf, sizeof(buf));
            ::close(fd);
            return failWith(errorOut, "unable to read PSK file (" + std::string(strerror(saved)) + ")");
        }
        if (n == 0)
            break;
        got += static_cast<size_t>(n);
    }
    ::close(fd);

    if (got > 512U) {
        secureZero(buf, sizeof(buf));
        return failWith(errorOut, "PSK file is too large");
    }
    bool ok = parsePskBlob(buf, got, out, errorOut);
    secureZero(buf, sizeof(buf));
    return ok;
}

} // namespace gxfp5130
