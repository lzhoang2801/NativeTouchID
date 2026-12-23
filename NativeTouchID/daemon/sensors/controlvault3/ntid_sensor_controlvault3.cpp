//
// ntid_sensor_controlvault3.cpp
// NativeTouchID
//
// Native Match-on-Chip driver for Broadcom ControlVault 3 / 3+ USB fingerprint
// sensors using IOKit USB + self-contained NIST P-256 ECDH + CommonCrypto.
//
// Protocol credits: Amos Lobianco / ETH-4711 (controlvault3-fingerprint),
// Dell Latitude 7400 timestamp interrupt sync, and Sukrut Mannari (cvfp_tool.c, MIT).
//

#define __STDC_WANT_LIB_EXT1__ 1

#include "ntid_sensor_controlvault3.hpp"

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#include <Security/SecRandom.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

namespace {

// Self-contained NIST P-256 (secp256r1) ECDH over 4x64-bit limbs (zero CDSA/Keychain dependency,
// safe inside root LaunchDaemons across all macOS versions).
struct Fe256 {
    uint64_t w[4] {0, 0, 0, 0}; // little-endian limbs
};

// p = 2^256 - 2^224 + 2^192 + 2^96 - 1
constexpr Fe256 kP256P {{0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFFULL, 0x0000000000000000ULL, 0xFFFFFFFF00000001ULL}};
// n = FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
constexpr Fe256 kP256N {{0xF3B9CAC2FC632551ULL, 0xBCE6FAADA7179E84ULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL}};
// Gx = 6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
constexpr Fe256 kP256Gx {{0xF4A13945D898C296ULL, 0x77037D812DEB33A0ULL, 0xF8BCE6E563A440F2ULL, 0x6B17D1F2E12C4247ULL}};
// Gy = 4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
constexpr Fe256 kP256Gy {{0xCBB6406837BF51F5ULL, 0x2BCE33576B315ECEULL, 0x8EE7EB4A7C0F9E16ULL, 0x4FE342E2FE1A7F9BULL}};
// b = 5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
constexpr Fe256 kP256B {{0x3BCE3C3E27D2604BULL, 0x651D06B0CC53B0F6ULL, 0xB3EBBD55769886BCULL, 0x5AC635D8AA3A93E7ULL}};

bool feIsZero(const Fe256 &a) { return (a.w[0] | a.w[1] | a.w[2] | a.w[3]) == 0ULL; }

int feCmp(const Fe256 &a, const Fe256 &b) {
    for (int i = 3; i >= 0; i--) {
        if (a.w[i] < b.w[i])
            return -1;
        if (a.w[i] > b.w[i])
            return 1;
    }
    return 0;
}

Fe256 feFromBE(const uint8_t in[32]) {
    Fe256 r {};
    for (int i = 0; i < 4; i++) {
        uint64_t v = 0;
        const uint8_t *p = in + (3 - i) * 8;
        for (int j = 0; j < 8; j++)
            v = (v << 8) | p[j];
        r.w[i] = v;
    }
    return r;
}

void feToBE(const Fe256 &a, uint8_t out[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t v = a.w[3 - i];
        for (int j = 7; j >= 0; j--) {
            out[i * 8 + j] = static_cast<uint8_t>(v & 0xFFU);
            v >>= 8;
        }
    }
}

uint64_t feAddRaw(const Fe256 &a, const Fe256 &b, Fe256 &out) {
    unsigned __int128 c = 0;
    for (int i = 0; i < 4; i++) {
        c += static_cast<unsigned __int128>(a.w[i]) + b.w[i];
        out.w[i] = static_cast<uint64_t>(c);
        c >>= 64;
    }
    return static_cast<uint64_t>(c);
}

uint64_t feSubRaw(const Fe256 &a, const Fe256 &b, Fe256 &out) {
    unsigned __int128 borrow = 0;
    for (int i = 0; i < 4; i++) {
        unsigned __int128 ai = a.w[i];
        unsigned __int128 bi = static_cast<unsigned __int128>(b.w[i]) + borrow;
        out.w[i] = static_cast<uint64_t>(ai - bi);
        borrow = (ai < bi) ? 1U : 0U;
    }
    return static_cast<uint64_t>(borrow);
}

Fe256 feAdd(const Fe256 &a, const Fe256 &b) {
    Fe256 r {};
    uint64_t carry = feAddRaw(a, b, r);
    if (carry || feCmp(r, kP256P) >= 0)
        (void)feSubRaw(r, kP256P, r);
    return r;
}

Fe256 feSub(const Fe256 &a, const Fe256 &b) {
    Fe256 r {};
    if (feSubRaw(a, b, r))
        (void)feAddRaw(r, kP256P, r);
    return r;
}

Fe256 feMul(const Fe256 &a, const Fe256 &b) {
    uint64_t t[8] {0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        unsigned __int128 carry = 0;
        for (int j = 0; j < 4; j++) {
            unsigned __int128 prod =
                static_cast<unsigned __int128>(a.w[i]) * b.w[j] + t[i + j] + carry;
            t[i + j] = static_cast<uint64_t>(prod);
            carry = prod >> 64;
        }
        t[i + 4] = static_cast<uint64_t>(carry);
    }

    // NIST P-256 fast reduction (FIPS 186-4) over 32-bit words c[0..15].
    uint32_t c[16];
    for (int i = 0; i < 8; i++) {
        c[2 * i] = static_cast<uint32_t>(t[i] & 0xFFFFFFFFULL);
        c[2 * i + 1] = static_cast<uint32_t>(t[i] >> 32);
    }

    auto makeW = [](uint32_t w0, uint32_t w1, uint32_t w2, uint32_t w3,
                    uint32_t w4, uint32_t w5, uint32_t w6, uint32_t w7) -> Fe256 {
        return {{(static_cast<uint64_t>(w1) << 32) | w0,
                 (static_cast<uint64_t>(w3) << 32) | w2,
                 (static_cast<uint64_t>(w5) << 32) | w4,
                 (static_cast<uint64_t>(w7) << 32) | w6}};
    };

    const Fe256 s1 = makeW(c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]);
    const Fe256 s2 = makeW(0, 0, 0, c[11], c[12], c[13], c[14], c[15]);
    const Fe256 s3 = makeW(0, 0, 0, c[12], c[13], c[14], c[15], 0);
    const Fe256 s4 = makeW(c[8], c[9], c[10], 0, 0, 0, c[14], c[15]);
    const Fe256 s5 = makeW(c[9], c[10], c[11], c[13], c[14], c[15], c[13], c[8]);
    const Fe256 d1 = makeW(c[11], c[12], c[13], 0, 0, 0, c[8], c[10]);
    const Fe256 d2 = makeW(c[12], c[13], c[14], c[15], 0, 0, c[9], c[11]);
    const Fe256 d3 = makeW(c[13], c[14], c[15], c[8], c[9], c[10], 0, c[12]);
    const Fe256 d4 = makeW(c[14], c[15], 0, c[9], c[10], c[11], 0, c[13]);

    Fe256 r = feAdd(s1, feAdd(s2, s2));
    r = feAdd(r, feAdd(s3, s3));
    r = feAdd(r, s4);
    r = feAdd(r, s5);
    r = feSub(r, d1);
    r = feSub(r, d2);
    r = feSub(r, d3);
    r = feSub(r, d4);
    return r;
}

Fe256 feSqr(const Fe256 &a) { return feMul(a, a); }

// Fermat inversion: a^(p-2) mod p
Fe256 feInv(const Fe256 &a) {
    Fe256 exp = kP256P;
    Fe256 two {{2ULL, 0, 0, 0}};
    (void)feSubRaw(exp, two, exp);
    Fe256 res {{1ULL, 0, 0, 0}};
    Fe256 base = a;
    for (int i = 0; i < 256; i++) {
        if ((exp.w[i / 64] >> (i % 64)) & 1ULL)
            res = feMul(res, base);
        base = feSqr(base);
    }
    return res;
}

struct JacPoint {
    Fe256 x, y, z;
    bool inf {true};
};

JacPoint jacDouble(const JacPoint &p) {
    if (p.inf || feIsZero(p.y))
        return {};
    Fe256 delta = feSqr(p.z);
    Fe256 gamma = feSqr(p.y);
    Fe256 beta = feMul(p.x, gamma);
    Fe256 alpha = feMul(feSub(p.x, delta), feAdd(p.x, delta));
    alpha = feAdd(alpha, feAdd(alpha, alpha)); // 3*(x^2 - z^4) since a = -3
    Fe256 x3 = feSub(feSqr(alpha), feAdd(feAdd(beta, beta), feAdd(beta, beta)));
    x3 = feSub(x3, feAdd(feAdd(beta, beta), feAdd(beta, beta))); // alpha^2 - 8*beta
    Fe256 fourBeta = feAdd(feAdd(beta, beta), feAdd(beta, beta));
    Fe256 g2 = feSqr(gamma);
    Fe256 eightG2 = feAdd(feAdd(g2, g2), feAdd(g2, g2));
    eightG2 = feAdd(eightG2, eightG2);
    Fe256 y3 = feSub(feMul(alpha, feSub(fourBeta, x3)), eightG2);
    Fe256 z3 = feSub(feSub(feSqr(feAdd(p.y, p.z)), gamma), delta);
    return {x3, y3, z3, false};
}

JacPoint jacAdd(const JacPoint &p, const JacPoint &q) {
    if (p.inf)
        return q;
    if (q.inf)
        return p;
    Fe256 z1z1 = feSqr(p.z);
    Fe256 z2z2 = feSqr(q.z);
    Fe256 u1 = feMul(p.x, z2z2);
    Fe256 u2 = feMul(q.x, z1z1);
    Fe256 s1 = feMul(p.y, feMul(q.z, z2z2));
    Fe256 s2 = feMul(q.y, feMul(p.z, z1z1));
    if (feCmp(u1, u2) == 0) {
        if (feCmp(s1, s2) == 0)
            return jacDouble(p);
        return {};
    }
    Fe256 h = feSub(u2, u1);
    Fe256 i = feSqr(feAdd(h, h));
    Fe256 j = feMul(h, i);
    Fe256 r = feSub(s2, s1);
    r = feAdd(r, r);
    Fe256 v = feMul(u1, i);
    Fe256 x3 = feSub(feSub(feSqr(r), j), feAdd(v, v));
    Fe256 s1j = feMul(s1, j);
    Fe256 y3 = feSub(feMul(r, feSub(v, x3)), feAdd(s1j, s1j));
    Fe256 z3 = feMul(feSub(feSub(feSqr(feAdd(p.z, q.z)), z1z1), z2z2), h);
    return {x3, y3, z3, false};
}

bool p256PointValid(const Fe256 &x, const Fe256 &y) {
    if (feCmp(x, kP256P) >= 0 || feCmp(y, kP256P) >= 0)
        return false;
    // y^2 == x^3 - 3x + b (mod p)
    Fe256 lhs = feSqr(y);
    Fe256 x3 = feMul(feSqr(x), x);
    Fe256 threeX = feAdd(x, feAdd(x, x));
    Fe256 rhs = feAdd(feSub(x3, threeX), kP256B);
    return feCmp(lhs, rhs) == 0;
}

bool p256ScalarMul(const uint8_t scalarBE[32], const Fe256 &px, const Fe256 &py, Fe256 &outX, Fe256 &outY) {
    JacPoint base {px, py, {{1ULL, 0, 0, 0}}, false};
    JacPoint acc {};
    for (int bit = 255; bit >= 0; bit--) {
        acc = jacDouble(acc);
        const uint8_t byte = scalarBE[31 - (bit / 8)];
        if ((byte >> (bit % 8)) & 1U)
            acc = jacAdd(acc, base);
    }
    if (acc.inf || feIsZero(acc.z))
        return false;
    Fe256 zInv = feInv(acc.z);
    Fe256 zInv2 = feSqr(zInv);
    Fe256 zInv3 = feMul(zInv2, zInv);
    outX = feMul(acc.x, zInv2);
    outY = feMul(acc.y, zInv3);
    return true;
}

constexpr uint32_t kIntrFinger = 0x03U;
constexpr uint32_t kIntrTimestamp = 0x05U;
constexpr uint8_t kReqTimestamps = 0x0DU;
constexpr uint8_t kVendorOut = 0x40U;

constexpr uint8_t kMacSeed[23] {
    'C', 'V', ' ', 's', 'e', 'c', 'u', 'r', 'e', ' ', 's', 'e', 's', 's', 'i', 'o', 'n', ' ', 'b', 'l', 'o', 'b', '\0',
};

constexpr uint8_t kBlobMagic[4] {'C', 'V', '3', 'T'};
constexpr uint8_t kBlobVersion = 1U;
constexpr size_t kBlobSize = 4U + 1U + 4U + 20U;

void secureZero(void *ptr, size_t len) {
    if (ptr && len > 0)
        (void)memset_s(ptr, len, 0, len);
}

bool failWith(std::string *errorOut, const std::string &msg) {
    if (errorOut)
        *errorOut = msg;
    return false;
}

void putLE32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
}

uint32_t getLE32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

bool constantTimeEqual(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++)
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

void buildHeader(uint8_t *p, uint16_t cmd, uint8_t attr, uint8_t enc, uint32_t handle, uint32_t total) {
    memset(p, 0, 44);
    putLE32(p, 1U);
    putLE32(p + 4, total);
    p[8] = static_cast<uint8_t>(cmd & 0xFFU);
    p[9] = static_cast<uint8_t>((cmd >> 8) & 0xFFU);
    p[10] = attr;
    p[11] = enc;
    putLE32(p + 12, 2U);
    putLE32(p + 16, handle);
}

uint32_t packHostTimestamp(const struct tm *lt) {
    unsigned year = static_cast<unsigned>(lt->tm_year + 1900);
    unsigned y2k = (year >= 2000U) ? (year - 2000U) : 0U;
    return (static_cast<unsigned>(lt->tm_mday) & 0x1FU) | ((static_cast<unsigned>(lt->tm_mon + 1) & 0x0FU) << 5) |
           ((y2k & 0x3FU) << 9) | ((static_cast<unsigned>(lt->tm_hour) & 0x1FU) << 15) |
           ((static_cast<unsigned>(lt->tm_min) & 0x3FU) << 20) | ((static_cast<unsigned>(lt->tm_sec) & 0x3FU) << 26);
}

bool findTlvBytes(const uint8_t *pt, size_t ptLen, uint32_t maxTag, size_t wantLen, uint8_t *out) {
    for (size_t i = 0; i + 8U + wantLen <= ptLen; i += 4U) {
        uint32_t tag = getLE32(pt + i);
        uint32_t len = getLE32(pt + i + 4);
        if (tag <= maxTag && len == static_cast<uint32_t>(wantLen)) {
            memcpy(out, pt + i + 8, wantLen);
            return true;
        }
    }
    return false;
}

uint32_t extractReplyHandle(const uint8_t *pt, size_t ptLen) {
    for (size_t i = 0; i + 12U <= ptLen; i += 4U) {
        uint32_t tag = getLE32(pt + i);
        uint32_t len = getLE32(pt + i + 4);
        if (tag == 0U && len == 4U)
            return getLE32(pt + i + 8);
    }
    return 0U;
}

std::string bytesToHex(const uint8_t *data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2U);
    for (size_t i = 0; i < len; i++) {
        out.push_back(kHex[(data[i] >> 4) & 0x0FU]);
        out.push_back(kHex[data[i] & 0x0FU]);
    }
    return out;
}

} // namespace

const NTIDSensorDescriptor &NTIDControlVault3Sensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc {
        "controlvault3",
        "Broadcom ControlVault 3/3+ USB Fingerprint Sensor",
        "Broadcom",
        {
            {0x0A5CU, 0x5840U},
            {0x0A5CU, 0x5841U},
            {0x0A5CU, 0x5842U},
            {0x0A5CU, 0x5843U},
            {0x0A5CU, 0x5844U},
            {0x0A5CU, 0x5845U},
            {0x0A5CU, 0x5864U},
            {0x0A5CU, 0x5865U},
            {0x0A5CU, 0x5866U},
            {0x0A5CU, 0x5867U},
        },
        kNTIDSensorCapMatchOnChip | kNTIDSensorCapEncryptedTransport,
        kEnrollTargetSamples,
        "BCMCV300000000000001",
    };
    return kDesc;
}

NTIDControlVault3Sensor::~NTIDControlVault3Sensor() { close(); }

void NTIDControlVault3Sensor::logMsg(const char *fmt, ...) const {
    char buf[384];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (callbacks_.onLog)
        callbacks_.onLog(std::string("[controlvault3] ") + buf);
    else if (options_.verbose)
        fprintf(stderr, "[controlvault3] %s\n", buf);
}

std::vector<uint8_t> NTIDControlVault3Sensor::encodeTemplateBlob(uint32_t handle, const uint8_t templateId[kTemplateIdLen]) {
    std::vector<uint8_t> out(kBlobSize, 0U);
    memcpy(out.data(), kBlobMagic, sizeof(kBlobMagic));
    out[4] = kBlobVersion;
    putLE32(out.data() + 5, handle);
    if (templateId)
        memcpy(out.data() + 9, templateId, kTemplateIdLen);
    return out;
}

bool NTIDControlVault3Sensor::decodeTemplateBlob(const std::vector<uint8_t> &blob,
                                                 uint32_t &handleOut,
                                                 uint8_t templateIdOut[kTemplateIdLen],
                                                 bool &hasTemplateIdOut) {
    handleOut = 0;
    hasTemplateIdOut = false;
    if (blob.size() != kBlobSize)
        return false;
    if (memcmp(blob.data(), kBlobMagic, sizeof(kBlobMagic)) != 0 || blob[4] != kBlobVersion)
        return false;
    handleOut = getLE32(blob.data() + 5);
    memcpy(templateIdOut, blob.data() + 9, kTemplateIdLen);
    for (size_t i = 0; i < kTemplateIdLen; i++) {
        if (templateIdOut[i] != 0U) {
            hasTemplateIdOut = true;
            break;
        }
    }
    return handleOut != 0U || hasTemplateIdOut;
}

void NTIDControlVault3Sensor::freeHostKey() {
    secureZero(hostPriv_, sizeof(hostPriv_));
    secureZero(hostPub_, sizeof(hostPub_));
}

bool NTIDControlVault3Sensor::generateHostKey(std::string *errorOut) {
    freeHostKey();

    uint8_t priv[32];
    for (int tries = 0; tries < 16; tries++) {
        if (SecRandomCopyBytes(kSecRandomDefault, sizeof(priv), priv) != errSecSuccess)
            return failWith(errorOut, "SecRandomCopyBytes failed");
        Fe256 d = feFromBE(priv);
        if (!feIsZero(d) && feCmp(d, kP256N) < 0) {
            Fe256 qx {}, qy {};
            if (p256ScalarMul(priv, kP256Gx, kP256Gy, qx, qy)) {
                memcpy(hostPriv_, priv, sizeof(priv));
                feToBE(qx, hostPub_);
                feToBE(qy, hostPub_ + 32);
                secureZero(priv, sizeof(priv));
                return true;
            }
        }
    }
    secureZero(priv, sizeof(priv));
    return failWith(errorOut, "P-256 key generation failed");
}

bool NTIDControlVault3Sensor::computeECDH(const uint8_t devPub64[64], uint8_t secretOut[32], std::string *errorOut) const {
    Fe256 d = feFromBE(hostPriv_);
    if (feIsZero(d))
        return failWith(errorOut, "host EC key not initialized");
    Fe256 px = feFromBE(devPub64);
    Fe256 py = feFromBE(devPub64 + 32);
    if (!p256PointValid(px, py))
        return failWith(errorOut, "invalid ControlVault 3 peer P-256 public key");
    Fe256 zx {}, zy {};
    if (!p256ScalarMul(hostPriv_, px, py, zx, zy))
        return failWith(errorOut, "P-256 ECDH scalar multiplication failed");
    feToBE(zx, secretOut);
    return true;
}

bool NTIDControlVault3Sensor::aesCbc(bool encrypt,
                                     const uint8_t iv[16],
                                     const uint8_t *in,
                                     size_t inLen,
                                     uint8_t *out,
                                     size_t outCap,
                                     size_t &outLen) const {
    outLen = 0;
    CCCryptorStatus st = CCCrypt(encrypt ? kCCEncrypt : kCCDecrypt,
                                 kCCAlgorithmAES128,
                                 kCCOptionPKCS7Padding,
                                 sessionKey_,
                                 sizeof(sessionKey_),
                                 iv,
                                 in,
                                 inLen,
                                 out,
                                 outCap,
                                 &outLen);
    return st == kCCSuccess;
}

int NTIDControlVault3Sensor::buildWrappedFrame(uint8_t *out,
                                               size_t outCap,
                                               uint16_t cmd,
                                               uint8_t attr,
                                               uint32_t handle,
                                               const uint8_t *tlv,
                                               size_t tlvLen,
                                               uint32_t macSeq) const {
    if (tlvLen == 0 || tlvLen > 2048U)
        return -1;
    const size_t ptLen = ((tlvLen + 32U + 15U) / 16U) * 16U;
    const size_t ctLen = ptLen + 16U;
    const size_t total = 44U + ctLen;
    if (total > outCap || 44U + tlvLen + 4U > 2560U)
        return -1;

    uint8_t macKey[32];
    CC_SHA256(kMacSeed, sizeof(kMacSeed), macKey);

    uint8_t iv[16];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(iv), iv) != errSecSuccess) {
        secureZero(macKey, sizeof(macKey));
        return -1;
    }

    buildHeader(out, cmd, attr, 0x02U, handle, static_cast<uint32_t>(total));
    memcpy(out + 24, iv, 16);
    putLE32(out + 40, static_cast<uint32_t>(tlvLen));

    uint8_t macIn[2560];
    memcpy(macIn, out, 44);
    memcpy(macIn + 44, tlv, tlvLen);
    putLE32(macIn + 44 + tlvLen, macSeq);

    uint8_t token[32];
    CCHmac(kCCHmacAlgSHA256, macKey, sizeof(macKey), macIn, 44U + tlvLen + 4U, token);
    secureZero(macIn, sizeof(macIn));
    secureZero(macKey, sizeof(macKey));

    uint8_t pt[2560];
    uint8_t ct[2600];
    memset(pt, 0, ptLen);
    memcpy(pt, tlv, tlvLen);
    memcpy(pt + tlvLen, token, 32);

    size_t encLen = 0;
    bool ok = aesCbc(true, iv, pt, ptLen, ct, sizeof(ct), encLen);
    secureZero(pt, sizeof(pt));
    if (!ok || encLen == 0 || 44U + encLen > outCap)
        return -1;

    memcpy(out + 44, ct, encLen);
    putLE32(out + 4, static_cast<uint32_t>(44U + encLen));
    return static_cast<int>(44U + encLen);
}

int NTIDControlVault3Sensor::unwrapResponse(uint8_t *pt, size_t ptCap, size_t *outDlen) const {
    if (rxLen_ < 44U + 16U)
        return -1;
    const size_t cLen = rxLen_ - 44U;
    if (cLen == 0 || (cLen % 16U) != 0 || cLen > ptCap)
        return -1;

    size_t pl = 0;
    if (!aesCbc(false, rxBuf_ + 24, rxBuf_ + 44, cLen, pt, ptCap, pl))
        return -1;

    const uint32_t dlenHdr = getLE32(rxBuf_ + 40);
    if (outDlen)
        *outDlen = (dlenHdr <= pl) ? static_cast<size_t>(dlenHdr) : pl;
    return static_cast<int>(pl);
}

int NTIDControlVault3Sensor::handleInterruptPacket(const uint8_t *ib, size_t ilen) {
    if (!ib || ilen < 4U)
        return 0;
    if (getLE32(ib) == kIntrTimestamp) {
        time_t now = time(nullptr);
        struct tm lt {};
        if (now == static_cast<time_t>(-1) || localtime_r(&now, &lt) == nullptr)
            return -1;
        uint32_t packed = packHostTimestamp(&lt);
        bool ok = usb_.controlWrite(kVendorOut,
                                    kReqTimestamps,
                                    static_cast<uint16_t>(packed & 0xFFFFU),
                                    static_cast<uint16_t>((packed >> 16) & 0xFFFFU),
                                    nullptr,
                                    0,
                                    3000U);
        return ok ? 1 : -1;
    }
    return 0;
}

bool NTIDControlVault3Sensor::readInterruptSkipHostEvents(
    uint8_t *ib, size_t ibCap, size_t &outLen, uint32_t timeoutMs, bool *timedOut) {
    outLen = 0;
    if (timedOut)
        *timedOut = false;
    for (int events = 0; events < 8; events++) {
        size_t got = 0;
        bool to = false;
        if (!usb_.interruptRead(ib, ibCap, got, timeoutMs, &to)) {
            if (timedOut)
                *timedOut = to;
            return false;
        }
        int hrc = handleInterruptPacket(ib, got);
        if (hrc == 1)
            continue;
        if (hrc < 0)
            return false;
        outLen = got;
        return true;
    }
    if (timedOut)
        *timedOut = true;
    return false;
}

void NTIDControlVault3Sensor::drainInterrupts() {
    uint8_t ib[32];
    for (int i = 0; i < 8; i++) {
        size_t got = 0;
        bool to = false;
        if (!usb_.interruptRead(ib, sizeof(ib), got, 20U, &to))
            break;
        if (handleInterruptPacket(ib, got) != 1) {
            uint32_t rl = (got >= 8U) ? getLE32(ib + 4) : 0U;
            if (rl > 0U && rl <= kMaxFrameBytes) {
                size_t dummy = 0;
                (void)usb_.bulkRead(rxBuf_, rl, dummy, 100U);
            }
        }
    }
}

int NTIDControlVault3Sensor::xfer(const uint8_t *frame, size_t len, uint32_t intrTimeoutMs) {
    if (!usb_.isOpen() || !frame || len < 44U || len > kMaxFrameBytes)
        return -2;
    if (!usb_.bulkWrite(frame, len, 5000U))
        return -2;

    uint8_t ib[32];
    size_t ilen = 0;
    if (!readInterruptSkipHostEvents(ib, sizeof(ib), ilen, intrTimeoutMs) || ilen < 8U)
        return -2;

    const uint32_t rl = getLE32(ib + 4);
    if (rl < 44U || rl > kMaxFrameBytes) {
        rxLen_ = 0;
        return -3;
    }

    size_t bin = 0;
    if (!usb_.bulkRead(rxBuf_, rl, bin, 5000U) || bin < 44U)
        return -2;

    const uint32_t magic = getLE32(rxBuf_);
    const uint32_t total = getLE32(rxBuf_ + 4);
    if (magic != 1U || total < 44U || total > bin)
        return -3;

    rxLen_ = total;
    return static_cast<int>(getLE32(rxBuf_ + 20));
}

void NTIDControlVault3Sensor::quickSend(const uint8_t *frame, size_t len) {
    if (!usb_.isOpen() || !frame || len < 44U || len > kMaxFrameBytes)
        return;
    if (!usb_.bulkWrite(frame, len, 1500U))
        return;
    uint8_t ib[32];
    size_t ilen = 0;
    if (!readInterruptSkipHostEvents(ib, sizeof(ib), ilen, 1500U))
        return;
    uint32_t rl = (ilen >= 8U) ? getLE32(ib + 4) : 0U;
    if (rl > 0U && rl <= kMaxFrameBytes) {
        size_t dummy = 0;
        (void)usb_.bulkRead(rxBuf_, rl, dummy, 1500U);
    }
}

void NTIDControlVault3Sensor::disarmCapture() {
    if (!armed_ || !usb_.isOpen())
        return;
    uint8_t t68[12] {0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0};
    if (sessionHandle_)
        putLE32(t68 + 8, sessionHandle_);
    uint8_t f[56];
    buildHeader(f, 0x68U, 0x40U, 0x00U, sessionHandle_, sizeof(f));
    putLE32(f + 40, 12U);
    memcpy(f + 44, t68, sizeof(t68));
    quickSend(f, sizeof(f));
    armed_ = false;
}

void NTIDControlVault3Sensor::teardownSession() {
    if (!usb_.isOpen())
        return;
    disarmCapture();
    if (sessionHandle_) {
        uint8_t c[56];
        buildHeader(c, 0x04U, 0x40U, 0x04U, 0U, sizeof(c));
        putLE32(c + 40, 12U);
        putLE32(c + 48, 4U);
        putLE32(c + 52, sessionHandle_);
        quickSend(c, sizeof(c));
        sessionHandle_ = 0U;
    }
}

bool NTIDControlVault3Sensor::openAndHandshake(uint16_t vendorID, uint16_t productID, std::string *errorOut) {
    if (!generateHostKey(errorOut))
        return false;

    if (!usb_.open(vendorID, productID, kUSBInterface, kEndpointOut, kEndpointIn, errorOut, kEndpointInt)) {
        freeHostKey();
        return false;
    }

    // Safe pipe recovery only; never issue USB port reset on BCM58200.
    (void)usb_.clearStalls();
    drainInterrupts();

    // 0x23 ECDH Challenge
    uint8_t cn[20];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(cn), cn) != errSecSuccess) {
        usb_.close();
        freeHostKey();
        return failWith(errorOut, "SecRandomCopyBytes failed");
    }
    uint8_t f23[68];
    buildHeader(f23, 0x23U, 0x41U, 0x00U, 0U, sizeof(f23));
    putLE32(f23 + 40, 24U);
    memcpy(f23 + 44, cn, sizeof(cn));
    putLE32(f23 + 64, 1U);

    if (xfer(f23, sizeof(f23), 8000U) != 0 || rxLen_ < 44U + 148U) {
        usb_.close();
        freeHostKey();
        return failWith(errorOut, "ControlVault 3 ECDH challenge (0x23) failed");
    }

    uint32_t handle = getLE32(rxBuf_ + 16);
    if (handle == 0U) {
        usb_.close();
        freeHostKey();
        return failWith(errorOut, "ControlVault 3 returned zero session handle");
    }
    sessionHandle_ = handle;

    uint8_t dpub[64], dn[20];
    memcpy(dpub, rxBuf_ + 44, sizeof(dpub));
    memcpy(dn, rxBuf_ + 44 + 128, sizeof(dn));

    // 0x24 ECDH Response
    uint8_t hn2[20];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(hn2), hn2) != errSecSuccess) {
        teardownSession();
        usb_.close();
        freeHostKey();
        return failWith(errorOut, "SecRandomCopyBytes failed");
    }
    uint8_t f24[128];
    buildHeader(f24, 0x24U, 0x01U, 0x00U, handle, sizeof(f24));
    putLE32(f24 + 40, 84U);
    memcpy(f24 + 44, hn2, sizeof(hn2));
    memcpy(f24 + 64, hostPub_, sizeof(hostPub_));

    if (xfer(f24, sizeof(f24), 8000U) != 0) {
        teardownSession();
        usb_.close();
        freeHostKey();
        return failWith(errorOut, "ControlVault 3 ECDH response (0x24) failed");
    }

    uint8_t Z[32];
    if (!computeECDH(dpub, Z, errorOut)) {
        teardownSession();
        usb_.close();
        freeHostKey();
        return false;
    }
    CC_SHA1(Z, sizeof(Z), master_);
    secureZero(Z, sizeof(Z));

    uint8_t kdfIn[60], dig[20];
    memcpy(kdfIn, master_, 20);
    memcpy(kdfIn + 20, dn, 20);
    memcpy(kdfIn + 40, hn2, 20);
    CC_SHA1(kdfIn, sizeof(kdfIn), dig);
    memcpy(sessionKey_, dig, sizeof(sessionKey_));
    secureZero(kdfIn, sizeof(kdfIn));
    secureZero(dig, sizeof(dig));

    // 0x02 Open Secure Session (seq=0)
    wrapSeq_ = 0U;
    static constexpr uint8_t kTlv02[36] {
        0, 0, 0, 0, 4, 0, 0, 0, 0x4F, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
    };
    uint8_t f02[256];
    int n02 = buildWrappedFrame(f02, sizeof(f02), 0x02U, 0x45U, handle, kTlv02, sizeof(kTlv02), wrapSeq_);
    if (n02 < 0 || xfer(f02, static_cast<size_t>(n02), 8000U) != 0) {
        teardownSession();
        usb_.close();
        freeHostKey();
        return failWith(errorOut, "ControlVault 3 open secure session (0x02) failed");
    }
    wrapSeq_ = 1U;
    armed_ = false;
    return true;
}

int NTIDControlVault3Sensor::armCapture(uint32_t mode, uint8_t *outHash20) {
    drainInterrupts();
    uint8_t t66[36] {
        0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0x23, 0, 0, 0,
    };
    putLE32(t66 + 8, sessionHandle_);
    putLE32(t66 + 20, mode);

    uint8_t f66[256];
    int n66 = buildWrappedFrame(f66, sizeof(f66), 0x66U, 0x47U, sessionHandle_, t66, sizeof(t66), wrapSeq_);
    if (n66 < 0)
        return -1;

    int c = xfer(f66, static_cast<size_t>(n66), 10000U);
    if (c != 0x0F && c >= 0)
        wrapSeq_++;

    if (c == 0x85) {
        armed_ = true;
        disarmCapture();
        n66 = buildWrappedFrame(f66, sizeof(f66), 0x66U, 0x47U, sessionHandle_, t66, sizeof(t66), wrapSeq_);
        if (n66 < 0)
            return -1;
        c = xfer(f66, static_cast<size_t>(n66), 10000U);
        if (c != 0x0F && c >= 0)
            wrapSeq_++;
    }

    if (c != 0)
        return c > 0 ? c : -1;

    armed_ = true;
    if (outHash20) {
        uint8_t pt[512];
        int pl = unwrapResponse(pt, sizeof(pt));
        bool found = pl > 0 && findTlvBytes(pt, static_cast<size_t>(pl), 3U, kTemplateIdLen, outHash20);
        secureZero(pt, sizeof(pt));
        if (!found)
            return -2;
    }
    return 0;
}

int NTIDControlVault3Sensor::waitFingerEvent(uint32_t timeoutMs, uint64_t expectedOpId) {
    uint8_t ib[32];
    uint32_t waited = 0U;
    while (waited < timeoutMs && !stopWorker_.load() && !sleeping_.load() && !cancelCurrentWait_.load()) {
        if (expectedOpId != 0 && activeOpId_.load() != expectedOpId)
            return 1;
        size_t got = 0;
        bool timedOut = false;
        if (!usb_.interruptRead(ib, sizeof(ib), got, 200U, &timedOut)) {
            if (timedOut) {
                waited += 200U;
                continue;
            }
            return -1;
        }
        int hrc = handleInterruptPacket(ib, got);
        if (hrc == 1)
            continue;
        if (hrc < 0)
            return -1;
        if (got >= 4U && getLE32(ib) == kIntrFinger)
            return 0;
    }
    return 1;
}

int NTIDControlVault3Sensor::runVerifyCmd(const std::vector<uint32_t> &handles,
                                          const uint8_t *tid20,
                                          uint32_t &matchedHandleOut) {
    matchedHandleOut = 0U;
    uint8_t tlv[512];
    size_t pos = 0;
    const uint32_t vals[4] {sessionHandle_, 0x48U, 0x53E2U, 0U};
    for (int i = 0; i < 4; i++) {
        putLE32(tlv + pos, 0U);
        pos += 4;
        putLE32(tlv + pos, 4U);
        pos += 4;
        putLE32(tlv + pos, vals[i]);
        pos += 4;
    }

    uint16_t cmd = 0;
    if (!handles.empty()) {
        cmd = 0x2FU;
        const size_t n = handles.size() > 32U ? 32U : handles.size();
        putLE32(tlv + pos, 2U);
        pos += 4;
        putLE32(tlv + pos, static_cast<uint32_t>(4U * n));
        pos += 4;
        for (size_t i = 0; i < n; i++) {
            putLE32(tlv + pos, handles[i]);
            pos += 4;
        }
    } else if (tid20 != nullptr) {
        cmd = 0x73U;
        putLE32(tlv + pos, 2U);
        pos += 4;
        putLE32(tlv + pos, 0U);
        pos += 4;
        putLE32(tlv + pos, 3U);
        pos += 4;
        putLE32(tlv + pos, 20U);
        pos += 4;
        memcpy(tlv + pos, tid20, 20);
        pos += 20;
    } else {
        return -1; // Fail closed: never wildcard match.
    }

    uint8_t frame[2800];
    int flen = buildWrappedFrame(frame, sizeof(frame), cmd, 0x47U, sessionHandle_, tlv, pos, wrapSeq_);
    if (flen < 0)
        return -1;

    int cv = 0x85;
    for (int retry = 0; retry < 8; retry++) {
        cv = xfer(frame, static_cast<size_t>(flen), 10000U);
        if (cv != 0x0F && cv >= 0)
            wrapSeq_++;
        if (cv != 0x85 && cv != 0x0F)
            break;
        usleep(150000);
        flen = buildWrappedFrame(frame, sizeof(frame), cmd, 0x47U, sessionHandle_, tlv, pos, wrapSeq_);
        if (flen < 0)
            return -1;
    }

    if (cv != 0)
        return (cv == 0x89) ? 1 : -1;

    uint8_t pt[512];
    int pl = unwrapResponse(pt, sizeof(pt));
    if (pl < 12) {
        secureZero(pt, sizeof(pt));
        return -1;
    }

    const uint32_t mflag = getLE32(pt + 8);
    const uint32_t matchedH = (pl >= 24) ? getLE32(pt + 20) : 0U;
    secureZero(pt, sizeof(pt));

    if (mflag != 1U)
        return 1;

    if (cmd == 0x2FU) {
        bool allowlisted = false;
        for (uint32_t h : handles) {
            if (h != 0U && h == matchedH) {
                allowlisted = true;
                break;
            }
        }
        if (!allowlisted)
            return 1;
    }
    matchedHandleOut = matchedH;
    return 0;
}

bool NTIDControlVault3Sensor::probe(std::string *detailOut) const {
    for (const NTIDUSBMatchID &matchID : staticDescriptor().usbMatches) {
        auto devs = NTIDUSBDevice::enumerateDevices(matchID.vendorID, matchID.productID);
        if (devs.empty())
            continue;
        if (detailOut) {
            char buf[128];
            snprintf(buf,
                     sizeof(buf),
                     "USB %04x:%04x @ 0x%08x%s%s",
                     devs[0].vendorID,
                     devs[0].productID,
                     devs[0].locationID,
                     devs[0].productName.empty() ? "" : " ",
                     devs[0].productName.c_str());
            *detailOut = buf;
        }
        return true;
    }
    return false;
}

bool NTIDControlVault3Sensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    uint16_t vid = 0, pid = 0;
    std::string prodName;
    for (const NTIDUSBMatchID &matchID : staticDescriptor().usbMatches) {
        auto devs = NTIDUSBDevice::enumerateDevices(matchID.vendorID, matchID.productID);
        if (!devs.empty()) {
            vid = devs[0].vendorID;
            pid = devs[0].productID;
            prodName = devs[0].productName;
            break;
        }
    }
    if (vid == 0 || pid == 0)
        return failWith(errorOut, "Broadcom ControlVault 3/3+ USB sensor not found");

    NTIDControlVault3Sensor temp;
    if (!temp.openAndHandshake(vid, pid, errorOut))
        return false;
    const uint32_t h = temp.sessionHandle_;
    temp.teardownSession();
    temp.usb_.close();
    temp.freeHostKey();

    char buf[256];
    snprintf(buf,
             sizeof(buf),
             "usb=%04x:%04x name=\"%s\" mode=Match-on-Chip(ECDH-P256) session=0x%08x enroll_stages=%u",
             vid,
             pid,
             prodName.c_str(),
             h,
             kEnrollTargetSamples);
    summaryOut = buf;
    return true;
}

bool NTIDControlVault3Sensor::open(const NTIDSensorInitOptions &options,
                                   const NTIDSensorCallbacks &callbacks,
                                   std::string *errorOut) {
    close();
    options_ = options;
    callbacks_ = callbacks;

    uint16_t vid = options.matchedVendorID;
    uint16_t pid = options.matchedProductID;
    if (vid == 0 || pid == 0) {
        for (const NTIDUSBMatchID &matchID : staticDescriptor().usbMatches) {
            auto devs = NTIDUSBDevice::enumerateDevices(matchID.vendorID, matchID.productID);
            if (!devs.empty()) {
                vid = devs[0].vendorID;
                pid = devs[0].productID;
                break;
            }
        }
    }
    if (vid == 0 || pid == 0)
        return failWith(errorOut, "Broadcom ControlVault 3/3+ USB sensor not found");

    if (!openAndHandshake(vid, pid, errorOut))
        return false;

    usbVendorID_ = vid;
    usbProductID_ = pid;
    stopWorker_.store(false);
    sleeping_.store(false);
    requestedMode_.store(CaptureMode::Idle);
    cancelCurrentWait_.store(false);
    activeOpId_.store(0);
    pendingWakeReinit_ = false;
    open_.store(true);

    worker_ = std::thread(&NTIDControlVault3Sensor::workerLoop, this);
    logMsg("opened USB %04x:%04x session=0x%08x", usbVendorID_, usbProductID_, sessionHandle_);
    return true;
}

void NTIDControlVault3Sensor::close() {
    if (!open_.exchange(false) && !worker_.joinable()) {
        teardownSession();
        usb_.close();
        freeHostKey();
        secureZero(master_, sizeof(master_));
        secureZero(sessionKey_, sizeof(sessionKey_));
        secureZero(rxBuf_, sizeof(rxBuf_));
        return;
    }
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        stopWorker_.store(true);
        requestedMode_.store(CaptureMode::Idle);
        cancelCurrentWait_.store(true);
        activeOpId_.store(0);
    }
    usb_.abortTransfers();
    stateCv_.notify_all();
    if (worker_.joinable())
        worker_.join();

    teardownSession();
    usb_.close();
    freeHostKey();
    secureZero(master_, sizeof(master_));
    secureZero(sessionKey_, sizeof(sessionKey_));
    secureZero(rxBuf_, sizeof(rxBuf_));
}

std::string NTIDControlVault3Sensor::serialNumber() const {
    char buf[32];
    snprintf(buf, sizeof(buf), "BCMCV%04X%04X%07X", usbVendorID_, usbProductID_, usb_.locationID() & 0x0FFFFFFFU);
    return buf;
}

std::string NTIDControlVault3Sensor::statusSummary() const {
    char buf[160];
    snprintf(buf,
             sizeof(buf),
             "controlvault3(%04x:%04x open=%d session=0x%08x)",
             usbVendorID_,
             usbProductID_,
             open_.load() ? 1 : 0,
             sessionHandle_);
    return buf;
}

bool NTIDControlVault3Sensor::startEnroll(uint64_t opId,
                                          uint32_t /*uid*/,
                                          const uint8_t /*identityUUID*/[16],
                                          std::string *errorOut) {
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        activeOpId_.store(opId);
        requestedMode_.store(CaptureMode::Enroll);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDControlVault3Sensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");
    return activeOpId_.load() == opId;
}

bool NTIDControlVault3Sensor::startMatch(uint64_t opId,
                                         const std::vector<NTIDIdentityBlob> &gallery,
                                         bool /*extendEnroll*/,
                                         bool /*allowAdaptiveUpdate*/,
                                         std::string *errorOut) {
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");

    std::vector<MatchGalleryEntry> parsed;
    parsed.reserve(gallery.size());
    for (const NTIDIdentityBlob &item : gallery) {
        MatchGalleryEntry entry {};
        entry.uid = item.uid;
        memcpy(entry.uuid, item.uuid, 16);
        if (decodeTemplateBlob(item.data, entry.handle, entry.templateId.data(), entry.hasTemplateId))
            parsed.push_back(entry);
    }

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        activeGallery_ = std::move(parsed);
        activeOpId_.store(opId);
        requestedMode_.store(CaptureMode::Match);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDControlVault3Sensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!open_.load() || opId == 0)
        return failWith(errorOut, "sensor not open");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        activeOpId_.store(opId);
        requestedMode_.store(CaptureMode::PresenceDetect);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
    return true;
}

void NTIDControlVault3Sensor::cancelOperation(uint64_t opId) {
    bool cancelled = false;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (opId == 0 || activeOpId_.load() == opId) {
            activeOpId_.store(0);
            activeGallery_.clear();
            requestedMode_.store(CaptureMode::Idle);
            cancelCurrentWait_.store(true);
            cancelled = true;
        }
    }
    if (cancelled)
        stateCv_.notify_all();
}

void NTIDControlVault3Sensor::prepareForSleep() {
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping_.store(true);
        cancelCurrentWait_.store(true);
        pendingWakeReinit_ = true;
    }
    usb_.abortTransfers();
    stateCv_.notify_all();
}

void NTIDControlVault3Sensor::handleWake() {
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sleeping_.store(false);
        cancelCurrentWait_.store(false);
    }
    stateCv_.notify_all();
}

bool NTIDControlVault3Sensor::handleControlCommand(const std::string &cmd, const std::string & /*arg*/, std::string &replyOut) {
    if (cmd == "slots") {
        char buf[160];
        snprintf(buf,
                 sizeof(buf),
                 "sensor=controlvault3 usb=%04x:%04x session=0x%08x stages=%u",
                 usbVendorID_,
                 usbProductID_,
                 sessionHandle_,
                 kEnrollTargetSamples);
        replyOut = buf;
        return true;
    }
    return false;
}

bool NTIDControlVault3Sensor::recoverAfterWake() {
    teardownSession();
    usb_.close();
    usleep(350000);
    for (int attempt = 0; attempt < 5 && !stopWorker_.load() && !sleeping_.load(); attempt++) {
        std::string err;
        if (openAndHandshake(usbVendorID_, usbProductID_, &err)) {
            logMsg("wake recovery succeeded (session=0x%08x)", sessionHandle_);
            return true;
        }
        logMsg("wake recovery attempt %d failed: %s", attempt + 1, err.c_str());
        usleep(350000);
    }
    return false;
}

void NTIDControlVault3Sensor::runEnrollOp(uint64_t opId) {
    // 0x6D Discard any pending prior enrollment
    uint8_t t6d[12] {0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0};
    putLE32(t6d + 8, sessionHandle_);
    uint8_t f6d[128];
    int n6d = buildWrappedFrame(f6d, sizeof(f6d), 0x6DU, 0x45U, sessionHandle_, t6d, sizeof(t6d), wrapSeq_);
    if (n6d > 0) {
        int cd = xfer(f6d, static_cast<size_t>(n6d), 8000U);
        if (cd != 0x0F && cd >= 0)
            wrapSeq_++;
    }

    // 0x8A Start Enrollment
    uint8_t f8a[56];
    buildHeader(f8a, 0x8AU, 0x44U, 0x00U, 0U, sizeof(f8a));
    putLE32(f8a + 40, 12U);
    memset(f8a + 44, 0, 12);
    if (xfer(f8a, sizeof(f8a), 8000U) != 0) {
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (activeOpId_.load() == opId)
                requestedMode_.store(CaptureMode::Idle);
        }
        if (callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, "ControlVault 3 rejected enrollment start (0x8A)");
        return;
    }

    uint8_t lastHash[kTemplateIdLen] {};
    uint8_t commitId[kTemplateIdLen] {};
    bool haveCommitId = false;
    uint32_t accepted = 0U;
    bool done = false;

    for (int attempt = 0; attempt < 36 && !done && !stopWorker_.load() && !sleeping_.load(); attempt++) {
        if (activeOpId_.load() != opId || cancelCurrentWait_.load())
            break;

        uint8_t sampleHash[kTemplateIdLen] {};
        int ac = armCapture(1U /* enroll */, sampleHash);
        if (ac != 0) {
            if (ac < 0)
                break;
            usleep(350000);
            continue;
        }

        int w = waitFingerEvent(25000U, opId);
        if (w != 0) {
            disarmCapture();
            if (activeOpId_.load() != opId || cancelCurrentWait_.load() || stopWorker_.load() || sleeping_.load())
                break;
            continue;
        }

        armed_ = false;
        memcpy(lastHash, sampleHash, sizeof(lastHash));

        if (callbacks_.onFingerDown)
            callbacks_.onFingerDown();

        uint8_t t6c[48] {
            0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x14, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,    0, 0, 0,
            2, 0, 0, 0, 0, 0, 0, 0,
        };
        putLE32(t6c + 8, sessionHandle_);
        memcpy(t6c + 20, sampleHash, sizeof(sampleHash));

        uint8_t f6c[256];
        int n6c = buildWrappedFrame(f6c, sizeof(f6c), 0x6CU, 0x45U, sessionHandle_, t6c, sizeof(t6c), wrapSeq_);
        if (n6c < 0) {
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            break;
        }
        int uc = xfer(f6c, static_cast<size_t>(n6c), 10000U);
        if (uc != 0x0F && uc >= 0)
            wrapSeq_++;

        if (uc == 0 || uc == 0x8F) {
            accepted++;
            if (callbacks_.onEnrollProgress)
                callbacks_.onEnrollProgress(opId, accepted, kEnrollTargetSamples);

            uint8_t rpt[512];
            int rpl = unwrapResponse(rpt, sizeof(rpt));
            uint8_t rhash[kTemplateIdLen] {};
            if (rpl > 0 && findTlvBytes(rpt, static_cast<size_t>(rpl), 3U, kTemplateIdLen, rhash) &&
                !constantTimeEqual(rhash, sampleHash, kTemplateIdLen)) {
                memcpy(commitId, rhash, sizeof(commitId));
                haveCommitId = true;
                done = true;
            }
            secureZero(rpt, sizeof(rpt));
            if (accepted >= kEnrollTargetSamples)
                done = true;
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            if (!done)
                usleep(500000);
        } else if (uc == 0xA4 || uc == 0x89) {
            if (callbacks_.onCaptureFeedback)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            usleep(400000);
        } else if (uc == 0x8C) {
            done = true;
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
        } else {
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            break;
        }
    }

    const bool cancelled = activeOpId_.load() != opId || cancelCurrentWait_.load() || stopWorker_.load() || sleeping_.load();
    if (cancelled) {
        disarmCapture();
        return;
    }

    if (accepted == 0U) {
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (activeOpId_.load() == opId)
                requestedMode_.store(CaptureMode::Idle);
        }
        if (callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, "ControlVault 3 enrollment failed before capture");
        return;
    }

    // 0x6E Commit Enrollment
    const uint8_t *finalTid = haveCommitId ? commitId : lastHash;
    uint8_t t6e[64] {
        0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x14, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,    0, 0, 0,
        2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3,    0, 0, 0,
        0, 0, 0, 0,
    };
    putLE32(t6e + 8, sessionHandle_);
    memcpy(t6e + 20, finalTid, kTemplateIdLen);

    uint8_t f6e[256];
    int n6e = buildWrappedFrame(f6e, sizeof(f6e), 0x6EU, 0x45U, sessionHandle_, t6e, sizeof(t6e), wrapSeq_);
    int cc = (n6e > 0) ? xfer(f6e, static_cast<size_t>(n6e), 10000U) : -1;
    if (cc != 0x0F && cc >= 0)
        wrapSeq_++;

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (activeOpId_.load() == opId)
            requestedMode_.store(CaptureMode::Idle);
    }

    if (cc != 0) {
        if (callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, "ControlVault 3 commit (0x6E) failed");
        return;
    }

    uint32_t committedHandle = 0U;
    uint8_t cpt[512];
    int cpl = unwrapResponse(cpt, sizeof(cpt));
    if (cpl > 0)
        committedHandle = extractReplyHandle(cpt, static_cast<size_t>(cpl));
    secureZero(cpt, sizeof(cpt));

    auto blob = encodeTemplateBlob(committedHandle, finalTid);
    logMsg("enrollment committed op=%llu handle=0x%08x tid=%s",
           static_cast<unsigned long long>(opId),
           committedHandle,
           bytesToHex(finalTid, 8).c_str());
    if (callbacks_.onEnrollCompleted)
        callbacks_.onEnrollCompleted(opId, blob);
}

void NTIDControlVault3Sensor::runMatchOp(uint64_t opId) {
    std::vector<MatchGalleryEntry> galleryCopy;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        galleryCopy = activeGallery_;
    }

    std::vector<uint32_t> handles;
    for (const auto &e : galleryCopy) {
        if (e.handle != 0U)
            handles.push_back(e.handle);
    }

    const MatchGalleryEntry *fallbackTid = nullptr;
    if (handles.empty()) {
        for (const auto &e : galleryCopy) {
            if (e.hasTemplateId) {
                fallbackTid = &e;
                break;
            }
        }
    }

    if (handles.empty() && !fallbackTid) {
        std::unique_lock<std::mutex> lock(stateMutex_);
        stateCv_.wait_for(lock, std::chrono::milliseconds(150), [this, opId]() {
            return stopWorker_.load() || sleeping_.load() || cancelCurrentWait_.load() || activeOpId_.load() != opId;
        });
        return;
    }

    uint8_t capHash[kTemplateIdLen] {};
    int ac = armCapture(2U /* identify */, capHash);
    secureZero(capHash, sizeof(capHash));
    if (ac != 0) {
        usleep(250000);
        return;
    }

    int w = waitFingerEvent(15000U, opId);
    if (w != 0) {
        disarmCapture();
        return;
    }

    armed_ = false;
    if (activeOpId_.load() != opId || cancelCurrentWait_.load() || stopWorker_.load() || sleeping_.load())
        return;

    if (callbacks_.onFingerDown)
        callbacks_.onFingerDown();

    uint32_t matchedHandle = 0U;
    int vrc = 1;
    const MatchGalleryEntry *matchedEntry = nullptr;

    if (!handles.empty()) {
        vrc = runVerifyCmd(handles, nullptr, matchedHandle);
        if (vrc == 0) {
            for (const auto &e : galleryCopy) {
                if (e.handle != 0U && e.handle == matchedHandle) {
                    matchedEntry = &e;
                    break;
                }
            }
        }
    } else if (fallbackTid) {
        vrc = runVerifyCmd({}, fallbackTid->templateId.data(), matchedHandle);
        if (vrc == 0)
            matchedEntry = fallbackTid;
    }

    if (activeOpId_.load() != opId || cancelCurrentWait_.load() || stopWorker_.load() || sleeping_.load()) {
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        return;
    }

    if (vrc == 0 && matchedEntry != nullptr) {
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (activeOpId_.load() == opId)
                requestedMode_.store(CaptureMode::Idle);
        }
        if (callbacks_.onMatchResult)
            callbacks_.onMatchResult(opId, matchedEntry->uid, matchedEntry->uuid, nullptr);
    } else if (vrc == 1) {
        if (callbacks_.onNoMatch)
            callbacks_.onNoMatch(opId);
    } else {
        logMsg("verify command hardware error (rc=%d)", vrc);
    }

    if (callbacks_.onFingerUp)
        callbacks_.onFingerUp();
    usleep(150000);
}

void NTIDControlVault3Sensor::runPresenceOp(uint64_t opId) {
    int ac = armCapture(2U, nullptr);
    if (ac != 0) {
        usleep(200000);
        return;
    }
    int w = waitFingerEvent(5000U, opId);
    if (w == 0) {
        armed_ = false;
        if (callbacks_.onFingerDown)
            callbacks_.onFingerDown();
        usleep(150000);
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
    } else {
        disarmCapture();
    }
}

void NTIDControlVault3Sensor::workerLoop() {
    while (!stopWorker_.load()) {
        if (sleeping_.load()) {
            if (usb_.isOpen()) {
                teardownSession();
                usb_.close();
            }
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait(lock, [this]() { return stopWorker_.load() || !sleeping_.load(); });
            continue;
        }

        if (pendingWakeReinit_) {
            pendingWakeReinit_ = false;
            (void)recoverAfterWake();
        }

        CaptureMode mode = CaptureMode::Idle;
        uint64_t opId = 0;
        {
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait_for(lock, std::chrono::milliseconds(150), [this]() {
                return stopWorker_.load() || sleeping_.load() || pendingWakeReinit_ ||
                       requestedMode_.load() != CaptureMode::Idle;
            });
            if (stopWorker_.load() || sleeping_.load() || pendingWakeReinit_)
                continue;
            mode = requestedMode_.load();
            opId = activeOpId_.load();
        }

        if (mode == CaptureMode::Idle || opId == 0)
            continue;

        if (!usb_.isOpen()) {
            if (!recoverAfterWake()) {
                usleep(300000);
                continue;
            }
        }

        switch (mode) {
        case CaptureMode::Enroll:
            runEnrollOp(opId);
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
