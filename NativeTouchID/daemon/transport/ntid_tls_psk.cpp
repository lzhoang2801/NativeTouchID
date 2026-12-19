//
// ntid_tls_psk.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_tls_psk.hpp"

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include <Security/SecRandom.h>
#include <algorithm>
#include <stdio.h>
#include <string.h>

static constexpr uint8_t kTlsVer10Hi = 0x03;
static constexpr uint8_t kTlsVer10Lo = 0x01;
static constexpr uint8_t kTlsVer12Hi = 0x03;
static constexpr uint8_t kTlsVer12Lo = 0x03;

static constexpr uint8_t kCipherPskAes128CbcSha256Hi = 0x00;
static constexpr uint8_t kCipherPskAes128CbcSha256Lo = 0xAE;

static constexpr uint8_t kRecChangeCipherSpec = 20;
static constexpr uint8_t kRecAlert = 21;
static constexpr uint8_t kRecHandshake = 22;
static constexpr uint8_t kRecApplicationData = 23;

static constexpr uint8_t kHsClientHello = 1;
static constexpr uint8_t kHsServerHello = 2;
static constexpr uint8_t kHsServerHelloDone = 14;
static constexpr uint8_t kHsClientKeyExchange = 16;
static constexpr uint8_t kHsFinished = 20;

static constexpr size_t kBlockLen = 16;
static constexpr size_t kMacLen = 32;
static constexpr size_t kMaxTlsRecordLen = 16384 + 2048;
static constexpr size_t kMaxHandshakeMsgLen = 65536;
static constexpr size_t kMaxHandshakeBuffer = 131072;
static constexpr size_t kMaxCipherBuffer = 512 * 1024;
static constexpr size_t kMaxPlainBuffer = 1024 * 1024;
static constexpr size_t kMaxApplicationPlaintext = 16384;

static bool failWith(std::string *errorOut, const char *message) {
    if (errorOut)
        *errorOut = message;
    return false;
}

static void secureZero(void *ptr, size_t len) {
    volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
    while (p && len > 0) {
        *p++ = 0;
        len--;
    }
}

static bool constantTimeEqual(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++)
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

static uint16_t readBE16(const uint8_t *p) { return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]); }

static uint32_t readBE24(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 16) | (static_cast<uint32_t>(p[1]) << 8) | p[2];
}

static void writeBE16(std::vector<uint8_t> &out, uint16_t v) {
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

static void writeBE64(uint8_t out[8], uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        out[i] = static_cast<uint8_t>(v & 0xFFU);
        v >>= 8;
    }
}

static void hmacSha256(const uint8_t *key,
                       size_t keyLen,
                       const uint8_t *part1,
                       size_t len1,
                       const uint8_t *part2,
                       size_t len2,
                       uint8_t out[32]) {
    CCHmacContext ctx;
    CCHmacInit(&ctx, kCCHmacAlgSHA256, key, keyLen);
    if (part1 && len1 > 0)
        CCHmacUpdate(&ctx, part1, len1);
    if (part2 && len2 > 0)
        CCHmacUpdate(&ctx, part2, len2);
    CCHmacFinal(&ctx, out);
    secureZero(&ctx, sizeof(ctx));
}

static void prfSha256(const uint8_t *secret,
                      size_t secretLen,
                      const char *label,
                      const uint8_t *seed,
                      size_t seedLen,
                      uint8_t *out,
                      size_t outLen) {
    const size_t labelLen = strlen(label);
    std::vector<uint8_t> labelSeed(labelLen + seedLen);
    memcpy(labelSeed.data(), label, labelLen);
    if (seedLen > 0)
        memcpy(labelSeed.data() + labelLen, seed, seedLen);

    uint8_t a[32];
    hmacSha256(secret, secretLen, labelSeed.data(), labelSeed.size(), nullptr, 0, a);

    size_t produced = 0;
    while (produced < outLen) {
        uint8_t block[32];
        hmacSha256(secret, secretLen, a, sizeof(a), labelSeed.data(), labelSeed.size(), block);
        const size_t take = std::min(outLen - produced, sizeof(block));
        memcpy(out + produced, block, take);
        produced += take;
        secureZero(block, sizeof(block));

        uint8_t nextA[32];
        hmacSha256(secret, secretLen, a, sizeof(a), nullptr, 0, nextA);
        memcpy(a, nextA, sizeof(a));
        secureZero(nextA, sizeof(nextA));
    }

    secureZero(a, sizeof(a));
    secureZero(labelSeed.data(), labelSeed.size());
}

static void computeRecordMac(const uint8_t macKey[32],
                             uint64_t seq,
                             uint8_t contentType,
                             const uint8_t *plaintext,
                             size_t plaintextLen,
                             uint8_t outMac[32]) {
    uint8_t hdr[13];
    writeBE64(hdr, seq);
    hdr[8] = contentType;
    hdr[9] = kTlsVer12Hi;
    hdr[10] = kTlsVer12Lo;
    hdr[11] = static_cast<uint8_t>((plaintextLen >> 8) & 0xFFU);
    hdr[12] = static_cast<uint8_t>(plaintextLen & 0xFFU);
    hmacSha256(macKey, 32, hdr, sizeof(hdr), plaintext, plaintextLen, outMac);
}

static bool encryptTlsRecord(const uint8_t encKey[16],
                             const uint8_t macKey[32],
                             uint64_t seq,
                             uint8_t contentType,
                             const uint8_t *plaintext,
                             size_t plaintextLen,
                             std::vector<uint8_t> &outCipher) {
    uint8_t iv[kBlockLen];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(iv), iv) != errSecSuccess)
        return false;

    uint8_t mac[kMacLen];
    computeRecordMac(macKey, seq, contentType, plaintext, plaintextLen, mac);

    const size_t unpaddedLen = plaintextLen + kMacLen;
    const size_t padLen = kBlockLen - (unpaddedLen % kBlockLen);
    const uint8_t padByte = static_cast<uint8_t>(padLen - 1);

    std::vector<uint8_t> plain(unpaddedLen + padLen);
    if (plaintextLen > 0)
        memcpy(plain.data(), plaintext, plaintextLen);
    memcpy(plain.data() + plaintextLen, mac, kMacLen);
    memset(plain.data() + unpaddedLen, padByte, padLen);
    secureZero(mac, sizeof(mac));

    outCipher.resize(kBlockLen + plain.size());
    memcpy(outCipher.data(), iv, kBlockLen);

    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(kCCEncrypt,
                                 kCCAlgorithmAES128,
                                 0,
                                 encKey,
                                 kCCKeySizeAES128,
                                 iv,
                                 plain.data(),
                                 plain.size(),
                                 outCipher.data() + kBlockLen,
                                 plain.size(),
                                 &moved);
    secureZero(plain.data(), plain.size());
    return st == kCCSuccess && moved == plain.size();
}

static bool decryptTlsRecord(const uint8_t encKey[16],
                             const uint8_t macKey[32],
                             uint64_t seq,
                             uint8_t contentType,
                             const uint8_t *cipher,
                             size_t cipherLen,
                             std::vector<uint8_t> &plaintextOut) {
    if (cipherLen < kBlockLen + kMacLen + kBlockLen || (cipherLen % kBlockLen) != 0)
        return false;

    const uint8_t *iv = cipher;
    const uint8_t *body = cipher + kBlockLen;
    const size_t bodyLen = cipherLen - kBlockLen;

    std::vector<uint8_t> dec(bodyLen);
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(
        kCCDecrypt, kCCAlgorithmAES128, 0, encKey, kCCKeySizeAES128, iv, body, bodyLen, dec.data(), dec.size(), &moved);
    if (st != kCCSuccess || moved != bodyLen) {
        secureZero(dec.data(), dec.size());
        return false;
    }

    const uint8_t padByte = dec[bodyLen - 1];
    const size_t rawPadTotal = static_cast<size_t>(padByte) + 1;
    const uint8_t padInBounds = (rawPadTotal + kMacLen <= bodyLen) ? 1U : 0U;

    // Always scan full 256-byte padding window without early exits to avoid a CBC padding oracle.
    const size_t window = std::min(bodyLen, static_cast<size_t>(256));
    uint8_t padBad = 0;
    for (size_t i = 0; i < window; i++) {
        const uint8_t inPad = (i < rawPadTotal) ? 0xFFU : 0x00U;
        padBad |= static_cast<uint8_t>(inPad & (dec[bodyLen - 1 - i] ^ padByte));
    }
    const bool padOk = (padInBounds != 0) && (padBad == 0);

    const size_t safePadTotal = padInBounds ? rawPadTotal : 1;
    const size_t padStart = bodyLen - safePadTotal;
    const size_t contentEnd = padStart - kMacLen;

    uint8_t expectedMac[kMacLen];
    computeRecordMac(macKey, seq, contentType, dec.data(), contentEnd, expectedMac);
    const bool macOk = constantTimeEqual(dec.data() + contentEnd, expectedMac, kMacLen);
    secureZero(expectedMac, sizeof(expectedMac));

    bool ok = padOk && macOk;
    if (ok)
        plaintextOut.assign(dec.begin(), dec.begin() + static_cast<ptrdiff_t>(contentEnd));
    secureZero(dec.data(), dec.size());
    return ok;
}

static void appendHandshakeMsg(std::vector<uint8_t> &dst, uint8_t msgType, const uint8_t *body, size_t bodyLen) {
    dst.push_back(msgType);
    dst.push_back(static_cast<uint8_t>((bodyLen >> 16) & 0xFFU));
    dst.push_back(static_cast<uint8_t>((bodyLen >> 8) & 0xFFU));
    dst.push_back(static_cast<uint8_t>(bodyLen & 0xFFU));
    if (body && bodyLen > 0)
        dst.insert(dst.end(), body, body + bodyLen);
}

static void appendTlsRecord(std::vector<uint8_t> &dst, uint8_t contentType, const uint8_t *payload, size_t payloadLen) {
    dst.push_back(contentType);
    dst.push_back(kTlsVer12Hi);
    dst.push_back(kTlsVer12Lo);
    writeBE16(dst, static_cast<uint16_t>(payloadLen));
    if (payload && payloadLen > 0)
        dst.insert(dst.end(), payload, payload + payloadLen);
}

static bool parseHandshakeMsg(
    const uint8_t *recPayload, size_t recLen, uint8_t &msgTypeOut, const uint8_t *&bodyOut, size_t &bodyLenOut) {
    if (recLen < 4)
        return false;
    msgTypeOut = recPayload[0];
    const uint32_t msgLen = readBE24(recPayload + 1);
    if (recLen != 4U + msgLen)
        return false;
    bodyOut = recPayload + 4;
    bodyLenOut = msgLen;
    return true;
}

static void secureZeroVector(std::vector<uint8_t> &buf) {
    if (!buf.empty())
        secureZero(buf.data(), buf.size());
    buf.clear();
}

NTIDTlsPskSession::~NTIDTlsPskSession() { reset(); }

NTIDTlsPskSession::NTIDTlsPskSession(NTIDTlsPskSession &&other) noexcept { *this = std::move(other); }

NTIDTlsPskSession &NTIDTlsPskSession::operator=(NTIDTlsPskSession &&other) noexcept {
    if (this != &other) {
        reset();
        memcpy(clientEncKey_, other.clientEncKey_, sizeof(clientEncKey_));
        memcpy(clientMacKey_, other.clientMacKey_, sizeof(clientMacKey_));
        memcpy(serverEncKey_, other.serverEncKey_, sizeof(serverEncKey_));
        memcpy(serverMacKey_, other.serverMacKey_, sizeof(serverMacKey_));
        clientSeq_ = other.clientSeq_;
        serverSeq_ = other.serverSeq_;
        serverKeysValid_ = other.serverKeysValid_;
        established_ = other.established_;
        poisoned_ = other.poisoned_;
        cipherBuf_ = std::move(other.cipherBuf_);
        plainBuf_ = std::move(other.plainBuf_);
        other.reset();
    }
    return *this;
}

void NTIDTlsPskSession::initialize(const uint8_t clientEncKey[16],
                                   const uint8_t clientMacKey[32],
                                   uint64_t initialSeq) {
    const uint8_t zeroEnc[16] {};
    const uint8_t zeroMac[32] {};
    initialize(clientEncKey, clientMacKey, initialSeq, zeroEnc, zeroMac, 0);
    serverKeysValid_ = false;
}

void NTIDTlsPskSession::initialize(const uint8_t clientEncKey[16],
                                   const uint8_t clientMacKey[32],
                                   uint64_t initialClientSeq,
                                   const uint8_t serverEncKey[16],
                                   const uint8_t serverMacKey[32],
                                   uint64_t initialServerSeq) {
    reset();
    memcpy(clientEncKey_, clientEncKey, sizeof(clientEncKey_));
    memcpy(clientMacKey_, clientMacKey, sizeof(clientMacKey_));
    if (serverEncKey && serverMacKey) {
        memcpy(serverEncKey_, serverEncKey, sizeof(serverEncKey_));
        memcpy(serverMacKey_, serverMacKey, sizeof(serverMacKey_));
        serverSeq_ = initialServerSeq;
        serverKeysValid_ = true;
    }
    clientSeq_ = initialClientSeq;
    established_ = true;
    poisoned_ = false;
}

void NTIDTlsPskSession::reset() {
    secureZero(clientEncKey_, sizeof(clientEncKey_));
    secureZero(clientMacKey_, sizeof(clientMacKey_));
    secureZero(serverEncKey_, sizeof(serverEncKey_));
    secureZero(serverMacKey_, sizeof(serverMacKey_));
    clientSeq_ = 0;
    serverSeq_ = 0;
    serverKeysValid_ = false;
    established_ = false;
    poisoned_ = false;
    secureZeroVector(cipherBuf_);
    secureZeroVector(plainBuf_);
}

bool NTIDTlsPskSession::decryptApplicationRecord(const uint8_t *recordBytes,
                                                 size_t recordLen,
                                                 std::vector<uint8_t> &plaintextOut,
                                                 std::string *errorOut) {
    if (!established_ || poisoned_)
        return failWith(errorOut, "TLS session is not established or poisoned");
    if (!recordBytes || recordLen < 5) {
        poisoned_ = true;
        secureZeroVector(cipherBuf_);
        secureZeroVector(plainBuf_);
        return failWith(errorOut, "Truncated TLS application record");
    }

    const uint8_t recType = recordBytes[0];
    const uint16_t recPayloadLen = readBE16(recordBytes + 3);
    if (recType != kRecApplicationData ||
        recordBytes[1] != kTlsVer12Hi ||
        recordBytes[2] != kTlsVer12Lo ||
        recordLen != 5U + recPayloadLen ||
        recPayloadLen > kMaxTlsRecordLen) {
        poisoned_ = true;
        secureZeroVector(cipherBuf_);
        secureZeroVector(plainBuf_);
        return failWith(errorOut, "Invalid TLS application record header");
    }

    if (!decryptTlsRecord(clientEncKey_,
                          clientMacKey_,
                          clientSeq_,
                          kRecApplicationData,
                          recordBytes + 5,
                          recPayloadLen,
                          plaintextOut)) {
        poisoned_ = true;
        secureZeroVector(cipherBuf_);
        secureZeroVector(plainBuf_);
        return failWith(errorOut, "TLS application record authentication failed");
    }

    if (clientSeq_ == UINT64_MAX) {
        poisoned_ = true;
        secureZeroVector(cipherBuf_);
        secureZeroVector(plainBuf_);
        return failWith(errorOut, "TLS sequence number overflow");
    }
    clientSeq_++;
    return true;
}

bool NTIDTlsPskSession::feedCipher(const uint8_t *data, size_t length, std::string *errorOut) {
    if (!established_ || poisoned_) {
        poisoned_ = true;
        return failWith(errorOut, "TLS session is not established or poisoned");
    }
    if (length != 0 && !data) {
        poisoned_ = true;
        return failWith(errorOut, "Null TLS ciphertext buffer");
    }
    if (cipherBuf_.size() + length > kMaxCipherBuffer) {
        poisoned_ = true;
        secureZeroVector(cipherBuf_);
        return failWith(errorOut, "TLS ciphertext buffer overflow");
    }
    if (length != 0)
        cipherBuf_.insert(cipherBuf_.end(), data, data + length);

    if (!processCipherBuffer(errorOut)) {
        poisoned_ = true;
        secureZeroVector(cipherBuf_);
        return false;
    }
    return true;
}

bool NTIDTlsPskSession::processCipherBuffer(std::string *errorOut) {
    while (cipherBuf_.size() >= 5) {
        const uint8_t recType = cipherBuf_[0];
        const uint8_t verHi = cipherBuf_[1];
        const uint8_t verLo = cipherBuf_[2];
        const uint16_t recLen = readBE16(cipherBuf_.data() + 3);
        if (verHi != kTlsVer12Hi || verLo != kTlsVer12Lo)
            return failWith(errorOut, "Unsupported TLS record version after handshake");
        if (recLen > kMaxTlsRecordLen)
            return failWith(errorOut, "Oversized TLS record after handshake");
        const size_t total = 5U + recLen;
        if (cipherBuf_.size() < total)
            break;

        const uint8_t *payload = cipherBuf_.data() + 5;
        if (recType == kRecApplicationData) {
            std::vector<uint8_t> plain;
            if (!decryptTlsRecord(clientEncKey_,
                                  clientMacKey_,
                                  clientSeq_,
                                  kRecApplicationData,
                                  payload,
                                  recLen,
                                  plain))
                return failWith(errorOut, "TLS application record authentication failed");
            if (plainBuf_.size() + plain.size() > kMaxPlainBuffer) {
                secureZero(plain.data(), plain.size());
                return failWith(errorOut, "TLS plaintext buffer overflow");
            }
            if (!plain.empty())
                plainBuf_.insert(plainBuf_.end(), plain.begin(), plain.end());
            secureZero(plain.data(), plain.size());
        } else if (recType == kRecAlert) {
            std::vector<uint8_t> alert;
            if (!decryptTlsRecord(clientEncKey_, clientMacKey_, clientSeq_, kRecAlert, payload, recLen, alert))
                return failWith(errorOut, "TLS alert record authentication failed");
            const uint8_t level = alert.size() >= 1 ? alert[0] : 0;
            const uint8_t desc = alert.size() >= 2 ? alert[1] : 0;
            secureZero(alert.data(), alert.size());
            char buf[96];
            snprintf(buf, sizeof(buf), "TLS alert received (level=%u description=%u)", level, desc);
            return failWith(errorOut, buf);
        } else if (recType == kRecHandshake) {
            return failWith(errorOut, "TLS renegotiation is not supported");
        } else {
            return failWith(errorOut, "Unexpected TLS record type after handshake");
        }

        if (clientSeq_ == UINT64_MAX)
            return failWith(errorOut, "TLS sequence number overflow");
        clientSeq_++;
        cipherBuf_.erase(cipherBuf_.begin(), cipherBuf_.begin() + static_cast<ptrdiff_t>(total));
    }
    return true;
}

NTIDTlsPskSession::PullResult NTIDTlsPskSession::pullPlaintext(std::vector<uint8_t> &plaintextOut,
                                                               std::string *errorOut) {
    plaintextOut.clear();
    if (!established_ || poisoned_) {
        failWith(errorOut, "TLS session is not established or poisoned");
        return PullResult::Error;
    }
    if (plainBuf_.empty())
        return PullResult::NeedMore;
    plaintextOut.swap(plainBuf_);
    return PullResult::Data;
}

bool NTIDTlsPskSession::encryptApplication(const uint8_t *plaintext,
                                           size_t length,
                                           std::vector<uint8_t> &recordsOut,
                                           std::string *errorOut) {
    recordsOut.clear();
    if (!established_ || poisoned_)
        return failWith(errorOut, "TLS session is not established or poisoned");
    if (!serverKeysValid_)
        return failWith(errorOut, "TLS server traffic keys are unavailable");
    if (length != 0 && !plaintext)
        return failWith(errorOut, "Null TLS plaintext buffer");

    size_t off = 0;
    while (off < length) {
        if (serverSeq_ == UINT64_MAX)
            return failWith(errorOut, "TLS server sequence number overflow");
        const size_t chunk = std::min(length - off, kMaxApplicationPlaintext);
        std::vector<uint8_t> cipher;
        if (!encryptTlsRecord(serverEncKey_,
                              serverMacKey_,
                              serverSeq_,
                              kRecApplicationData,
                              plaintext + off,
                              chunk,
                              cipher)) {
            secureZero(cipher.data(), cipher.size());
            return failWith(errorOut, "Failed to encrypt TLS application record");
        }
        if (cipher.size() > kMaxTlsRecordLen) {
            secureZero(cipher.data(), cipher.size());
            return failWith(errorOut, "Encrypted TLS application record too large");
        }
        appendTlsRecord(recordsOut, kRecApplicationData, cipher.data(), cipher.size());
        secureZero(cipher.data(), cipher.size());
        serverSeq_++;
        off += chunk;
    }
    return true;
}

void NTIDTlsPskServer::clearHandshakeState() {
    secureZero(psk_, sizeof(psk_));
    secureZero(clientRandom_, sizeof(clientRandom_));
    secureZero(serverRandom_, sizeof(serverRandom_));
    secureZero(masterSecret_, sizeof(masterSecret_));
    secureZero(clientMacKey_, sizeof(clientMacKey_));
    secureZero(serverMacKey_, sizeof(serverMacKey_));
    secureZero(clientEncKey_, sizeof(clientEncKey_));
    secureZero(serverEncKey_, sizeof(serverEncKey_));
    secureZero(&transcript_, sizeof(transcript_));
    secureZeroVector(rxBuf_);
    secureZeroVector(hsBuf_);
    clientSeq_ = 0;
    serverSeq_ = 0;
    rngReady_ = false;
    state_ = State::AwaitClientHello;
}

NTIDTlsPskServer::NTIDTlsPskServer(const uint8_t psk[32]) { (void)restart(psk); }

bool NTIDTlsPskServer::restart(const uint8_t psk[32]) {
    if (!psk)
        return false;
    clearHandshakeState();
    memcpy(psk_, psk, sizeof(psk_));
    CC_SHA256_Init(&transcript_);
    rngReady_ = (SecRandomCopyBytes(kSecRandomDefault, sizeof(serverRandom_), serverRandom_) == errSecSuccess);
    if (!rngReady_) {
        state_ = State::Failed;
        return false;
    }
    state_ = State::AwaitClientHello;
    return true;
}

NTIDTlsPskServer::~NTIDTlsPskServer() { clearHandshakeState(); }

bool NTIDTlsPskServer::processInput(const uint8_t *data,
                                    size_t length,
                                    std::vector<uint8_t> &outRecords,
                                    std::string *errorOut) {
    if (state_ == State::Failed || !rngReady_)
        return failWith(errorOut, "TLS handshake already failed");
    if (state_ == State::Established) {
        if (length != 0)
            return failWith(errorOut, "TLS handshake already complete");
        return true;
    }
    if (length != 0 && !data) {
        state_ = State::Failed;
        return failWith(errorOut, "Null TLS handshake buffer");
    }
    if (data && length > 0) {
        if (rxBuf_.size() + length > kMaxHandshakeBuffer) {
            state_ = State::Failed;
            return failWith(errorOut, "TLS handshake buffer overflow");
        }
        rxBuf_.insert(rxBuf_.end(), data, data + length);
    }

    while (rxBuf_.size() >= 5 && state_ != State::Established && state_ != State::Failed) {
        const uint8_t recType = rxBuf_[0];
        const uint8_t verHi = rxBuf_[1];
        const uint8_t verLo = rxBuf_[2];
        const bool allowTls10 = (state_ == State::AwaitClientHello);
        const bool verOk = (verHi == kTlsVer12Hi && verLo == kTlsVer12Lo) ||
                           (allowTls10 && verHi == kTlsVer10Hi && verLo == kTlsVer10Lo);
        if (!verOk) {
            state_ = State::Failed;
            return failWith(errorOut, "Unsupported TLS record version");
        }
        const size_t recLen = readBE16(rxBuf_.data() + 3);
        if (recLen > kMaxTlsRecordLen) {
            state_ = State::Failed;
            return failWith(errorOut, "Oversized TLS handshake record");
        }
        if (rxBuf_.size() < 5 + recLen)
            break;

        std::vector<uint8_t> recPayload(rxBuf_.begin() + 5, rxBuf_.begin() + static_cast<ptrdiff_t>(5 + recLen));
        rxBuf_.erase(rxBuf_.begin(), rxBuf_.begin() + static_cast<ptrdiff_t>(5 + recLen));

        if (recType == kRecAlert) {
            state_ = State::Failed;
            return failWith(errorOut, "Peer sent TLS alert during handshake");
        }

        bool ok = true;
        if (recType == kRecHandshake) {
            if (state_ == State::AwaitChangeCipherSpec) {
                state_ = State::Failed;
                return failWith(errorOut, "Handshake record received while expecting ChangeCipherSpec");
            }
            if (state_ == State::AwaitClientFinished) {
                if (!hsBuf_.empty()) {
                    state_ = State::Failed;
                    return failWith(errorOut, "Incomplete handshake message before client Finished");
                }
                ok = handleClientFinished(recPayload.data(), recPayload.size(), outRecords, errorOut);
            } else {
                if (hsBuf_.size() + recPayload.size() > kMaxHandshakeBuffer) {
                    state_ = State::Failed;
                    return failWith(errorOut, "TLS handshake message buffer overflow");
                }
                hsBuf_.insert(hsBuf_.end(), recPayload.begin(), recPayload.end());
                ok = processHandshakeBuffer(outRecords, errorOut);
            }
        } else if (recType == kRecChangeCipherSpec) {
            if (state_ != State::AwaitChangeCipherSpec) {
                state_ = State::Failed;
                return failWith(errorOut, "Unexpected ChangeCipherSpec record");
            }
            if (!hsBuf_.empty()) {
                state_ = State::Failed;
                return failWith(errorOut, "Incomplete handshake message before ChangeCipherSpec");
            }
            ok = handleChangeCipherSpec(recPayload.data(), recPayload.size(), errorOut);
        } else {
            state_ = State::Failed;
            return failWith(errorOut, "Unexpected TLS record type during handshake");
        }

        if (!ok) {
            state_ = State::Failed;
            if (errorOut && errorOut->empty())
                *errorOut = "Unexpected TLS handshake record";
            return false;
        }
    }

    return true;
}

bool NTIDTlsPskServer::dispatchHandshakeMessage(const uint8_t *message,
                                                 size_t length,
                                                 std::vector<uint8_t> &outRecords,
                                                 std::string *errorOut) {
    switch (state_) {
    case State::AwaitClientHello:
        return handleClientHello(message, length, outRecords, errorOut);
    case State::AwaitClientKeyExchange:
        return handleClientKeyExchange(message, length, errorOut);
    case State::AwaitClientFinished:
        return handleClientFinished(message, length, outRecords, errorOut);
    default:
        return failWith(errorOut, "Unexpected TLS handshake message state");
    }
}

bool NTIDTlsPskServer::processHandshakeBuffer(std::vector<uint8_t> &outRecords, std::string *errorOut) {
    while (state_ != State::Established && state_ != State::Failed) {
        if (state_ != State::AwaitClientHello &&
            state_ != State::AwaitClientKeyExchange &&
            state_ != State::AwaitClientFinished) {
            if (!hsBuf_.empty())
                return failWith(errorOut, "Unexpected handshake bytes before ChangeCipherSpec");
            return true;
        }
        if (hsBuf_.size() < 4)
            return true;
        const uint32_t msgLen = readBE24(hsBuf_.data() + 1);
        if (msgLen > kMaxHandshakeMsgLen)
            return failWith(errorOut, "Oversized TLS handshake message");
        const size_t total = 4U + msgLen;
        if (hsBuf_.size() < total)
            return true;

        std::vector<uint8_t> message(hsBuf_.begin(), hsBuf_.begin() + static_cast<ptrdiff_t>(total));
        hsBuf_.erase(hsBuf_.begin(), hsBuf_.begin() + static_cast<ptrdiff_t>(total));
        if (!dispatchHandshakeMessage(message.data(), message.size(), outRecords, errorOut)) {
            state_ = State::Failed;
            return false;
        }
        if (state_ == State::AwaitChangeCipherSpec) {
            if (!hsBuf_.empty()) {
                state_ = State::Failed;
                return failWith(errorOut, "Unexpected handshake message before ChangeCipherSpec");
            }
            return true;
        }
    }
    return true;
}

bool NTIDTlsPskServer::handleClientHello(const uint8_t *payload,
                                         size_t len,
                                         std::vector<uint8_t> &outRecords,
                                         std::string *errorOut) {
    uint8_t msgType = 0;
    const uint8_t *body = nullptr;
    size_t bodyLen = 0;
    if (!parseHandshakeMsg(payload, len, msgType, body, bodyLen) || msgType != kHsClientHello)
        return failWith(errorOut, "Expected ClientHello handshake message");
    if (bodyLen < 35 || body[0] != kTlsVer12Hi || body[1] != kTlsVer12Lo)
        return failWith(errorOut, "ClientHello version must be TLS 1.2");

    memcpy(clientRandom_, body + 2, 32);
    const size_t sidLen = body[34];
    if (sidLen > 32 || bodyLen < 35 + sidLen + 2)
        return failWith(errorOut, "Malformed ClientHello session ID");

    const size_t csOff = 35 + sidLen;
    const size_t csLen = readBE16(body + csOff);
    if (csLen == 0 || (csLen % 2) != 0 || bodyLen < csOff + 2 + csLen + 1)
        return failWith(errorOut, "Malformed ClientHello cipher suites");

    bool hasSuite = false;
    for (size_t i = 0; i < csLen; i += 2) {
        if (body[csOff + 2 + i] == kCipherPskAes128CbcSha256Hi &&
            body[csOff + 2 + i + 1] == kCipherPskAes128CbcSha256Lo) {
            hasSuite = true;
            break;
        }
    }
    if (!hasSuite)
        return failWith(errorOut, "ClientHello does not offer TLS_PSK_WITH_AES_128_CBC_SHA256");

    const size_t compOff = csOff + 2 + csLen;
    const size_t compLen = body[compOff];
    if (compLen == 0 || bodyLen < compOff + 1 + compLen)
        return failWith(errorOut, "Malformed ClientHello compression methods");
    bool hasNullComp = false;
    for (size_t i = 0; i < compLen; i++) {
        if (body[compOff + 1 + i] == 0x00) {
            hasNullComp = true;
            break;
        }
    }
    if (!hasNullComp)
        return failWith(errorOut, "ClientHello missing null compression");

    CC_SHA256_Update(&transcript_, payload, static_cast<CC_LONG>(len));

    std::vector<uint8_t> shBody;
    shBody.reserve(38);
    shBody.push_back(kTlsVer12Hi);
    shBody.push_back(kTlsVer12Lo);
    shBody.insert(shBody.end(), serverRandom_, serverRandom_ + 32);
    shBody.push_back(0x00);
    shBody.push_back(kCipherPskAes128CbcSha256Hi);
    shBody.push_back(kCipherPskAes128CbcSha256Lo);
    shBody.push_back(0x00);

    std::vector<uint8_t> shMsg;
    appendHandshakeMsg(shMsg, kHsServerHello, shBody.data(), shBody.size());
    std::vector<uint8_t> shdMsg;
    appendHandshakeMsg(shdMsg, kHsServerHelloDone, nullptr, 0);

    CC_SHA256_Update(&transcript_, shMsg.data(), static_cast<CC_LONG>(shMsg.size()));
    CC_SHA256_Update(&transcript_, shdMsg.data(), static_cast<CC_LONG>(shdMsg.size()));

    appendTlsRecord(outRecords, kRecHandshake, shMsg.data(), shMsg.size());
    appendTlsRecord(outRecords, kRecHandshake, shdMsg.data(), shdMsg.size());

    state_ = State::AwaitClientKeyExchange;
    return true;
}

bool NTIDTlsPskServer::handleClientKeyExchange(const uint8_t *payload, size_t len, std::string *errorOut) {
    uint8_t msgType = 0;
    const uint8_t *body = nullptr;
    size_t bodyLen = 0;
    if (!parseHandshakeMsg(payload, len, msgType, body, bodyLen) || msgType != kHsClientKeyExchange)
        return failWith(errorOut, "Expected ClientKeyExchange");
    if (bodyLen < 2)
        return failWith(errorOut, "Truncated ClientKeyExchange");
    const size_t idLen = readBE16(body);
    if (bodyLen != 2 + idLen)
        return failWith(errorOut, "Malformed PSK identity in ClientKeyExchange");

    CC_SHA256_Update(&transcript_, payload, static_cast<CC_LONG>(len));
    deriveTrafficKeys();
    state_ = State::AwaitChangeCipherSpec;
    return true;
}

void NTIDTlsPskServer::deriveTrafficKeys() {
    uint8_t premaster[4 + 64] {};
    premaster[0] = 0x00;
    premaster[1] = 32;
    premaster[2 + 32] = 0x00;
    premaster[3 + 32] = 32;
    memcpy(premaster + 4 + 32, psk_, 32);
    secureZero(psk_, sizeof(psk_));

    uint8_t msSeed[64];
    memcpy(msSeed, clientRandom_, 32);
    memcpy(msSeed + 32, serverRandom_, 32);
    prfSha256(
        premaster, sizeof(premaster), "master secret", msSeed, sizeof(msSeed), masterSecret_, sizeof(masterSecret_));

    uint8_t kbSeed[64];
    memcpy(kbSeed, serverRandom_, 32);
    memcpy(kbSeed + 32, clientRandom_, 32);
    uint8_t keyBlock[96];
    prfSha256(
        masterSecret_, sizeof(masterSecret_), "key expansion", kbSeed, sizeof(kbSeed), keyBlock, sizeof(keyBlock));

    memcpy(clientMacKey_, keyBlock, 32);
    memcpy(serverMacKey_, keyBlock + 32, 32);
    memcpy(clientEncKey_, keyBlock + 64, 16);
    memcpy(serverEncKey_, keyBlock + 80, 16);

    secureZero(premaster, sizeof(premaster));
    secureZero(keyBlock, sizeof(keyBlock));
}

bool NTIDTlsPskServer::handleChangeCipherSpec(const uint8_t *payload, size_t len, std::string *errorOut) {
    if (len != 1 || payload[0] != 0x01)
        return failWith(errorOut, "Invalid ChangeCipherSpec payload");
    state_ = State::AwaitClientFinished;
    return true;
}

bool NTIDTlsPskServer::handleClientFinished(const uint8_t *payload,
                                            size_t len,
                                            std::vector<uint8_t> &outRecords,
                                            std::string *errorOut) {
    std::vector<uint8_t> plain;
    if (!decryptTlsRecord(clientEncKey_, clientMacKey_, clientSeq_, kRecHandshake, payload, len, plain))
        return failWith(errorOut, "Failed to decrypt or authenticate client Finished");
    clientSeq_++;

    uint8_t msgType = 0;
    const uint8_t *verifyData = nullptr;
    size_t verifyLen = 0;
    if (!parseHandshakeMsg(plain.data(), plain.size(), msgType, verifyData, verifyLen) ||
        msgType != kHsFinished ||
        verifyLen != 12) {
        secureZero(plain.data(), plain.size());
        return failWith(errorOut, "Invalid client Finished handshake message");
    }

    CC_SHA256_CTX copyCtx = transcript_;
    uint8_t clientHash[32];
    CC_SHA256_Final(clientHash, &copyCtx);

    uint8_t expectedVerify[12];
    prfSha256(masterSecret_,
              sizeof(masterSecret_),
              "client finished",
              clientHash,
              sizeof(clientHash),
              expectedVerify,
              sizeof(expectedVerify));
    const bool verifyOk = constantTimeEqual(verifyData, expectedVerify, sizeof(expectedVerify));
    secureZero(expectedVerify, sizeof(expectedVerify));
    if (!verifyOk) {
        secureZero(plain.data(), plain.size());
        return failWith(errorOut, "Client Finished verify_data mismatch (check sensor PSK)");
    }

    CC_SHA256_Update(&transcript_, plain.data(), static_cast<CC_LONG>(plain.size()));
    secureZero(plain.data(), plain.size());

    CC_SHA256_CTX srvCtx = transcript_;
    uint8_t serverHash[32];
    CC_SHA256_Final(serverHash, &srvCtx);

    uint8_t serverVerify[12];
    prfSha256(masterSecret_,
              sizeof(masterSecret_),
              "server finished",
              serverHash,
              sizeof(serverHash),
              serverVerify,
              sizeof(serverVerify));

    std::vector<uint8_t> finMsg;
    appendHandshakeMsg(finMsg, kHsFinished, serverVerify, sizeof(serverVerify));
    secureZero(serverVerify, sizeof(serverVerify));
    std::vector<uint8_t> encFin;
    bool encOk =
        encryptTlsRecord(serverEncKey_, serverMacKey_, serverSeq_, kRecHandshake, finMsg.data(), finMsg.size(), encFin);
    secureZero(finMsg.data(), finMsg.size());
    if (!encOk)
        return failWith(errorOut, "Failed to encrypt server Finished");
    serverSeq_++;

    const uint8_t ccsByte = 0x01;
    appendTlsRecord(outRecords, kRecChangeCipherSpec, &ccsByte, 1);
    appendTlsRecord(outRecords, kRecHandshake, encFin.data(), encFin.size());

    state_ = State::Established;
    return true;
}

bool NTIDTlsPskServer::exportSession(NTIDTlsPskSession &sessionOut) {
    if (state_ != State::Established)
        return false;
    sessionOut.initialize(clientEncKey_,
                          clientMacKey_,
                          clientSeq_,
                          serverEncKey_,
                          serverMacKey_,
                          serverSeq_);
    return true;
}
