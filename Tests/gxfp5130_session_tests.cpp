//
// gxfp5130_session_tests.cpp
// NativeTouchID
//
// Synthetic GXFP5130 session tests: PSK parsing, MilanL config helpers,
// streaming TLS-PSK session flow, FDT activation dark capture, encrypted image
// capture/FPN and sleep cleanup. Uses an in-memory fake Transport; no hardware.
//

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <deque>
#include <string>
#include <vector>

#include "NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_image.hpp"
#include "NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_milanl.hpp"
#include "NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_proto.hpp"
#include "NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_psk.hpp"
#include "NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_session.hpp"

namespace {

int gFailures = 0;

void fail(const char *file, int line, const std::string &message) {
    fprintf(stderr, "FAIL %s:%d: %s\n", file, line, message.c_str());
    gFailures++;
}

#define EXPECT_TRUE(cond)                                                                                     \
    do {                                                                                                      \
        if (!(cond))                                                                                          \
            fail(__FILE__, __LINE__, "expected true: " #cond);                                                \
    } while (0)

#define EXPECT_FALSE(cond)                                                                                    \
    do {                                                                                                      \
        if ((cond))                                                                                           \
            fail(__FILE__, __LINE__, "expected false: " #cond);                                               \
    } while (0)

#define EXPECT_EQ_U64(actual, expected)                                                                       \
    do {                                                                                                      \
        uint64_t a_ = static_cast<uint64_t>(actual);                                                          \
        uint64_t e_ = static_cast<uint64_t>(expected);                                                        \
        if (a_ != e_) {                                                                                       \
            char buf_[128];                                                                                   \
            snprintf(buf_, sizeof(buf_), "%s: got 0x%llx expected 0x%llx", #actual, (unsigned long long)a_,  \
                     (unsigned long long)e_);                                                                 \
            fail(__FILE__, __LINE__, buf_);                                                                   \
        }                                                                                                     \
    } while (0)

constexpr uint8_t kRecCcs = 20;
constexpr uint8_t kRecHandshake = 22;
constexpr uint8_t kRecApp = 23;
constexpr uint8_t kHsClientHello = 1;
constexpr uint8_t kHsServerHello = 2;
constexpr uint8_t kHsServerHelloDone = 14;
constexpr uint8_t kHsClientKeyExchange = 16;
constexpr uint8_t kHsFinished = 20;
constexpr size_t kBlock = 16;

uint16_t readBE16(const uint8_t *p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }

void appendBE16(std::vector<uint8_t> &out, uint16_t v) {
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void appendBE64(std::vector<uint8_t> &out, uint64_t v) {
    for (int i = 7; i >= 0; i--)
        out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
}

void appendHs(std::vector<uint8_t> &out, uint8_t type, const uint8_t *body, size_t len) {
    out.push_back(type);
    out.push_back(static_cast<uint8_t>((len >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(len & 0xFF));
    if (len)
        out.insert(out.end(), body, body + len);
}

void appendRecord(std::vector<uint8_t> &out, uint8_t type, uint8_t hi, uint8_t lo, const uint8_t *data, size_t len) {
    out.push_back(type);
    out.push_back(hi);
    out.push_back(lo);
    appendBE16(out, static_cast<uint16_t>(len));
    if (len)
        out.insert(out.end(), data, data + len);
}

void hmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen, uint8_t out[32]) {
    CCHmac(kCCHmacAlgSHA256, key, keyLen, msg, msgLen, out);
}

void prfSha256(const uint8_t *secret,
               size_t secretLen,
               const char *label,
               const uint8_t *seed,
               size_t seedLen,
               uint8_t *out,
               size_t outLen) {
    std::vector<uint8_t> labelSeed(label, label + strlen(label));
    labelSeed.insert(labelSeed.end(), seed, seed + seedLen);
    uint8_t a[32];
    hmacSha256(secret, secretLen, labelSeed.data(), labelSeed.size(), a);
    size_t produced = 0;
    while (produced < outLen) {
        std::vector<uint8_t> msg(a, a + 32);
        msg.insert(msg.end(), labelSeed.begin(), labelSeed.end());
        uint8_t block[32];
        hmacSha256(secret, secretLen, msg.data(), msg.size(), block);
        const size_t take = std::min(outLen - produced, sizeof(block));
        memcpy(out + produced, block, take);
        produced += take;
        uint8_t nextA[32];
        hmacSha256(secret, secretLen, a, sizeof(a), nextA);
        memcpy(a, nextA, sizeof(a));
    }
}

struct TrafficKeys {
    uint8_t clientMac[32] {};
    uint8_t serverMac[32] {};
    uint8_t clientEnc[16] {};
    uint8_t serverEnc[16] {};
    uint8_t master[48] {};
};

void deriveTrafficKeys(const uint8_t psk[32],
                       const uint8_t clientRandom[32],
                       const uint8_t serverRandom[32],
                       TrafficKeys &keys) {
    uint8_t premaster[68] {};
    premaster[1] = 0x20;
    premaster[35] = 0x20;
    memcpy(premaster + 36, psk, 32);
    uint8_t msSeed[64];
    memcpy(msSeed, clientRandom, 32);
    memcpy(msSeed + 32, serverRandom, 32);
    prfSha256(premaster, sizeof(premaster), "master secret", msSeed, sizeof(msSeed), keys.master, sizeof(keys.master));
    uint8_t kbSeed[64];
    memcpy(kbSeed, serverRandom, 32);
    memcpy(kbSeed + 32, clientRandom, 32);
    uint8_t kb[96];
    prfSha256(keys.master, sizeof(keys.master), "key expansion", kbSeed, sizeof(kbSeed), kb, sizeof(kb));
    memcpy(keys.clientMac, kb, 32);
    memcpy(keys.serverMac, kb + 32, 32);
    memcpy(keys.clientEnc, kb + 64, 16);
    memcpy(keys.serverEnc, kb + 80, 16);
}

void computeRecordMac(const uint8_t macKey[32],
                      uint64_t seq,
                      uint8_t contentType,
                      const uint8_t *plain,
                      size_t plainLen,
                      uint8_t out[32]) {
    std::vector<uint8_t> macInput;
    appendBE64(macInput, seq);
    macInput.push_back(contentType);
    macInput.push_back(0x03);
    macInput.push_back(0x03);
    appendBE16(macInput, static_cast<uint16_t>(plainLen));
    if (plainLen)
        macInput.insert(macInput.end(), plain, plain + plainLen);
    hmacSha256(macKey, 32, macInput.data(), macInput.size(), out);
}

std::vector<uint8_t> encryptCbcRecord(const uint8_t encKey[16],
                                      const uint8_t macKey[32],
                                      uint64_t seq,
                                      uint8_t contentType,
                                      const uint8_t *plain,
                                      size_t plainLen,
                                      uint8_t ivSeed) {
    uint8_t mac[32];
    computeRecordMac(macKey, seq, contentType, plain, plainLen, mac);
    std::vector<uint8_t> encPlain;
    if (plainLen)
        encPlain.insert(encPlain.end(), plain, plain + plainLen);
    encPlain.insert(encPlain.end(), mac, mac + 32);
    const size_t padLen = kBlock - (encPlain.size() % kBlock);
    encPlain.insert(encPlain.end(), padLen, static_cast<uint8_t>(padLen - 1));
    uint8_t iv[kBlock];
    memset(iv, ivSeed, sizeof(iv));
    std::vector<uint8_t> cipher(encPlain.size());
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(kCCEncrypt,
                                 kCCAlgorithmAES128,
                                 0,
                                 encKey,
                                 kCCKeySizeAES128,
                                 iv,
                                 encPlain.data(),
                                 encPlain.size(),
                                 cipher.data(),
                                 cipher.size(),
                                 &moved);
    if (st != kCCSuccess || moved != cipher.size())
        return {};
    std::vector<uint8_t> record;
    record.push_back(contentType);
    record.push_back(0x03);
    record.push_back(0x03);
    appendBE16(record, static_cast<uint16_t>(kBlock + cipher.size()));
    record.insert(record.end(), iv, iv + kBlock);
    record.insert(record.end(), cipher.begin(), cipher.end());
    return record;
}

struct TlsClientState {
    std::vector<uint8_t> psk;
    uint8_t clientRandom[32] {};
    uint8_t serverRandom[32] {};
    TrafficKeys keys;
    std::vector<uint8_t> transcript;
    std::vector<uint8_t> clientFinishedPlain;
    std::vector<uint8_t> serverFlight;
    uint64_t nextSeq {1};
    bool established {false};
};

std::vector<uint8_t> makePsk(uint8_t seed = 0x31) {
    std::vector<uint8_t> psk(32);
    for (size_t i = 0; i < psk.size(); i++)
        psk[i] = static_cast<uint8_t>(seed + i * 3);
    return psk;
}

std::vector<uint8_t> wrapMpTls(const std::vector<uint8_t> &tlsBytes) {
    std::vector<uint8_t> frame;
    gxfp5130::buildMpFrame(gxfp5130::kMpTypeTls, tlsBytes.data(), tlsBytes.size(), frame);
    return frame;
}

std::vector<uint8_t> wrapMpCmd(uint8_t cmd, const std::vector<uint8_t> &payload) {
    std::vector<uint8_t> body;
    gxfp5130::buildGoodixFrame(cmd, payload.empty() ? nullptr : payload.data(), payload.size(), body);
    std::vector<uint8_t> frame;
    gxfp5130::buildMpFrame(gxfp5130::kMpTypeCmd, body.data(), body.size(), frame);
    return frame;
}

struct SentMp {
    uint8_t type {0};
    std::vector<uint8_t> payload;
};

class FakeTransport final : public gxfp5130::Transport {
public:
    int sendMp(uint8_t type, const uint8_t *payload, size_t len) override {
        if (len > gxfp5130::kMaxMpPayloadPerSend)
            return -EMSGSIZE;
        SentMp m;
        m.type = type;
        if (len)
            m.payload.assign(payload, payload + len);
        sentMp.push_back(std::move(m));
        if (type == gxfp5130::kMpTypeTls) {
            const SentMp &last = sentMp.back();
            tlsOut.insert(tlsOut.end(), last.payload.begin(), last.payload.end());
        }
        return 0;
    }

    int receiveFrame(std::vector<uint8_t> &frame) override {
        if (rx.empty())
            return emptyRxError;
        frame = std::move(rx.front());
        rx.pop_front();
        return 0;
    }

    int sendAsyncCommand(uint8_t cmd, const uint8_t *payload, size_t len) override {
        Cmd c;
        c.cmd = cmd;
        if (len)
            c.payload.assign(payload, payload + len);
        asyncCmds.push_back(std::move(c));
        return 0;
    }

    int sendAckCommand(uint8_t cmd, const uint8_t *payload, size_t len, uint32_t, uint32_t) override {
        Cmd c;
        c.cmd = cmd;
        if (len)
            c.payload.assign(payload, payload + len);
        ackCmds.push_back(std::move(c));
        return 0;
    }

    int flushRxq() override {
        flushCount++;
        return 0;
    }

    int readChipId(uint16_t &chipIdOut) override {
        chipIdOut = chipId;
        return 0;
    }

    int readOtp(std::vector<uint8_t> &otpOut) override {
        readOtpCalled = true;
        otpOut = otp;
        return 0;
    }

    int uploadConfigMcu(const uint8_t *cfg, size_t len, uint8_t &ackStatusOut) override {
        uploadCalled = true;
        uploadedCfg.assign(cfg, cfg + len);
        ackStatusOut = uploadAck;
        return 0;
    }

    struct Cmd {
        uint8_t cmd {0};
        std::vector<uint8_t> payload;
    };

    uint16_t chipId {gxfp5130::kExpectedChipIdGxfp5130};
    std::vector<uint8_t> otp;
    uint8_t uploadAck {0};
    bool readOtpCalled {false};
    bool uploadCalled {false};
    std::vector<uint8_t> uploadedCfg;
    int flushCount {0};
    int emptyRxError {-EBADMSG};
    std::deque<std::vector<uint8_t>> rx;
    std::vector<SentMp> sentMp;
    std::vector<uint8_t> tlsOut;
    std::vector<Cmd> asyncCmds;
    std::vector<Cmd> ackCmds;

    bool hasAsyncCmd(uint8_t cmd) const {
        for (const Cmd &c : asyncCmds) {
            if (c.cmd == cmd)
                return true;
        }
        return false;
    }
    size_t countAsyncCmd(uint8_t cmd) const {
        size_t n = 0;
        for (const Cmd &c : asyncCmds) {
            if (c.cmd == cmd)
                n++;
        }
        return n;
    }
    bool hasAckCmd(uint8_t cmd) const {
        for (const Cmd &c : ackCmds) {
            if (c.cmd == cmd)
                return true;
        }
        return false;
    }
};

void parseRecords(const std::vector<uint8_t> &bytes,
                  std::vector<uint8_t> &types,
                  std::vector<std::vector<uint8_t>> &payloads) {
    types.clear();
    payloads.clear();
    size_t off = 0;
    while (off + 5 <= bytes.size()) {
        const uint8_t type = bytes[off];
        const uint16_t len = readBE16(bytes.data() + off + 3);
        if (off + 5 + len > bytes.size()) {
            fail(__FILE__, __LINE__, "truncated TLS record in test parser");
            return;
        }
        types.push_back(type);
        payloads.emplace_back(bytes.begin() + static_cast<ptrdiff_t>(off + 5),
                              bytes.begin() + static_cast<ptrdiff_t>(off + 5 + len));
        off += 5 + len;
    }
}

void startHandshakeUntilFinished(gxfp5130::Session &session,
                                 FakeTransport &fake,
                                 TlsClientState &client,
                                 int64_t nowMs) {
    fake.tlsOut.clear();
    client.clientRandom[0] = 0x10;
    for (size_t i = 1; i < sizeof(client.clientRandom); i++)
        client.clientRandom[i] = static_cast<uint8_t>(client.clientRandom[0] + i * 5);

    std::vector<uint8_t> chBody;
    chBody.push_back(0x03);
    chBody.push_back(0x03);
    chBody.insert(chBody.end(), client.clientRandom, client.clientRandom + 32);
    chBody.push_back(0x00);
    appendBE16(chBody, 2);
    chBody.push_back(0x00);
    chBody.push_back(0xAE);
    chBody.push_back(1);
    chBody.push_back(0x00);
    std::vector<uint8_t> chMsg;
    appendHs(chMsg, kHsClientHello, chBody.data(), chBody.size());
    std::vector<uint8_t> chRecord;
    appendRecord(chRecord, kRecHandshake, 0x03, 0x01, chMsg.data(), chMsg.size());

    gxfp5130::SessionEvents ev;
    EXPECT_TRUE(session.feedFrame(wrapMpTls(chRecord), nowMs, ev) == 0);
    EXPECT_FALSE(ev.error);
    EXPECT_TRUE(fake.tlsOut.size() > 0);

    std::vector<uint8_t> shTypes;
    std::vector<std::vector<uint8_t>> shPayloads;
    parseRecords(fake.tlsOut, shTypes, shPayloads);
    EXPECT_EQ_U64(shTypes.size(), 2);
    if (shPayloads.size() != 2)
        return;
    EXPECT_TRUE(shPayloads[0][0] == kHsServerHello);
    EXPECT_TRUE(shPayloads[1][0] == kHsServerHelloDone);
    memcpy(client.serverRandom, shPayloads[0].data() + 4 + 2, 32);
    deriveTrafficKeys(client.psk.data(), client.clientRandom, client.serverRandom, client.keys);

    client.transcript.insert(client.transcript.end(), chMsg.begin(), chMsg.end());
    client.transcript.insert(client.transcript.end(), shPayloads[0].begin(), shPayloads[0].end());
    client.transcript.insert(client.transcript.end(), shPayloads[1].begin(), shPayloads[1].end());

    std::vector<uint8_t> ckeBody;
    const char *identity = "Client_identity";
    const size_t identityLen = strlen(identity);
    appendBE16(ckeBody, static_cast<uint16_t>(identityLen));
    ckeBody.insert(ckeBody.end(), identity, identity + identityLen);
    std::vector<uint8_t> ckeMsg;
    appendHs(ckeMsg, kHsClientKeyExchange, ckeBody.data(), ckeBody.size());
    client.transcript.insert(client.transcript.end(), ckeMsg.begin(), ckeMsg.end());
    std::vector<uint8_t> ckeRecord;
    appendRecord(ckeRecord, kRecHandshake, 0x03, 0x03, ckeMsg.data(), ckeMsg.size());
    int ckeRc = session.feedFrame(wrapMpTls(ckeRecord), nowMs + 1, ev);
    if (ckeRc != 0)
        fprintf(stderr, "CKE feed error rc=%d: %s\n", ckeRc, ev.errorMessage.c_str());
    EXPECT_TRUE(ckeRc == 0);
    EXPECT_FALSE(ev.error);

    const uint8_t ccs = 1;
    std::vector<uint8_t> ccsRecord;
    appendRecord(ccsRecord, kRecCcs, 0x03, 0x03, &ccs, 1);
    EXPECT_TRUE(session.feedFrame(wrapMpTls(ccsRecord), nowMs + 2, ev) == 0);
    EXPECT_FALSE(ev.error);

    uint8_t hash[32];
    CC_SHA256(client.transcript.data(), static_cast<CC_LONG>(client.transcript.size()), hash);
    uint8_t verify[12];
    prfSha256(client.keys.master,
              sizeof(client.keys.master),
              "client finished",
              hash,
              sizeof(hash),
              verify,
              sizeof(verify));
    appendHs(client.clientFinishedPlain, kHsFinished, verify, sizeof(verify));
    const std::vector<uint8_t> finRecord = encryptCbcRecord(client.keys.clientEnc,
                                                            client.keys.clientMac,
                                                            0,
                                                            kRecHandshake,
                                                            client.clientFinishedPlain.data(),
                                                            client.clientFinishedPlain.size(),
                                                            0x71);
    fake.tlsOut.clear();
    EXPECT_TRUE(session.feedFrame(wrapMpTls(finRecord), nowMs + 3, ev) == 0);
    EXPECT_FALSE(ev.error);
    client.transcript.insert(client.transcript.end(),
                             client.clientFinishedPlain.begin(),
                             client.clientFinishedPlain.end());

    std::vector<uint8_t> finTypes;
    std::vector<std::vector<uint8_t>> finPayloads;
    parseRecords(fake.tlsOut, finTypes, finPayloads);
    EXPECT_EQ_U64(finTypes.size(), 2);
    if (finTypes.size() == 2) {
        EXPECT_EQ_U64(finTypes[0], kRecCcs);
        EXPECT_EQ_U64(finTypes[1], kRecHandshake);
    }
    client.established = true;
}

std::vector<uint8_t> buildEncryptedImageFrame(const TrafficKeys &keys,
                                              uint64_t seq,
                                              const std::vector<uint8_t> &packedPayload) {
    std::vector<uint8_t> body = packedPayload;
    // Append image-specific CRC tail: CRC32/MPEG2 in [b-4,b-3,b-2,b-1].
    const uint32_t crc = gxfp5130::crc32Mpeg2(packedPayload.data(), packedPayload.size());
    body.push_back(static_cast<uint8_t>((crc >> 8) & 0xFFU));
    body.push_back(static_cast<uint8_t>(crc & 0xFFU));
    body.push_back(static_cast<uint8_t>((crc >> 24) & 0xFFU));
    body.push_back(static_cast<uint8_t>((crc >> 16) & 0xFFU));

    std::vector<uint8_t> chunk;
    chunk.insert(chunk.end(), {0x11, 0x22, 0x33, 0x44, 0x55});
    chunk.insert(chunk.end(), body.begin(), body.end());

    std::vector<uint8_t> goodixBody;
    gxfp5130::buildGoodixFrame(0x24, chunk.data(), chunk.size(), goodixBody);
    const std::vector<uint8_t> tlsRecord = encryptCbcRecord(keys.clientEnc,
                                                            keys.clientMac,
                                                            seq,
                                                            kRecApp,
                                                            goodixBody.data(),
                                                            goodixBody.size(),
                                                            0x42);
    return wrapMpTls(tlsRecord);
}

void testPskParsingAndFile(std::string &tmpPathOut) {
    uint8_t psk[32] {};
    const uint8_t raw[32] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                             16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};
    EXPECT_TRUE(gxfp5130::parsePskBlob(raw, sizeof(raw), psk));
    EXPECT_TRUE(memcmp(psk, raw, sizeof(raw)) == 0);

    const char *hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n";
    memset(psk, 0xEE, sizeof(psk));
    EXPECT_TRUE(gxfp5130::parsePskBlob(reinterpret_cast<const uint8_t *>(hex), strlen(hex), psk));
    EXPECT_TRUE(memcmp(psk, raw, sizeof(raw)) == 0);

    std::string err;
    EXPECT_FALSE(gxfp5130::parsePskBlob(reinterpret_cast<const uint8_t *>("abc"), 3, psk, &err));
    EXPECT_TRUE(err.find("abc") == std::string::npos);
    EXPECT_FALSE(gxfp5130::parsePskBlob(raw, 33, psk, &err));

    tmpPathOut = "/tmp/ntid_gxfp5130_psk_test_" + std::to_string(getpid());
    unlink(tmpPathOut.c_str());
    int fd = ::open(tmpPathOut.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    EXPECT_TRUE(fd >= 0);
    if (fd >= 0) {
        EXPECT_EQ_U64(::write(fd, raw, sizeof(raw)), sizeof(raw));
        ::close(fd);
        chmod(tmpPathOut.c_str(), 0600);
        memset(psk, 0, sizeof(psk));
        EXPECT_TRUE(gxfp5130::loadPskFile(tmpPathOut, psk, &err));
        EXPECT_TRUE(memcmp(psk, raw, sizeof(raw)) == 0);
        chmod(tmpPathOut.c_str(), 0644);
        EXPECT_FALSE(gxfp5130::loadPskFile(tmpPathOut, psk, &err));
        EXPECT_TRUE(err.find("0600") != std::string::npos);
        chmod(tmpPathOut.c_str(), 0600);

        const std::string linkPath = tmpPathOut + ".link";
        unlink(linkPath.c_str());
        EXPECT_TRUE(symlink(tmpPathOut.c_str(), linkPath.c_str()) == 0);
        memset(psk, 0xAA, sizeof(psk));
        EXPECT_FALSE(gxfp5130::loadPskFile(linkPath, psk, &err));
        EXPECT_TRUE(err.find("symlink") != std::string::npos);
        unlink(linkPath.c_str());

        const std::string badHexPath = tmpPathOut + ".badhex";
        unlink(badHexPath.c_str());
        fd = ::open(badHexPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        EXPECT_TRUE(fd >= 0);
        if (fd >= 0) {
            std::string badHex(64, 'g');
            EXPECT_EQ_U64(::write(fd, badHex.data(), badHex.size()), badHex.size());
            ::close(fd);
            chmod(badHexPath.c_str(), 0600);
            EXPECT_FALSE(gxfp5130::loadPskFile(badHexPath, psk, &err));
            EXPECT_TRUE(err.find("gggg") == std::string::npos);
            unlink(badHexPath.c_str());
        }

        const std::string bigPath = tmpPathOut + ".big";
        unlink(bigPath.c_str());
        fd = ::open(bigPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        EXPECT_TRUE(fd >= 0);
        if (fd >= 0) {
            std::string big(513, '0');
            EXPECT_EQ_U64(::write(fd, big.data(), big.size()), big.size());
            ::close(fd);
            chmod(bigPath.c_str(), 0600);
            EXPECT_FALSE(gxfp5130::loadPskFile(bigPath, psk, &err));
            unlink(bigPath.c_str());
        }

        const std::string dirPath = tmpPathOut + ".dir";
        rmdir(dirPath.c_str());
        EXPECT_TRUE(mkdir(dirPath.c_str(), 0700) == 0);
        EXPECT_FALSE(gxfp5130::loadPskFile(dirPath, psk, &err));
        rmdir(dirPath.c_str());
    }
}

void testMilanlHelpers() {
    uint8_t otp[40] {};
    gxfp5130::MilanlOtpConfig cfg;
    std::string err;
    otp[0x1F] = 0x12;
    EXPECT_TRUE(gxfp5130::milanlParseOtp(otp, sizeof(otp), cfg, &err));
    EXPECT_EQ_U64(cfg.dac, (0x12 << 4) | 0x0008);
    EXPECT_FALSE(cfg.hasTcodeDelta);
    EXPECT_EQ_U64(cfg.tcode & 0xFF, 0x80);
    EXPECT_EQ_U64(cfg.fdtDelta & 0xFF, 0x15);

    otp[0x16] = 0x20;
    otp[0x17] = static_cast<uint8_t>(0xFFU - 0x20U);
    EXPECT_TRUE(gxfp5130::milanlParseOtp(otp, sizeof(otp), cfg, &err));
    EXPECT_TRUE(cfg.hasTcodeDelta);
    EXPECT_EQ_U64(cfg.tcode, 0x30);

    std::vector<uint8_t> blob;
    EXPECT_TRUE(gxfp5130::milanlBuildConfig(cfg, blob, &err));
    EXPECT_EQ_U64(blob.size(), gxfp5130::kMilanlCfgLen);
    EXPECT_TRUE(blob[0] == 0x30);

    uint16_t sum = 0xA5A5U;
    for (size_t i = 0; i < 0x6FU; i++)
        sum = static_cast<uint16_t>(sum + static_cast<uint16_t>(blob[i * 2U] | (blob[i * 2U + 1U] << 8)));
    sum = static_cast<uint16_t>(0U - sum);
    EXPECT_EQ_U64(blob[0xDE], sum & 0xFFU);
    EXPECT_EQ_U64(blob[0xDF], (sum >> 8) & 0xFFU);

    auto findReg = [&blob](uint8_t section, uint16_t reg, uint16_t &valueOut) -> bool {
        const size_t off = blob[1U + static_cast<size_t>(section) * 2U];
        const size_t len = blob[2U + static_cast<size_t>(section) * 2U];
        for (size_t i = 0; i + 4U <= len; i += 4U) {
            const uint16_t r = static_cast<uint16_t>(blob[off + i] | (blob[off + i + 1U] << 8));
            if (r == reg) {
                valueOut = static_cast<uint16_t>(blob[off + i + 2U] | (blob[off + i + 3U] << 8));
                return true;
            }
        }
        return false;
    };
    uint16_t regVal = 0;
    EXPECT_TRUE(findReg(0, 0x0220, regVal));
    EXPECT_EQ_U64(regVal, cfg.dac);
    EXPECT_TRUE(findReg(4, 0x005C, regVal));
    EXPECT_EQ_U64(regVal, cfg.tcode);
    EXPECT_TRUE(findReg(2, 0x0082, regVal));
    EXPECT_EQ_U64((regVal >> 8) & 0xFFU, cfg.fdtDelta & 0xFFU);
    EXPECT_TRUE(findReg(2, 0x0082, regVal));

    cfg.hasDac = false;
    EXPECT_FALSE(gxfp5130::milanlBuildConfig(cfg, blob, &err));
}

void testSessionFullFlow(std::string &unusedTmpPath) {
    (void)unusedTmpPath;
    FakeTransport fake;
    gxfp5130::Session session(fake);
    TlsClientState client;
    client.psk = makePsk();
    uint16_t chip = 0;
    std::string err;
    EXPECT_TRUE(session.open(client.psk.data(), 1000, chip, &err) == 0);
    EXPECT_EQ_U64(chip, gxfp5130::kExpectedChipIdGxfp5130);
    EXPECT_TRUE(fake.hasAsyncCmd(gxfp5130::kCmdTlsServerInit));
    for (const FakeTransport::Cmd &c : fake.asyncCmds) {
        if (c.cmd == gxfp5130::kCmdTlsServerInit) {
            EXPECT_EQ_U64(c.payload.size(), 2);
            EXPECT_EQ_U64(c.payload[0], 0);
            EXPECT_EQ_U64(c.payload[1], 0);
        }
    }

    EXPECT_TRUE(session.activate(1000, &err) == 0);
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::ActivatingTls);
    EXPECT_TRUE(session.tlsPhase() == gxfp5130::TlsPhase::Connecting);

    startHandshakeUntilFinished(session, fake, client, 1001);
    EXPECT_TRUE(session.tlsPhase() == gxfp5130::TlsPhase::Connected);
    EXPECT_TRUE(session.tlsSession().isEstablished());

    gxfp5130::SessionEvents ev;
    EXPECT_TRUE(session.step(1010, ev) == 0);
    EXPECT_FALSE(ev.error);
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::ActivatingWaitUp);
    EXPECT_TRUE(fake.hasAsyncCmd(gxfp5130::kCmdFdtMode));
    EXPECT_TRUE(fake.hasAsyncCmd(gxfp5130::kCmdFdtUp));

    // FDT UP report: status 0x0200 little-endian + up base payload.
    std::vector<uint8_t> fdtUpPayload(36, 0);
    fdtUpPayload[0] = 0x00;
    fdtUpPayload[1] = 0x02;
    for (size_t i = 4; i < fdtUpPayload.size(); i++)
        fdtUpPayload[i] = static_cast<uint8_t>(0x20 + i);
    EXPECT_TRUE(session.feedFrame(wrapMpCmd(gxfp5130::kCmdFdtStatus, fdtUpPayload), 1020, ev) == 0);
    EXPECT_FALSE(ev.error);
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::ActivatingDarkCapture);

    EXPECT_TRUE(session.step(1021, ev) == 0);
    EXPECT_FALSE(ev.error);
    EXPECT_TRUE(fake.hasAsyncCmd(gxfp5130::kCmdGetImage));
    EXPECT_TRUE(session.tlsPhase() == gxfp5130::TlsPhase::Capturing);

    // Encrypted dark frame: CHICAGOH_NAV 64x25 packed 0x0960 bytes, all zeros.
    std::vector<uint8_t> darkPacked(0x0960U, 0x00);
    EXPECT_TRUE(session.feedFrame(buildEncryptedImageFrame(client.keys, client.nextSeq++, darkPacked), 1100, ev) == 0);
    EXPECT_FALSE(ev.error);
    EXPECT_TRUE(session.step(1101, ev) == 0);
    EXPECT_FALSE(ev.error);
    EXPECT_TRUE(ev.activateComplete);
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Idle);
    EXPECT_TRUE(session.hasDarkFrame());
    EXPECT_EQ_U64(session.darkFrame().rows, 64);
    EXPECT_EQ_U64(session.darkFrame().cols, 25);
    EXPECT_EQ_U64(session.darkFrame().pixels.size(), 64U * 25U);

    // FDT finger arming/disarming is local for disarm (no device command).
    session.disarmFingerDetection();
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Idle);
    const size_t sentBeforeArm = fake.asyncCmds.size();
    EXPECT_TRUE(session.armFingerDown(1150, &err) == 0);
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::WaitFingerDown);
    EXPECT_TRUE(fake.asyncCmds.size() > sentBeforeArm);
    const size_t sentAfterArm = fake.asyncCmds.size();
    session.disarmFingerDetection();
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Idle);
    EXPECT_EQ_U64(fake.asyncCmds.size(), sentAfterArm);
    EXPECT_TRUE(session.armFingerUp(1160, &err) == 0);
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::WaitFingerUp);
    const size_t sentAfterUp = fake.asyncCmds.size();
    session.disarmFingerDetection();
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Idle);
    EXPECT_EQ_U64(fake.asyncCmds.size(), sentAfterUp);
    // A later arm after WaitUp disarm sends the full mode/down sequence again.
    EXPECT_TRUE(session.armFingerDown(1170, &err) == 0);
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::WaitFingerDown);
    EXPECT_TRUE(fake.asyncCmds.size() > sentAfterUp);
    session.disarmFingerDetection();
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Idle);
    // Disarming in Idle is a local no-op and keeps the session re-armable.
    const size_t sentAfterRearm = fake.asyncCmds.size();
    session.disarmFingerDetection();
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Idle);
    EXPECT_EQ_U64(fake.asyncCmds.size(), sentAfterRearm);

    // Second capture applies FPN using the dark frame.
    EXPECT_TRUE(session.requestCapture(1200, &err) == 0);
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Capturing);
    // Disarming while Capturing is local, resets the FDT helper flow and
    // must not change the active capture mode or send a device command.
    const size_t sentBeforeCapturingDisarm = fake.asyncCmds.size();
    session.disarmFingerDetection();
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Capturing);
    EXPECT_EQ_U64(fake.asyncCmds.size(), sentBeforeCapturingDisarm);
    ev = gxfp5130::SessionEvents {};
    EXPECT_TRUE(session.step(1201, ev) == 0);
    EXPECT_FALSE(ev.error);
    EXPECT_EQ_U64(fake.countAsyncCmd(gxfp5130::kCmdGetImage), 2);

    std::vector<uint8_t> fingerPacked(0x0960U, 0x00);
    for (size_t i = 0; i < fingerPacked.size(); i++)
        fingerPacked[i] = static_cast<uint8_t>((i % 3 == 0) ? 0x11 : ((i % 3 == 1) ? 0x22 : 0x33));
    EXPECT_TRUE(session.feedFrame(buildEncryptedImageFrame(client.keys, client.nextSeq++, fingerPacked), 1300, ev) == 0);
    EXPECT_FALSE(ev.error);
    EXPECT_TRUE(session.step(1301, ev) == 0);
    EXPECT_FALSE(ev.error);
    EXPECT_TRUE(ev.imageReady);
    EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Idle);
    gxfp5130::DecodedImage img;
    EXPECT_TRUE(session.takeImage(img));
    EXPECT_TRUE(img.valid());
    EXPECT_EQ_U64(img.rows, 64);
    EXPECT_EQ_U64(img.cols, 25);
    EXPECT_FALSE(session.takeImage(img));

    // Local cleanup sends power notify + D2 sleep cleanup, never reset commands.
    session.shutdown(true);
    EXPECT_TRUE(fake.hasAckCmd(gxfp5130::kCmdNotifyPowerState));
    EXPECT_TRUE(fake.hasAckCmd(gxfp5130::kCmdSleepCleanup));
    for (const FakeTransport::Cmd &c : fake.asyncCmds) {
        EXPECT_TRUE(c.cmd != 0xA1U && c.cmd != 0xE0U && c.cmd != gxfp5130::kCmdTlsUnlock);
    }
    for (const FakeTransport::Cmd &c : fake.ackCmds) {
        EXPECT_TRUE(c.cmd != 0xA1U && c.cmd != 0xE0U && c.cmd != gxfp5130::kCmdTlsUnlock);
    }
}

void testHandshakeTimeoutAndMilanlChip() {
    {
        FakeTransport fake;
        gxfp5130::Session session(fake);
        const std::vector<uint8_t> psk = makePsk(0x55);
        uint16_t chip = 0;
        std::string err;
        EXPECT_TRUE(session.open(psk.data(), 100, chip, &err) == 0);
        EXPECT_TRUE(session.activate(100, &err) == 0);
        gxfp5130::SessionEvents ev;
        EXPECT_TRUE(session.step(20101, ev) == -ETIMEDOUT);
        EXPECT_TRUE(ev.error);
        EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Failed);
    }
    {
        FakeTransport fake;
        fake.chipId = gxfp5130::kExpectedChipIdMilanL;
        fake.otp.assign(40, 0);
        fake.otp[0x1F] = 0x09;
        fake.uploadAck = 0;
        gxfp5130::Session session(fake);
        const std::vector<uint8_t> psk = makePsk(0x66);
        uint16_t chip = 0;
        std::string err;
        EXPECT_TRUE(session.open(psk.data(), 100, chip, &err) == 0);
        EXPECT_EQ_U64(chip, gxfp5130::kExpectedChipIdMilanL);
        EXPECT_TRUE(fake.readOtpCalled);
        EXPECT_TRUE(fake.uploadCalled);
        EXPECT_EQ_U64(fake.uploadedCfg.size(), gxfp5130::kMilanlCfgLen);
        EXPECT_TRUE(fake.hasAsyncCmd(gxfp5130::kCmdTlsServerInit));
    }
}

void testPumpAndShutdownWithoutCleanup() {
    {
        FakeTransport fake;
        gxfp5130::Session session(fake);
        const std::vector<uint8_t> psk = makePsk(0x77);
        uint16_t chip = 0;
        std::string err;
        EXPECT_TRUE(session.open(psk.data(), 100, chip, &err) == 0);
        EXPECT_TRUE(session.activate(100, &err) == 0);

        gxfp5130::SessionEvents ev;
        EXPECT_TRUE(session.pump(101, ev) == 0);
        EXPECT_FALSE(ev.error);

        // Delivering ClientHello through rx/pump produces a server flight.
        std::vector<uint8_t> chBody {0x03, 0x03};
        chBody.insert(chBody.end(), 32, 0x5A);
        chBody.push_back(0x00);
        appendBE16(chBody, 2);
        chBody.push_back(0x00);
        chBody.push_back(0xAE);
        chBody.push_back(1);
        chBody.push_back(0x00);
        std::vector<uint8_t> chMsg;
        appendHs(chMsg, kHsClientHello, chBody.data(), chBody.size());
        std::vector<uint8_t> chRecord;
        appendRecord(chRecord, kRecHandshake, 0x03, 0x01, chMsg.data(), chMsg.size());
        fake.tlsOut.clear();
        fake.rx.push_back(wrapMpTls(chRecord));
        EXPECT_TRUE(session.pump(102, ev) == 0);
        EXPECT_FALSE(ev.error);
        EXPECT_TRUE(fake.tlsOut.size() > 0);
        EXPECT_TRUE(session.tlsPhase() == gxfp5130::TlsPhase::Connecting);

        // Non-frame transport errors fail the session immediately.
        fake.emptyRxError = -EIO;
        EXPECT_TRUE(session.pump(103, ev) == -EIO);
        EXPECT_TRUE(ev.error);
        EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Failed);
    }
    {
        FakeTransport fake;
        gxfp5130::Session session(fake);
        const std::vector<uint8_t> psk = makePsk(0x78);
        uint16_t chip = 0;
        std::string err;
        EXPECT_TRUE(session.open(psk.data(), 200, chip, &err) == 0);
        EXPECT_TRUE(fake.ackCmds.empty());
        session.shutdown(false);
        EXPECT_TRUE(fake.ackCmds.empty());
        EXPECT_FALSE(fake.hasAckCmd(gxfp5130::kCmdNotifyPowerState));
        EXPECT_FALSE(fake.hasAckCmd(gxfp5130::kCmdSleepCleanup));
        EXPECT_TRUE(session.mode() == gxfp5130::SessionMode::Closed);
    }
}

} // namespace

int main() {
    std::string tmpPath;
    testPskParsingAndFile(tmpPath);
    testMilanlHelpers();
    testSessionFullFlow(tmpPath);
    testHandshakeTimeoutAndMilanlChip();
    testPumpAndShutdownWithoutCleanup();
    if (!tmpPath.empty())
        unlink(tmpPath.c_str());
    if (gFailures != 0) {
        fprintf(stderr, "gxfp5130 session tests: %d failure(s)\n", gFailures);
        return 1;
    }
    printf("gxfp5130 session tests: all passed\n");
    return 0;
}
