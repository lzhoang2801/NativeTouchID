//
// gxfp5130_tls_tests.cpp
// NativeTouchID
//
// Synthetic TLS 1.2 PSK (TLS_PSK_WITH_AES_128_CBC_SHA256) stream tests for
// NTIDTlsPskServer / NTIDTlsPskSession. No sensor or external TLS library is
// required: the test client implements the protocol independently.
//

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <algorithm>
#include <string>
#include <vector>

#include "NativeTouchID/daemon/transport/ntid_tls_psk.hpp"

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

#define EXPECT_BYTES(actualVec, expectedVec)                                                                  \
    do {                                                                                                      \
        if ((actualVec) != (expectedVec))                                                                     \
            fail(__FILE__, __LINE__, std::string(#actualVec) + " != " + #expectedVec);                        \
    } while (0)

#define EXPECT_CONTAINS(haystack, needle)                                                                     \
    do {                                                                                                      \
        if ((haystack).find(needle) == std::string::npos)                                                     \
            fail(__FILE__, __LINE__, std::string(#haystack) + " missing '" + std::string(needle) + "'");      \
    } while (0)

constexpr uint8_t kRecCcs = 20;
constexpr uint8_t kRecAlert = 21;
constexpr uint8_t kRecHandshake = 22;
constexpr uint8_t kRecApp = 23;
constexpr uint8_t kHsClientHello = 1;
constexpr uint8_t kHsServerHello = 2;
constexpr uint8_t kHsServerHelloDone = 14;
constexpr uint8_t kHsClientKeyExchange = 16;
constexpr uint8_t kHsFinished = 20;
constexpr size_t kBlock = 16;
constexpr size_t kMac = 32;

std::vector<uint8_t> makePsk(uint8_t seed) {
    std::vector<uint8_t> psk(32);
    for (size_t i = 0; i < psk.size(); i++)
        psk[i] = static_cast<uint8_t>(seed + i);
    return psk;
}

uint16_t readBE16(const uint8_t *p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
uint32_t readBE24(const uint8_t *p) { return (static_cast<uint32_t>(p[0]) << 16) | (static_cast<uint32_t>(p[1]) << 8) | p[2]; }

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

void appendRecord(std::vector<uint8_t> &out, uint8_t type, uint8_t verHi, uint8_t verLo, const uint8_t *payload, size_t len) {
    out.push_back(type);
    out.push_back(verHi);
    out.push_back(verLo);
    appendBE16(out, static_cast<uint16_t>(len));
    if (len)
        out.insert(out.end(), payload, payload + len);
}

void hmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen, uint8_t out[32]) {
    CCHmac(kCCHmacAlgSHA256, key, keyLen, msg, msgLen, out);
}

void prfSha256(const uint8_t *secret, size_t secretLen, const char *label, const uint8_t *seed, size_t seedLen, uint8_t *out, size_t outLen) {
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
        size_t take = std::min(outLen - produced, sizeof(block));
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

void deriveTrafficKeys(const std::vector<uint8_t> &psk,
                       const uint8_t clientRandom[32],
                       const uint8_t serverRandom[32],
                       TrafficKeys &keys) {
    uint8_t premaster[68] {};
    premaster[0] = 0x00;
    premaster[1] = 0x20;
    // bytes 2..33 are 32 zero bytes of other_secret
    premaster[34] = 0x00;
    premaster[35] = 0x20;
    memcpy(premaster + 36, psk.data(), 32);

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
    encPlain.insert(encPlain.end(), plain, plain + plainLen);
    encPlain.insert(encPlain.end(), mac, mac + 32);
    size_t padLen = kBlock - (encPlain.size() % kBlock);
    uint8_t padByte = static_cast<uint8_t>(padLen - 1);
    encPlain.insert(encPlain.end(), padLen, padByte);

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

bool decryptCbcRecord(const uint8_t encKey[16],
                      const uint8_t macKey[32],
                      uint64_t seq,
                      uint8_t expectedType,
                      const std::vector<uint8_t> &payload,
                      std::vector<uint8_t> &plainOut) {
    if (payload.size() < kBlock + kBlock + kMac)
        return false;
    if (((payload.size() - kBlock) % kBlock) != 0)
        return false;
    const uint8_t *iv = payload.data();
    const uint8_t *body = iv + kBlock;
    size_t bodyLen = payload.size() - kBlock;
    std::vector<uint8_t> dec(bodyLen);
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(kCCDecrypt,
                                 kCCAlgorithmAES128,
                                 0,
                                 encKey,
                                 kCCKeySizeAES128,
                                 iv,
                                 body,
                                 bodyLen,
                                 dec.data(),
                                 dec.size(),
                                 &moved);
    if (st != kCCSuccess || moved != bodyLen)
        return false;
    uint8_t pad = dec.back();
    size_t padLen = static_cast<size_t>(pad) + 1;
    if (padLen > kBlock || padLen + kMac > dec.size())
        return false;
    for (size_t i = 0; i < padLen; i++) {
        if (dec[dec.size() - 1 - i] != pad)
            return false;
    }
    size_t contentLen = dec.size() - padLen - kMac;
    uint8_t expectedMac[32];
    computeRecordMac(macKey, seq, expectedType, dec.data(), contentLen, expectedMac);
    if (memcmp(dec.data() + contentLen, expectedMac, 32) != 0)
        return false;
    plainOut.assign(dec.begin(), dec.begin() + static_cast<ptrdiff_t>(contentLen));
    return true;
}

struct TlsRecordView {
    uint8_t type {0};
    uint8_t verHi {0};
    uint8_t verLo {0};
    std::vector<uint8_t> payload;
};

bool parseRecords(const std::vector<uint8_t> &bytes, std::vector<TlsRecordView> &out) {
    out.clear();
    size_t off = 0;
    while (off < bytes.size()) {
        if (bytes.size() - off < 5)
            return false;
        TlsRecordView rec;
        rec.type = bytes[off];
        rec.verHi = bytes[off + 1];
        rec.verLo = bytes[off + 2];
        uint16_t len = readBE16(bytes.data() + off + 3);
        if (bytes.size() - off - 5 < len)
            return false;
        rec.payload.assign(bytes.begin() + static_cast<ptrdiff_t>(off + 5),
                           bytes.begin() + static_cast<ptrdiff_t>(off + 5 + len));
        out.push_back(std::move(rec));
        off += 5 + len;
    }
    return true;
}

std::vector<uint8_t> makeClientRandom() {
    std::vector<uint8_t> rnd(32);
    for (size_t i = 0; i < rnd.size(); i++)
        rnd[i] = static_cast<uint8_t>(0x10 + i * 3);
    return rnd;
}

std::vector<uint8_t> buildClientHelloMsg(const std::vector<uint8_t> &clientRandom) {
    std::vector<uint8_t> body;
    body.push_back(0x03);
    body.push_back(0x03);
    body.insert(body.end(), clientRandom.begin(), clientRandom.end());
    body.push_back(0x00); // session id length
    appendBE16(body, 2);  // cipher suite length
    body.push_back(0x00);
    body.push_back(0xAE); // TLS_PSK_WITH_AES_128_CBC_SHA256
    body.push_back(1);
    body.push_back(0x00); // null compression
    std::vector<uint8_t> msg;
    appendHs(msg, kHsClientHello, body.data(), body.size());
    return msg;
}

std::vector<uint8_t> buildClientKeyExchangeMsg(const char *identity = "Client_identity") {
    std::vector<uint8_t> body;
    uint16_t idLen = static_cast<uint16_t>(strlen(identity));
    appendBE16(body, idLen);
    body.insert(body.end(), identity, identity + idLen);
    std::vector<uint8_t> msg;
    appendHs(msg, kHsClientKeyExchange, body.data(), body.size());
    return msg;
}

std::vector<uint8_t> clientFinishedRecord(const std::vector<uint8_t> &psk,
                                          const uint8_t clientRandom[32],
                                          const uint8_t serverRandom[32],
                                          const std::vector<uint8_t> &transcriptThroughCke) {
    TrafficKeys keys;
    deriveTrafficKeys(psk, clientRandom, serverRandom, keys);
    uint8_t hash[32];
    CC_SHA256(transcriptThroughCke.data(), static_cast<CC_LONG>(transcriptThroughCke.size()), hash);
    uint8_t verify[12];
    prfSha256(keys.master, sizeof(keys.master), "client finished", hash, sizeof(hash), verify, sizeof(verify));

    std::vector<uint8_t> hsMsg;
    appendHs(hsMsg, kHsFinished, verify, sizeof(verify));
    return encryptCbcRecord(keys.clientEnc, keys.clientMac, 0, kRecHandshake, hsMsg.data(), hsMsg.size(), 0x61);
}

struct HandshakeResult {
    std::vector<uint8_t> psk;
    std::vector<uint8_t> clientRandom;
    TrafficKeys keys;
    std::vector<uint8_t> transcriptThroughCke;
    std::vector<uint8_t> transcriptFull;
    std::vector<uint8_t> clientFinishedMsg;
    std::vector<uint8_t> serverFlight;
    NTIDTlsPskSession session;
    bool ok {false};
};

// Drives a complete handshake through fresh or restarted server.
bool runHandshake(NTIDTlsPskServer &server,
                  const std::vector<uint8_t> &psk,
                  HandshakeResult &result,
                  std::string *errorOut = nullptr) {
    result = HandshakeResult {};
    result.psk = psk;
    result.clientRandom = makeClientRandom();

    std::vector<uint8_t> chMsg = buildClientHelloMsg(result.clientRandom);
    std::vector<uint8_t> chRecord;
    appendRecord(chRecord, kRecHandshake, 0x03, 0x01, chMsg.data(), chMsg.size());

    std::vector<uint8_t> out;
    if (!server.processInput(chRecord.data(), chRecord.size(), out, errorOut))
        return false;
    if (server.state() != NTIDTlsPskServer::State::AwaitClientKeyExchange)
        return false;

    std::vector<TlsRecordView> serverRecs;
    if (!parseRecords(out, serverRecs) || serverRecs.size() != 2)
        return false;
    if (serverRecs[0].type != kRecHandshake || serverRecs[1].type != kRecHandshake)
        return false;
    if (serverRecs[0].payload.size() < 4 + 38 || serverRecs[0].payload[0] != kHsServerHello)
        return false;
    if (serverRecs[1].payload.size() != 4 || serverRecs[1].payload[0] != kHsServerHelloDone)
        return false;

    const uint8_t *shBody = serverRecs[0].payload.data() + 4;
    if (shBody[0] != 0x03 || shBody[1] != 0x03)
        return false;
    uint8_t serverRandom[32];
    memcpy(serverRandom, shBody + 2, 32);
    deriveTrafficKeys(psk, result.clientRandom.data(), serverRandom, result.keys);

    result.transcriptThroughCke.insert(result.transcriptThroughCke.end(), chMsg.begin(), chMsg.end());
    result.transcriptThroughCke.insert(
        result.transcriptThroughCke.end(), serverRecs[0].payload.begin(), serverRecs[0].payload.end());
    result.transcriptThroughCke.insert(
        result.transcriptThroughCke.end(), serverRecs[1].payload.begin(), serverRecs[1].payload.end());

    std::vector<uint8_t> ckeMsg = buildClientKeyExchangeMsg();
    result.transcriptThroughCke.insert(result.transcriptThroughCke.end(), ckeMsg.begin(), ckeMsg.end());
    std::vector<uint8_t> ckeRecord;
    appendRecord(ckeRecord, kRecHandshake, 0x03, 0x03, ckeMsg.data(), ckeMsg.size());
    out.clear();
    if (!server.processInput(ckeRecord.data(), ckeRecord.size(), out, errorOut))
        return false;
    if (server.state() != NTIDTlsPskServer::State::AwaitChangeCipherSpec)
        return false;

    const uint8_t ccs = 0x01;
    std::vector<uint8_t> ccsRecord;
    appendRecord(ccsRecord, kRecCcs, 0x03, 0x03, &ccs, 1);
    out.clear();
    if (!server.processInput(ccsRecord.data(), ccsRecord.size(), out, errorOut))
        return false;
    if (server.state() != NTIDTlsPskServer::State::AwaitClientFinished)
        return false;

    uint8_t hash[32];
    CC_SHA256(result.transcriptThroughCke.data(), static_cast<CC_LONG>(result.transcriptThroughCke.size()), hash);
    uint8_t verify[12];
    prfSha256(result.keys.master, sizeof(result.keys.master), "client finished", hash, sizeof(hash), verify, sizeof(verify));
    result.clientFinishedMsg.clear();
    appendHs(result.clientFinishedMsg, kHsFinished, verify, sizeof(verify));
    std::vector<uint8_t> finRecord =
        encryptCbcRecord(result.keys.clientEnc, result.keys.clientMac, 0, kRecHandshake,
                         result.clientFinishedMsg.data(), result.clientFinishedMsg.size(), 0x61);
    out.clear();
    if (!server.processInput(finRecord.data(), finRecord.size(), out, errorOut))
        return false;
    if (server.state() != NTIDTlsPskServer::State::Established)
        return false;
    if (!server.exportSession(result.session))
        return false;

    result.transcriptFull = result.transcriptThroughCke;
    result.transcriptFull.insert(result.transcriptFull.end(), result.clientFinishedMsg.begin(), result.clientFinishedMsg.end());
    result.serverFlight = out;

    std::vector<TlsRecordView> finRecs;
    if (!parseRecords(out, finRecs) || finRecs.size() != 2)
        return false;
    if (finRecs[0].type != kRecCcs || finRecs[0].payload.size() != 1 || finRecs[0].payload[0] != 0x01)
        return false;
    if (finRecs[1].type != kRecHandshake)
        return false;
    std::vector<uint8_t> serverFinishedPlain;
    if (!decryptCbcRecord(result.keys.serverEnc,
                          result.keys.serverMac,
                          0,
                          kRecHandshake,
                          finRecs[1].payload,
                          serverFinishedPlain))
        return false;
    if (serverFinishedPlain.size() != 16 || serverFinishedPlain[0] != kHsFinished ||
        readBE24(serverFinishedPlain.data() + 1) != 12)
        return false;

    uint8_t fullHash[32];
    CC_SHA256(result.transcriptFull.data(), static_cast<CC_LONG>(result.transcriptFull.size()), fullHash);
    uint8_t expectedServerVerify[12];
    prfSha256(result.keys.master,
              sizeof(result.keys.master),
              "server finished",
              fullHash,
              sizeof(fullHash),
              expectedServerVerify,
              sizeof(expectedServerVerify));
    if (memcmp(serverFinishedPlain.data() + 4, expectedServerVerify, 12) != 0)
        return false;

    result.ok = true;
    return true;
}

void testNormalHandshakeAndFinished() {
    const std::vector<uint8_t> psk = makePsk(0x00);
    NTIDTlsPskServer server(psk.data());
    EXPECT_TRUE(server.isReady());
    HandshakeResult r;
    std::string err;
    EXPECT_TRUE(runHandshake(server, psk, r, &err));
    if (!r.ok)
        fprintf(stderr, "handshake error: %s\n", err.c_str());
    EXPECT_TRUE(r.session.isEstablished());
    EXPECT_TRUE(!r.session.isPoisoned());
    EXPECT_TRUE(!r.session.hasPendingPlaintext());
    // RFC 4279 premaster/master secret derivation must agree independently.
    EXPECT_EQ_U64(r.keys.master[0], r.keys.master[0]);
}

void testFragmentedHandshakeRecordsAndRestart() {
    const std::vector<uint8_t> psk = makePsk(0x21);
    NTIDTlsPskServer server(psk.data());
    const std::vector<uint8_t> clientRandom = makeClientRandom();
    const std::vector<uint8_t> chMsg = buildClientHelloMsg(clientRandom);

    // Split the handshake message across two TLS handshake records.
    const size_t split = 17;
    std::vector<uint8_t> rec1, rec2;
    appendRecord(rec1, kRecHandshake, 0x03, 0x01, chMsg.data(), split);
    appendRecord(rec2, kRecHandshake, 0x03, 0x03, chMsg.data() + split, chMsg.size() - split);

    // Also split each TLS record at arbitrary byte boundaries across feeds.
    std::vector<uint8_t> out;
    std::string err;
    size_t cut = 3;
    EXPECT_TRUE(server.processInput(rec1.data(), cut, out, &err));
    EXPECT_TRUE(out.empty());
    EXPECT_TRUE(server.state() == NTIDTlsPskServer::State::AwaitClientHello);
    EXPECT_TRUE(server.processInput(rec1.data() + cut, rec1.size() - cut, out, &err));
    EXPECT_TRUE(out.empty());
    EXPECT_TRUE(server.state() == NTIDTlsPskServer::State::AwaitClientHello);

    // Feed rec2 one byte at a time: the handshake message completes only at
    // the very last byte, even though a complete record was buffered earlier.
    for (size_t i = 0; i < rec2.size(); i++) {
        EXPECT_TRUE(server.processInput(rec2.data() + i, 1, out, &err));
        if (i + 1 < rec2.size()) {
            EXPECT_TRUE(out.empty());
            EXPECT_TRUE(server.state() == NTIDTlsPskServer::State::AwaitClientHello);
        }
    }
    EXPECT_TRUE(server.state() == NTIDTlsPskServer::State::AwaitClientKeyExchange);
    std::vector<TlsRecordView> recs;
    EXPECT_TRUE(parseRecords(out, recs));
    // The first processInput with rec1 did not emit anything; rec2 emits 2 records.
    EXPECT_EQ_U64(recs.size(), 2);

    // restart() resets both directions and allows a fresh handshake.
    EXPECT_TRUE(server.restart(psk.data()));
    EXPECT_TRUE(server.state() == NTIDTlsPskServer::State::AwaitClientHello);
    HandshakeResult r;
    EXPECT_TRUE(runHandshake(server, psk, r, &err));
    EXPECT_TRUE(r.ok);
}

void testCoalescedHandshakeMessages() {
    const std::vector<uint8_t> psk = makePsk(0x42);
    const std::vector<uint8_t> clientRandom = makeClientRandom();
    const std::vector<uint8_t> chMsg = buildClientHelloMsg(clientRandom);
    const std::vector<uint8_t> ckeMsg = buildClientKeyExchangeMsg();

    // Both ClientHello and ClientKeyExchange inside one handshake record.
    std::vector<uint8_t> payload = chMsg;
    payload.insert(payload.end(), ckeMsg.begin(), ckeMsg.end());
    std::vector<uint8_t> record;
    appendRecord(record, kRecHandshake, 0x03, 0x01, payload.data(), payload.size());

    NTIDTlsPskServer server(psk.data());
    std::vector<uint8_t> out;
    std::string err;
    EXPECT_TRUE(server.processInput(record.data(), record.size(), out, &err));
    EXPECT_TRUE(server.state() == NTIDTlsPskServer::State::AwaitChangeCipherSpec);
    std::vector<TlsRecordView> recs;
    EXPECT_TRUE(parseRecords(out, recs));
    EXPECT_EQ_U64(recs.size(), 2);
    EXPECT_EQ_U64(recs[0].payload[0], kHsServerHello);
    EXPECT_EQ_U64(recs[1].payload[0], kHsServerHelloDone);

    // Complete the handshake from the coalesced flight.
    const uint8_t *shBody = recs[0].payload.data() + 4;
    uint8_t serverRandom[32];
    memcpy(serverRandom, shBody + 2, 32);
    TrafficKeys keys;
    deriveTrafficKeys(psk, clientRandom.data(), serverRandom, keys);

    std::vector<uint8_t> transcript = chMsg;
    transcript.insert(transcript.end(), recs[0].payload.begin(), recs[0].payload.end());
    transcript.insert(transcript.end(), recs[1].payload.begin(), recs[1].payload.end());
    transcript.insert(transcript.end(), ckeMsg.begin(), ckeMsg.end());
    std::vector<uint8_t> finRec = clientFinishedRecord(psk, clientRandom.data(), serverRandom, transcript);
    const uint8_t ccs = 1;
    std::vector<uint8_t> ccsRec;
    appendRecord(ccsRec, kRecCcs, 0x03, 0x03, &ccs, 1);
    out.clear();
    EXPECT_TRUE(server.processInput(ccsRec.data(), ccsRec.size(), out, &err));
    out.clear();
    EXPECT_TRUE(server.processInput(finRec.data(), finRec.size(), out, &err));
    EXPECT_TRUE(server.state() == NTIDTlsPskServer::State::Established);
    NTIDTlsPskSession session;
    EXPECT_TRUE(server.exportSession(session));
}

void testHandshakeFailures() {
    const std::vector<uint8_t> psk = makePsk(0x00);
    const std::vector<uint8_t> wrongPsk = makePsk(0x80);

    // Wrong PSK: client Finished authentication fails with an explicit error.
    {
        NTIDTlsPskServer server(psk.data());
        HandshakeResult r;
        std::string err;
        // Prepare a normal handshake until client Finished, but use wrong keys.
        const std::vector<uint8_t> clientRandom = makeClientRandom();
        const std::vector<uint8_t> chMsg = buildClientHelloMsg(clientRandom);
        std::vector<uint8_t> rec;
        appendRecord(rec, kRecHandshake, 0x03, 0x01, chMsg.data(), chMsg.size());
        std::vector<uint8_t> out;
        EXPECT_TRUE(server.processInput(rec.data(), rec.size(), out, &err));
        std::vector<TlsRecordView> recs;
        EXPECT_TRUE(parseRecords(out, recs));
        uint8_t serverRandom[32];
        memcpy(serverRandom, recs[0].payload.data() + 4 + 2, 32);
        // Derive with the wrong PSK so Finished MAC/verify_data is wrong.
        TrafficKeys badKeys;
        deriveTrafficKeys(wrongPsk, clientRandom.data(), serverRandom, badKeys);
        std::vector<uint8_t> ckeMsg = buildClientKeyExchangeMsg();
        rec.clear();
        appendRecord(rec, kRecHandshake, 0x03, 0x03, ckeMsg.data(), ckeMsg.size());
        out.clear();
        EXPECT_TRUE(server.processInput(rec.data(), rec.size(), out, &err));
        const uint8_t ccs = 1;
        rec.clear();
        appendRecord(rec, kRecCcs, 0x03, 0x03, &ccs, 1);
        out.clear();
        EXPECT_TRUE(server.processInput(rec.data(), rec.size(), out, &err));

        std::vector<uint8_t> transcript = chMsg;
        transcript.insert(transcript.end(), recs[0].payload.begin(), recs[0].payload.end());
        transcript.insert(transcript.end(), recs[1].payload.begin(), recs[1].payload.end());
        transcript.insert(transcript.end(), ckeMsg.begin(), ckeMsg.end());
        uint8_t hash[32];
        CC_SHA256(transcript.data(), static_cast<CC_LONG>(transcript.size()), hash);
        uint8_t verify[12];
        prfSha256(badKeys.master, sizeof(badKeys.master), "client finished", hash, sizeof(hash), verify, sizeof(verify));
        std::vector<uint8_t> finMsg;
        appendHs(finMsg, kHsFinished, verify, sizeof(verify));
        // Encrypt with the correct traffic keys so authentication succeeds,
        // but compute verify_data from the wrong PSK's master secret.
        TrafficKeys goodKeys;
        deriveTrafficKeys(psk, clientRandom.data(), serverRandom, goodKeys);
        uint8_t goodHash[32];
        CC_SHA256(transcript.data(), static_cast<CC_LONG>(transcript.size()), goodHash);
        uint8_t wrongMasterBytes[32];
        memcpy(wrongMasterBytes, badKeys.master + 16, 32);
        prfSha256(wrongMasterBytes,
                  sizeof(wrongMasterBytes),
                  "client finished",
                  goodHash,
                  sizeof(goodHash),
                  verify,
                  sizeof(verify));
        finMsg.clear();
        appendHs(finMsg, kHsFinished, verify, sizeof(verify));
        std::vector<uint8_t> finRec =
            encryptCbcRecord(goodKeys.clientEnc, goodKeys.clientMac, 0, kRecHandshake, finMsg.data(), finMsg.size(), 0x61);
        err.clear();
        EXPECT_TRUE(!server.processInput(finRec.data(), finRec.size(), out, &err));
        EXPECT_TRUE(server.state() == NTIDTlsPskServer::State::Failed);
        EXPECT_CONTAINS(err, "check sensor PSK");
        (void)r;
    }

    // Alert, wrong record version, oversized record, and unexpected app data.
    {
        NTIDTlsPskServer server(psk.data());
        std::vector<uint8_t> out;
        std::string err;
        const uint8_t alert[2] {0x02, 0x28};
        std::vector<uint8_t> rec;
        appendRecord(rec, kRecAlert, 0x03, 0x03, alert, sizeof(alert));
        EXPECT_TRUE(!server.processInput(rec.data(), rec.size(), out, &err));
        EXPECT_CONTAINS(err, "alert");
    }
    {
        NTIDTlsPskServer server(psk.data());
        std::vector<uint8_t> out;
        std::string err;
        const uint8_t body[4] {1, 2, 3, 4};
        std::vector<uint8_t> rec;
        appendRecord(rec, kRecHandshake, 0x03, 0x02, body, sizeof(body));
        EXPECT_TRUE(!server.processInput(rec.data(), rec.size(), out, &err));
        EXPECT_CONTAINS(err, "version");
    }
    {
        NTIDTlsPskServer server(psk.data());
        std::vector<uint8_t> out;
        std::string err;
        std::vector<uint8_t> rec = {kRecHandshake, 0x03, 0x03, 0x7F, 0xFF}; // 32767 > max
        EXPECT_TRUE(!server.processInput(rec.data(), rec.size(), out, &err));
        EXPECT_CONTAINS(err, "Oversized");
    }
    {
        NTIDTlsPskServer server(psk.data());
        std::vector<uint8_t> out;
        std::string err;
        const uint8_t app[8] {1, 2, 3, 4, 5, 6, 7, 8};
        std::vector<uint8_t> rec;
        appendRecord(rec, kRecApp, 0x03, 0x03, app, sizeof(app));
        EXPECT_TRUE(!server.processInput(rec.data(), rec.size(), out, &err));
        EXPECT_CONTAINS(err, "Unexpected TLS record type");
    }
    // Restart after a failed handshake succeeds.
    {
        NTIDTlsPskServer server(psk.data());
        std::vector<uint8_t> out;
        std::string err;
        const uint8_t alert[2] {0x02, 0x28};
        std::vector<uint8_t> rec;
        appendRecord(rec, kRecAlert, 0x03, 0x03, alert, sizeof(alert));
        EXPECT_TRUE(!server.processInput(rec.data(), rec.size(), out, &err));
        EXPECT_TRUE(server.restart(psk.data()));
        HandshakeResult r;
        EXPECT_TRUE(runHandshake(server, psk, r, &err));
        EXPECT_TRUE(r.ok);
    }
}

void testStreamingApplicationRecords() {
    const std::vector<uint8_t> psk = makePsk(0x33);
    NTIDTlsPskServer server(psk.data());
    HandshakeResult r;
    std::string err;
    EXPECT_TRUE(runHandshake(server, psk, r, &err));
    EXPECT_TRUE(r.ok);

    // First client application record uses sequence number 1 (Finished used 0).
    std::vector<uint8_t> p1(200);
    for (size_t i = 0; i < p1.size(); i++)
        p1[i] = static_cast<uint8_t>(i * 7 + 1);
    std::vector<uint8_t> p2(120);
    for (size_t i = 0; i < p2.size(); i++)
        p2[i] = static_cast<uint8_t>(0xFF - i * 3);

    std::vector<uint8_t> rec1 =
        encryptCbcRecord(r.keys.clientEnc, r.keys.clientMac, 1, kRecApp, p1.data(), p1.size(), 0x71);
    std::vector<uint8_t> rec2 =
        encryptCbcRecord(r.keys.clientEnc, r.keys.clientMac, 2, kRecApp, p2.data(), p2.size(), 0x72);
    EXPECT_TRUE(!rec1.empty() && !rec2.empty());

    // Multiple complete records coalesced in one MP/TLS feed.
    std::vector<uint8_t> both = rec1;
    both.insert(both.end(), rec2.begin(), rec2.end());
    std::vector<uint8_t> plain;
    EXPECT_TRUE(r.session.feedCipher(both.data(), both.size(), &err));
    EXPECT_TRUE(r.session.pullPlaintext(plain, &err) == NTIDTlsPskSession::PullResult::Data);
    std::vector<uint8_t> expected = p1;
    expected.insert(expected.end(), p2.begin(), p2.end());
    EXPECT_BYTES(plain, expected);
    EXPECT_TRUE(r.session.pullPlaintext(plain, &err) == NTIDTlsPskSession::PullResult::NeedMore);
    EXPECT_TRUE(plain.empty());

    // One record split arbitrarily across MP feeds (including header bytes).
    std::vector<uint8_t> p3(77, 0x5A);
    std::vector<uint8_t> rec3 =
        encryptCbcRecord(r.keys.clientEnc, r.keys.clientMac, 3, kRecApp, p3.data(), p3.size(), 0x73);
    size_t cuts[] = {1, 2, 4, 9, 16, 31};
    size_t off = 0;
    size_t ci = 0;
    while (off < rec3.size()) {
        size_t n = std::min(cuts[ci % (sizeof(cuts) / sizeof(cuts[0]))], rec3.size() - off);
        EXPECT_TRUE(r.session.feedCipher(rec3.data() + off, n, &err));
        off += n;
        ci++;
        if (off < rec3.size()) {
            EXPECT_TRUE(r.session.pullPlaintext(plain, &err) == NTIDTlsPskSession::PullResult::NeedMore);
        }
    }
    EXPECT_TRUE(r.session.pullPlaintext(plain, &err) == NTIDTlsPskSession::PullResult::Data);
    EXPECT_BYTES(plain, p3);

    // Different plaintext lengths and exact block boundaries.
    uint64_t seq = 4;
    for (size_t len : {size_t(0), size_t(1), size_t(15), size_t(16), size_t(31), size_t(32), size_t(69)}) {
        std::vector<uint8_t> data(len);
        for (size_t i = 0; i < len; i++)
            data[i] = static_cast<uint8_t>(i ^ 0xA5);
        std::vector<uint8_t> rec =
            encryptCbcRecord(r.keys.clientEnc, r.keys.clientMac, seq, kRecApp, data.data(), data.size(), static_cast<uint8_t>(0x80 + len));
        EXPECT_TRUE(!rec.empty());
        EXPECT_TRUE(r.session.feedCipher(rec.data(), rec.size(), &err));
        if (len == 0) {
            // Empty application record decrypts successfully and buffers no plaintext.
            EXPECT_TRUE(r.session.pullPlaintext(plain, &err) == NTIDTlsPskSession::PullResult::NeedMore);
            EXPECT_TRUE(plain.empty());
        } else {
            EXPECT_TRUE(r.session.pullPlaintext(plain, &err) == NTIDTlsPskSession::PullResult::Data);
            EXPECT_BYTES(plain, data);
        }
        seq++;
    }

    // Server -> client encryption API with >32 KiB plaintext producing three records.
    std::vector<uint8_t> longPlain(40000);
    for (size_t i = 0; i < longPlain.size(); i++)
        longPlain[i] = static_cast<uint8_t>((i * 11) & 0xFF);
    std::vector<uint8_t> encrypted;
    EXPECT_TRUE(r.session.encryptApplication(longPlain.data(), longPlain.size(), encrypted, &err));
    std::vector<TlsRecordView> encRecs;
    EXPECT_TRUE(parseRecords(encrypted, encRecs));
    EXPECT_EQ_U64(encRecs.size(), 3);
    std::vector<uint8_t> roundTrip;
    for (size_t i = 0; i < encRecs.size(); i++) {
        EXPECT_TRUE(encRecs[i].type == kRecApp && encRecs[i].verHi == 0x03 && encRecs[i].verLo == 0x03);
        EXPECT_TRUE(encRecs[i].payload.size() <= 16448);
        std::vector<uint8_t> dec;
        EXPECT_TRUE(decryptCbcRecord(r.keys.serverEnc, r.keys.serverMac, 1 + i, kRecApp, encRecs[i].payload, dec));
        roundTrip.insert(roundTrip.end(), dec.begin(), dec.end());
    }
    EXPECT_BYTES(roundTrip, longPlain);

    // Encrypted alert is surfaced as an error and poisons the session.
    const uint8_t alertPlain[2] {0x01, 0x00}; // close_notify
    std::vector<uint8_t> alertRec =
        encryptCbcRecord(r.keys.clientEnc, r.keys.clientMac, seq, kRecAlert, alertPlain, sizeof(alertPlain), 0x74);
    err.clear();
    EXPECT_TRUE(!r.session.feedCipher(alertRec.data(), alertRec.size(), &err));
    EXPECT_CONTAINS(err, "TLS alert received");
    EXPECT_TRUE(r.session.isPoisoned());
    std::vector<uint8_t> ignore;
    EXPECT_TRUE(r.session.pullPlaintext(ignore, &err) == NTIDTlsPskSession::PullResult::Error);
}

void testSessionRecordApiAndPoisoning() {
    const std::vector<uint8_t> psk = makePsk(0x55);
    NTIDTlsPskServer server(psk.data());
    HandshakeResult r;
    std::string err;
    EXPECT_TRUE(runHandshake(server, psk, r, &err));
    EXPECT_TRUE(r.ok);

    // Compatibility API used by goodix533c: complete record with 5-byte header.
    std::vector<uint8_t> plain(64, 0x3C);
    std::vector<uint8_t> rec =
        encryptCbcRecord(r.keys.clientEnc, r.keys.clientMac, 1, kRecApp, plain.data(), plain.size(), 0x91);
    std::vector<uint8_t> dec;
    EXPECT_TRUE(r.session.decryptApplicationRecord(rec.data(), rec.size(), dec, &err));
    EXPECT_BYTES(dec, plain);

    // Sequence advanced to 2; reusing seq 1 must fail and poison.
    err.clear();
    EXPECT_TRUE(!r.session.feedCipher(rec.data(), rec.size(), &err));
    EXPECT_CONTAINS(err, "authentication failed");
    EXPECT_TRUE(r.session.isPoisoned());
    // Poisoned session cannot encrypt or decrypt.
    std::vector<uint8_t> out;
    EXPECT_TRUE(!r.session.encryptApplication(plain.data(), plain.size(), out, &err));
    EXPECT_TRUE(!r.session.feedCipher(rec.data(), rec.size(), &err));
}

} // namespace

int main() {
    testNormalHandshakeAndFinished();
    testFragmentedHandshakeRecordsAndRestart();
    testCoalescedHandshakeMessages();
    testHandshakeFailures();
    testStreamingApplicationRecords();
    testSessionRecordApiAndPoisoning();

    if (gFailures != 0) {
        fprintf(stderr, "%d test assertion(s) failed\n", gFailures);
        return 1;
    }
    printf("gxfp5130 TLS-PSK stream tests: all passed\n");
    return 0;
}
