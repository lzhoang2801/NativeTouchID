//
// ntid_tls_psk.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_TLS_PSK_HPP
#define NTID_TLS_PSK_HPP

#include <CommonCrypto/CommonDigest.h>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

class NTIDTlsPskSession {
public:
    NTIDTlsPskSession() = default;
    ~NTIDTlsPskSession();

    NTIDTlsPskSession(const NTIDTlsPskSession &) = delete;
    NTIDTlsPskSession &operator=(const NTIDTlsPskSession &) = delete;
    NTIDTlsPskSession(NTIDTlsPskSession &&other) noexcept;
    NTIDTlsPskSession &operator=(NTIDTlsPskSession &&other) noexcept;

    enum class PullResult {
        Data,
        NeedMore,
        Error,
    };

    void initialize(const uint8_t clientEncKey[16], const uint8_t clientMacKey[32], uint64_t initialSeq);
    void initialize(const uint8_t clientEncKey[16],
                    const uint8_t clientMacKey[32],
                    uint64_t initialClientSeq,
                    const uint8_t serverEncKey[16],
                    const uint8_t serverMacKey[32],
                    uint64_t initialServerSeq);
    void reset();

    bool isEstablished() const { return established_ && !poisoned_; }
    bool isPoisoned() const { return poisoned_; }
    bool hasPendingPlaintext() const { return !plainBuf_.empty(); }

    bool decryptApplicationRecord(const uint8_t *recordBytes,
                                  size_t recordLen,
                                  std::vector<uint8_t> &plaintextOut,
                                  std::string *errorOut = nullptr);

    // Streaming path for MP type 0x0B payloads: ciphertext bytes may contain a
    // partial TLS record, one complete record, or several records back-to-back.
    bool feedCipher(const uint8_t *data,
                    size_t length,
                    std::string *errorOut = nullptr);
    PullResult pullPlaintext(std::vector<uint8_t> &plaintextOut,
                             std::string *errorOut = nullptr);

    // Encrypt application data from the host (TLS server) to the sensor
    // (TLS client), producing one or more complete TLS records with headers.
    bool encryptApplication(const uint8_t *plaintext,
                            size_t length,
                            std::vector<uint8_t> &recordsOut,
                            std::string *errorOut = nullptr);

private:
    bool processCipherBuffer(std::string *errorOut);

    uint8_t clientEncKey_[16] {};
    uint8_t clientMacKey_[32] {};
    uint8_t serverEncKey_[16] {};
    uint8_t serverMacKey_[32] {};
    uint64_t clientSeq_ {0};
    uint64_t serverSeq_ {0};
    bool serverKeysValid_ {false};
    bool established_ {false};
    bool poisoned_ {false};
    std::vector<uint8_t> cipherBuf_;
    std::vector<uint8_t> plainBuf_;
};

class NTIDTlsPskServer {
public:
    enum class State {
        AwaitClientHello,
        AwaitClientKeyExchange,
        AwaitChangeCipherSpec,
        AwaitClientFinished,
        Established,
        Failed
    };

    explicit NTIDTlsPskServer(const uint8_t psk[32]);
    ~NTIDTlsPskServer();

    NTIDTlsPskServer(const NTIDTlsPskServer &) = delete;
    NTIDTlsPskServer &operator=(const NTIDTlsPskServer &) = delete;

    bool isReady() const { return rngReady_; }
    State state() const { return state_; }

    // Restart the handshake with the same or a fresh PSK (e.g. after recovery).
    bool restart(const uint8_t psk[32]);

    bool processInput(const uint8_t *data,
                      size_t length,
                      std::vector<uint8_t> &outRecords,
                      std::string *errorOut = nullptr);

    bool exportSession(NTIDTlsPskSession &sessionOut);

private:
    bool handleClientHello(const uint8_t *payload, size_t len, std::vector<uint8_t> &outRecords, std::string *errorOut);
    bool handleClientKeyExchange(const uint8_t *payload, size_t len, std::string *errorOut);
    bool handleChangeCipherSpec(const uint8_t *payload, size_t len, std::string *errorOut);
    bool handleClientFinished(const uint8_t *payload,
                              size_t len,
                              std::vector<uint8_t> &outRecords,
                              std::string *errorOut);
    void deriveTrafficKeys();
    bool processHandshakeBuffer(std::vector<uint8_t> &outRecords, std::string *errorOut);
    bool dispatchHandshakeMessage(const uint8_t *message,
                                  size_t length,
                                  std::vector<uint8_t> &outRecords,
                                  std::string *errorOut);
    void clearHandshakeState();

    State state_ {State::AwaitClientHello};
    bool rngReady_ {false};
    uint8_t psk_[32] {};
    uint8_t clientRandom_[32] {};
    uint8_t serverRandom_[32] {};
    uint8_t masterSecret_[48] {};
    uint8_t clientMacKey_[32] {};
    uint8_t serverMacKey_[32] {};
    uint8_t clientEncKey_[16] {};
    uint8_t serverEncKey_[16] {};
    uint64_t clientSeq_ {0};
    uint64_t serverSeq_ {0};
    CC_SHA256_CTX transcript_ {};
    std::vector<uint8_t> rxBuf_;
    std::vector<uint8_t> hsBuf_;
};

#endif
