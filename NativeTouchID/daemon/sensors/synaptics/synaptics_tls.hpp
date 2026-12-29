#ifndef SYNAPTICS_TLS_HPP
#define SYNAPTICS_TLS_HPP

#include <Security/Security.h>
#include <cstdint>
#include <string>
#include <vector>

namespace synaptics {

struct ServerECDH {
	std::vector<uint8_t> x963; // 65 bytes: 0x04 || X_BE || Y_BE
};

struct HostKey {
	SecKeyRef secKey {nullptr};
	std::vector<uint8_t> tlsCert;

	HostKey() = default;
	~HostKey() {
		if (secKey) {
			CFRelease(secKey);
			secKey = nullptr;
		}
	}
	HostKey(const HostKey&) = delete;
	HostKey& operator=(const HostKey&) = delete;
	HostKey(HostKey&& other) noexcept
		: secKey(other.secKey), tlsCert(std::move(other.tlsCert)) {
		other.secKey = nullptr;
	}
	HostKey& operator=(HostKey&& other) noexcept {
		if (this != &other) {
			if (secKey) CFRelease(secKey);
			secKey = other.secKey;
			tlsCert = std::move(other.tlsCert);
			other.secKey = nullptr;
		}
		return *this;
	}
};

struct EphemeralKey {
	SecKeyRef privateKey {nullptr};
	std::vector<uint8_t> x963; // 65 bytes: 0x04 || X_BE || Y_BE

	EphemeralKey() = default;
	~EphemeralKey() {
		if (privateKey) {
			CFRelease(privateKey);
			privateKey = nullptr;
		}
	}
	EphemeralKey(const EphemeralKey&) = delete;
	EphemeralKey& operator=(const EphemeralKey&) = delete;
	EphemeralKey(EphemeralKey&& other) noexcept
		: privateKey(other.privateKey), x963(std::move(other.x963)) {
		other.privateKey = nullptr;
	}
	EphemeralKey& operator=(EphemeralKey&& other) noexcept {
		if (this != &other) {
			if (privateKey) CFRelease(privateKey);
			privateKey = other.privateKey;
			x963 = std::move(other.x963);
			other.privateKey = nullptr;
		}
		return *this;
	}
};

class TLSCrypto {
public:
	static std::vector<uint8_t> sha256(const std::vector<uint8_t>& data);
	static std::vector<uint8_t> hmacSHA256(const std::vector<uint8_t>& key,
										   const std::vector<uint8_t>& data);
	static std::vector<uint8_t> prf(const std::vector<uint8_t>& secret,
									const std::vector<uint8_t>& seed,
									size_t length);

	static std::vector<uint8_t> recordPad(const std::vector<uint8_t>& b);
	static bool recordUnpad(const std::vector<uint8_t>& b, std::vector<uint8_t>& out);
	static bool pkcs7Unpad(const std::vector<uint8_t>& b, std::vector<uint8_t>& out);

	static bool aesEncrypt(const std::vector<uint8_t>& key,
						   const std::vector<uint8_t>& iv,
						   const std::vector<uint8_t>& plaintext,
						   std::vector<uint8_t>& out,
						   std::string* err = nullptr);

	static bool aesDecrypt(const std::vector<uint8_t>& key,
						   const std::vector<uint8_t>& iv,
						   const std::vector<uint8_t>& ciphertext,
						   std::vector<uint8_t>& out,
						   std::string* err = nullptr);

	static std::vector<uint8_t> hwKey(const std::string& productName,
									  const std::string& serialNumber);
	static std::vector<uint8_t> pskEncryptionKey(const std::string& productName,
												 const std::string& serialNumber);
	static std::vector<uint8_t> pskValidationKey(const std::vector<uint8_t>& encryptionKey);

	static bool generateEphemeral(EphemeralKey& out, std::string* err = nullptr);
	static bool ecdh(const EphemeralKey& ourKey,
					 const std::vector<uint8_t>& theirX963,
					 std::vector<uint8_t>& sharedSecretOut,
					 std::string* err = nullptr);

	static std::vector<uint8_t> leToBe32(const std::vector<uint8_t>& b);
	static std::vector<uint8_t> x963(const std::vector<uint8_t>& x,
									 const std::vector<uint8_t>& y);

	static SecKeyRef importPrivateKey(const std::vector<uint8_t>& x,
									  const std::vector<uint8_t>& y,
									  const std::vector<uint8_t>& d,
									  std::string* err = nullptr);
	static SecKeyRef importPublicKey(const std::vector<uint8_t>& x,
									 const std::vector<uint8_t>& y,
									 std::string* err = nullptr);

	static bool signDigestSHA256(SecKeyRef key,
								 const std::vector<uint8_t>& digest,
								 std::vector<uint8_t>& sigOut,
								 std::string* err = nullptr);
	static bool verifyMessageSHA256(SecKeyRef key,
									const std::vector<uint8_t>& message,
									const std::vector<uint8_t>& signature,
									std::string* err = nullptr);
};

class TLSSession {
public:
	struct HandledResponse {
		std::vector<uint8_t> appData;
		bool sawServerFinished {false};
	};

	bool secureTX() const { return secureTX_; }
	bool secureRX() const { return secureRX_; }
	bool handshakeComplete() const { return handshakeComplete_; }

	std::vector<uint8_t> beginExchange1();
	bool makeKeys(const ServerECDH& serverECDH, std::string* err = nullptr);
	bool exchange2(const HostKey& hostKey,
				   std::vector<uint8_t>& payloadOut,
				   std::string* err = nullptr);

	bool handleResponse(const std::vector<uint8_t>& rsp,
						HandledResponse& out,
						std::string* err = nullptr);
	bool wrapCommand(const std::vector<uint8_t>& payload,
					 std::vector<uint8_t>& out,
					 std::string* err = nullptr);

private:
	std::vector<uint8_t> transcript_;
	std::vector<uint8_t> clientRandom_;
	std::vector<uint8_t> serverRandom_;
	std::vector<uint8_t> serverSessionID_;

	std::vector<uint8_t> masterSecret_;
	std::vector<uint8_t> signKey_;
	std::vector<uint8_t> validationKey_;
	std::vector<uint8_t> encryptionKey_;
	std::vector<uint8_t> decryptionKey_;

	bool secureTX_ {false};
	bool secureRX_ {false};
	bool handshakeComplete_ {false};
	EphemeralKey ephemeral_;

	std::vector<uint8_t> handshakeHash() const { return TLSCrypto::sha256(transcript_); }
	std::vector<uint8_t> withNegHdr(uint8_t type, const std::vector<uint8_t>& body);

	std::vector<uint8_t> sign(uint8_t type, const std::vector<uint8_t>& b) const;
	bool validate(uint8_t type, const std::vector<uint8_t>& b,
				  std::vector<uint8_t>& out, std::string* err) const;
	bool encrypt(const std::vector<uint8_t>& b,
				 std::vector<uint8_t>& out, std::string* err) const;
	bool decrypt(const std::vector<uint8_t>& c,
				 std::vector<uint8_t>& out, std::string* err) const;

	bool makeHandshake(const std::vector<uint8_t>& body,
					   std::vector<uint8_t>& out, std::string* err) const;
	bool makeAppData(const std::vector<uint8_t>& payload,
					 std::vector<uint8_t>& out, std::string* err) const;

	std::vector<uint8_t> makeCerts(const std::vector<uint8_t>& tlsCert);
	bool makeClientKex(std::vector<uint8_t>& out, std::string* err);
	bool makeCertVerify(SecKeyRef hostKey, std::vector<uint8_t>& out, std::string* err);
	std::vector<uint8_t> makeFinish();

	bool handleHandshakeRecord(const std::vector<uint8_t>& record,
							   HandledResponse& h, std::string* err);
	bool handleServerHello(const std::vector<uint8_t>& p, std::string* err);
	bool handleCertReq(const std::vector<uint8_t>& p, std::string* err);
	bool handleServerFinished(const std::vector<uint8_t>& b,
							  HandledResponse& h, std::string* err);
};

} // namespace synaptics

#endif
