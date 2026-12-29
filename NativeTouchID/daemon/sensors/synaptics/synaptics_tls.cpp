#include "synaptics_tls.hpp"
#include <CommonCrypto/CommonCrypto.h>
#include <algorithm>
#include <cstdlib>
#include <cstring>

namespace synaptics {

namespace {

const uint8_t kPasswordHardcoded[32] = {
	0x71, 0x7c, 0xd7, 0x2d, 0x09, 0x62, 0xbc, 0x4a, 0x28, 0x46, 0x13, 0x8d, 0xbb, 0x2c, 0x24, 0x19,
	0x25, 0x12, 0xa7, 0x64, 0x07, 0x06, 0x5f, 0x38, 0x38, 0x46, 0x13, 0x9d, 0x4b, 0xec, 0x20, 0x33
};

const uint8_t kGwkSignHardcoded[32] = {
	0x3a, 0x4c, 0x76, 0xb7, 0x6a, 0x97, 0x98, 0x1d, 0x12, 0x74, 0x24, 0x7e, 0x16, 0x66, 0x10, 0xe7,
	0x7f, 0x4d, 0x9c, 0x9d, 0x07, 0xd3, 0xc7, 0x28, 0xe5, 0x32, 0x91, 0x6b, 0xdd, 0x28, 0xb4, 0x54
};

const uint8_t kUsbPrefix[4] = {0x44, 0x00, 0x00, 0x00};
const uint8_t kChangeCipherSpec[6] = {0x14, 0x03, 0x03, 0x00, 0x01, 0x01};

void appendBE16(std::vector<uint8_t>& dst, uint16_t v) {
	dst.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
	dst.push_back(static_cast<uint8_t>(v & 0xff));
}

void appendBE24(std::vector<uint8_t>& dst, uint32_t v) {
	dst.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
	dst.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
	dst.push_back(static_cast<uint8_t>(v & 0xff));
}

std::string cfErrorString(CFErrorRef err) {
	if (!err) return "unknown CFError";
	CFStringRef desc = CFErrorCopyDescription(err);
	if (!desc) return "CFError (no description)";
	char buf[512];
	std::string res = CFStringGetCString(desc, buf, sizeof(buf), kCFStringEncodingUTF8) ? buf : "CFError";
	CFRelease(desc);
	return res;
}

std::vector<uint8_t> buildClientHelloBody(const std::vector<uint8_t>& clientRandom) {
	std::vector<uint8_t> h = {0x03, 0x03};
	h.insert(h.end(), clientRandom.begin(), clientRandom.end());
	h.insert(h.end(), {0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
	h.insert(h.end(), {0x00, 0x06, 0xc0, 0x05, 0x00, 0x3d, 0x00, 0x8d});
	h.push_back(0x00);
	std::vector<uint8_t> exts = {
		0x00, 0x04, 0x00, 0x02, 0x00, 0x17,
		0x00, 0x0b, 0x00, 0x02, 0x01, 0x00
	};
	appendBE16(h, static_cast<uint16_t>(exts.size() - 2));
	h.insert(h.end(), exts.begin(), exts.end());
	return h;
}

} // namespace

std::vector<uint8_t> TLSCrypto::sha256(const std::vector<uint8_t>& data) {
	std::vector<uint8_t> out(CC_SHA256_DIGEST_LENGTH);
	CC_SHA256(data.data(), static_cast<CC_LONG>(data.size()), out.data());
	return out;
}

std::vector<uint8_t> TLSCrypto::hmacSHA256(const std::vector<uint8_t>& key,
										   const std::vector<uint8_t>& data) {
	std::vector<uint8_t> out(CC_SHA256_DIGEST_LENGTH);
	CCHmac(kCCHmacAlgSHA256, key.data(), key.size(), data.data(), data.size(), out.data());
	return out;
}

std::vector<uint8_t> TLSCrypto::prf(const std::vector<uint8_t>& secret,
									const std::vector<uint8_t>& seed,
									size_t length) {
	std::vector<uint8_t> out;
	out.reserve(length + 32);
	std::vector<uint8_t> a = hmacSHA256(secret, seed);
	while (out.size() < length) {
		std::vector<uint8_t> a_seed = a;
		a_seed.insert(a_seed.end(), seed.begin(), seed.end());
		auto block = hmacSHA256(secret, a_seed);
		out.insert(out.end(), block.begin(), block.end());
		a = hmacSHA256(secret, a);
	}
	out.resize(length);
	return out;
}

std::vector<uint8_t> TLSCrypto::recordPad(const std::vector<uint8_t>& b) {
	size_t l = 16 - (b.size() % 16);
	std::vector<uint8_t> out = b;
	out.insert(out.end(), l, static_cast<uint8_t>(l - 1));
	return out;
}

bool TLSCrypto::recordUnpad(const std::vector<uint8_t>& b, std::vector<uint8_t>& out) {
	if (b.empty()) return false;
	uint8_t last = b.back();
	size_t strip = static_cast<size_t>(last) + 1;
	if (strip > b.size()) return false;
	size_t n = b.size() - strip;
	for (size_t i = n; i < b.size(); ++i) {
		if (b[i] != last) return false;
	}
	out.assign(b.begin(), b.begin() + n);
	return true;
}

bool TLSCrypto::pkcs7Unpad(const std::vector<uint8_t>& b, std::vector<uint8_t>& out) {
	if (b.empty()) return false;
	uint8_t last = b.back();
	if (last < 1 || static_cast<size_t>(last) > b.size()) return false;
	size_t n = b.size() - static_cast<size_t>(last);
	for (size_t i = n; i < b.size(); ++i) {
		if (b[i] != last) return false;
	}
	out.assign(b.begin(), b.begin() + n);
	return true;
}
bool TLSCrypto::aesEncrypt(const std::vector<uint8_t>& key,
						   const std::vector<uint8_t>& iv,
						   const std::vector<uint8_t>& plaintext,
						   std::vector<uint8_t>& out,
						   std::string* err) {
	if (key.size() != kCCKeySizeAES256 || iv.size() != kCCBlockSizeAES128) {
		if (err) *err = "AES key/iv size invalid";
		return false;
	}
	out.resize(plaintext.size() + kCCBlockSizeAES128);
	size_t moved = 0;
	CCCryptorStatus st = CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0,
								 key.data(), kCCKeySizeAES256,
								 iv.data(),
								 plaintext.data(), plaintext.size(),
								 out.data(), out.size(), &moved);
	if (st != kCCSuccess) {
		if (err) *err = "CCCrypt encrypt failed: " + std::to_string(st);
		return false;
	}
	out.resize(moved);
	return true;
}

bool TLSCrypto::aesDecrypt(const std::vector<uint8_t>& key,
						   const std::vector<uint8_t>& iv,
						   const std::vector<uint8_t>& ciphertext,
						   std::vector<uint8_t>& out,
						   std::string* err) {
	if (key.size() != kCCKeySizeAES256 || iv.size() != kCCBlockSizeAES128) {
		if (err) *err = "AES key/iv size invalid";
		return false;
	}
	out.resize(ciphertext.size() + kCCBlockSizeAES128);
	size_t moved = 0;
	CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES, 0,
								 key.data(), kCCKeySizeAES256,
								 iv.data(),
								 ciphertext.data(), ciphertext.size(),
								 out.data(), out.size(), &moved);
	if (st != kCCSuccess) {
		if (err) *err = "CCCrypt decrypt failed: " + std::to_string(st);
		return false;
	}
	out.resize(moved);
	return true;
}

std::vector<uint8_t> TLSCrypto::hwKey(const std::string& productName,
									  const std::string& serialNumber) {
	std::vector<uint8_t> out(productName.begin(), productName.end());
	out.push_back(0);
	out.insert(out.end(), serialNumber.begin(), serialNumber.end());
	out.push_back(0);
	return out;
}

std::vector<uint8_t> TLSCrypto::pskEncryptionKey(const std::string& productName,
												 const std::string& serialNumber) {
	std::vector<uint8_t> secret(kPasswordHardcoded, kPasswordHardcoded + 32);
	std::vector<uint8_t> seed = {'G', 'W', 'K'};
	auto hk = hwKey(productName, serialNumber);
	seed.insert(seed.end(), hk.begin(), hk.end());
	return prf(secret, seed, 0x20);
}

std::vector<uint8_t> TLSCrypto::pskValidationKey(const std::vector<uint8_t>& encryptionKey) {
	std::vector<uint8_t> seed = {'G', 'W', 'K', '_', 'S', 'I', 'G', 'N'};
	seed.insert(seed.end(), kGwkSignHardcoded, kGwkSignHardcoded + 32);
	return prf(encryptionKey, seed, 0x20);
}

bool TLSCrypto::generateEphemeral(EphemeralKey& out, std::string* err) {
	const void* keys[] = {kSecAttrKeyType, kSecAttrKeySizeInBits};
	int keySize = 256;
	CFNumberRef sizeNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &keySize);
	const void* values[] = {kSecAttrKeyTypeECSECPrimeRandom, sizeNum};
	CFDictionaryRef attrs = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 2,
											   &kCFTypeDictionaryKeyCallBacks,
											   &kCFTypeDictionaryValueCallBacks);
	CFRelease(sizeNum);

	CFErrorRef cfErr = nullptr;
	SecKeyRef priv = SecKeyCreateRandomKey(attrs, &cfErr);
	CFRelease(attrs);

	if (!priv) {
		if (err) *err = "SecKeyCreateRandomKey failed: " + cfErrorString(cfErr);
		if (cfErr) CFRelease(cfErr);
		return false;
	}

	SecKeyRef pub = SecKeyCopyPublicKey(priv);
	if (!pub) {
		CFRelease(priv);
		if (err) *err = "SecKeyCopyPublicKey failed";
		return false;
	}

	CFDataRef pubData = SecKeyCopyExternalRepresentation(pub, &cfErr);
	CFRelease(pub);
	if (!pubData) {
		CFRelease(priv);
		if (err) *err = "SecKeyCopyExternalRepresentation failed: " + cfErrorString(cfErr);
		if (cfErr) CFRelease(cfErr);
		return false;
	}

	const uint8_t* ptr = CFDataGetBytePtr(pubData);
	CFIndex len = CFDataGetLength(pubData);
	if (len != 65 || ptr[0] != 0x04) {
		CFRelease(pubData);
		CFRelease(priv);
		if (err) *err = "Unexpected ephemeral public key format";
		return false;
	}

	if (out.privateKey) CFRelease(out.privateKey);
	out.privateKey = priv;
	out.x963.assign(ptr, ptr + len);
	CFRelease(pubData);
	return true;
}

bool TLSCrypto::ecdh(const EphemeralKey& ourKey,
					 const std::vector<uint8_t>& theirX963,
					 std::vector<uint8_t>& sharedSecretOut,
					 std::string* err) {
	if (!ourKey.privateKey || theirX963.size() != 65 || theirX963[0] != 0x04) {
		if (err) *err = "Invalid ECDH key parameters";
		return false;
	}

	std::vector<uint8_t> x(theirX963.begin() + 1, theirX963.begin() + 33);
	std::vector<uint8_t> y(theirX963.begin() + 33, theirX963.begin() + 65);
	SecKeyRef theirPub = importPublicKey(x, y, err);
	if (!theirPub) return false;

	CFErrorRef cfErr = nullptr;
	CFDataRef ss = SecKeyCopyKeyExchangeResult(ourKey.privateKey,
											   kSecKeyAlgorithmECDHKeyExchangeStandard,
											   theirPub, nullptr, &cfErr);
	CFRelease(theirPub);

	if (!ss) {
		if (err) *err = "ECDH failed: " + cfErrorString(cfErr);
		if (cfErr) CFRelease(cfErr);
		return false;
	}

	const uint8_t* ptr = CFDataGetBytePtr(ss);
	sharedSecretOut.assign(ptr, ptr + CFDataGetLength(ss));
	CFRelease(ss);
	return true;
}

std::vector<uint8_t> TLSCrypto::leToBe32(const std::vector<uint8_t>& b) {
	std::vector<uint8_t> out = b;
	std::reverse(out.begin(), out.end());
	return out;
}

std::vector<uint8_t> TLSCrypto::x963(const std::vector<uint8_t>& x,
									 const std::vector<uint8_t>& y) {
	std::vector<uint8_t> out = {0x04};
	out.insert(out.end(), x.begin(), x.end());
	out.insert(out.end(), y.begin(), y.end());
	return out;
}

SecKeyRef TLSCrypto::importPrivateKey(const std::vector<uint8_t>& x,
									  const std::vector<uint8_t>& y,
									  const std::vector<uint8_t>& d,
									  std::string* err) {
	auto blob = x963(x, y);
	blob.insert(blob.end(), d.begin(), d.end());

	CFDataRef data = CFDataCreate(kCFAllocatorDefault, blob.data(),
								  static_cast<CFIndex>(blob.size()));
	int keySize = 256;
	CFNumberRef sizeNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &keySize);
	const void* keys[] = {kSecAttrKeyType, kSecAttrKeyClass, kSecAttrKeySizeInBits};
	const void* values[] = {kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPrivate, sizeNum};
	CFDictionaryRef attrs = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 3,
											   &kCFTypeDictionaryKeyCallBacks,
											   &kCFTypeDictionaryValueCallBacks);
	CFRelease(sizeNum);

	CFErrorRef cfErr = nullptr;
	SecKeyRef key = SecKeyCreateWithData(data, attrs, &cfErr);
	CFRelease(attrs);
	CFRelease(data);

	if (!key) {
		if (err) *err = "importPrivateKey failed: " + cfErrorString(cfErr);
		if (cfErr) CFRelease(cfErr);
	}
	return key;
}

SecKeyRef TLSCrypto::importPublicKey(const std::vector<uint8_t>& x,
									 const std::vector<uint8_t>& y,
									 std::string* err) {
	auto blob = x963(x, y);
	CFDataRef data = CFDataCreate(kCFAllocatorDefault, blob.data(),
								  static_cast<CFIndex>(blob.size()));
	int keySize = 256;
	CFNumberRef sizeNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &keySize);
	const void* keys[] = {kSecAttrKeyType, kSecAttrKeyClass, kSecAttrKeySizeInBits};
	const void* values[] = {kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPublic, sizeNum};
	CFDictionaryRef attrs = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 3,
											   &kCFTypeDictionaryKeyCallBacks,
											   &kCFTypeDictionaryValueCallBacks);
	CFRelease(sizeNum);

	CFErrorRef cfErr = nullptr;
	SecKeyRef key = SecKeyCreateWithData(data, attrs, &cfErr);
	CFRelease(attrs);
	CFRelease(data);

	if (!key) {
		if (err) *err = "importPublicKey failed: " + cfErrorString(cfErr);
		if (cfErr) CFRelease(cfErr);
	}
	return key;
}

bool TLSCrypto::signDigestSHA256(SecKeyRef key,
								 const std::vector<uint8_t>& digest,
								 std::vector<uint8_t>& sigOut,
								 std::string* err) {
	if (!key || digest.size() != 32) {
		if (err) *err = "Invalid key or digest size for ECDSA sign";
		return false;
	}
	CFDataRef digestData = CFDataCreate(kCFAllocatorDefault, digest.data(), 32);
	CFErrorRef cfErr = nullptr;
	CFDataRef sig = SecKeyCreateSignature(key, kSecKeyAlgorithmECDSASignatureDigestX962SHA256,
										  digestData, &cfErr);
	CFRelease(digestData);

	if (!sig) {
		if (err) *err = "SecKeyCreateSignature failed: " + cfErrorString(cfErr);
		if (cfErr) CFRelease(cfErr);
		return false;
	}
	const uint8_t* ptr = CFDataGetBytePtr(sig);
	sigOut.assign(ptr, ptr + CFDataGetLength(sig));
	CFRelease(sig);
	return true;
}

bool TLSCrypto::verifyMessageSHA256(SecKeyRef key,
									const std::vector<uint8_t>& message,
									const std::vector<uint8_t>& signature,
									std::string* err) {
	if (!key) return false;
	CFDataRef msgData = CFDataCreate(kCFAllocatorDefault, message.data(),
									 static_cast<CFIndex>(message.size()));
	CFDataRef sigData = CFDataCreate(kCFAllocatorDefault, signature.data(),
									 static_cast<CFIndex>(signature.size()));
	CFErrorRef cfErr = nullptr;
	Boolean ok = SecKeyVerifySignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
									   msgData, sigData, &cfErr);
	CFRelease(msgData);
	CFRelease(sigData);
	if (!ok) {
		if (err) *err = "SecKeyVerifySignature failed: " + cfErrorString(cfErr);
		if (cfErr) CFRelease(cfErr);
	}
	return ok;
}

// MARK: - TLSSession

std::vector<uint8_t> TLSSession::withNegHdr(uint8_t type, const std::vector<uint8_t>& body) {
	std::vector<uint8_t> b = {type};
	appendBE24(b, static_cast<uint32_t>(body.size()));
	b.insert(b.end(), body.begin(), body.end());
	transcript_.insert(transcript_.end(), b.begin(), b.end());
	return b;
}

std::vector<uint8_t> TLSSession::sign(uint8_t type, const std::vector<uint8_t>& b) const {
	std::vector<uint8_t> hdr = {type, 3, 3};
	appendBE16(hdr, static_cast<uint16_t>(b.size()));
	hdr.insert(hdr.end(), b.begin(), b.end());

	auto mac = TLSCrypto::hmacSHA256(signKey_, hdr);
	std::vector<uint8_t> out = b;
	out.insert(out.end(), mac.begin(), mac.end());
	return out;
}

bool TLSSession::validate(uint8_t type, const std::vector<uint8_t>& b,
						  std::vector<uint8_t>& out, std::string* err) const {
	if (b.size() < 0x20) {
		if (err) *err = "MAC check failed: record shorter than 32 bytes";
		return false;
	}
	size_t bodyLen = b.size() - 0x20;
	std::vector<uint8_t> body(b.begin(), b.begin() + bodyLen);
	std::vector<uint8_t> mac(b.begin() + bodyLen, b.end());

	std::vector<uint8_t> hdr = {type, 3, 3};
	appendBE16(hdr, static_cast<uint16_t>(bodyLen));
	hdr.insert(hdr.end(), body.begin(), body.end());

	auto expect = TLSCrypto::hmacSHA256(validationKey_, hdr);
	if (expect != mac) {
		if (err) *err = "Record MAC mismatch";
		return false;
	}
	out = std::move(body);
	return true;
}

bool TLSSession::encrypt(const std::vector<uint8_t>& b,
						 std::vector<uint8_t>& out, std::string* err) const {
	std::vector<uint8_t> iv(16);
	arc4random_buf(iv.data(), 16);
	std::vector<uint8_t> ct;
	if (!TLSCrypto::aesEncrypt(encryptionKey_, iv, TLSCrypto::recordPad(b), ct, err)) {
		return false;
	}
	out = std::move(iv);
	out.insert(out.end(), ct.begin(), ct.end());
	return true;
}

bool TLSSession::decrypt(const std::vector<uint8_t>& c,
						 std::vector<uint8_t>& out, std::string* err) const {
	if (c.size() < 32 || (c.size() - 16) % 16 != 0) {
		if (err) *err = "Ciphertext size invalid";
		return false;
	}
	std::vector<uint8_t> iv(c.begin(), c.begin() + 16);
	std::vector<uint8_t> ct(c.begin() + 16, c.end());
	std::vector<uint8_t> pt;
	if (!TLSCrypto::aesDecrypt(decryptionKey_, iv, ct, pt, err)) {
		return false;
	}
	if (!TLSCrypto::recordUnpad(pt, out)) {
		if (err) *err = "Record unpad failed";
		return false;
	}
	return true;
}

bool TLSSession::makeHandshake(const std::vector<uint8_t>& body,
							   std::vector<uint8_t>& out, std::string* err) const {
	std::vector<uint8_t> b = body;
	if (secureTX_) {
		if (!encrypt(sign(0x16, b), b, err)) return false;
	}
	out = {0x16, 0x03, 0x03};
	appendBE16(out, static_cast<uint16_t>(b.size()));
	out.insert(out.end(), b.begin(), b.end());
	return true;
}

bool TLSSession::makeAppData(const std::vector<uint8_t>& payload,
							 std::vector<uint8_t>& out, std::string* err) const {
	if (!secureTX_) {
		if (err) *err = "Not ready for app data";
		return false;
	}
	std::vector<uint8_t> b;
	if (!encrypt(sign(0x17, payload), b, err)) return false;
	out = {0x17, 0x03, 0x03};
	appendBE16(out, static_cast<uint16_t>(b.size()));
	out.insert(out.end(), b.begin(), b.end());
	return true;
}

std::vector<uint8_t> TLSSession::beginExchange1() {
	clientRandom_.resize(32);
	arc4random_buf(clientRandom_.data(), 32);
	transcript_.clear();
	secureTX_ = false;
	secureRX_ = false;
	handshakeComplete_ = false;

	auto hello = withNegHdr(0x01, buildClientHelloBody(clientRandom_));
	std::vector<uint8_t> out(kUsbPrefix, kUsbPrefix + 4);
	out.push_back(0x16);
	out.push_back(0x03);
	out.push_back(0x03);
	appendBE16(out, static_cast<uint16_t>(hello.size()));
	out.insert(out.end(), hello.begin(), hello.end());
	return out;
}

std::vector<uint8_t> TLSSession::makeCerts(const std::vector<uint8_t>& tlsCert) {
	uint16_t certLen = static_cast<uint16_t>(tlsCert.size());
	std::vector<uint8_t> cert;
	cert.push_back(0x00);
	appendBE16(cert, certLen);
	cert.push_back(0x00);
	appendBE16(cert, certLen);
	cert.push_back(0xac);
	cert.push_back(0x16);
	cert.insert(cert.end(), tlsCert.begin(), tlsCert.end());
	return withNegHdr(0x0b, cert);
}

bool TLSSession::makeClientKex(std::vector<uint8_t>& out, std::string* err) {
	if (ephemeral_.x963.size() != 65 || ephemeral_.x963[0] != 0x04) {
		if (err) *err = "No valid ephemeral key";
		return false;
	}
	out = withNegHdr(0x10, ephemeral_.x963);
	return true;
}

bool TLSSession::makeCertVerify(SecKeyRef hostKey, std::vector<uint8_t>& out, std::string* err) {
	auto digest = handshakeHash();
	std::vector<uint8_t> sig;
	if (!TLSCrypto::signDigestSHA256(hostKey, digest, sig, err)) return false;
	out = withNegHdr(0x0f, sig);
	return true;
}

std::vector<uint8_t> TLSSession::makeFinish() {
	secureTX_ = true;
	std::vector<uint8_t> seed = {'c','l','i','e','n','t',' ','f','i','n','i','s','h','e','d'};
	auto h = handshakeHash();
	seed.insert(seed.end(), h.begin(), h.end());
	auto verifyData = TLSCrypto::prf(masterSecret_, seed, 0x0c);

	std::vector<uint8_t> out = {0x14};
	appendBE24(out, static_cast<uint32_t>(verifyData.size()));
	out.insert(out.end(), verifyData.begin(), verifyData.end());
	return out;
}

bool TLSSession::makeKeys(const ServerECDH& serverECDH, std::string* err) {
	if (!TLSCrypto::generateEphemeral(ephemeral_, err)) return false;
	std::vector<uint8_t> pms;
	if (!TLSCrypto::ecdh(ephemeral_, serverECDH.x963, pms, err)) return false;

	std::vector<uint8_t> seed = clientRandom_;
	seed.insert(seed.end(), serverRandom_.begin(), serverRandom_.end());

	std::vector<uint8_t> msSeed = {'m','a','s','t','e','r',' ','s','e','c','r','e','t'};
	msSeed.insert(msSeed.end(), seed.begin(), seed.end());
	masterSecret_ = TLSCrypto::prf(pms, msSeed, 0x30);

	std::vector<uint8_t> kbSeed = {'k','e','y',' ','e','x','p','a','n','s','i','o','n'};
	kbSeed.insert(kbSeed.end(), seed.begin(), seed.end());
	auto kb = TLSCrypto::prf(masterSecret_, kbSeed, 0x120);
	if (kb.size() != 0x120) {
		if (err) *err = "Key block length mismatch";
		return false;
	}

	signKey_.assign(kb.begin() + 0x00, kb.begin() + 0x20);
	validationKey_.assign(kb.begin() + 0x20, kb.begin() + 0x40);
	encryptionKey_.assign(kb.begin() + 0x40, kb.begin() + 0x60);
	decryptionKey_.assign(kb.begin() + 0x60, kb.begin() + 0x80);
	return true;
}

bool TLSSession::exchange2(const HostKey& hostKey, std::vector<uint8_t>& payloadOut, std::string* err) {
	auto certs = makeCerts(hostKey.tlsCert);
	std::vector<uint8_t> kex, certVerify;
	if (!makeClientKex(kex, err)) return false;
	if (!makeCertVerify(hostKey.secKey, certVerify, err)) return false;

	std::vector<uint8_t> hsPlain = certs;
	hsPlain.insert(hsPlain.end(), kex.begin(), kex.end());
	hsPlain.insert(hsPlain.end(), certVerify.begin(), certVerify.end());

	std::vector<uint8_t> hs, fin;
	if (!makeHandshake(hsPlain, hs, err)) return false;
	if (!makeHandshake(makeFinish(), fin, err)) return false;

	payloadOut.assign(kUsbPrefix, kUsbPrefix + 4);
	payloadOut.insert(payloadOut.end(), hs.begin(), hs.end());
	payloadOut.insert(payloadOut.end(), kChangeCipherSpec, kChangeCipherSpec + 6);
	payloadOut.insert(payloadOut.end(), fin.begin(), fin.end());
	return true;
}

bool TLSSession::handleResponse(const std::vector<uint8_t>& rsp,
								HandledResponse& out, std::string* err) {
	size_t offset = 0;
	while (offset < rsp.size()) {
		if (rsp.size() - offset < 5) break;
		uint8_t t = rsp[offset];
		uint8_t mj = rsp[offset + 1];
		uint8_t mn = rsp[offset + 2];
		uint16_t sz = (static_cast<uint16_t>(rsp[offset + 3]) << 8) | rsp[offset + 4];
		if (mj != 3 || mn != 3) {
			if (err) *err = "Unexpected TLS version";
			return false;
		}
		if (rsp.size() - (offset + 5) < sz) {
			if (err) *err = "Truncated TLS record";
			return false;
		}
		std::vector<uint8_t> body(rsp.begin() + offset + 5, rsp.begin() + offset + 5 + sz);
		offset += 5 + sz;

		if (t == 0x16) {
			if (!handleHandshakeRecord(body, out, err)) return false;
		} else if (t == 0x14) {
			if (body.size() != 1 || body[0] != 0x01) {
				if (err) *err = "Invalid ChangeCipherSpec";
				return false;
			}
			secureRX_ = true;
		} else if (t == 0x17) {
			std::vector<uint8_t> dec, plain;
			if (!decrypt(body, dec, err)) return false;
			if (!validate(0x17, dec, plain, err)) return false;
			out.appData.insert(out.appData.end(), plain.begin(), plain.end());
		} else {
			if (err) *err = "Unknown TLS record type";
			return false;
		}
	}
	return true;
}

bool TLSSession::handleHandshakeRecord(const std::vector<uint8_t>& record,
									   HandledResponse& h, std::string* err) {
	std::vector<uint8_t> body;
	if (secureRX_) {
		std::vector<uint8_t> dec;
		if (!decrypt(record, dec, err)) return false;
		if (!validate(0x16, dec, body, err)) return false;
	} else {
		body = record;
	}

	size_t offset = 0;
	while (offset < body.size()) {
		if (body.size() - offset < 4) break;
		uint8_t t = body[offset];
		uint32_t len = (static_cast<uint32_t>(body[offset + 1]) << 16) |
					   (static_cast<uint32_t>(body[offset + 2]) << 8) |
					   static_cast<uint32_t>(body[offset + 3]);
		if (body.size() - (offset + 4) < len) {
			if (err) *err = "Truncated handshake message";
			return false;
		}
		std::vector<uint8_t> m(body.begin() + offset + 4, body.begin() + offset + 4 + len);

		switch (t) {
			case 0x02: if (!handleServerHello(m, err)) return false; break;
			case 0x0d: if (!handleCertReq(m, err)) return false; break;
			case 0x0e:
				if (!m.empty()) {
					if (err) *err = "Non-empty ServerHelloDone";
					return false;
				}
				break;
			case 0x14: if (!handleServerFinished(m, h, err)) return false; break;
			default:
				if (err) *err = "Unknown handshake type";
				return false;
		}

		transcript_.insert(transcript_.end(), body.begin() + offset, body.begin() + offset + 4 + len);
		offset += 4 + len;
	}
	return true;
}

bool TLSSession::handleServerHello(const std::vector<uint8_t>& p, std::string* err) {
	if (p.size() < 35 || p[0] != 0x03 || p[1] != 0x03) {
		if (err) *err = "Invalid ServerHello header";
		return false;
	}
	serverRandom_.assign(p.begin() + 2, p.begin() + 34);
	uint8_t slen = p[34];
	if (p.size() != static_cast<size_t>(38 + slen)) {
		if (err) *err = "Invalid ServerHello length";
		return false;
	}
	serverSessionID_.assign(p.begin() + 35, p.begin() + 35 + slen);
	uint16_t suite = (static_cast<uint16_t>(p[35 + slen]) << 8) | p[36 + slen];
	if (suite != 0xc005) {
		if (err) *err = "Unsupported cipher suite";
		return false;
	}
	if (p[37 + slen] != 0) {
		if (err) *err = "Compression not supported";
		return false;
	}
	return true;
}

bool TLSSession::handleCertReq(const std::vector<uint8_t>& p, std::string* err) {
	if (p.size() < 4) return false;
	uint16_t algo = (static_cast<uint16_t>(p[0]) << 8) | p[1];
	uint16_t calen = (static_cast<uint16_t>(p[2]) << 8) | p[3];
	if (algo != 0x0140 || calen != 0) {
		if (err) *err = "Unsupported CertificateRequest";
		return false;
	}
	return true;
}

bool TLSSession::handleServerFinished(const std::vector<uint8_t>& b,
									  HandledResponse& h, std::string* err) {
	std::vector<uint8_t> seed = {'s','e','r','v','e','r',' ','f','i','n','i','s','h','e','d'};
	auto hash = handshakeHash();
	seed.insert(seed.end(), hash.begin(), hash.end());
	auto expect = TLSCrypto::prf(masterSecret_, seed, 0x0c);
	if (expect != b) {
		if (err) *err = "ServerFinished verify_data mismatch";
		return false;
	}
	h.sawServerFinished = true;
	handshakeComplete_ = true;
	return true;
}

bool TLSSession::wrapCommand(const std::vector<uint8_t>& payload,
							 std::vector<uint8_t>& out, std::string* err) {
	if (secureRX_ && secureTX_) {
		return makeAppData(payload, out, err);
	}
	out = payload;
	return true;
}

} // namespace synaptics
