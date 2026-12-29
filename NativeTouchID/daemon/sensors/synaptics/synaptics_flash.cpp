#include "synaptics_flash.hpp"
#include "synaptics_blobs.hpp"
#include <algorithm>

namespace synaptics {

namespace {

uint16_t readLE16(const std::vector<uint8_t>& b, size_t off) {
	return static_cast<uint16_t>(b[off]) | (static_cast<uint16_t>(b[off + 1]) << 8);
}

uint32_t readLE32(const std::vector<uint8_t>& b, size_t off) {
	return static_cast<uint32_t>(b[off]) |
		   (static_cast<uint32_t>(b[off + 1]) << 8) |
		   (static_cast<uint32_t>(b[off + 2]) << 16) |
		   (static_cast<uint32_t>(b[off + 3]) << 24);
}

void appendLE16(std::vector<uint8_t>& dst, uint16_t v) {
	dst.push_back(static_cast<uint8_t>(v & 0xff));
	dst.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
}

void appendLE32(std::vector<uint8_t>& dst, uint32_t v) {
	dst.push_back(static_cast<uint8_t>(v & 0xff));
	dst.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
	dst.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
	dst.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
}

const FlashBlock* findBlock(const std::vector<FlashBlock>& blocks, uint16_t id) {
	for (const auto& b : blocks) {
		if (b.id == id) return &b;
	}
	return nullptr;
}

} // namespace

std::vector<uint8_t> TLSFlash::readTLSFlashCommand() {
	std::vector<uint8_t> b = {0x40, kPartitionTLS, 0x01};
	appendLE16(b, 0);
	appendLE32(b, 0);
	appendLE32(b, kTLSFlashSize);
	return b;
}

bool TLSFlash::unwrapReadFlashResponse(const std::vector<uint8_t>& r,
									   uint16_t& statusOut,
									   std::vector<uint8_t>& dataOut,
									   std::string* err) {
	if (r.size() < 8) {
		if (err) *err = "read_flash response shorter than 8 bytes";
		return false;
	}
	statusOut = readLE16(r, 0);
	uint32_t actual = readLE32(r, 2);
	size_t avail = r.size() - 8;
	if (actual != avail) {
		if (err) *err = "read_flash length mismatch";
		return false;
	}
	dataOut.assign(r.begin() + 8, r.end());
	return true;
}

bool TLSFlash::parseChain(const std::vector<uint8_t>& data,
						  std::vector<FlashBlock>& blocksOut,
						  std::string* err) {
	blocksOut.clear();
	size_t p = 0;
	while (p < data.size()) {
		if (data.size() - p < 4) break;
		uint16_t id = readLE16(data, p);
		uint16_t sz = readLE16(data, p + 2);
		if (id == 0xffff) break;

		if (data.size() - p < static_cast<size_t>(36 + sz)) {
			if (err) *err = "Truncated flash block";
			return false;
		}
		std::vector<uint8_t> stored(data.begin() + p + 4, data.begin() + p + 36);
		std::vector<uint8_t> body(data.begin() + p + 36, data.begin() + p + 36 + sz);
		if (TLSCrypto::sha256(body) != stored) {
			if (err) *err = "Flash block SHA-256 mismatch";
			return false;
		}
		blocksOut.push_back({id, p, std::move(body)});
		p += 36 + sz;
	}

	if (!findBlock(blocksOut, 3) || !findBlock(blocksOut, 4) || !findBlock(blocksOut, 6)) {
		if (err) *err = "Missing required TLS flash block (3, 4, or 6)";
		return false;
	}
	return true;
}
bool TLSFlash::recoverMaterial(const std::vector<FlashBlock>& blocks,
							   const std::string& productName,
							   const std::string& serialNumber,
							   ServerECDH& serverECDHOut,
							   HostKey& hostKeyOut,
							   std::string* err) {
	const FlashBlock* blk3 = findBlock(blocks, 3);
	const FlashBlock* blk4 = findBlock(blocks, 4);
	const FlashBlock* blk6 = findBlock(blocks, 6);
	if (!blk3 || !blk4 || !blk6) {
		if (err) *err = "Missing flash blocks";
		return false;
	}

	// 1. Block 6: Server static ECDH public key + signature check
	if (blk6->body.size() <= 0x94) {
		if (err) *err = "Block 6 (ecdh_blob) too short";
		return false;
	}
	std::vector<uint8_t> signedKey(blk6->body.begin(), blk6->body.begin() + 0x90);
	std::vector<uint8_t> x6(signedKey.begin() + 0x08, signedKey.begin() + 0x28);
	std::vector<uint8_t> y6(signedKey.begin() + 0x4c, signedKey.begin() + 0x6c);
	auto x6BE = TLSCrypto::leToBe32(x6);
	auto y6BE = TLSCrypto::leToBe32(y6);

	uint32_t sigLen = readLE32(blk6->body, 0x90);
	if (blk6->body.size() < static_cast<size_t>(0x94 + sigLen)) {
		if (err) *err = "Block 6 signature truncated";
		return false;
	}
	std::vector<uint8_t> sig(blk6->body.begin() + 0x94, blk6->body.begin() + 0x94 + sigLen);
	for (size_t i = 0x94 + sigLen; i < blk6->body.size(); ++i) {
		if (blk6->body[i] != 0) {
			if (err) *err = "Block 6 trailing bytes not zero";
			return false;
		}
	}

	std::vector<uint8_t> fwX(blobs::kFwPubX, blobs::kFwPubX + 32);
	std::vector<uint8_t> fwY(blobs::kFwPubY, blobs::kFwPubY + 32);
	SecKeyRef fwPub = TLSCrypto::importPublicKey(fwX, fwY, err);
	if (!fwPub) return false;

	bool sigOK = TLSCrypto::verifyMessageSHA256(fwPub, signedKey, sig, err);
	CFRelease(fwPub);
	if (!sigOK) {
		if (err) *err = "Server static ECDH signature invalid";
		return false;
	}
	serverECDHOut.x963 = TLSCrypto::x963(x6BE, y6BE);

	// 2. Block 4: Host ECDSA private key (HMAC + AES-CBC + PKCS#7)
	if (blk4->body.size() <= 0x31 || blk4->body[0] != 0x02) {
		if (err) *err = "Block 4 (priv_blob) invalid header/length";
		return false;
	}
	size_t cLen = blk4->body.size() - 1 - 0x20;
	std::vector<uint8_t> c(blk4->body.begin() + 1, blk4->body.begin() + 1 + cLen);
	std::vector<uint8_t> hs(blk4->body.begin() + 1 + cLen, blk4->body.end());

	auto pskEnc = TLSCrypto::pskEncryptionKey(productName, serialNumber);
	auto pskVal = TLSCrypto::pskValidationKey(pskEnc);
	if (TLSCrypto::hmacSHA256(pskVal, c) != hs) {
		if (err) *err = "priv_blob HMAC mismatch (wrong pairing SMBIOS identity)";
		return false;
	}

	std::vector<uint8_t> iv(c.begin(), c.begin() + 0x10);
	std::vector<uint8_t> ct(c.begin() + 0x10, c.end());
	std::vector<uint8_t> dec, m;
	if (!TLSCrypto::aesDecrypt(pskEnc, iv, ct, dec, err)) return false;
	if (!TLSCrypto::pkcs7Unpad(dec, m) || m.size() < 0x60) {
		if (err) *err = "priv_blob PKCS#7 unpad failed or decrypted key too short";
		return false;
	}

	auto hx = TLSCrypto::leToBe32(std::vector<uint8_t>(m.begin() + 0x00, m.begin() + 0x20));
	auto hy = TLSCrypto::leToBe32(std::vector<uint8_t>(m.begin() + 0x20, m.begin() + 0x40));
	auto hd = TLSCrypto::leToBe32(std::vector<uint8_t>(m.begin() + 0x40, m.begin() + 0x60));

	SecKeyRef privKey = TLSCrypto::importPrivateKey(hx, hy, hd, err);
	if (!privKey) return false;

	if (hostKeyOut.secKey) CFRelease(hostKeyOut.secKey);
	hostKeyOut.secKey = privKey;
	hostKeyOut.tlsCert = blk3->body;
	return true;
}

} // namespace synaptics

