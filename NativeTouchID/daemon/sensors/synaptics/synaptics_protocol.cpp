#include "synaptics_protocol.hpp"
#include "synaptics_blobs.hpp"
#include "synaptics_tls.hpp"
#include <algorithm>
#include <cmath>
#include <cstring>

namespace synaptics {

namespace {

struct Chunk {
	uint16_t typ {0};
	std::vector<uint8_t> data;
};

struct DecodedInsn {
	int op {0};
	int sz {0};
	int op0 {0};
	int op1 {0};
};

struct LineUpdate {
	uint32_t mask {0};
	uint32_t flags {0};
	std::vector<uint8_t> data;
	uint8_t v0 {0};
	uint8_t v1 {0};
	uint16_t v2 {0};
};

uint16_t u16le(const std::vector<uint8_t>& b, size_t i) {
	return static_cast<uint16_t>(b[i]) | (static_cast<uint16_t>(b[i + 1]) << 8);
}

uint32_t u32le(const std::vector<uint8_t>& b, size_t i) {
	return static_cast<uint32_t>(b[i]) |
		   (static_cast<uint32_t>(b[i + 1]) << 8) |
		   (static_cast<uint32_t>(b[i + 2]) << 16) |
		   (static_cast<uint32_t>(b[i + 3]) << 24);
}

uint32_t u32be(const std::vector<uint8_t>& b, size_t i) {
	return (static_cast<uint32_t>(b[i]) << 24) |
		   (static_cast<uint32_t>(b[i + 1]) << 16) |
		   (static_cast<uint32_t>(b[i + 2]) << 8) |
		   static_cast<uint32_t>(b[i + 3]);
}

void pushLE16(std::vector<uint8_t>& dst, uint16_t v) {
	dst.push_back(static_cast<uint8_t>(v & 0xff));
	dst.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
}

void pushLE32(std::vector<uint8_t>& dst, uint32_t v) {
	dst.push_back(static_cast<uint8_t>(v & 0xff));
	dst.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
	dst.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
	dst.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
}

bool decodeInsn(const std::vector<uint8_t>& b, size_t off, DecodedInsn& out) {
	if (off >= b.size()) return false;
	int b0 = b[off];
	int b1 = (off + 1 < b.size()) ? b[off + 1] : 0;
	int b2 = (off + 2 < b.size()) ? b[off + 2] : 0;
	if (b0 >= 0 && b0 <= 4) { out = {b0, 1, 0, 0}; return true; }
	if (b0 == 5 || b0 == 6) { out = {b0, 2, b1, 0}; return true; }
	if (b0 == 7) { out = {7, 2, b1 == 0 ? 0x100 : b1, 0}; return true; }
	if ((b0 & 0xfe) == 0x08) { out = {8, 2, ((b0 & 1) << 8) | b1, 0}; return true; }
	if ((b0 & 0xfe) == 0x0a) { out = {9, 2, ((b0 & 1) << 8) | b1, 0}; return true; }
	if ((b0 & 0xfc) == 0x0c) { out = {10, 1, b0 & 3, 0}; return true; }
	if ((b0 & 0xf8) == 0x10) { out = {11, 3, b0 & 7, b1 << 2}; return true; }
	if ((b0 & 0xe0) == 0x20) { out = {12, 1, b0 & 0x1f, 0}; return true; }
	if ((b0 & 0xc0) == 0x40) {
		int addr = static_cast<int>((static_cast<uint32_t>(b0 & 0x3f) * 4) + 0x80002000U);
		out = {13, 3, addr, b1 | (b2 << 8)};
		return true;
	}
	if ((b0 & 0xc0) == 0x80) { out = {14, 1, (b0 & 0x38) >> 3, b0 & 7}; return true; }
	if ((b0 & 0xc0) == 0xc0) { out = {15, 2, (b0 & 0x38) >> 3, b0 & 7}; return true; }
	return false;
}

int findNthInsn(const std::vector<uint8_t>& b, int opcode, int n) {
	size_t pc = 0;
	int rem = n;
	while (pc < b.size()) {
		DecodedInsn d;
		if (!decodeInsn(b, pc, d) || static_cast<size_t>(d.sz) > b.size() - pc) return -1;
		if (d.op == opcode && --rem == 0) return static_cast<int>(pc);
		pc += d.sz;
	}
	return -1;
}

int findNthRegwrite(const std::vector<uint8_t>& b, int regAddr, int n) {
	size_t pc = 0;
	int rem = n;
	while (pc < b.size()) {
		DecodedInsn d;
		if (!decodeInsn(b, pc, d) || static_cast<size_t>(d.sz) > b.size() - pc) return -1;
		if (d.op == 13 && d.op0 == regAddr && --rem == 0) return static_cast<int>(pc);
		pc += d.sz;
	}
	return -1;
}
std::vector<Chunk> splitChunks(const std::vector<uint8_t>& b) {
	std::vector<Chunk> out;
	size_t i = 0;
	while (i + 4 <= b.size()) {
		uint16_t typ = u16le(b, i);
		size_t sz = u16le(b, i + 2);
		i += 4;
		size_t end = std::min(i + sz, b.size());
		out.push_back({typ, std::vector<uint8_t>(b.begin() + i, b.begin() + end)});
		i = end;
	}
	return out;
}

std::vector<uint8_t> mergeChunks(const std::vector<Chunk>& cs) {
	std::vector<uint8_t> out;
	for (const auto& c : cs) {
		pushLE16(out, c.typ);
		pushLE16(out, static_cast<uint16_t>(c.data.size()));
		out.insert(out.end(), c.data.begin(), c.data.end());
	}
	return out;
}

void patchTimeslotTable(std::vector<uint8_t>& b, bool incAddr, int mult) {
	size_t i = 0;
	while (i + 3 < b.size()) {
		if ((b[i] & 0xf8) == 0x10) {
			if (b[i + 2] > 1) {
				b[i + 2] = static_cast<uint8_t>(b[i + 2] * mult);
				if (incAddr) b[i + 1] = static_cast<uint8_t>(b[i + 1] + 1);
			}
			i += 3;
			continue;
		}
		if (b[i] == 0) { i += 1; continue; }
		if (b[i] == 7) { i += 2; continue; }
		break;
	}
}

void patchTimeslotAgain(std::vector<uint8_t>& b, const std::vector<uint8_t>& fcv, int keyLine) {
	size_t pc = 0;
	int dest = -1;
	while (pc < b.size()) {
		DecodedInsn d;
		if (!decodeInsn(b, pc, d) || d.op == 1 || d.op == 2 || d.op == 4) break;
		if (d.op == 11) dest = d.op1;
		pc += d.sz;
	}
	if (dest < 0) return;
	pc = static_cast<size_t>(dest);
	int match = -1;
	while (pc < b.size()) {
		DecodedInsn d;
		if (!decodeInsn(b, pc, d) || d.op == 1 || d.op == 2 || d.op == 4) break;
		if (d.op == 13 && d.op0 == static_cast<int>(0x8000203cU)) match = static_cast<int>(pc);
		pc += d.sz;
	}
	if (match >= 0 && static_cast<size_t>(match + 1) < b.size() &&
		keyLine >= 0 && static_cast<size_t>(keyLine) < fcv.size()) {
		b[match + 1] = fcv[keyLine];
	}
}

void bitpack(const std::vector<uint8_t>& b, int& uOut, int& mOut, std::vector<uint8_t>& dataOut) {
	if (b.empty()) { uOut = 0; mOut = 0; dataOut.clear(); return; }
	auto mm = std::minmax_element(b.begin(), b.end());
	int m = *mm.first;
	int delta = *mm.second - m;
	int u = 0;
	while (delta > 0) { delta >>= 1; u++; }
	if (u == 0) u = 1;
	size_t byteLen = (u * b.size() + 7) / 8;
	dataOut.assign(byteLen, 0);
	size_t bitPos = 0;
	for (uint8_t valByte : b) {
		uint32_t val = static_cast<uint32_t>(valByte - m);
		for (int i = 0; i < u; ++i) {
			if ((val >> i) & 1) {
				size_t byteIdx = (bitPos + i) / 8;
				size_t bitIdx = (bitPos + i) % 8;
				if (byteIdx < byteLen) dataOut[byteIdx] |= static_cast<uint8_t>(1 << bitIdx);
			}
		}
		bitPos += u;
	}
	uOut = u;
	mOut = m;
}

uint8_t clipByte(int x) {
	if (x < -128) x = -128;
	if (x > 127) x = 127;
	return static_cast<uint8_t>(static_cast<int8_t>(x));
}

uint8_t scaleByte(uint8_t x) {
	int v = static_cast<int>(x) - 0x80;
	return clipByte(static_cast<int>(static_cast<double>(v * 10) / static_cast<double>(0x22)));
}

std::vector<uint8_t> getKeyLine(const std::vector<uint8_t>& calibData) {
	constexpr size_t lw = SensorCaptureBuilder::kLineWidth;
	if (calibData.empty()) return std::vector<uint8_t>(lw, 0);
	size_t bpcl = calibData.size() / SensorCaptureBuilder::kLinesPerCalibData;
	size_t off = 8 + bpcl * SensorCaptureBuilder::kKeyCalibLine;
	if (off >= calibData.size()) return std::vector<uint8_t>(lw, 0);
	size_t end = std::min(off + lw, calibData.size());
	std::vector<uint8_t> kl(calibData.begin() + off, calibData.begin() + end);
	kl.resize(lw, 0);
	for (auto& v : kl) {
		if (v == 5) v = 4;
	}
	return kl;
}

} // namespace

// MARK: - SensorCaptureBuilder

int SensorCaptureBuilder::linesPerFrame() {
	for (const auto& c : splitChunks(blobs::kCaptureProg0199)) {
		if (c.typ == 0x2f && c.data.size() >= 4) {
			return static_cast<int>(u32le(c.data, 0)) * kRepeatMultiplier;
		}
	}
	return 0;
}

std::vector<uint8_t> SensorCaptureBuilder::averageCalib(const std::vector<uint8_t>& rawData, int lpf) {
	constexpr int bpl = kBytesPerLine;
	if (lpf <= 0 || bpl <= 0) return {};
	size_t frameSize = static_cast<size_t>(lpf * bpl);
	int interleaveLines = lpf / kLinesPerCalibData;
	int inputFrames = kCalibFrames;
	size_t baseAddr = 0;

	if (interleaveLines > 1) {
		if (inputFrames > 1) {
			inputFrames -= 1;
			baseAddr = frameSize;
		}
		if (baseAddr + frameSize > rawData.size()) return {};
		std::vector<uint8_t> out;
		size_t groupSz = static_cast<size_t>(interleaveLines * bpl);
		for (size_t g = 0; g < frameSize; g += groupSz) {
			size_t gEnd = std::min(g + groupSz, frameSize);
			int numLines = static_cast<int>((gEnd - g) / bpl);
			if (numLines <= 0) continue;
			for (int col = 0; col < bpl; ++col) {
				int sum = 0;
				for (int ln = 0; ln < numLines; ++ln) {
					sum += rawData[baseAddr + g + ln * bpl + col];
				}
				out.push_back(static_cast<uint8_t>(sum / numLines));
			}
		}
		return out;
	}

	if (inputFrames > 1) {
		inputFrames -= 2;
		baseAddr = frameSize * 2;
	}
	if (inputFrames <= 0 || baseAddr + frameSize * inputFrames > rawData.size()) return {};
	std::vector<uint8_t> out(frameSize, 0);
	for (size_t col = 0; col < frameSize; ++col) {
		int sum = 0;
		for (int f = 0; f < inputFrames; ++f) {
			sum += rawData[baseAddr + f * frameSize + col];
		}
		out[col] = static_cast<uint8_t>(sum / inputFrames);
	}
	return out;
}

std::vector<uint8_t> SensorCaptureBuilder::processCalibResults(const std::vector<uint8_t>& cooked,
															   const std::vector<uint8_t>& prevCalib) {
	constexpr size_t bpl = kBytesPerLine;
	std::vector<uint8_t> frame;
	frame.reserve(cooked.size());
	for (size_t i = 0; i < cooked.size(); i += bpl) {
		size_t end = std::min(i + bpl, cooked.size());
		size_t hdrEnd = std::min(i + 8, end);
		frame.insert(frame.end(), cooked.begin() + i, cooked.begin() + hdrEnd);
		for (size_t j = hdrEnd; j < end; ++j) {
			frame.push_back(scaleByte(cooked[j]));
		}
	}
	if (prevCalib.empty()) return frame;

	std::vector<uint8_t> combined;
	combined.reserve(frame.size());
	size_t lines = std::min(prevCalib.size(), frame.size()) / bpl;
	for (size_t ln = 0; ln < lines; ++ln) {
		size_t base = ln * bpl;
		combined.insert(combined.end(), prevCalib.begin() + base, prevCalib.begin() + base + 8);
		for (size_t col = 8; col < bpl; ++col) {
			int lVal = static_cast<int8_t>(prevCalib[base + col]);
			int rVal = static_cast<int8_t>(frame[base + col]);
			combined.push_back(clipByte(lVal + rVal));
		}
	}
	return combined;
}

std::vector<uint8_t> SensorCaptureBuilder::buildCmd02(CaptureMode mode,
													  const std::vector<uint8_t>& fcv,
													  const std::vector<uint8_t>& calibData) {
	auto cs = splitChunks(blobs::kCaptureProg0199);
	std::vector<uint8_t> tst;

	for (auto& c : cs) {
		if (c.typ == 0x34) {
			patchTimeslotTable(c.data, true, kRepeatMultiplier);
			if (mode != CaptureMode::Calibrate) {
				patchTimeslotAgain(c.data, fcv, kKeyCalibLine);
			}
			tst = c.data;
			auto kl = getKeyLine(calibData);
			size_t from = std::min(static_cast<size_t>(kLineWidth), c.data.size());
			kl.insert(kl.end(), c.data.begin() + from, c.data.end());
			c.data = std::move(kl);
		}
	}

	cs.push_back({0x17, {}});
	if (mode == CaptureMode::Identify) {
		cs.push_back({0x4e, blobs::kChunk4eIdentify});
		cs.push_back({0x2e, blobs::kChunk2eIdentify});
	} else if (mode == CaptureMode::Enroll) {
		cs.push_back({0x26, blobs::kChunk26Enroll});
		cs.push_back({0x2e, blobs::kChunk2eEnroll});
	}
	cs.push_back({0x44, {0x01, 0x00, 0x00, 0x00}});

	std::vector<LineUpdate> lines;
	int cnt = 2;

	LineUpdate l1;
	l1.mask = 0xff;
	int pc1 = std::max(0, findNthInsn(tst, 6, 2));
	l1.flags = static_cast<uint32_t>((pc1 + 1) | (cnt << 0x14) | 0x7000000);
	l1.data = blobs::kCalibBlob0199;
	l1.v0 = 0xf;
	lines.push_back(std::move(l1));
	cnt++;

	LineUpdate l2;
	l2.mask = 0xff;
	int pc2 = std::max(0, findNthRegwrite(tst, static_cast<int>(0x8000203cU), 1));
	l2.flags = static_cast<uint32_t>((pc2 + 1) | (cnt << 0x14) | 0x7000000);
	int bpU = 0, bpM = 0;
	bitpack(fcv, bpU, bpM, l2.data);
	l2.v0 = static_cast<uint8_t>((bpU - 1) | 8);
	l2.v1 = static_cast<uint8_t>(bpM);
	lines.push_back(std::move(l2));
	cnt++;

	if (!calibData.empty()) {
		size_t bpcl = calibData.size() / kLinesPerCalibData;
		for (size_t i = 0; i < 112; i += 4) {
			LineUpdate l;
			l.mask = 0xffffffffU;
			l.flags = static_cast<uint32_t>(i | (0x85U << 24));
			for (size_t j = 0; j < 112; ++j) {
				size_t p = 8 + j * bpcl + i;
				if (p < calibData.size()) {
					size_t end = std::min(p + 4, calibData.size());
					l.data.insert(l.data.end(), calibData.begin() + p, calibData.begin() + end);
				}
			}
			lines.push_back(std::move(l));
		}
	}

	for (auto& l : lines) {
		size_t pad = l.data.size() % 4;
		if (pad > 0) l.data.insert(l.data.end(), 4 - pad, 0);
	}

	std::vector<uint8_t> lineUpdate;
	pushLE32(lineUpdate, static_cast<uint32_t>(lines.size()));
	for (const auto& l : lines) {
		pushLE32(lineUpdate, l.mask);
		pushLE32(lineUpdate, l.flags);
	}
	for (const auto& l : lines) {
		if (((l.flags & 0x00f00000U) >> 0x14) <= 1) {
			lineUpdate.insert(lineUpdate.end(), l.data.begin(), l.data.end());
		}
	}
	cs.push_back({0x30, std::move(lineUpdate)});

	std::vector<uint8_t> updateTransform;
	for (const auto& l : lines) {
		if (((l.flags & 0x00f00000U) >> 0x14) > 1) {
			updateTransform.push_back(l.v0);
			updateTransform.push_back(l.v1);
			pushLE16(updateTransform, l.v2);
			updateTransform.insert(updateTransform.end(), l.data.begin(), l.data.end());
		}
	}
	cs.push_back({0x43, std::move(updateTransform)});

	int lpf = linesPerFrame();
	uint16_t reqLines = (mode == CaptureMode::Calibrate)
							? static_cast<uint16_t>(kCalibFrames * lpf + 1)
							: 0;
	std::vector<uint8_t> out = {0x02};
	pushLE16(out, kBytesPerLine);
	pushLE16(out, reqLines);
	auto merged = mergeChunks(cs);
	out.insert(out.end(), merged.begin(), merged.end());
	return out;
}

// MARK: - TemplateDB

std::vector<uint8_t> TemplateDB::makeIdentityBlob(uint32_t uid, const uint8_t*) {
    std::vector<uint8_t> sid = {0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x9a, 0x06};
    pushLE32(sid, uid);
    for (int i = 0; i < 4; ++i) pushLE32(sid, 0x1000 + static_cast<uint32_t>(i));
    std::vector<uint8_t> blob;
    pushLE32(blob, 3);
    pushLE32(blob, static_cast<uint32_t>(sid.size()));
    blob.insert(blob.end(), sid.begin(), sid.end());
    while (blob.size() < 0x4c) blob.push_back(0);
    return blob;
}

std::vector<uint8_t> TemplateDB::makeFingerData(uint16_t subtype, const std::vector<uint8_t>& tmpl, const std::vector<uint8_t>& tid) {
    std::vector<uint8_t> tinfo;
    pushLE16(tinfo, 1); pushLE16(tinfo, static_cast<uint16_t>(tmpl.size()));
    tinfo.insert(tinfo.end(), tmpl.begin(), tmpl.end());
    pushLE16(tinfo, 2); pushLE16(tinfo, static_cast<uint16_t>(tid.size()));
    tinfo.insert(tinfo.end(), tid.begin(), tid.end());
    std::vector<uint8_t> out;
    pushLE16(out, subtype); pushLE16(out, 3);
    pushLE16(out, static_cast<uint16_t>(tinfo.size())); pushLE16(out, 0x20);
    out.insert(out.end(), tinfo.begin(), tinfo.end());
    out.resize(out.size() + 0x20, 0);
    return out;
}

std::vector<uint8_t> TemplateDB::matchRequest() {
    std::vector<uint8_t> c = {0x5e, 0x02, 0xff};
    pushLE16(c, 0); pushLE16(c, 0); pushLE16(c, 1); pushLE16(c, 0); pushLE16(c, 0);
    return c;
}

bool TemplateDB::parseNewImage(const std::vector<uint8_t>& res, EnrollmentUpdate& out, std::string* err) {
    out = EnrollmentUpdate{};
    if (res.size() < 2) { if (err) *err = "short"; return false; }
    if (static_cast<size_t>(u16le(res, 0)) + 2 != res.size()) { if (err) *err = "size mismatch"; return false; }
    size_t pos = 2;
    while (pos < res.size()) {
        if (pos + 4 > res.size()) return false;
        uint16_t tag = u16le(res, pos), rl = u16le(res, pos + 2);
        size_t adv = std::min(size_t(0x38) + rl, res.size() - pos);
        if (tag == 0) { out.hasTemplate = true; out.templateData.assign(res.begin() + pos, res.begin() + pos + adv); }
        else if (tag == 1 && adv > 0x38) { out.header.assign(res.begin() + pos + 0x38, res.begin() + pos + adv); }
        else if (tag == 3 && adv > 0x38) { out.hasTid = true; out.tid.assign(res.begin() + pos + 0x38, res.begin() + pos + adv); }
        pos += adv;
    }
    return true;
}

bool TemplateDB::parseMatchResult(const std::vector<uint8_t>& res, MatchResult& out, std::string* err) {
    if (res.size() < 2 || static_cast<size_t>(u16le(res, 0)) + 2 != res.size()) return false;
    size_t pos = 2; bool gotUsr = false, gotSub = false;
    while (pos < res.size()) {
        if (pos + 4 > res.size()) return false;
        uint16_t t = u16le(res, pos), len = u16le(res, pos + 2); pos += 4;
        if (pos + len > res.size()) return false;
        if (t == 1 && len >= 4) { out.usrid = u32le(res, pos); gotUsr = true; }
        else if (t == 3 && len >= 2) { out.subtype = u16le(res, pos); gotSub = true; }
        else if (t == 4) { out.hash.assign(res.begin() + pos, res.begin() + pos + len); }
        pos += len;
    }
    return gotUsr && gotSub;
}

bool TemplateDB::writeEnable(std::string* err) {
    std::vector<uint8_t> rsp;
    if (!tx_(blobs::kDbWriteEnable9A, rsp, err)) return false;
    uint16_t st = rsp.size() >= 2 ? u16le(rsp, 0) : 0xffff;
    if (st != 0) {
        char buf[64]; snprintf(buf, sizeof(buf), "writeEnable st=0x%04x len=%zu", st, rsp.size());
        if (err) *err = buf;
        return false;
    }
    return true;
}

bool TemplateDB::callCleanups(std::string* err) {
    std::vector<uint8_t> rsp;
    if (!tx_({0x1a}, rsp, err) || rsp.size() < 2) return false;
    uint16_t st = u16le(rsp, 0);
    return st == 0 || st == 0x0491;
}

bool TemplateDB::getDbInfo(DBInfo& out, std::string* err) {
    std::vector<uint8_t> rsp;
    if (!tx_({0x45}, rsp, err) || rsp.size() < 2 + 0x18 || u16le(rsp, 0) != 0) return false;
    out.total = u32le(rsp, 10); out.used = u32le(rsp, 14);
    out.free = u32le(rsp, 18); out.records = u16le(rsp, 22);
    out.roots.clear();
    uint16_t nroots = u16le(rsp, 24);
    for (uint16_t i = 0; i < nroots && rsp.size() >= 26 + 2u * (i + 1); i++)
        out.roots.push_back(u16le(rsp, 26 + 2u * i));
    return true;
}

bool TemplateDB::getRecordChildren(uint16_t dbid, DBRecord& out, std::string* err) {
    std::vector<uint8_t> cmd = {0x46}, rsp;
    pushLE16(cmd, dbid);
    if (!tx_(cmd, rsp, err) || rsp.size() < 14 || u16le(rsp, 0) != 0) return false;
    out.dbid = u16le(rsp, 2); out.type = u16le(rsp, 4); out.storage = u16le(rsp, 6);
    uint16_t cnt = u16le(rsp, 10);
    out.children.clear();
    for (uint16_t i = 0; i < cnt && rsp.size() >= 14 + 4u * (i + 1); i++)
        out.children.push_back(u16le(rsp, 14 + 4u * i));
    return true;
}

bool TemplateDB::getOrCreateStorage(uint16_t& stgIdOut, std::string* err) {
    const char* name = "StgWindsor";
    std::vector<uint8_t> nb(name, name + 11), cmd = {0x4b}, rsp;
    pushLE16(cmd, 0); pushLE16(cmd, 11); cmd.insert(cmd.end(), nb.begin(), nb.end());
    if (!tx_(cmd, rsp, err) || rsp.size() < 2) return false;
    uint16_t st = u16le(rsp, 0);
    if (st == 0 && rsp.size() >= 10) { stgIdOut = u16le(rsp, 2); return true; }

    if (!writeEnable(err)) return false;
    std::vector<uint8_t> cc = {0x47};
    pushLE16(cc, 1); pushLE16(cc, 4); pushLE16(cc, 3); pushLE16(cc, 11);
    cc.insert(cc.end(), nb.begin(), nb.end());
    if (!tx_(cc, rsp, err) || rsp.size() < 4 || u16le(rsp, 0) != 0) {
        uint16_t cst = rsp.size() >= 2 ? u16le(rsp, 0) : 0xffff;
        char buf[64]; snprintf(buf, sizeof(buf), "create StgWindsor failed st=0x%04x", cst);
        if (err) *err = buf;
        callCleanups(nullptr);
        return false;
    }
    stgIdOut = u16le(rsp, 2);
    return callCleanups(err);
}

bool TemplateDB::findUser(uint32_t uid, const uint8_t uuid[16], uint16_t stgId, bool& foundOut, UserRecord& userOut, std::string* err) {
    foundOut = false;
    auto idBlob = makeIdentityBlob(uid, uuid);
    std::vector<uint8_t> cmd = {0x4a}, rsp;
    pushLE16(cmd, 0); pushLE16(cmd, stgId); pushLE16(cmd, static_cast<uint16_t>(idBlob.size()));
    cmd.insert(cmd.end(), idBlob.begin(), idBlob.end());
    if (!tx_(cmd, rsp, err) || rsp.size() < 2) return false;
    uint16_t st = u16le(rsp, 0);
    if (st == 0x04b3) return true;
    if (st != 0 || rsp.size() < 10) return false;
    foundOut = true; userOut.dbid = u16le(rsp, 2); userOut.fingers.clear();
    uint16_t fcnt = u16le(rsp, 4);
    for (uint16_t i = 0; i < fcnt && rsp.size() >= 18 + i * 8; ++i) {
        size_t o = 10 + i * 8;
        userOut.fingers.push_back({u16le(rsp, o), u16le(rsp, o + 2), u16le(rsp, o + 4), u16le(rsp, o + 6)});
    }
    return true;
}

bool TemplateDB::lookupOrCreateUser(uint32_t uid, const uint8_t uuid[16], uint16_t stgId, UserRecord& userOut, std::string* err) {
    bool found = false;
    if (!findUser(uid, uuid, stgId, found, userOut, err)) return false;
    if (found) return true;
    auto idBlob = makeIdentityBlob(uid, uuid);
    if (!writeEnable(err)) return false;
    std::vector<uint8_t> cmd = {0x47}, rsp;
    pushLE16(cmd, stgId); pushLE16(cmd, 5); pushLE16(cmd, stgId); pushLE16(cmd, static_cast<uint16_t>(idBlob.size()));
    cmd.insert(cmd.end(), idBlob.begin(), idBlob.end());
    if (!tx_(cmd, rsp, err) || rsp.size() < 4 || u16le(rsp, 0) != 0) { callCleanups(nullptr); return false; }
    userOut.dbid = u16le(rsp, 2); userOut.fingers.clear();
    return callCleanups(err);
}

bool TemplateDB::addFinger(uint16_t userId, uint16_t stgId, const std::vector<uint8_t>& fingerBlob, uint16_t& recIdOut, std::string* err) {
    DBInfo info{};
    if (!getDbInfo(info, err)) return false;
    if (info.free <= fingerBlob.size() + 64) {
        fprintf(stderr, "[addFinger] free-guard bypassed: free=%u need=%zu\n", info.free, fingerBlob.size() + 64);
    }
    if (!writeEnable(err)) return false;
    std::vector<uint8_t> cmd = {0x47}, rsp;
    pushLE16(cmd, userId); pushLE16(cmd, 0x0b); pushLE16(cmd, stgId);
    pushLE16(cmd, static_cast<uint16_t>(fingerBlob.size()));
    cmd.insert(cmd.end(), fingerBlob.begin(), fingerBlob.end());
    if (!tx_(cmd, rsp, err) || rsp.size() < 4 || u16le(rsp, 0) != 0) {
        uint16_t st = rsp.size() >= 2 ? u16le(rsp, 0) : 0xffff;
        char buf[64];
        snprintf(buf, sizeof(buf), "addFinger 0x47 failed st=0x%04x", st);
        if (err) *err = buf;
        callCleanups(nullptr);
        return false;
    }
    recIdOut = u16le(rsp, 2);
    return callCleanups(err);
}

bool TemplateDB::deleteRecord(uint16_t dbid, std::string* err) {
    if (!writeEnable(err)) return false;
    std::vector<uint8_t> cmd = {0x48}, rsp;
    pushLE16(cmd, dbid);
    if (!tx_(cmd, rsp, err) || rsp.size() < 2 || u16le(rsp, 0) != 0) {
        callCleanups(nullptr);
        return false;
    }
    return callCleanups(err);
}

bool TemplateDB::createEnrollment(std::string* err) {
    std::vector<uint8_t> cmd = {0x69}, rsp; pushLE32(cmd, 1);
    return tx_(cmd, rsp, err) && rsp.size() >= 2 && u16le(rsp, 0) == 0;
}

bool TemplateDB::enrollmentUpdateEnd(std::string* err) {
    std::vector<uint8_t> cmd = {0x69}, rsp; pushLE32(cmd, 0);
    return tx_(cmd, rsp, err) && rsp.size() >= 2 && u16le(rsp, 0) == 0;
}

bool TemplateDB::enrollmentUpdateStart(uint32_t keyIn, uint32_t& keyOut, std::string* err) {
    std::vector<uint8_t> cmd = {0x68}, rsp; pushLE32(cmd, keyIn); pushLE32(cmd, 0);
    if (!tx_(cmd, rsp, err) || rsp.size() < 6 || u16le(rsp, 0) != 0) return false;
    keyOut = u32le(rsp, 2); return true;
}

bool TemplateDB::enrollmentUpdate(const std::vector<uint8_t>& prev, std::vector<uint8_t>& replyBodyOut, std::string* err) {
    if (!writeEnable(err)) return false;
    std::vector<uint8_t> cmd = {0x6b}, rsp; cmd.insert(cmd.end(), prev.begin(), prev.end());
    if (!tx_(cmd, rsp, err) || rsp.size() < 2 || u16le(rsp, 0) != 0) { callCleanups(nullptr); return false; }
    replyBodyOut.assign(rsp.begin() + 2, rsp.end());
    return callCleanups(err);
}
} // namespace synaptics
