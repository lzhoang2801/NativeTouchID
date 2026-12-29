extern "C" int x280usb_reset_device(struct X280USBHandle *h);
#include "ntid_sensor_synaptics.hpp"
#include "synaptics_blobs.hpp"
#include "synaptics_flash.hpp"

#include <chrono>
#include <cstdlib>
#include <ctime>
#include <cstdio>
#include <cstring>
#include <functional>
#include <set>
#include <unistd.h>
#include <cstdint>

namespace {

constexpr uint16_t kSynapticsVID = 0x06CB;
constexpr uint16_t kSynapticsPID = 0x009A;

constexpr uint8_t kEPCmdOut = 0x01;
constexpr uint8_t kEPRespIn = 0x81;
constexpr uint8_t kEPDataIn = 0x82;
constexpr uint8_t kEPIntIn  = 0x83;

constexpr uint32_t kReadCap = 100 * 1024;
constexpr uint32_t kNoDataTimeoutMs = 5000;
constexpr uint32_t kCompTimeoutMs = 15000;

uint16_t u16le(const std::vector< uint8_t > &b, size_t off) {
    return static_cast< uint16_t >(b[off]) | (static_cast< uint16_t >(b[off + 1]) << 8);
}

uint32_t u32le(const std::vector< uint8_t > &b, size_t off) {
    return static_cast< uint32_t >(b[off]) |
           (static_cast< uint32_t >(b[off + 1]) << 8) |
           (static_cast< uint32_t >(b[off + 2]) << 16) |
           (static_cast< uint32_t >(b[off + 3]) << 24);
}

} // namespace

NTIDSynapticsSensor::NTIDSynapticsSensor()
    : productName_(synaptics::blobs::kPairingProductName),
      pairingSerial_(synaptics::blobs::kPairingSerialNumber) {}

NTIDSynapticsSensor::~NTIDSynapticsSensor() {
    close();
}

const NTIDSensorDescriptor &NTIDSynapticsSensor::staticDescriptor() {
    static const NTIDSensorDescriptor desc = {
        "synaptics",
        "Synaptics Metallica MIS Touch Fingerprint Sensor",
        "Synaptics",
        {{kSynapticsVID, kSynapticsPID}},
        kNTIDSensorCapMatchOnChip | kNTIDSensorCapEncryptedTransport,
        12,
        {}          // 1.0.1: spiAcpiMatches (driver USB, khong dung)
    };
    return desc;
}

void NTIDSynapticsSensor::log(const std::string &msg) const {
    if (callbacks_.onLog) {
        callbacks_.onLog("[synaptics] " + msg);
    }
}

bool NTIDSynapticsSensor::probe(std::string *detailOut) const {
    X280USBHandle *h = nullptr;
    int rc = x280usb_find(kSynapticsVID, kSynapticsPID, &h);
    if (rc != X280USB_OK || !h) {
        return false;
    }
    char serialBuf[64] = {0};
    std::string detail = "06cb:009a";
    if (x280usb_get_serial(h, serialBuf, sizeof(serialBuf)) == X280USB_OK && serialBuf[0] != '\0') {
        detail += " serial=" + std::string(serialBuf);
    }
    x280usb_release(h);
    if (detailOut) {
        *detailOut = detail;
    }
    return true;
}

bool NTIDSynapticsSensor::isOpen() const {
    return open_;
}

std::string NTIDSynapticsSensor::serialNumber() const {
    return serial_.empty() ? std::string("SYNA06CB009A0001") : serial_;
}

bool NTIDSynapticsSensor::handleControlCommand(const std::string &cmd, const std::string &arg, std::string &replyOut) {
    // 3. LED payload experiments. The colour is inside the 125-byte 0x39 payload; the
    //    two blobs below are the only ones the driver ever sent (white glow on, and the
    //    500 ms fade to off). Everything else has to be found by trying.
    //      sudo ntidctl control led on|off|raw:<hex bytes>
    if (cmd == "led") {
        // Nothing keeps the sensor open between ops, so a bare `ntidctl led` used to
        // answer "sensor not open". Reopen on demand for the experiment.
        if (!ensureOpen(nullptr) || !usb_) {
            replyOut = "led: sensor not open (reopen failed)\n";
            return true;
        }
        std::vector<uint8_t> payload;
        if (arg == "on" || arg.empty()) {
            payload = synaptics::blobs::kGlowStartScan;
        } else if (arg == "off") {
            payload = synaptics::blobs::kGlowEndScan;
        } else if (arg.rfind("raw:", 0) == 0) {
            const std::string hex = arg.substr(4);
            int hi = -1;
            for (char c : hex) {
                int v;
                if (c >= '0' && c <= '9') v = c - '0';
                else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                else if (c == ' ' || c == ',' || c == ':') continue;
                else { replyOut = "led: bad hex\n"; return true; }
                if (hi < 0) { hi = v; continue; }
                payload.push_back(static_cast<uint8_t>((hi << 4) | v));
                hi = -1;
            }
            if (hi >= 0) { replyOut = "led: odd number of hex digits\n"; return true; }
            if (payload.empty() || payload[0] != 0x39) {
                replyOut = "led: a payload has to start with 0x39\n";
                return true;
            }
        } else {
            replyOut = "led: use on | off | raw:<hex>\n";
            return true;
        }
        std::vector<uint8_t> rsp;
        std::string err;
        char head[96];
        snprintf(head, sizeof(head), "led: %s payload %zu B -> ", arg.c_str(), payload.size());
        if (!sendAppCommand(payload, rsp, &err)) {
            replyOut = std::string(head) + "FAILED: " + err + "\n";
            return true;
        }
        snprintf(head, sizeof(head), "led: sent %zu B, reply %zu B, status=0x%04x\n",
                 payload.size(), rsp.size(),
                 rsp.size() >= 2 ? static_cast<unsigned>(u16le(rsp, 0)) : 0u);
        replyOut = head;
        return true;
    }
    // 3b. Byte-level LED payload experiments:  sudo ntidctl ledp 10=ff,17=00,18=00
    //     Same 125-byte 0x39 payload as `led on`, with single bytes overwritten.
    //     Offset 9/10 is the intensity, 17/18 the two duty-cycle channels -- the bytes
    //     the reference driver uses to pick green vs amber. No rebuild per attempt.
    if (cmd == "ledp") {
        if (!ensureOpen(nullptr) || !usb_) {
            replyOut = "ledp: sensor not open (reopen failed)\n";
            return true;
        }
        std::vector<uint8_t> payload = synaptics::blobs::kGlowStartScan;
        size_t i = 0;
        while (i < arg.size()) {
            const char sep = arg[i];
            if (sep == ',' || sep == ':' || sep == ' ' || sep == 'p') {
                i++;
                continue;
            }
            size_t idx = 0;
            bool anyIdx = false;
            while (i < arg.size() && arg[i] >= '0' && arg[i] <= '9') {
                idx = idx * 10 + static_cast<size_t>(arg[i] - '0');
                i++;
                anyIdx = true;
            }
            if (!anyIdx || i >= arg.size() || arg[i] != '=') {
                replyOut = "ledp: write offsets as 10=ff,17=00 (offset=hex)\n";
                return true;
            }
            i++;
            unsigned val = 0;
            bool anyVal = false;
            while (i < arg.size()) {
                const char h = arg[i];
                unsigned d;
                if (h >= '0' && h <= '9') d = static_cast<unsigned>(h - '0');
                else if (h >= 'a' && h <= 'f') d = static_cast<unsigned>(h - 'a' + 10);
                else if (h >= 'A' && h <= 'F') d = static_cast<unsigned>(h - 'A' + 10);
                else break;
                val = val * 16 + d;
                i++;
                anyVal = true;
            }
            if (!anyVal || idx >= payload.size() || val > 0xffu) {
                replyOut = "ledp: bad byte (offset 0..124, value 00..ff)\n";
                return true;
            }
            payload[idx] = static_cast<uint8_t>(val);
        }
        std::vector<uint8_t> rsp;
        std::string err;
        if (!sendAppCommand(payload, rsp, &err)) {
            replyOut = "ledp: send failed: " + err + "\n";
            return true;
        }
        char head[128];
        snprintf(head,
                 sizeof(head),
                 "ledp: sent %zu B, intensity=%02x duty=%02x/%02x, reply %zu B, status=0x%04x\n",
                 payload.size(), payload[10], payload[17], payload[18], rsp.size(),
                 rsp.size() >= 2 ? static_cast<unsigned>(u16le(rsp, 0)) : 0u);
        replyOut = head;
        return true;
    }
    if (cmd == "testadd" || cmd == "--testadd") {
        if (!open_ || !usb_) {
            replyOut = "testadd: sensor not open\n";
            return true;
        }
        std::string out = "testadd A/B:\n";
        synaptics::TemplateDB db([this](const std::vector<uint8_t> &p, std::vector<uint8_t> &r, std::string *er) {
            return this->sendAppCommand(p, r, er);
        });
        auto le16 = [](std::vector<uint8_t> &v, uint16_t x) {
            v.push_back(static_cast<uint8_t>(x & 0xff));
            v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
        };
        synaptics::DBInfo before {};
        if (db.getDbInfo(before, nullptr)) {
            char l[192];
            snprintf(l, sizeof(l), "  db before: total=%u used=%u free=%u records=%u\n",
                     before.total, before.used, before.free, before.records);
            out += l;
        }
        uint16_t stSmall = 0xffff, stBig = 0xffff;
        auto tryAdd = [&](const char *label, const std::vector<uint8_t> &blob, uint16_t &stOut) {
            std::string r = "  [" + std::string(label) + "] blob=" + std::to_string(blob.size()) + "B";
            std::vector<uint8_t> rsp;
            std::string e;
            if (!sendAppCommand(synaptics::blobs::kDbWriteEnable9A, rsp, &e)) {
                stOut = 0xfffe;
                return r + " writeEnable FAILED: " + e + "\n";
            }
            std::vector<uint8_t> cmd = {0x47};
            le16(cmd, 4);
            le16(cmd, 0x0b);
            le16(cmd, 3);
            le16(cmd, static_cast<uint16_t>(blob.size()));
            cmd.insert(cmd.end(), blob.begin(), blob.end());
            if (!sendAppCommand(cmd, rsp, &e)) {
                stOut = 0xfffd;
                return r + " 0x47 send FAILED: " + e + "\n";
            }
            stOut = rsp.size() >= 2 ? u16le(rsp, 0) : 0xffff;
            uint16_t recId = rsp.size() >= 4 ? u16le(rsp, 2) : 0;
            char buf[96];
            snprintf(buf, sizeof(buf), " status=0x%04x recId=%u",
                     stOut, static_cast<unsigned>(recId));
            r += buf;
            std::vector<uint8_t> c;
            sendAppCommand({0x1a}, c, nullptr);
            if (stOut == 0) {
                std::vector<uint8_t> d = {0x48};
                le16(d, recId);
                std::vector<uint8_t> dr;
                std::string de;
                if (sendAppCommand(d, dr, &de) && dr.size() >= 2 && u16le(dr, 0) == 0)
                    r += " deleted-ok";
                else
                    r += " DELETE-FAILED";
                sendAppCommand({0x1a}, c, nullptr);
            }
            r += "\n";
            return r;
        };
        {
            std::vector<uint8_t> tS(512, 0x11), iS(32, 0x22);
            out += tryAdd("small", synaptics::TemplateDB::makeFingerData(1, tS, iS), stSmall);
        }
        {
            std::vector<uint8_t> tB(23096, 0x11), iB(32, 0x22);
            out += tryAdd("big", synaptics::TemplateDB::makeFingerData(1, tB, iB), stBig);
        }
        synaptics::DBInfo after {};
        if (db.getDbInfo(after, nullptr)) {
            char l[128];
            snprintf(l, sizeof(l), "  db after: free=%u records=%u\n", after.free, after.records);
            out += l;
        }
        if (stSmall != 0 && stBig != 0) {
            out += "  VERDICT: BOTH rejected -> record STRUCTURE/PARAMS wrong (not a size issue)\n";
        } else if (stSmall == 0 && stBig != 0) {
            out += "  VERDICT: small OK, big rejected -> SIZE/SPACE is the limiter (template must be smaller)\n";
        } else if (stSmall == 0 && stBig == 0) {
            out += "  VERDICT: both accepted -> free field was misleading, guard blocks wrongly\n";
        } else {
            out += "  VERDICT: small rejected but big accepted? unexpected, check output\n";
        }
        replyOut = out;
        return true;
    }
    if (cmd == "dbdump" || cmd == "--dbdump") {
        if (!open_ || !usb_) {
            replyOut = "dbdump: sensor not open\n";
            return true;
        }
        auto hex = [](const std::vector<uint8_t> &b, size_t maxn) {
            std::string s;
            size_t n = b.size() < maxn ? b.size() : maxn;
            char tmp[4];
            for (size_t i = 0; i < n; i++) {
                snprintf(tmp, sizeof(tmp), "%02x", b[i]);
                s += tmp;
                if ((i & 15) == 15) s += " ";
            }
            if (b.size() > n) s += "..";
            return s;
        };
        std::string out = "dbdump:\n";
        synaptics::TemplateDB db([this](const std::vector<uint8_t> &p, std::vector<uint8_t> &r, std::string *er) {
            return this->sendAppCommand(p, r, er);
        });
        std::vector<uint8_t> r45;
        std::string e;
        if (!sendAppCommand({0x45}, r45, &e)) {
            out += "  0x45 FAILED: " + e + "\n";
            replyOut = out;
            return true;
        }
        out += "  0x45 raw n=" + std::to_string(r45.size()) + " : " + hex(r45, 128) + "\n";
        if (r45.size() >= 26) {
            char line[256];
            snprintf(line, sizeof(line),
                     "  fields u32: @2=%u @6=%u @10=%u @14=%u @18=%u  u16: @22=%u @24=%u\n",
                     u32le(r45, 2), u32le(r45, 6), u32le(r45, 10), u32le(r45, 14),
                     u32le(r45, 18), u16le(r45, 22), u16le(r45, 24));
            out += line;
        }
        synaptics::DBInfo di{};
        if (db.getDbInfo(di, nullptr)) {
            out += "  parsed: total=" + std::to_string(di.total)
                 + " used=" + std::to_string(di.used)
                 + " free=" + std::to_string(di.free)
                 + " records=" + std::to_string(di.records)
                 + " roots=" + std::to_string(di.roots.size());
            for (uint16_t rr0 : di.roots) out += " " + std::to_string(rr0);
            out += "\n";
            std::set<uint16_t> seen;
            std::function<void(uint16_t, int)> walk = [&](uint16_t id, int depth) {
                if (depth > 32 || !seen.insert(id).second) return;
                std::string ind(depth * 2, ' ');
                std::vector<uint8_t> c46 = {0x46};
                c46.push_back(static_cast<uint8_t>(id & 0xff));
                c46.push_back(static_cast<uint8_t>((id >> 8) & 0xff));
                std::vector<uint8_t> rr;
                std::string ee;
                if (!sendAppCommand(c46, rr, &ee)) {
                    out += ind + " id=" + std::to_string(id) + " 0x46 FAIL: " + ee + "\n";
                    return;
                }
                out += ind + " id=" + std::to_string(id) + " n=" + std::to_string(rr.size())
                     + " : " + hex(rr, 64) + "\n";
                if (rr.size() >= 14 && u16le(rr, 0) == 0) {
                    uint16_t typ = u16le(rr, 4), stg = u16le(rr, 6), cnt = u16le(rr, 10);
                    out += ind + "   type=" + std::to_string(typ)
                         + " storage=" + std::to_string(stg)
                         + " children=" + std::to_string(cnt) + "\n";
                    for (uint16_t i = 0; i < cnt && rr.size() >= 14 + 4u * (i + 1); i++)
                        walk(u16le(rr, 14 + 4u * i), depth + 1);
                } else {
                    out += ind + "   (status!=0 or short)\n";
                }
            };
            for (uint16_t r0 : di.roots) walk(r0, 0);
            out += "  walked " + std::to_string(seen.size()) + " node(s)\n";
        } else {
            out += "  getDbInfo parse FAILED\n";
        }
        out += "  scan 1..256:\n";
        int found = 0;
        for (uint16_t id = 1; id <= 256; id++) {
            std::vector<uint8_t> c46 = {0x46};
            c46.push_back(static_cast<uint8_t>(id & 0xff));
            c46.push_back(static_cast<uint8_t>((id >> 8) & 0xff));
            std::vector<uint8_t> rr;
            std::string ee;
            if (sendAppCommand(c46, rr, &ee) && rr.size() >= 14 && u16le(rr, 0) == 0) {
                found++;
                char l[160];
                snprintf(l, sizeof(l), "    id=%u type=%u storage=%u f6=%u children=%u\n",
                         static_cast<unsigned>(id), u16le(rr, 4), u16le(rr, 6),
                         u16le(rr, 8), u16le(rr, 10));
                out += l;
            }
        }
        out += "  scan found " + std::to_string(found) + " record(s)\n";
        replyOut = out;
        return true;
    }
    if (cmd != "format" && cmd != "--format")
        return false;
    // Upgrade: erase partition 4 (0x3f). Record-by-record delete does NOT
    // reclaim space on this chip (deleted records keep their bytes).
    if (!open_ || !usb_) {
        replyOut = "format: sensor not open\n";
        return true;
    }
    {
        std::string out = "format: erase partition 4 (template DB)\n";
        synaptics::TemplateDB db([this](const std::vector<uint8_t> &p, std::vector<uint8_t> &r, std::string *er) {
            return this->sendAppCommand(p, r, er);
        });
        synaptics::DBInfo before {};
        if (db.getDbInfo(before, nullptr)) {
            char l[192];
            snprintf(l, sizeof(l), "  db before: total=%u used=%u free=%u records=%u\n",
                     before.total, before.used, before.free, before.records);
            out += l;
        }
        std::vector<uint8_t> rsp;
        std::string e;
        if (!sendAppCommand(synaptics::blobs::kDbWriteEnable9A, rsp, &e)) {
            out += "  writeEnable FAILED: " + e + "\n";
            replyOut = out;
            return true;
        }
        std::vector<uint8_t> er = {0x3f, 0x04};   // partition 4 ONLY
        if (!sendAppCommand(er, rsp, &e)) {
            out += "  0x3f send FAILED: " + e + "\n";
            replyOut = out;
            return true;
        }
        uint16_t st = rsp.size() >= 2 ? u16le(rsp, 0) : 0xffff;
        {
            char l[64];
            snprintf(l, sizeof(l), "  erase(4): status=0x%04x\n", st);
            out += l;
        }
        std::vector<uint8_t> c;
        sendAppCommand({0x1a}, c, nullptr);
        if (st != 0) {
            out += "  VERDICT: erase refused, DB untouched\n";
            replyOut = out;
            return true;
        }
        uint16_t stg = 0;
        std::string se;
        if (db.getOrCreateStorage(stg, &se)) {
            char l[96];
            snprintf(l, sizeof(l), "  StgWindsor recreated, stgId=%u\n", stg);
            out += l;
        } else {
            out += "  StgWindsor create FAILED: " + se + " (enrollment will retry)\n";
        }
        synaptics::DBInfo after {};
        if (db.getDbInfo(after, nullptr)) {
            char l[192];
            snprintf(l, sizeof(l), "  db after: total=%u used=%u free=%u records=%u\n",
                     after.total, after.used, after.free, after.records);
            out += l;
        }
        out += "  VERDICT: partition 4 erased - free should be ~512KB, enroll now\n";
        replyOut = out;
        return true;
    }

    (void)arg;
    if (!open_ || !usb_) {
        replyOut = "format: sensor not open\n";
        return true;
    }
    synaptics::TemplateDB db([this](const std::vector<uint8_t> &p, std::vector<uint8_t> &r, std::string *e) {
        return this->sendAppCommand(p, r, e);
    });
    synaptics::DBInfo before {};
    if (!db.getDbInfo(before, nullptr)) {
        replyOut = "format: db_info failed\n";
        return true;
    }
    fprintf(stderr, "[format] db before: total=%u used=%u free=%u records=%u roots=%zu\n",
            before.total, before.used, before.free, before.records, before.roots.size());
    if (before.roots.empty()) {
        replyOut = before.records > 0
            ? "format: db has records but no roots, refusing to guess\n"
            : "format: db already empty\n";
        return true;
    }
    std::vector<uint16_t> order;
    std::set<uint16_t> visited;
    std::function<void(uint16_t, int)> walk = [&](uint16_t id, int depth) {
        if (depth > 32 || !visited.insert(id).second)
            return;
        synaptics::DBRecord rec {};
        if (db.getRecordChildren(id, rec, nullptr)) {
            for (uint16_t c : rec.children)
                walk(c, depth + 1);
        }
        order.push_back(id);
    };
    for (uint16_t r : before.roots)
        walk(r, 0);
    std::set<uint16_t> rootSet(before.roots.begin(), before.roots.end());
    size_t ok = 0, skipped = 0, fail = 0;
    std::string firstErr;
    for (uint16_t id : order) {
        if (rootSet.count(id)) {
            skipped++;
            continue;
        }
        std::string e;
        if (db.deleteRecord(id, &e)) {
            ok++;
        } else {
            fail++;
            if (firstErr.empty())
                firstErr = e;
        }
    }
    synaptics::DBInfo after {};
    bool afterOk = db.getDbInfo(after, nullptr);
    fprintf(stderr, "[format] deleted=%zu kept_roots=%zu failed=%zu; db after: free=%u records=%u\n",
            ok, skipped, fail, afterOk ? after.free : 0, afterOk ? after.records : 0);
    char buf[384];
    snprintf(buf, sizeof(buf),
             "format: deleted %zu record(s), kept %zu root(s), %zu failed; free %u -> %u, records %u -> %u%s%s\n",
             ok, skipped, fail, before.free, afterOk ? after.free : 0,
             before.records, afterOk ? after.records : 0,
             firstErr.empty() ? "" : "; first error: ", firstErr.c_str());
    replyOut = buf;
    return true;
}

std::string NTIDSynapticsSensor::statusSummary() const {
    if (!open_) return "closed";
    return "ready (06cb:009a, serial=" + serialNumber() + ", TLS+MOC active)";
}

bool NTIDSynapticsSensor::sendRawCommand(const std::vector< uint8_t > &txBytes,
                                         std::vector< uint8_t > &rxOut,
                                         std::string *err) {
    if (!usb_ || pipeOut_ == 0 || pipeIn_ == 0) {
        if (err) *err = "USB transport not ready";
        return false;
    }
    int rc = x280usb_write(usb_, pipeOut_, txBytes.data(),
                           static_cast< uint32_t >(txBytes.size()),
                           10000, 10000);
    if (rc != X280USB_OK) {
        x280usb_clear_stall(usb_, pipeOut_);
        rc = x280usb_write(usb_, pipeOut_, txBytes.data(),
                           static_cast< uint32_t >(txBytes.size()),
                           10000, 10000);
        if (rc != X280USB_OK) {
            if (err) *err = std::string("USB write failed: ") + x280usb_strerror(rc);
            return false;
        }
    }

    rxOut.resize(kReadCap);
    uint32_t got = 0;
    rc = x280usb_read(usb_, pipeIn_, rxOut.data(), kReadCap, &got,
                      10000, 10000);
    if (rc != X280USB_OK) {
        x280usb_clear_stall(usb_, pipeIn_);
        rc = x280usb_read(usb_, pipeIn_, rxOut.data(), kReadCap, &got,
                          10000, 10000);
        if (rc != X280USB_OK) {
            if (err) *err = std::string("USB read failed: ") + x280usb_strerror(rc);
            return false;
        }
    }
    rxOut.resize(got);
    return true;
}

bool NTIDSynapticsSensor::sendAppCommand(const std::vector< uint8_t > &plainPayload,
                                         std::vector< uint8_t > &decryptedWithStatusOut,
                                         std::string *err) {
    std::vector< uint8_t > wrapped, rx;
    if (!tls_.wrapCommand(plainPayload, wrapped, err)) return false;
    if (!sendRawCommand(wrapped, rx, err)) return false;

    synaptics::TLSSession::HandledResponse handled;
    if (!tls_.handleResponse(rx, handled, err)) return false;
    decryptedWithStatusOut = std::move(handled.appData);
    return true;
}

bool NTIDSynapticsSensor::sendAppChecked(const std::vector< uint8_t > &plainPayload,
                                         std::vector< uint8_t > &bodyOut,
                                         std::string *err) {
    std::vector< uint8_t > rsp;
    if (!sendAppCommand(plainPayload, rsp, err)) return false;
    if (rsp.size() < 2) {
        if (err) *err = "App response shorter than 2 bytes";
        return false;
    }
    uint16_t st = u16le(rsp, 0);
    if (st != 0) {
        char buf[64];
        snprintf(buf, sizeof(buf), "Sensor returned status 0x%04x", st);
        if (err) *err = buf;
        return false;
    }
    bodyOut.assign(rsp.begin() + 2, rsp.end());
    return true;
}

bool NTIDSynapticsSensor::waitInterrupt(std::vector< uint8_t > &eventOut, int overallMs, std::string *err) {
    if (!usb_ || pipeInt_ == 0) {
        if (err) *err = "Interrupt pipe not open";
        return false;
    }
    constexpr uint32_t kPollMs = 150;
    int waited = 0;
    int stalls = 0;
    eventOut.resize(intMaxPacket_);

    while (waited < overallMs && !cancelRequested_.load()) {
        uint32_t got = 0;
        int rc = x280usb_read_int(usb_, pipeInt_, eventOut.data(), intMaxPacket_, &got, kPollMs);
        if (rc == X280USB_OK && got > 0) {
            eventOut.resize(got);
            return true;
        }
        if (rc != X280USB_OK && rc != X280USB_ERR_TIMEOUT) {
            if (stalls < 3) {
                stalls++;
                x280usb_clear_stall(usb_, pipeInt_);
                waited += static_cast< int >(kPollMs);
                continue;
            }
            if (err) *err = std::string("Interrupt read failed: ") + x280usb_strerror(rc);
            return false;
        }
        waited += static_cast< int >(kPollMs);
    }
    if (err) *err = cancelRequested_.load() ? "Operation cancelled" : "Interrupt wait timed out";
    return false;
}

void NTIDSynapticsSensor::drainInterrupts(int maxMs) {
    if (!usb_ || pipeInt_ == 0) return;
    auto start = std::chrono::steady_clock::now();
    std::vector< uint8_t > buf(intMaxPacket_);
    while (true) {
        auto elapsed = std::chrono::duration_cast< std::chrono::milliseconds >(
                           std::chrono::steady_clock::now() - start).count();
        if (elapsed >= maxMs) break;
        uint32_t got = 0;
        int rc = x280usb_read_int(usb_, pipeInt_, buf.data(), intMaxPacket_, &got, 100);
        if (rc != X280USB_OK || got == 0) break;
    }
}

void NTIDSynapticsSensor::resetSensorState() {
    std::vector< uint8_t > dummy;
    sendAppChecked({0x04}, dummy, nullptr);
    sendAppChecked({0x69, 0x00, 0x00, 0x00, 0x00}, dummy, nullptr);
}

bool NTIDSynapticsSensor::calibrateSensor(std::string *err) {
    int lpf = synaptics::SensorCaptureBuilder::linesPerFrame();
    int bpl = synaptics::SensorCaptureBuilder::kBytesPerLine;
    int frameSize = lpf * bpl;
    fprintf(stderr, "[cal] lpf=%d frameSize=%d\n", lpf, frameSize);
    if (lpf <= 0) {
        if (err) *err = "Invalid lines_per_frame";
        return false;
    }

    calibData_.clear();
    for (int i = 0; i < synaptics::SensorCaptureBuilder::kCalibIterations; ++i) {
        auto cmd = synaptics::SensorCaptureBuilder::buildCmd02(
            synaptics::CaptureMode::Calibrate, fcv_, calibData_);
        std::vector< uint8_t > dummy;
        fprintf(stderr, "[cal] iter %d: sending cmd02 (%zu bytes)...\n", i, cmd.size());
        if (!sendAppChecked(cmd, dummy, err)) { fprintf(stderr, "[cal] cmd02 failed: %s\n", err?err->c_str():""); return false; }
        fprintf(stderr, "[cal] iter %d: reading EP 0x82 ...\n", i);

        std::vector< uint8_t > raw(static_cast<size_t>((synaptics::SensorCaptureBuilder::kCalibFrames * lpf + 1) * bpl));
        uint32_t got = 0;
        int rc = x280usb_read(usb_, pipeData_, raw.data(), static_cast<uint32_t>(raw.size()), &got, 5000, 10000);
        fprintf(stderr, "[cal] iter %d: read EP 0x82 rc=%d got=%u\n", i, rc, got);
        if (rc != X280USB_OK || static_cast< int >(got) < frameSize * 2) {
            if (err) *err = "Calibration bulk read insufficient data";
            return false;
        }
        raw.resize(got);
        auto cooked = synaptics::SensorCaptureBuilder::averageCalib(raw, lpf);
        if (cooked.empty()) {
            if (err) *err = "Calibration average failed";
            return false;
        }
        calibData_ = synaptics::SensorCaptureBuilder::processCalibResults(cooked, calibData_);
    }
    drainInterrupts(400);
    return !calibData_.empty();
}

bool NTIDSynapticsSensor::open(const NTIDSensorInitOptions &options,
                               const NTIDSensorCallbacks &callbacks,
                               std::string *errorOut) {
    close();
    std::lock_guard<std::mutex> lock(ioMutex_);
    initOptions_ = options;
    callbacks_ = callbacks;

    std::string optProd = options.driverOption("product_name");
    std::string optSer = options.driverOption("serial_number");
    if (!optProd.empty()) productName_ = optProd;
    if (!optSer.empty()) pairingSerial_ = optSer;

    fprintf(stderr, "[step 1] find USB...\n"); int rc = X280USB_ERR_NOT_FOUND;
    for (int attempt = 0; attempt < 10; ++attempt) {
        rc = x280usb_find(kSynapticsVID, kSynapticsPID, &usb_);
        if (rc == X280USB_OK && usb_) break;
        usleep(200000);
    }
    if (rc != X280USB_OK || !usb_) {
        if (errorOut) *errorOut = "Synaptics 06cb:009a not found";
        return false;
    }

    char serBuf[64] = {0};
    if (x280usb_get_serial(usb_, serBuf, sizeof(serBuf)) == X280USB_OK) {
        serial_ = serBuf;
    }

    fprintf(stderr, "[step 2] usb_open...\n"); rc = x280usb_open(usb_);
    if (rc != X280USB_OK) {
        if (errorOut) *errorOut = std::string("x280usb_open failed: ") + x280usb_strerror(rc);
        close();
        return false;
    }

    X280USBIdentity id{};
    if (x280usb_get_identity(usb_, &id) == X280USB_OK && id.currentConfiguration == 0) {
        x280usb_set_configuration(usb_, 1);
        usleep(100000);
    }

    fprintf(stderr, "[step 3] claim_interface...\n"); for (int attempt = 0; attempt < 10; ++attempt) {
        rc = x280usb_claim_interface(usb_, 0);
        if (rc == X280USB_OK) break;
        usleep(200000);
    }
    if (rc != X280USB_OK) {
        if (errorOut) *errorOut = std::string("claim_interface failed: ") + x280usb_strerror(rc);
        close();
        return false;
    }

    X280USBPipe pipes[32];
    int pipeCount = 0;
    rc = x280usb_scan_pipes(usb_, pipes, 32, &pipeCount);
    if (rc != X280USB_OK || pipeCount <= 0) {
        if (errorOut) *errorOut = "Failed to enumerate USB pipes";
        close();
        return false;
    }

    pipeOut_ = x280usb_pipe_for_endpoint(usb_, kEPCmdOut);
    pipeIn_  = x280usb_pipe_for_endpoint(usb_, kEPRespIn);
    pipeData_ = x280usb_pipe_for_endpoint(usb_, kEPDataIn);
    pipeInt_ = x280usb_pipe_for_endpoint(usb_, kEPIntIn);

    for (int i = 0; i < pipeCount; ++i) {
        if (pipes[i].endpointAddress == kEPIntIn && pipes[i].maxPacketSize > 0) {
            intMaxPacket_ = pipes[i].maxPacketSize;
        }
    }

    std::vector<uint8_t> rx;
    fprintf(stderr, "[step 4] initHardcoded9A...\n");
    { std::vector<uint8_t> tmp; sendRawCommand({0x01}, tmp, nullptr); sendRawCommand({0x19}, tmp, nullptr); }
    if (!sendRawCommand(synaptics::blobs::kInitHardcoded9A, rx, errorOut) ||
        rx.size() < 2 || u16le(rx, 0) != 0) {
        if (errorOut && errorOut->empty()) *errorOut = "Boot capsule rejected";
        x280usb_reset_device(usb_);
        close();
        return false;
    }

    fprintf(stderr, "[step 5] readTLSFlash...\n"); if (!sendRawCommand(synaptics::TLSFlash::readTLSFlashCommand(), rx, errorOut)) {
        close();
        return false;
    }
    uint16_t flashSt = 0;
    std::vector<uint8_t> flashData;
    if (!synaptics::TLSFlash::unwrapReadFlashResponse(rx, flashSt, flashData, errorOut) || flashSt != 0) {
        if (errorOut && errorOut->empty()) *errorOut = "Read TLS flash failed";
        close();
        return false;
    }

    std::vector<synaptics::FlashBlock> blocks;
    synaptics::ServerECDH serverECDH;
    synaptics::HostKey hostKey;
    if (!synaptics::TLSFlash::parseChain(flashData, blocks, errorOut) ||
        !synaptics::TLSFlash::recoverMaterial(blocks, productName_, pairingSerial_, serverECDH, hostKey, errorOut)) {
        close();
        return false;
    }

    synaptics::TLSSession::HandledResponse hResp;
    fprintf(stderr, "[step 6] TLS exchange 1...\n"); if (!sendRawCommand(tls_.beginExchange1(), rx, errorOut) ||
        !tls_.handleResponse(rx, hResp, errorOut) ||
        !tls_.makeKeys(serverECDH, errorOut)) {
        close();
        return false;
    }

    std::vector<uint8_t> ex2;
    fprintf(stderr, "[step 7] TLS exchange 2...\n"); if (!tls_.exchange2(hostKey, ex2, errorOut) ||
        !sendRawCommand(ex2, rx, errorOut) ||
        !tls_.handleResponse(rx, hResp, errorOut) ||
        !tls_.handshakeComplete()) {
        if (errorOut && errorOut->empty()) *errorOut = "TLS handshake failed";
        close();
        return false;
    }

    std::vector<uint8_t> fb;
    fprintf(stderr, "[step 8] get_factory_bits...\n"); if (!sendAppChecked({0x6f, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, fb, errorOut) || fb.size() < 8) {
        close();
        return false;
    }
    uint32_t entries = u32le(fb, 4);
    size_t pos = 8;
    fcv_.clear();
    for (uint32_t i = 0; i < entries && pos + 12 <= fb.size(); ++i) {
        uint16_t len = u16le(fb, pos + 4);
        uint16_t subtag = u16le(fb, pos + 8);
        pos += 12;
        if (pos + len > fb.size()) break;
        if (subtag == 3 && len > 4) {
            fcv_.assign(fb.begin() + pos + 4, fb.begin() + pos + len);
        }
        pos += len;
    }
    if (fcv_.empty()) {
        if (errorOut) *errorOut = "Missing subtag 3 factory calibration values";
        close();
        return false;
    }

    fprintf(stderr, "[step 9] calibrateSensor...\n"); if (!calibrateSensor(errorOut)) {
        close();
        return false;
    }

    open_ = true;
    log("Opened and calibrated successfully");
        {
    }
    fprintf(stderr, "[synaptics] Opened and calibrated successfully\n");
    return true;
}

void NTIDSynapticsSensor::stopWorker() {
    cancelRequested_.store(true);
    if (usb_ && pipeInt_ != 0) x280usb_abort_pipe(usb_, pipeInt_);
    if (!worker_.joinable())
        return;
    // Không bao giờ tự join chính mình: đường wake có thể chạm tới đây từ worker.
    if (workerTidValid_.load() && workerTid_ == std::this_thread::get_id()) {
        fprintf(stderr, "[wake] stopWorker() called from worker thread - exiting for a clean restart\n");
        fflush(stderr);
        _exit(1);
    }
    // Join có giới hạn: sau wake USB read có thể kẹt và join() từng treo daemon.
    for (int i = 0; i < 30 && !workerDone_.load(); ++i)   // 30 x 100ms = 3s
        usleep(100000);
    if (!workerDone_.load()) {
        fprintf(stderr, "[wake] worker still alive after 3s - exiting so launchd restarts ntidd\n");
        fflush(stderr);
        _exit(1);
    }
    worker_.join();
    workerTidValid_.store(false);
}

void NTIDSynapticsSensor::close() {
    stopWorker();
    // KHONG gui 0x04/0x05: do la lenh reboot firmware, moi lan close lai
    // lam kernel bao terminated -> deactivate -> close -> lap vo han.
    open_ = false;
    if (usb_) {
        x280usb_close(usb_);
        x280usb_release(usb_);
        usb_ = nullptr;
    }
    pipeOut_ = pipeIn_ = pipeData_ = pipeInt_ = 0;
}

// touch/xoa marker de watchdog biet dang ngu
static void ntid_mark_sleeping(bool on) {
    if (on) (void)system("/usr/bin/touch /var/run/ntidd.sleeping 2>/dev/null");
    else    (void)system("/bin/rm -f /var/run/ntidd.sleeping 2>/dev/null");
}
// USBDeviceReEnumerate chi chay khi device da open
static bool ntid_reenum_once() {
    X280USBHandle *h = nullptr;
    if (x280usb_find(kSynapticsVID, kSynapticsPID, &h) != X280USB_OK || !h) return false;
    bool ok = false;
    if (x280usb_open(h) == X280USB_OK) ok = (x280usb_reset_device(h) == X280USB_OK);
    x280usb_close(h); x280usb_release(h);
    fprintf(stderr, "[wake] re-enumerate: %s\n", ok ? "da gui" : "that bai"); fflush(stderr);
    return ok;
}
void NTIDSynapticsSensor::hardClose() {
    // Teardown khong dieu kien cho sleep/wake: khong gui lenh app (0x04/0x05),
    // abort pipe truoc de go block, dong interface roi nha handle du buoc truoc loi.
    if (usb_) {
        if (pipeInt_ != 0) x280usb_abort_pipe(usb_, pipeInt_);
        if (pipeIn_ != 0)  x280usb_abort_pipe(usb_, pipeIn_);
        if (pipeOut_ != 0) x280usb_abort_pipe(usb_, pipeOut_);
    }
    stopWorker();
    open_ = false;
    if (usb_) { x280usb_close(usb_); x280usb_release(usb_); usb_ = nullptr; }
    pipeOut_ = pipeIn_ = pipeData_ = pipeInt_ = 0;
}


namespace {
// Timing instrumentation: wall-clock stamp so ntidd.log lines can be aligned
// with a concurrent `log stream` capture (stderr has no timestamps of its own).
const char *ntidTs() {
    using namespace std::chrono;
    static thread_local char buf[16];
    auto now = system_clock::now();
    time_t t = system_clock::to_time_t(now);
    int ms = static_cast<int>(duration_cast<milliseconds>(now.time_since_epoch()).count() % 1000);
    struct tm tmv;
    localtime_r(&t, &tmv);
    snprintf(buf, sizeof(buf), "%02d:%02d:%02d.%03d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec, ms);
    return buf;
}
} // namespace

static bool gLedSuppressed = false;   // an idle window passed: arm quietly, LED dark

namespace {
// Đọc chính sách đèn từ file, đổi không cần build lại.
constexpr const char *kLedStartGlow = "off";     // payload luc arm: tat
constexpr const char *kLedEndGlow = "off";       // payload luc ket thuc: tat
constexpr const char *kLedFingerLight = "1";     // 1 = nhay mau khi cham
constexpr const char *kLedFingerColor = "pink";  // 40/40/80/80
constexpr const char *kLedFingerMs = "150";
constexpr const char *kLedResultOk = "white";
constexpr const char *kLedResultFail = "red";    // 00/00/ff/ff
constexpr const char *kLedResultMs = "500";
constexpr const char *kLedKeeperMs = "0";        // khong gui lai payload tat

std::string ledCfg(const char *key, const char *fallback) {
    const std::string k(key);
    if (k == "start_glow") return kLedStartGlow;
    if (k == "end_glow") return kLedEndGlow;
    if (k == "finger_light") return kLedFingerLight;
    if (k == "finger_color") return kLedFingerColor;
    if (k == "finger_ms") return kLedFingerMs;
    if (k == "result_ok") return kLedResultOk;
    if (k == "result_fail") return kLedResultFail;
    if (k == "result_ms") return kLedResultMs;
    if (k == "led_keeper_ms") return kLedKeeperMs;
    return std::string(fallback);
}

} // namespace

int ledMs(const std::string &s, int dflt, int maxMs) {
    int v = 0;
    bool any = false;
    for (char c : s) {
        if (c < '0' || c > '9') break;
        v = v * 10 + (c - '0');
        any = true;
    }
    if (!any) return dflt;
    return v > maxMs ? maxMs : v;
}

void NTIDSynapticsSensor::ledPreset(const std::string &name, std::vector<uint8_t> &dummy) {
    // Các payload đo được trên máy này: off, white, red, pink, amber, hotpink.
    std::vector<uint8_t> p = synaptics::blobs::kGlowStartScan;
    if (name == "off" || name == "0" || name.empty()) {
        p = synaptics::blobs::kGlowEndScan;
    } else if (p.size() > 22) {
        if (name == "red") {
            p[17] = 0x00; p[18] = 0x00; p[21] = 0xff; p[22] = 0xff;      // đỏ mạnh
        } else if (name == "pink") {
            p[17] = 0x40; p[18] = 0x40; p[21] = 0x80; p[22] = 0x80;      // hồng
        } else if (name == "amber") {
            p[17] = 0x20; p[18] = 0x20; p[21] = 0xff; p[22] = 0xff;      // cam Windows
        } else if (name == "hotpink") {
            p[17] = 0xa0; p[18] = 0xa0; p[21] = 0xff; p[22] = 0xff;      // hồng đậm
        }
    }
    fprintf(stderr, "[%s] [led] preset %s\n", ntidTs(), name.c_str());
    sendAppChecked(p, dummy, nullptr);
}

void NTIDSynapticsSensor::ledPulse(const std::string &name, const std::string &msStr) {
    // Nháy rồi lấy lại ngay: không để script sáng nằm lại, vì chính nó làm firmware
    // cảm biến chạy animation trắng theo chu kỳ.
    std::vector<uint8_t> dummy;
    ledPreset(name, dummy);
    usleep(static_cast<useconds_t>(ledMs(msStr, 150, 3000)) * 1000);
    ledPreset("off", dummy);
}

void NTIDSynapticsSensor::ledFlash(const std::string &name) {
    // Báo kết quả sau khi đã gửi kết quả cho hệ thống, nên không làm chậm mở khoá.
    ledPulse(name, ledCfg("result_ms", "500"));
}

void NTIDSynapticsSensor::ledScript(bool startScript, std::vector<uint8_t> &dummy, bool lit) {
    if (lit) {
        // Chạm: nháy màu chạm rồi tắt.
        if (ledCfg("finger_light", "1") == "0") {
            return;
        }
        ledPulse(ledCfg("finger_color", "pink"), ledCfg("finger_ms", "150"));
        return;
    }
    const std::string mode = ledCfg(startScript ? "start_glow" : "end_glow", "off");
    if (mode == "skip") {
        return;
    }
    if (mode == "off" || mode == "send") {
        ledPreset(mode == "off" ? "off" : "white", dummy);
        return;
    }
    std::vector<uint8_t> payload = synaptics::blobs::kGlowStartScan;
    if (payload.size() > 18) {
        payload[17] = 0;
        payload[18] = 0;
    }
    if (mode == "dark") {
        const size_t extra[] = {5, 6, 21, 22, 45, 46};
        for (size_t i : extra) {
            if (i < payload.size()) payload[i] = 0;
        }
    }
    sendAppChecked(payload, dummy, nullptr);
}

bool NTIDSynapticsSensor::captureOnce(synaptics::CaptureMode mode, bool &shortTouchOut, std::string *err) {
    shortTouchOut = false;
    auto capT0 = std::chrono::steady_clock::now();
    // open() goi close() -> stopWorker() -> join(worker), nen KHONG duoc goi tu
    // thread worker (se tu join chinh no). Viec mo lai thuoc ve handleWake().
    if (!open_) {
        if (err) *err = "sensor closed (waiting for wake reopen)";
        return false;
    }
    // Sleep/wake lam capture dang arm tro nen vo nghia: nho lai moc nay de biet.
    const uint64_t wakeSeq = wakeSeq_.load();
    auto capMs = [&]() -> long long {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - capT0).count();
    };
    fprintf(stderr, "[%s] [cap +0ms] capture entry\n", ntidTs());
    drainInterrupts(300);

    std::vector<uint8_t> dummy;
    ledScript(true, dummy);

    auto cmd02 = synaptics::SensorCaptureBuilder::buildCmd02(mode, fcv_, calibData_);
    if (!sendAppChecked(cmd02, dummy, err)) {
        ledScript(false, dummy);
        return false;
    }
    fprintf(stderr, "[%s] [cap +%lldms] armed (glow+cmd02)\n", ntidTs(), capMs());

    // Reference: only enroll has time budgets; identify/presence waits as long
    // as the caller (no 60 s cut-off for match/presence detect).
    const int budgetMs = (mode == synaptics::CaptureMode::Enroll) ? 90000 : -1;
    // 1. ... but "as long as the caller" meant forever: the caller is biometrickitd,
    // and it keeps the op open for minutes after the last authentication. The sensor
    // and its LED therefore stayed armed with nobody in front of them. Identify and
    // presence now give up after an idle window and let the worker back off.
    // 3 s, not 8: the LED has to look "off" the moment nobody is there. Losing the
    // waiting glow early costs nothing now that a finger-down re-lights it.
    const int idleBudgetMs = (mode == synaptics::CaptureMode::Enroll) ? -1 : -1;
    auto armTime = std::chrono::steady_clock::now();
    bool sawStart = false, sawDone = false, fingerDownSent = false;
    bool liftPromptSent = false;
    int preArmRestarts = 0;
    int staleTotal = 0;

    // Thoi diem bat mau cham. Den sang mai chi vi khong con moc tat, nen co moc an toan.
    std::chrono::steady_clock::time_point ledPinkT0{};
    while (!sawDone && !cancelRequested_.load()) {
        if (wakeSeq_.load() != wakeSeq) {
            fprintf(stderr, "[%s] [cap +%lldms] he thong vua wake -> huy capture de arm lai\n",
                    ntidTs(), capMs());
            sendAppChecked({0x04}, dummy, nullptr);
            ledScript(false, dummy);
            if (err) *err = "aborted: system woke up";
            return false;
        }
        if (ledPinkT0 != std::chrono::steady_clock::time_point{}) {
            const long long held =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - ledPinkT0).count();
            if (held >= ledMs(ledCfg("finger_max_ms", "2000"), 200, 10000)) {
                ledPreset("off", dummy);
                ledPinkT0 = std::chrono::steady_clock::time_point{};
            }
        }
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - armTime).count();
        if (idleBudgetMs > 0 && elapsed > idleBudgetMs && !fingerDownSent) {
            // Nobody touched the sensor inside the window: stop the acquisition and put
            // the LED out instead of glowing at an empty desk.
            gLedSuppressed = true;
            sendAppChecked({0x04}, dummy, nullptr);
            ledScript(false, dummy);
            if (err) *err = "idle: no finger inside the idle window";
            return false;
        }
        if (budgetMs > 0 && elapsed > budgetMs) {
            sendAppChecked({0x04}, dummy, nullptr);
            if (fingerDownSent && callbacks_.onFingerUp) callbacks_.onFingerUp();
            ledScript(false, dummy);
            if (err) *err = "Capture timed out";
            return false;
        }

        std::vector<uint8_t> ev;
        if (!waitInterrupt(ev, 250, nullptr) || ev.empty()) continue;

        if (ev[0] == 0x00 && !sawStart) {
            sawStart = true;
            fprintf(stderr, "[%s] [cap +%lldms] arm-confirm 0x00\n", ntidTs(), capMs());
        } else if (ev[0] == 0x02) {
            if (!sawStart) {
                sendAppChecked({0x04}, dummy, nullptr);
                drainInterrupts(250);
                preArmRestarts++;
                staleTotal++;
                fprintf(stderr, "[capture] stale arm (this=%d total=%d): finger already on sensor, re-arming\n",
                        preArmRestarts, staleTotal);
                if (!liftPromptSent && callbacks_.onCaptureFeedback) {
                    liftPromptSent = true;
                    callbacks_.onCaptureFeedback(activeOpId_.load(), NTIDCaptureFeedback::LiftFinger);
                }
                if (staleTotal >= 30) {
                    if (err) *err = "finger kept resting on sensor during re-arm (30 stale arms)";
                    return false;
                }
                if (preArmRestarts >= 5) {
                    usleep(3000000);
                    fprintf(stderr, "[%s] [cap +%lldms] 3s backoff done\n", ntidTs(), capMs());
                    preArmRestarts = 0;
                }
                ledScript(true, dummy);
                if (!sendAppChecked(cmd02, dummy, err)) return false;

                armTime = std::chrono::steady_clock::now();
                continue;
            }
            preArmRestarts = 0;
            if (!fingerDownSent && ledCfg("finger_light", "1") != "0") {
                // Cham: giu mau cham cho toi khi co ket qua xac thuc.
                const std::string holdColor = ledCfg("finger_color", "pink");
                if (!holdColor.empty() && holdColor != "off") {
                    ledPreset(holdColor, dummy);
                    ledPinkT0 = std::chrono::steady_clock::now();
                }
            }
            if (!fingerDownSent) {
                fingerDownSent = true;
                fprintf(stderr, "[%s] [cap +%lldms] finger-down 0x02\n", ntidTs(), capMs());
                if (callbacks_.onFingerDown) callbacks_.onFingerDown();
            }
        } else if (ev[0] == 0x03 && ev.size() > 2 && (ev[2] & 0x04) != 0) {
            sawDone = true;
            fprintf(stderr, "[%s] [cap +%lldms] scan-done 0x03&0x04\n", ntidTs(), capMs());
            if (fingerDownSent && callbacks_.onFingerUp) callbacks_.onFingerUp();
        }
    }

    if (cancelRequested_.load()) {
        sendAppChecked({0x04}, dummy, nullptr);
        if (fingerDownSent && callbacks_.onFingerUp) callbacks_.onFingerUp();
        ledScript(false, dummy);
        if (err) *err = "Cancelled";
        return false;
    }

    // Reference: a scan that never saw the 0x00 arm-confirm is not a scan -
    // reject it so an empty image is never folded into the enrollment.
    if (!sawStart) {
        fprintf(stderr, "[%s] [cap +%lldms] FAIL no arm-confirm (finger already on sensor)\n", ntidTs(), capMs());
        sendAppChecked({0x04}, dummy, nullptr);
        if (err) *err = "completed without start event 0x00 (finger already on the sensor)";
        return false;
    }

    std::vector<uint8_t> rsp;
    bool ok51 = sendAppCommand({0x51, 0x00, 0x20, 0x00, 0x00}, rsp, err);
    sendAppChecked({0x04}, dummy, nullptr);
    // Reference reads EP 0x82 after every capture (best-effort, about 1 s
    // when empty); a frame left unread can back-pressure the next capture.
    if (mode == synaptics::CaptureMode::Enroll) {
    {
        std::vector<uint8_t> bulk(4096);
        uint32_t got = 0;
        auto bulkT0 = std::chrono::steady_clock::now();
        // Measured (patch_timing): the old (1000,2000) wait cost a flat 2000 ms
        // on EVERY capture with got=0 - two thirds of the touch-to-auth latency.
        // Identify scans leave nothing queued on EP0x82; a pending frame still
        // returns immediately, so drain in a short loop and stop at first empty.
        do {
            got = 0;
            x280usb_read(usb_, pipeData_, bulk.data(), static_cast<uint32_t>(bulk.size()), &got, 50, 100);
        } while (got > 0);
        fprintf(stderr, "[%s] [cap +%lldms] bulk EP0x82 got=%u took=%lldms\n", ntidTs(), capMs(),
                (unsigned)got,
                (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - bulkT0).count());
    }
    }

    if (!ok51 || rsp.size() < 18) {
        if (err && err->empty()) *err = "Short prg_status2";
        return false;
    }

    uint16_t st = u16le(rsp, 0);
    if (st == 0x0007) {
        shortTouchOut = true;
        if (err) *err = "Touch too short";
        return false;
    }
    if (st != 0) {
        char buf[64]; snprintf(buf, sizeof(buf), "prg_status2 error 0x%04x", st);
        if (err) *err = buf;
        return false;
    }

    uint32_t scanErr = u32le(rsp, 14);
    if (scanErr != 0) {
        char buf[64]; snprintf(buf, sizeof(buf), "Scan quality error 0x%08x", scanErr);
        if (err) *err = buf;
        return false;
    }
    fprintf(stderr, "[%s] [cap +%lldms] capture OK (status+scan clean)\n", ntidTs(), capMs());
    return true;
}

// ---------------------------------------------------------------------------
// 2. on-demand reopen
//
// The sensor is closed on system sleep and reopened by handleWake(), which only runs
// on the system-power notification. Coming back from display sleep, or a reopen that
// failed its three attempts, left open_ false and every later arm failed with
// "Not open" until something else poked the daemon -- which is what "the sensor does
// not come back until I press a key" looks like from the outside.
bool NTIDSynapticsSensor::startEnroll(uint64_t opId, uint32_t uid, const uint8_t identityUUID[16], std::string *errorOut) {
    if (!ensureOpen(errorOut))
        return false;
    stopWorker();
    activeOpId_.store(opId);
    cancelRequested_.store(false);
    enrollContinueFlag_.store(true);
    fprintf(stderr, "[synaptics] startEnroll op=%llu uid=%u\n",
            (unsigned long long)opId, uid);
    std::vector<uint8_t> uuidVec(identityUUID, identityUUID + 16);
    worker_ = std::thread(&NTIDSynapticsSensor::runEnrollWorker, this, opId, uid, std::move(uuidVec));
    return true;
}

bool NTIDSynapticsSensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!ensureOpen(errorOut))
        return false;
    if (activeOpId_.load() != opId) return false;
    enrollContinueFlag_.store(true);
    return true;
}

bool NTIDSynapticsSensor::startMatch(uint64_t opId, const std::vector<NTIDIdentityBlob> &gallery, bool extendEnroll, bool, std::string *errorOut) {
    if (!open_) {
        // Cam bien chua mo: giu arm lai thay vi bao loi (macOS chi arm 1 lan).
        {
            std::lock_guard<std::mutex> ag(pendingMutex_);
            hasPendingArm_ = true;
            pendingArmType_ = 1;
            pendingArmOp_ = opId;
        pendingArmGallery_ = gallery;
        pendingArmExtend_ = extendEnroll;
        }
        fprintf(stderr, "[wake] arm den truoc: startMatch op=%llu (cam bien chua mo)\n",
                (unsigned long long)opId);
        fflush(stderr);
        // Thu mo ngay tai day de arm chay duoc, khong doi vong wake.
        {
            std::unique_lock<std::timed_mutex> wl(wakeMutex_, std::defer_lock);
            if (wl.try_lock_for(std::chrono::milliseconds(4000)) && !open_) {
                std::string e2;
                NTIDSensorInitOptions o2 = initOptions_;
                NTIDSensorCallbacks c2 = callbacks_;
                const bool opened2 = this->open(o2, c2, &e2);
                wl.unlock();
                if (opened2) {
                    fprintf(stderr, "[wake] arm den: mo xong, chay arm ngay\n");
                    fflush(stderr);
                    this->armPendingIfAny();
                } else {
                    fprintf(stderr, "[wake] arm den: mo that bai (%s) - cho vong wake\n",
                            e2.c_str());
                    fflush(stderr);
                }
            }
        }
        return true;
    }
    if (!ensureOpen(errorOut))
        return false;
    stopWorker();
    activeOpId_.store(opId);
    cancelRequested_.store(false);
    fprintf(stderr, "[synaptics] startMatch op=%llu gallery=%zu\n",
            (unsigned long long)opId, gallery.size());
    // A match is a real authentication request: let the LED glow again even if a
    // long-lived presence op had put it to sleep.
    gLedSuppressed = false;
    if (extendEnroll) {
        // Phase-2 of macOS's two-part enrollment (BM match with
        // BM_MATCH_INIT_FLAG_EXTEND_ENROLL): keep capturing the finger's
        // edges instead of running an Identify match -- the sensor emits
        // enroll events there, so the match loop only ever sees
        // "not recognised" and dies after kMaxMatchFails.
        if (gallery.empty()) {
            if (errorOut) *errorOut = "extend-enroll: target identity not found in store";
            fprintf(stderr, "[synaptics] extend rejected: target identity missing\n");
            return false;
        }
        fprintf(stderr, "[synaptics] startExtend op=%llu uid=%u\n",
                (unsigned long long)opId, gallery.front().uid);
        worker_ = std::thread(&NTIDSynapticsSensor::runExtendWorker, this, opId, gallery);
        return true;
    }
    worker_ = std::thread(&NTIDSynapticsSensor::runMatchWorker, this, opId, gallery);
    return true;
}

bool NTIDSynapticsSensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!open_) {
        // Cam bien chua mo: giu arm lai thay vi bao loi (macOS chi arm 1 lan).
        {
            std::lock_guard<std::mutex> ag(pendingMutex_);
            hasPendingArm_ = true;
            pendingArmType_ = 2;
            pendingArmOp_ = opId;
        }
        fprintf(stderr, "[wake] arm den truoc: startPresence op=%llu (cam bien chua mo)\n",
                (unsigned long long)opId);
        fflush(stderr);
        // Thu mo ngay tai day de arm chay duoc, khong doi vong wake.
        {
            std::unique_lock<std::timed_mutex> wl(wakeMutex_, std::defer_lock);
            if (wl.try_lock_for(std::chrono::milliseconds(4000)) && !open_) {
                std::string e2;
                NTIDSensorInitOptions o2 = initOptions_;
                NTIDSensorCallbacks c2 = callbacks_;
                const bool opened2 = this->open(o2, c2, &e2);
                wl.unlock();
                if (opened2) {
                    fprintf(stderr, "[wake] arm den: mo xong, chay arm ngay\n");
                    fflush(stderr);
                    this->armPendingIfAny();
                } else {
                    fprintf(stderr, "[wake] arm den: mo that bai (%s) - cho vong wake\n",
                            e2.c_str());
                    fflush(stderr);
                }
            }
        }
        return true;
    }
    if (!ensureOpen(errorOut))
        return false;
    stopWorker();
    activeOpId_.store(opId);
    cancelRequested_.store(false);
    fprintf(stderr, "[synaptics] startPresence op=%llu\n", (unsigned long long)opId);
    worker_ = std::thread(&NTIDSynapticsSensor::runMatchWorker, this, opId, std::vector<NTIDIdentityBlob>{});
    return true;
}

void NTIDSynapticsSensor::armPendingIfAny() {
    // Arm cua macOS den truoc khi cam bien mo xong (chi gui 1 lan sau wake).
    int type = 0;
    uint64_t opId = 0;
    std::vector<NTIDIdentityBlob> gallery;
    bool extend = false;
    {
        std::lock_guard<std::mutex> g(pendingMutex_);
        if (!hasPendingArm_)
            return;
        type = pendingArmType_;
        opId = pendingArmOp_;
        gallery = pendingArmGallery_;
        extend = pendingArmExtend_;
        hasPendingArm_ = false;
        pendingArmType_ = 0;
        pendingArmOp_ = 0;
        pendingArmGallery_.clear();
        pendingArmExtend_ = false;
    }
    if (!open_) {
        // Van chua mo duoc: tra lai hang doi de lan sau thu tiep.
        std::lock_guard<std::mutex> g(pendingMutex_);
        hasPendingArm_ = true;
        pendingArmType_ = type;
        pendingArmOp_ = opId;
        pendingArmGallery_ = gallery;
        pendingArmExtend_ = extend;
        return;
    }
    if (type == 1) {
        fprintf(stderr, "[wake] chay arm den: match op=%llu gallery=%zu\n",
                (unsigned long long)opId, gallery.size());
        fflush(stderr);
        (void)this->startMatch(opId, gallery, extend, false, nullptr);
    } else if (type == 2) {
        fprintf(stderr, "[wake] chay arm den: presence op=%llu\n", (unsigned long long)opId);
        fflush(stderr);
        (void)this->startPresenceDetect(opId, nullptr);
    }
}

void NTIDSynapticsSensor::cancelOperation(uint64_t opId) {
    if (opId == 0 || activeOpId_.load() == opId) {
        fprintf(stderr, "[synaptics] cancelOperation op=%llu active=%llu\n",
                (unsigned long long)opId, (unsigned long long)activeOpId_.load());
        cancelRequested_.store(true);
        if (usb_ && pipeInt_ != 0) x280usb_abort_pipe(usb_, pipeInt_);
    }
}

void NTIDSynapticsSensor::onIdentityRemoved(uint32_t uid, const uint8_t identityUUID[16], const std::vector<uint8_t> &templateBlob) {
    fprintf(stderr, "[synaptics] identity removed uid=%u\n", uid);
    if (!open_) return;
    stopWorker();
    synaptics::TemplateDB db([this](const std::vector<uint8_t> &p, std::vector<uint8_t> &r, std::string *e) {
        return this->sendAppCommand(p, r, e);
    });
    if (templateBlob.size() >= 4 && templateBlob[0] == 0x53 && templateBlob[1] == 0x59) {
        db.deleteRecord(u16le(templateBlob, 2), nullptr);
        return;
    }
    uint16_t stgId = 0; bool found = false; synaptics::UserRecord usr{};
    if (db.getOrCreateStorage(stgId, nullptr) && db.findUser(uid, identityUUID, stgId, found, usr, nullptr) && found) {
        for (const auto &f : usr.fingers) db.deleteRecord(f.dbid, nullptr);
    }
}

void NTIDSynapticsSensor::prepareForSleep() {
    // Chay tren power queue: phai xong TRUOC IOAllowPowerChange.
    // Lay wakeMutex_ de khong chen ngang mot lan open() dang chay.
    std::unique_lock<std::timed_mutex> lock(wakeMutex_, std::defer_lock);
    (void)lock.try_lock_for(std::chrono::milliseconds(3000));
    fprintf(stderr, "[wake] pid=%d prepareForSleep - dong cam bien\n", (int)getpid());
    fflush(stderr);
    uint64_t opId = activeOpId_.load();
    if (opId != 0 && callbacks_.onEnrollFailed)
        callbacks_.onEnrollFailed(opId, "system sleep");
    asleep_.store(true);
    ntid_mark_sleeping(true);
    hardClose();
}

bool NTIDSynapticsSensor::ensureOpen(std::string *errorOut) {
    // Mọi request (startEnroll/startMatch/startPresenceDetect) đi qua đây: nếu
    // phiên cảm biến đã đóng thì mở lại; không mở được thì trả process cho
    // launchd để request sau chắc chắn gặp daemon đang chạy.
    std::unique_lock<std::timed_mutex> wakeLock(wakeMutex_, std::defer_lock);
    if (wakeLock.try_lock_for(std::chrono::milliseconds(4000)))
        ;
    else {
        // Đang dò lại cảm biến sau wake: chờ nốt thay vì trả lỗi ngay, để lần
        // chạm vân tay đầu tiên sau wake vẫn thành công.
        for (int i = 0; i < 20 && wakePending_.load() && !open_; ++i)
            usleep(100000);
        if (!open_) {
            if (errorOut) *errorOut = "sensor busy (wake readiness in progress)";
            return false;
        }
    }
    if (open_)
        return true;
    fprintf(stderr, "[wake] sensor not open - attempting lazy reopen\n");
    NTIDSensorInitOptions opts = initOptions_;
    NTIDSensorCallbacks cbs = callbacks_;
    std::string err;
    for (int attempt = 1; attempt <= 3; ++attempt) {
        if (open(opts, cbs, &err)) {
            fprintf(stderr, "[wake] lazy reopen OK (attempt %d)\n", attempt);
            return true;
        }
        fprintf(stderr, "[wake] lazy reopen attempt %d failed: %s\n", attempt, err.c_str());
        usleep(500000);
    }
    if (errorOut) *errorOut = "Not open (reopen failed: " + err + ")";
    fprintf(stderr, "[ready] sensor unavailable after 3 reopen attempts - exiting so launchd restarts ntidd\n");
    fflush(stderr);
    _exit(1);
}

void NTIDSynapticsSensor::wakeRecoveryLoop(NTIDSensorInitOptions opts, NTIDSensorCallbacks cbs, uint64_t gen) {
    const auto t0 = std::chrono::steady_clock::now();
    const int kAttempts = 6;
    static const int kDelayMs[kAttempts] = {300, 500, 800, 1200, 2000, 3000};
    int consecutive = 0;

    for (int attempt = 1; attempt <= kAttempts; ++attempt) {
        if (wakeGen_.load() != gen)
            gen = wakeGen_.load();
        usleep(kDelayMs[attempt - 1] * 1000);

        std::unique_lock<std::timed_mutex> lock(wakeMutex_, std::defer_lock);
        if (!lock.try_lock_for(std::chrono::milliseconds(3000)))
            continue;
        if (open_) {
            // Da co duong khac (lenh arm cua macOS) mo xong: giu nguyen.
            lock.unlock();
            asleep_.store(false);
            wakePending_.store(false);
            const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - t0).count();
            fprintf(stderr, "[wake] pid=%d sensor da mo boi duong arm - khong mo lai (%lldms)\n",
                    (int)getpid(), ms);
            fflush(stderr);
            this->armPendingIfAny();
            return;
        }

        std::string err;
        const bool opened = open(opts, cbs, &err);
        lock.unlock();

        if (opened) {
            const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - t0).count();
            asleep_.store(false);
            ntid_mark_sleeping(false);
            wakePending_.store(false);
            fprintf(stderr, "[wake] pid=%d sensor ready after %lldms (attempt %d)\n",
                    (int)getpid(), ms, attempt);
            fflush(stderr);
            this->armPendingIfAny();
            return;
        }
        fprintf(stderr, "[wake] attempt %d failed: %s\n", attempt, err.c_str());
        fflush(stderr);
        consecutive++;

        if (err.find("ExclusiveAccess") != std::string::npos ||
            err.find("already owns") != std::string::npos) {
            fprintf(stderr, "[wake] client khac dang giu thiet bi - cho them\n");
            fflush(stderr);
            usleep(2000000);
            continue;
        }
        if (consecutive == 3 && ntid_reenum_once())
            usleep(2500000);
    }
    wakePending_.store(false);
    fprintf(stderr, "[wake] pid=%d chua mo duoc sau %d lan - se mo lai khi co lenh arm\n",
            (int)getpid(), kAttempts);
    fflush(stderr);
}

void NTIDSynapticsSensor::handleWake() {
    // Tren lifecycleQueue (serial). Nguyen tac: duong wake KHONG BAO GIO dong
    // cam bien. macOS chi arm MOT lan sau wake; dong lai = mat arm vinh vien.
    // Viec dong da do prepareForSleep() lo (dong bo, truoc khi may ngu).
    const uint64_t gen = ++wakeGen_;
    asleep_.store(false);

    if (open_) {
        fprintf(stderr, "[wake] pid=%d gen=%llu - cam bien dang mo - khong dong, chi arm lai\n",
                (int)getpid(), static_cast<unsigned long long>(gen));
        fflush(stderr);
        this->armPendingIfAny();
        return;
    }

    wakePending_.store(true);
    fprintf(stderr, "[wake] pid=%d gen=%llu - cam bien dang dong - mo lai\n",
            (int)getpid(), static_cast<unsigned long long>(gen));
    fflush(stderr);
    const NTIDSensorInitOptions opts = initOptions_;
    const NTIDSensorCallbacks cbs = callbacks_;
    this->wakeRecoveryLoop(opts, cbs, gen);
}

void NTIDSynapticsSensor::runEnrollWorker(uint64_t opId, uint32_t uid, std::vector<uint8_t> uuidVec) {
    // wake hardening: cho stopWorker() biết worker đã dừng, và chặn self-join
    struct WorkerDoneGuard {
        std::atomic<bool> &flag;
        ~WorkerDoneGuard() { flag.store(true); }
    } workerDoneGuard_ {workerDone_};
    workerTid_ = std::this_thread::get_id();
    workerTidValid_.store(true);
    workerDone_.store(false);
    synaptics::TemplateDB db([this](const std::vector<uint8_t> &p, std::vector<uint8_t> &r, std::string *e) {
        return this->sendAppCommand(p, r, e);
    });
    std::string err;
    uint16_t stgId = 0;
    synaptics::UserRecord user{};
    if (!db.getOrCreateStorage(stgId, &err) || !db.lookupOrCreateUser(uid, uuidVec.data(), stgId, user, &err)) {
        fprintf(stderr, "[enroll] FAIL setup: %s\n", err.c_str());
        if (callbacks_.onEnrollFailed) callbacks_.onEnrollFailed(opId, err);
        return;
    }

    uint16_t subtype = 1;
    for (uint16_t s = 1; s <= 10; ++s) {
        bool used = false;
        for (const auto &f : user.fingers) if (f.subtype == s) used = true;
        if (!used) { subtype = s; break; }
    }

    std::vector<uint8_t> dummy;
    sendAppChecked({0x04}, dummy, nullptr);
    db.enrollmentUpdateEnd(nullptr);
    {
        synaptics::DBInfo di{};
        if (db.getDbInfo(di, nullptr))
            fprintf(stderr, "[enroll] db: total=%u used=%u free=%u records=%u\n",
                    di.total, di.used, di.free, di.records);
    }
    if (!db.createEnrollment(&err)) {
        fprintf(stderr, "[enroll] FAIL createEnrollment: %s\n", err.c_str());
        if (callbacks_.onEnrollFailed) callbacks_.onEnrollFailed(opId, err);
        return;
    }

    uint32_t key = 0;
    std::vector<uint8_t> tmpl, tid;
    uint32_t samples = 0;
    const uint32_t target = staticDescriptor().enrollSamples;
    int consecutiveFails = 0;

    uint32_t consecutiveUpdateFails = 0; // reference: 3 genuine update failures in a row end the enrollment
    while (!cancelRequested_.load()) {
        if (samples > 0) usleep(150000);

        bool shortTouch = false;
        if (!captureOnce(synaptics::CaptureMode::Enroll, shortTouch, &err)) {
            db.enrollmentUpdateEnd(nullptr);
            if (cancelRequested_.load()) break;
            fprintf(stderr, "[enroll] capture failed: %s\n", err.c_str());
            consecutiveFails++;
            if (callbacks_.onCaptureFeedback) {
                callbacks_.onCaptureFeedback(opId, shortTouch ? NTIDCaptureFeedback::TooShort : NTIDCaptureFeedback::PoorQuality);
            }
            if (consecutiveFails >= 10) {
                ledScript(false, dummy);
                if (callbacks_.onEnrollFailed) callbacks_.onEnrollFailed(opId, "Too many failed captures");
                return;
            }
            continue;
        }
        consecutiveFails = 0;

        std::vector<uint8_t> ev, updBody;
        bool updOk = db.enrollmentUpdateStart(key, key, &err) && waitInterrupt(ev, 15000, &err) &&
                     db.enrollmentUpdate(tmpl, updBody, &err) && waitInterrupt(ev, 15000, &err) &&
                     db.enrollmentUpdate(tmpl, updBody, &err);
        if (!updOk) {
            if (cancelRequested_.load()) break;
            // Reference resetSensorState (SensorSession ~790): capture-stop (0x04) +
            // enrollment end (0x69,0) between touches. A failed pass must never kill
            // the session - the accumulated enrollment survives on the sensor, and
            // sensor.py:enroll() catches the error and simply loops. Only 3 genuine
            // failures in a row end the enrollment (reference maxConsecutiveFailures).
            sendAppChecked({0x04}, dummy, nullptr);
            db.enrollmentUpdateEnd(nullptr);
            fprintf(stderr, "[enroll] update failed (%u in a row): %s\n", consecutiveUpdateFails + 1, err.c_str());
            if (++consecutiveUpdateFails >= 3) {
                if (callbacks_.onEnrollFailed) callbacks_.onEnrollFailed(opId, "enrollment update failed 3 times in a row: " + err);
                return;
            }
            continue;
        }

        synaptics::EnrollmentUpdate upd{};
        if (!synaptics::TemplateDB::parseNewImage(updBody, upd, &err)) {
            if (cancelRequested_.load()) break;
            sendAppChecked({0x04}, dummy, nullptr);
            db.enrollmentUpdateEnd(nullptr);
            fprintf(stderr, "[enroll] parse failed (%u in a row): %s\n", consecutiveUpdateFails + 1, err.c_str());
            if (++consecutiveUpdateFails >= 3) {
                if (callbacks_.onEnrollFailed) callbacks_.onEnrollFailed(opId, "enrollment response malformed 3 times in a row: " + err);
                return;
            }
            continue;
        }

        consecutiveUpdateFails = 0;
        if (upd.hasTemplate) tmpl = std::move(upd.templateData);
        if (samples < target - 1 || upd.hasTid) samples++;
        fprintf(stderr, "[enroll] pass: samples=%u/%u template=%zuB tid=%d\n",
                samples, target, tmpl.size(), (int)upd.hasTid);
        if (callbacks_.onEnrollProgress) callbacks_.onEnrollProgress(opId, samples, target);
        db.enrollmentUpdateEnd(nullptr);

        if (upd.hasTid) {
            tid = std::move(upd.tid);
            if (samples < target) {
                samples = target;
                if (callbacks_.onEnrollProgress) callbacks_.onEnrollProgress(opId, samples, target);
            }
            break;
        }
    }

    db.enrollmentUpdateEnd(nullptr);
    ledScript(false, dummy);
    fprintf(stderr, "[enroll] worker exit: cancel=%d tid=%zuB tmpl=%zuB\n",
            (int)cancelRequested_.load(), tid.size(), tmpl.size());

    if (cancelRequested_.load() || tid.empty() || tmpl.empty()) {
        if (!cancelRequested_.load() && callbacks_.onEnrollFailed) callbacks_.onEnrollFailed(opId, "Enrollment incomplete");
        return;
    }

    auto fingerBlob = synaptics::TemplateDB::makeFingerData(subtype, tmpl, tid);
    uint16_t recId = 0;
    if (!db.addFinger(user.dbid, stgId, fingerBlob, recId, &err)) {
        fprintf(stderr, "[enroll] FAIL addFinger: %s\n", err.c_str());
        if (callbacks_.onEnrollFailed) callbacks_.onEnrollFailed(opId, err);
        return;
    }
    waitInterrupt(dummy, 2000, nullptr);

    std::vector<uint8_t> hostBlob = {
        0x53, 0x59,
        static_cast<uint8_t>(recId & 0xff), static_cast<uint8_t>(recId >> 8),
        static_cast<uint8_t>(user.dbid & 0xff), static_cast<uint8_t>(user.dbid >> 8)
    };
    if (callbacks_.onEnrollCompleted) callbacks_.onEnrollCompleted(opId, hostBlob);
}

void NTIDSynapticsSensor::runExtendWorker(uint64_t opId, const std::vector<NTIDIdentityBlob> &gallery) {
    // wake hardening: cho stopWorker() biết worker đã dừng, và chặn self-join
    struct WorkerDoneGuard {
        std::atomic<bool> &flag;
        ~WorkerDoneGuard() { flag.store(true); }
    } workerDoneGuard_ {workerDone_};
    workerTid_ = std::this_thread::get_id();
    workerTidValid_.store(true);
    workerDone_.store(false);
    // Phase-2 of macOS's two-part enrollment: after the initial template
    // (phase 1) macOS re-arms a match with BM_MATCH_INIT_FLAG_EXTEND_ENROLL
    // and keeps asking for touches to capture the finger's edges (up to ~20).
    // This runs a fresh enrollment against the sensor, reports every
    // completed pass as a match result (BiometricKitUI's only progress
    // channel for a match op -- the bridge's extend branch forwards it as
    // BM_STATUS_MATCH_RESULT and keeps the op open until cmd=12), then
    // swaps the phase-1 record for the refined one.
    const NTIDIdentityBlob &target = gallery.front();
    const uint32_t uid = target.uid;
    std::vector<uint8_t> uuidVec(target.uuid, target.uuid + 16);
    uint16_t oldRecId = 0;
    if (target.data.size() >= 6 && target.data[0] == 0x53 && target.data[1] == 0x59)
        oldRecId = static_cast<uint16_t>(target.data[2] | (target.data[3] << 8));

    synaptics::TemplateDB db([this](const std::vector<uint8_t> &p, std::vector<uint8_t> &r, std::string *e) { return this->sendAppCommand(p, r, e); });
    std::string err; uint16_t stgId = 0; synaptics::UserRecord user{};
    if (!db.getOrCreateStorage(stgId, &err) || !db.lookupOrCreateUser(uid, uuidVec.data(), stgId, user, &err)) {
        fprintf(stderr, "[extend] FAIL: %s\n", err.c_str());
        if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
        return;
    }
    // Keep the phase-1 finger's subtype so the refined record stays in the
    // same finger slot; fall back to the first unused slot if the record is
    // already gone (then there is nothing to replace either).
    uint16_t subtype = 1;
    bool oldFound = false;
    for (const auto &f : user.fingers) {
        if (oldRecId != 0 && f.dbid == oldRecId) { subtype = f.subtype; oldFound = true; break; }
    }
    if (oldRecId != 0 && !oldFound) oldRecId = 0;
    if (!oldFound) {
        subtype = 1;
        for (uint16_t s = 1; s <= 10; ++s) {
            bool used = false;
            for (const auto &f : user.fingers) if (f.subtype == s) used = true;
            if (!used) { subtype = s; break; }
        }
    }
    std::vector<uint8_t> dummy;
    sendAppChecked({0x04}, dummy, nullptr);
    db.enrollmentUpdateEnd(nullptr);
    if (!db.createEnrollment(&err)) {
        fprintf(stderr, "[extend] FAIL: createEnrollment: %s\n", err.c_str());
        if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
        return;
    }

    uint32_t key = 0; std::vector<uint8_t> tmpl, tid;
    uint32_t samples = 0;
    const uint32_t targetSamples = 20; // macOS keeps asking for edge touches (up to ~20)
    uint32_t consecutiveCaptureFails = 0;
    uint32_t consecutiveUpdateFails = 0;
    while (!cancelRequested_.load()) {
        if (samples > 0) usleep(150000);

        bool shortTouch = false;
        if (!captureOnce(synaptics::CaptureMode::Enroll, shortTouch, &err)) {
            if (cancelRequested_.load()) break;
            fprintf(stderr, "[extend] capture failed: %s\n", err.c_str());
            sendAppChecked({0x04}, dummy, nullptr);
            db.enrollmentUpdateEnd(nullptr);
            if (callbacks_.onCaptureFeedback) callbacks_.onCaptureFeedback(opId, shortTouch ? NTIDCaptureFeedback::TooShort : NTIDCaptureFeedback::PoorQuality);
            if (++consecutiveCaptureFails >= 10) {
                fprintf(stderr, "[extend] giving up after %u capture failures\n", consecutiveCaptureFails);
                if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
                return;
            }
            continue;
        }
        consecutiveCaptureFails = 0;
        std::vector<uint8_t> ev, updBody;
        bool updOk = db.enrollmentUpdateStart(key, key, &err) && waitInterrupt(ev, 15000, &err) &&
                     db.enrollmentUpdate(tmpl, updBody, &err) && waitInterrupt(ev, 15000, &err) &&
                     db.enrollmentUpdate(tmpl, updBody, &err);
        if (!updOk) {
            if (cancelRequested_.load()) break;
            sendAppChecked({0x04}, dummy, nullptr);
            db.enrollmentUpdateEnd(nullptr);
            fprintf(stderr, "[extend] update failed (%u in a row): %s\n", consecutiveUpdateFails + 1, err.c_str());
            if (++consecutiveUpdateFails >= 3) {
                if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
                return;
            }
            continue;
        }
        synaptics::EnrollmentUpdate upd{};
        if (!synaptics::TemplateDB::parseNewImage(updBody, upd, &err)) {
            if (cancelRequested_.load()) break;
            sendAppChecked({0x04}, dummy, nullptr);
            db.enrollmentUpdateEnd(nullptr);
            fprintf(stderr, "[extend] parse failed (%u in a row): %s\n", consecutiveUpdateFails + 1, err.c_str());
            if (++consecutiveUpdateFails >= 3) {
                if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
                return;
            }
            continue;
        }
        consecutiveUpdateFails = 0;
        if (upd.hasTemplate) tmpl = std::move(upd.templateData);
        if (samples < targetSamples - 1 || upd.hasTid) samples++;
        fprintf(stderr, "[extend] pass: samples=%u/%u template=%zuB tid=%d\n",
                samples, targetSamples, tmpl.size(), (int)upd.hasTid);
        db.enrollmentUpdateEnd(nullptr);
        // One match result per completed pass so BiometricKitUI's extend UI
        // advances; the bridge keeps the op open until it sends cmd=12.
        if (callbacks_.onMatchResult) callbacks_.onMatchResult(opId, uid, target.uuid, nullptr);
        if (upd.hasTid) {
            tid = std::move(upd.tid);
            break;
        }
        if (samples >= 30) {
            fprintf(stderr, "[extend] no tid after %u passes, stopping\n", samples);
            break;
        }
    }
    db.enrollmentUpdateEnd(nullptr);
    fprintf(stderr, "[extend] worker exit: cancel=%d tid=%zuB tmpl=%zuB\n",
            (int)cancelRequested_.load(), tid.size(), tmpl.size());
    if (tid.empty() || tmpl.empty()) {
        // Incomplete (e.g. macOS cancelled mid-way): the phase-1 record
        // stays untouched, nothing is swapped.
        if (!cancelRequested_.load() && callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
        return;
    }
    auto fingerBlob = synaptics::TemplateDB::makeFingerData(subtype, tmpl, tid);
    uint16_t recId = 0;
    if (!db.addFinger(user.dbid, stgId, fingerBlob, recId, &err)) {
        db.enrollmentUpdateEnd(nullptr);
        fprintf(stderr, "[extend] FAIL: addFinger: %s\n", err.c_str());
        if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
        return;
    }
    // Swap: store the new record first, only then drop the phase-1 record.
    // Never go through onIdentityRemoved here: it stopWorker()-joins this
    // very worker (self-join) and its 6-byte-blob fast path is wrong anyway.
    if (oldRecId != 0 && oldRecId != recId)
        db.deleteRecord(oldRecId, nullptr);
    std::vector<uint8_t> hostBlob = {0x53, 0x59,
                                     static_cast<uint8_t>(recId & 0xff),
                                     static_cast<uint8_t>((recId >> 8) & 0xff),
                                     static_cast<uint8_t>(user.dbid & 0xff),
                                     static_cast<uint8_t>((user.dbid >> 8) & 0xff)};
    fprintf(stderr, "[extend] OK: new record %u (replaced %u), subtype %u\n", recId, oldRecId, subtype);
    waitInterrupt(dummy, 2000, nullptr); // drain the trailing interrupt, bounded
    ledScript(false, dummy);
    // Final result carries the updated 6-byte host pointer so later matches
    // and RemoveIdentity target the NEW sensor record.
    if (callbacks_.onMatchResult) callbacks_.onMatchResult(opId, uid, target.uuid, &hostBlob);
}

void NTIDSynapticsSensor::runMatchWorker(uint64_t opId, std::vector<NTIDIdentityBlob> gallery) {
    // wake hardening: cho stopWorker() biết worker đã dừng, và chặn self-join
    struct WorkerDoneGuard {
        std::atomic<bool> &flag;
        ~WorkerDoneGuard() { flag.store(true); }
    } workerDoneGuard_ {workerDone_};
    workerTid_ = std::this_thread::get_id();
    workerTidValid_.store(true);
    workerDone_.store(false);
    int matchFails = 0;
    const int kMaxMatchFails = 5;
    int idleRounds = 0;   // consecutive idle windows; grows the backoff
    auto wT0 = std::chrono::steady_clock::now();
    auto wMs = [&]() -> long long {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - wT0).count();
    };
    fprintf(stderr, "[%s] [match +0ms] worker start op=%llu gallery=%zu\n", ntidTs(),
            (unsigned long long)opId, gallery.size());
    // Short EP0x82 drain, usable from the match paths below. The match worker
    // calls it AFTER the 0x5e request so the ~800 ms the sensor spends match-
    // ing hides the drain (R1 latency overlap). Identify captures no longer
    // drain inside captureOnce; enroll keeps its own inline drain.
    auto drainBulk = [&]() {
        std::vector<uint8_t> bulk(4096);
        uint32_t got = 0;
        auto bT0 = std::chrono::steady_clock::now();
        do {
            got = 0;
            x280usb_read(usb_, pipeData_, bulk.data(), static_cast<uint32_t>(bulk.size()), &got, 50, 100);
        } while (got > 0);
        fprintf(stderr, "[%s] [match +%lldms] bulk EP0x82 got=%u took=%lldms\n", ntidTs(), wMs(),
                (unsigned)got,
                (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - bT0).count());
    };
    while (!cancelRequested_.load()) {
        std::string err;
        bool shortTouch = false;
        if (!captureOnce(synaptics::CaptureMode::Identify, shortTouch, &err)) {
            if (cancelRequested_.load()) break;
            fprintf(stderr, "[%s] [match +%lldms] capture failed: %s\n", ntidTs(), wMs(), err.c_str());
            drainBulk();
            const bool idleRound = err.find("idle") != std::string::npos;
            if (!idleRound && callbacks_.onCaptureFeedback) {
                callbacks_.onCaptureFeedback(opId, shortTouch ? NTIDCaptureFeedback::TooShort : NTIDCaptureFeedback::PoorQuality);
            }
            // An idle round is not a failure the UI should hear about: just back off
            // (and back off further each time) so the sensor stays quiet.
            if (idleRound) {
                if (idleRounds < 40)
                    ++idleRounds;
                usleep(200000 + static_cast<useconds_t>(idleRounds) * 100000);
            } else {
                idleRounds = 0;
                usleep(100000);
            }
            continue;
        }
        if (gallery.empty()) {
            drainBulk();
            uint8_t z[16]{};
            if (callbacks_.onMatchResult) callbacks_.onMatchResult(opId, 0, z, nullptr);
            return;
        }

        fprintf(stderr, "[%s] [match +%lldms] capture done, sending match request\n", ntidTs(), wMs());
        auto req = synaptics::TemplateDB::matchRequest();
        std::vector<uint8_t> rsp, ev, resBody;
        auto ackT0 = std::chrono::steady_clock::now();
        bool sentOk = sendAppChecked(req, rsp, &err);
        fprintf(stderr, "[%s] [match +%lldms] 0x5e ack sent=%d took=%lldms\n", ntidTs(), wMs(), sentOk ? 1 : 0,
                (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - ackT0).count());
        drainBulk();
        bool intOk = sentOk && waitInterrupt(ev, 5000, &err);
        fprintf(stderr, "[%s] [match +%lldms] match event ev0=0x%02x sent=%d int=%d\n", ntidTs(), wMs(),
                ev.empty() ? 0u : (unsigned)ev[0], sentOk ? 1 : 0, intOk ? 1 : 0);
        if (!sentOk || !intOk || ev.empty() || ev[0] != 0x03) {
            // Reference match_finger(): once the match request went out, the first
            // interrupt is authoritative -- anything other than 0x03 is the sensor's
            // "Finger not recognized" outcome (ev0=0x04 on this hardware) and must be
            // reported as no-match immediately. Retrying just burns the attempt
            // budget while biometrickitd cancels the op (cmd=12), so the no-match
            // is never delivered and the lock screen shows no feedback at all.
            if (sentOk && intOk && !ev.empty() && ev[0] != 0x03) {
                fprintf(stderr, "[match] no-match event ev0=0x%02x -> reporting no-match\n",
                        (unsigned)ev[0]);
                sendAppChecked({0x62, 0x00, 0x00, 0x00, 0x00}, rsp, nullptr);
                matchFails = 0;
                if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
            ledFlash(ledCfg("result_fail", "red"));
                continue;
            }
            fprintf(stderr, "[match] not recognised: ev0=0x%02x err=%s (attempt %d/%d)\n", ev.empty() ? 0u : (unsigned)ev[0], err.c_str(), matchFails + 1, kMaxMatchFails);
            sendAppChecked({0x62, 0x00, 0x00, 0x00, 0x00}, rsp, nullptr);
            if (++matchFails >= kMaxMatchFails) {
                fprintf(stderr, "[match] giving up after %d attempts - reporting no-match\n", matchFails);
                if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
            ledFlash(ledCfg("result_fail", "red"));
                return;
            }
            usleep(150000);
            continue;
        }
        if (!sendAppChecked({0x60, 0x00, 0x00, 0x00, 0x00}, resBody, &err)) {
            sendAppChecked({0x62, 0x00, 0x00, 0x00, 0x00}, rsp, nullptr);
            if (++matchFails >= kMaxMatchFails) {
                fprintf(stderr, "[match] giving up after %d attempts - reporting no-match\n", matchFails);
                if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
            ledFlash(ledCfg("result_fail", "red"));
                return;
            }
            usleep(150000);
            continue;
        }
        sendAppChecked({0x62, 0x00, 0x00, 0x00, 0x00}, rsp, nullptr);

        synaptics::MatchResult mres{};
        if (!synaptics::TemplateDB::parseMatchResult(resBody, mres, &err)) {
            if (++matchFails >= kMaxMatchFails) {
                fprintf(stderr, "[match] giving up after %d attempts - reporting no-match\n", matchFails);
                if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
            ledFlash(ledCfg("result_fail", "red"));
                return;
            }
            usleep(150000);
            continue;
        }

        fprintf(stderr, "[%s] [match +%lldms] recognised: usrid=%u\n", ntidTs(), wMs(), static_cast<unsigned>(mres.usrid));
        const NTIDIdentityBlob *matched = nullptr;
        for (const auto &item : gallery) {
            if (item.data.size() >= 6 && item.data[0] == 0x53 && item.data[1] == 0x59) {
                uint16_t blobUsrId = u16le(item.data, 4);
                if (blobUsrId == static_cast<uint16_t>(mres.usrid)) {
                    matched = &item;
                    break;
                }
            }
        }
        if (!matched && gallery.size() == 1) {
            matched = &gallery.front();
        }
        if (!matched) {
            if (++matchFails >= kMaxMatchFails) {
                fprintf(stderr, "[match] giving up after %d attempts - reporting no-match\n", matchFails);
                if (callbacks_.onNoMatch) callbacks_.onNoMatch(opId);
            ledFlash(ledCfg("result_fail", "red"));
                return;
            }
            usleep(150000);
            continue;
        }

        if (callbacks_.onMatchResult) callbacks_.onMatchResult(opId, matched->uid, matched->uuid, nullptr);
        ledFlash(ledCfg("result_ok", "white"));
        return;
    }
    fprintf(stderr, "[synaptics] match worker exit (cancelled)\n");
}
