//
// gxfp5130_fdt_tests.cpp
// NativeTouchID
//
// Synthetic FDT command payload, status table update and retry tests.
//

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <functional>
#include <string>
#include <vector>

#include "NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_fdt.hpp"
#include "NativeTouchID/daemon/sensors/gxfp5130/gxfp5130_proto.hpp"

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

#define EXPECT_EQ_U32(actual, expected)                                                                       \
    do {                                                                                                      \
        uint64_t a_ = static_cast<uint64_t>(actual);                                                          \
        uint64_t e_ = static_cast<uint64_t>(expected);                                                        \
        if (a_ != e_) {                                                                                       \
            char buf_[160];                                                                                   \
            snprintf(buf_, sizeof(buf_), "%s: got 0x%llx expected 0x%llx", #actual, (unsigned long long)a_,  \
                     (unsigned long long)e_);                                                                 \
            fail(__FILE__, __LINE__, buf_);                                                                   \
        }                                                                                                     \
    } while (0)

#define EXPECT_EQ_I32(actual, expected)                                                                       \
    do {                                                                                                      \
        int a_ = static_cast<int>(actual);                                                                    \
        int e_ = static_cast<int>(expected);                                                                  \
        if (a_ != e_) {                                                                                       \
            char buf_[160];                                                                                   \
            snprintf(buf_, sizeof(buf_), "%s: got %d (0x%x) expected %d (0x%x)", #actual, a_,                 \
                     static_cast<unsigned>(a_), e_, static_cast<unsigned>(e_));                               \
            fail(__FILE__, __LINE__, buf_);                                                                   \
        }                                                                                                     \
    } while (0)

uint16_t readLe16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

void writeLe16(uint8_t *p, uint16_t value) {
    p[0] = static_cast<uint8_t>(value & 0xFFU);
    p[1] = static_cast<uint8_t>((value >> 8) & 0xFFU);
}

std::vector<uint8_t> makeGoodixFrame(uint8_t cmd, const std::vector<uint8_t> &payload) {
    std::vector<uint8_t> frame;
    gxfp5130::buildGoodixFrame(cmd, payload.empty() ? nullptr : payload.data(), payload.size(), frame);
    return frame;
}

std::vector<uint8_t> makeStatusPayload(uint16_t status, uint16_t touchflag, const std::vector<uint8_t> &rawBase) {
    std::vector<uint8_t> payload(4U + rawBase.size(), 0);
    writeLe16(payload.data(), status);
    writeLe16(payload.data() + 2, touchflag);
    if (!rawBase.empty())
        memcpy(payload.data() + 4, rawBase.data(), rawBase.size());
    return payload;
}

std::vector<uint8_t> makeStatusFrame(uint8_t cmd, uint16_t status, uint16_t touchflag,
                                     const std::vector<uint8_t> &rawBase) {
    return makeGoodixFrame(cmd, makeStatusPayload(status, touchflag, rawBase));
}

std::vector<uint8_t> rawEntries(std::initializer_list<uint16_t> raws) {
    std::vector<uint8_t> out(raws.size() * 2U, 0);
    size_t i = 0;
    for (uint16_t raw : raws) {
        writeLe16(out.data() + i * 2U, raw);
        i++;
    }
    return out;
}

struct SentCommand {
    uint8_t cmd {0};
    std::vector<uint8_t> payload;
};

struct SendRecorder {
    std::vector<SentCommand> sent;
    int failOnCall {0};
    int failErrno {-EIO};

    gxfp5130::FdtFlow::SendFn fn() {
        return [this](uint8_t cmd, const uint8_t *payload, size_t length) -> int {
            if (failOnCall > 0 && static_cast<int>(sent.size()) + 1 == failOnCall)
                return failErrno;
            SentCommand entry;
            entry.cmd = cmd;
            if (payload && length != 0)
                entry.payload.assign(payload, payload + length);
            sent.push_back(entry);
            return 0;
        };
    }
};

void testCommandStatePayloads() {
    gxfp5130::FdtCommandState state;
    state.init();
    EXPECT_TRUE(state.baseTableInited);

    for (size_t i = 0; i < gxfp5130::kFdtBaseTableLen; i++) {
        state.downTable[i] = static_cast<uint8_t>(i);
        state.upTable[i] = static_cast<uint8_t>(0x80U + i);
        state.manualTable[i] = static_cast<uint8_t>(0x40U + i);
    }

    uint8_t payload[gxfp5130::kFdtPayloadLen] {};
    gxfp5130::buildFdtModePayload(state, payload);
    EXPECT_EQ_U32(payload[0], 0x09);
    EXPECT_EQ_U32(payload[1], 0x01);
    for (size_t i = 0; i < gxfp5130::kFdtBaseTableLen; i++)
        EXPECT_EQ_U32(payload[2 + i], 0x40U + i);
    for (size_t i = 2 + gxfp5130::kFdtBaseTableLen; i < gxfp5130::kFdtPayloadLen; i++)
        EXPECT_EQ_U32(payload[i], 0);

    gxfp5130::buildFdtDownPayload(state, payload);
    EXPECT_EQ_U32(payload[0], 0x08);
    EXPECT_EQ_U32(payload[1], 0x01);
    for (size_t i = 0; i < gxfp5130::kFdtBaseTableLen; i++)
        EXPECT_EQ_U32(payload[2 + i], i);

    gxfp5130::buildFdtUpPayload(state, payload);
    EXPECT_EQ_U32(payload[0], 0x0A);
    EXPECT_EQ_U32(payload[1], 0x01);
    for (size_t i = 0; i < gxfp5130::kFdtBaseTableLen; i++)
        EXPECT_EQ_U32(payload[2 + i], 0x80U + i);

    state.setRuntime(5, 0, 2, -12);
    EXPECT_EQ_I32(state.upSecondFlag, 1);
    EXPECT_EQ_I32(state.upNeedTwice, 0);
    EXPECT_EQ_I32(state.upDiffUse, 1);
    EXPECT_EQ_I32(state.upDacOffset, -12);
    EXPECT_EQ_I32(state.upRound, 0);
}

void testDownUpTableUpdates() {
    gxfp5130::FdtFlow flow;
    SendRecorder rec;

    // DOWN_GET_UP_BASE: build up table from raw base.
    // raw 0x0040 -> half 0x20 -> base 0x20 + 0x15 = 0x35.
    // raw 0x0080 -> half 0x40 -> base 0x40 + 0x15 = 0x55.
    // touchflag bit1 is clear -> no-touch fallback low byte 0x1300 on entry 1.
    const std::vector<uint8_t> raw = rawEntries({0x0040, 0x0080});
    const std::vector<uint8_t> downFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                           gxfp5130::kFdtStatusDownGetUpBase,
                                                           0x0001,
                                                           raw);
    uint32_t events = 0;
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeNotice,
                                  downFrame.data(),
                                  downFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_EQ_U32(events, gxfp5130::kFdtEventDown);
    EXPECT_TRUE(flow.state() == gxfp5130::FdtState::Down);
    EXPECT_EQ_U32(flow.lastStatus(), gxfp5130::kFdtStatusDownGetUpBase);
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable + 0), 0x3535);
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable + 2), 0x1355);
    EXPECT_TRUE(rec.sent.empty());

    // UP_GET_DOWN_BASE updates the down table. raw 0x0040 -> half 0x20,
    // encoded = (0x20 << 8) | 0x80 = 0x2080.
    const std::vector<uint8_t> upFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                         gxfp5130::kFdtStatusUp,
                                                         0,
                                                         rawEntries({0x0040}));
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd,
                                  upFrame.data(),
                                  upFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_EQ_U32(events, gxfp5130::kFdtEventUp);
    EXPECT_TRUE(flow.state() == gxfp5130::FdtState::Up);
    EXPECT_EQ_U32(readLe16(flow.cmd().downTable + 0), 0x2080);

    // Reverse statuses are accepted from CMD/NOTICE and treated as up/down
    // table sources. They produce REVERSE events, or REVERSE|UP in WAIT_UP.
    const std::vector<uint8_t> reverseFrame = makeStatusFrame(gxfp5130::kCmdFdtDown,
                                                              gxfp5130::kFdtStatusReverse2,
                                                              0,
                                                              rawEntries({0x0080}));
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeNotice,
                                  reverseFrame.data(),
                                  reverseFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_EQ_U32(readLe16(flow.cmd().downTable + 0), 0x4080);
    EXPECT_EQ_U32(events, gxfp5130::kFdtEventReverse);

    // Non-touch fallback with a non-zero DAC offset uses (dac_offset - 2).
    flow.init();
    flow.setRuntime(0, 0, 0, 0x20);
    const std::vector<uint8_t> dacFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                          gxfp5130::kFdtStatusDownGetUpBase,
                                                          0x0001,
                                                          rawEntries({0x0040, 0x0080}));
    events = 0;
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd,
                                  dacFrame.data(),
                                  dacFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    // entry 0 touched: half 0x20 + 0x20 = 0x40 -> 0x4040.
    // entry 1 untouched: half 0x40 + 0x20 = 0x60 -> (0x1e << 8) | 0x60 = 0x1e60.
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable + 0), 0x4040);
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable + 2), 0x1E60);

    // diff_use clamps an increased encoded value to the previous table entry.
    flow.init();
    flow.setRuntime(0, 0, 1, 0);
    events = 0;
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd,
                                  downFrame.data(),
                                  downFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    // Both entries are above previous 0 and are clamped to 0.
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable + 0), 0x0000);
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable + 2), 0x0000);
}

void testUpNeedTwice() {
    gxfp5130::FdtFlow flow;
    SendRecorder rec;
    flow.init();
    flow.setRuntime(0, 1, 0, 0);

    const std::vector<uint8_t> raw = rawEntries({0x0040});
    const std::vector<uint8_t> downFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                           gxfp5130::kFdtStatusDownGetUpBase,
                                                           0x0000,
                                                           raw);
    uint32_t events = 0;
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeNotice,
                                  downFrame.data(),
                                  downFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    // Round 0 uses secondFlag=0 -> no-touch fallback (half 0x20 + 0x15 = 0x35).
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable), 0x1335);
    EXPECT_EQ_I32(flow.cmd().upRound, 1);

    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeNotice,
                                  downFrame.data(),
                                  downFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    // Round 1 uses secondFlag=1 -> no fallback (0x3535), diff_use=0 so it stays.
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable), 0x3535);
    EXPECT_EQ_I32(flow.cmd().upRound, 0);
}

void testModeArmingAndReverse() {
    gxfp5130::FdtFlow flow;
    SendRecorder rec;

    // Establish nonzero down/up tables via status frames.
    const std::vector<uint8_t> raw = rawEntries({0x0040, 0x0080});
    const std::vector<uint8_t> upFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                         gxfp5130::kFdtStatusUp,
                                                         0,
                                                         raw);
    const std::vector<uint8_t> downFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                           gxfp5130::kFdtStatusDownGetUpBase,
                                                           0x0003,
                                                           raw);
    uint32_t events = 0;
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd,
                                  upFrame.data(),
                                  upFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeNotice,
                                  downFrame.data(),
                                  downFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    rec.sent.clear();

    // WaitDown sends MODE (manual = down table) then DOWN.
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::WaitDown, rec.fn(), 1000), 0);
    EXPECT_TRUE(flow.mode() == gxfp5130::FdtMode::WaitDown);
    EXPECT_EQ_U32(rec.sent.size(), 2U);
    EXPECT_EQ_U32(rec.sent[0].cmd, gxfp5130::kCmdFdtMode);
    EXPECT_EQ_U32(rec.sent[0].payload.size(), gxfp5130::kFdtPayloadLen);
    EXPECT_EQ_U32(rec.sent[0].payload[0], 0x09);
    EXPECT_EQ_U32(rec.sent[0].payload[1], 0x01);
    for (size_t i = 0; i < gxfp5130::kFdtBaseTableLen; i++)
        EXPECT_EQ_U32(rec.sent[0].payload[2 + i], flow.cmd().downTable[i]);
    EXPECT_EQ_U32(rec.sent[1].cmd, gxfp5130::kCmdFdtDown);
    EXPECT_EQ_U32(rec.sent[1].payload[0], 0x08);
    EXPECT_EQ_U32(rec.sent[1].payload[1], 0x01);
    for (size_t i = 0; i < gxfp5130::kFdtBaseTableLen; i++)
        EXPECT_EQ_U32(rec.sent[1].payload[2 + i], flow.cmd().downTable[i]);

    // Setting the same mode is a no-op.
    rec.sent.clear();
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::WaitDown, rec.fn(), 1100), 0);
    EXPECT_TRUE(rec.sent.empty());

    // REVERSE in WaitDown re-arms MODE + DOWN.
    const std::vector<uint8_t> reverseFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                              gxfp5130::kFdtStatusReverse0,
                                                              0,
                                                              raw);
    events = 0;
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeNotice,
                                  reverseFrame.data(),
                                  reverseFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_EQ_U32(events, gxfp5130::kFdtEventReverse);
    EXPECT_EQ_U32(rec.sent.size(), 2U);
    EXPECT_EQ_U32(rec.sent[0].cmd, gxfp5130::kCmdFdtMode);
    EXPECT_EQ_U32(rec.sent[1].cmd, gxfp5130::kCmdFdtDown);

    // WaitUp sends MODE then UP. MODE manual table follows the driver's
    // armUp implementation (down table), UP uses the up table.
    rec.sent.clear();
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::WaitUp, rec.fn(), 2000), 0);
    EXPECT_TRUE(flow.mode() == gxfp5130::FdtMode::WaitUp);
    EXPECT_EQ_U32(rec.sent.size(), 2U);
    EXPECT_EQ_U32(rec.sent[0].cmd, gxfp5130::kCmdFdtMode);
    for (size_t i = 0; i < gxfp5130::kFdtBaseTableLen; i++)
        EXPECT_EQ_U32(rec.sent[0].payload[2 + i], flow.cmd().downTable[i]);
    EXPECT_EQ_U32(rec.sent[1].cmd, gxfp5130::kCmdFdtUp);
    EXPECT_EQ_U32(rec.sent[1].payload[0], 0x0A);
    EXPECT_EQ_U32(rec.sent[1].payload[1], 0x01);
    for (size_t i = 0; i < gxfp5130::kFdtBaseTableLen; i++)
        EXPECT_EQ_U32(rec.sent[1].payload[2 + i], flow.cmd().upTable[i]);

    // REVERSE while waiting for UP counts as UP and does not resend commands.
    rec.sent.clear();
    events = 0;
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeNotice,
                                  reverseFrame.data(),
                                  reverseFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_EQ_U32(events, gxfp5130::kFdtEventReverse | gxfp5130::kFdtEventUp);
    EXPECT_TRUE(flow.state() == gxfp5130::FdtState::Up);
    EXPECT_TRUE(rec.sent.empty());

    // Idle mode transitions without sending, then transitions are no-ops.
    rec.sent.clear();
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::Idle, rec.fn(), 3000), 0);
    EXPECT_TRUE(flow.mode() == gxfp5130::FdtMode::Idle);
    EXPECT_TRUE(rec.sent.empty());
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::Idle, rec.fn(), 3001), 0);
    EXPECT_TRUE(rec.sent.empty());

    // Send errors abort mode setup without changing mode.
    SendRecorder failing;
    failing.failOnCall = 2;
    failing.failErrno = -EIO;
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::WaitDown, failing.fn(), 4000), -EIO);
    EXPECT_TRUE(flow.mode() == gxfp5130::FdtMode::Idle);

    failing.sent.clear();
    failing.failOnCall = 1;
    failing.failErrno = -ENODEV;
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::WaitUp, failing.fn(), 4100), -ENODEV);
    EXPECT_TRUE(flow.mode() == gxfp5130::FdtMode::Idle);

    // Null send callback is rejected.
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::WaitUp, gxfp5130::FdtFlow::SendFn(), 4200), -EINVAL);
}

void testWaitUpRetryBudget() {
    gxfp5130::FdtFlow flow;
    SendRecorder rec;

    EXPECT_EQ_I32(flow.waitUpRetryDue(1000), 0);
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::WaitUp, rec.fn(), 1000), 0);
    EXPECT_EQ_U32(rec.sent.size(), 2U);

    // Unknown state is not UP, so retry becomes due after 750 ms.
    EXPECT_EQ_I32(flow.waitUpRetryDue(999), 0);
    EXPECT_EQ_I32(flow.waitUpRetryDue(1749), 0);
    EXPECT_EQ_I32(flow.waitUpRetryDue(1750), 1);

    // Move to DOWN while waiting for UP.
    const std::vector<uint8_t> downFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                           gxfp5130::kFdtStatusDownGetUpBase,
                                                           0x0001,
                                                           rawEntries({0x0040}));
    uint32_t events = 0;
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd,
                                  downFrame.data(),
                                  downFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_TRUE(flow.state() == gxfp5130::FdtState::Down);
    rec.sent.clear();

    EXPECT_EQ_I32(flow.poll(1749, rec.fn()), 0);
    EXPECT_TRUE(rec.sent.empty());

    // First poll at the deadline re-arms MODE + UP.
    EXPECT_EQ_I32(flow.poll(1750, rec.fn()), 0);
    EXPECT_EQ_U32(rec.sent.size(), 2U);
    EXPECT_EQ_U32(rec.sent[0].cmd, gxfp5130::kCmdFdtMode);
    EXPECT_EQ_U32(rec.sent[1].cmd, gxfp5130::kCmdFdtUp);

    // 19 more retries (total 20) succeed; the next deadline returns -ETIMEDOUT.
    for (int i = 1; i < gxfp5130::kFdtWaitUpMaxRetries; i++) {
        const int64_t now = 1750 + static_cast<int64_t>(i) * static_cast<int64_t>(gxfp5130::kFdtWaitUpRetryMs);
        const size_t before = rec.sent.size();
        EXPECT_EQ_I32(flow.poll(now, rec.fn()), 0);
        EXPECT_EQ_U32(rec.sent.size(), before + 2U);
    }
    const int64_t exhaustedAt =
        1750 + static_cast<int64_t>(gxfp5130::kFdtWaitUpMaxRetries) *
                   static_cast<int64_t>(gxfp5130::kFdtWaitUpRetryMs);
    EXPECT_EQ_I32(flow.waitUpRetryDue(exhaustedAt), -ETIMEDOUT);
    const size_t beforeExhausted = rec.sent.size();
    EXPECT_EQ_I32(flow.poll(exhaustedAt, rec.fn()), -ETIMEDOUT);
    EXPECT_EQ_U32(rec.sent.size(), beforeExhausted);

    // UP stops all retries.
    const std::vector<uint8_t> upFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                         gxfp5130::kFdtStatusUp,
                                                         0,
                                                         rawEntries({0x0040}));
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd,
                                  upFrame.data(),
                                  upFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_TRUE(flow.state() == gxfp5130::FdtState::Up);
    EXPECT_EQ_I32(flow.waitUpRetryDue(exhaustedAt + 100000), 0);

    // A send failure during poll propagates and does not consume a retry.
    gxfp5130::FdtFlow flow2;
    SendRecorder rec2;
    EXPECT_EQ_I32(flow2.setMode(gxfp5130::FdtMode::WaitUp, rec2.fn(), 1000), 0);
    rec2.sent.clear();
    rec2.failOnCall = 1;
    rec2.failErrno = -EIO;
    EXPECT_EQ_I32(flow2.poll(1750, rec2.fn()), -EIO);
    EXPECT_TRUE(rec2.sent.empty());
    // Still due, because the failed poll did not increment the retry count.
    rec2.failOnCall = 0;
    EXPECT_EQ_I32(flow2.poll(1750, rec2.fn()), 0);
    EXPECT_EQ_U32(rec2.sent.size(), 2U);
}

void testLastGoodUpTableRestoreOnRetry() {
    gxfp5130::FdtFlow flow;
    SendRecorder rec;
    flow.init();
    flow.setRuntime(0, 0, 0, 0);

    // Build an UP table from raw entries, then arm WAIT_UP and complete an UP.
    const std::vector<uint8_t> raw = rawEntries({0x0040});
    const std::vector<uint8_t> downFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                           gxfp5130::kFdtStatusDownGetUpBase,
                                                           0x0001,
                                                           raw);
    const std::vector<uint8_t> upFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                         gxfp5130::kFdtStatusUp,
                                                         0,
                                                         raw);
    uint32_t events = 0;
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd,
                                  downFrame.data(),
                                  downFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable), 0x3535);

    rec.sent.clear();
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::WaitUp, rec.fn(), 1000), 0);
    EXPECT_EQ_U32(rec.sent.size(), 2U);

    events = 0;
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd,
                                  upFrame.data(),
                                  upFrame.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_TRUE(flow.state() == gxfp5130::FdtState::Up);

    // A new DOWN status while still in WAIT_UP modifies cmd.upTable, and the
    // next retry restores the last good armed-up table before sending.
    const std::vector<uint8_t> changedDown = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                             gxfp5130::kFdtStatusDownGetUpBase,
                                                             0x0003,
                                                             rawEntries({0x0080}));
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd,
                                  changedDown.data(),
                                  changedDown.size(),
                                  rec.fn(),
                                  events),
                  0);
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable), 0x5555);
    rec.sent.clear();
    EXPECT_EQ_I32(flow.poll(1750, rec.fn()), 0);
    EXPECT_EQ_U32(rec.sent.size(), 2U);
    EXPECT_EQ_U32(rec.sent[1].cmd, gxfp5130::kCmdFdtUp);
    EXPECT_EQ_U32(readLe16(rec.sent[1].payload.data() + 2), 0x3535);
    EXPECT_EQ_U32(readLe16(flow.cmd().upTable), 0x3535);
}

void testIgnoredRecords() {
    gxfp5130::FdtFlow flow;
    SendRecorder rec;
    uint32_t events = 123;

    // Wrong MP type.
    const std::vector<uint8_t> fdtFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                          gxfp5130::kFdtStatusUp,
                                                          0,
                                                          rawEntries({0x0040}));
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeTls,
                                  fdtFrame.data(),
                                  fdtFrame.size(),
                                  rec.fn(),
                                  events),
                  -EAGAIN);
    EXPECT_EQ_U32(events, 0);

    // Null payload.
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd, nullptr, 10, rec.fn(), events), -EAGAIN);
    EXPECT_EQ_U32(events, 0);

    // Truncated Goodix frame (declared payload is not fully present).
    std::vector<uint8_t> broken = fdtFrame;
    broken.pop_back();
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd, broken.data(), broken.size(), rec.fn(), events),
                  -EAGAIN);
    // NOTE: like the reference parser, an intact frame with a bad protocol
    // checksum is still parsed; we do not feed one here because its UP status
    // would legitimately mutate the flow state.

    // Non-FDT command.
    const std::vector<uint8_t> other = makeGoodixFrame(0x82, {0x00, 0x00, 0x00, 0x04, 0x00});
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd, other.data(), other.size(), rec.fn(), events),
                  -EAGAIN);

    // FDT command with a 1-byte payload is too short for a status.
    const std::vector<uint8_t> shortFdt = makeGoodixFrame(gxfp5130::kCmdFdtStatus, {0x42});
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd, shortFdt.data(), shortFdt.size(), rec.fn(), events),
                  -EAGAIN);

    // Unknown status parses, updates nothing, returns -EAGAIN.
    const std::vector<uint8_t> unknown = makeStatusFrame(gxfp5130::kCmdFdtStatus, 0x7777, 0, rawEntries({0x0040}));
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeCmd, unknown.data(), unknown.size(), rec.fn(), events),
                  -EAGAIN);
    EXPECT_EQ_U32(events, 0);
    EXPECT_EQ_U32(flow.lastStatus(), 0x7777);
    EXPECT_TRUE(rec.sent.empty());

    // Reverse in WAIT_DOWN propagates a send failure.
    rec.sent.clear();
    EXPECT_EQ_I32(flow.setMode(gxfp5130::FdtMode::WaitDown, rec.fn(), 1000), 0);
    SendRecorder failing;
    failing.failOnCall = 2;
    failing.failErrno = -EIO;
    const std::vector<uint8_t> reverseFrame = makeStatusFrame(gxfp5130::kCmdFdtStatus,
                                                              gxfp5130::kFdtStatusReverse0,
                                                              0,
                                                              rawEntries({0x0040}));
    EXPECT_EQ_I32(flow.feedRecord(gxfp5130::kMpTypeNotice,
                                  reverseFrame.data(),
                                  reverseFrame.size(),
                                  failing.fn(),
                                  events),
                  -EIO);
    EXPECT_EQ_U32(events, 0);
    // State is not updated when the reverse re-arm fails.
    EXPECT_TRUE(flow.state() == gxfp5130::FdtState::Unknown);
}

} // namespace

int main() {
    testCommandStatePayloads();
    testDownUpTableUpdates();
    testUpNeedTwice();
    testModeArmingAndReverse();
    testWaitUpRetryBudget();
    testLastGoodUpTableRestoreOnRetry();
    testIgnoredRecords();

    if (gFailures != 0) {
        fprintf(stderr, "%d test assertion(s) failed\n", gFailures);
        return 1;
    }
    printf("gxfp5130 FDT tests: all passed\n");
    return 0;
}
