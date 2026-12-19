//
// gxfp5130_fdt.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GXFP5130_FDT_HPP
#define GXFP5130_FDT_HPP

#include <stddef.h>
#include <stdint.h>
#include <functional>

namespace gxfp5130 {

constexpr size_t kFdtBaseTableLen = 24U;
constexpr size_t kFdtWireTrailerLen = 8U;
constexpr size_t kFdtPayloadLen = 2U + kFdtBaseTableLen + kFdtWireTrailerLen;
constexpr int kFdtBaseUpdateEntries = 10;
constexpr uint32_t kFdtWaitUpRetryMs = 750U;
constexpr int kFdtWaitUpMaxRetries = 20;

constexpr uint16_t kFdtStatusDownGetUpBase = 0x0002U;
constexpr uint16_t kFdtStatusUp = 0x0200U;
constexpr uint16_t kFdtStatusReverse0 = 0x0080U;
constexpr uint16_t kFdtStatusReverse2 = 0x0082U;

constexpr uint16_t kFdtUpDefaultOffset = 0x15U;
constexpr uint16_t kFdtUpNoTouchFallback = 0x1300U;

enum class FdtMode {
    Idle = 0,
    WaitDown,
    WaitUp,
};

enum class FdtState {
    Unknown = 0,
    Up,
    Down,
};

enum FdtEvent : uint32_t {
    kFdtEventNone = 0,
    kFdtEventDown = 1U << 0,
    kFdtEventUp = 1U << 1,
    kFdtEventReverse = 1U << 2,
};

struct FdtCommandState {
    uint8_t downTable[kFdtBaseTableLen] {};
    uint8_t upTable[kFdtBaseTableLen] {};
    uint8_t manualTable[kFdtBaseTableLen] {};
    bool baseTableInited {false};
    int upSecondFlag {0};
    int upNeedTwice {0};
    int upDiffUse {0};
    int16_t upDacOffset {0};
    int upRound {0};

    void init();
    void setRuntime(int secondFlag, int needTwice, int diffUse, int16_t dacOffset);
};

void buildFdtModePayload(const FdtCommandState &state, uint8_t out[kFdtPayloadLen]);
void buildFdtDownPayload(const FdtCommandState &state, uint8_t out[kFdtPayloadLen]);
void buildFdtUpPayload(const FdtCommandState &state, uint8_t out[kFdtPayloadLen]);

// Pure FDT flow (mode arming, table building from status frames, WAIT_UP
// re-arm budget). Device I/O is injected through SendFn, which should send one
// asynchronous Goodix CMD frame and return 0 or a negative errno.
class FdtFlow {
public:
    using SendFn = std::function<int(uint8_t cmd, const uint8_t *payload, size_t length)>;

    FdtFlow() { init(); }

    void init();
    void setRuntime(int secondFlag, int needTwice, int diffUse, int16_t dacOffset);

    // nowMs is the monotonic millisecond timestamp used for WAIT_UP retries.
    int setMode(FdtMode mode, const SendFn &send, int64_t nowMs);

    // Feed one MP CMD/NOTICE payload (Goodix body). Returns 0 on a recognized
    // FDT status frame (eventsOut may still be 0 for e.g. MODE), -EAGAIN for an
    // unrelated/incomplete record, or a negative send error.
    int feedRecord(uint8_t mpType,
                   const uint8_t *payload,
                   size_t payloadLength,
                   const SendFn &send,
                   uint32_t &eventsOut);

    int poll(int64_t nowMs, const SendFn &send);
    int waitUpRetryDue(int64_t nowMs) const;

    FdtMode mode() const { return mode_; }
    FdtState state() const { return state_; }
    uint16_t lastStatus() const { return lastStatus_; }
    const FdtCommandState &cmd() const { return cmd_; }

private:
    int armDown(const SendFn &send);
    int armUp(const SendFn &send);
    void updateBaseTableFromFrame(const uint8_t *payload, size_t payloadLength);

    FdtCommandState cmd_;
    FdtMode mode_ {FdtMode::Idle};
    FdtState state_ {FdtState::Unknown};
    uint16_t lastStatus_ {0};
    uint8_t armedUpTable[kFdtBaseTableLen] {};
    uint8_t lastGoodUpTable[kFdtBaseTableLen] {};
    bool lastGoodUpValid_ {false};
    int waitUpRetries_ {0};
    int64_t waitUpArmedMs_ {0};
};

} // namespace gxfp5130

#endif
