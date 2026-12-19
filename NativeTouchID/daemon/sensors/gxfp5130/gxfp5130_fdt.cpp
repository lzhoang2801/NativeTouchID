//
// gxfp5130_fdt.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "gxfp5130_fdt.hpp"

#include <errno.h>
#include <string.h>

#include "gxfp5130_proto.hpp"

namespace gxfp5130 {

namespace {

uint16_t readLe16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

void writeLe16(uint8_t *dst, uint16_t value) {
    dst[0] = static_cast<uint8_t>(value & 0xFFU);
    dst[1] = static_cast<uint8_t>((value >> 8) & 0xFFU);
}

int normalizeSendResult(int rc) {
    return rc == 0 ? 0 : (rc < 0 ? rc : -EIO);
}

void downBaseFromRaw(const uint8_t *rawBase, size_t rawLength, uint8_t outTable[kFdtBaseTableLen]) {
    if (!rawBase || !outTable || rawLength < 2)
        return;
    size_t entries = rawLength / 2U;
    if (entries > static_cast<size_t>(kFdtBaseUpdateEntries))
        entries = static_cast<size_t>(kFdtBaseUpdateEntries);
    for (size_t i = 0; i < entries; i++) {
        const uint16_t raw = readLe16(rawBase + i * 2U);
        const uint16_t half = static_cast<uint16_t>((raw >> 1) & 0xFFFFU);
        const uint16_t encoded = static_cast<uint16_t>((half << 8) | 0x80U);
        writeLe16(outTable + i * 2U, encoded);
    }
}

void upBaseFromRaw(uint16_t touchflag,
                   int secondFlag,
                   int diffUse,
                   int16_t dacOffset,
                   const uint8_t *rawBase,
                   size_t rawLength,
                   uint8_t outTable[kFdtBaseTableLen]) {
    if (!rawBase || !outTable || rawLength < 2)
        return;
    size_t entries = rawLength / 2U;
    if (entries > static_cast<size_t>(kFdtBaseUpdateEntries))
        entries = static_cast<size_t>(kFdtBaseUpdateEntries);

    uint8_t merged[kFdtBaseTableLen];
    memcpy(merged, outTable, sizeof(merged));
    const uint16_t offset =
        dacOffset == 0 ? kFdtUpDefaultOffset : static_cast<uint16_t>(dacOffset);
    for (size_t i = 0; i < entries; i++) {
        const uint16_t raw = readLe16(rawBase + i * 2U);
        const uint16_t half = static_cast<uint16_t>((raw >> 1) & 0xFFFFU);
        const uint16_t base = static_cast<uint16_t>(half + offset);
        uint16_t encoded = static_cast<uint16_t>((base << 8) | base);

        if (secondFlag == 0 && ((touchflag >> i) & 0x1U) == 0) {
            if (dacOffset == 0) {
                encoded = static_cast<uint16_t>((encoded >> 8) | kFdtUpNoTouchFallback);
            } else {
                const uint16_t high = static_cast<uint16_t>(dacOffset - 2);
                encoded = static_cast<uint16_t>((high << 8) | (encoded >> 8));
            }
        }

        const uint16_t prev = readLe16(merged + i * 2U);
        if (diffUse == 1 && encoded > prev)
            encoded = prev;
        writeLe16(merged + i * 2U, encoded);
    }
    memcpy(outTable, merged, sizeof(merged));
}

uint32_t statusToEvents(uint16_t status) {
    if (status == kFdtStatusDownGetUpBase)
        return kFdtEventDown;
    if (status == kFdtStatusUp)
        return kFdtEventUp;
    if (status == kFdtStatusReverse0 || status == kFdtStatusReverse2)
        return kFdtEventReverse;
    return kFdtEventNone;
}

} // namespace

void FdtCommandState::init() {
    memset(this, 0, sizeof(*this));
    baseTableInited = true;
}

void FdtCommandState::setRuntime(int secondFlag, int needTwice, int diffUse, int16_t dacOffset) {
    upSecondFlag = secondFlag ? 1 : 0;
    upNeedTwice = needTwice ? 1 : 0;
    upDiffUse = diffUse ? 1 : 0;
    upDacOffset = dacOffset;
    upRound = 0;
}

void buildFdtModePayload(const FdtCommandState &state, uint8_t out[kFdtPayloadLen]) {
    memset(out, 0, kFdtPayloadLen);
    out[0] = 0x09U;
    out[1] = 0x01U;
    memcpy(out + 2, state.manualTable, kFdtBaseTableLen);
}

void buildFdtDownPayload(const FdtCommandState &state, uint8_t out[kFdtPayloadLen]) {
    memset(out, 0, kFdtPayloadLen);
    out[0] = 0x08U;
    out[1] = 0x01U;
    memcpy(out + 2, state.downTable, kFdtBaseTableLen);
}

void buildFdtUpPayload(const FdtCommandState &state, uint8_t out[kFdtPayloadLen]) {
    memset(out, 0, kFdtPayloadLen);
    out[0] = 0x0AU;
    out[1] = 0x01U;
    memcpy(out + 2, state.upTable, kFdtBaseTableLen);
}

void FdtFlow::init() {
    cmd_.init();
    mode_ = FdtMode::Idle;
    state_ = FdtState::Unknown;
    lastStatus_ = 0;
    memset(armedUpTable, 0, sizeof(armedUpTable));
    memset(lastGoodUpTable, 0, sizeof(lastGoodUpTable));
    lastGoodUpValid_ = false;
    waitUpRetries_ = 0;
    waitUpArmedMs_ = 0;
}

void FdtFlow::setRuntime(int secondFlag, int needTwice, int diffUse, int16_t dacOffset) {
    cmd_.setRuntime(secondFlag, needTwice, diffUse, dacOffset);
}

int FdtFlow::armDown(const SendFn &send) {
    if (!send)
        return -EINVAL;
    memcpy(cmd_.manualTable, cmd_.downTable, kFdtBaseTableLen);
    uint8_t payload[kFdtPayloadLen] {};
    buildFdtModePayload(cmd_, payload);
    int rc = normalizeSendResult(send(kCmdFdtMode, payload, sizeof(payload)));
    if (rc != 0)
        return rc;
    buildFdtDownPayload(cmd_, payload);
    return normalizeSendResult(send(kCmdFdtDown, payload, sizeof(payload)));
}

int FdtFlow::armUp(const SendFn &send) {
    if (!send)
        return -EINVAL;
    memcpy(cmd_.manualTable, cmd_.downTable, kFdtBaseTableLen);
    uint8_t payload[kFdtPayloadLen] {};
    buildFdtModePayload(cmd_, payload);
    int rc = normalizeSendResult(send(kCmdFdtMode, payload, sizeof(payload)));
    if (rc != 0)
        return rc;
    buildFdtUpPayload(cmd_, payload);
    return normalizeSendResult(send(kCmdFdtUp, payload, sizeof(payload)));
}

int FdtFlow::setMode(FdtMode mode, const SendFn &send, int64_t nowMs) {
    if (mode == mode_)
        return 0;
    if (mode == FdtMode::Idle) {
        mode_ = FdtMode::Idle;
        return 0;
    }
    if (mode == FdtMode::WaitDown) {
        const int rc = armDown(send);
        if (rc != 0)
            return rc;
        mode_ = FdtMode::WaitDown;
        return 0;
    }
    if (mode == FdtMode::WaitUp) {
        const int rc = armUp(send);
        if (rc != 0)
            return rc;
        memcpy(armedUpTable, cmd_.upTable, sizeof(armedUpTable));
        waitUpArmedMs_ = nowMs;
        waitUpRetries_ = 0;
        mode_ = FdtMode::WaitUp;
        return 0;
    }
    return -EINVAL;
}

void FdtFlow::updateBaseTableFromFrame(const uint8_t *payload, size_t payloadLength) {
    const uint16_t status = readLe16(payload);
    if (status == kFdtStatusDownGetUpBase) {
        if (payloadLength < 4U)
            return;
        const uint16_t touchflag = readLe16(payload + 2);
        const uint8_t *rawBase = payload + 4;
        const size_t rawLength = payloadLength - 4U;
        int secondFlag = cmd_.upSecondFlag;
        if (cmd_.upNeedTwice) {
            secondFlag = (cmd_.upRound > 0) ? 1 : 0;
            cmd_.upRound ^= 1;
        }
        upBaseFromRaw(touchflag,
                      secondFlag,
                      cmd_.upDiffUse,
                      cmd_.upDacOffset,
                      rawBase,
                      rawLength,
                      cmd_.upTable);
        return;
    }

    if (status == kFdtStatusUp || status == kFdtStatusReverse0 || status == kFdtStatusReverse2) {
        if (payloadLength < 4U)
            return;
        const uint8_t *rawBase = payload + 4;
        size_t rawLength = payloadLength - 4U;
        if (rawLength > static_cast<size_t>(kFdtBaseUpdateEntries * 2))
            rawLength = static_cast<size_t>(kFdtBaseUpdateEntries * 2);
        downBaseFromRaw(rawBase, rawLength, cmd_.downTable);
    }
}

int FdtFlow::feedRecord(uint8_t mpType,
                        const uint8_t *payload,
                        size_t payloadLength,
                        const SendFn &send,
                        uint32_t &eventsOut) {
    eventsOut = kFdtEventNone;
    if (!payload || (mpType != kMpTypeCmd && mpType != kMpTypeNotice))
        return -EAGAIN;

    GoodixFrameView frame {};
    if (!parseGoodixFrame(payload, payloadLength, frame) || !frame.payload || frame.payloadLength < 2U)
        return -EAGAIN;
    if (frame.cmd != kCmdFdtStatus && frame.cmd != kCmdFdtDown && frame.cmd != kCmdFdtMode &&
        frame.cmd != kCmdFdtUp)
        return -EAGAIN;

    if (!cmd_.baseTableInited)
        cmd_.init();
    updateBaseTableFromFrame(frame.payload, frame.payloadLength);

    const uint16_t status = readLe16(frame.payload);
    lastStatus_ = status;
    uint32_t events = statusToEvents(status);

    if ((events & kFdtEventReverse) && mode_ == FdtMode::WaitDown) {
        const int rc = armDown(send);
        if (rc != 0)
            return rc;
    }
    if ((events & kFdtEventReverse) && mode_ == FdtMode::WaitUp)
        events |= kFdtEventUp;

    if (events & kFdtEventDown)
        state_ = FdtState::Down;
    if (events & kFdtEventUp) {
        state_ = FdtState::Up;
        memcpy(lastGoodUpTable, armedUpTable, sizeof(lastGoodUpTable));
        lastGoodUpValid_ = true;
    }

    eventsOut = events;
    if (events == kFdtEventNone)
        return -EAGAIN;
    return 0;
}

int FdtFlow::poll(int64_t nowMs, const SendFn &send) {
    const int due = waitUpRetryDue(nowMs);
    if (due <= 0)
        return due;
    if (lastGoodUpValid_)
        memcpy(cmd_.upTable, lastGoodUpTable, sizeof(cmd_.upTable));
    const int rc = armUp(send);
    if (rc != 0)
        return rc;
    memcpy(armedUpTable, cmd_.upTable, sizeof(armedUpTable));
    waitUpArmedMs_ = nowMs;
    waitUpRetries_++;
    return 0;
}

int FdtFlow::waitUpRetryDue(int64_t nowMs) const {
    if (mode_ != FdtMode::WaitUp || state_ == FdtState::Up)
        return 0;
    if (waitUpArmedMs_ <= 0 || nowMs < waitUpArmedMs_)
        return 0;
    if (nowMs - waitUpArmedMs_ < static_cast<int64_t>(kFdtWaitUpRetryMs))
        return 0;
    if (waitUpRetries_ >= kFdtWaitUpMaxRetries)
        return -ETIMEDOUT;
    return 1;
}

} // namespace gxfp5130
