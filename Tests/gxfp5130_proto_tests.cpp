//
// gxfp5130_proto_tests.cpp
// NativeTouchID
//
// Synthetic vectors for GXFP5130 MP/Goodix framing and checksums.
//

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <string>
#include <vector>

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

#define EXPECT_EQ_U32(actual, expected)                                                                       \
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

std::vector<uint8_t> hexBytes(const char *hex) {
    std::vector<uint8_t> out;
    size_t len = strlen(hex);
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9')
            return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f')
            return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F')
            return static_cast<uint8_t>(c - 'A' + 10);
        return 0;
    };
    for (size_t i = 0; i + 1 < len; i += 2)
        out.push_back(static_cast<uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    return out;
}

void testGoodixChecksumAndBuild() {
    const std::vector<uint8_t> versionReq = hexBytes("a8020001ff");
    std::vector<uint8_t> built;
    const uint8_t versionPayload[1] {0x01};
    EXPECT_EQ_U32(gxfp5130::goodixChecksum(0xA8, 2, versionPayload, 1), 0xFF);
    EXPECT_TRUE(gxfp5130::buildGoodixFrame(0xA8, versionPayload, sizeof(versionPayload), built));
    EXPECT_BYTES(built, versionReq);

    const uint8_t mcuTriggerPayload[5] {0x55, 0x34, 0x12, 0x00, 0x00};
    const std::vector<uint8_t> mcuTrigger = hexBytes("af060055341200005a");
    EXPECT_TRUE(gxfp5130::buildGoodixFrame(0xAF, mcuTriggerPayload, sizeof(mcuTriggerPayload), built));
    EXPECT_BYTES(built, mcuTrigger);

    const std::vector<uint8_t> regReq = hexBytes("82060000000004001e");
    uint8_t regPayload[5] {};
    gxfp5130::buildRegisterReadRequest(0x0000, 4, regPayload);
    EXPECT_EQ_U32(regPayload[0], 0x00);
    EXPECT_EQ_U32(regPayload[1], 0x00);
    EXPECT_EQ_U32(regPayload[2], 0x00);
    EXPECT_EQ_U32(regPayload[3], 0x04);
    EXPECT_EQ_U32(regPayload[4], 0x00);
    EXPECT_TRUE(gxfp5130::buildGoodixFrame(0x82, regPayload, sizeof(regPayload), built));
    EXPECT_BYTES(built, regReq);

    uint8_t zeroPayloadFrame[4] {};
    EXPECT_TRUE(gxfp5130::buildGoodixFrame(0x01, nullptr, 0, built));
    zeroPayloadFrame[0] = 0x01;
    zeroPayloadFrame[1] = 0x01;
    zeroPayloadFrame[2] = 0x00;
    zeroPayloadFrame[3] = gxfp5130::goodixChecksum(0x01, 1, nullptr, 0);
    EXPECT_BYTES(built, std::vector<uint8_t>(zeroPayloadFrame, zeroPayloadFrame + 4));

    EXPECT_TRUE(!gxfp5130::buildGoodixFrame(0xA8, nullptr, 1, built));
    std::vector<uint8_t> tooLarge(0xFF01, 0x00);
    EXPECT_TRUE(!gxfp5130::buildGoodixFrame(0xA8, tooLarge.data(), tooLarge.size(), built));
}

void testGoodixParse() {
    const std::vector<uint8_t> versionResp =
        hexBytes("a8110047465f4743435f45435f323030363700f3");
    gxfp5130::GoodixFrameView frame {};
    EXPECT_TRUE(gxfp5130::parseGoodixFrame(versionResp.data(), versionResp.size(), frame));
    EXPECT_EQ_U32(frame.cmd, 0xA8);
    EXPECT_EQ_U32(frame.declLen, 17);
    EXPECT_EQ_U32(frame.payloadLength, 16);
    EXPECT_EQ_U32(frame.checksum, 0xF3);
    EXPECT_TRUE(frame.checksumOk);
    EXPECT_TRUE(frame.payload != nullptr);
    EXPECT_TRUE(memcmp(frame.payload, "GF_GCC_EC_20067", 16) == 0);

    const std::vector<uint8_t> mcuResp =
        hexBytes("ae15000200310300000100006300000000000000000b0c36");
    EXPECT_TRUE(gxfp5130::parseGoodixFrame(mcuResp.data(), mcuResp.size(), frame));
    EXPECT_EQ_U32(frame.cmd, 0xAE);
    EXPECT_EQ_U32(frame.payloadLength, 20);
    EXPECT_TRUE(frame.checksumOk);
    EXPECT_EQ_U32(frame.payload[0], 0x02);
    EXPECT_EQ_U32(frame.payload[1], 0x00);

    std::vector<uint8_t> badChecksum = versionResp;
    badChecksum.back() ^= 0x01;
    EXPECT_TRUE(gxfp5130::parseGoodixFrame(badChecksum.data(), badChecksum.size(), frame));
    EXPECT_TRUE(!frame.checksumOk);

    std::vector<uint8_t> truncated = versionResp;
    truncated.pop_back();
    EXPECT_TRUE(!gxfp5130::parseGoodixFrame(truncated.data(), truncated.size(), frame));

    const uint8_t zeroDeclLen[4] {0x01, 0x00, 0x00, 0xAA};
    EXPECT_TRUE(!gxfp5130::parseGoodixFrame(zeroDeclLen, sizeof(zeroDeclLen), frame));
    EXPECT_TRUE(!gxfp5130::parseGoodixFrame(nullptr, 4, frame));
    EXPECT_TRUE(!gxfp5130::parseGoodixFrame(versionResp.data(), 3, frame));
}

void testBuildAndParseMp() {
    const std::vector<uint8_t> versionReqMp = hexBytes("a00500a5a8020001ff");
    const uint8_t versionReqGoodix[5] {0xA8, 0x02, 0x00, 0x01, 0xFF};
    std::vector<uint8_t> mp;
    EXPECT_TRUE(gxfp5130::buildMpFrame(gxfp5130::kMpTypeCmd, versionReqGoodix, sizeof(versionReqGoodix), mp));
    EXPECT_BYTES(mp, versionReqMp);

    gxfp5130::MpFrameView view {};
    EXPECT_TRUE(gxfp5130::parseMpFrame(mp.data(), mp.size(), view));
    EXPECT_EQ_U32(view.flags, 0xA0);
    EXPECT_EQ_U32(view.type, gxfp5130::kMpTypeCmd);
    EXPECT_EQ_U32(view.payloadLength, 5);
    EXPECT_TRUE(view.payload != nullptr && memcmp(view.payload, versionReqGoodix, 5) == 0);

    const std::vector<uint8_t> versionRespMp =
        hexBytes("a01400b4a8110047465f4743435f45435f323030363700f3");
    EXPECT_TRUE(gxfp5130::parseMpFrame(versionRespMp.data(), versionRespMp.size(), view));
    EXPECT_EQ_U32(view.type, gxfp5130::kMpTypeCmd);
    EXPECT_EQ_U32(view.payloadLength, 20);
    gxfp5130::GoodixFrameView goodix {};
    EXPECT_TRUE(gxfp5130::parseGoodixFrame(view.payload, view.payloadLength, goodix));
    EXPECT_TRUE(goodix.checksumOk);
    EXPECT_EQ_U32(goodix.cmd, 0xA8);

    const std::vector<uint8_t> noticeMp = hexBytes("c00300c3010203");
    EXPECT_TRUE(gxfp5130::parseMpFrame(noticeMp.data(), noticeMp.size(), view));
    EXPECT_EQ_U32(view.type, gxfp5130::kMpTypeNotice);
    EXPECT_EQ_U32(view.flags, 0xC0);
    EXPECT_EQ_U32(view.payloadLength, 3);

    const std::vector<uint8_t> tlsEmptyMp = hexBytes("b00000b0");
    EXPECT_TRUE(gxfp5130::parseMpFrame(tlsEmptyMp.data(), tlsEmptyMp.size(), view));
    EXPECT_EQ_U32(view.type, gxfp5130::kMpTypeTls);
    EXPECT_EQ_U32(view.payloadLength, 0);

    EXPECT_TRUE(!gxfp5130::buildMpFrame(0x0D, versionReqGoodix, sizeof(versionReqGoodix), mp));
    EXPECT_TRUE(!gxfp5130::buildMpFrame(gxfp5130::kMpTypeCmd, nullptr, 1, mp));
    std::vector<uint8_t> tooLargeMp(gxfp5130::kMpLenMax, 0x00);
    EXPECT_TRUE(!gxfp5130::buildMpFrame(gxfp5130::kMpTypeCmd, tooLargeMp.data(), tooLargeMp.size(), mp));
}

void testParseMpRejectsMalformed() {
    gxfp5130::MpFrameView view {};

    const std::vector<uint8_t> badType = hexBytes("d00000d1");
    EXPECT_TRUE(!gxfp5130::parseMpFrame(badType.data(), badType.size(), view));

    std::vector<uint8_t> badHeadCk = hexBytes("a00500a5a8020001ff");
    badHeadCk[3] ^= 0x01;
    EXPECT_TRUE(!gxfp5130::parseMpFrame(badHeadCk.data(), badHeadCk.size(), view));

    const std::vector<uint8_t> tooLargeLen = hexBytes("a0006ca0");
    EXPECT_TRUE(!gxfp5130::parseMpFrame(tooLargeLen.data(), tooLargeLen.size(), view));

    std::vector<uint8_t> truncated = hexBytes("a00500a5a8020001ff");
    truncated.resize(truncated.size() - 1);
    EXPECT_TRUE(!gxfp5130::parseMpFrame(truncated.data(), truncated.size(), view));

    const std::vector<uint8_t> shortFrame = hexBytes("a00500");
    EXPECT_TRUE(!gxfp5130::parseMpFrame(shortFrame.data(), shortFrame.size(), view));
    EXPECT_TRUE(!gxfp5130::parseMpFrame(nullptr, 4, view));

    // Parser accepts a frame followed by trailing bytes (total <= frameLen),
    // matching Linux gxfp_parse_mp_frame.
    std::vector<uint8_t> withTrailing = hexBytes("a00000a0");
    withTrailing.push_back(0xEE);
    EXPECT_TRUE(gxfp5130::parseMpFrame(withTrailing.data(), withTrailing.size(), view));
    EXPECT_EQ_U32(view.payloadLength, 0);
}

void testCommandHelpers() {
    uint8_t trigger[5] {};
    gxfp5130::buildMcuStateTrigger(65, 500000000ULL, trigger);
    // (65 % 60) * 1000 + 500 = 5500 = 0x157C
    EXPECT_EQ_U32(trigger[0], 0x55);
    EXPECT_EQ_U32(trigger[1], 0x7C);
    EXPECT_EQ_U32(trigger[2], 0x15);
    EXPECT_EQ_U32(trigger[3], 0x00);
    EXPECT_EQ_U32(trigger[4], 0x00);

    const uint8_t regData[4] {0x00, 0x08, 0x22, 0x00};
    uint16_t chipId = 0;
    EXPECT_TRUE(gxfp5130::parseChipId(regData, sizeof(regData), chipId));
    EXPECT_EQ_U32(chipId, 0x2208);
    EXPECT_EQ_U32(chipId, gxfp5130::kExpectedChipIdMilanL);
    // Live GXFP5130 (0x82 reg 0x0000 len 4) returns a2 04 25 00.
    const uint8_t liveRegData[4] {0xA2, 0x04, 0x25, 0x00};
    EXPECT_TRUE(gxfp5130::parseChipId(liveRegData, sizeof(liveRegData), chipId));
    EXPECT_EQ_U32(chipId, 0x2504);
    EXPECT_EQ_U32(chipId, gxfp5130::kExpectedChipIdGxfp5130);
    EXPECT_TRUE(!gxfp5130::parseChipId(regData, 3, chipId));
    EXPECT_TRUE(!gxfp5130::parseChipId(nullptr, 4, chipId));
}

} // namespace

int main() {
    testGoodixChecksumAndBuild();
    testGoodixParse();
    testBuildAndParseMp();
    testParseMpRejectsMalformed();
    testCommandHelpers();

    if (gFailures != 0) {
        fprintf(stderr, "%d test assertion(s) failed\n", gFailures);
        return 1;
    }
    printf("gxfp5130 proto tests: all passed\n");
    return 0;
}
