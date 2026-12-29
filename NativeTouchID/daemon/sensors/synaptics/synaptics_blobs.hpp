#ifndef SYNAPTICS_BLOBS_HPP
#define SYNAPTICS_BLOBS_HPP

#include <cstdint>
#include <vector>

namespace synaptics {
namespace blobs {

extern const char* const kPairingProductName;
extern const char* const kPairingSerialNumber;

extern const uint8_t kFwPubX[32];
extern const uint8_t kFwPubY[32];

extern const std::vector<uint8_t> kInitHardcoded9A;
extern const std::vector<uint8_t> kDbWriteEnable9A;
extern const std::vector<uint8_t> kCaptureProg0199;
extern const std::vector<uint8_t> kCalibBlob0199;

extern const std::vector<uint8_t> kChunk4eIdentify;
extern const std::vector<uint8_t> kChunk2eIdentify;
extern const std::vector<uint8_t> kChunk26Enroll;
extern const std::vector<uint8_t> kChunk2eEnroll;

extern const std::vector<uint8_t> kGlowStartScan;
extern const std::vector<uint8_t> kGlowEndScan;

} // namespace blobs
} // namespace synaptics

#endif
