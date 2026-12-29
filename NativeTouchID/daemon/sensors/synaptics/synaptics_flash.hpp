#ifndef SYNAPTICS_FLASH_HPP
#define SYNAPTICS_FLASH_HPP

#include "synaptics_tls.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace synaptics {

struct FlashBlock {
	uint16_t id {0};
	size_t offset {0};
	std::vector<uint8_t> body;
};

class TLSFlash {
public:
	static constexpr uint8_t kPartitionTLS = 0x01;
	static constexpr uint32_t kTLSFlashSize = 0x1000;

	static std::vector<uint8_t> readTLSFlashCommand();
	static bool unwrapReadFlashResponse(const std::vector<uint8_t>& r,
										uint16_t& statusOut,
										std::vector<uint8_t>& dataOut,
										std::string* err = nullptr);

	static bool parseChain(const std::vector<uint8_t>& data,
						   std::vector<FlashBlock>& blocksOut,
						   std::string* err = nullptr);

	static bool recoverMaterial(const std::vector<FlashBlock>& blocks,
								const std::string& productName,
								const std::string& serialNumber,
								ServerECDH& serverECDHOut,
								HostKey& hostKeyOut,
								std::string* err = nullptr);
};

} // namespace synaptics

#endif
