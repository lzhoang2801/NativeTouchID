#ifndef SYNAPTICS_PROTOCOL_HPP
#define SYNAPTICS_PROTOCOL_HPP

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace synaptics {

enum class CaptureMode : uint8_t {
	Calibrate = 1,
	Identify = 2,
	Enroll = 3
};

struct DBInfo {
	uint32_t total {0};
	uint32_t used {0};
	uint32_t free {0};
	uint16_t records {0};
	std::vector<uint16_t> roots;
};

struct DBRecord {
	uint16_t dbid {0};
	uint16_t type {0};
	uint16_t storage {0};
	std::vector<uint16_t> children;
};

struct FingerEntry {
	uint16_t dbid {0};
	uint16_t subtype {0};
	uint16_t storage {0};
	uint16_t valueSize {0};
};

struct UserRecord {
	uint16_t dbid {0};
	std::vector<FingerEntry> fingers;
};

struct EnrollmentUpdate {
	std::vector<uint8_t> header;
	std::vector<uint8_t> templateData;
	std::vector<uint8_t> tid;
	bool hasTemplate {false};
	bool hasTid {false};
};

struct MatchResult {
	uint32_t usrid {0};
	uint16_t subtype {0};
	std::vector<uint8_t> hash;
};

class SensorCaptureBuilder {
public:
	static constexpr int kBytesPerLine = 0x78; // 120
	static constexpr int kRepeatMultiplier = 2;
	static constexpr int kLinesPerCalibData = 112;
	static constexpr int kLineWidth = 112;
	static constexpr int kKeyCalibLine = 0x38; // 56
	static constexpr int kCalibFrames = 3;
	static constexpr int kCalibIterations = 3;

	static int linesPerFrame();
	static std::vector<uint8_t> averageCalib(const std::vector<uint8_t>& rawData, int lpf);
	static std::vector<uint8_t> processCalibResults(const std::vector<uint8_t>& cooked,
													const std::vector<uint8_t>& prevCalib);
	static std::vector<uint8_t> buildCmd02(CaptureMode mode,
										   const std::vector<uint8_t>& fcv,
										   const std::vector<uint8_t>& calibData);
};

class TemplateDB {
public:
	using TxFunc = std::function<bool(const std::vector<uint8_t>& payload,
									  std::vector<uint8_t>& replyOut,
									  std::string* err)>;

	explicit TemplateDB(TxFunc tx) : tx_(std::move(tx)) {}

	static std::vector<uint8_t> makeIdentityBlob(uint32_t uid, const uint8_t uuid[16]);
	static std::vector<uint8_t> makeFingerData(uint16_t subtype,
											   const std::vector<uint8_t>& tmpl,
											   const std::vector<uint8_t>& tid);
	static bool parseNewImage(const std::vector<uint8_t>& res, EnrollmentUpdate& out, std::string* err);
	static std::vector<uint8_t> matchRequest();
	static bool parseMatchResult(const std::vector<uint8_t>& res, MatchResult& out, std::string* err);

	bool getDbInfo(DBInfo& out, std::string* err);
	bool getOrCreateStorage(uint16_t& stgIdOut, std::string* err);
	bool lookupOrCreateUser(uint32_t uid, const uint8_t uuid[16], uint16_t stgId,
							UserRecord& userOut, std::string* err);
	bool findUser(uint32_t uid, const uint8_t uuid[16], uint16_t stgId,
				  bool& foundOut, UserRecord& userOut, std::string* err);
	bool addFinger(uint16_t userId, uint16_t stgId, const std::vector<uint8_t>& fingerBlob,
				   uint16_t& recIdOut, std::string* err);
	bool deleteRecord(uint16_t dbid, std::string* err);
	bool getRecordChildren(uint16_t dbid, DBRecord& out, std::string* err);

	bool createEnrollment(std::string* err);
	bool enrollmentUpdateEnd(std::string* err);
	bool enrollmentUpdateStart(uint32_t keyIn, uint32_t& keyOut, std::string* err);
	bool enrollmentUpdate(const std::vector<uint8_t>& prev, std::vector<uint8_t>& replyBodyOut, std::string* err);

private:
	TxFunc tx_;
	bool writeEnable(std::string* err);
	bool callCleanups(std::string* err);
};

} // namespace synaptics

#endif

