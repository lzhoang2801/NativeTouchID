#ifndef NTID_SENSOR_SYNAPTICS_HPP
#define NTID_SENSOR_SYNAPTICS_HPP

#include "../ntid_sensor.hpp"
#include "X280USBBridge.h"
#include "synaptics_protocol.hpp"
#include "synaptics_tls.hpp"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <thread>

class NTIDSynapticsSensor : public INTIDSensorDriver {
public:
	NTIDSynapticsSensor();
	~NTIDSynapticsSensor() override;

	static const NTIDSensorDescriptor &staticDescriptor();
	const NTIDSensorDescriptor &descriptor() const override { return staticDescriptor(); }

	bool probe(std::string *detailOut = nullptr) const override;
	bool open(const NTIDSensorInitOptions &options,
			  const NTIDSensorCallbacks &callbacks,
			  std::string *errorOut = nullptr) override;
	void close() override;
	bool isOpen() const override;

	std::string serialNumber() const override;
	std::string statusSummary() const override;

	bool startEnroll(uint64_t opId,
					 uint32_t uid,
					 const uint8_t identityUUID[16],
					 std::string *errorOut = nullptr) override;
	bool continueEnroll(uint64_t opId, std::string *errorOut = nullptr) override;
	bool startMatch(uint64_t opId,
					const std::vector<NTIDIdentityBlob> &gallery,
					bool extendEnroll,
					bool allowAdaptiveUpdate,
					std::string *errorOut = nullptr) override;
	bool startPresenceDetect(uint64_t opId, std::string *errorOut = nullptr) override;
	void cancelOperation(uint64_t opId) override;

	void onIdentityRemoved(uint32_t uid,
						   const uint8_t uuid[16],
						   const std::vector<uint8_t> &templateBlob) override;

	// Reopen the sensor on demand: a wake that the power notification did not cover
	// (display sleep, or a failed reopen) used to leave every arm failing "Not open".
	bool ensureOpen(std::string *errorOut);
	void hardClose();
	void wakeRecoveryLoop(NTIDSensorInitOptions opts, NTIDSensorCallbacks cbs, uint64_t gen);

	bool handleControlCommand(const std::string &cmd,
						 const std::string &arg,
						 std::string &replyOut) override;

	void prepareForSleep() override;
	void handleWake() override;

private:
	mutable std::mutex ioMutex_;
	X280USBHandle *usb_ {nullptr};
	uint8_t pipeOut_ {0};
	uint8_t pipeIn_ {0};
	uint8_t pipeData_ {0};
	uint8_t pipeInt_ {0};
	uint16_t intMaxPacket_ {8};

	bool open_ {false};
	std::string serial_;
	std::string productName_;
	std::string pairingSerial_;

	synaptics::TLSSession tls_;
	std::vector<uint8_t> fcv_;
	std::vector<uint8_t> calibData_;

	NTIDSensorCallbacks callbacks_;
	NTIDSensorInitOptions initOptions_;

	std::thread worker_;
	std::timed_mutex wakeMutex_;
	std::atomic<bool> wakePending_ {false};
	std::atomic<bool> asleep_ {false};
	std::atomic<uint64_t> wakeGen_ {0};
	std::atomic<bool> wakeRunning_ {false};
	// --- wake hardening (fix-wake-hang.py) ---
	std::atomic<bool> workerDone_ {true};
	std::atomic<bool> workerTidValid_ {false};
	std::thread::id workerTid_ {};
	std::atomic<uint64_t> activeOpId_ {0};
	std::atomic<bool> cancelRequested_ {false};
	std::atomic<bool> enrollContinueFlag_ {false};
	std::atomic<uint64_t> wakeSeq_ {0};   // tang moi lan sleep/wake
	                                      // de capture dang chay biet ma dung

	// Arm den truoc khi cam bien mo xong (macOS chi arm 1 lan sau wake).
	std::mutex pendingMutex_;
	bool hasPendingArm_ = false;
	int pendingArmType_ = 0;      // 1=match, 2=presence
	uint64_t pendingArmOp_ = 0;
	std::vector<NTIDIdentityBlob> pendingArmGallery_;
	bool pendingArmExtend_ = false;
	void armPendingIfAny();
	bool startMatchNow(uint64_t opId, const std::vector<NTIDIdentityBlob> &gallery, bool extendEnroll);

	void stopWorker();
	void log(const std::string &msg) const;

	bool sendRawCommand(const std::vector<uint8_t> &txBytes,
						std::vector<uint8_t> &rxOut,
						std::string *err);
	bool sendAppCommand(const std::vector<uint8_t> &plainPayload,
						std::vector<uint8_t> &decryptedWithStatusOut,
						std::string *err);
	bool sendAppChecked(const std::vector<uint8_t> &plainPayload,
						std::vector<uint8_t> &bodyOut,
						std::string *err);
	bool waitInterrupt(std::vector<uint8_t> &eventOut, int overallMs, std::string *err);
	void drainInterrupts(int maxMs = 300);
	void resetSensorState();

	bool calibrateSensor(std::string *err);
	bool captureOnce(synaptics::CaptureMode mode, bool &shortTouchOut, std::string *err);
	// Nháy một màu trong finger_ms/result_ms rồi tắt ngay.
	void ledPulse(const std::string &name, const std::string &msStr);
	// LED policy helper: the single gate for every 0x39 send (see ntidd-led.conf).
	void ledScript(bool startScript, std::vector< uint8_t > &dummy, bool lit = false);
	void ledPreset(const std::string &name, std::vector< uint8_t > &dummy);
	// Flash a result colour for result_ms, then go dark.
	void ledFlash(const std::string &name);

	void runEnrollWorker(uint64_t opId, uint32_t uid, std::vector<uint8_t> uuidVec);
	void runExtendWorker(uint64_t opId, const std::vector<NTIDIdentityBlob> &gallery);
	void runMatchWorker(uint64_t opId, std::vector<NTIDIdentityBlob> gallery);
	void runPresenceWorker(uint64_t opId);
};

#endif
