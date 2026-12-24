//
// ntid_press_session.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_PRESS_SESSION_HPP
#define NTID_PRESS_SESSION_HPP

#include <atomic>
#include <functional>
#include <stdint.h>
#include <string>
#include <vector>

#include "../../sensors/ntid_sensor.hpp"
#include "ntid_press_matcher.hpp"

struct NTIDPressGallerySlot {
    uint32_t uid {0};
    uint8_t uuid[16] {};
    NTIDPressTemplate tmpl {};
};

class NTIDPressSession {
public:
    std::vector<NTIDPressGallerySlot> decodeGallery(const std::vector<NTIDIdentityBlob> &gallery) const;

    void reset();

    void handleEnrollFrame(uint64_t opId,
                           const std::atomic<uint64_t> &activeOpId,
                           uint32_t targetSamples,
                           const NTIDGrayFrame &frame,
                           const NTIDSensorCallbacks &callbacks,
                           const std::function<void()> &onCompletedDisarm,
                           const std::function<void(const std::string &)> &logFn = nullptr);

    void handleMatchFrame(uint64_t opId,
                          const std::atomic<uint64_t> &activeOpId,
                          const std::function<bool(std::vector<NTIDPressGallerySlot> &, bool &)> &loadGallery,
                          const NTIDGrayFrame &frame,
                          const NTIDSensorCallbacks &callbacks,
                          const std::function<void(const std::string &)> &logFn = nullptr);

    const NTIDPressMatcher &matcher() const { return matcher_; }

private:
    NTIDPressMatcher matcher_;
    uint64_t enrollOpId_ {0};
    NTIDPressTemplate pendingEnroll_ {};
    uint64_t matchOpId_ {0};
    std::vector<NTIDPressGallerySlot> gallery_;
    bool allowAdaptive_ {true};
};

#endif
