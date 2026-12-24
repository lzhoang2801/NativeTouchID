//
// ntid_milan_session.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_MILAN_SESSION_HPP
#define NTID_MILAN_SESSION_HPP

#include <atomic>
#include <functional>
#include <stdint.h>
#include <string>
#include <vector>

#include "../../sensors/ntid_sensor.hpp"
#include "ntid_milan_matcher.hpp"

struct NTIDMilanGallerySlot {
    uint32_t uid {0};
    uint8_t uuid[16] {};
    NTIDTemplateData tmpl {};
};

class NTIDMilanSession {
public:
    std::vector<NTIDMilanGallerySlot> decodeGallery(const std::vector<NTIDIdentityBlob> &gallery) const;

    void reset();

    void handleEnrollFrame(uint64_t opId,
                           const std::atomic<uint64_t> &activeOpId,
                           uint32_t targetSamples,
                           const NTIDRawFrame &frame,
                           const NTIDSensorCallbacks &callbacks,
                           const std::function<void()> &onCompletedDisarm,
                           const std::function<void(const std::string &)> &logFn = nullptr);

    void handleMatchFrame(uint64_t opId,
                          const std::atomic<uint64_t> &activeOpId,
                          const std::function<bool(std::vector<NTIDMilanGallerySlot> &, bool &)> &loadGallery,
                          const NTIDRawFrame &frame,
                          const NTIDSensorCallbacks &callbacks,
                          const std::function<void(const std::string &)> &logFn = nullptr);

    const NTIDMilanMatcher &matcher() const { return matcher_; }

private:
    NTIDMilanMatcher matcher_;
    uint64_t enrollOpId_ {0};
    NTIDTemplateData pendingEnroll_ {};
    uint64_t matchOpId_ {0};
    std::vector<NTIDMilanGallerySlot> gallery_;
    bool allowAdaptive_ {true};
};

#endif
