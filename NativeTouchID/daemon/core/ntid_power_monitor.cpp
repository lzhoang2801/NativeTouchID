//
// ntid_power_monitor.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_power_monitor.hpp"

#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>

NTIDPowerMonitor::~NTIDPowerMonitor() { stop(); }

bool NTIDPowerMonitor::start(std::function<void()> onWillSleep, std::function<void()> onHasPoweredOn) {
    stop();
    onWillSleep_ = std::move(onWillSleep);
    onHasPoweredOn_ = std::move(onHasPoweredOn);

    rootPort_ = IORegisterForSystemPower(this, &notifyPort_, &NTIDPowerMonitor::powerCallback, &notifier_);
    if (rootPort_ == IO_OBJECT_NULL || !notifyPort_) {
        stop();
        return false;
    }

    queue_ = dispatch_queue_create("com.lzhoang2801.ntid.power", DISPATCH_QUEUE_SERIAL);
    if (!queue_) {
        stop();
        return false;
    }
    IONotificationPortSetDispatchQueue(notifyPort_, queue_);
    return true;
}

void NTIDPowerMonitor::stop() {
    if (notifier_ != IO_OBJECT_NULL) {
        IODeregisterForSystemPower(&notifier_);
        notifier_ = IO_OBJECT_NULL;
    }
    if (notifyPort_) {
        IONotificationPortDestroy(notifyPort_);
        notifyPort_ = nullptr;
    }
    if (queue_) {
        dispatch_sync_f(queue_, nullptr, [](void *) {});
        dispatch_release(queue_);
        queue_ = nullptr;
    }
    if (rootPort_ != IO_OBJECT_NULL) {
        IOServiceClose(rootPort_);
        rootPort_ = IO_OBJECT_NULL;
    }
}

void NTIDPowerMonitor::powerCallback(void *refCon, io_service_t, natural_t messageType, void *messageArgument) {
    auto *self = static_cast<NTIDPowerMonitor *>(refCon);
    if (!self)
        return;

    switch (messageType) {
    case kIOMessageCanSystemSleep:
        IOAllowPowerChange(self->rootPort_, reinterpret_cast<intptr_t>(messageArgument));
        break;
    case kIOMessageSystemWillSleep:
        if (self->onWillSleep_)
            self->onWillSleep_();
        IOAllowPowerChange(self->rootPort_, reinterpret_cast<intptr_t>(messageArgument));
        break;
    case kIOMessageSystemWillPowerOn:
        // Wake sớm: thiết bị USB chưa resume xong nhưng ntidd có thể bắt đầu dò
        // ngay trong nền, xong trước khi màn hình sáng.
        if (self->onHasPoweredOn_)
            self->onHasPoweredOn_();
        break;
    case kIOMessageSystemHasPoweredOn:
        if (self->onHasPoweredOn_)
            self->onHasPoweredOn_();
        break;
    default:
        break;
    }
}
