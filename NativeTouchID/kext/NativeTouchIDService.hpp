//
// NativeTouchIDService.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NATIVE_TOUCHID_SERVICE_HPP
#define NATIVE_TOUCHID_SERVICE_HPP

#include <Headers/kern_util.hpp>
#include <IOKit/IOService.h>

class EXPORT NativeTouchID : public IOService {
OSDeclareDefaultStructors(NativeTouchID)

    public : IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;

private:
    static bool handleBSDResourcePublished(void *target, void *refCon, IOService *newService, IONotifier *notifier);
    static bool handleAKSServicePublished(void *target, void *refCon, IOService *newService, IONotifier *notifier);

    IONotifier *bsdNotifier {nullptr};
    IONotifier *aksNotifier {nullptr};
};

#endif
