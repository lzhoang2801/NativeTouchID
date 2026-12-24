//
// NativeTouchIDService.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "NativeTouchIDService.hpp"

#include <Headers/kern_version.hpp>
#include <Headers/plugin_start.hpp>
#include <IOKit/IONotifier.h>

#include "kern_acm.hpp"
#include "kern_aks.hpp"
#include "kern_eos.hpp"

OSDefineMetaClassAndStructors(NativeTouchID, IOService)

    bool NativeTouchID::handleBSDResourcePublished(void *, void *, IOService *, IONotifier *notifier) {
    gNTIDEOS.ensureCoprocessorProperty();
    if (notifier)
        notifier->disable();
    return true;
}

bool NativeTouchID::handleAKSServicePublished(void *, void *, IOService *newService, IONotifier *notifier) {
    gNTIDAKS.attachToService(newService);
    if (gNTIDAKS.isHooked() && notifier)
        notifier->disable();
    return true;
}

IOService *NativeTouchID::probe(IOService *provider, SInt32 *score) {
    setProperty("VersionInfo", kextVersion);
    IOService *service = IOService::probe(provider, score);
    return ADDPR(startSuccess) ? service : nullptr;
}

bool NativeTouchID::start(IOService *provider) {
    if (!IOService::start(provider)) {
        SYSLOG("service", "failed to start IOService superclass");
        return false;
    }
    if (!ADDPR(startSuccess))
        return false;

    // Wait until IOBSD before setting apple-coprocessor-version so AppleKeyStore
    // and ACM finish booting in software mode first.
    OSDictionary *matching = IOService::resourceMatching("IOBSD");
    if (matching) {
        bsdNotifier =
            IOService::addMatchingNotification(gIOPublishNotification, matching, handleBSDResourcePublished, this);
        matching->release();
    }
    if (!bsdNotifier) {
        SYSLOG("service", "failed to register IOBSD resource notification");
    } else if (gNTIDEOS.isCoprocessorPropertySet()) {
        bsdNotifier->remove();
        bsdNotifier = nullptr;
    }

    OSDictionary *aksMatching = IOService::serviceMatching("AppleKeyStore");
    if (aksMatching) {
        aksNotifier =
            IOService::addMatchingNotification(gIOPublishNotification, aksMatching, handleAKSServicePublished, this);
        aksMatching->release();
    }
    if (aksNotifier && gNTIDAKS.isHooked()) {
        aksNotifier->remove();
        aksNotifier = nullptr;
    }

    registerService();
    DBGLOG("service", "NativeTouchID service registered");
    return true;
}

void NativeTouchID::stop(IOService *provider) {
    if (bsdNotifier) {
        bsdNotifier->remove();
        bsdNotifier = nullptr;
    }
    if (aksNotifier) {
        aksNotifier->remove();
        aksNotifier = nullptr;
    }
    gNTIDAKS.detach();
    gNTIDEOS.unpublishBridgeNub();
    (void)gNTIDACM.setBiometryAvailability(1U, false);
    IOService::stop(provider);
}
