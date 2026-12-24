//
// kern_start.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include <Headers/kern_api.hpp>
#include <Headers/kern_util.hpp>
#include <Headers/plugin_start.hpp>

#include "kern_acm.hpp"
#include "kern_aks.hpp"
#include "kern_eos.hpp"

static const char *bootargOff[] {
    "-ntidoff",
};

static const char *bootargDebug[] {
    "-ntiddbg",
};

static const char *bootargBeta[] {
    "-ntidbeta",
};

static void ntidPluginStart() {
    gNTIDEOS.init();
    gNTIDACM.init();
    gNTIDAKS.init();
    DBGLOG("init", "NativeTouchID initialized");
}

PluginConfiguration ADDPR(config) {
    xStringify(PRODUCT_NAME),
    parseModuleVersion(xStringify(MODULE_VERSION)),
    LiluAPI::AllowNormal,
    bootargOff,
    arrsize(bootargOff),
    bootargDebug,
    arrsize(bootargDebug),
    bootargBeta,
    arrsize(bootargBeta),
    KernelVersion::Ventura,
    KernelVersion::Tahoe,
    ntidPluginStart,
};
