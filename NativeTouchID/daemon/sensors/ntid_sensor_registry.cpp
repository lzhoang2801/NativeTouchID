//
// ntid_sensor_registry.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_sensor_registry.hpp"

#include <stdio.h>

#include "controlvault3/ntid_sensor_controlvault3.hpp"
#include "goodix533c/ntid_sensor_goodix533c.hpp"
#include "libfprint/ntid_sensor_libfprint.hpp"

NTIDSensorRegistry &NTIDSensorRegistry::shared() {
    static NTIDSensorRegistry instance;
    return instance;
}

NTIDSensorRegistry::NTIDSensorRegistry() { registerBuiltInDrivers(); }

void NTIDSensorRegistry::registerBuiltInDrivers() {
    registerDriver(NTIDGoodix533cSensor::staticDescriptor(), []() { return std::make_unique<NTIDGoodix533cSensor>(); });
    registerDriver(NTIDControlVault3Sensor::staticDescriptor(),
                   []() { return std::make_unique<NTIDControlVault3Sensor>(); });
    // Registered last so native IOKit drivers always win over the optional runtime libfprint fallback.
    registerDriver(NTIDLibfprintSensor::staticDescriptor(), []() { return std::make_unique<NTIDLibfprintSensor>(); });
}

void NTIDSensorRegistry::registerDriver(const NTIDSensorDescriptor &desc, Factory factory) {
    if (!desc.id || !factory)
        return;
    entries_.push_back({desc, std::move(factory)});
}

std::unique_ptr<INTIDSensorDriver> NTIDSensorRegistry::createByID(const std::string &driverID) const {
    for (const Entry &entry : entries_) {
        if (driverID == entry.desc.id)
            return entry.factory();
    }
    return nullptr;
}

std::unique_ptr<INTIDSensorDriver> NTIDSensorRegistry::autoSelect(std::string *selectedInfoOut) const {
    for (const Entry &entry : entries_) {
        auto driver = entry.factory();
        std::string detail;
        if (driver && driver->probe(&detail)) {
            if (selectedInfoOut)
                *selectedInfoOut = std::string(entry.desc.id) + " (" + detail + ")";
            return driver;
        }
    }
    return nullptr;
}

std::string NTIDSensorRegistry::formatSensorList() const {
    std::string out;
    for (const Entry &entry : entries_) {
        auto drv = entry.factory();
        std::string detail;
        bool present = drv && drv->probe(&detail);
        std::string usbIds;
        for (size_t i = 0; i < entry.desc.usbMatches.size(); i++) {
            char idBuf[16];
            snprintf(idBuf,
                     sizeof(idBuf),
                     "%s%04x:%04x",
                     i == 0 ? "" : ",",
                     entry.desc.usbMatches[i].vendorID,
                     entry.desc.usbMatches[i].productID);
            usbIds += idBuf;
        }
        if (usbIds.empty())
            usbIds = "dynamic";
        char line[320];
        snprintf(line,
                 sizeof(line),
                 "%-14s usb=%s present=%d caps=0x%x (%s)%s%s\n",
                 entry.desc.id,
                 usbIds.c_str(),
                 present ? 1 : 0,
                 entry.desc.capabilities,
                 entry.desc.displayName,
                 detail.empty() ? "" : " - ",
                 detail.c_str());
        out += line;
    }
    return out;
}
