//
// ntid_sensor_registry.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_sensor_registry.hpp"

#include <stdio.h>

#include "goodix533c/ntid_sensor_goodix533c.hpp"
#include "gxfp5130/ntid_sensor_gxfp5130.hpp"

NTIDSensorRegistry &NTIDSensorRegistry::shared() {
    static NTIDSensorRegistry instance;
    return instance;
}

NTIDSensorRegistry::NTIDSensorRegistry() { registerBuiltInDrivers(); }

void NTIDSensorRegistry::registerBuiltInDrivers() {
    registerDriver(NTIDGoodix533cSensor::staticDescriptor(), []() { return std::make_unique<NTIDGoodix533cSensor>(); });
    registerDriver(NTIDGxfp5130Sensor::staticDescriptor(), []() { return std::make_unique<NTIDGxfp5130Sensor>(); });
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
        // Keep the token before present=... intact so Tools/install_daemon.sh can
        // continue to select the first present sensor with awk '$3 == "present=1"'.
        std::string transport = usbIds.empty() ? "transport=acpi" : ("usb=" + usbIds);
        char line[320];
        snprintf(line,
                 sizeof(line),
                 "%-14s %s present=%d caps=0x%x (%s)%s%s\n",
                 entry.desc.id,
                 transport.c_str(),
                 present ? 1 : 0,
                 entry.desc.capabilities,
                 entry.desc.displayName,
                 detail.empty() ? "" : " - ",
                 detail.c_str());
        out += line;
    }
    return out;
}
