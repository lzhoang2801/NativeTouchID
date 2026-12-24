//
// ntid_sensor_registry.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_SENSOR_REGISTRY_HPP
#define NTID_SENSOR_REGISTRY_HPP

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "ntid_sensor.hpp"

class NTIDSensorRegistry {
public:
    using Factory = std::function<std::unique_ptr<INTIDSensorDriver>()>;

    struct Entry {
        NTIDSensorDescriptor desc;
        Factory factory;
    };

    static NTIDSensorRegistry &shared();

    void registerDriver(const NTIDSensorDescriptor &desc, Factory factory);

    const std::vector<Entry> &entries() const { return entries_; }

    std::unique_ptr<INTIDSensorDriver> createByID(const std::string &driverID) const;
    std::unique_ptr<INTIDSensorDriver> autoSelect(std::string *errorOut = nullptr) const;
    std::string formatSensorList() const;

private:
    NTIDSensorRegistry();
    void registerBuiltInDrivers();

    std::vector<Entry> entries_;
};

#endif
