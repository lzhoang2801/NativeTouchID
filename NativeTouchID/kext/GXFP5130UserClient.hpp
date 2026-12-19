//
// GXFP5130UserClient.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GXFP5130_USER_CLIENT_HPP
#define GXFP5130_USER_CLIENT_HPP

#include <IOKit/IOUserClient.h>

#include "GXFP5130Service.hpp"

class GXFP5130UserClient : public IOUserClient {
    OSDeclareDefaultStructors(GXFP5130UserClient)

public:
    bool initWithTask(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    IOReturn clientClose() override;
    IOReturn externalMethod(uint32_t selector,
                            IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *dispatch,
                            OSObject *target,
                            void *reference) override;

private:
    static IOReturn sDispatchMethod(OSObject *target, void *reference, IOExternalMethodArguments *args);
    IOReturn dispatchMethod(uint32_t selector, IOExternalMethodArguments *args);

    GXFP5130Service *owner {nullptr};
    bool isAdmin {false};
};

#endif
