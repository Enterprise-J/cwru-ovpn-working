#include "cwru_system.h"
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <memory>
#include <new>

namespace {
struct Observer {
    cwru_system_power_fn notify;
    void *context;
    io_connect_t connection;
};

void power_message(void *opaque, io_service_t, natural_t kind, void *argument) {
    auto &observer = *static_cast<Observer *>(opaque);
    if (kind == kIOMessageCanSystemSleep || kind == kIOMessageSystemWillSleep)
        IOAllowPowerChange(observer.connection, reinterpret_cast<intptr_t>(argument));
    if (kind == kIOMessageSystemWillSleep || kind == kIOMessageSystemHasPoweredOn)
        observer.notify(observer.context, kind == kIOMessageSystemHasPoweredOn);
}
}

bool cwru_system_observe_power(dispatch_queue_t queue, cwru_system_power_fn callback, void *context) {
    if (!callback)
        return false;
    std::unique_ptr<Observer> observer(new (std::nothrow) Observer{callback, context, IO_OBJECT_NULL});
    if (!observer)
        return false;
    IONotificationPortRef port = nullptr;
    io_object_t notifier = IO_OBJECT_NULL;
    observer->connection = IORegisterForSystemPower(observer.get(), &port, power_message, &notifier);
    if (observer->connection == IO_OBJECT_NULL)
        return false;
    observer.release();
    IONotificationPortSetDispatchQueue(port, queue);
    return true;
}
