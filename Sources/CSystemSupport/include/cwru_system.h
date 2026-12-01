#pragma once
#include <dispatch/dispatch.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*cwru_system_address_fn)(void *context, const char *address);
bool cwru_system_resolve_addresses(const char *host, bool dual_stack, int timeout_seconds, cwru_system_address_fn callback, void *context);
void cwru_system_resolve_gateway(const char *host, const char *server, int timeout_seconds, cwru_system_address_fn callback, void *context);
typedef void (*cwru_system_power_fn)(void *context, bool awake);
bool cwru_system_observe_power(dispatch_queue_t queue, cwru_system_power_fn callback, void *context);

#ifdef __cplusplus
}
#endif
