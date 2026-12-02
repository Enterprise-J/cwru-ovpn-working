#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct cwru_tunnel cwru_tunnel_t;
typedef enum { CWRU_TUNNEL_LOG, CWRU_TUNNEL_STATE, CWRU_TUNNEL_INFO, CWRU_TUNNEL_APP_CONTROL,
               CWRU_TUNNEL_ENDPOINT, CWRU_TUNNEL_CONNECTED, CWRU_TUNNEL_STOPPED,
               CWRU_TUNNEL_OVERFLOW } cwru_tunnel_event_kind_t;
#define CWRU_TUNNEL_INFO_BYTES 1048576
typedef enum { CWRU_TUNNEL_STATE_OTHER, CWRU_TUNNEL_STATE_RECONNECTING, CWRU_TUNNEL_STATE_AUTH_PENDING,
               CWRU_TUNNEL_STATE_ASSIGN_IP, CWRU_TUNNEL_STATE_GET_CONFIG, CWRU_TUNNEL_STATE_ADD_ROUTES,
               CWRU_TUNNEL_STATE_DISCONNECTED, CWRU_TUNNEL_STATE_AUTH_FAILED,
               CWRU_TUNNEL_STATE_SESSION_EXPIRED } cwru_tunnel_state_t;
typedef struct { const char *address; uint16_t port; } cwru_tunnel_dns_address_t;
typedef struct { int32_t priority; const cwru_tunnel_dns_address_t *addresses; size_t address_count;
                 const char *const *domains; size_t domain_count;
                 const char *security; const char *transport; const char *sni; } cwru_tunnel_dns_server_t;
typedef struct { const char *device; uint32_t device_index; const char *ipv4; const char *ipv6;
                 const char *server_host; const char *server_ip;
                 const cwru_tunnel_dns_server_t *servers; size_t server_count;
                 const char *const *search_domains; size_t search_domain_count; } cwru_tunnel_connection_t;
typedef struct { cwru_tunnel_event_kind_t kind; cwru_tunnel_state_t state; const char *name; const char *info;
                 bool is_error; bool is_fatal; uint64_t request;
                 const cwru_tunnel_connection_t *connection; } cwru_tunnel_event_t;
typedef void (*cwru_tunnel_event_fn)(void *context, const cwru_tunnel_event_t *event);

cwru_tunnel_t *cwru_tunnel_create(cwru_tunnel_event_fn callback, void *context);
void cwru_tunnel_set_physical_index(cwru_tunnel_t *tunnel, uint32_t index);
bool cwru_tunnel_start(cwru_tunnel_t *tunnel, const char *profile, const char *gui_version,
                       const char *server_override);
void cwru_tunnel_resolve_endpoint(cwru_tunnel_t *tunnel, uint64_t request, bool allowed);
void cwru_tunnel_reconnect(cwru_tunnel_t *tunnel, int seconds);
void cwru_tunnel_stop(cwru_tunnel_t *tunnel);
void cwru_tunnel_destroy(cwru_tunnel_t *tunnel);

typedef enum { CWRU_PROFILE_DIRECTIVE, CWRU_PROFILE_BLOCK, CWRU_PROFILE_ACCESS_SERVER_METADATA } cwru_profile_option_kind_t;
typedef enum { CWRU_PROFILE_SCOPE_PROFILE, CWRU_PROFILE_SCOPE_CONNECTION_BLOCK } cwru_profile_scope_t;
typedef enum { CWRU_PROFILE_ELIGIBLE, CWRU_PROFILE_PARSE_FAILED, CWRU_PROFILE_NOT_AUTOLOGIN,
               CWRU_PROFILE_EXTERNAL_KEY, CWRU_PROFILE_KEY_NEEDS_PASSWORD,
               CWRU_PROFILE_TLS_MATERIAL_INVALID } cwru_profile_eligibility_t;
typedef void (*cwru_profile_option_fn)(void *context, cwru_profile_option_kind_t kind,
                                       const char *const *arguments, size_t argument_count);
bool cwru_profile_options(const char *text, cwru_profile_scope_t scope, cwru_profile_option_fn callback,
                          void *context);
cwru_profile_eligibility_t cwru_profile_eligible(const char *filtered_profile);
#ifdef __cplusplus
}
#endif
