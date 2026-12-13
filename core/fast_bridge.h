#ifndef FAST_BRIDGE_H
#define FAST_BRIDGE_H

#include <windows.h>
#include <stdint.h>
#include "engine.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FA_ABI_VERSION 1u

#define FA_TLS_NONE            0u
#define FA_TLS_IS_CLIENT_HELLO (1u << 0)
#define FA_TLS_HAS_SNI         (1u << 1)
#define FA_TLS_DOMAIN_MATCHED  (1u << 2)

typedef uint32_t (*fa_abi_version_fn)(void);
typedef void     (*fa_hostlist_set_entries_fn)(const char **domains, uint32_t count);
typedef int32_t  (*fa_hostlist_contains_fn)(const char *hostname);
typedef int32_t  (*fa_hostlist_contains_len_fn)(const uint8_t *hostname, uint32_t len);
typedef void     (*fa_ip_ranges_set_raw_fn)(const uint32_t *networks_host, const uint32_t *masks_host, uint32_t count);
typedef int32_t  (*fa_ip_range_contains_fn)(uint32_t ip_network_order);
typedef void     (*fa_hop_cache_clear_fn)(void);
typedef void     (*fa_hop_cache_record_fn)(uint32_t src_ip_net, uint8_t observed_ttl);
typedef int32_t  (*fa_hop_cache_lookup_fn)(uint32_t dst_ip_net, uint8_t *out_hops);
typedef int32_t  (*fa_find_sni_fn)(const uint8_t *payload, uint32_t payload_len,
                                   uint32_t *out_offset, uint32_t *out_len);
typedef uint32_t (*fa_inspect_tls_client_hello_fn)(const uint8_t *payload, uint32_t payload_len,
                                                   int32_t all_domains,
                                                   uint32_t *out_sni_offset, uint32_t *out_sni_len);
typedef int32_t  (*fa_compute_multisplit_cuts_fn)(uint32_t payload_len, uint32_t sni_offset, uint32_t sni_len,
                                                  uint8_t fragment_count, uint32_t *out_cuts, int32_t max_cuts);

typedef int32_t  (*fa_tg_proxy_start_fn)(uint16_t port, int32_t allow_lan,
                                         const char *user, const char *pass, const char *custom_domain);
typedef void     (*fa_tg_proxy_stop_fn)(void);
typedef int32_t  (*fa_tg_proxy_is_running_fn)(void);
typedef void     (*fa_tg_proxy_get_stats_fn)(tg_proxy_stats_t *out_stats);
typedef int32_t  (*fa_tg_proxy_test_dcs_fn)(const char *custom_domain, int32_t timeout_ms,
                                            tg_dc_probe_t *out_probes, int32_t max_probes);

typedef struct {
    fa_abi_version_fn               abi_version;
    fa_hostlist_set_entries_fn      hostlist_set_entries;
    fa_hostlist_contains_fn         hostlist_contains;
    fa_hostlist_contains_len_fn     hostlist_contains_len;
    fa_ip_ranges_set_raw_fn         ip_ranges_set_raw;
    fa_ip_range_contains_fn         ip_range_contains;
    fa_hop_cache_clear_fn           hop_cache_clear;
    fa_hop_cache_record_fn          hop_cache_record;
    fa_hop_cache_lookup_fn          hop_cache_lookup;
    fa_find_sni_fn                  find_sni;
    fa_inspect_tls_client_hello_fn  inspect_tls_client_hello;
    fa_compute_multisplit_cuts_fn   compute_multisplit_cuts;
    fa_tg_proxy_start_fn            tg_proxy_start;
    fa_tg_proxy_stop_fn             tg_proxy_stop;
    fa_tg_proxy_is_running_fn       tg_proxy_is_running;
    fa_tg_proxy_get_stats_fn        tg_proxy_get_stats;
    fa_tg_proxy_test_dcs_fn         tg_proxy_test_dcs;
} fast_bridge_table_t;

extern fast_bridge_table_t g_fast_bridge;

void fast_bridge_ensure_init(void);
int  fast_bridge_is_loaded(void);
int  fast_bridge_is_active(void);
void fast_bridge_set_enabled(int enabled);
void fast_bridge_reload_from_env(void);

#ifdef __cplusplus
}
#endif

#endif /* FAST_BRIDGE_H */
