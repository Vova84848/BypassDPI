#ifndef ENGINE_H
#define ENGINE_H

#include "strategy.h"
#include <stddef.h>
#include <wchar.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

    typedef enum {
        ENGINE_OK = 0,
        ENGINE_ERR_ALREADY_RUNNING,
        ENGINE_ERR_WINDIVERT_OPEN,
        ENGINE_ERR_NOT_ADMIN,
        ENGINE_ERR_UNKNOWN,
    } engine_result_t;

    typedef struct {
        uint64_t packets_processed;
        uint64_t packets_modified;
        uint64_t bytes_processed;
        uint64_t quic_packets_blocked; // UDP/443 (QUIC/HTTP3) пакеты, которые мы дропнули
    } engine_stats_t;

    typedef struct {
        int is_admin;
        int windivert_ok;
        int windivert_error_code;
    } diagnostics_result_t;

    typedef struct {
        int32_t  running;
        uint16_t port;
        uint8_t  lan_enabled;
        int8_t   last_dc;       /* 1..5 = DC, -1..-5 = Media DC, 0 = none yet */
        uint64_t active_conns;
        uint64_t total_conns;
        uint64_t ws_conns;
        uint64_t direct_conns;
        uint64_t bytes_up;
        uint64_t bytes_down;
        uint64_t ws_pool_hits;
    } tg_proxy_stats_t;

    typedef struct {
        int32_t dc;             /* 1..5 */
        int32_t ok;             /* 1 = OK, 0 = failed */
        int32_t latency_ms;     /* RTT ms or -1 */
        int32_t used_fallback;  /* 0 = kws{dc}, 1 = kws{dc}-1/redirect, 2 = custom worker */
    } tg_dc_probe_t;

    typedef enum {
        PROBE_OK = 0,
        PROBE_ERR_DNS = 1,
        PROBE_ERR_RST = 2,
        PROBE_ERR_TIMEOUT = 3,
        PROBE_ERR_STALL_16K = 4,
        PROBE_ERR_REDIRECT = 5,
        PROBE_ERR_TLS = 6,
        PROBE_ERR_OTHER = 7
    } probe_status_t;

    typedef struct {
        int ok;
        probe_status_t status;
        int latency_ms;
        int http_code;
        uint32_t bytes_read;
    } host_probe_result_t;

    engine_result_t engine_start(const strategy_t *strategy);
    void engine_stop(void);
    int engine_is_running(void);
    void engine_get_stats(engine_stats_t *out_stats);
    void engine_set_hostlist(const char *newline_separated_domains);
    void engine_set_ip_ranges(const char *newline_separated_cidrs);
    const char *engine_get_default_hostlist(void);
    const char *engine_get_default_ip_ranges(void);
    void engine_run_diagnostics(diagnostics_result_t *out);
    int engine_test_host_https(const char *host, int timeout_ms, int *out_latency_ms);
    int engine_test_host_https_ex(const char *host_or_path, int timeout_ms, host_probe_result_t *out_res);
    int engine_resolve_host_ipv4(const char *host, char *out_ip, int out_ip_len);
    int engine_http_get_text(const char *url, int timeout_ms, char **out_buf, size_t *out_len);
    int engine_http_download_file(const char *url, const wchar_t *dest_path, int timeout_ms,
                                  size_t max_bytes, char *out_sha256_hex, size_t out_sha256_cap);
    int engine_sha256_file(const wchar_t *path, char *out_sha256_hex, size_t out_sha256_cap);
    void engine_cancel_http(void);
    void engine_reset_http_cancel(void);
    void engine_free_buf(char *buf);

    /* Встроенный Lua 5.4 движок (zapret2-style скрипты стратегий) */
    int engine_lua_load_file(const char *path, char *err_buf, size_t err_buf_len);
    int engine_lua_load_string(const char *code, const char *name, char *err_buf, size_t err_buf_len);
    void engine_lua_unload(void);
    int engine_lua_is_active(void);
    int engine_lua_has_tls_hook(void);
    int engine_lua_has_udp_hook(void);
    void engine_lua_set_suspended(int suspended);
    int engine_lua_dry_run_tls(const char *code, const char *sni,
                               const strategy_t *base_strat,
                               strategy_t *out_strat, int *out_action,
                               char *err_buf, size_t err_buf_len);

    /* Самообучающийся Circular Auto-Failover (zapret2-style per-domain) */
    void engine_circular_reset(void);
    int engine_circular_learned_count(void);

    /* Встроенный Telegram WS Proxy (Rust bypassdpi_fast.dll) */
    int engine_tg_proxy_start(uint16_t port, int allow_lan, const char *user,
                              const char *pass, const char *custom_domain);
    void engine_tg_proxy_stop(void);
    int engine_tg_proxy_is_running(void);
    void engine_tg_proxy_get_stats(tg_proxy_stats_t *out_stats);
    int engine_tg_proxy_test_dcs(const char *custom_domain, int timeout_ms,
                                 tg_dc_probe_t *out_probes, int max_probes);
    int engine_get_local_lan_ip(char *out_ip, int out_ip_len);

#ifdef __cplusplus
}
#endif

#endif // ENGINE_H
