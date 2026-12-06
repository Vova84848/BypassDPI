#ifndef ENGINE_H
#define ENGINE_H

#include "strategy.h"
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

    engine_result_t engine_start(const strategy_t *strategy);
    void engine_stop(void);
    int engine_is_running(void);
    void engine_get_stats(engine_stats_t *out_stats);
    void engine_set_hostlist(const char *newline_separated_domains);
    void engine_set_ip_ranges(const char *newline_separated_cidrs);
    void engine_run_diagnostics(diagnostics_result_t *out);
    int engine_test_host_https(const char *host, int timeout_ms, int *out_latency_ms);
    int engine_resolve_host_ipv4(const char *host, char *out_ip, int out_ip_len);

#ifdef __cplusplus
}
#endif

#endif // ENGINE_H
