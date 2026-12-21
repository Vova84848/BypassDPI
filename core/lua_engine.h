#ifndef LUA_ENGINE_H
#define LUA_ENGINE_H

#include "strategy.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    LUA_ACT_FALLTHROUGH = 0,
    LUA_ACT_PASS        = 1,
    LUA_ACT_DROP        = 2,
    LUA_ACT_STRATEGY    = 3,
    LUA_ACT_UDP_FAKE    = 4,
} lua_action_t;

int lua_engine_load_file(const char *path, char *err_buf, size_t err_buf_len);
int lua_engine_load_string(const char *code, const char *chunk_name, char *err_buf, size_t err_buf_len);
void lua_engine_unload(void);
int lua_engine_is_active(void);
int lua_engine_has_tls_hook(void);
int lua_engine_has_udp_hook(void);
void lua_engine_set_suspended(int suspended);

lua_action_t lua_engine_on_tls(const char *sni, const char *dst_ip,
                               uint16_t src_port, uint16_t dst_port,
                               uint32_t payload_len, int is_ipv6,
                               const strategy_t *base_strat,
                               strategy_t *out_strat);

/* Isolated sandbox dry-run of Lua script without affecting active g_L or running WinDivert */
int lua_engine_dry_run_tls(const char *code, const char *sni,
                           const strategy_t *base_strat,
                           strategy_t *out_strat, lua_action_t *out_action,
                           char *err_buf, size_t err_buf_len);

lua_action_t lua_engine_on_udp(const char *dst_ip,
                               uint16_t src_port, uint16_t dst_port,
                               uint32_t payload_len, int is_ipv6,
                               int is_quic, int is_wg,
                               uint8_t *out_fake_repeats,
                               uint8_t *out_fake_ttl,
                               uint8_t *out_pad_len);

#ifdef __cplusplus
}
#endif

#endif // LUA_ENGINE_H
