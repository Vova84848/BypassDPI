#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include "engine.h"
#include "logger.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windivert.h>
#include <wininet.h>
#include "fast_bridge.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define MAX_PACKET 65535
#define MAX_FRAGMENTS 64
#define SEQOVL_LEN 652
#define MAX_HOSTLIST_ENTRIES 512
#define HOSTLIST_BUF_SIZE 16384
#define MAX_IP_RANGES 512
#define IP_RANGES_BUF_SIZE 16384
#define BADSEQ_OFFSET 0x10000u
#define HOP_CACHE_SIZE 256
#define TLS_FRAG_SLOTS 32
#define TLS_FRAG_BUF_SIZE 4096

static HANDLE g_thread = NULL;
static volatile LONG g_running = 0;

// Lock-free 64-bit atomic traffic counters (zero SRWLOCK overhead on packet hot path).
static volatile LONG64 g_stat_packets_processed = 0;
static volatile LONG64 g_stat_packets_modified = 0;
static volatile LONG64 g_stat_bytes_processed = 0;
static volatile LONG64 g_stat_quic_packets_blocked = 0;

static SRWLOCK g_lock = SRWLOCK_INIT;
static SRWLOCK g_divert_lock = SRWLOCK_INIT;

static strategy_t g_strategy;
static HANDLE g_divert = NULL;
static int g_quic_warning_logged = 0;

// Синхронизация запуска: engine_start() ждёт, пока поток движка откроет WinDivert.
static HANDLE g_start_event = NULL;
static engine_result_t g_start_result = ENGINE_OK;

// Переиспользуемые рабочие буферы потока движка (чтобы не класть по 64 КБ на 1 МБ стек CreateThread).
static uint8_t g_rx_packet[MAX_PACKET];
static uint8_t g_work_buf1[MAX_PACKET];
static uint8_t g_work_buf2[MAX_PACKET];
static uint8_t g_work_buf3[MAX_PACKET];

static char g_hostlist_buf[HOSTLIST_BUF_SIZE] = {0};
static const char *g_hostlist_ptrs[MAX_HOSTLIST_ENTRIES];
static int g_hostlist_count = 0;

static const char *g_default_hostlist[] = {
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com",
    "googleapis.com", "youtube-nocookie.com", "nhacmp3youtube.com",
    "googleusercontent.com", "gstatic.com", "google.com",
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
    "discordcdn.com", "discord.media", "dis.gd", "discord.co", "discord.dev",
    "discord.design", "discord.gift", "discord.gifts", "discord.new",
    "discord.store", "discordmerch.com", "discordstatus.com",
    "discord-activities.com", "discordpartygames.com", "discord.app",
    "watchanimeattheoffice.com", "sentry.io",
    "steampowered.com", "steamcommunity.com", "steamgames.com",
    "steamusercontent.com", "steamcontent.com", "steamstatic.com",
    "steam-api.com", "steam-chat.com", "steamdeck.com", "steam.tv",
    "rutracker.org", "rutracker-net.ru",
    "speedtest.net", "speedtestcustom.com", "ookla.com", "ooklaserver.net",
    "2ip.ru", "cloudflare.com", "cloudflare-dns.com", "cloudflare.net",
    "recaptcha.net",
    "github.com", "githubusercontent.com", "github.io", "ntc.party",
    "dns.google", "dns.nextdns.io", "quad9.net", "twitch.tv", "ttvnw.net",
    "vimeo.com",
    NULL
};

// Кэш расстояния в хопах до целевых IPv4-адресов для AutoTTL (по входящим SYN-ACK)
typedef struct {
    uint32_t ip_net;
    uint8_t  hops;
    uint8_t  valid;
} hop_cache_entry_t;

static hop_cache_entry_t g_hop_cache[HOP_CACHE_SIZE];
static int g_hop_cache_cursor = 0;

// Кэш многосегментных TLS ClientHello (актуально для Electron/Discord Desktop,
// где Post-Quantum key_share + extension permutation выносят SNI во 2-й TCP-пакет).
typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t dst_ip;
    uint32_t next_seq;
    UINT     total_expected;
    UINT     collected;
    uint8_t  ip_matched;
    uint8_t  active;
    uint8_t  buf[TLS_FRAG_BUF_SIZE];
} tls_frag_slot_t;

static tls_frag_slot_t g_tls_slots[TLS_FRAG_SLOTS];
static int g_tls_slot_cursor = 0;

static void ensure_defaults_initialized(void);
static void ensure_fast_defaults_synced(void);

static uint8_t estimate_initial_ttl(uint8_t observed_ttl) {
    if (observed_ttl <= 64) return 64;
    if (observed_ttl <= 128) return 128;
    return 255;
}

static void c_hop_cache_record(uint32_t src_ip_net, uint8_t observed_ttl) {
    uint8_t init_ttl = estimate_initial_ttl(observed_ttl);
    uint8_t hops = (init_ttl >= observed_ttl) ? (uint8_t)(init_ttl - observed_ttl) : 0;
    if (hops == 0) hops = 1;

    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < HOP_CACHE_SIZE; i++) {
        if (g_hop_cache[i].valid && g_hop_cache[i].ip_net == src_ip_net) {
            g_hop_cache[i].hops = hops;
            ReleaseSRWLockExclusive(&g_lock);
            return;
        }
    }
    g_hop_cache[g_hop_cache_cursor].ip_net = src_ip_net;
    g_hop_cache[g_hop_cache_cursor].hops = hops;
    g_hop_cache[g_hop_cache_cursor].valid = 1;
    g_hop_cache_cursor = (g_hop_cache_cursor + 1) % HOP_CACHE_SIZE;
    ReleaseSRWLockExclusive(&g_lock);
}

static int c_hop_cache_lookup(uint32_t dst_ip_net, uint8_t *out_hops) {
    int found = 0;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < HOP_CACHE_SIZE; i++) {
        if (g_hop_cache[i].valid && g_hop_cache[i].ip_net == dst_ip_net) {
            *out_hops = g_hop_cache[i].hops;
            found = 1;
            break;
        }
    }
    ReleaseSRWLockShared(&g_lock);
    return found;
}

static void hop_cache_record(uint32_t src_ip_net, uint8_t observed_ttl) {
    if (fast_bridge_is_active()) {
        g_fast_bridge.hop_cache_record(src_ip_net, observed_ttl);
        return;
    }
    c_hop_cache_record(src_ip_net, observed_ttl);
}

static int hop_cache_lookup(uint32_t dst_ip_net, uint8_t *out_hops) {
    if (fast_bridge_is_active()) {
        return g_fast_bridge.hop_cache_lookup(dst_ip_net, out_hops);
    }
    return c_hop_cache_lookup(dst_ip_net, out_hops);
}

static uint8_t resolve_effective_fake_ttl(const strategy_t *strat, PWINDIVERT_IPHDR ip_hdr) {
    if (strat->autottl_delta > 0 && ip_hdr != NULL) {
        uint8_t hops = 0;
        if (hop_cache_lookup(ip_hdr->DstAddr, &hops)) {
            int ttl = (int)hops - (int)strat->autottl_delta;
            int min_ttl = strat->autottl_min > 0 ? strat->autottl_min : 1;
            int max_ttl = strat->autottl_max >= min_ttl ? strat->autottl_max : 255;
            if (ttl < min_ttl) ttl = min_ttl;
            if (ttl > max_ttl) ttl = max_ttl;
            return (uint8_t)ttl;
        }
    }
    return strat->fake_ttl;
}

static char *trim_whitespace_inplace(char *s) {
    while (*s == ' ' || *s == '\t') s++;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
    return s;
}

static int hostname_matches(const char *hostname, const char *domain) {
    size_t hlen = strlen(hostname);
    size_t dlen = strlen(domain);
    if (hlen == dlen) {
        return _stricmp(hostname, domain) == 0;
    }
    if (hlen > dlen && hostname[hlen - dlen - 1] == '.') {
        return _stricmp(hostname + (hlen - dlen), domain) == 0;
    }
    return 0;
}

static int c_hostlist_contains(const char *hostname) {
    int result = 0;

    AcquireSRWLockShared(&g_lock);

    if (g_hostlist_count == 0) {
        ReleaseSRWLockShared(&g_lock);
        for (int i = 0; g_default_hostlist[i] != NULL; i++) {
            if (hostname_matches(hostname, g_default_hostlist[i])) return 1;
        }
        return 0;
    }

    for (int i = 0; i < g_hostlist_count; i++) {
        if (hostname_matches(hostname, g_hostlist_ptrs[i])) {
            result = 1;
            break;
        }
    }

    ReleaseSRWLockShared(&g_lock);
    return result;
}

static int hostlist_contains(const char *hostname) {
    ensure_fast_defaults_synced();
    if (fast_bridge_is_active()) {
        return g_fast_bridge.hostlist_contains(hostname);
    }
    return c_hostlist_contains(hostname);
}

typedef struct {
    uint32_t network; // host byte order
    uint32_t mask;    // host byte order
} ip_range_t;

static ip_range_t g_ip_ranges[MAX_IP_RANGES];
static uint32_t g_ip_range_nets[MAX_IP_RANGES];
static uint32_t g_ip_range_masks[MAX_IP_RANGES];
static int g_ip_range_count = 0;
static char g_ip_ranges_buf[IP_RANGES_BUF_SIZE] = {0};

static const char *g_default_ip_ranges[] = {
    "162.159.128.0/17",
    "104.16.0.0/13",
    "172.64.0.0/13",
    "131.0.72.0/22",
    NULL
};

#define MAX_DEFAULT_IP_RANGES 16
static ip_range_t g_default_ip_ranges_parsed[MAX_DEFAULT_IP_RANGES];
static uint32_t g_default_ip_nets[MAX_DEFAULT_IP_RANGES];
static uint32_t g_default_ip_masks[MAX_DEFAULT_IP_RANGES];
static int g_default_ip_range_count = 0;
static int g_default_hostlist_count = 0;
static INIT_ONCE g_defaults_init_once = INIT_ONCE_STATIC_INIT;
static INIT_ONCE g_fast_sync_once = INIT_ONCE_STATIC_INIT;

static int parse_cidr(const char *str, ip_range_t *out) {
    char buf[64];
    strncpy_s(buf, sizeof(buf), str, _TRUNCATE);

    char *trimmed = trim_whitespace_inplace(buf);
    char *slash = strchr(trimmed, '/');
    int prefix = 32;
    if (slash != NULL) {
        *slash = '\0';
        char *endptr = NULL;
        long p = strtol(slash + 1, &endptr, 10);
        if (slash[1] == '\0' || (endptr != NULL && *endptr != '\0') || p < 0 || p > 32) {
            return 0;
        }
        prefix = (int)p;
    }

    struct in_addr addr;
    if (InetPtonA(AF_INET, trimmed, &addr) != 1) return 0;

    uint32_t ip_host = ntohl(addr.S_un.S_addr);
    uint32_t mask = (prefix == 0) ? 0u : (0xFFFFFFFFu << (32 - prefix));

    out->network = ip_host & mask;
    out->mask = mask;
    return 1;
}

static BOOL CALLBACK init_defaults_callback(PINIT_ONCE init_once, PVOID param, PVOID *ctx) {
    (void)init_once;
    (void)param;
    (void)ctx;

    int d_hosts = 0;
    while (g_default_hostlist[d_hosts] != NULL && d_hosts < MAX_HOSTLIST_ENTRIES) {
        d_hosts++;
    }
    g_default_hostlist_count = d_hosts;

    int d_ips = 0;
    for (int i = 0; g_default_ip_ranges[i] != NULL && d_ips < MAX_DEFAULT_IP_RANGES; i++) {
        ip_range_t r;
        if (parse_cidr(g_default_ip_ranges[i], &r)) {
            g_default_ip_ranges_parsed[d_ips] = r;
            g_default_ip_nets[d_ips] = r.network;
            g_default_ip_masks[d_ips] = r.mask;
            d_ips++;
        }
    }
    g_default_ip_range_count = d_ips;

    fast_bridge_ensure_init();
    return TRUE;
}

static void ensure_defaults_initialized(void) {
    InitOnceExecuteOnce(&g_defaults_init_once, init_defaults_callback, NULL, NULL);
}

static BOOL CALLBACK sync_fast_defaults_callback(PINIT_ONCE init_once, PVOID param, PVOID *ctx) {
    (void)init_once;
    (void)param;
    (void)ctx;

    if (!fast_bridge_is_loaded()) {
        return TRUE;
    }

    AcquireSRWLockShared(&g_lock);
    if (g_hostlist_count == 0) {
        g_fast_bridge.hostlist_set_entries(g_default_hostlist, (uint32_t)g_default_hostlist_count);
    }
    if (g_ip_range_count == 0) {
        g_fast_bridge.ip_ranges_set_raw(g_default_ip_nets, g_default_ip_masks, (uint32_t)g_default_ip_range_count);
    }
    ReleaseSRWLockShared(&g_lock);
    return TRUE;
}

static void ensure_fast_defaults_synced(void) {
    ensure_defaults_initialized();
    InitOnceExecuteOnce(&g_fast_sync_once, sync_fast_defaults_callback, NULL, NULL);
}

void engine_set_hostlist(const char *newline_separated_domains) {
    ensure_defaults_initialized();
    AcquireSRWLockExclusive(&g_lock);

    g_hostlist_count = 0;

    if (newline_separated_domains == NULL || newline_separated_domains[0] == '\0') {
        for (int i = 0; g_default_hostlist[i] != NULL && g_hostlist_count < MAX_HOSTLIST_ENTRIES; i++) {
            g_hostlist_ptrs[g_hostlist_count++] = g_default_hostlist[i];
        }
        if (fast_bridge_is_loaded()) {
            g_fast_bridge.hostlist_set_entries(g_hostlist_ptrs, (uint32_t)g_hostlist_count);
        }
        ReleaseSRWLockExclusive(&g_lock);
        return;
    }

    size_t src_len = strlen(newline_separated_domains);
    if (src_len >= sizeof(g_hostlist_buf)) {
        LOG_W("engine_set_hostlist: список доменов превышает %u байт и будет усечён",
              (unsigned)sizeof(g_hostlist_buf));
    }

    strncpy_s(g_hostlist_buf, sizeof(g_hostlist_buf), newline_separated_domains, _TRUNCATE);

    char *saveptr = NULL;
    char *tok = strtok_s(g_hostlist_buf, "\r\n", &saveptr);
    while (tok != NULL) {
        tok = trim_whitespace_inplace(tok);
        if (*tok != '\0' && *tok != '#') {
            if (g_hostlist_count >= MAX_HOSTLIST_ENTRIES) {
                LOG_W("engine_set_hostlist: достигнут лимит в %d доменов, остальные пропущены",
                      MAX_HOSTLIST_ENTRIES);
                break;
            }
            g_hostlist_ptrs[g_hostlist_count++] = tok;
        }
        tok = strtok_s(NULL, "\r\n", &saveptr);
    }

    if (fast_bridge_is_loaded()) {
        if (g_hostlist_count == 0) {
            g_fast_bridge.hostlist_set_entries(g_default_hostlist, (uint32_t)g_default_hostlist_count);
        } else {
            g_fast_bridge.hostlist_set_entries(g_hostlist_ptrs, (uint32_t)g_hostlist_count);
        }
    }

    ReleaseSRWLockExclusive(&g_lock);
}

void engine_set_ip_ranges(const char *newline_separated_cidrs) {
    ensure_defaults_initialized();
    AcquireSRWLockExclusive(&g_lock);

    g_ip_range_count = 0;

    if (newline_separated_cidrs == NULL || newline_separated_cidrs[0] == '\0') {
        for (int i = 0; i < g_default_ip_range_count && g_ip_range_count < MAX_IP_RANGES; i++) {
            g_ip_ranges[g_ip_range_count] = g_default_ip_ranges_parsed[i];
            g_ip_range_nets[g_ip_range_count] = g_default_ip_ranges_parsed[i].network;
            g_ip_range_masks[g_ip_range_count] = g_default_ip_ranges_parsed[i].mask;
            g_ip_range_count++;
        }
        if (fast_bridge_is_loaded()) {
            g_fast_bridge.ip_ranges_set_raw(g_ip_range_nets, g_ip_range_masks, (uint32_t)g_ip_range_count);
        }
        ReleaseSRWLockExclusive(&g_lock);
        return;
    }

    size_t src_len = strlen(newline_separated_cidrs);
    if (src_len >= sizeof(g_ip_ranges_buf)) {
        LOG_W("engine_set_ip_ranges: список IP-диапазонов превышает %u байт и будет усечён",
              (unsigned)sizeof(g_ip_ranges_buf));
    }

    strncpy_s(g_ip_ranges_buf, sizeof(g_ip_ranges_buf), newline_separated_cidrs, _TRUNCATE);

    char *saveptr = NULL;
    char *tok = strtok_s(g_ip_ranges_buf, "\r\n", &saveptr);
    while (tok != NULL) {
        tok = trim_whitespace_inplace(tok);
        if (*tok != '\0' && *tok != '#') {
            if (g_ip_range_count >= MAX_IP_RANGES) {
                LOG_W("engine_set_ip_ranges: достигнут лимит в %d диапазонов, остальные пропущены",
                      MAX_IP_RANGES);
                break;
            }
            if (parse_cidr(tok, &g_ip_ranges[g_ip_range_count])) {
                g_ip_range_nets[g_ip_range_count] = g_ip_ranges[g_ip_range_count].network;
                g_ip_range_masks[g_ip_range_count] = g_ip_ranges[g_ip_range_count].mask;
                g_ip_range_count++;
            } else {
                LOG_W("engine_set_ip_ranges: не смог распарсить \"%s\", пропускаю", tok);
            }
        }
        tok = strtok_s(NULL, "\r\n", &saveptr);
    }

    if (fast_bridge_is_loaded()) {
        if (g_ip_range_count == 0) {
            g_fast_bridge.ip_ranges_set_raw(g_default_ip_nets, g_default_ip_masks, (uint32_t)g_default_ip_range_count);
        } else {
            g_fast_bridge.ip_ranges_set_raw(g_ip_range_nets, g_ip_range_masks, (uint32_t)g_ip_range_count);
        }
    }

    ReleaseSRWLockExclusive(&g_lock);
}

static int c_ip_range_contains(uint32_t ip_network_order) {
    ensure_defaults_initialized();
    uint32_t ip_host = ntohl(ip_network_order);
    int result = 0;

    AcquireSRWLockShared(&g_lock);
    if (g_ip_range_count == 0) {
        ReleaseSRWLockShared(&g_lock);
        for (int i = 0; i < g_default_ip_range_count; i++) {
            if ((ip_host & g_default_ip_ranges_parsed[i].mask) == g_default_ip_ranges_parsed[i].network) {
                return 1;
            }
        }
        return 0;
    }

    for (int i = 0; i < g_ip_range_count; i++) {
        if ((ip_host & g_ip_ranges[i].mask) == g_ip_ranges[i].network) {
            result = 1;
            break;
        }
    }
    ReleaseSRWLockShared(&g_lock);
    return result;
}

static int ip_range_contains(uint32_t ip_network_order) {
    ensure_fast_defaults_synced();
    if (fast_bridge_is_active()) {
        return g_fast_bridge.ip_range_contains(ip_network_order);
    }
    return c_ip_range_contains(ip_network_order);
}

static int is_tls_client_hello(const uint8_t *payload, UINT payload_len) {
    if (payload_len < 6) return 0;
    if (payload[0] != 0x16) return 0;
    if (payload[1] != 0x03) return 0;
    if (payload[5] != 0x01) return 0;
    return 1;
}

static int is_quic_long_header(const uint8_t *payload, UINT payload_len) {
    if (payload_len < 6) return 0;
    return (payload[0] & 0xC0) == 0xC0;
}

static int c_find_sni(const uint8_t *payload, UINT payload_len, UINT *out_offset, UINT *out_len) {
    if (payload_len < 43) return 0;

    UINT pos = 5;
    if (pos + 4 > payload_len) return 0;
    pos += 4;

    if (pos + 2 + 32 > payload_len) return 0;
    pos += 2;
    pos += 32;

    if (pos + 1 > payload_len) return 0;
    uint8_t session_id_len = payload[pos];
    pos += 1 + session_id_len;

    if (pos + 2 > payload_len) return 0;
    uint16_t cipher_suites_len = (uint16_t)((payload[pos] << 8) | payload[pos + 1]);
    pos += 2 + cipher_suites_len;

    if (pos + 1 > payload_len) return 0;
    uint8_t compression_len = payload[pos];
    pos += 1 + compression_len;

    if (pos + 2 > payload_len) return 0;
    uint16_t ext_total_len = (uint16_t)((payload[pos] << 8) | payload[pos + 1]);
    pos += 2;

    UINT ext_end = pos + ext_total_len;
    if (ext_end > payload_len) ext_end = payload_len;

    while (pos + 4 <= ext_end) {
        uint16_t ext_type = (uint16_t)((payload[pos] << 8) | payload[pos + 1]);
        uint16_t ext_len  = (uint16_t)((payload[pos + 2] << 8) | payload[pos + 3]);
        UINT ext_data_start = pos + 4;

        if (ext_data_start + ext_len > payload_len) break;

        if (ext_type == 0x0000) {
            UINT sp = ext_data_start;
            if (sp + 2 > payload_len) return 0;
            sp += 2;

            if (sp + 3 > payload_len) return 0;
            uint8_t name_type = payload[sp];
            uint16_t name_len = (uint16_t)((payload[sp + 1] << 8) | payload[sp + 2]);
            sp += 3;

            if (name_type != 0x00) return 0;
            if (sp + name_len > payload_len) return 0;

            *out_offset = sp;
            *out_len = name_len;
            return 1;
        }

        pos = ext_data_start + ext_len;
    }

    return 0;
}

static int find_sni(const uint8_t *payload, UINT payload_len, UINT *out_offset, UINT *out_len) {
    /* Benchmark gatekeeping: standalone find_sni is ~2.3 ns in C11, so indirect
     * DLL FFI overhead makes standalone fa_find_sni slower (0.60x); keep C11 here
     * while using fused fa_inspect_tls_client_hello (44x+) on the packet hot path. */
    return c_find_sni(payload, payload_len, out_offset, out_len);
}

static void patch_ip_length_pre_parse(uint8_t *buf, UINT total_len, int zero_ip_id) {
    if (buf == NULL || total_len < 20) return;
    uint8_t version = (buf[0] >> 4) & 0x0F;

    if (version == 4) {
        buf[2] = (uint8_t)((total_len >> 8) & 0xFF);
        buf[3] = (uint8_t)(total_len & 0xFF);
        if (zero_ip_id) {
            buf[4] = 0;
            buf[5] = 0;
        }
    } else if (version == 6 && total_len >= 40) {
        UINT payload_len = total_len - 40;
        buf[4] = (uint8_t)((payload_len >> 8) & 0xFF);
        buf[5] = (uint8_t)(payload_len & 0xFF);
    }
}

static const uint8_t g_real_google_clienthello[] = {
    0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03, 0xac, 0xeb, 0xc3,
    0x90, 0xd9, 0xe8, 0xa6, 0x32, 0xb2, 0x9d, 0xe6, 0x6d, 0x82, 0x62, 0x7c, 0xf2, 0x0a, 0xf5, 0x79,
    0x23, 0x4f, 0x01, 0x79, 0x43, 0x43, 0x63, 0x2e, 0xcf, 0x49, 0x4f, 0x92, 0xf2, 0x20, 0xbb, 0xe2,
    0x68, 0x2f, 0x37, 0xd4, 0xd6, 0xec, 0x8c, 0x50, 0x03, 0x62, 0x1a, 0x35, 0xe0, 0x36, 0xeb, 0x21,
    0x3e, 0xec, 0x14, 0x0f, 0x40, 0x56, 0xa9, 0xa9, 0xcf, 0xbe, 0xd0, 0x1a, 0x72, 0x42, 0x00, 0x20,
    0x0a, 0x0a, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30,
    0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35,
    0x01, 0x00, 0x01, 0x93, 0x2a, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0x10, 0x00, 0x00,
    0x0d, 0x64, 0x6c, 0x2e, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x17,
    0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0xfa, 0xfa, 0x00,
    0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00,
    0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, 0x68, 0x32, 0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e,
    0x31, 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x12, 0x00, 0x10,
    0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01,
    0x00, 0x12, 0x00, 0x00, 0x00, 0x33, 0x00, 0x2b, 0x00, 0x29, 0xfa, 0xfa, 0x00, 0x01, 0x00, 0x00,
    0x1d, 0x00, 0x20, 0x5b, 0x67, 0xd3, 0xca, 0x98, 0xb7, 0x55, 0x6d, 0x2a, 0xb2, 0xac, 0xba, 0x77,
    0x58, 0x43, 0xf5, 0x90, 0xe6, 0xd9, 0x58, 0x54, 0xc5, 0xfb, 0xfb, 0xe2, 0x57, 0xe4, 0xbe, 0xd9,
    0xf4, 0x84, 0x1f, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x2b, 0x00, 0x0b, 0x0a, 0x6a, 0x6a,
    0x03, 0x04, 0x03, 0x03, 0x03, 0x02, 0x03, 0x01, 0x00, 0x1b, 0x00, 0x03, 0x02, 0x00, 0x02, 0x44,
    0x69, 0x00, 0x05, 0x00, 0x03, 0x02, 0x68, 0x32, 0x0a, 0x0a, 0x00, 0x01, 0x00, 0x00, 0x15, 0x00,
    0xc6,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static int build_fake_tcp_packet(const uint8_t *orig_packet, UINT header_len,
                                 uint32_t real_seq, const uint8_t *fake_payload,
                                 UINT fake_payload_len, uint8_t fake_ttl,
                                 fooling_flags_t fooling, int is_seqovl,
                                 uint8_t *out_buf, UINT *out_total_len,
                                 WINDIVERT_ADDRESS *addr) {
    if (orig_packet == NULL || out_buf == NULL || out_total_len == NULL || header_len == 0) {
        return 0;
    }

    UINT total_len = header_len + fake_payload_len;
    if (total_len > MAX_PACKET) return 0;

    memcpy(out_buf, orig_packet, header_len);
    if (fake_payload != NULL && fake_payload_len > 0) {
        memcpy(out_buf + header_len, fake_payload, fake_payload_len);
    }

    patch_ip_length_pre_parse(out_buf, total_len, 1);

    PWINDIVERT_IPHDR ip = NULL;
    PWINDIVERT_IPV6HDR ip6 = NULL;
    PWINDIVERT_TCPHDR tcp = NULL;
    WinDivertHelperParsePacket(out_buf, total_len, &ip, &ip6, NULL, NULL, NULL,
                               &tcp, NULL, NULL, NULL, NULL, NULL);

    if (ip != NULL) {
        ip->Length = htons((uint16_t)total_len);
        if (fake_ttl > 0) ip->TTL = fake_ttl;
    } else if (ip6 != NULL) {
        ip6->Length = htons((uint16_t)(total_len - 40));
        if (fake_ttl > 0) ip6->HopLimit = fake_ttl;
    }

    if (tcp != NULL) {
        if (is_seqovl && fake_payload_len > 0) {
            tcp->SeqNum = htonl(real_seq - fake_payload_len);
        } else if (fooling & FOOL_BADSEQ) {
            tcp->SeqNum = htonl(real_seq - BADSEQ_OFFSET);
        }

        if (fooling & FOOL_DATANOACK) {
            tcp->Ack = 0;
        }
    }

    WinDivertHelperCalcChecksums(out_buf, total_len, addr, 0);

    if ((fooling & FOOL_BADSUM) && tcp != NULL) {
        tcp->Checksum ^= 0xFFFFu;
    }

    *out_total_len = total_len;
    return 1;
}

static void send_fake_clienthello(HANDLE divert, WINDIVERT_ADDRESS *addr,
                                  const uint8_t *packet, UINT header_len,
                                  PWINDIVERT_TCPHDR tcp_hdr, uint8_t fake_ttl,
                                  fooling_flags_t fooling, int is_seqovl,
                                  uint16_t max_len, uint8_t repeats) {
    if (tcp_hdr == NULL || repeats == 0) return;

    UINT ch_len = (UINT)sizeof(g_real_google_clienthello);
    UINT use_len = (max_len > 0 && max_len < ch_len) ? max_len : ch_len;
    if (use_len == 0) return;

    UINT total_len = 0;
    uint32_t real_seq = ntohl(tcp_hdr->SeqNum);

    if (!build_fake_tcp_packet(packet, header_len, real_seq,
                               g_real_google_clienthello, use_len,
                               fake_ttl, fooling, is_seqovl,
                               g_work_buf1, &total_len, addr)) {
        return;
    }

    UINT sent = 0;
    for (uint8_t r = 0; r < repeats; r++) {
        if (!WinDivertSend(divert, g_work_buf1, total_len, &sent, addr)) {
            LOG_W("WinDivertSend (fake) failed, error=%lu", (unsigned long)GetLastError());
        }
    }
}

static void send_fake_syndata(HANDLE divert, WINDIVERT_ADDRESS *addr,
                              const uint8_t *packet, UINT header_len,
                              PWINDIVERT_TCPHDR tcp_hdr, uint8_t fake_ttl,
                              fooling_flags_t fooling, uint8_t repeats) {
    if (tcp_hdr == NULL || repeats == 0) return;

    const UINT syndata_len = 64;
    UINT total_len = 0;
    uint32_t real_seq = ntohl(tcp_hdr->SeqNum);

    if (!build_fake_tcp_packet(packet, header_len, real_seq,
                               g_real_google_clienthello, syndata_len,
                               fake_ttl, fooling, 0,
                               g_work_buf1, &total_len, addr)) {
        return;
    }

    UINT sent = 0;
    for (uint8_t r = 0; r < repeats; r++) {
        if (!WinDivertSend(divert, g_work_buf1, total_len, &sent, addr)) {
            LOG_W("WinDivertSend (syndata) failed, error=%lu", (unsigned long)GetLastError());
        }
    }
}

static void send_split(HANDLE divert, WINDIVERT_ADDRESS *addr,
                       const uint8_t *packet, UINT packet_len,
                       PWINDIVERT_TCPHDR tcp_hdr, const uint8_t *payload, UINT payload_len,
                       uint32_t split_pos, int reverse_order) {
    (void)packet_len;
    UINT sent = 0;
    if (split_pos == 0 || split_pos >= payload_len) {
        split_pos = payload_len / 2;
    }
    if (split_pos == 0) split_pos = 1;

    UINT header_len = (UINT)(payload - packet);
    UINT len1 = header_len + split_pos;
    UINT len2 = header_len + (payload_len - split_pos);

    if (len1 > MAX_PACKET || len2 > MAX_PACKET) return;

    memcpy(g_work_buf1, packet, header_len);
    memcpy(g_work_buf1 + header_len, payload, split_pos);

    memcpy(g_work_buf2, packet, header_len);
    memcpy(g_work_buf2 + header_len, payload + split_pos, payload_len - split_pos);

    patch_ip_length_pre_parse(g_work_buf1, len1, 1);
    patch_ip_length_pre_parse(g_work_buf2, len2, 1);

    PWINDIVERT_IPHDR ip1 = NULL, ip2 = NULL;
    PWINDIVERT_IPV6HDR ip6_1 = NULL, ip6_2 = NULL;
    PWINDIVERT_TCPHDR tcp1 = NULL, tcp2 = NULL;

    WinDivertHelperParsePacket(g_work_buf1, len1, &ip1, &ip6_1, NULL, NULL, NULL, &tcp1, NULL, NULL, NULL, NULL, NULL);
    WinDivertHelperParsePacket(g_work_buf2, len2, &ip2, &ip6_2, NULL, NULL, NULL, &tcp2, NULL, NULL, NULL, NULL, NULL);

    if (ip1 != NULL) ip1->Length = htons((uint16_t)len1);
    else if (ip6_1 != NULL) ip6_1->Length = htons((uint16_t)(len1 - 40));

    if (ip2 != NULL) ip2->Length = htons((uint16_t)len2);
    else if (ip6_2 != NULL) ip6_2->Length = htons((uint16_t)(len2 - 40));

    if (tcp2 != NULL && tcp_hdr != NULL) {
        uint32_t seq = ntohl(tcp_hdr->SeqNum) + split_pos;
        tcp2->SeqNum = htonl(seq);
    }

    WinDivertHelperCalcChecksums(g_work_buf1, len1, addr, 0);
    WinDivertHelperCalcChecksums(g_work_buf2, len2, addr, 0);

    if (reverse_order) {
        if (!WinDivertSend(divert, g_work_buf2, len2, &sent, addr))
            LOG_W("WinDivertSend (split part 2) failed, error=%lu", (unsigned long)GetLastError());
        if (!WinDivertSend(divert, g_work_buf1, len1, &sent, addr))
            LOG_W("WinDivertSend (split part 1) failed, error=%lu", (unsigned long)GetLastError());
    } else {
        if (!WinDivertSend(divert, g_work_buf1, len1, &sent, addr))
            LOG_W("WinDivertSend (split part 1) failed, error=%lu", (unsigned long)GetLastError());
        if (!WinDivertSend(divert, g_work_buf2, len2, &sent, addr))
            LOG_W("WinDivertSend (split part 2) failed, error=%lu", (unsigned long)GetLastError());
    }
}

static int c_compute_multisplit_cuts(UINT payload_len, UINT sni_offset, UINT sni_len,
                                     uint8_t fragment_count, UINT *out_cuts, int max_cuts) {
    if (payload_len < 2 || max_cuts < 3) return 0;

    if (fragment_count < 2) fragment_count = 2;
    if (fragment_count > MAX_FRAGMENTS) fragment_count = MAX_FRAGMENTS;
    if ((int)fragment_count >= max_cuts) fragment_count = (uint8_t)(max_cuts - 1);

    int n_cuts = 0;
    out_cuts[n_cuts++] = 0;
    out_cuts[n_cuts++] = 1;

    UINT sni_mid = (sni_len > 0) ? (sni_offset + sni_len / 2) : 0;

    int desired_cuts = (int)fragment_count + 1;
    int inner_cuts = desired_cuts - 2;
    if (inner_cuts < 1) inner_cuts = 1;

    int inserted_sni_mid = 0;
    for (int i = 1; i < inner_cuts && n_cuts < max_cuts - 1; i++) {
        UINT p = 1 + (UINT)((uint64_t)(payload_len - 1) * (uint64_t)i / (uint64_t)inner_cuts);
        if (!inserted_sni_mid && sni_mid > 1 && sni_mid < payload_len && p >= sni_mid) {
            if (sni_mid > out_cuts[n_cuts - 1]) {
                out_cuts[n_cuts++] = sni_mid;
            }
            inserted_sni_mid = 1;
            if (n_cuts >= max_cuts - 1) break;
        }
        if (p > out_cuts[n_cuts - 1] && p < payload_len) {
            out_cuts[n_cuts++] = p;
        }
    }

    if (!inserted_sni_mid && sni_mid > out_cuts[n_cuts - 1] && sni_mid < payload_len && n_cuts < max_cuts - 1) {
        out_cuts[n_cuts++] = sni_mid;
    }

    if (payload_len > out_cuts[n_cuts - 1]) {
        out_cuts[n_cuts++] = payload_len;
    }

    return n_cuts;
}

static int compute_multisplit_cuts(UINT payload_len, UINT sni_offset, UINT sni_len,
                                   uint8_t fragment_count, UINT *out_cuts, int max_cuts) {
    if (fast_bridge_is_active()) {
        return g_fast_bridge.compute_multisplit_cuts(
            (uint32_t)payload_len, (uint32_t)sni_offset, (uint32_t)sni_len,
            fragment_count, (uint32_t *)out_cuts, max_cuts);
    }
    return c_compute_multisplit_cuts(payload_len, sni_offset, sni_len,
                                     fragment_count, out_cuts, max_cuts);
}

static void send_multisplit_impl(HANDLE divert, WINDIVERT_ADDRESS *addr,
                                 const uint8_t *packet, UINT packet_len,
                                 PWINDIVERT_TCPHDR tcp_hdr, const uint8_t *payload, UINT payload_len,
                                 UINT sni_offset, UINT sni_len, uint8_t fragment_count,
                                 int reverse_order) {
    (void)packet_len;
    UINT sent = 0;
    UINT header_len = (UINT)(payload - packet);
    uint32_t base_seq = tcp_hdr != NULL ? ntohl(tcp_hdr->SeqNum) : 0;

    UINT cut_points[MAX_FRAGMENTS + 2];
    int n_cuts = compute_multisplit_cuts(payload_len, sni_offset, sni_len,
                                         fragment_count, cut_points, MAX_FRAGMENTS + 2);
    if (n_cuts < 2) return;

    int start_idx = reverse_order ? (n_cuts - 2) : 0;
    int end_idx   = reverse_order ? -1 : (n_cuts - 1);
    int step      = reverse_order ? -1 : 1;

    for (int i = start_idx; i != end_idx; i += step) {
        UINT frag_start = cut_points[i];
        UINT frag_end = cut_points[i + 1];
        UINT frag_len = frag_end - frag_start;
        if (frag_len == 0) continue;

        UINT total_len = header_len + frag_len;
        if (total_len > MAX_PACKET) continue;

        memcpy(g_work_buf1, packet, header_len);
        memcpy(g_work_buf1 + header_len, payload + frag_start, frag_len);

        patch_ip_length_pre_parse(g_work_buf1, total_len, 1);

        PWINDIVERT_IPHDR ip = NULL;
        PWINDIVERT_IPV6HDR ip6 = NULL;
        PWINDIVERT_TCPHDR tcp = NULL;
        WinDivertHelperParsePacket(g_work_buf1, total_len, &ip, &ip6, NULL, NULL, NULL, &tcp, NULL, NULL, NULL, NULL, NULL);

        if (ip != NULL) ip->Length = htons((uint16_t)total_len);
        else if (ip6 != NULL) ip6->Length = htons((uint16_t)(total_len - 40));
        if (tcp != NULL) tcp->SeqNum = htonl(base_seq + frag_start);

        WinDivertHelperCalcChecksums(g_work_buf1, total_len, addr, 0);

        if (!WinDivertSend(divert, g_work_buf1, total_len, &sent, addr)) {
            LOG_W("WinDivertSend (multisplit%s fragment %d/%d) failed, error=%lu",
                  reverse_order ? " disorder" : "", i + 1, n_cuts - 1, (unsigned long)GetLastError());
        }
    }
}

static int apply_strategy_to_segment(HANDLE divert, WINDIVERT_ADDRESS *addr,
                                     const uint8_t *packet, UINT packet_len,
                                     PWINDIVERT_IPHDR ip_hdr, PWINDIVERT_TCPHDR tcp_hdr,
                                     const uint8_t *payload, UINT payload_len,
                                     UINT sni_offset, UINT sni_len,
                                     int allow_fake, const char *log_label) {
    uint32_t effective_split_pos = (g_strategy.split_pos > 0 && g_strategy.split_pos < payload_len)
        ? g_strategy.split_pos
        : (sni_len > 0 ? (sni_offset + sni_len / 2) : (payload_len / 2));
    UINT header_len = (UINT)(payload - packet);
    uint8_t reps = g_strategy.repeats > 0 ? g_strategy.repeats : 1;
    uint8_t eff_ttl = resolve_effective_fake_ttl(&g_strategy, ip_hdr);
    int fake_safe_first = (eff_ttl > 0 || (g_strategy.fooling & (FOOL_BADSUM | FOOL_BADSEQ | FOOL_DATANOACK)));

    switch (g_strategy.method) {
        case DESYNC_FAKE:
            if (allow_fake) {
                LOG_I("Target \"%s\" -> fake (ttl=%u fooling=0x%x)",
                      log_label, (unsigned)eff_ttl, (unsigned)g_strategy.fooling);
                send_fake_clienthello(divert, addr, packet, header_len, tcp_hdr,
                                      eff_ttl, g_strategy.fooling, 0, 0, reps);
            }
            if (!WinDivertSend(divert, packet, packet_len, NULL, addr)) {
                LOG_W("WinDivertSend (fake real) failed, error=%lu", (unsigned long)GetLastError());
            }
            return 1;

        case DESYNC_FAKE_SPLIT:
            LOG_I("Target \"%s\" -> fake+split (pos=%u ttl=%u fooling=0x%x)",
                  log_label, (unsigned)effective_split_pos, (unsigned)eff_ttl, (unsigned)g_strategy.fooling);
            if (allow_fake && fake_safe_first) {
                send_fake_clienthello(divert, addr, packet, header_len, tcp_hdr,
                                      eff_ttl, g_strategy.fooling, 1, SEQOVL_LEN, reps);
            }
            send_split(divert, addr, packet, packet_len, tcp_hdr,
                       payload, payload_len, effective_split_pos, 0);
            if (allow_fake && !fake_safe_first) {
                send_fake_clienthello(divert, addr, packet, header_len, tcp_hdr,
                                      eff_ttl, g_strategy.fooling, 1, SEQOVL_LEN, reps);
            }
            return 1;

        case DESYNC_FAKE_DISORDER:
            LOG_I("Target \"%s\" -> fake+disorder (pos=%u ttl=%u fooling=0x%x)",
                  log_label, (unsigned)effective_split_pos, (unsigned)eff_ttl, (unsigned)g_strategy.fooling);
            if (allow_fake) {
                send_fake_clienthello(divert, addr, packet, header_len, tcp_hdr,
                                      eff_ttl, g_strategy.fooling, 0, 0, reps);
            }
            send_split(divert, addr, packet, packet_len, tcp_hdr,
                       payload, payload_len, effective_split_pos, 1);
            return 1;

        case DESYNC_MULTISPLIT:
            LOG_I("Target \"%s\" -> multisplit (frags=%u)",
                  log_label, (unsigned)g_strategy.fragment_count);
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, g_strategy.fragment_count, 0);
            return 1;

        case DESYNC_FAKE_MULTISPLIT:
            LOG_I("Target \"%s\" -> fake+multisplit (frags=%u ttl=%u fooling=0x%x)",
                  log_label, (unsigned)g_strategy.fragment_count,
                  (unsigned)eff_ttl, (unsigned)g_strategy.fooling);
            if (allow_fake) {
                send_fake_clienthello(divert, addr, packet, header_len, tcp_hdr,
                                      eff_ttl, g_strategy.fooling, 0, 0, reps);
            }
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, g_strategy.fragment_count, 0);
            return 1;

        case DESYNC_FAKE_MULTIDISORDER:
            LOG_I("Target \"%s\" -> fake+multidisorder (frags=%u ttl=%u fooling=0x%x)",
                  log_label, (unsigned)g_strategy.fragment_count,
                  (unsigned)eff_ttl, (unsigned)g_strategy.fooling);
            if (allow_fake) {
                send_fake_clienthello(divert, addr, packet, header_len, tcp_hdr,
                                      eff_ttl, g_strategy.fooling, 0, 0, reps);
            }
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, g_strategy.fragment_count, 1);
            return 1;

        case DESYNC_SPLIT:
        case DESYNC_DISORDER:
        case DESYNC_SYNDATA: {
            int reverse = (g_strategy.method == DESYNC_DISORDER);
            const char *mname = reverse ? "disorder"
                : (g_strategy.method == DESYNC_SYNDATA ? "syndata+split" : "split");
            LOG_I("Target \"%s\" -> %s (pos=%u)",
                  log_label, mname, (unsigned)effective_split_pos);
            send_split(divert, addr, packet, packet_len, tcp_hdr,
                       payload, payload_len, effective_split_pos, reverse);
            return 1;
        }

        default:
            return 0;
    }
}

static tls_frag_slot_t *tls_slot_find(uint16_t src_port, uint16_t dst_port, uint32_t dst_ip) {
    for (int i = 0; i < TLS_FRAG_SLOTS; i++) {
        if (g_tls_slots[i].active &&
            g_tls_slots[i].src_port == src_port &&
            g_tls_slots[i].dst_port == dst_port &&
            g_tls_slots[i].dst_ip == dst_ip) {
            return &g_tls_slots[i];
        }
    }
    return NULL;
}

static tls_frag_slot_t *tls_slot_alloc(uint16_t src_port, uint16_t dst_port, uint32_t dst_ip) {
    tls_frag_slot_t *existing = tls_slot_find(src_port, dst_port, dst_ip);
    tls_frag_slot_t *slot = existing ? existing : &g_tls_slots[g_tls_slot_cursor];
    if (!existing) {
        g_tls_slot_cursor = (g_tls_slot_cursor + 1) % TLS_FRAG_SLOTS;
    }
    memset(slot, 0, sizeof(*slot));
    slot->src_port = src_port;
    slot->dst_port = dst_port;
    slot->dst_ip = dst_ip;
    slot->active = 1;
    return slot;
}

static int build_udp_ip_fragments(const uint8_t *packet, UINT packet_len, UINT ip_header_len,
                                  uint8_t *scratch_full,
                                  uint8_t *buf1, UINT *out_len1,
                                  uint8_t *buf2, UINT *out_len2,
                                  WINDIVERT_ADDRESS *addr) {
    const UINT udp_header_len = 8;
    UINT header_len = ip_header_len + udp_header_len;
    const UINT SPLIT = 8;

    if (packet == NULL || scratch_full == NULL || ip_header_len < 20 ||
        packet_len <= header_len + SPLIT || packet_len > MAX_PACKET) {
        return 0;
    }

    UINT udp_payload_len = packet_len - header_len;
    UINT frag1_ip_payload_len = udp_header_len + SPLIT;
    UINT frag2_ip_payload_len = udp_payload_len - SPLIT;
    UINT len1 = ip_header_len + frag1_ip_payload_len;
    UINT len2 = ip_header_len + frag2_ip_payload_len;

    if (len1 > MAX_PACKET || len2 > MAX_PACKET) {
        return 0;
    }

    memcpy(scratch_full, packet, packet_len);
    WinDivertHelperCalcChecksums(scratch_full, packet_len, addr, 0);

    memcpy(buf1, scratch_full, ip_header_len);
    memcpy(buf1 + ip_header_len, scratch_full + ip_header_len, udp_header_len);
    memcpy(buf1 + ip_header_len + udp_header_len, scratch_full + header_len, SPLIT);

    memcpy(buf2, scratch_full, ip_header_len);
    memcpy(buf2 + ip_header_len, scratch_full + header_len + SPLIT, udp_payload_len - SPLIT);

    buf1[2] = (uint8_t)((len1 >> 8) & 0xFF);
    buf1[3] = (uint8_t)(len1 & 0xFF);
    buf2[2] = (uint8_t)((len2 >> 8) & 0xFF);
    buf2[3] = (uint8_t)(len2 & 0xFF);

    uint16_t flags_frag1 = (uint16_t)(1u << 13);
    buf1[6] = (uint8_t)((flags_frag1 >> 8) & 0xFF);
    buf1[7] = (uint8_t)(flags_frag1 & 0xFF);

    uint16_t frag_offset_units = (uint16_t)((udp_header_len + SPLIT) / 8);
    uint16_t flags_frag2 = frag_offset_units & 0x1FFFu;
    buf2[6] = (uint8_t)((flags_frag2 >> 8) & 0xFF);
    buf2[7] = (uint8_t)(flags_frag2 & 0xFF);

    WinDivertHelperCalcChecksums(buf1, len1, addr, WINDIVERT_HELPER_NO_UDP_CHECKSUM);
    WinDivertHelperCalcChecksums(buf2, len2, addr, WINDIVERT_HELPER_NO_UDP_CHECKSUM);

    *out_len1 = len1;
    *out_len2 = len2;
    return 1;
}

static void send_udp_fragmented(HANDLE divert, WINDIVERT_ADDRESS *addr,
                                const uint8_t *packet, UINT packet_len,
                                UINT ip_header_len) {
    UINT sent = 0;
    UINT len1 = 0, len2 = 0;

    if (!build_udp_ip_fragments(packet, packet_len, ip_header_len,
                                g_work_buf3, g_work_buf1, &len1, g_work_buf2, &len2, addr)) {
        if (!WinDivertSend(divert, packet, packet_len, &sent, addr)) {
            LOG_W("WinDivertSend (QUIC passthrough) failed, error=%lu", (unsigned long)GetLastError());
        }
        return;
    }

    if (!WinDivertSend(divert, g_work_buf1, len1, &sent, addr))
        LOG_W("WinDivertSend (QUIC frag 1) failed, error=%lu", (unsigned long)GetLastError());
    if (!WinDivertSend(divert, g_work_buf2, len2, &sent, addr))
        LOG_W("WinDivertSend (QUIC frag 2) failed, error=%lu", (unsigned long)GetLastError());
}

static int inspect_tls_payload_for_strategy(const uint8_t *buf, UINT len,
                                            UINT *out_sni_off, UINT *out_sni_len,
                                            int *out_is_ch, int *out_has_sni) {
    *out_sni_off = 0;
    *out_sni_len = 0;
    *out_is_ch = 0;
    *out_has_sni = 0;

    if (fast_bridge_is_active()) {
        uint32_t f = g_fast_bridge.inspect_tls_client_hello(
            buf, (uint32_t)len, (int32_t)g_strategy.all_domains,
            (uint32_t *)out_sni_off, (uint32_t *)out_sni_len);
        *out_is_ch = (f & FA_TLS_IS_CLIENT_HELLO) != 0;
        *out_has_sni = (f & FA_TLS_HAS_SNI) != 0;
        return (f & FA_TLS_DOMAIN_MATCHED) != 0;
    }

    if (!is_tls_client_hello(buf, len)) {
        return 0;
    }
    *out_is_ch = 1;
    if (!c_find_sni(buf, len, out_sni_off, out_sni_len)) {
        return 0;
    }
    *out_has_sni = 1;
    if (g_strategy.all_domains) {
        return 1;
    }

    char hostname[128];
    UINT copy_len = (*out_sni_len < sizeof(hostname) - 1) ? *out_sni_len : sizeof(hostname) - 1;
    memcpy(hostname, buf + *out_sni_off, copy_len);
    hostname[copy_len] = '\0';
    return c_hostlist_contains(hostname);
}

static DWORD WINAPI engine_thread_proc(LPVOID param) {
    (void)param;

    ensure_fast_defaults_synced();

    UINT packet_len;
    WINDIVERT_ADDRESS addr;

    const int need_syn = (g_strategy.method == DESYNC_SYNDATA || g_strategy.syndata_on_syn);
    const int need_autottl = (g_strategy.autottl_delta > 0);

    const char *filter = NULL;
    if (need_syn && need_autottl) {
        filter = "(outbound and ((tcp.DstPort == 443 and (tcp.Syn or tcp.PayloadLength > 5)) or udp.DstPort == 443)) "
                 "or (inbound and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack)";
    } else if (need_syn) {
        filter = "outbound and ((tcp.DstPort == 443 and (tcp.Syn or tcp.PayloadLength > 5)) or udp.DstPort == 443)";
    } else if (need_autottl) {
        filter = "(outbound and ((tcp.DstPort == 443 and tcp.PayloadLength > 5) or udp.DstPort == 443)) "
                 "or (inbound and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack)";
    } else {
        filter = "outbound and ((tcp.DstPort == 443 and tcp.PayloadLength > 5) or udp.DstPort == 443)";
    }

    HANDLE divert = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 0, 0);

    if (divert == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        LOG_E("WinDivertOpen failed, error=%lu (запусти от администратора)", (unsigned long)err);
        g_start_result = (err == ERROR_ACCESS_DENIED) ? ENGINE_ERR_NOT_ADMIN : ENGINE_ERR_WINDIVERT_OPEN;
        InterlockedExchange(&g_running, 0);
        if (g_start_event) SetEvent(g_start_event);
        return 0;
    }

    AcquireSRWLockExclusive(&g_divert_lock);
    g_divert = divert;
    ReleaseSRWLockExclusive(&g_divert_lock);

    g_start_result = ENGINE_OK;
    if (g_start_event) SetEvent(g_start_event);

    LOG_S("WinDivert engine started (method=%d, ttl=%u, autottl=%u:%u-%u, fooling=0x%x, quic=%d, all=%u, syndata=%u, fast_rust=%s)",
          (int)g_strategy.method, (unsigned)g_strategy.fake_ttl,
          (unsigned)g_strategy.autottl_delta, (unsigned)g_strategy.autottl_min,
          (unsigned)g_strategy.autottl_max, (unsigned)g_strategy.fooling,
          (int)g_strategy.quic_mode, (unsigned)g_strategy.all_domains,
          (unsigned)g_strategy.syndata_on_syn,
          fast_bridge_is_active() ? "on" : "off");

    while (InterlockedCompareExchange(&g_running, 0, 0) != 0) {
        if (!WinDivertRecv(divert, g_rx_packet, sizeof(g_rx_packet), &packet_len, &addr)) {
            if (InterlockedCompareExchange(&g_running, 0, 0) == 0) break;
            DWORD err = GetLastError();
            if (err == ERROR_NO_DATA || err == ERROR_OPERATION_ABORTED) break;
            LOG_W("WinDivertRecv error=%lu", (unsigned long)err);
            continue;
        }

        PWINDIVERT_IPHDR ip_hdr = NULL;
        PWINDIVERT_IPV6HDR ip6_hdr = NULL;
        PWINDIVERT_TCPHDR tcp_hdr = NULL;
        PWINDIVERT_UDPHDR udp_hdr = NULL;
        PVOID payload = NULL;
        UINT payload_len = 0;

        WinDivertHelperParsePacket(g_rx_packet, packet_len, &ip_hdr, &ip6_hdr, NULL, NULL, NULL,
                                   &tcp_hdr, &udp_hdr, &payload, &payload_len, NULL, NULL);

        if (!addr.Outbound) {
            if (ip_hdr != NULL && tcp_hdr != NULL && tcp_hdr->Syn && tcp_hdr->Ack) {
                hop_cache_record(ip_hdr->SrcAddr, ip_hdr->TTL);
            }
            if (!WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr)) {
                LOG_W("WinDivertSend (inbound SYN-ACK passthrough) failed, error=%lu",
                      (unsigned long)GetLastError());
            }
            continue;
        }

        InterlockedIncrement64(&g_stat_packets_processed);
        InterlockedAdd64(&g_stat_bytes_processed, (LONG64)packet_len);

        if (udp_hdr != NULL) {
            if (payload != NULL && is_quic_long_header((const uint8_t*)payload, payload_len)) {
                if (g_strategy.quic_mode == QUIC_BLOCK) {
                    InterlockedIncrement64(&g_stat_quic_packets_blocked);
                    if (!g_quic_warning_logged) {
                        LOG_I("QUIC Initial blocked (mode=Block) - browser/app will fall back to TCP+TLS");
                        g_quic_warning_logged = 1;
                    }
                    continue;
                } else if (g_strategy.quic_mode == QUIC_FRAGMENT) {
                    if (ip_hdr != NULL) {
                        UINT ip_header_len = (UINT)((const uint8_t*)udp_hdr - g_rx_packet);
                        send_udp_fragmented(divert, &addr, g_rx_packet, packet_len, ip_header_len);

                        InterlockedIncrement64(&g_stat_packets_modified);
                        continue;
                    }
                    if (ip6_hdr != NULL) {
                        InterlockedIncrement64(&g_stat_quic_packets_blocked);
                        if (!g_quic_warning_logged) {
                            LOG_W("QUIC over IPv6 detected and blocked - falling back to TCP+TLS");
                            g_quic_warning_logged = 1;
                        }
                        continue;
                    }
                }
            }

            if (!WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr)) {
                LOG_W("WinDivertSend (QUIC passthrough) failed, error=%lu", (unsigned long)GetLastError());
            }
            continue;
        }

        int handled = 0;

        if ((g_strategy.method == DESYNC_SYNDATA || g_strategy.syndata_on_syn) &&
            tcp_hdr != NULL && tcp_hdr->Syn && !tcp_hdr->Ack && payload_len == 0 &&
            ip_hdr != NULL && (g_strategy.all_domains || ip_range_contains(ip_hdr->DstAddr))) {

            UINT header_len = (payload != NULL) ? (UINT)((const uint8_t*)payload - g_rx_packet) : packet_len;
            uint8_t reps = g_strategy.repeats > 0 ? g_strategy.repeats : 1;
            uint8_t eff_ttl = resolve_effective_fake_ttl(&g_strategy, ip_hdr);

            LOG_I("SYNDATA matched on SYN: sending %u fake SYN+data (ttl=%u)",
                  (unsigned)reps, (unsigned)eff_ttl);

            send_fake_syndata(divert, &addr, g_rx_packet, header_len, tcp_hdr,
                              eff_ttl, g_strategy.fooling, reps);

            if (!WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr)) {
                LOG_W("WinDivertSend (syndata real SYN) failed, error=%lu", (unsigned long)GetLastError());
            }

            InterlockedIncrement64(&g_stat_packets_modified);
            continue;
        }

        if (tcp_hdr != NULL && payload != NULL && payload_len > 0 &&
            g_strategy.method != DESYNC_NONE) {
            const uint8_t *pl = (const uint8_t*)payload;
            uint32_t dst_ip = ip_hdr ? ip_hdr->DstAddr : 0;

            UINT sni_offset = 0, sni_len = 0;
            int is_ch = 0, has_sni = 0;
            int domain_matched = inspect_tls_payload_for_strategy(
                pl, payload_len, &sni_offset, &sni_len, &is_ch, &has_sni);

            if (is_ch) {
                if (has_sni) {
                    if (domain_matched) {
                        char hostname[128];
                        UINT copy_len = (sni_len < sizeof(hostname) - 1) ? sni_len : sizeof(hostname) - 1;
                        memcpy(hostname, pl + sni_offset, copy_len);
                        hostname[copy_len] = '\0';

                        handled = apply_strategy_to_segment(
                            divert, &addr, g_rx_packet, packet_len, ip_hdr, tcp_hdr,
                            pl, payload_len, sni_offset, sni_len, 1, hostname);
                    }
                } else {
                    UINT tls_rec_len = 5u + (UINT)((pl[3] << 8) | pl[4]);
                    if (tls_rec_len > payload_len) {
                        tls_frag_slot_t *slot = tls_slot_alloc(tcp_hdr->SrcPort, tcp_hdr->DstPort, dst_ip);
                        UINT to_copy = payload_len < TLS_FRAG_BUF_SIZE ? payload_len : TLS_FRAG_BUF_SIZE;
                        memcpy(slot->buf, pl, to_copy);
                        slot->collected = to_copy;
                        slot->total_expected = tls_rec_len;
                        slot->next_seq = ntohl(tcp_hdr->SeqNum) + payload_len;
                        slot->ip_matched = (g_strategy.all_domains || (ip_hdr && ip_range_contains(dst_ip))) ? 1 : 0;

                        if (slot->ip_matched) {
                            handled = apply_strategy_to_segment(
                                divert, &addr, g_rx_packet, packet_len, ip_hdr, tcp_hdr,
                                pl, payload_len, 0, 0, 1, "split-CH-part1");
                        }
                    }
                }
            } else if (ip_hdr != NULL) {
                tls_frag_slot_t *slot = tls_slot_find(tcp_hdr->SrcPort, tcp_hdr->DstPort, dst_ip);
                if (slot != NULL && ntohl(tcp_hdr->SeqNum) == slot->next_seq) {
                    UINT prev_len = slot->collected;
                    UINT avail = TLS_FRAG_BUF_SIZE - prev_len;
                    UINT to_copy = payload_len < avail ? payload_len : avail;
                    if (to_copy > 0) {
                        memcpy(slot->buf + prev_len, pl, to_copy);
                        slot->collected += to_copy;
                    }
                    slot->next_seq += payload_len;

                    UINT seg2_sni_off = 0, seg2_sni_len = 0;
                    int seg2_is_ch = 0, seg2_has_sni = 0;
                    int seg2_matched = inspect_tls_payload_for_strategy(
                        slot->buf, slot->collected, &seg2_sni_off, &seg2_sni_len,
                        &seg2_is_ch, &seg2_has_sni);

                    if (seg2_has_sni) {
                        if (seg2_matched || slot->ip_matched) {
                            char hostname[128];
                            UINT copy_len = (seg2_sni_len < sizeof(hostname) - 1) ? seg2_sni_len : sizeof(hostname) - 1;
                            memcpy(hostname, slot->buf + seg2_sni_off, copy_len);
                            hostname[copy_len] = '\0';

                            UINT local_sni_off = (seg2_sni_off >= prev_len) ? (seg2_sni_off - prev_len) : 0;
                            UINT local_sni_len = (seg2_sni_off >= prev_len && local_sni_off + seg2_sni_len <= payload_len)
                                ? seg2_sni_len : 0;
                            // На 2-м сегменте режем/перемешиваем без повторного ClientHello-фейка.
                            handled = apply_strategy_to_segment(
                                divert, &addr, g_rx_packet, packet_len, ip_hdr, tcp_hdr,
                                pl, payload_len, local_sni_off, local_sni_len, 0, hostname);
                        }
                        slot->active = 0;
                    } else if (slot->collected >= slot->total_expected || slot->collected >= TLS_FRAG_BUF_SIZE) {
                        if (slot->ip_matched) {
                            handled = apply_strategy_to_segment(
                                divert, &addr, g_rx_packet, packet_len, ip_hdr, tcp_hdr,
                                pl, payload_len, 0, 0, 0, "split-CH-part2");
                        }
                        slot->active = 0;
                    }
                }
            }

            if (handled) {
                InterlockedIncrement64(&g_stat_packets_modified);
            }
        }

        if (!handled) {
            if (!WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr)) {
                LOG_W("WinDivertSend (passthrough) failed, error=%lu", (unsigned long)GetLastError());
            }
        }
    }

    AcquireSRWLockExclusive(&g_divert_lock);
    if (g_divert == divert) {
        g_divert = NULL;
    }
    ReleaseSRWLockExclusive(&g_divert_lock);

    WinDivertClose(divert);
    LOG_I("WinDivert engine stopped");
    return 0;
}

engine_result_t engine_start(const strategy_t *strategy) {
    if (InterlockedCompareExchange(&g_running, 0, 0) != 0) {
        return ENGINE_ERR_ALREADY_RUNNING;
    }

    ensure_fast_defaults_synced();

    g_strategy = (strategy != NULL) ? *strategy : strategy_preset_split();
    g_quic_warning_logged = 0;
    g_start_result = ENGINE_ERR_UNKNOWN;

    InterlockedExchange64(&g_stat_packets_processed, 0);
    InterlockedExchange64(&g_stat_packets_modified, 0);
    InterlockedExchange64(&g_stat_bytes_processed, 0);
    InterlockedExchange64(&g_stat_quic_packets_blocked, 0);

    AcquireSRWLockExclusive(&g_lock);
    memset(g_hop_cache, 0, sizeof(g_hop_cache));
    memset(g_tls_slots, 0, sizeof(g_tls_slots));
    g_hop_cache_cursor = 0;
    g_tls_slot_cursor = 0;
    ReleaseSRWLockExclusive(&g_lock);

    if (fast_bridge_is_loaded()) {
        g_fast_bridge.hop_cache_clear();
    }

    g_start_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_running, 1);

    g_thread = CreateThread(NULL, 0, engine_thread_proc, NULL, 0, NULL);
    if (!g_thread) {
        InterlockedExchange(&g_running, 0);
        if (g_start_event) {
            CloseHandle(g_start_event);
            g_start_event = NULL;
        }
        LOG_E("Failed to create engine thread");
        return ENGINE_ERR_UNKNOWN;
    }

    if (g_start_event) {
        WaitForSingleObject(g_start_event, 5000);
        CloseHandle(g_start_event);
        g_start_event = NULL;
    }

    if (g_start_result != ENGINE_OK) {
        WaitForSingleObject(g_thread, 3000);
        CloseHandle(g_thread);
        g_thread = NULL;
        InterlockedExchange(&g_running, 0);
        return g_start_result;
    }

    return ENGINE_OK;
}

void engine_stop(void) {
    if (InterlockedCompareExchange(&g_running, 0, 0) == 0 && g_thread == NULL) return;

    InterlockedExchange(&g_running, 0);

    AcquireSRWLockShared(&g_divert_lock);
    HANDLE divert = g_divert;
    if (divert != NULL && divert != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_BOTH);
    }
    ReleaseSRWLockShared(&g_divert_lock);

    if (g_thread) {
        WaitForSingleObject(g_thread, 3000);
        CloseHandle(g_thread);
        g_thread = NULL;
    }
}

int engine_is_running(void) {
    return InterlockedCompareExchange(&g_running, 0, 0) != 0;
}

void engine_get_stats(engine_stats_t *out_stats) {
    if (!out_stats) return;
    out_stats->packets_processed = (uint64_t)InterlockedCompareExchange64(&g_stat_packets_processed, 0, 0);
    out_stats->packets_modified = (uint64_t)InterlockedCompareExchange64(&g_stat_packets_modified, 0, 0);
    out_stats->bytes_processed = (uint64_t)InterlockedCompareExchange64(&g_stat_bytes_processed, 0, 0);
    out_stats->quic_packets_blocked = (uint64_t)InterlockedCompareExchange64(&g_stat_quic_packets_blocked, 0, 0);
}

static int diag_check_is_admin(void) {
    BOOL isAdmin = FALSE;
    PSID adminGroup = NULL;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;

    if (AllocateAndInitializeSid(&ntAuthority, 2,
                                 SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(NULL, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin ? 1 : 0;
}

static int diag_check_windivert(int *out_error_code) {
    HANDLE h = WinDivertOpen("false", WINDIVERT_LAYER_NETWORK, 0, 0);

    if (h == INVALID_HANDLE_VALUE) {
        *out_error_code = (int)GetLastError();
        return 0;
    }

    WinDivertClose(h);
    *out_error_code = 0;
    return 1;
}

void engine_run_diagnostics(diagnostics_result_t *out) {
    if (!out) return;

    out->is_admin = diag_check_is_admin();
    out->windivert_ok = diag_check_windivert(&out->windivert_error_code);

    LOG_I("Diagnostics: admin=%d windivert_ok=%d error=%d",
          out->is_admin, out->windivert_ok, out->windivert_error_code);
}

int engine_resolve_host_ipv4(const char *host, char *out_ip, int out_ip_len) {
    if (!host || !out_ip || out_ip_len <= 0) return 0;
    out_ip[0] = '\0';

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 0;

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, "443", &hints, &res);
    int ok = 0;
    if (rc == 0 && res != NULL) {
        struct sockaddr_in *sin = (struct sockaddr_in*)res->ai_addr;
        if (InetNtopA(AF_INET, &sin->sin_addr, out_ip, (DWORD)out_ip_len) != NULL) {
            ok = 1;
        }
        freeaddrinfo(res);
    }

    WSACleanup();
    return ok;
}

int engine_test_host_https(const char *host, int timeout_ms, int *out_latency_ms) {
    char url[300];
    _snprintf_s(url, sizeof(url), _TRUNCATE, "https://%s/", host);

    DWORD startTick = GetTickCount();

    HINTERNET hInternet = InternetOpenA("BypassDPI-Tester/1.0",
                                        INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    if (!hInternet) {
        if (out_latency_ms) *out_latency_ms = 0;
        return 0;
    }

    InternetSetOptionA(hInternet, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout_ms, sizeof(timeout_ms));
    InternetSetOptionA(hInternet, INTERNET_OPTION_SEND_TIMEOUT, &timeout_ms, sizeof(timeout_ms));
    InternetSetOptionA(hInternet, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout_ms, sizeof(timeout_ms));

    DWORD flags = INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD |
                  INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_UI |
                  INTERNET_FLAG_IGNORE_CERT_CN_INVALID | INTERNET_FLAG_IGNORE_CERT_DATE_INVALID;

    HINTERNET hUrl = InternetOpenUrlA(hInternet, url, NULL, 0, flags, 0);

    int success = (hUrl != NULL);

    if (hUrl) {
        char buf[256];
        DWORD readBytes = 0;
        InternetReadFile(hUrl, buf, sizeof(buf), &readBytes);
        InternetCloseHandle(hUrl);
    }

    InternetCloseHandle(hInternet);

    if (out_latency_ms) *out_latency_ms = (int)(GetTickCount() - startTick);

    LOG_I("AutoTest: %s -> %s (%dms)", host, success ? "OK" : "FAILED",
          out_latency_ms ? *out_latency_ms : 0);

    return success;
}
