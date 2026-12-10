#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include "engine.h"
#include "lua_engine.h"
#include "logger.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <windivert.h>
#include <wininet.h>
#include "fast_bridge.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>

#define MAX_PACKET 65535
#define MAX_FRAGMENTS 64
#define SEQOVL_LEN 652
#define MAX_HOSTLIST_ENTRIES 250000
#define MAX_HOSTLIST_BYTES (16u * 1024u * 1024u)
#define DEFAULT_HOSTLIST_BUF_SIZE 32768
#define MAX_IP_RANGES 100000
#define MAX_IP_RANGES_BYTES (8u * 1024u * 1024u)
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
static SRWLOCK g_lifecycle_lock = SRWLOCK_INIT;

static strategy_t g_strategy;
static HANDLE g_divert = NULL;
static int g_quic_warning_logged = 0;

// Индексы активных VPN/TUN-адаптеров для безопасного passthrough (чтобы не ломать Xray/WireGuard).
#define MAX_VPN_IF_INDICES 16
static DWORD g_vpn_if_indices[MAX_VPN_IF_INDICES];
static int g_vpn_if_count = 0;
static int g_vpn_passthrough_logged = 0;

// Refcounted-контекст синхронизации старта (исключает Use-After-Close HANDLE при таймауте 5с).
typedef struct {
    HANDLE event;
    volatile LONG result;
    volatile LONG refs;
} engine_start_ctx_t;

static void start_ctx_release(engine_start_ctx_t *ctx) {
    if (ctx == NULL) return;
    if (InterlockedDecrement(&ctx->refs) == 0) {
        if (ctx->event != NULL) {
            CloseHandle(ctx->event);
        }
        free(ctx);
    }
}

// Переиспользуемые рабочие буферы потока движка (чтобы не класть по 64 КБ на 1 МБ стек CreateThread).
static uint8_t g_rx_packet[MAX_PACKET];
static uint8_t g_work_buf1[MAX_PACKET];
static uint8_t g_work_buf2[MAX_PACKET];
static uint8_t g_work_buf3[MAX_PACKET];

static char *g_hostlist_buf = NULL;
static const char **g_hostlist_ptrs = NULL;
static int g_hostlist_count = 0;

static const char *g_default_hostlist[] = {
    /* YouTube / Google Video */
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com",
    "googleapis.com", "youtube-nocookie.com", "nhacmp3youtube.com",
    "googleusercontent.com", "gstatic.com", "withyoutube.com", "yt.be",
    "gvt1.com", "gvt2.com",
    /* Discord */
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
    "discordcdn.com", "discord.media", "dis.gd", "discord.co", "discord.dev",
    "discord.design", "discord.gift", "discord.gifts", "discord.new",
    "discord.store", "discordmerch.com", "discordstatus.com",
    "discord-activities.com", "discordpartygames.com", "discord.app",
    "watchanimeattheoffice.com", "sentry.io",
    /* Telegram / WhatsApp / Viber / Messengers */
    "web.telegram.org", "telegram.org", "t.me", "telesco.pe", "cdn-telegram.org",
    "telegram.me", "telegram.dog", "telegram.space", "telegra.ph", "tdesktop.com",
    "telega.one", "tg.dev", "tx.me", "comments.app", "contest.com",
    "fragment.com", "graph.org", "quiz.directory",
    "whatsapp.com", "whatsapp.net", "wa.me",
    "viber.com", "signal.org",
    /* Instagram / Facebook / Meta / X (Twitter) */
    "instagram.com", "cdninstagram.com", "facebook.com", "fb.com",
    "fbcdn.net", "fbsbx.com", "messenger.com", "threads.net", "meta.com",
    "oculus.com",
    "x.com", "twitter.com", "twimg.com", "t.co",
    /* Игры, лаунчеры и моды */
    "steampowered.com", "steamcommunity.com", "steamgames.com",
    "steamusercontent.com", "steamcontent.com", "steamstatic.com",
    "steam-api.com", "steam-chat.com", "steamdeck.com", "steam.tv", "steamdb.info",
    "roblox.com", "rbxcdn.com", "rbx.com",
    "epicgames.com", "unrealengine.com", "ea.com", "origin.com", "ubisoft.com",
    "riotgames.com", "leagueoflegends.com", "playvalorant.com",
    "battlenet.com", "battle.net", "blizzard.com",
    "supercell.com", "brawlstars.com", "clashroyale.com", "clashofclans.com",
    "minecraft.net", "mojang.com", "modrinth.com", "curseforge.com",
    "nexusmods.com", "faceit.com", "parsec.app", "itch.io", "gog.com",
    /* Видео, музыка, стримы, аниме, кино */
    "twitch.tv", "ttvnw.net", "jtvnw.net", "live-video.net", "vimeo.com", "dailymotion.com",
    "tiktok.com", "tiktokcdn.com", "tiktokv.com", "musical.ly",
    "soundcloud.com", "sndcdn.com", "spotify.com", "scdn.co", "spotifycdn.com",
    "deezer.com", "bandcamp.com", "last.fm",
    "crunchyroll.com", "myanimelist.net", "anilist.co", "shikimori.one",
    "jut.su", "anilibria.tv", "animego.org", "animevost.org", "anidub.pro",
    "amedia.site", "kodik.info", "mangahub.ru", "mangapark.net",
    "nyaa.si", "nyaa.land", "yummyanime.tv", "kara.su", "bbato.to",
    "rezka.ag", "hdrezka.ag", "filmix.fm", "kinobase.org", "lostfilm.tv",
    "daramalive.life", "doramy.club", "pkino.pub", "kkinovod.pro", "zeflix.online",
    "netflix.com", "nflxvideo.net", "imdb.com", "themoviedb.org",
    /* AI / нейросети */
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
    "anthropic.com", "claude.ai", "perplexity.ai", "midjourney.com",
    "huggingface.co", "civitai.com", "character.ai", "elevenlabs.io",
    "grok.com", "x.ai",
    /* IT, разработка, дизайн и CDN */
    "github.com", "githubusercontent.com", "github.io", "githubassets.com",
    "gitlab.com", "docker.com", "docker.io", "npmjs.org", "pypi.org",
    "crates.io", "stackoverflow.com", "medium.com", "notion.so",
    "figma.com", "canva.com", "miro.com", "trello.com",
    "vercel.app", "netlify.app", "digitalocean.com", "hetzner.com",
    "cloudfront.net", "s3.amazonaws.com",
    "cloudflare.com", "cloudflare-dns.com", "cloudflare.net",
    "cloudflareinsights.com", "workers.dev", "pages.dev", "recaptcha.net",
    "dns.google", "dns.nextdns.io", "quad9.net", "adguard-dns.io",
    "dns.comss.one", "xbox-dns.ru", "dns.malw.link",
    /* Сообщества, трекеры, книги, сервисы */
    "reddit.com", "redd.it", "redditstatic.com", "redditmedia.com",
    "quora.com", "pinterest.com", "pinimg.com", "tumblr.com",
    "patreon.com", "deviantart.com", "artstation.com", "behance.net",
    "dribbble.com", "flickr.com", "imgur.com", "giphy.com", "tenor.com",
    "rutracker.org", "rutracker.net", "rutracker.ru", "rutracker.wiki",
    "rutracker-net.ru", "rutrk.org", "t-ru.org", "rutor.info", "rutor.is", "rutor.org",
    "nnmclub.to", "nnmstatic.win", "kinozal.tv", "kinozal.me", "rustorka.com",
    "booktracker.org", "filmitorrent.net", "freetp.org", "newstudio.tv",
    "1337x.to", "thepiratebay.org", "torrent.by",
    "flibusta.is", "libgen.is",
    "ntc.party", "proton.me", "protonmail.com", "tuta.com",
    "linkedin.com", "chess.com", "lichess.org", "duolingo.com",
    "coursera.org", "udemy.com",
    "speedtest.net", "speedtestcustom.com", "ookla.com", "ooklaserver.net",
    "2ip.ru", "fast.com",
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
#define TLS_FRAG_SLOT_TIMEOUT_MS 5000u

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  dst_addr[16];
    uint8_t  is_ipv6;
    uint32_t next_seq;
    UINT     total_expected;
    UINT     collected;
    DWORD    created_tick;
    uint8_t  ip_matched;
    uint8_t  active;
    uint8_t  buf[TLS_FRAG_BUF_SIZE];
} tls_frag_slot_t;

static tls_frag_slot_t g_tls_slots[TLS_FRAG_SLOTS];
static int g_tls_slot_cursor = 0;

static char g_default_hostlist_joined[DEFAULT_HOSTLIST_BUF_SIZE] = {0};
static char g_default_ip_ranges_joined[2048] = {0};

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

static ip_range_t *g_ip_ranges = NULL;
static uint32_t *g_ip_range_nets = NULL;
static uint32_t *g_ip_range_masks = NULL;
static int g_ip_range_count = 0;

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
    size_t hpos = 0;
    while (g_default_hostlist[d_hosts] != NULL && d_hosts < MAX_HOSTLIST_ENTRIES) {
        int w = _snprintf_s(g_default_hostlist_joined + hpos,
                            sizeof(g_default_hostlist_joined) - hpos, _TRUNCATE,
                            "%s%s", (d_hosts > 0) ? "\n" : "", g_default_hostlist[d_hosts]);
        if (w > 0) hpos += (size_t)w;
        d_hosts++;
    }
    g_default_hostlist_count = d_hosts;

    int d_ips = 0;
    size_t ippos = 0;
    for (int i = 0; g_default_ip_ranges[i] != NULL && d_ips < MAX_DEFAULT_IP_RANGES; i++) {
        ip_range_t r;
        if (parse_cidr(g_default_ip_ranges[i], &r)) {
            int w = _snprintf_s(g_default_ip_ranges_joined + ippos,
                                sizeof(g_default_ip_ranges_joined) - ippos, _TRUNCATE,
                                "%s%s", (d_ips > 0) ? "\n" : "", g_default_ip_ranges[i]);
            if (w > 0) ippos += (size_t)w;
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

const char *engine_get_default_hostlist(void) {
    ensure_defaults_initialized();
    return g_default_hostlist_joined;
}

const char *engine_get_default_ip_ranges(void) {
    ensure_defaults_initialized();
    return g_default_ip_ranges_joined;
}

int engine_get_hostlist_count(void) {
    ensure_defaults_initialized();
    AcquireSRWLockShared(&g_lock);
    int c = (g_hostlist_count > 0) ? g_hostlist_count : g_default_hostlist_count;
    ReleaseSRWLockShared(&g_lock);
    return c;
}

int engine_get_ip_range_count(void) {
    ensure_defaults_initialized();
    AcquireSRWLockShared(&g_lock);
    int c = (g_ip_range_count > 0) ? g_ip_range_count : g_default_ip_range_count;
    ReleaseSRWLockShared(&g_lock);
    return c;
}

void engine_set_hostlist(const char *newline_separated_domains) {
    ensure_defaults_initialized();

    if (newline_separated_domains == NULL || newline_separated_domains[0] == '\0') {
        char *old_buf = NULL;
        const char **old_ptrs = NULL;

        AcquireSRWLockExclusive(&g_lock);
        old_buf = g_hostlist_buf;
        old_ptrs = g_hostlist_ptrs;
        g_hostlist_buf = NULL;
        g_hostlist_ptrs = NULL;
        g_hostlist_count = 0;
        if (fast_bridge_is_loaded()) {
            g_fast_bridge.hostlist_set_entries(g_default_hostlist, (uint32_t)g_default_hostlist_count);
        }
        ReleaseSRWLockExclusive(&g_lock);

        free(old_buf);
        free(old_ptrs);
        return;
    }

    int truncated = 0;
    int limit_hit = 0;

    size_t src_len = strlen(newline_separated_domains);
    if (src_len >= MAX_HOSTLIST_BYTES) {
        src_len = MAX_HOSTLIST_BYTES - 1;
        truncated = 1;
    }

    char *new_buf = (char *)malloc(src_len + 1);
    if (!new_buf) {
        LOG_E("engine_set_hostlist: out of memory (%u bytes)", (unsigned)src_len);
        return;
    }
    memcpy(new_buf, newline_separated_domains, src_len);
    new_buf[src_len] = '\0';

    /* Оцениваем число строк для точного выделения массива указателей */
    size_t line_est = 1;
    for (size_t i = 0; i < src_len; i++) {
        if (new_buf[i] == '\n' || new_buf[i] == '\r') line_est++;
    }
    if (line_est > (size_t)MAX_HOSTLIST_ENTRIES) line_est = (size_t)MAX_HOSTLIST_ENTRIES;

    const char **new_ptrs = (const char **)malloc(line_est * sizeof(const char *));
    if (!new_ptrs) {
        free(new_buf);
        LOG_E("engine_set_hostlist: out of memory for pointers (%u)", (unsigned)line_est);
        return;
    }

    int new_count = 0;
    char *saveptr = NULL;
    char *tok = strtok_s(new_buf, "\r\n", &saveptr);
    while (tok != NULL) {
        tok = trim_whitespace_inplace(tok);
        /* Пропускаем комментарии (# и //) */
        if (*tok != '\0' && *tok != '#' && !(tok[0] == '/' && tok[1] == '/')) {
            /* Убираем wildcard-префиксы (*.domain.com или .domain.com) */
            while (*tok == '*' || *tok == '.') tok++;
            if (*tok != '\0') {
                if (new_count >= (int)line_est) {
                    limit_hit = 1;
                    break;
                }
                new_ptrs[new_count++] = tok;
            }
        }
        tok = strtok_s(NULL, "\r\n", &saveptr);
    }

    char *old_buf = NULL;
    const char **old_ptrs = NULL;

    AcquireSRWLockExclusive(&g_lock);
    old_buf = g_hostlist_buf;
    old_ptrs = g_hostlist_ptrs;
    if (new_count == 0) {
        g_hostlist_buf = NULL;
        g_hostlist_ptrs = NULL;
        g_hostlist_count = 0;
        if (fast_bridge_is_loaded()) {
            g_fast_bridge.hostlist_set_entries(g_default_hostlist, (uint32_t)g_default_hostlist_count);
        }
    } else {
        g_hostlist_buf = new_buf;
        g_hostlist_ptrs = new_ptrs;
        g_hostlist_count = new_count;
        new_buf = NULL;
        new_ptrs = NULL;
        if (fast_bridge_is_loaded()) {
            g_fast_bridge.hostlist_set_entries(g_hostlist_ptrs, (uint32_t)g_hostlist_count);
        }
    }
    ReleaseSRWLockExclusive(&g_lock);

    free(old_buf);
    free(old_ptrs);
    free(new_buf);
    free(new_ptrs);

    if (truncated) {
        LOG_W("engine_set_hostlist: список доменов превышает %u байт и усечён",
              (unsigned)MAX_HOSTLIST_BYTES);
    }
    if (limit_hit) {
        LOG_W("engine_set_hostlist: достигнут лимит в %d доменов, остальные пропущены",
              MAX_HOSTLIST_ENTRIES);
    }
}

void engine_set_ip_ranges(const char *newline_separated_cidrs) {
    ensure_defaults_initialized();

    if (newline_separated_cidrs == NULL || newline_separated_cidrs[0] == '\0') {
        ip_range_t *old_r = NULL;
        uint32_t *old_n = NULL;
        uint32_t *old_m = NULL;

        AcquireSRWLockExclusive(&g_lock);
        old_r = g_ip_ranges;
        old_n = g_ip_range_nets;
        old_m = g_ip_range_masks;
        g_ip_ranges = NULL;
        g_ip_range_nets = NULL;
        g_ip_range_masks = NULL;
        g_ip_range_count = 0;
        if (fast_bridge_is_loaded()) {
            g_fast_bridge.ip_ranges_set_raw(g_default_ip_nets, g_default_ip_masks, (uint32_t)g_default_ip_range_count);
        }
        ReleaseSRWLockExclusive(&g_lock);

        free(old_r);
        free(old_n);
        free(old_m);
        return;
    }

    int truncated = 0;
    int limit_hit = 0;
    int invalid_count = 0;
    char first_invalid[64] = {0};

    size_t src_len = strlen(newline_separated_cidrs);
    if (src_len >= MAX_IP_RANGES_BYTES) {
        src_len = MAX_IP_RANGES_BYTES - 1;
        truncated = 1;
    }

    char *tmp_buf = (char *)malloc(src_len + 1);
    if (!tmp_buf) {
        LOG_E("engine_set_ip_ranges: out of memory (%u bytes)", (unsigned)src_len);
        return;
    }
    memcpy(tmp_buf, newline_separated_cidrs, src_len);
    tmp_buf[src_len] = '\0';

    /* Оцениваем количество записей (поддерживаем все разделители strtok_s: \n, \r, запятые, ;, пробелы, табы) */
    size_t est = 1;
    for (size_t i = 0; i < src_len; i++) {
        char c = tmp_buf[i];
        if (c == '\n' || c == '\r' || c == ',' || c == ';' || c == ' ' || c == '\t') est++;
    }
    if (est > (size_t)MAX_IP_RANGES) est = (size_t)MAX_IP_RANGES;

    ip_range_t *new_r = (ip_range_t *)malloc(est * sizeof(ip_range_t));
    uint32_t *new_n = (uint32_t *)malloc(est * sizeof(uint32_t));
    uint32_t *new_m = (uint32_t *)malloc(est * sizeof(uint32_t));
    if (!new_r || !new_n || !new_m) {
        free(tmp_buf);
        free(new_r);
        free(new_n);
        free(new_m);
        LOG_E("engine_set_ip_ranges: out of memory for %u entries", (unsigned)est);
        return;
    }

    int new_count = 0;
    char *line_save = NULL;
    char *line = strtok_s(tmp_buf, "\r\n", &line_save);
    while (line != NULL) {
        line = trim_whitespace_inplace(line);
        /* Пропускаем комментарии # и // (в т.ч. заголовки секций из Gist) */
        if (*line != '\0' && *line != '#' && !(line[0] == '/' && line[1] == '/')) {
            char *item_save = NULL;
            char *tok = strtok_s(line, ",; \t", &item_save);
            while (tok != NULL) {
                if (*tok == '#' || (tok[0] == '/' && tok[1] == '/')) break;
                if (new_count >= (int)est) {
                    limit_hit = 1;
                    break;
                }
                if (parse_cidr(tok, &new_r[new_count])) {
                    new_n[new_count] = new_r[new_count].network;
                    new_m[new_count] = new_r[new_count].mask;
                    new_count++;
                } else {
                    if (invalid_count == 0) {
                        strncpy_s(first_invalid, sizeof(first_invalid), tok, _TRUNCATE);
                    }
                    invalid_count++;
                }
                tok = strtok_s(NULL, ",; \t", &item_save);
            }
            if (limit_hit) break;
        }
        line = strtok_s(NULL, "\r\n", &line_save);
    }
    free(tmp_buf);

    ip_range_t *old_r = NULL;
    uint32_t *old_n = NULL;
    uint32_t *old_m = NULL;

    AcquireSRWLockExclusive(&g_lock);
    old_r = g_ip_ranges;
    old_n = g_ip_range_nets;
    old_m = g_ip_range_masks;
    if (new_count == 0) {
        g_ip_ranges = NULL;
        g_ip_range_nets = NULL;
        g_ip_range_masks = NULL;
        g_ip_range_count = 0;
        if (fast_bridge_is_loaded()) {
            g_fast_bridge.ip_ranges_set_raw(g_default_ip_nets, g_default_ip_masks, (uint32_t)g_default_ip_range_count);
        }
    } else {
        g_ip_ranges = new_r;
        g_ip_range_nets = new_n;
        g_ip_range_masks = new_m;
        g_ip_range_count = new_count;
        new_r = NULL;
        new_n = NULL;
        new_m = NULL;
        if (fast_bridge_is_loaded()) {
            g_fast_bridge.ip_ranges_set_raw(g_ip_range_nets, g_ip_range_masks, (uint32_t)g_ip_range_count);
        }
    }
    ReleaseSRWLockExclusive(&g_lock);

    free(old_r);
    free(old_n);
    free(old_m);
    free(new_r);
    free(new_n);
    free(new_m);

    if (truncated) {
        LOG_W("engine_set_ip_ranges: список IP-диапазонов превышает %u байт и усечён",
              (unsigned)MAX_IP_RANGES_BYTES);
    }
    if (limit_hit) {
        LOG_W("engine_set_ip_ranges: достигнут лимит в %d диапазонов, остальные пропущены",
              MAX_IP_RANGES);
    }
    if (invalid_count > 0) {
        LOG_W("engine_set_ip_ranges: пропущено %d некорректных записей (первая: \"%s\")",
              invalid_count, first_invalid);
    }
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

        if (ext_len > ext_end - ext_data_start) break;
        UINT sni_ext_end = ext_data_start + ext_len;

        if (ext_type == 0x0000) {
            UINT sp = ext_data_start;
            if (sp + 2 > sni_ext_end) return 0;
            uint16_t list_len = (uint16_t)((payload[sp] << 8) | payload[sp + 1]);
            sp += 2;
            if (list_len > sni_ext_end - sp) return 0;
            UINT list_end = sp + list_len;

            if (sp + 3 > list_end) return 0;
            uint8_t name_type = payload[sp];
            uint16_t name_len = (uint16_t)((payload[sp + 1] << 8) | payload[sp + 2]);
            sp += 3;

            if (name_type != 0x00 || name_len == 0) return 0;
            if (name_len > list_end - sp) return 0;

            *out_offset = sp;
            *out_len = name_len;
            return 1;
        }

        pos = sni_ext_end;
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
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* +41 байт padding для точного соответствия TLS record len 512 (517B total) и padding ext 0x00c6 (198B) */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static uint32_t g_prng_state = 0x5A17C3E9u;

static uint32_t fast_rand_u32(void) {
    uint32_t x = g_prng_state;
    if (x == 0) x = (uint32_t)GetTickCount() ^ 0x9E3779B9u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_prng_state = x;
    return x;
}

static const char *g_decoy_snis[] = {
    "ya.ru", "vk.com", "ozon.ru", "max.ru", "mail.ru", "sberbank.ru", "gosuslugi.ru"
};

static const char *pick_decoy_sni(const strategy_t *strat) {
    if (strat != NULL && strat->fake_host[0] != '\0') {
        return strat->fake_host;
    }
    const size_t n = sizeof(g_decoy_snis) / sizeof(g_decoy_snis[0]);
    return g_decoy_snis[fast_rand_u32() % n];
}

/* Применяет FOOL_BADTS: находит TCP Timestamp option (Kind=8, Len=10) и уменьшает TSval на 600000
 * (вызывает отбрасывание фейкового пакета сервером по RFC 7323 PAWS, пока ТСПУ его принимает). */
static int apply_badts_to_tcp_options(PWINDIVERT_TCPHDR tcp, UINT header_len, const uint8_t *pkt_base) {
    if (tcp == NULL || pkt_base == NULL) return 0;
    UINT tcp_off = (UINT)((const uint8_t *)tcp - pkt_base);
    UINT tcp_hdr_bytes = (UINT)tcp->HdrLength * 4u;
    if (tcp_hdr_bytes <= 20u || tcp_off + tcp_hdr_bytes > header_len) return 0;

    uint8_t *opts = (uint8_t *)tcp + 20u;
    UINT opt_len = tcp_hdr_bytes - 20u;
    UINT pos = 0;
    while (pos < opt_len) {
        uint8_t kind = opts[pos];
        if (kind == 0) break; /* EOL */
        if (kind == 1) { pos++; continue; } /* NOP */
        if (pos + 1 >= opt_len) break;
        uint8_t len = opts[pos + 1];
        if (len < 2 || pos + len > opt_len) break;
        if (kind == 8 && len == 10 && pos + 10 <= opt_len) {
            uint32_t tsval = ((uint32_t)opts[pos + 2] << 24) |
                             ((uint32_t)opts[pos + 3] << 16) |
                             ((uint32_t)opts[pos + 4] << 8)  |
                             ((uint32_t)opts[pos + 5]);
            tsval -= 600000u;
            opts[pos + 2] = (uint8_t)((tsval >> 24) & 0xFFu);
            opts[pos + 3] = (uint8_t)((tsval >> 16) & 0xFFu);
            opts[pos + 4] = (uint8_t)((tsval >> 8)  & 0xFFu);
            opts[pos + 5] = (uint8_t)(tsval & 0xFFu);
            return 1;
        }
        pos += len;
    }
    return 0;
}

/* Динамическая сборка TLS ClientHello-фейка с поддержкой zapret2 tls_mod (rnd, dupsid, rndsni) и custom fake_host. */
static uint8_t g_fake_ch_buf[768];

static UINT build_dynamic_fake_clienthello(const strategy_t *strat,
                                           const uint8_t *real_payload, UINT real_payload_len,
                                           uint8_t *out_buf, UINT out_cap) {
    const UINT base_len = (UINT)sizeof(g_real_google_clienthello);
    if (out_buf == NULL || out_cap < base_len + 64u) return 0;

    memcpy(out_buf, g_real_google_clienthello, base_len);
    UINT cur_len = base_len;

    const uint8_t tmod = strat ? strat->tls_mod : 0;

    /* 1. TLS_MOD_RND: рандомизируем 32 байта ClientRandom (offset 11..42) */
    if (tmod & TLS_MOD_RND) {
        for (UINT i = 11; i < 43; i += 4) {
            uint32_t r = fast_rand_u32();
            out_buf[i]     = (uint8_t)(r & 0xFFu);
            out_buf[i + 1] = (uint8_t)((r >> 8) & 0xFFu);
            out_buf[i + 2] = (uint8_t)((r >> 16) & 0xFFu);
            out_buf[i + 3] = (uint8_t)((r >> 24) & 0xFFu);
        }
    }

    /* 2. TLS_MOD_DUPSID: копируем реальный SessionID из текущего TLS ClientHello */
    if ((tmod & TLS_MOD_DUPSID) && real_payload != NULL && real_payload_len >= 76u &&
        real_payload[43] == 32u && out_buf[43] == 32u) {
        memcpy(out_buf + 44, real_payload + 44, 32u);
    }

    /* 3. TLS_MOD_RNDSNI или явный fake_host: корректно перепаковываем SNI extension с обновлением всех длин */
    if (strat != NULL && ((tmod & TLS_MOD_RNDSNI) || strat->fake_host[0] != '\0')) {
        const char *decoy = pick_decoy_sni(strat);
        UINT new_sni_len = (UINT)strlen(decoy);
        if (new_sni_len >= 3u && new_sni_len <= 60u) {
            UINT old_off = 0, old_len = 0;
            if (c_find_sni(out_buf, cur_len, &old_off, &old_len) && old_off >= 9u) {
                int delta = (int)new_sni_len - (int)old_len;
                UINT next_len = (UINT)((int)cur_len + delta);
                if (next_len <= out_cap && next_len > 150u) {
                    UINT tail_start = old_off + old_len;
                    UINT tail_bytes = cur_len - tail_start;
                    memmove(out_buf + old_off + new_sni_len, out_buf + tail_start, tail_bytes);
                    memcpy(out_buf + old_off, decoy, new_sni_len);
                    cur_len = next_len;

                    /* Патчим 6 big-endian полей длины в TLS ClientHello */
                    /* TLS record length (bytes 3..4) */
                    uint16_t rec_len = (uint16_t)(cur_len - 5u);
                    out_buf[3] = (uint8_t)((rec_len >> 8) & 0xFFu);
                    out_buf[4] = (uint8_t)(rec_len & 0xFFu);
                    /* Handshake length (bytes 6..8) */
                    uint32_t hs_len = (uint32_t)(cur_len - 9u);
                    out_buf[6] = (uint8_t)((hs_len >> 16) & 0xFFu);
                    out_buf[7] = (uint8_t)((hs_len >> 8) & 0xFFu);
                    out_buf[8] = (uint8_t)(hs_len & 0xFFu);
                    /* Extensions total length: вычисляем смещение динамически (в g_real_google_clienthello это 112..113) */
                    UINT ext_len_off = 43u;
                    if (ext_len_off < base_len) {
                        ext_len_off += 1u + (UINT)g_real_google_clienthello[ext_len_off]; /* SessionID */
                    }
                    if (ext_len_off + 2u <= base_len) {
                        uint16_t cs_len = ((uint16_t)g_real_google_clienthello[ext_len_off] << 8) |
                                          g_real_google_clienthello[ext_len_off + 1u];
                        ext_len_off += 2u + (UINT)cs_len; /* CipherSuites */
                    }
                    if (ext_len_off < base_len) {
                        ext_len_off += 1u + (UINT)g_real_google_clienthello[ext_len_off]; /* Compression */
                    }
                    if (ext_len_off + 2u <= cur_len) {
                        uint16_t ext_total = (uint16_t)((((uint16_t)g_real_google_clienthello[ext_len_off] << 8) |
                                                         g_real_google_clienthello[ext_len_off + 1u]) + delta);
                        out_buf[ext_len_off]     = (uint8_t)((ext_total >> 8) & 0xFFu);
                        out_buf[ext_len_off + 1] = (uint8_t)(ext_total & 0xFFu);
                    }
                    /* SNI extension length (old_off - 7..6), SNI list length (old_off - 5..4), name length (old_off - 2..1) */
                    uint16_t sni_ext_len  = (uint16_t)(new_sni_len + 5u);
                    uint16_t sni_list_len = (uint16_t)(new_sni_len + 3u);
                    out_buf[old_off - 7] = (uint8_t)((sni_ext_len >> 8) & 0xFFu);
                    out_buf[old_off - 6] = (uint8_t)(sni_ext_len & 0xFFu);
                    out_buf[old_off - 5] = (uint8_t)((sni_list_len >> 8) & 0xFFu);
                    out_buf[old_off - 4] = (uint8_t)(sni_list_len & 0xFFu);
                    out_buf[old_off - 2] = (uint8_t)((new_sni_len >> 8) & 0xFFu);
                    out_buf[old_off - 1] = (uint8_t)(new_sni_len & 0xFFu);
                }
            }
        }
    }

    return cur_len;
}

static int build_fake_tcp_packet(const uint8_t *orig_packet, UINT header_len,
                                 uint32_t real_seq, const uint8_t *fake_payload,
                                 UINT fake_payload_len, uint8_t fake_ttl,
                                 fooling_flags_t fooling, int is_seqovl,
                                 uint8_t *out_buf, UINT *out_total_len,
                                 WINDIVERT_ADDRESS *addr) {
    if (orig_packet == NULL || out_buf == NULL || out_total_len == NULL ||
        header_len == 0 || header_len > MAX_PACKET ||
        fake_payload_len > MAX_PACKET - header_len) {
        return 0;
    }

    UINT total_len = header_len + fake_payload_len;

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
        int badts_applied = 0;
        if (fooling & FOOL_BADTS) {
            badts_applied = apply_badts_to_tcp_options(tcp, header_len, out_buf);
        }

        if (is_seqovl && fake_payload_len > 0) {
            tcp->SeqNum = htonl(real_seq - fake_payload_len);
        } else if ((fooling & FOOL_BADSEQ) || ((fooling & FOOL_BADTS) && !badts_applied &&
                   !(fooling & (FOOL_BADSUM | FOOL_DATANOACK)))) {
            /* Если пакет без TCP Timestamp опции, а badts был единственным fooling — мягкий fallback на badseq */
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

static void send_fake_clienthello_ex(HANDLE divert, const WINDIVERT_ADDRESS *addr,
                                     const uint8_t *packet, UINT header_len,
                                     PWINDIVERT_TCPHDR tcp_hdr, uint32_t seq_offset,
                                     const strategy_t *strat,
                                     const uint8_t *real_payload, UINT real_payload_len,
                                     uint8_t fake_ttl, fooling_flags_t fooling,
                                     int is_seqovl, uint16_t max_len, uint8_t repeats) {
    if (addr == NULL || tcp_hdr == NULL || repeats == 0) return;

    UINT ch_len = build_dynamic_fake_clienthello(strat, real_payload, real_payload_len,
                                                 g_fake_ch_buf, sizeof(g_fake_ch_buf));
    if (ch_len == 0) return;
    UINT use_len = (max_len > 0 && max_len < ch_len) ? max_len : ch_len;
    if (use_len == 0) return;

    UINT total_len = 0;
    uint32_t target_seq = ntohl(tcp_hdr->SeqNum) + seq_offset;
    WINDIVERT_ADDRESS fake_addr = *addr;

    if (!build_fake_tcp_packet(packet, header_len, target_seq,
                               g_fake_ch_buf, use_len,
                               fake_ttl, fooling, is_seqovl,
                               g_work_buf1, &total_len, &fake_addr)) {
        return;
    }

    UINT sent = 0;
    for (uint8_t r = 0; r < repeats; r++) {
        if (!WinDivertSend(divert, g_work_buf1, total_len, &sent, &fake_addr)) {
            LOG_W("WinDivertSend (fake) failed, error=%lu", (unsigned long)GetLastError());
        }
    }
}

static void send_fake_raw_segment(HANDLE divert, const WINDIVERT_ADDRESS *addr,
                                  const uint8_t *packet, UINT header_len,
                                  uint32_t target_seq,
                                  const uint8_t *fake_data, UINT fake_len,
                                  uint8_t fake_ttl, fooling_flags_t fooling,
                                  uint8_t repeats) {
    if (addr == NULL || fake_data == NULL || fake_len == 0 || repeats == 0) return;
    UINT total_len = 0;
    WINDIVERT_ADDRESS fake_addr = *addr;
    if (!build_fake_tcp_packet(packet, header_len, target_seq,
                               fake_data, fake_len,
                               fake_ttl, fooling, 0,
                               g_work_buf1, &total_len, &fake_addr)) {
        return;
    }
    UINT sent = 0;
    for (uint8_t r = 0; r < repeats; r++) {
        if (!WinDivertSend(divert, g_work_buf1, total_len, &sent, &fake_addr)) {
            LOG_W("WinDivertSend (fake segment) failed, error=%lu", (unsigned long)GetLastError());
        }
    }
}

static void send_real_tcp_slice(HANDLE divert, WINDIVERT_ADDRESS *addr,
                                const uint8_t *packet, UINT header_len,
                                uint32_t target_seq,
                                const uint8_t *slice_data, UINT slice_len,
                                uint16_t wssize, uint16_t seqovl) {
    if (slice_data == NULL || slice_len == 0 || header_len == 0 || header_len > MAX_PACKET) return;
    UINT ovl = (seqovl > 0 && seqovl <= SEQOVL_LEN) ? (UINT)seqovl : 0u;
    /* Ограничиваем seqovl, чтобы не вылезти за 1480B MTU (PQ ClientHello с DF=1 / IPv6) и MAX_PACKET */
    if (ovl > 0) {
        const UINT mtu_cap = 1480u;
        if (header_len + slice_len >= mtu_cap) {
            ovl = 0;
        } else if (header_len + slice_len + ovl > mtu_cap) {
            ovl = mtu_cap - (header_len + slice_len);
        }
    }
    UINT total_payload = ovl + slice_len;
    UINT total_len = header_len + total_payload;
    if (total_len > MAX_PACKET) {
        ovl = 0;
        total_len = header_len + slice_len;
        if (total_len > MAX_PACKET) return;
    }

    memcpy(g_work_buf2, packet, header_len);
    if (ovl > 0) {
        for (UINT i = 0; i < ovl; i++) {
            g_work_buf2[header_len + i] = g_real_google_clienthello[i % sizeof(g_real_google_clienthello)];
        }
    }
    memcpy(g_work_buf2 + header_len + ovl, slice_data, slice_len);

    patch_ip_length_pre_parse(g_work_buf2, total_len, 1);

    PWINDIVERT_IPHDR ip = NULL;
    PWINDIVERT_IPV6HDR ip6 = NULL;
    PWINDIVERT_TCPHDR tcp = NULL;
    WinDivertHelperParsePacket(g_work_buf2, total_len, &ip, &ip6, NULL, NULL, NULL,
                               &tcp, NULL, NULL, NULL, NULL, NULL);

    if (ip != NULL) ip->Length = htons((uint16_t)total_len);
    else if (ip6 != NULL) ip6->Length = htons((uint16_t)(total_len - 40));
    if (tcp != NULL) {
        tcp->SeqNum = htonl(target_seq - ovl);
        if (wssize > 0) {
            tcp->Window = htons(wssize);
        }
    }

    WinDivertHelperCalcChecksums(g_work_buf2, total_len, addr, 0);

    UINT sent = 0;
    if (!WinDivertSend(divert, g_work_buf2, total_len, &sent, addr)) {
        LOG_W("WinDivertSend (real slice) failed, error=%lu", (unsigned long)GetLastError());
    }
}

/* zapret2 hostfakesplit: разрезает ClientHello вокруг SNI, в середину вставляет фейк-домен (ya.ru/vk.com/...) */
static int send_hostfakesplit(HANDLE divert, WINDIVERT_ADDRESS *addr,
                              const uint8_t *packet, UINT header_len,
                              PWINDIVERT_TCPHDR tcp_hdr,
                              const uint8_t *payload, UINT payload_len,
                              UINT sni_offset, UINT sni_len,
                              const strategy_t *strat, uint8_t eff_ttl,
                              uint8_t repeats, int allow_fake) {
    if (tcp_hdr == NULL || payload == NULL || payload_len < 4) return 0;
    uint32_t base_seq = ntohl(tcp_hdr->SeqNum);

    if (sni_len == 0 || sni_offset >= payload_len || sni_offset + sni_len > payload_len) {
        UINT mid = payload_len / 2;
        send_real_tcp_slice(divert, addr, packet, header_len, base_seq, payload, mid, strat->wssize, strat->seqovl);
        send_real_tcp_slice(divert, addr, packet, header_len, base_seq + mid, payload + mid, payload_len - mid, strat->wssize, 0);
        return 1;
    }

    UINT sni_end = sni_offset + sni_len;
    UINT sni_mid = sni_offset + (sni_len / 2);
    if (sni_mid <= sni_offset) sni_mid = sni_offset + 1;
    if (sni_mid >= sni_end) sni_mid = sni_end;

    /* Формируем фейковый SNI буфер той же длины (sni_len) с «белым» доменом */
    uint8_t fake_sni[256];
    UINT fs_len = (sni_len < sizeof(fake_sni)) ? sni_len : (UINT)sizeof(fake_sni);
    const char *decoy = pick_decoy_sni(strat);
    UINT dlen = (UINT)strlen(decoy);
    for (UINT i = 0; i < fs_len; i++) {
        fake_sni[i] = (i < dlen) ? (uint8_t)decoy[i] : (uint8_t)'a';
    }

    /* Для hostfakesplit фейковый SNI должен иметь ТОТ ЖЕ SeqNum, что реальный SNI (иначе ТСПУ не перекроет его),
     * поэтому убираем FOOL_BADSEQ (-64КБ сдвиг) и полагаемся на TTL / BadTS / BadSum / DataNoAck! */
    fooling_flags_t hfs_fool = (fooling_flags_t)(strat->fooling & ~FOOL_BADSEQ);
    uint8_t hfs_ttl = eff_ttl;
    if (hfs_ttl == 0 && hfs_fool == FOOL_NONE) {
        hfs_ttl = (strat->fake_ttl > 0) ? strat->fake_ttl : 8u;
    }

    /* 1. Часть до SNI (с опциональным seqovl) */
    if (sni_offset > 0) {
        send_real_tcp_slice(divert, addr, packet, header_len, base_seq,
                            payload, sni_offset, strat->wssize, strat->seqovl);
    }

    /* 2. Фейковый SNI-пакет перед реальным доменом */
    if (allow_fake) {
        send_fake_raw_segment(divert, addr, packet, header_len,
                              base_seq + sni_offset, fake_sni, fs_len,
                              hfs_ttl, hfs_fool, repeats);
    }

    /* 3. Реальный домен, разрезанный пополам (midhost) */
    if (sni_mid > sni_offset) {
        send_real_tcp_slice(divert, addr, packet, header_len, base_seq + sni_offset,
                            payload + sni_offset, sni_mid - sni_offset, strat->wssize, 0);
    }
    if (sni_end > sni_mid) {
        send_real_tcp_slice(divert, addr, packet, header_len, base_seq + sni_mid,
                            payload + sni_mid, sni_end - sni_mid, strat->wssize, 0);
    }

    /* 4. Повторный фейковый SNI-пакет (ловит обратные DPI-реассемблеры) */
    if (allow_fake) {
        send_fake_raw_segment(divert, addr, packet, header_len,
                              base_seq + sni_offset, fake_sni, fs_len,
                              hfs_ttl, hfs_fool, 1);
    }

    /* 5. Хвост ClientHello после SNI */
    if (sni_end < payload_len) {
        send_real_tcp_slice(divert, addr, packet, header_len, base_seq + sni_end,
                            payload + sni_end, payload_len - sni_end, strat->wssize, 0);
    }
    return 1;
}

/* zapret2 fakedsplit / fakeddisorder: оборачивает каждую половинку ClientHello фейками */
static int send_faked_split_disorder(HANDLE divert, WINDIVERT_ADDRESS *addr,
                                     const uint8_t *packet, UINT header_len,
                                     PWINDIVERT_TCPHDR tcp_hdr,
                                     const uint8_t *payload, UINT payload_len,
                                     uint32_t split_pos,
                                     const strategy_t *strat, uint8_t eff_ttl,
                                     uint8_t repeats, int allow_fake, int disorder) {
    if (tcp_hdr == NULL || payload == NULL || payload_len < 2) return 0;
    if (split_pos == 0 || split_pos >= payload_len) split_pos = payload_len / 2;
    if (split_pos == 0) split_pos = 1;

    uint32_t base_seq = ntohl(tcp_hdr->SeqNum);
    UINT part2_len = payload_len - split_pos;

    /* Генерируем обманный паттерн для 2-й части */
    UINT fch_len = build_dynamic_fake_clienthello(strat, payload, payload_len,
                                                  g_fake_ch_buf, sizeof(g_fake_ch_buf));
    UINT f2_len = (part2_len < fch_len) ? part2_len : fch_len;
    if (f2_len > 256u) f2_len = 256u;

    if (!disorder) {
        if (allow_fake) {
            send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                     strat, payload, payload_len, eff_ttl, strat->fooling, 0, 0, repeats);
        }
        send_real_tcp_slice(divert, addr, packet, header_len, base_seq,
                            payload, split_pos, strat->wssize, strat->seqovl);
        if (allow_fake && f2_len > 0) {
            send_fake_raw_segment(divert, addr, packet, header_len, base_seq + split_pos,
                                  g_fake_ch_buf, f2_len, eff_ttl, strat->fooling, repeats);
        }
        send_real_tcp_slice(divert, addr, packet, header_len, base_seq + split_pos,
                            payload + split_pos, part2_len, strat->wssize, 0);
    } else {
        if (allow_fake && f2_len > 0) {
            send_fake_raw_segment(divert, addr, packet, header_len, base_seq + split_pos,
                                  g_fake_ch_buf, f2_len, eff_ttl, strat->fooling, repeats);
        }
        send_real_tcp_slice(divert, addr, packet, header_len, base_seq + split_pos,
                            payload + split_pos, part2_len, strat->wssize, 0);
        if (allow_fake) {
            send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                     strat, payload, payload_len, eff_ttl, strat->fooling, 0, 0, repeats);
        }
        send_real_tcp_slice(divert, addr, packet, header_len, base_seq,
                            payload, split_pos, strat->wssize, strat->seqovl);
    }
    return 1;
}

static void send_fake_syndata(HANDLE divert, const WINDIVERT_ADDRESS *addr,
                              const uint8_t *packet, UINT header_len,
                              PWINDIVERT_TCPHDR tcp_hdr, uint8_t fake_ttl,
                              fooling_flags_t fooling, uint8_t repeats) {
    if (addr == NULL || tcp_hdr == NULL || repeats == 0) return;

    const UINT syndata_len = 64;
    UINT total_len = 0;
    uint32_t real_seq = ntohl(tcp_hdr->SeqNum);
    WINDIVERT_ADDRESS fake_addr = *addr;

    if (!build_fake_tcp_packet(packet, header_len, real_seq,
                               g_real_google_clienthello, syndata_len,
                               fake_ttl, fooling, 0,
                               g_work_buf1, &total_len, &fake_addr)) {
        return;
    }

    UINT sent = 0;
    for (uint8_t r = 0; r < repeats; r++) {
        if (!WinDivertSend(divert, g_work_buf1, total_len, &sent, &fake_addr)) {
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

static int hotpath_log_allow(void) {
    static DWORD s_window_start = 0;
    static int s_window_count = 0;
    DWORD now = GetTickCount();
    if (now - s_window_start >= 1000u) {
        s_window_start = now;
        s_window_count = 0;
    }
    if (s_window_count < 20) {
        s_window_count++;
        return 1;
    }
    return 0;
}

static int apply_strategy_to_segment(HANDLE divert, WINDIVERT_ADDRESS *addr,
                                     const uint8_t *packet, UINT packet_len,
                                     PWINDIVERT_IPHDR ip_hdr, PWINDIVERT_TCPHDR tcp_hdr,
                                     const uint8_t *payload, UINT payload_len,
                                     UINT sni_offset, UINT sni_len,
                                     int allow_fake, const char *log_label,
                                     const strategy_t *strat_in) {
    const strategy_t *st = (strat_in != NULL) ? strat_in : &g_strategy;
    uint32_t effective_split_pos = (st->split_pos > 0 && st->split_pos < payload_len)
        ? st->split_pos
        : (sni_len > 0 ? (sni_offset + sni_len / 2) : (payload_len / 2));
    if (payload_len >= 2) {
        if (effective_split_pos < 1u) effective_split_pos = 1u;
        if (effective_split_pos >= payload_len) effective_split_pos = payload_len - 1u;
    }
    UINT header_len = (UINT)(payload - packet);
    uint8_t reps = st->repeats > 0 ? st->repeats : 1;
    uint8_t eff_ttl = resolve_effective_fake_ttl(st, ip_hdr);
    int fake_safe_first = (eff_ttl > 0 || (st->fooling & (FOOL_BADSUM | FOOL_BADSEQ | FOOL_DATANOACK | FOOL_BADTS)));
    int do_log = hotpath_log_allow();

    switch (st->method) {
        case DESYNC_FAKE:
            if (allow_fake) {
                if (do_log) {
                    LOG_I("Target \"%s\" -> fake (ttl=%u fooling=0x%x mod=0x%x)",
                          log_label, (unsigned)eff_ttl, (unsigned)st->fooling, (unsigned)st->tls_mod);
                }
                send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                         st, payload, payload_len, eff_ttl, st->fooling, 0, 0, reps);
            }
            if (st->wssize > 0 && tcp_hdr != NULL) {
                send_real_tcp_slice(divert, addr, packet, header_len, ntohl(tcp_hdr->SeqNum),
                                    payload, payload_len, st->wssize, st->seqovl);
            } else if (!WinDivertSend(divert, packet, packet_len, NULL, addr)) {
                LOG_W("WinDivertSend (fake real) failed, error=%lu", (unsigned long)GetLastError());
            }
            return 1;

        case DESYNC_HOSTFAKESPLIT:
            if (do_log) {
                LOG_I("Target \"%s\" -> hostfakesplit (decoy=%s ttl=%u fooling=0x%x seqovl=%u)",
                      log_label, st->fake_host[0] ? st->fake_host : "auto",
                      (unsigned)eff_ttl, (unsigned)st->fooling, (unsigned)st->seqovl);
            }
            return send_hostfakesplit(divert, addr, packet, header_len, tcp_hdr,
                                      payload, payload_len, sni_offset, sni_len,
                                      st, eff_ttl, reps, allow_fake);

        case DESYNC_FAKEDSPLIT:
        case DESYNC_FAKEDDISORDER: {
            int dis = (st->method == DESYNC_FAKEDDISORDER);
            if (do_log) {
                LOG_I("Target \"%s\" -> %s (pos=%u ttl=%u fooling=0x%x seqovl=%u)",
                      log_label, dis ? "fakeddisorder" : "fakedsplit",
                      (unsigned)effective_split_pos, (unsigned)eff_ttl,
                      (unsigned)st->fooling, (unsigned)st->seqovl);
            }
            return send_faked_split_disorder(divert, addr, packet, header_len, tcp_hdr,
                                             payload, payload_len, effective_split_pos,
                                             st, eff_ttl, reps, allow_fake, dis);
        }

        case DESYNC_FAKE_SPLIT:
            if (do_log) {
                LOG_I("Target \"%s\" -> fake+split (pos=%u ttl=%u fooling=0x%x)",
                      log_label, (unsigned)effective_split_pos, (unsigned)eff_ttl, (unsigned)st->fooling);
            }
            if (allow_fake && fake_safe_first) {
                send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                         st, payload, payload_len, eff_ttl, st->fooling, 1, SEQOVL_LEN, reps);
            }
            if (st->seqovl > 0 || st->wssize > 0) {
                uint32_t bseq = tcp_hdr ? ntohl(tcp_hdr->SeqNum) : 0;
                send_real_tcp_slice(divert, addr, packet, header_len, bseq, payload, effective_split_pos, st->wssize, st->seqovl);
                send_real_tcp_slice(divert, addr, packet, header_len, bseq + effective_split_pos, payload + effective_split_pos, payload_len - effective_split_pos, st->wssize, 0);
            } else {
                send_split(divert, addr, packet, packet_len, tcp_hdr,
                           payload, payload_len, effective_split_pos, 0);
            }
            if (allow_fake && !fake_safe_first) {
                send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                         st, payload, payload_len, eff_ttl, st->fooling, 1, SEQOVL_LEN, reps);
            }
            return 1;

        case DESYNC_FAKE_DISORDER:
            if (do_log) {
                LOG_I("Target \"%s\" -> fake+disorder (pos=%u ttl=%u fooling=0x%x)",
                      log_label, (unsigned)effective_split_pos, (unsigned)eff_ttl, (unsigned)st->fooling);
            }
            if (allow_fake) {
                send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                         st, payload, payload_len, eff_ttl, st->fooling, 0, 0, reps);
            }
            if (st->seqovl > 0 || st->wssize > 0) {
                uint32_t bseq = tcp_hdr ? ntohl(tcp_hdr->SeqNum) : 0;
                send_real_tcp_slice(divert, addr, packet, header_len, bseq + effective_split_pos, payload + effective_split_pos, payload_len - effective_split_pos, st->wssize, 0);
                send_real_tcp_slice(divert, addr, packet, header_len, bseq, payload, effective_split_pos, st->wssize, st->seqovl);
            } else {
                send_split(divert, addr, packet, packet_len, tcp_hdr,
                           payload, payload_len, effective_split_pos, 1);
            }
            return 1;

        case DESYNC_MULTISPLIT:
            if (do_log) {
                LOG_I("Target \"%s\" -> multisplit (frags=%u)",
                      log_label, (unsigned)st->fragment_count);
            }
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, st->fragment_count, 0);
            return 1;

        case DESYNC_MULTIDISORDER:
            if (do_log) {
                LOG_I("Target \"%s\" -> multidisorder (frags=%u)",
                      log_label, (unsigned)st->fragment_count);
            }
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, st->fragment_count, 1);
            return 1;

        case DESYNC_FAKE_MULTISPLIT:
            if (do_log) {
                LOG_I("Target \"%s\" -> fake+multisplit (frags=%u ttl=%u fooling=0x%x)",
                      log_label, (unsigned)st->fragment_count,
                      (unsigned)eff_ttl, (unsigned)st->fooling);
            }
            if (allow_fake) {
                send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                         st, payload, payload_len, eff_ttl, st->fooling, 0, 0, reps);
            }
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, st->fragment_count, 0);
            return 1;

        case DESYNC_FAKE_MULTIDISORDER:
            if (do_log) {
                LOG_I("Target \"%s\" -> fake+multidisorder (frags=%u ttl=%u fooling=0x%x)",
                      log_label, (unsigned)st->fragment_count,
                      (unsigned)eff_ttl, (unsigned)st->fooling);
            }
            if (allow_fake) {
                send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                         st, payload, payload_len, eff_ttl, st->fooling, 0, 0, reps);
            }
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, st->fragment_count, 1);
            return 1;

        case DESYNC_SPLIT:
        case DESYNC_DISORDER:
        case DESYNC_SYNDATA: {
            int reverse = (st->method == DESYNC_DISORDER);
            const char *mname = reverse ? "disorder"
                : (st->method == DESYNC_SYNDATA ? "syndata+split" : "split");
            if (do_log) {
                LOG_I("Target \"%s\" -> %s (pos=%u)",
                      log_label, mname, (unsigned)effective_split_pos);
            }
            if (st->seqovl > 0 || st->wssize > 0) {
                uint32_t bseq = tcp_hdr ? ntohl(tcp_hdr->SeqNum) : 0;
                if (!reverse) {
                    send_real_tcp_slice(divert, addr, packet, header_len, bseq, payload, effective_split_pos, st->wssize, st->seqovl);
                    send_real_tcp_slice(divert, addr, packet, header_len, bseq + effective_split_pos, payload + effective_split_pos, payload_len - effective_split_pos, st->wssize, 0);
                } else {
                    send_real_tcp_slice(divert, addr, packet, header_len, bseq + effective_split_pos, payload + effective_split_pos, payload_len - effective_split_pos, st->wssize, 0);
                    send_real_tcp_slice(divert, addr, packet, header_len, bseq, payload, effective_split_pos, st->wssize, st->seqovl);
                }
            } else {
                send_split(divert, addr, packet, packet_len, tcp_hdr,
                           payload, payload_len, effective_split_pos, reverse);
            }
            return 1;
        }

        default:
            return 0;
    }
}

static tls_frag_slot_t *tls_slot_find(uint16_t src_port, uint16_t dst_port,
                                      const uint8_t dst_addr[16], uint8_t is_ipv6) {
    DWORD now = GetTickCount();
    size_t addr_len = is_ipv6 ? 16u : 4u;
    for (int i = 0; i < TLS_FRAG_SLOTS; i++) {
        if (!g_tls_slots[i].active) continue;
        if (now - g_tls_slots[i].created_tick > TLS_FRAG_SLOT_TIMEOUT_MS) {
            g_tls_slots[i].active = 0;
            continue;
        }
        if (g_tls_slots[i].src_port == src_port &&
            g_tls_slots[i].dst_port == dst_port &&
            g_tls_slots[i].is_ipv6 == is_ipv6 &&
            memcmp(g_tls_slots[i].dst_addr, dst_addr, addr_len) == 0) {
            return &g_tls_slots[i];
        }
    }
    return NULL;
}

static tls_frag_slot_t *tls_slot_alloc(uint16_t src_port, uint16_t dst_port,
                                       const uint8_t dst_addr[16], uint8_t is_ipv6) {
    tls_frag_slot_t *existing = tls_slot_find(src_port, dst_port, dst_addr, is_ipv6);
    tls_frag_slot_t *slot = existing;
    if (!slot) {
        for (int i = 0; i < TLS_FRAG_SLOTS; i++) {
            if (!g_tls_slots[i].active) {
                slot = &g_tls_slots[i];
                break;
            }
        }
    }
    if (!slot) {
        slot = &g_tls_slots[g_tls_slot_cursor];
        g_tls_slot_cursor = (g_tls_slot_cursor + 1) % TLS_FRAG_SLOTS;
    }
    memset(slot, 0, sizeof(*slot));
    slot->src_port = src_port;
    slot->dst_port = dst_port;
    slot->is_ipv6 = is_ipv6;
    memcpy(slot->dst_addr, dst_addr, is_ipv6 ? 16u : 4u);
    slot->created_tick = GetTickCount();
    slot->active = 1;
    return slot;
}

/* RFC 791: во 2-й IPv4-фрагмент копируются только опции с установленным битом copied (0x80) */
static UINT build_frag2_ipv4_header(const uint8_t *orig_hdr, UINT orig_hdr_len, uint8_t *out_hdr) {
    memcpy(out_hdr, orig_hdr, 20);
    if (orig_hdr_len <= 20) {
        return 20;
    }
    UINT dst_pos = 20;
    UINT pos = 20;
    while (pos < orig_hdr_len) {
        uint8_t opt_type = orig_hdr[pos];
        if (opt_type == 0) { /* End of Options List */
            break;
        }
        if (opt_type == 1) { /* NOP */
            if (opt_type & 0x80u) {
                out_hdr[dst_pos++] = opt_type;
            }
            pos++;
            continue;
        }
        if (pos + 1 >= orig_hdr_len) break;
        uint8_t opt_len = orig_hdr[pos + 1];
        if (opt_len < 2 || pos + opt_len > orig_hdr_len) break;
        if ((opt_type & 0x80u) != 0 && dst_pos + opt_len <= 60) {
            memcpy(out_hdr + dst_pos, orig_hdr + pos, opt_len);
            dst_pos += opt_len;
        }
        pos += opt_len;
    }
    while ((dst_pos & 3u) != 0 && dst_pos < 60) {
        out_hdr[dst_pos++] = 0;
    }
    out_hdr[0] = (uint8_t)((out_hdr[0] & 0xF0u) | ((dst_pos / 4u) & 0x0Fu));
    return dst_pos;
}

static int build_udp_ip_fragments(const uint8_t *packet, UINT packet_len, UINT ip_header_len,
                                  uint8_t *scratch_full,
                                  uint8_t *buf1, UINT *out_len1,
                                  uint8_t *buf2, UINT *out_len2,
                                  WINDIVERT_ADDRESS *addr) {
    const UINT udp_header_len = 8;
    const UINT SPLIT = 8;

    if (packet == NULL || scratch_full == NULL || buf1 == NULL || buf2 == NULL ||
        out_len1 == NULL || out_len2 == NULL ||
        ip_header_len < 20 || ip_header_len > 60 || (ip_header_len & 3u) != 0 ||
        packet_len > MAX_PACKET || packet_len <= ip_header_len + udp_header_len + SPLIT) {
        return 0;
    }

    UINT header_len = ip_header_len + udp_header_len;
    UINT udp_payload_len = packet_len - header_len;
    UINT frag1_ip_payload_len = udp_header_len + SPLIT;
    UINT frag2_ip_payload_len = udp_payload_len - SPLIT;
    UINT len1 = ip_header_len + frag1_ip_payload_len;

    memcpy(scratch_full, packet, packet_len);
    WinDivertHelperCalcChecksums(scratch_full, packet_len, addr, 0);

    UINT frag2_hdr_len = build_frag2_ipv4_header(scratch_full, ip_header_len, buf2);
    UINT len2 = frag2_hdr_len + frag2_ip_payload_len;

    if (len1 > MAX_PACKET || len2 > MAX_PACKET) {
        return 0;
    }

    memcpy(buf1, scratch_full, ip_header_len);
    memcpy(buf1 + ip_header_len, scratch_full + ip_header_len, udp_header_len);
    memcpy(buf1 + ip_header_len + udp_header_len, scratch_full + header_len, SPLIT);

    memcpy(buf2 + frag2_hdr_len, scratch_full + header_len + SPLIT, udp_payload_len - SPLIT);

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

static int str_contains_ci_core(const char *haystack, const char *needle) {
    if (!haystack || !needle) return 0;
    size_t nlen = strlen(needle);
    if (nlen == 0) return 1;
    for (const char *p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static DWORD g_vpn_refresh_tick = 0;
static DWORD g_known_non_vpn_if[64];
static int g_known_non_vpn_count = 0;

static void add_vpn_if_index_unique(DWORD idx, const char *label) {
    if (idx == 0) return;
    for (int i = 0; i < g_vpn_if_count; ++i) {
        if (g_vpn_if_indices[i] == idx) return;
    }
    if (g_vpn_if_count < MAX_VPN_IF_INDICES) {
        g_vpn_if_indices[g_vpn_if_count++] = idx;
        LOG_I("VPN/TUN adapter detected (IfIdx=%lu, %s) -> auto-passthrough",
              (unsigned long)idx, label);
    }
}

static void refresh_vpn_if_indices(void) {
    g_vpn_if_count = 0;
    g_known_non_vpn_count = 0;
    g_vpn_refresh_tick = GetTickCount();

    ULONG buf_len = 32768;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(buf_len);
    if (!addrs) return;

    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    ULONG rc = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, addrs, &buf_len);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        free(addrs);
        addrs = (PIP_ADAPTER_ADDRESSES)malloc(buf_len);
        if (!addrs) return;
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, addrs, &buf_len);
    }
    if (rc != NO_ERROR) {
        free(addrs);
        return;
    }

    static const char *kVpnKeywords[] = {
        "wintun", "wireguard", "xray", "sing-box", "nekoray", "v2ray",
        "openvpn", "utun", "tun0", "tunnel", "tap-windows", "vpn",
        "amnezia", "clash", "tailscale", "zerotier", "warp"
    };

    for (PIP_ADAPTER_ADDRESSES cur = addrs; cur != NULL; cur = cur->Next) {
        if (cur->OperStatus != IfOperStatusUp || cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
            continue;
        }
        char fname[256] = {0}, desc[256] = {0};
        if (cur->FriendlyName) {
            WideCharToMultiByte(CP_UTF8, 0, cur->FriendlyName, -1, fname, sizeof(fname), NULL, NULL);
        }
        if (cur->Description) {
            WideCharToMultiByte(CP_UTF8, 0, cur->Description, -1, desc, sizeof(desc), NULL, NULL);
        }

        int is_vpn = (cur->IfType == IF_TYPE_TUNNEL || cur->IfType == 53);
        if (!is_vpn) {
            for (size_t i = 0; i < sizeof(kVpnKeywords) / sizeof(kVpnKeywords[0]); ++i) {
                if (str_contains_ci_core(fname, kVpnKeywords[i]) ||
                    str_contains_ci_core(desc, kVpnKeywords[i])) {
                    is_vpn = 1;
                    break;
                }
            }
        }
        if (is_vpn) {
            const char *lbl = desc[0] ? desc : fname;
            add_vpn_if_index_unique(cur->IfIndex, lbl);
            add_vpn_if_index_unique(cur->Ipv6IfIndex, lbl);
        } else {
            if (cur->IfIndex != 0 && g_known_non_vpn_count < 64) {
                g_known_non_vpn_if[g_known_non_vpn_count++] = cur->IfIndex;
            }
            if (cur->Ipv6IfIndex != 0 && cur->Ipv6IfIndex != cur->IfIndex && g_known_non_vpn_count < 64) {
                g_known_non_vpn_if[g_known_non_vpn_count++] = cur->Ipv6IfIndex;
            }
        }
    }

    free(addrs);
}

static int is_vpn_if_index(DWORD if_idx) {
    for (int i = 0; i < g_vpn_if_count; ++i) {
        if (g_vpn_if_indices[i] == if_idx) return 1;
    }
    for (int i = 0; i < g_known_non_vpn_count; ++i) {
        if (g_known_non_vpn_if[i] == if_idx) return 0;
    }
    /* Обнаружен новый интерфейс после старта (например, включили VPN на лету) — пересканируем не чаще раза в 5с */
    DWORD now = GetTickCount();
    if (now - g_vpn_refresh_tick >= 5000u) {
        refresh_vpn_if_indices();
        for (int i = 0; i < g_vpn_if_count; ++i) {
            if (g_vpn_if_indices[i] == if_idx) return 1;
        }
    }
    return 0;
}

static int is_vpn_tun_src_ip(uint32_t src_ip_net) {
    return (ntohl(src_ip_net) & 0xFFFE0000u) == 0xC6120000u; // 198.18.0.0/15
}

/* Реалистичный ненулевой QUIC v1 Initial Long Header (64B) для UDP fake desync
 * (аналог --dpi-desync-fake-discord / --dpi-desync-fake-stun в zapret:
 *  ТСПУ реагирует на структурированный QUIC-пакет, а Discord SFU молча его отбрасывает). */
static const uint8_t g_fake_udp_quic_payload[64] = {
    0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94,
    0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x00, 0x00,
    0x44, 0x9e, 0x7b, 0x9a, 0xec, 0x34, 0xd1, 0xb1,
    0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11,
    0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b, 0xd8, 0xba,
    0xb9, 0x36, 0xb4, 0x7d, 0x92, 0xec, 0x35, 0x6c,
    0x0b, 0xab, 0x7d, 0xf5, 0x97, 0x6d, 0x27, 0xcd,
    0x44, 0x9f, 0x63, 0x30, 0x00, 0x99, 0xf3, 0x99
};

static int is_discord_voice_or_stun(const uint8_t *payload, UINT payload_len) {
    if (payload == NULL) return 0;
    /* 1. Discord IP Discovery request: 74B (modern: type=0x0001, len=0x0046) or 70B (legacy) */
    if (payload_len == 74 &&
        payload[0] == 0x00 && payload[1] == 0x01 &&
        payload[2] == 0x00 && payload[3] == 0x46) {
        return 1;
    }
    if (payload_len == 70 &&
        payload[0] == 0x00 && payload[1] == 0x01) {
        return 1;
    }
    /* 2. RFC 5389 STUN (Binding Request 0x0001, Indication 0x0011, Allocate 0x0003, etc.) */
    if (payload_len >= 20 &&
        (payload[0] & 0xC0u) == 0x00u &&
        payload[4] == 0x21 && payload[5] == 0x12 &&
        payload[6] == 0xA4 && payload[7] == 0x42) {
        return 1;
    }
    /* 3. RFC 6347 DTLS 1.0/1.2 ClientHello (epoch 0, HandshakeType=1) — Discord Go Live / WebRTC stream */
    if (payload_len >= 14 &&
        payload[0] == 0x16 &&
        payload[1] == 0xFE && (payload[2] == 0xFD || payload[2] == 0xFF) &&
        payload[3] == 0x00 && payload[4] == 0x00 &&
        payload[13] == 0x01) {
        return 1;
    }
    return 0;
}

static int build_fake_udp_packet(const uint8_t *orig_packet, UINT header_len,
                                 uint8_t fake_ttl, uint8_t *out_buf,
                                 UINT *out_total_len, WINDIVERT_ADDRESS *addr) {
    const UINT fake_payload_len = (UINT)sizeof(g_fake_udp_quic_payload);
    if (orig_packet == NULL || out_buf == NULL || out_total_len == NULL ||
        header_len < 28 || header_len > MAX_PACKET ||
        fake_payload_len > MAX_PACKET - header_len) {
        return 0;
    }

    UINT total_len = header_len + fake_payload_len;

    memcpy(out_buf, orig_packet, header_len);
    memcpy(out_buf + header_len, g_fake_udp_quic_payload, fake_payload_len);

    patch_ip_length_pre_parse(out_buf, total_len, 1);

    PWINDIVERT_IPHDR fip = NULL;
    PWINDIVERT_IPV6HDR fip6 = NULL;
    PWINDIVERT_UDPHDR fudp = NULL;
    WinDivertHelperParsePacket(out_buf, total_len, &fip, &fip6, NULL, NULL, NULL,
                               NULL, &fudp, NULL, NULL, NULL, NULL);

    if (fip != NULL) {
        fip->Length = htons((uint16_t)total_len);
        if (fake_ttl > 0) fip->TTL = fake_ttl;
    } else if (fip6 != NULL) {
        fip6->Length = htons((uint16_t)(total_len - 40));
        if (fake_ttl > 0) fip6->HopLimit = fake_ttl;
    }
    if (fudp != NULL) {
        fudp->Length = htons((uint16_t)(8 + fake_payload_len));
    }

    WinDivertHelperCalcChecksums(out_buf, total_len, addr, 0);
    *out_total_len = total_len;
    return 1;
}

static void send_fake_udp_voice(HANDLE divert, const WINDIVERT_ADDRESS *addr,
                                const uint8_t *packet, UINT header_len,
                                uint8_t fake_ttl, uint8_t repeats) {
    if (addr == NULL || repeats == 0) return;

    UINT total_len = 0;
    WINDIVERT_ADDRESS fake_addr = *addr;
    if (!build_fake_udp_packet(packet, header_len, fake_ttl,
                               g_work_buf1, &total_len, &fake_addr)) {
        return;
    }

    UINT sent = 0;
    for (uint8_t r = 0; r < repeats; r++) {
        if (!WinDivertSend(divert, g_work_buf1, total_len, &sent, &fake_addr)) {
            LOG_W("WinDivertSend (UDP voice fake) failed, error=%lu", (unsigned long)GetLastError());
        }
    }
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

    char hostname[256];
    UINT copy_len = (*out_sni_len < sizeof(hostname) - 1) ? *out_sni_len : sizeof(hostname) - 1;
    memcpy(hostname, buf + *out_sni_off, copy_len);
    hostname[copy_len] = '\0';
    return c_hostlist_contains(hostname);
}

static int tg_voice_flow_should_fake(uint32_t dst_ip, uint16_t dst_port) {
    typedef struct {
        uint32_t ip;
        uint16_t port;
        uint16_t count;
        DWORD    tick;
    } tg_udp_slot_t;
    static tg_udp_slot_t slots[32];
    static int cursor = 0;

    DWORD now = GetTickCount();
    for (int i = 0; i < 32; i++) {
        if (slots[i].ip == dst_ip && slots[i].port == dst_port) {
            if (now - slots[i].tick > 10000u) {
                slots[i].tick = now;
                slots[i].count = 1;
                return 1;
            }
            if (slots[i].count < 4u) {
                slots[i].count++;
                return 1;
            }
            return 0;
        }
    }
    slots[cursor].ip = dst_ip;
    slots[cursor].port = dst_port;
    slots[cursor].count = 1;
    slots[cursor].tick = now;
    cursor = (cursor + 1) % 32;
    return 1;
}

static int is_wireguard_handshake(const uint8_t *pl, UINT len) {
    if (pl == NULL) return 0;
    /* WireGuard Handshake Initiation (type=1, 148B) or Response (type=2, 92B) */
    if (len == 148u && pl[0] == 1u && pl[1] == 0u && pl[2] == 0u && pl[3] == 0u) return 1;
    if (len == 92u  && pl[0] == 2u && pl[1] == 0u && pl[2] == 0u && pl[3] == 0u) return 1;
    return 0;
}

static void send_udp_padded(HANDLE divert, WINDIVERT_ADDRESS *addr,
                            const uint8_t *packet, UINT packet_len,
                            uint8_t pad_inc) {
    /* Защита от выхода за 1480B MTU (IPv4 DF=1 / IPv6) и переполнения 16-битной UDP Length */
    if (pad_inc == 0 || packet_len + pad_inc > 1480u || packet_len + pad_inc > MAX_PACKET) {
        if (!WinDivertSend(divert, packet, packet_len, NULL, addr)) {
            LOG_W("WinDivertSend (UDP passthrough) failed, error=%lu", (unsigned long)GetLastError());
        }
        return;
    }

    UINT total_len = packet_len + pad_inc;
    memcpy(g_work_buf2, packet, packet_len);
    for (UINT i = 0; i < pad_inc; i++) {
        g_work_buf2[packet_len + i] = (uint8_t)(fast_rand_u32() & 0xFFu);
    }

    patch_ip_length_pre_parse(g_work_buf2, total_len, 0);

    PWINDIVERT_IPHDR ip = NULL;
    PWINDIVERT_IPV6HDR ip6 = NULL;
    PWINDIVERT_UDPHDR udp = NULL;
    WinDivertHelperParsePacket(g_work_buf2, total_len, &ip, &ip6, NULL, NULL, NULL,
                               NULL, &udp, NULL, NULL, NULL, NULL);

    if (ip != NULL) ip->Length = htons((uint16_t)total_len);
    else if (ip6 != NULL) ip6->Length = htons((uint16_t)(total_len - 40));
    if (udp != NULL) {
        uint16_t old_ulen = ntohs(udp->Length);
        if (old_ulen <= (uint16_t)(65535u - pad_inc)) {
            udp->Length = htons((uint16_t)(old_ulen + pad_inc));
        }
    }

    WinDivertHelperCalcChecksums(g_work_buf2, total_len, addr, 0);
    if (!WinDivertSend(divert, g_work_buf2, total_len, NULL, addr)) {
        LOG_W("WinDivertSend (UDP padded) failed, error=%lu", (unsigned long)GetLastError());
    }
}

/* =========================================================================
 * Самообучающийся авто-обход по кругу (zapret2 circular / zapret-auto.lua)
 * ========================================================================= */
#define CIRCULAR_MAX_DOMAINS 128
#define CIRCULAR_MAX_FLOWS   64
#define CIRCULAR_STRAT_COUNT 6

typedef struct {
    char  domain[128];
    int   strat_idx;
    int   fail_count;
    DWORD last_fail_tick;
    uint8_t active;
} circular_domain_t;

typedef struct {
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t last_seq;
    DWORD    tick;
    char     domain[128];
    uint8_t  active;
} circular_flow_t;

static circular_domain_t g_circ_domains[CIRCULAR_MAX_DOMAINS];
static int g_circ_domain_cursor = 0;
static circular_flow_t g_circ_flows[CIRCULAR_MAX_FLOWS];
static int g_circ_flow_cursor = 0;
static SRWLOCK g_circ_lock = SRWLOCK_INIT;

static const char *circular_strategy_name(int idx) {
    switch (idx % CIRCULAR_STRAT_COUNT) {
        case 0: return "hostfakesplit(ya.ru)";
        case 1: return "fake+multidisorder(dupsid)";
        case 2: return "fakeddisorder+seqovl(badts)";
        case 3: return "fake+split(ttl=6,badsum,datanoack)";
        case 4: return "fakedsplit(badseq,badsum)";
        default: return "fake+multisplit(badseq,badts)";
    }
}

static strategy_t circular_build_strategy(int idx, const strategy_t *base) {
    strategy_t s = *base;
    s.auto_circular = 1;
    switch (idx % CIRCULAR_STRAT_COUNT) {
        case 0:
            s.method = DESYNC_HOSTFAKESPLIT;
            s.fooling = FOOL_BADSEQ;
            s.autottl_delta = 2; s.fake_ttl = 8; s.repeats = 2; s.seqovl = 0;
            s.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_DUPSID | TLS_MOD_RNDSNI);
            _snprintf_s(s.fake_host, sizeof(s.fake_host), _TRUNCATE, "ya.ru");
            break;
        case 1:
            s.method = DESYNC_FAKE_MULTIDISORDER;
            s.fooling = FOOL_BADSEQ;
            s.autottl_delta = 2; s.fake_ttl = 8; s.repeats = 3; s.fragment_count = 16; s.seqovl = 0;
            s.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_DUPSID);
            break;
        case 2:
            s.method = DESYNC_FAKEDDISORDER;
            s.fooling = (fooling_flags_t)(FOOL_BADSEQ | FOOL_BADTS);
            s.autottl_delta = 2; s.fake_ttl = 8; s.repeats = 2; s.seqovl = 16;
            s.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_DUPSID | TLS_MOD_RNDSNI);
            s.fake_host[0] = '\0';
            break;
        case 3:
            s.method = DESYNC_FAKE_SPLIT;
            s.fooling = (fooling_flags_t)(FOOL_BADSUM | FOOL_DATANOACK);
            s.autottl_delta = 0; s.fake_ttl = 6; s.repeats = 4; s.seqovl = 0;
            s.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_DUPSID);
            break;
        case 4:
            s.method = DESYNC_FAKEDSPLIT;
            s.fooling = (fooling_flags_t)(FOOL_BADSEQ | FOOL_BADSUM);
            s.autottl_delta = 2; s.fake_ttl = 8; s.repeats = 2; s.seqovl = 0;
            s.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_DUPSID | TLS_MOD_RNDSNI);
            s.fake_host[0] = '\0';
            break;
        default:
            s.method = DESYNC_FAKE_MULTISPLIT;
            s.fooling = (fooling_flags_t)(FOOL_BADSEQ | FOOL_BADTS);
            s.autottl_delta = 2; s.fake_ttl = 8; s.repeats = 3; s.fragment_count = 16; s.seqovl = 0;
            s.tls_mod = TLS_MOD_RND;
            break;
    }
    return s;
}

static void circular_mark_failure_locked(const char *domain, const char *reason,
                                         int *out_rotated, int *out_new_idx) {
    *out_rotated = 0;
    *out_new_idx = 0;
    if (!domain || !domain[0]) return;
    DWORD now = GetTickCount();
    int found = -1;
    for (int i = 0; i < CIRCULAR_MAX_DOMAINS; i++) {
        if (g_circ_domains[i].active && _stricmp(g_circ_domains[i].domain, domain) == 0) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        found = g_circ_domain_cursor;
        g_circ_domain_cursor = (g_circ_domain_cursor + 1) % CIRCULAR_MAX_DOMAINS;
        memset(&g_circ_domains[found], 0, sizeof(g_circ_domains[found]));
        _snprintf_s(g_circ_domains[found].domain, sizeof(g_circ_domains[found].domain), _TRUNCATE, "%s", domain);
        g_circ_domains[found].active = 1;
    }
    circular_domain_t *d = &g_circ_domains[found];
    if (now - d->last_fail_tick > 15000u) {
        d->fail_count = 0;
    }
    d->last_fail_tick = now;
    d->fail_count++;
    if (d->fail_count >= 2) {
        d->fail_count = 0;
        d->strat_idx = (d->strat_idx + 1) % CIRCULAR_STRAT_COUNT;
        *out_rotated = 1;
        *out_new_idx = d->strat_idx;
    }
    (void)reason;
}

static int circular_on_outbound_ch(const char *domain, uint32_t dst_ip,
                                   uint16_t src_port, uint16_t dst_port, uint32_t seq) {
    int rotated = 0, new_idx = 0, cur_idx = 0;
    DWORD now = GetTickCount();

    AcquireSRWLockExclusive(&g_circ_lock);
    /* Проверяем ретрансмит ClientHello по тому же потоку и SeqNum */
    int flow_idx = -1;
    for (int i = 0; i < CIRCULAR_MAX_FLOWS; i++) {
        if (g_circ_flows[i].active &&
            g_circ_flows[i].dst_ip == dst_ip &&
            g_circ_flows[i].src_port == src_port &&
            g_circ_flows[i].dst_port == dst_port) {
            flow_idx = i;
            if (g_circ_flows[i].last_seq == seq && (now - g_circ_flows[i].tick) < 12000u) {
                circular_mark_failure_locked(domain, "retransmit", &rotated, &new_idx);
            }
            break;
        }
    }
    if (flow_idx < 0) {
        flow_idx = g_circ_flow_cursor;
        g_circ_flow_cursor = (g_circ_flow_cursor + 1) % CIRCULAR_MAX_FLOWS;
    }
    g_circ_flows[flow_idx].dst_ip = dst_ip;
    g_circ_flows[flow_idx].src_port = src_port;
    g_circ_flows[flow_idx].dst_port = dst_port;
    g_circ_flows[flow_idx].last_seq = seq;
    g_circ_flows[flow_idx].tick = now;
    g_circ_flows[flow_idx].active = 1;
    _snprintf_s(g_circ_flows[flow_idx].domain, sizeof(g_circ_flows[flow_idx].domain), _TRUNCATE, "%s", domain);

    for (int i = 0; i < CIRCULAR_MAX_DOMAINS; i++) {
        if (g_circ_domains[i].active && _stricmp(g_circ_domains[i].domain, domain) == 0) {
            cur_idx = g_circ_domains[i].strat_idx;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_circ_lock);

    if (rotated) {
        LOG_W("AutoCircular: \"%s\" (retransmit) -> switched to #%d [%s]",
              domain, new_idx + 1, circular_strategy_name(new_idx));
    }
    return cur_idx;
}

static void circular_on_inbound_rst(uint32_t src_ip, uint16_t src_port, uint16_t dst_port) {
    char dom[128] = {0};
    int rotated = 0, new_idx = 0;
    DWORD now = GetTickCount();

    AcquireSRWLockExclusive(&g_circ_lock);
    for (int i = 0; i < CIRCULAR_MAX_FLOWS; i++) {
        if (g_circ_flows[i].active &&
            g_circ_flows[i].dst_ip == src_ip &&
            g_circ_flows[i].dst_port == src_port &&
            g_circ_flows[i].src_port == dst_port &&
            (now - g_circ_flows[i].tick) < 6000u) {
            _snprintf_s(dom, sizeof(dom), _TRUNCATE, "%s", g_circ_flows[i].domain);
            g_circ_flows[i].active = 0;
            circular_mark_failure_locked(dom, "RST", &rotated, &new_idx);
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_circ_lock);

    if (rotated && dom[0] != '\0') {
        LOG_W("AutoCircular: \"%s\" (TCP RST) -> switched to #%d [%s]",
              dom, new_idx + 1, circular_strategy_name(new_idx));
    }
}

void engine_circular_reset(void) {
    AcquireSRWLockExclusive(&g_circ_lock);
    memset(g_circ_domains, 0, sizeof(g_circ_domains));
    memset(g_circ_flows, 0, sizeof(g_circ_flows));
    g_circ_domain_cursor = 0;
    g_circ_flow_cursor = 0;
    ReleaseSRWLockExclusive(&g_circ_lock);
}

int engine_circular_learned_count(void) {
    int count = 0;
    AcquireSRWLockShared(&g_circ_lock);
    for (int i = 0; i < CIRCULAR_MAX_DOMAINS; i++) {
        if (g_circ_domains[i].active) count++;
    }
    ReleaseSRWLockShared(&g_circ_lock);
    return count;
}

int engine_lua_load_file(const char *path, char *err_buf, size_t err_buf_len) {
    return lua_engine_load_file(path, err_buf, err_buf_len);
}

int engine_lua_load_string(const char *code, const char *name, char *err_buf, size_t err_buf_len) {
    return lua_engine_load_string(code, name, err_buf, err_buf_len);
}

void engine_lua_unload(void) {
    lua_engine_unload();
}

int engine_lua_is_active(void) {
    return lua_engine_is_active();
}

void engine_lua_set_suspended(int suspended) {
    lua_engine_set_suspended(suspended);
}

static DWORD WINAPI engine_thread_proc(LPVOID param) {
    engine_start_ctx_t *start_ctx = (engine_start_ctx_t *)param;

    ensure_fast_defaults_synced();

    UINT packet_len;
    WINDIVERT_ADDRESS addr;

    const int need_syn     = (g_strategy.method == DESYNC_SYNDATA || g_strategy.syndata_on_syn);
    const int need_autottl = (g_strategy.autottl_delta > 0 || g_strategy.auto_circular);
    const int need_rst     = (g_strategy.auto_circular != 0);
    const int need_wg      = (g_strategy.wgobfs != 0 || lua_engine_is_active());

    /* Динамически собираем точный WinDivert-фильтр (TCP:443 + UDP QUIC/Discord/Telegram/STUN + опционально WG & inbound RST) */
    char filter[1024];
    const char *tcp_out = need_syn
        ? "(tcp.DstPort == 443 and (tcp.Syn or tcp.PayloadLength > 5))"
        : "(tcp.DstPort == 443 and tcp.PayloadLength > 5)";
    const char *udp_out = need_wg
        ? "(udp.DstPort == 443 or udp.PayloadLength == 148 or udp.PayloadLength == 92 or "
          "(((udp.DstPort >= 50000 and udp.DstPort <= 65535) or "
          "(udp.DstPort >= 19294 and udp.DstPort <= 19344) or "
          "(udp.DstPort >= 596 and udp.DstPort <= 599) or udp.DstPort == 1400 or udp.DstPort == 3478) and "
          "udp.PayloadLength >= 14 and udp.PayloadLength <= 600))"
        : "(udp.DstPort == 443 or (((udp.DstPort >= 50000 and udp.DstPort <= 65535) or "
          "(udp.DstPort >= 19294 and udp.DstPort <= 19344) or "
          "(udp.DstPort >= 596 and udp.DstPort <= 599) or udp.DstPort == 1400 or udp.DstPort == 3478) and "
          "udp.PayloadLength >= 14 and udp.PayloadLength <= 600))";

    if (need_autottl && need_rst) {
        _snprintf_s(filter, sizeof(filter), _TRUNCATE,
                    "(outbound and (%s or %s)) or (inbound and tcp.SrcPort == 443 and ((tcp.Syn and tcp.Ack) or tcp.Rst))",
                    tcp_out, udp_out);
    } else if (need_autottl) {
        _snprintf_s(filter, sizeof(filter), _TRUNCATE,
                    "(outbound and (%s or %s)) or (inbound and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack)",
                    tcp_out, udp_out);
    } else {
        _snprintf_s(filter, sizeof(filter), _TRUNCATE,
                    "outbound and (%s or %s)", tcp_out, udp_out);
    }

    HANDLE divert = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 0, 0);

    if (divert == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        LOG_E("WinDivertOpen failed, error=%lu (запусти от администратора)", (unsigned long)err);
        InterlockedExchange(&g_running, 0);
        if (start_ctx != NULL) {
            InterlockedExchange(&start_ctx->result,
                                (LONG)((err == ERROR_ACCESS_DENIED) ? ENGINE_ERR_NOT_ADMIN : ENGINE_ERR_WINDIVERT_OPEN));
            if (start_ctx->event != NULL) SetEvent(start_ctx->event);
            start_ctx_release(start_ctx);
        }
        return 0;
    }

    AcquireSRWLockExclusive(&g_divert_lock);
    g_divert = divert;
    ReleaseSRWLockExclusive(&g_divert_lock);

    if (start_ctx != NULL) {
        InterlockedExchange(&start_ctx->result, (LONG)ENGINE_OK);
        if (start_ctx->event != NULL) SetEvent(start_ctx->event);
        start_ctx_release(start_ctx);
        start_ctx = NULL;
    }

    /* Если engine_stop() успел прийти во время долгого WinDivertOpen — выходим сразу */
    if (InterlockedCompareExchange(&g_running, 0, 0) == 0) {
        AcquireSRWLockExclusive(&g_divert_lock);
        if (g_divert == divert) {
            g_divert = NULL;
        }
        ReleaseSRWLockExclusive(&g_divert_lock);
        WinDivertClose(divert);
        return 0;
    }

    LOG_S("WinDivert engine started (method=%d, ttl=%u, autottl=%u, fooling=0x%x, tls_mod=0x%x, seqovl=%u, wssize=%u, udplen=%u, wgobfs=%u, circular=%u, lua=%s, rust=%s)",
          (int)g_strategy.method, (unsigned)g_strategy.fake_ttl,
          (unsigned)g_strategy.autottl_delta, (unsigned)g_strategy.fooling,
          (unsigned)g_strategy.tls_mod, (unsigned)g_strategy.seqovl,
          (unsigned)g_strategy.wssize, (unsigned)g_strategy.udplen_inc,
          (unsigned)g_strategy.wgobfs, (unsigned)g_strategy.auto_circular,
          lua_engine_is_active() ? "on" : "off",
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

        /* VPN/TUN passthrough проверяем ДО обработки inbound SYN-ACK, чтобы VPN не загрязнял g_hop_cache */
        if (is_vpn_if_index(addr.Network.IfIdx) ||
            (ip_hdr != NULL && (is_vpn_tun_src_ip(ip_hdr->SrcAddr) || is_vpn_tun_src_ip(ip_hdr->DstAddr)))) {
            if (!g_vpn_passthrough_logged) {
                LOG_W("Detected VPN/TUN traffic (IfIdx=%lu) - passing through untouched",
                      (unsigned long)addr.Network.IfIdx);
                g_vpn_passthrough_logged = 1;
            }
            if (!WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr)) {
                LOG_W("WinDivertSend (VPN passthrough) failed, error=%lu", (unsigned long)GetLastError());
            }
            continue;
        }

        if (!addr.Outbound) {
            if (ip_hdr != NULL && tcp_hdr != NULL) {
                if (tcp_hdr->Syn && tcp_hdr->Ack) {
                    hop_cache_record(ip_hdr->SrcAddr, ip_hdr->TTL);
                } else if (tcp_hdr->Rst && g_strategy.auto_circular) {
                    circular_on_inbound_rst(ip_hdr->SrcAddr, tcp_hdr->SrcPort, tcp_hdr->DstPort);
                }
            }
            if (!WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr)) {
                LOG_W("WinDivertSend (inbound passthrough) failed, error=%lu",
                      (unsigned long)GetLastError());
            }
            continue;
        }

        InterlockedIncrement64(&g_stat_packets_processed);
        InterlockedAdd64(&g_stat_bytes_processed, (LONG64)packet_len);

        if (udp_hdr != NULL) {
            uint16_t udp_dst_port = ntohs(udp_hdr->DstPort);
            uint16_t udp_src_port = ntohs(udp_hdr->SrcPort);
            const int is_quic_pkt = (udp_dst_port == 443 && payload != NULL &&
                                     is_quic_long_header((const uint8_t*)payload, payload_len));
            const int is_wg_pkt   = (payload != NULL && is_wireguard_handshake((const uint8_t*)payload, payload_len));

            /* Lua 5.4 UDP hook (если активен пользовательский скрипт с on_udp_packet) */
            if (lua_engine_is_active() && payload != NULL) {
                char dst_ip_str[64] = {0};
                if (ip_hdr != NULL) InetNtopA(AF_INET, &ip_hdr->DstAddr, dst_ip_str, sizeof(dst_ip_str));
                else if (ip6_hdr != NULL) InetNtopA(AF_INET6, ip6_hdr->DstAddr, dst_ip_str, sizeof(dst_ip_str));

                uint8_t l_reps = 0, l_ttl = 0, l_pad = 0;
                lua_action_t l_act = lua_engine_on_udp(dst_ip_str, udp_src_port, udp_dst_port,
                                                       payload_len, ip6_hdr != NULL ? 1 : 0,
                                                       is_quic_pkt, is_wg_pkt,
                                                       &l_reps, &l_ttl, &l_pad);
                if (l_act == LUA_ACT_DROP) {
                    if (is_quic_pkt) InterlockedIncrement64(&g_stat_quic_packets_blocked);
                    continue;
                } else if (l_act == LUA_ACT_PASS) {
                    WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr);
                    continue;
                } else if (l_act == LUA_ACT_UDP_FAKE) {
                    UINT header_len = (UINT)((const uint8_t*)payload - g_rx_packet);
                    if (l_reps > 0) {
                        send_fake_udp_voice(divert, &addr, g_rx_packet, header_len, l_ttl, l_reps);
                    }
                    send_udp_padded(divert, &addr, g_rx_packet, packet_len, l_pad);
                    InterlockedIncrement64(&g_stat_packets_modified);
                    continue;
                }
            }

            /* WireGuard handshake obfuscation (wgobfs) */
            if (g_strategy.wgobfs && is_wg_pkt) {
                UINT header_len = (UINT)((const uint8_t*)payload - g_rx_packet);
                uint8_t wg_ttl = resolve_effective_fake_ttl(&g_strategy, ip_hdr);
                send_fake_udp_voice(divert, &addr, g_rx_packet, header_len, wg_ttl, 4);
                if (!WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr)) {
                    LOG_W("WinDivertSend (wgobfs real) failed, error=%lu", (unsigned long)GetLastError());
                }
                InterlockedIncrement64(&g_stat_packets_modified);
                if (hotpath_log_allow()) {
                    LOG_I("WireGuard handshake UDP:%u (%uB) -> 4x wgobfs decoy (ttl=%u)",
                          (unsigned)udp_dst_port, (unsigned)payload_len, (unsigned)wg_ttl);
                }
                continue;
            }

            if (udp_dst_port == 443) {
                if (is_quic_pkt) {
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
            } else if (g_strategy.method != DESYNC_NONE && payload != NULL) {
                const int is_tg_voice_port = ((udp_dst_port >= 596 && udp_dst_port <= 599) ||
                                              udp_dst_port == 1400 || udp_dst_port == 3478);
                const int is_voip_sig = is_discord_voice_or_stun((const uint8_t*)payload, payload_len);
                const uint32_t udp_dst_ip = (ip_hdr != NULL) ? ip_hdr->DstAddr : 0u;
                const int is_tg_reflector_init = (is_tg_voice_port && !is_voip_sig && payload_len >= 16 &&
                                                  tg_voice_flow_should_fake(udp_dst_ip, udp_dst_port));
                if (is_voip_sig || is_tg_reflector_init) {
                    UINT header_len = (UINT)((const uint8_t*)payload - g_rx_packet);
                    uint8_t fake_reps = is_tg_reflector_init ? 4u : 6u;
                    uint8_t udp_fake_ttl = is_tg_voice_port ? resolve_effective_fake_ttl(&g_strategy, ip_hdr) : 0u;
                    send_fake_udp_voice(divert, &addr, g_rx_packet, header_len, udp_fake_ttl, fake_reps);
                    if (g_strategy.udplen_inc > 0 && !is_tg_voice_port) {
                        send_udp_padded(divert, &addr, g_rx_packet, packet_len, g_strategy.udplen_inc);
                    } else if (!WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr)) {
                        LOG_W("WinDivertSend (VoIP/Stream real) failed, error=%lu", (unsigned long)GetLastError());
                    }
                    InterlockedIncrement64(&g_stat_packets_modified);
                    {
                        static DWORD s_last_udp_log = 0;
                        DWORD now = GetTickCount();
                        if (now - s_last_udp_log >= 1000u) {
                            s_last_udp_log = now;
                            const uint8_t *upl = (const uint8_t*)payload;
                            const char *kind = is_tg_reflector_init ? "Reflector-Init" :
                                               (upl[0] == 0x16) ? "DTLS-Stream" :
                                               (payload_len == 74 || payload_len == 70) ? "IP-Discovery" : "STUN";
                            const char *svc = is_tg_voice_port ? "Telegram Voice" : "Discord";
                            LOG_I("%s %s UDP:%u (%uB) -> %ux QUIC-fake%s",
                                  svc, kind, (unsigned)udp_dst_port, (unsigned)payload_len, (unsigned)fake_reps,
                                  (g_strategy.udplen_inc > 0 && !is_tg_voice_port) ? " +udplen" : "");
                        }
                    }
                    continue;
                }
            }

            /* Не портим padding-ом голосовые пакеты Telegram и чужие DNS/системные пакеты, пойманные по длине 148/92B */
            {
                const int is_tg_voice_p = ((udp_dst_port >= 596 && udp_dst_port <= 599) ||
                                           udp_dst_port == 1400 || udp_dst_port == 3478);
                const int is_discord_game_p = ((udp_dst_port >= 50000 && udp_dst_port <= 65535) ||
                                               (udp_dst_port >= 19294 && udp_dst_port <= 19344));
                if (g_strategy.udplen_inc > 0 && is_discord_game_p && !is_tg_voice_p && payload != NULL) {
                    send_udp_padded(divert, &addr, g_rx_packet, packet_len, g_strategy.udplen_inc);
                    InterlockedIncrement64(&g_stat_packets_modified);
                    continue;
                }
            }

            if (!WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr)) {
                LOG_W("WinDivertSend (UDP passthrough) failed, error=%lu", (unsigned long)GetLastError());
            }
            continue;
        }

        int handled = 0;

        /* SYNDATA всегда ограничиваем только ipset (ip_range_contains), даже при --all-domains,
         * чтобы фейковые SYN+data никогда не роняли обычный трафик на мобильных раздачах и CGNAT. */
        if ((g_strategy.method == DESYNC_SYNDATA || g_strategy.syndata_on_syn) &&
            tcp_hdr != NULL && tcp_hdr->Syn && !tcp_hdr->Ack && payload_len == 0 &&
            ip_hdr != NULL && ip_range_contains(ip_hdr->DstAddr)) {

            UINT header_len = (payload != NULL) ? (UINT)((const uint8_t*)payload - g_rx_packet) : packet_len;
            uint8_t reps = g_strategy.repeats > 0 ? g_strategy.repeats : 1;
            uint8_t eff_ttl = resolve_effective_fake_ttl(&g_strategy, ip_hdr);

            if (hotpath_log_allow()) {
                LOG_I("SYNDATA matched on SYN: sending %u fake SYN+data (ttl=%u)",
                      (unsigned)reps, (unsigned)eff_ttl);
            }

            send_fake_syndata(divert, &addr, g_rx_packet, header_len, tcp_hdr,
                              eff_ttl, g_strategy.fooling, reps);

            if (!WinDivertSend(divert, g_rx_packet, packet_len, NULL, &addr)) {
                LOG_W("WinDivertSend (syndata real SYN) failed, error=%lu", (unsigned long)GetLastError());
            }

            InterlockedIncrement64(&g_stat_packets_modified);
            continue;
        }

        if (tcp_hdr != NULL && payload != NULL && payload_len > 0 &&
            (g_strategy.method != DESYNC_NONE || lua_engine_is_active())) {
            const uint8_t *pl = (const uint8_t*)payload;
            uint8_t dst_addr_key[16];
            memset(dst_addr_key, 0, sizeof(dst_addr_key));
            uint8_t is_ipv6 = 0;
            uint32_t dst_ip = 0;
            if (ip_hdr != NULL) {
                dst_ip = ip_hdr->DstAddr;
                memcpy(dst_addr_key, &dst_ip, 4);
            } else if (ip6_hdr != NULL) {
                is_ipv6 = 1;
                memcpy(dst_addr_key, ip6_hdr->DstAddr, 16);
            }

            UINT sni_offset = 0, sni_len = 0;
            int is_ch = 0, has_sni = 0;
            int domain_matched = inspect_tls_payload_for_strategy(
                pl, payload_len, &sni_offset, &sni_len, &is_ch, &has_sni);

            if (is_ch) {
                if (has_sni) {
                    char hostname[256];
                    UINT copy_len = (sni_len < sizeof(hostname) - 1) ? sni_len : sizeof(hostname) - 1;
                    memcpy(hostname, pl + sni_offset, copy_len);
                    hostname[copy_len] = '\0';

                    int lua_handled = 0;
                    if (lua_engine_is_active()) {
                        char dst_ip_str[64] = {0};
                        if (ip_hdr != NULL) InetNtopA(AF_INET, &ip_hdr->DstAddr, dst_ip_str, sizeof(dst_ip_str));
                        else if (ip6_hdr != NULL) InetNtopA(AF_INET6, ip6_hdr->DstAddr, dst_ip_str, sizeof(dst_ip_str));

                        strategy_t lua_strat = g_strategy;
                        lua_action_t act = lua_engine_on_tls(hostname, dst_ip_str,
                                                             ntohs(tcp_hdr->SrcPort), ntohs(tcp_hdr->DstPort),
                                                             payload_len, is_ipv6 ? 1 : 0,
                                                             &g_strategy, &lua_strat);
                        if (act == LUA_ACT_PASS) {
                            lua_handled = 1;
                            handled = 0; /* fall through to send untouched */
                        } else if (act == LUA_ACT_DROP) {
                            lua_handled = 1;
                            handled = 1; /* drop packet */
                        } else if (act == LUA_ACT_STRATEGY) {
                            lua_handled = 1;
                            handled = apply_strategy_to_segment(
                                divert, &addr, g_rx_packet, packet_len, ip_hdr, tcp_hdr,
                                pl, payload_len, sni_offset, sni_len, 1, hostname, &lua_strat);
                        }
                    }

                    if (!lua_handled && domain_matched) {
                        strategy_t active_strat = g_strategy;
                        if (g_strategy.auto_circular && !is_ipv6) {
                            int cidx = circular_on_outbound_ch(hostname, dst_ip,
                                                               tcp_hdr->SrcPort, tcp_hdr->DstPort,
                                                               ntohl(tcp_hdr->SeqNum));
                            active_strat = circular_build_strategy(cidx, &g_strategy);
                        }
                        handled = apply_strategy_to_segment(
                            divert, &addr, g_rx_packet, packet_len, ip_hdr, tcp_hdr,
                            pl, payload_len, sni_offset, sni_len, 1, hostname, &active_strat);
                    }
                } else if (ip_hdr != NULL || ip6_hdr != NULL) {
                    UINT tls_rec_len = 5u + (UINT)((pl[3] << 8) | pl[4]);
                    if (tls_rec_len > payload_len) {
                        tls_frag_slot_t *slot = tls_slot_alloc(tcp_hdr->SrcPort, tcp_hdr->DstPort, dst_addr_key, is_ipv6);
                        UINT to_copy = payload_len < TLS_FRAG_BUF_SIZE ? payload_len : TLS_FRAG_BUF_SIZE;
                        memcpy(slot->buf, pl, to_copy);
                        slot->collected = to_copy;
                        slot->total_expected = tls_rec_len;
                        slot->next_seq = ntohl(tcp_hdr->SeqNum) + payload_len;
                        slot->ip_matched = (g_strategy.all_domains || (!is_ipv6 && ip_range_contains(dst_ip))) ? 1 : 0;

                        if (slot->ip_matched) {
                            handled = apply_strategy_to_segment(
                                divert, &addr, g_rx_packet, packet_len, ip_hdr, tcp_hdr,
                                pl, payload_len, 0, 0, 1, "split-CH-part1", &g_strategy);
                        }
                    }
                }
            } else if (ip_hdr != NULL || ip6_hdr != NULL) {
                tls_frag_slot_t *slot = tls_slot_find(tcp_hdr->SrcPort, tcp_hdr->DstPort, dst_addr_key, is_ipv6);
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
                            char hostname[256];
                            UINT copy_len = (seg2_sni_len < sizeof(hostname) - 1) ? seg2_sni_len : sizeof(hostname) - 1;
                            memcpy(hostname, slot->buf + seg2_sni_off, copy_len);
                            hostname[copy_len] = '\0';

                            UINT local_sni_off = 0;
                            UINT local_sni_len = 0;
                            if (seg2_sni_off >= prev_len) {
                                local_sni_off = seg2_sni_off - prev_len;
                                if (local_sni_off + seg2_sni_len <= payload_len) {
                                    local_sni_len = seg2_sni_len;
                                }
                            } else if (seg2_sni_off + seg2_sni_len > prev_len) {
                                /* SNI пересёк границу 1-го и 2-го сегментов: режем хвост SNI во 2-м сегменте */
                                UINT tail = (seg2_sni_off + seg2_sni_len) - prev_len;
                                local_sni_off = 0;
                                local_sni_len = (tail <= payload_len) ? tail : payload_len;
                            }
                            // На 2-м сегменте (PQ ClientHello) тоже поддерживаем Lua и Circular, но без повторного ClientHello-фейка.
                            int seg2_lua_handled = 0;
                            if (lua_engine_is_active()) {
                                char dst_ip_str[64] = {0};
                                if (ip_hdr != NULL) InetNtopA(AF_INET, &ip_hdr->DstAddr, dst_ip_str, sizeof(dst_ip_str));
                                else if (ip6_hdr != NULL) InetNtopA(AF_INET6, ip6_hdr->DstAddr, dst_ip_str, sizeof(dst_ip_str));

                                strategy_t lua_strat = g_strategy;
                                lua_action_t act = lua_engine_on_tls(hostname, dst_ip_str,
                                                                     ntohs(tcp_hdr->SrcPort), ntohs(tcp_hdr->DstPort),
                                                                     payload_len, is_ipv6 ? 1 : 0,
                                                                     &g_strategy, &lua_strat);
                                if (act == LUA_ACT_PASS) {
                                    seg2_lua_handled = 1;
                                    handled = 0;
                                } else if (act == LUA_ACT_DROP) {
                                    seg2_lua_handled = 1;
                                    handled = 1;
                                } else if (act == LUA_ACT_STRATEGY) {
                                    seg2_lua_handled = 1;
                                    handled = apply_strategy_to_segment(
                                        divert, &addr, g_rx_packet, packet_len, ip_hdr, tcp_hdr,
                                        pl, payload_len, local_sni_off, local_sni_len, 0, hostname, &lua_strat);
                                }
                            }
                            if (!seg2_lua_handled) {
                                strategy_t seg2_strat = g_strategy;
                                if (g_strategy.auto_circular && !is_ipv6) {
                                    int cidx = circular_on_outbound_ch(hostname, dst_ip,
                                                                       tcp_hdr->SrcPort, tcp_hdr->DstPort,
                                                                       ntohl(tcp_hdr->SeqNum));
                                    seg2_strat = circular_build_strategy(cidx, &g_strategy);
                                }
                                handled = apply_strategy_to_segment(
                                    divert, &addr, g_rx_packet, packet_len, ip_hdr, tcp_hdr,
                                    pl, payload_len, local_sni_off, local_sni_len, 0, hostname, &seg2_strat);
                            }
                        }
                        slot->active = 0;
                    } else if (slot->collected >= slot->total_expected || slot->collected >= TLS_FRAG_BUF_SIZE) {
                        if (slot->ip_matched) {
                            handled = apply_strategy_to_segment(
                                divert, &addr, g_rx_packet, packet_len, ip_hdr, tcp_hdr,
                                pl, payload_len, 0, 0, 0, "split-CH-part2", &g_strategy);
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
    AcquireSRWLockExclusive(&g_lifecycle_lock);

    /* Если предыдущий поток не успел завершиться на прошлом engine_stop — проверяем без блокировки */
    if (g_thread != NULL) {
        if (WaitForSingleObject(g_thread, 0) == WAIT_OBJECT_0) {
            CloseHandle(g_thread);
            g_thread = NULL;
        } else {
            ReleaseSRWLockExclusive(&g_lifecycle_lock);
            LOG_W("engine_start rejected: previous engine thread is still exiting");
            return ENGINE_ERR_ALREADY_RUNNING;
        }
    }

    if (InterlockedCompareExchange(&g_running, 0, 0) != 0) {
        ReleaseSRWLockExclusive(&g_lifecycle_lock);
        return ENGINE_ERR_ALREADY_RUNNING;
    }

    ensure_fast_defaults_synced();

    g_strategy = (strategy != NULL) ? *strategy : strategy_preset_split();
    g_quic_warning_logged = 0;
    g_vpn_passthrough_logged = 0;
    refresh_vpn_if_indices();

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

    engine_start_ctx_t *start_ctx = (engine_start_ctx_t *)calloc(1, sizeof(engine_start_ctx_t));
    if (start_ctx == NULL) {
        ReleaseSRWLockExclusive(&g_lifecycle_lock);
        LOG_E("Failed to allocate engine start context");
        return ENGINE_ERR_UNKNOWN;
    }
    start_ctx->event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (start_ctx->event == NULL) {
        free(start_ctx);
        ReleaseSRWLockExclusive(&g_lifecycle_lock);
        LOG_E("Failed to create engine start event");
        return ENGINE_ERR_UNKNOWN;
    }
    start_ctx->result = (LONG)ENGINE_ERR_UNKNOWN;
    start_ctx->refs = 2; /* 1 для engine_start(), 1 для engine_thread_proc() */

    InterlockedExchange(&g_running, 1);

    g_thread = CreateThread(NULL, 0, engine_thread_proc, start_ctx, 0, NULL);
    if (!g_thread) {
        InterlockedExchange(&g_running, 0);
        start_ctx_release(start_ctx); /* снять ссылку потока */
        start_ctx_release(start_ctx); /* снять ссылку вызывающего */
        ReleaseSRWLockExclusive(&g_lifecycle_lock);
        LOG_E("Failed to create engine thread");
        return ENGINE_ERR_UNKNOWN;
    }

    DWORD wait_res = WaitForSingleObject(start_ctx->event, 5000);
    engine_result_t res = (wait_res == WAIT_OBJECT_0)
        ? (engine_result_t)InterlockedCompareExchange(&start_ctx->result, 0, 0)
        : ENGINE_ERR_WINDIVERT_OPEN;
    start_ctx_release(start_ctx);

    if (res != ENGINE_OK) {
        InterlockedExchange(&g_running, 0);
        AcquireSRWLockShared(&g_divert_lock);
        HANDLE divert = g_divert;
        if (divert != NULL && divert != INVALID_HANDLE_VALUE) {
            WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_BOTH);
        }
        ReleaseSRWLockShared(&g_divert_lock);

        if (WaitForSingleObject(g_thread, 3000) == WAIT_OBJECT_0) {
            CloseHandle(g_thread);
            g_thread = NULL;
        } else {
            LOG_E("Engine thread did not exit after startup failure/timeout; keeping thread handle to prevent double-start");
        }
        ReleaseSRWLockExclusive(&g_lifecycle_lock);
        return res;
    }

    ReleaseSRWLockExclusive(&g_lifecycle_lock);
    return ENGINE_OK;
}

void engine_stop(void) {
    AcquireSRWLockExclusive(&g_lifecycle_lock);

    if (InterlockedCompareExchange(&g_running, 0, 0) == 0 && g_thread == NULL) {
        ReleaseSRWLockExclusive(&g_lifecycle_lock);
        return;
    }

    InterlockedExchange(&g_running, 0);

    AcquireSRWLockShared(&g_divert_lock);
    HANDLE divert = g_divert;
    if (divert != NULL && divert != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_BOTH);
    }
    ReleaseSRWLockShared(&g_divert_lock);

    if (g_thread != NULL) {
        DWORD w = WaitForSingleObject(g_thread, 3000);
        if (w != WAIT_OBJECT_0) {
            /* Повторный shutdown на случай, если WinDivertOpen завершился уже после первого вызова */
            AcquireSRWLockShared(&g_divert_lock);
            HANDLE late_divert = g_divert;
            if (late_divert != NULL && late_divert != INVALID_HANDLE_VALUE) {
                WinDivertShutdown(late_divert, WINDIVERT_SHUTDOWN_BOTH);
            }
            ReleaseSRWLockShared(&g_divert_lock);
            w = WaitForSingleObject(g_thread, 2000);
        }
        if (w == WAIT_OBJECT_0) {
            CloseHandle(g_thread);
            g_thread = NULL;
        } else {
            LOG_E("Engine thread did not terminate within timeout; keeping handle to prevent concurrent restart");
        }
    }

    ReleaseSRWLockExclusive(&g_lifecycle_lock);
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

static int is_isp_block_location(const char *loc) {
    if (!loc || loc[0] == '\0') return 0;
    static const char *kBlockMarkers[] = {
        "warning.rt.ru", "block.", "blocked.", "fz139", "rkn.gov.ru",
        "eais.rkn", "nap.gov.ru", "zapret", "127.0.0.1", "0.0.0.0",
        "mts.ru/block", "beeline.ru/block", "megafon.ru/block", "domru.ru/block",
        "tele2.ru/block", "ttk.ru/block", "mgts.ru/block", "netbynet.ru/block"
    };
    for (size_t i = 0; i < sizeof(kBlockMarkers) / sizeof(kBlockMarkers[0]); ++i) {
        if (str_contains_ci_core(loc, kBlockMarkers[i])) return 1;
    }
    return 0;
}

static probe_status_t classify_wininet_err(DWORD err, int during_body) {
    if (during_body) return PROBE_ERR_STALL_16K;
    switch (err) {
        case ERROR_INTERNET_NAME_NOT_RESOLVED:
            return PROBE_ERR_DNS;
        case ERROR_INTERNET_TIMEOUT:
            return PROBE_ERR_TIMEOUT;
        case ERROR_INTERNET_CONNECTION_RESET:
        case ERROR_INTERNET_CONNECTION_ABORTED:
        case ERROR_HTTP_INVALID_SERVER_RESPONSE:
        case ERROR_INTERNET_CANNOT_CONNECT:
            return PROBE_ERR_RST;
        case ERROR_INTERNET_SECURITY_CHANNEL_ERROR:
        case ERROR_INTERNET_INVALID_CA:
        case ERROR_INTERNET_SEC_CERT_CN_INVALID:
        case ERROR_INTERNET_SEC_CERT_DATE_INVALID:
        case ERROR_INTERNET_SEC_CERT_REVOKED:
        case ERROR_INTERNET_SEC_CERT_ERRORS:
        case ERROR_INTERNET_SEC_INVALID_CERT:
            return PROBE_ERR_TLS;
        default:
            return PROBE_ERR_OTHER;
    }
}

static int is_dns_sinkhole_ip(const char *ip) {
    if (!ip || ip[0] == '\0') return 1;
    if (strcmp(ip, "0.0.0.0") == 0) return 1;
    if (strncmp(ip, "127.", 4) == 0) return 1;
    if (strncmp(ip, "10.", 3) == 0) return 1;
    if (strncmp(ip, "169.254.", 8) == 0) return 1;
    return 0;
}

int engine_test_host_https_ex(const char *host_or_path, int timeout_ms, host_probe_result_t *out_res) {
    host_probe_result_t res;
    memset(&res, 0, sizeof(res));
    res.status = PROBE_ERR_OTHER;

    if (host_or_path == NULL || host_or_path[0] == '\0') {
        if (out_res) *out_res = res;
        return 0;
    }

    /* Извлекаем чистый hostname (поддержка путей вида i.ytimg.com/vi/.../maxresdefault.jpg) */
    char hostname[256] = {0};
    const char *slash = strchr(host_or_path, '/');
    size_t hlen = slash ? (size_t)(slash - host_or_path) : strlen(host_or_path);
    if (hlen == 0 || hlen >= sizeof(hostname)) {
        if (out_res) *out_res = res;
        return 0;
    }
    memcpy(hostname, host_or_path, hlen);
    hostname[hlen] = '\0';

    DWORD startTick = GetTickCount();

    /* Быстрый пре-чек DNS: сразу ловим подмену DNS провайдером (0.0.0.0 / 127.x / 10.x) или NXDOMAIN */
    char resolved_ip[64] = {0};
    if (!engine_resolve_host_ipv4(hostname, resolved_ip, (int)sizeof(resolved_ip)) ||
        is_dns_sinkhole_ip(resolved_ip)) {
        res.ok = 0;
        res.status = PROBE_ERR_DNS;
        res.latency_ms = (int)(GetTickCount() - startTick);
        if (out_res) *out_res = res;
        LOG_I("AutoTest: %s -> FAILED (DNS=%s, %dms)", host_or_path,
              resolved_ip[0] ? resolved_ip : "unresolved", res.latency_ms);
        return 0;
    }

    char url[512];
    if (slash) {
        _snprintf_s(url, sizeof(url), _TRUNCATE, "https://%s", host_or_path);
    } else {
        _snprintf_s(url, sizeof(url), _TRUNCATE, "https://%s/", host_or_path);
    }

    HINTERNET hInternet = InternetOpenA(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
        INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    if (!hInternet) {
        res.latency_ms = (int)(GetTickCount() - startTick);
        if (out_res) *out_res = res;
        return 0;
    }

    InternetSetOptionA(hInternet, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout_ms, sizeof(timeout_ms));
    InternetSetOptionA(hInternet, INTERNET_OPTION_SEND_TIMEOUT, &timeout_ms, sizeof(timeout_ms));
    InternetSetOptionA(hInternet, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout_ms, sizeof(timeout_ms));

    /* Connection: close запрещает WinINet переиспользовать сокет от предыдущей стратегии (убирает ложные OK!).
     * Не игнорируем сертификат и авторедирект, чтобы заглушка провайдера не давала ложный OK. */
    const char *extraHeaders = "Connection: close\r\nCache-Control: no-cache\r\nAccept: */*\r\n";
    DWORD flags = INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD |
                  INTERNET_FLAG_PRAGMA_NOCACHE | INTERNET_FLAG_NO_COOKIES |
                  INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_UI |
                  INTERNET_FLAG_NO_AUTO_REDIRECT;

    HINTERNET hUrl = InternetOpenUrlA(hInternet, url, extraHeaders, (DWORD)strlen(extraHeaders), flags, 0);
    DWORD wininet_err = hUrl ? 0 : GetLastError();

    int success = 0;
    int isp_redirect = 0;
    int body_stall = 0;
    DWORD status_code = 0;
    DWORD total_read = 0;

    if (hUrl) {
        DWORD status_size = sizeof(status_code);
        if (HttpQueryInfoA(hUrl, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
                           &status_code, &status_size, NULL)) {
            if (status_code >= 300 && status_code < 400) {
                char loc[512] = {0};
                DWORD loc_len = sizeof(loc) - 1;
                if (HttpQueryInfoA(hUrl, HTTP_QUERY_LOCATION, loc, &loc_len, NULL)) {
                    if (is_isp_block_location(loc)) {
                        isp_redirect = 1;
                    }
                }
            }

            if (!isp_redirect && status_code >= 200 && status_code < 500) {
                /* Читаем до 48 КБ тела ответа: надёжно ловим ТСПУ-заглушку/троттлинг на 16 КБ и 32 КБ!
                 * Короткие ответы (например 404/204 от gateway.discord.gg) завершаются чистым EOF < 48 КБ и проходят честно. */
                char buf[4096];
                int read_ok = 1;
                while (total_read < 49152u) {
                    DWORD readBytes = 0;
                    if (!InternetReadFile(hUrl, buf, sizeof(buf), &readBytes)) {
                        read_ok = 0;
                        body_stall = 1;
                        wininet_err = GetLastError();
                        break;
                    }
                    if (readBytes == 0) break; /* чистый EOF */
                    total_read += readBytes;
                    if ((int)(GetTickCount() - startTick) > timeout_ms + 1500) {
                        read_ok = 0;
                        body_stall = 1;
                        break;
                    }
                }
                if (read_ok) {
                    success = 1;
                }
            }
        }
        InternetCloseHandle(hUrl);
    }

    InternetCloseHandle(hInternet);

    res.ok = success;
    res.latency_ms = (int)(GetTickCount() - startTick);
    res.http_code = (int)status_code;
    res.bytes_read = (uint32_t)total_read;
    if (success) {
        res.status = PROBE_OK;
    } else if (isp_redirect) {
        res.status = PROBE_ERR_REDIRECT;
    } else {
        res.status = classify_wininet_err(wininet_err, body_stall);
    }

    if (out_res) *out_res = res;

    if (success) {
        LOG_I("AutoTest: %s -> OK (HTTP %lu, %luB, %dms)", host_or_path,
              (unsigned long)status_code, (unsigned long)total_read, res.latency_ms);
    } else {
        LOG_I("AutoTest: %s -> FAILED (status=%d, HTTP %lu, %luB, err=%lu, %dms)", host_or_path,
              (int)res.status, (unsigned long)status_code, (unsigned long)total_read,
              (unsigned long)wininet_err, res.latency_ms);
    }

    return success;
}

int engine_test_host_https(const char *host, int timeout_ms, int *out_latency_ms) {
    host_probe_result_t res;
    int ok = engine_test_host_https_ex(host, timeout_ms, &res);
    if (out_latency_ms) *out_latency_ms = res.latency_ms;
    return ok;
}

int engine_http_get_text(const char *url, int timeout_ms, char **out_buf, size_t *out_len) {
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    if (!url || url[0] == '\0' || !out_buf) return 0;

    if (timeout_ms < 2000) timeout_ms = 2000;
    if (timeout_ms > 60000) timeout_ms = 60000;

    HINTERNET hInternet = InternetOpenA("BypassDPI-ListUpdater/2.3",
                                        INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    if (!hInternet) return 0;

    InternetSetOptionA(hInternet, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout_ms, sizeof(timeout_ms));
    InternetSetOptionA(hInternet, INTERNET_OPTION_SEND_TIMEOUT, &timeout_ms, sizeof(timeout_ms));
    InternetSetOptionA(hInternet, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout_ms, sizeof(timeout_ms));

    DWORD flags = INTERNET_FLAG_RELOAD | INTERNET_FLAG_PRAGMA_NOCACHE |
                  INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_UI;
    if (_strnicmp(url, "https://", 8) == 0) {
        flags |= INTERNET_FLAG_SECURE;
    }

    HINTERNET hUrl = InternetOpenUrlA(hInternet, url, "Accept: text/plain,*/*\r\n", 24, flags, 0);
    if (!hUrl) {
        InternetCloseHandle(hInternet);
        return 0;
    }

    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    if (!HttpQueryInfoA(hUrl, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
                        &status_code, &status_size, NULL) ||
        status_code < 200 || status_code >= 300) {
        InternetCloseHandle(hUrl);
        InternetCloseHandle(hInternet);
        return 0;
    }

    size_t cap = 65536;
    size_t len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        InternetCloseHandle(hUrl);
        InternetCloseHandle(hInternet);
        return 0;
    }

    const size_t kMaxBytes = 16u * 1024u * 1024u;
    int ok = 1;
    for (;;) {
        if (len + 16384 + 1 > cap) {
            size_t next_cap = cap * 2;
            if (next_cap > kMaxBytes + 1) next_cap = kMaxBytes + 1;
            if (len >= kMaxBytes) break;
            char *grown = (char *)realloc(buf, next_cap);
            if (!grown) {
                ok = 0;
                break;
            }
            buf = grown;
            cap = next_cap;
        }
        DWORD to_read = (DWORD)((cap - 1 - len > 16384) ? 16384 : (cap - 1 - len));
        if (to_read == 0) break;
        DWORD got = 0;
        if (!InternetReadFile(hUrl, buf + len, to_read, &got)) {
            ok = 0;
            break;
        }
        if (got == 0) break;
        len += (size_t)got;
    }

    InternetCloseHandle(hUrl);
    InternetCloseHandle(hInternet);

    if (!ok || len == 0) {
        free(buf);
        return 0;
    }
    buf[len] = '\0';
    *out_buf = buf;
    if (out_len) *out_len = len;
    return 1;
}

void engine_free_buf(char *buf) {
    free(buf);
}

_Static_assert(sizeof(tg_proxy_stats_t) == 64, "tg_proxy_stats_t ABI mismatch with Rust FaTgProxyStats");
_Static_assert(sizeof(tg_dc_probe_t) == 16, "tg_dc_probe_t ABI mismatch with Rust FaTgDcProbe");

int engine_tg_proxy_start(uint16_t port, int allow_lan, const char *user,
                          const char *pass, const char *custom_domain) {
    if (!fast_bridge_is_loaded() || g_fast_bridge.tg_proxy_start == NULL) {
        LOG_E("Telegram WS Proxy unavailable: bypassdpi_fast.dll is missing or outdated");
        return -4;
    }
    int rc = g_fast_bridge.tg_proxy_start(port, allow_lan ? 1 : 0, user, pass, custom_domain);
    if (rc == 0) {
        LOG_S("Telegram WS Proxy started on %s:%u (custom=%s)",
              allow_lan ? "0.0.0.0" : "127.0.0.1",
              (unsigned)port,
              (custom_domain != NULL && custom_domain[0] != '\0') ? custom_domain : "official-kws");
    } else if (rc == -2) {
        LOG_E("Telegram WS Proxy failed: port %u is already in use", (unsigned)port);
    } else if (rc != -1) {
        LOG_E("Telegram WS Proxy failed to start (code=%d)", rc);
    }
    return rc;
}

void engine_tg_proxy_stop(void) {
    if (fast_bridge_is_loaded() && g_fast_bridge.tg_proxy_stop != NULL) {
        int was_running = (g_fast_bridge.tg_proxy_is_running != NULL && g_fast_bridge.tg_proxy_is_running() != 0);
        g_fast_bridge.tg_proxy_stop();
        if (was_running) {
            LOG_I("Telegram WS Proxy stopped");
        }
    }
}

int engine_tg_proxy_is_running(void) {
    if (!fast_bridge_is_loaded() || g_fast_bridge.tg_proxy_is_running == NULL) {
        return 0;
    }
    return g_fast_bridge.tg_proxy_is_running() != 0 ? 1 : 0;
}

void engine_tg_proxy_get_stats(tg_proxy_stats_t *out_stats) {
    if (out_stats == NULL) return;
    memset(out_stats, 0, sizeof(*out_stats));
    if (fast_bridge_is_loaded() && g_fast_bridge.tg_proxy_get_stats != NULL) {
        g_fast_bridge.tg_proxy_get_stats(out_stats);
    }
}

int engine_tg_proxy_test_dcs(const char *custom_domain, int timeout_ms,
                             tg_dc_probe_t *out_probes, int max_probes) {
    if (out_probes == NULL || max_probes <= 0) return 0;
    if (!fast_bridge_is_loaded() || g_fast_bridge.tg_proxy_test_dcs == NULL) {
        return 0;
    }
    return (int)g_fast_bridge.tg_proxy_test_dcs(custom_domain, timeout_ms, out_probes, max_probes);
}

int engine_get_local_lan_ip(char *out_ip, int out_ip_len) {
    if (out_ip == NULL || out_ip_len < 16) return 0;
    out_ip[0] = '\0';

    ULONG buf_len = 16384;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(buf_len);
    if (!addrs) return 0;

    DWORD rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, addrs, &buf_len);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        PIP_ADAPTER_ADDRESSES grown = (PIP_ADAPTER_ADDRESSES)realloc(addrs, buf_len);
        if (!grown) {
            free(addrs);
            return 0;
        }
        addrs = grown;
        rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, addrs, &buf_len);
    }
    if (rc != NO_ERROR) {
        free(addrs);
        return 0;
    }

    static const char *kSkipKeywords[] = {
        "wintun", "wireguard", "xray", "sing-box", "nekoray", "v2ray",
        "openvpn", "utun", "tun0", "tunnel", "tap-windows", "vpn",
        "amnezia", "clash", "tailscale", "zerotier", "warp",
        "virtualbox", "vmware", "hyper-v", "wsl", "vethernet", "bluetooth"
    };

    char fallback_ip[64] = {0};

    for (PIP_ADAPTER_ADDRESSES cur = addrs; cur != NULL; cur = cur->Next) {
        if (cur->OperStatus != IfOperStatusUp ||
            cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            cur->IfType == IF_TYPE_TUNNEL ||
            cur->IfType == 53) {
            continue;
        }

        char fname[256] = {0}, desc[256] = {0};
        if (cur->FriendlyName) {
            WideCharToMultiByte(CP_UTF8, 0, cur->FriendlyName, -1, fname, sizeof(fname), NULL, NULL);
        }
        if (cur->Description) {
            WideCharToMultiByte(CP_UTF8, 0, cur->Description, -1, desc, sizeof(desc), NULL, NULL);
        }

        int skip = 0;
        for (size_t i = 0; i < sizeof(kSkipKeywords) / sizeof(kSkipKeywords[0]); ++i) {
            if (str_contains_ci_core(fname, kSkipKeywords[i]) ||
                str_contains_ci_core(desc, kSkipKeywords[i])) {
                skip = 1;
                break;
            }
        }
        if (skip) continue;

        for (PIP_ADAPTER_UNICAST_ADDRESS ua = cur->FirstUnicastAddress; ua != NULL; ua = ua->Next) {
            if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) {
                continue;
            }
            struct sockaddr_in *sin = (struct sockaddr_in *)ua->Address.lpSockaddr;
            uint32_t ip_h = ntohl(sin->sin_addr.S_un.S_addr);
            uint8_t a = (uint8_t)(ip_h >> 24);
            uint8_t b = (uint8_t)((ip_h >> 16) & 0xFFu);
            if (a == 127 || (a == 169 && b == 254)) continue;

            char ip_str[64] = {0};
            if (InetNtopA(AF_INET, &sin->sin_addr, ip_str, sizeof(ip_str)) == NULL) continue;

            /* Приоритет: домашний Wi-Fi/Ethernet 192.168.x.x / 10.x.x.x / 172.16..31.x.x */
            if ((a == 192 && b == 168) || a == 10 || (a == 172 && b >= 16 && b <= 31)) {
                _snprintf_s(out_ip, (size_t)out_ip_len, _TRUNCATE, "%s", ip_str);
                free(addrs);
                return 1;
            }
            if (fallback_ip[0] == '\0') {
                _snprintf_s(fallback_ip, sizeof(fallback_ip), _TRUNCATE, "%s", ip_str);
            }
        }
    }

    free(addrs);
    if (fallback_ip[0] != '\0') {
        _snprintf_s(out_ip, (size_t)out_ip_len, _TRUNCATE, "%s", fallback_ip);
        return 1;
    }
    return 0;
}
