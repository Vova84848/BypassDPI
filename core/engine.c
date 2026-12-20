#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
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
#include <bcrypt.h>
#include "fast_bridge.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>

#define MAX_PACKET WINDIVERT_MTU_MAX
#define MAX_FRAGMENTS 64
#define SEQOVL_LEN 652
#define MAX_HOSTLIST_ENTRIES 250000
#define MAX_HOSTLIST_BYTES (16u * 1024u * 1024u)
#define DEFAULT_HOSTLIST_BUF_SIZE 32768
#define MAX_IP_RANGES 100000
#define MAX_IP_RANGES_BYTES (8u * 1024u * 1024u)
#define BADSEQ_OFFSET 0x10000u
#define HOP_CACHE_SIZE 256
#define HOP6_CACHE_SIZE 64
#define TLS_FRAG_SLOTS 32
#define TLS_FRAG_BUF_SIZE 4096
#define RX_BATCH_MAX 16

static HANDLE g_thread = NULL;
static volatile LONG g_running = 0;

// Lock-free 64-bit atomic traffic counters (zero SRWLOCK overhead on packet hot path).
static volatile LONG64 g_stat_packets_processed = 0;
static volatile LONG64 g_stat_packets_modified = 0;
static volatile LONG64 g_stat_bytes_processed = 0;
static volatile LONG64 g_stat_quic_packets_blocked = 0;

static SRWLOCK g_lock = SRWLOCK_INIT;
static SRWLOCK g_list_update_lock = SRWLOCK_INIT;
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
static uint8_t g_rx_packet[MAX_PACKET + 4096];
static WINDIVERT_ADDRESS g_rx_addrs[RX_BATCH_MAX];
static uint8_t g_work_buf1[MAX_PACKET];
static uint8_t g_work_buf2[MAX_PACKET];
static uint8_t g_work_buf3[MAX_PACKET];

/* C11 O(labels) FNV-1a open-addressed hostlist hash index (для быстрого fallback без Rust DLL) */
typedef struct {
    uint64_t hash; /* 0 = пусто */
    uint32_t off;
    uint16_t len;
} c_host_slot_t;

typedef struct {
    c_host_slot_t *slots;
    size_t         mask;
    char          *arena;
    size_t         min_len;
    size_t         max_len;
} c_hostlist_index_t;

static char *g_hostlist_buf = NULL;
static const char **g_hostlist_ptrs = NULL;
static int g_hostlist_count = 0;
static c_hostlist_index_t g_hostlist_idx = {0};
static c_hostlist_index_t g_default_hostlist_idx = {0};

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

// Кэш расстояния в хопах до целевых IPv4/IPv6-адресов для AutoTTL (по входящим SYN-ACK)
typedef struct {
    uint32_t ip_net;
    uint8_t  hops;
    uint8_t  valid;
} hop_cache_entry_t;

typedef struct {
    uint8_t ip6[16];
    uint8_t hops;
    uint8_t valid;
} hop6_cache_entry_t;

static hop_cache_entry_t g_hop_cache[HOP_CACHE_SIZE];
static int g_hop_cache_cursor = 0;
static hop6_cache_entry_t g_hop6_cache[HOP6_CACHE_SIZE];
static int g_hop6_cache_cursor = 0;

// Кэш многосегментных TLS ClientHello (актуально для Electron/Discord Desktop,
// где Post-Quantum key_share + extension permutation выносят SNI во 2-й TCP-пакет).
#define TLS_FRAG_SLOT_TIMEOUT_MS 5000ULL

typedef struct {
    uint16_t  src_port;
    uint16_t  dst_port;
    uint8_t   dst_addr[16];
    uint8_t   is_ipv6;
    uint32_t  next_seq;
    UINT      total_expected;
    UINT      collected;
    ULONGLONG created_tick;
    uint8_t   ip_matched;
    uint8_t   active;
    uint8_t   buf[TLS_FRAG_BUF_SIZE];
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

static void hop6_cache_record(const void *src_ip6_bytes, uint8_t observed_hop_limit) {
    if (src_ip6_bytes == NULL) return;
    uint8_t init_ttl = estimate_initial_ttl(observed_hop_limit);
    uint8_t hops = (init_ttl >= observed_hop_limit) ? (uint8_t)(init_ttl - observed_hop_limit) : 0;
    if (hops == 0) hops = 1;

    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < HOP6_CACHE_SIZE; i++) {
        if (g_hop6_cache[i].valid && memcmp(g_hop6_cache[i].ip6, src_ip6_bytes, 16u) == 0) {
            g_hop6_cache[i].hops = hops;
            ReleaseSRWLockExclusive(&g_lock);
            return;
        }
    }
    memcpy(g_hop6_cache[g_hop6_cache_cursor].ip6, src_ip6_bytes, 16u);
    g_hop6_cache[g_hop6_cache_cursor].hops = hops;
    g_hop6_cache[g_hop6_cache_cursor].valid = 1;
    g_hop6_cache_cursor = (g_hop6_cache_cursor + 1) % HOP6_CACHE_SIZE;
    ReleaseSRWLockExclusive(&g_lock);
}

static int hop6_cache_lookup(const void *dst_ip6_bytes, uint8_t *out_hops) {
    if (dst_ip6_bytes == NULL || out_hops == NULL) return 0;
    int found = 0;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < HOP6_CACHE_SIZE; i++) {
        if (g_hop6_cache[i].valid && memcmp(g_hop6_cache[i].ip6, dst_ip6_bytes, 16u) == 0) {
            *out_hops = g_hop6_cache[i].hops;
            found = 1;
            break;
        }
    }
    ReleaseSRWLockShared(&g_lock);
    return found;
}

static uint8_t resolve_effective_fake_ttl_ex(const strategy_t *strat,
                                             PWINDIVERT_IPHDR ip_hdr,
                                             PWINDIVERT_IPV6HDR ip6_hdr) {
    if (strat->autottl_delta > 0) {
        uint8_t hops = 0;
        int found = 0;
        if (ip_hdr != NULL) {
            found = hop_cache_lookup(ip_hdr->DstAddr, &hops);
        } else if (ip6_hdr != NULL) {
            found = hop6_cache_lookup(ip6_hdr->DstAddr, &hops);
        }
        if (found) {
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

static uint8_t resolve_effective_fake_ttl(const strategy_t *strat, PWINDIVERT_IPHDR ip_hdr) {
    return resolve_effective_fake_ttl_ex(strat, ip_hdr, NULL);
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

static uint64_t c_fnv1a64_bytes(const char *s, size_t len) {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)(unsigned char)s[i];
        h *= 0x100000001B3ULL;
    }
    return (h == 0) ? 1ULL : h;
}

static void c_hostlist_index_free(c_hostlist_index_t *idx) {
    if (!idx) return;
    free(idx->slots);
    free(idx->arena);
    memset(idx, 0, sizeof(*idx));
}

static c_hostlist_index_t c_hostlist_index_build(const char *const *entries, int count) {
    c_hostlist_index_t idx;
    memset(&idx, 0, sizeof(idx));
    if (!entries || count <= 0) return idx;

    size_t arena_bytes = 0;
    size_t valid_count = 0;
    for (int i = 0; i < count; i++) {
        if (!entries[i]) continue;
        size_t l = strlen(entries[i]);
        if (l > 0 && l <= 65535u) {
            arena_bytes += l;
            valid_count++;
        }
    }
    if (valid_count == 0) return idx;

    size_t cap = 16u;
    while (cap < valid_count * 2u) {
        if (cap > ((size_t)1u << 28)) break;
        cap <<= 1;
    }

    c_host_slot_t *slots = (c_host_slot_t *)calloc(cap, sizeof(c_host_slot_t));
    char *arena = (char *)malloc(arena_bytes > 0 ? arena_bytes : 1u);
    if (!slots || !arena) {
        free(slots);
        free(arena);
        return idx;
    }

    size_t mask = cap - 1u;
    size_t pos = 0;
    size_t min_len = (size_t)-1;
    size_t max_len = 0;

    for (int i = 0; i < count; i++) {
        const char *s = entries[i];
        if (!s) continue;
        size_t l = strlen(s);
        if (l == 0 || l > 65535u) continue;

        char *dst = arena + pos;
        for (size_t j = 0; j < l; j++) {
            unsigned char c = (unsigned char)s[j];
            dst[j] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : (char)c;
        }
        uint64_t h = c_fnv1a64_bytes(dst, l);
        size_t slot_i = (size_t)h & mask;
        for (;;) {
            if (slots[slot_i].hash == 0) {
                slots[slot_i].hash = h;
                slots[slot_i].off = (uint32_t)pos;
                slots[slot_i].len = (uint16_t)l;
                pos += l;
                if (l < min_len) min_len = l;
                if (l > max_len) max_len = l;
                break;
            }
            if (slots[slot_i].hash == h && (size_t)slots[slot_i].len == l &&
                memcmp(arena + slots[slot_i].off, dst, l) == 0) {
                break; /* дубликат */
            }
            slot_i = (slot_i + 1u) & mask;
        }
    }

    idx.slots = slots;
    idx.mask = mask;
    idx.arena = arena;
    idx.min_len = (min_len == (size_t)-1) ? 0u : min_len;
    idx.max_len = max_len;
    return idx;
}

static int c_hostlist_index_has_exact(const c_hostlist_index_t *idx, const char *lower, size_t len) {
    if (len < idx->min_len || len > idx->max_len) return 0;
    uint64_t h = c_fnv1a64_bytes(lower, len);
    size_t pos = (size_t)h & idx->mask;
    for (;;) {
        const c_host_slot_t *sl = &idx->slots[pos];
        if (sl->hash == 0) return 0;
        if (sl->hash == h && (size_t)sl->len == len &&
            memcmp(idx->arena + sl->off, lower, len) == 0) {
            return 1;
        }
        pos = (pos + 1u) & idx->mask;
    }
}

static int c_hostlist_index_contains(const c_hostlist_index_t *idx, const char *hostname) {
    if (!idx || !idx->slots || !hostname || hostname[0] == '\0') return 0;
    size_t hlen = strlen(hostname);
    if (hlen < idx->min_len) return 0;
    if (hlen > 512u) return -1; /* fallback к линейному скану для аномально длинных строк */

    char lower[512];
    for (size_t i = 0; i < hlen; i++) {
        unsigned char c = (unsigned char)hostname[i];
        lower[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : (char)c;
    }

    if (c_hostlist_index_has_exact(idx, lower, hlen)) return 1;
    for (size_t i = 0; i < hlen; i++) {
        if (lower[i] == '.') {
            size_t rem = hlen - (i + 1u);
            if (rem < idx->min_len) break;
            if (rem <= idx->max_len && c_hostlist_index_has_exact(idx, lower + i + 1u, rem)) {
                return 1;
            }
        }
    }
    return 0;
}

static int c_hostlist_contains(const char *hostname) {
    ensure_defaults_initialized();
    if (!hostname || hostname[0] == '\0') return 0;

    AcquireSRWLockShared(&g_lock);
    if (g_hostlist_count == 0) {
        ReleaseSRWLockShared(&g_lock);
        int fast = c_hostlist_index_contains(&g_default_hostlist_idx, hostname);
        if (fast >= 0) return fast;
        for (int i = 0; g_default_hostlist[i] != NULL; i++) {
            if (hostname_matches(hostname, g_default_hostlist[i])) return 1;
        }
        return 0;
    }

    int fast = c_hostlist_index_contains(&g_hostlist_idx, hostname);
    if (fast >= 0) {
        ReleaseSRWLockShared(&g_lock);
        return fast;
    }

    int result = 0;
    for (int i = 0; i < g_hostlist_count; i++) {
        if (hostname_matches(hostname, g_hostlist_ptrs[i])) {
            result = 1;
            break;
        }
    }
    ReleaseSRWLockShared(&g_lock);
    return result;
}

#ifdef BYPASSDPI_TESTING
static int hostlist_contains(const char *hostname) {
    ensure_fast_defaults_synced();
    if (fast_bridge_is_active()) {
        return g_fast_bridge.hostlist_contains(hostname);
    }
    return c_hostlist_contains(hostname);
}
#endif

typedef struct {
    uint32_t network; // host byte order
    uint32_t mask;    // host byte order
} ip_range_t;

typedef struct {
    uint32_t start; // host byte order, inclusive
    uint32_t end;   // host byte order, inclusive
} c_ip_interval_t;

static ip_range_t *g_ip_ranges = NULL;
static uint32_t *g_ip_range_nets = NULL;
static uint32_t *g_ip_range_masks = NULL;
static int g_ip_range_count = 0;
static c_ip_interval_t *g_ip_intervals = NULL;
static int g_ip_interval_count = 0;

static const char *g_default_ip_ranges[] = {
    "162.159.128.0/17",
    "104.16.0.0/13",
    "172.64.0.0/13",
    "131.0.72.0/22",
    NULL
};

#define MAX_DEFAULT_IP_RANGES 16
static ip_range_t g_default_ip_ranges_parsed[MAX_DEFAULT_IP_RANGES];
static c_ip_interval_t g_default_ip_intervals[MAX_DEFAULT_IP_RANGES];
static int g_default_ip_interval_count = 0;
static uint32_t g_default_ip_nets[MAX_DEFAULT_IP_RANGES];
static uint32_t g_default_ip_masks[MAX_DEFAULT_IP_RANGES];
static int g_default_ip_range_count = 0;
static int g_default_hostlist_count = 0;
static INIT_ONCE g_defaults_init_once = INIT_ONCE_STATIC_INIT;
static INIT_ONCE g_fast_sync_once = INIT_ONCE_STATIC_INIT;

static int cmp_ip_interval(const void *a, const void *b) {
    const c_ip_interval_t *ia = (const c_ip_interval_t *)a;
    const c_ip_interval_t *ib = (const c_ip_interval_t *)b;
    if (ia->start < ib->start) return -1;
    if (ia->start > ib->start) return 1;
    if (ia->end < ib->end) return -1;
    if (ia->end > ib->end) return 1;
    return 0;
}

static int c_ip_intervals_build_into(const ip_range_t *ranges, int count, c_ip_interval_t *out) {
    if (!ranges || !out || count <= 0) return 0;
    for (int i = 0; i < count; i++) {
        uint32_t start = ranges[i].network & ranges[i].mask;
        uint32_t end = start | ~ranges[i].mask;
        out[i].start = start;
        out[i].end = end;
    }
    qsort(out, (size_t)count, sizeof(c_ip_interval_t), cmp_ip_interval);
    int merged = 0;
    for (int i = 0; i < count; i++) {
        if (merged > 0 &&
            (out[i].start <= out[merged - 1].end ||
             (out[merged - 1].end != 0xFFFFFFFFu && out[i].start == out[merged - 1].end + 1u))) {
            if (out[i].end > out[merged - 1].end) {
                out[merged - 1].end = out[i].end;
            }
        } else {
            out[merged++] = out[i];
        }
    }
    return merged;
}

static int c_ip_intervals_contains(const c_ip_interval_t *ivs, int count, uint32_t ip_host) {
    int lo = 0;
    int hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (ivs[mid].end < ip_host) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return (lo < count && ivs[lo].start <= ip_host) ? 1 : 0;
}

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
    g_default_hostlist_idx = c_hostlist_index_build(g_default_hostlist, g_default_hostlist_count);
    g_default_ip_interval_count = c_ip_intervals_build_into(
        g_default_ip_ranges_parsed, g_default_ip_range_count, g_default_ip_intervals);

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

    AcquireSRWLockExclusive(&g_list_update_lock);
    AcquireSRWLockShared(&g_lock);
    int need_hosts = (g_hostlist_count == 0);
    int need_ips = (g_ip_range_count == 0);
    ReleaseSRWLockShared(&g_lock);

    /* Строим Rust-индексы СТРОГО вне g_lock (BDPI-035) */
    if (need_hosts) {
        g_fast_bridge.hostlist_set_entries(g_default_hostlist, (uint32_t)g_default_hostlist_count);
    }
    if (need_ips) {
        g_fast_bridge.ip_ranges_set_raw(g_default_ip_nets, g_default_ip_masks, (uint32_t)g_default_ip_range_count);
    }
    ReleaseSRWLockExclusive(&g_list_update_lock);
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

void engine_set_hostlist(const char *newline_separated_domains) {
    ensure_defaults_initialized();

    if (newline_separated_domains == NULL || newline_separated_domains[0] == '\0') {
        char *old_buf = NULL;
        const char **old_ptrs = NULL;
        c_hostlist_index_t old_idx = {0};

        AcquireSRWLockExclusive(&g_list_update_lock);
        if (fast_bridge_is_loaded()) {
            g_fast_bridge.hostlist_set_entries(g_default_hostlist, (uint32_t)g_default_hostlist_count);
        }

        AcquireSRWLockExclusive(&g_lock);
        old_buf = g_hostlist_buf;
        old_ptrs = g_hostlist_ptrs;
        old_idx = g_hostlist_idx;
        g_hostlist_buf = NULL;
        g_hostlist_ptrs = NULL;
        g_hostlist_count = 0;
        memset(&g_hostlist_idx, 0, sizeof(g_hostlist_idx));
        ReleaseSRWLockExclusive(&g_lock);
        ReleaseSRWLockExclusive(&g_list_update_lock);

        c_hostlist_index_free(&old_idx);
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

    /* Строим C11 hash-индекс ДО захвата g_lock */
    c_hostlist_index_t new_idx = {0};
    if (new_count > 0) {
        new_idx = c_hostlist_index_build(new_ptrs, new_count);
    }

    char *old_buf = NULL;
    const char **old_ptrs = NULL;
    c_hostlist_index_t old_idx = {0};

    /* Сериализуем Rust + C swap через g_list_update_lock, НЕ блокируя packet loop (g_lock)! */
    AcquireSRWLockExclusive(&g_list_update_lock);
    if (fast_bridge_is_loaded()) {
        if (new_count == 0) {
            g_fast_bridge.hostlist_set_entries(g_default_hostlist, (uint32_t)g_default_hostlist_count);
        } else {
            g_fast_bridge.hostlist_set_entries(new_ptrs, (uint32_t)new_count);
        }
    }

    AcquireSRWLockExclusive(&g_lock);
    old_buf = g_hostlist_buf;
    old_ptrs = g_hostlist_ptrs;
    old_idx = g_hostlist_idx;
    if (new_count == 0) {
        g_hostlist_buf = NULL;
        g_hostlist_ptrs = NULL;
        g_hostlist_count = 0;
        memset(&g_hostlist_idx, 0, sizeof(g_hostlist_idx));
    } else {
        g_hostlist_buf = new_buf;
        g_hostlist_ptrs = new_ptrs;
        g_hostlist_count = new_count;
        g_hostlist_idx = new_idx;
        new_buf = NULL;
        new_ptrs = NULL;
        memset(&new_idx, 0, sizeof(new_idx));
    }
    ReleaseSRWLockExclusive(&g_lock);
    ReleaseSRWLockExclusive(&g_list_update_lock);

    c_hostlist_index_free(&old_idx);
    c_hostlist_index_free(&new_idx);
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
        c_ip_interval_t *old_iv = NULL;

        AcquireSRWLockExclusive(&g_list_update_lock);
        if (fast_bridge_is_loaded()) {
            g_fast_bridge.ip_ranges_set_raw(g_default_ip_nets, g_default_ip_masks, (uint32_t)g_default_ip_range_count);
        }

        AcquireSRWLockExclusive(&g_lock);
        old_r = g_ip_ranges;
        old_n = g_ip_range_nets;
        old_m = g_ip_range_masks;
        old_iv = g_ip_intervals;
        g_ip_ranges = NULL;
        g_ip_range_nets = NULL;
        g_ip_range_masks = NULL;
        g_ip_range_count = 0;
        g_ip_intervals = NULL;
        g_ip_interval_count = 0;
        ReleaseSRWLockExclusive(&g_lock);
        ReleaseSRWLockExclusive(&g_list_update_lock);

        free(old_r);
        free(old_n);
        free(old_m);
        free(old_iv);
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

    /* Строим отсортированные и слитые IP-интервалы ДО захвата g_lock (O(log M) lookup в C11) */
    c_ip_interval_t *new_iv = NULL;
    int new_iv_count = 0;
    if (new_count > 0) {
        new_iv = (c_ip_interval_t *)malloc((size_t)new_count * sizeof(c_ip_interval_t));
        if (new_iv) {
            new_iv_count = c_ip_intervals_build_into(new_r, new_count, new_iv);
        }
    }

    ip_range_t *old_r = NULL;
    uint32_t *old_n = NULL;
    uint32_t *old_m = NULL;
    c_ip_interval_t *old_iv = NULL;

    AcquireSRWLockExclusive(&g_list_update_lock);
    if (fast_bridge_is_loaded()) {
        if (new_count == 0) {
            g_fast_bridge.ip_ranges_set_raw(g_default_ip_nets, g_default_ip_masks, (uint32_t)g_default_ip_range_count);
        } else {
            g_fast_bridge.ip_ranges_set_raw(new_n, new_m, (uint32_t)new_count);
        }
    }

    AcquireSRWLockExclusive(&g_lock);
    old_r = g_ip_ranges;
    old_n = g_ip_range_nets;
    old_m = g_ip_range_masks;
    old_iv = g_ip_intervals;
    if (new_count == 0) {
        g_ip_ranges = NULL;
        g_ip_range_nets = NULL;
        g_ip_range_masks = NULL;
        g_ip_range_count = 0;
        g_ip_intervals = NULL;
        g_ip_interval_count = 0;
    } else {
        g_ip_ranges = new_r;
        g_ip_range_nets = new_n;
        g_ip_range_masks = new_m;
        g_ip_range_count = new_count;
        g_ip_intervals = new_iv;
        g_ip_interval_count = new_iv_count;
        new_r = NULL;
        new_n = NULL;
        new_m = NULL;
        new_iv = NULL;
    }
    ReleaseSRWLockExclusive(&g_lock);
    ReleaseSRWLockExclusive(&g_list_update_lock);

    free(old_r);
    free(old_n);
    free(old_m);
    free(old_iv);
    free(new_r);
    free(new_n);
    free(new_m);
    free(new_iv);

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
        return c_ip_intervals_contains(g_default_ip_intervals, g_default_ip_interval_count, ip_host);
    }

    if (g_ip_intervals != NULL && g_ip_interval_count > 0) {
        result = c_ip_intervals_contains(g_ip_intervals, g_ip_interval_count, ip_host);
    } else {
        for (int i = 0; i < g_ip_range_count; i++) {
            if ((ip_host & g_ip_ranges[i].mask) == g_ip_ranges[i].network) {
                result = 1;
                break;
            }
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
    if (payload == NULL || payload_len < 43) return 0;

    /* BDPI-039: ограничиваем разбор границами первой TLS-записи и первого Handshake-сообщения */
    UINT max_end = payload_len;
    if (payload[0] == 0x16) {
        UINT rec_len = ((UINT)payload[3] << 8) | payload[4];
        if (rec_len > 0 && 5u + rec_len < max_end) {
            max_end = 5u + rec_len;
        }
    }
    if (payload[5] == 0x01) {
        UINT hs_len = ((UINT)payload[6] << 16) | ((UINT)payload[7] << 8) | payload[8];
        if (hs_len > 0 && 9u + hs_len < max_end) {
            max_end = 9u + hs_len;
        }
    }
    if (max_end < 43u) return 0;

    UINT pos = 5;
    if (pos + 4 > max_end) return 0;
    pos += 4;

    if (pos + 2 + 32 > max_end) return 0;
    pos += 2;
    pos += 32;

    if (pos + 1 > max_end) return 0;
    uint8_t session_id_len = payload[pos];
    pos += 1 + session_id_len;

    if (pos + 2 > max_end) return 0;
    uint16_t cipher_suites_len = (uint16_t)((payload[pos] << 8) | payload[pos + 1]);
    pos += 2 + cipher_suites_len;

    if (pos + 1 > max_end) return 0;
    uint8_t compression_len = payload[pos];
    pos += 1 + compression_len;

    if (pos + 2 > max_end) return 0;
    uint16_t ext_total_len = (uint16_t)((payload[pos] << 8) | payload[pos + 1]);
    pos += 2;

    UINT ext_end = pos + ext_total_len;
    if (ext_end > max_end) ext_end = max_end;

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

            /* RFC 6066 §3: перебираем все записи ServerNameList, не останавливаясь на name_type != 0 */
            while (sp + 3 <= list_end) {
                uint8_t name_type = payload[sp];
                uint16_t name_len = (uint16_t)((payload[sp + 1] << 8) | payload[sp + 2]);
                sp += 3;

                if (name_len > list_end - sp) return 0;
                if (name_type == 0x00 && name_len > 0) {
                    *out_offset = sp;
                    *out_len = name_len;
                    return 1;
                }
                sp += name_len;
            }
            return 0;
        }

        pos = sni_ext_end;
    }

    return 0;
}

#ifdef BYPASSDPI_TESTING
static int find_sni(const uint8_t *payload, UINT payload_len, UINT *out_offset, UINT *out_len) {
    /* Benchmark gatekeeping: standalone find_sni is ~2.3 ns in C11, so indirect
     * DLL FFI overhead makes standalone fa_find_sni slower (0.60x); keep C11 here
     * while using fused fa_inspect_tls_client_hello (44x+) on the packet hot path. */
    return c_find_sni(payload, payload_len, out_offset, out_len);
}
#endif

static int packet_fits_ip_mtu(const uint8_t *pkt_hdr, UINT total_len) {
    if (pkt_hdr == NULL || total_len > MAX_PACKET) return 0;
    uint8_t ver = (pkt_hdr[0] >> 4) & 0x0Fu;
    if (ver == 4) return total_len >= 20u && total_len <= 65535u;
    if (ver == 6) return total_len >= 40u && (total_len - 40u) <= 65535u;
    return total_len <= 65535u;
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
    if (x == 0) x = (uint32_t)GetTickCount64() ^ 0x9E3779B9u;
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
        if (new_sni_len >= 3u && new_sni_len <= 63u) {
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
                    if (ext_len_off + 2u <= base_len && ext_len_off + 2u <= cur_len) {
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
    if (!packet_fits_ip_mtu(orig_packet, total_len)) {
        return 0;
    }

    memcpy(out_buf, orig_packet, header_len);
    if (fake_payload != NULL && fake_payload_len > 0) {
        memcpy(out_buf + header_len, fake_payload, fake_payload_len);
    }

    patch_ip_length_pre_parse(out_buf, total_len, 1);

    PWINDIVERT_IPHDR ip = NULL;
    PWINDIVERT_IPV6HDR ip6 = NULL;
    PWINDIVERT_TCPHDR tcp = NULL;
    if (!WinDivertHelperParsePacket(out_buf, total_len, &ip, &ip6, NULL, NULL, NULL,
                                    &tcp, NULL, NULL, NULL, NULL, NULL) ||
        (ip == NULL && ip6 == NULL) || tcp == NULL) {
        return 0;
    }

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
        } else {
            /* Явно выставляем запрошенный target_seq (критично для hostfakesplit/fakedsplit со смещением!) */
            tcp->SeqNum = htonl(real_seq);
        }

        if (fooling & FOOL_DATANOACK) {
            tcp->Ack = 0;
        }
    }

    if (!WinDivertHelperCalcChecksums(out_buf, total_len, addr, 0)) {
        return 0;
    }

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

/* Применяет TCP Window Scale (RFC 7323, Kind=3, Len=3) на исходящем SYN-пакете */
static int apply_wssize_scale_to_syn(uint8_t *pkt, UINT pkt_len,
                                     PWINDIVERT_TCPHDR tcp, uint8_t scale,
                                     WINDIVERT_ADDRESS *addr) {
    if (pkt == NULL || tcp == NULL || scale == 0 || scale > 14u) return 0;
    const uint8_t *tcp_ptr = (const uint8_t *)tcp;
    if (tcp_ptr < pkt) return 0;
    UINT tcp_off = (UINT)(tcp_ptr - pkt);
    UINT tcp_hdr_bytes = (UINT)tcp->HdrLength * 4u;
    if (tcp_hdr_bytes <= 20u || tcp_off + tcp_hdr_bytes > pkt_len) return 0;

    uint8_t *opts = pkt + tcp_off + 20u;
    UINT opt_len = tcp_hdr_bytes - 20u;
    UINT pos = 0;
    while (pos < opt_len) {
        uint8_t kind = opts[pos];
        if (kind == 0) break;
        if (kind == 1) { pos++; continue; }
        if (pos + 1 >= opt_len) break;
        uint8_t len = opts[pos + 1];
        if (len < 2 || pos + len > opt_len) break;
        if (kind == 3 && len == 3 && pos + 3 <= opt_len) {
            if (opts[pos + 2] != scale) {
                opts[pos + 2] = scale;
                if (addr != NULL) {
                    (void)WinDivertHelperCalcChecksums(pkt, pkt_len, addr, 0);
                }
                return 1;
            }
            return 0;
        }
        pos += len;
    }
    return 0;
}

static void send_real_tcp_slice(HANDLE divert, WINDIVERT_ADDRESS *addr,
                                const uint8_t *packet, UINT header_len,
                                PWINDIVERT_TCPHDR orig_tcp,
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
    if (!packet_fits_ip_mtu(packet, total_len)) {
        ovl = 0;
        total_len = header_len + slice_len;
        if (!packet_fits_ip_mtu(packet, total_len)) return;
    }

    memcpy(g_work_buf2, packet, header_len);
    if (ovl > 0) {
        for (UINT i = 0; i < ovl; i++) {
            g_work_buf2[header_len + i] = g_real_google_clienthello[i % sizeof(g_real_google_clienthello)];
        }
    }
    memcpy(g_work_buf2 + header_len + ovl, slice_data, slice_len);

    patch_ip_length_pre_parse(g_work_buf2, total_len, 1);

    /* Избегаем повторного WinDivertHelperParsePacket на hot path, если смещение TCP уже известно */
    PWINDIVERT_TCPHDR tcp = NULL;
    if (orig_tcp != NULL && (const uint8_t *)orig_tcp >= packet) {
        UINT tcp_off = (UINT)((const uint8_t *)orig_tcp - packet);
        if (tcp_off + 20u <= header_len) {
            tcp = (PWINDIVERT_TCPHDR)(g_work_buf2 + tcp_off);
        }
    }
    if (tcp == NULL) {
        PWINDIVERT_IPHDR ip = NULL;
        PWINDIVERT_IPV6HDR ip6 = NULL;
        if (!WinDivertHelperParsePacket(g_work_buf2, total_len, &ip, &ip6, NULL, NULL, NULL,
                                        &tcp, NULL, NULL, NULL, NULL, NULL) ||
            (ip == NULL && ip6 == NULL) || tcp == NULL) {
            LOG_W("WinDivertHelperParsePacket (real slice) failed");
            return;
        }
    }

    tcp->SeqNum = htonl(target_seq - ovl);
    if (wssize > 0) {
        tcp->Window = htons(wssize);
    }

    if (!WinDivertHelperCalcChecksums(g_work_buf2, total_len, addr, 0)) {
        LOG_W("WinDivertHelperCalcChecksums (real slice) failed");
        return;
    }

    UINT sent = 0;
    if (!WinDivertSend(divert, g_work_buf2, total_len, &sent, addr)) {
        LOG_W("WinDivertSend (real slice) failed, error=%lu", (unsigned long)GetLastError());
    }
}

/* Read-only проверка наличия TCP Timestamp option (Kind=8, Len=10) в реальном пакете */
static int tcp_packet_has_timestamp(const uint8_t *pkt_base, UINT header_len, PWINDIVERT_TCPHDR tcp) {
    if (tcp == NULL || pkt_base == NULL) return 0;
    const uint8_t *tcp_ptr = (const uint8_t *)tcp;
    if (tcp_ptr < pkt_base) return 0;
    UINT tcp_off = (UINT)(tcp_ptr - pkt_base);
    UINT tcp_hdr_bytes = (UINT)tcp->HdrLength * 4u;
    if (tcp_hdr_bytes <= 20u || tcp_off + tcp_hdr_bytes > header_len) return 0;

    const uint8_t *opts = tcp_ptr + 20u;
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
            return 1;
        }
        pos += len;
    }
    return 0;
}

/* Формирует валидный RFC 1035 фейковый SNI ровно target_len байт для hostfakesplit
 * без невалидного TLD-хвоста вроде "ya.ruaaaaaaaa": добавляет валидный поддомен-префикс с точкой. */
static UINT build_hostfakesplit_sni(const strategy_t *strat, UINT target_len, uint8_t *out_buf) {
    if (out_buf == NULL || target_len == 0) return 0;
    if (target_len > 255u) target_len = 255u;

    const char *decoy = pick_decoy_sni(strat);
    UINT dlen = (UINT)strlen(decoy);

    /* Если выбранный decoy длиннее target_len или ровно на 1 байт короче (не поместится "x."),
     * подбираем белый домен из таблицы подходящей длины. */
    if (dlen > target_len || dlen + 1u == target_len) {
        const size_t n = sizeof(g_decoy_snis) / sizeof(g_decoy_snis[0]);
        const char *best = NULL;
        UINT best_len = 0;
        for (size_t i = 0; i < n; i++) {
            UINT clen = (UINT)strlen(g_decoy_snis[i]);
            if (clen == target_len) {
                best = g_decoy_snis[i];
                best_len = clen;
                break;
            }
            if (clen + 2u <= target_len && clen > best_len) {
                best = g_decoy_snis[i];
                best_len = clen;
            }
        }
        if (best != NULL) {
            decoy = best;
            dlen = best_len;
        }
    }

    if (dlen == target_len) {
        memcpy(out_buf, decoy, target_len);
        return target_len;
    }

    if (dlen + 2u <= target_len) {
        /* Валидный поддоменный префикс (метки <= 60 символов из a-z0-9, заканчивается на '.') */
        static const char kAlpha[] = "abcdefghijklmnopqrstuvwxyz0123456789";
        UINT prefix_len = target_len - dlen; /* >= 2, последний символ — '.' */
        UINT label_len = 0;
        for (UINT i = 0; i + 1u < prefix_len; i++) {
            /* Разбиваем длинные префиксы (>60) точкой, не допуская двух точек подряд */
            if (label_len >= 60u && (i + 2u < prefix_len)) {
                out_buf[i] = (uint8_t)'.';
                label_len = 0;
            } else {
                out_buf[i] = (uint8_t)kAlpha[fast_rand_u32() % (sizeof(kAlpha) - 1u)];
                label_len++;
            }
        }
        out_buf[prefix_len - 1u] = (uint8_t)'.';
        memcpy(out_buf + prefix_len, decoy, dlen);
        return target_len;
    }

    /* Крайне короткий target_len (< 5 байт, короче "ya.ru"): формируем короткий валидный hostname */
    if (target_len == 4u) {
        memcpy(out_buf, "a.ru", 4u);
    } else if (target_len == 3u) {
        memcpy(out_buf, "a.r", 3u);
    } else {
        memset(out_buf, 'a', target_len);
    }
    return target_len;
}

/* Выбирает безопасные параметры TTL и fooling для фейка hostfakesplit:
 * - всегда убирает FOOL_BADSEQ (SeqNum фейка обязан совпадать с реальным SNI);
 * - убирает FOOL_BADTS, если в реальном пакете нет TCP Timestamp (Win10/11 default),
 *   чтобы build_fake_tcp_packet не откатился обратно на FOOL_BADSEQ;
 * - гарантирует FOOL_BADSUM, если нет ни рабочего L4-fooling, ни подтверждённого AutoTTL < hops. */
static void resolve_hostfakesplit_params_ex(const strategy_t *strat,
                                            PWINDIVERT_IPHDR ip_hdr,
                                            PWINDIVERT_IPV6HDR ip6_hdr,
                                            const uint8_t *packet, UINT header_len,
                                            PWINDIVERT_TCPHDR tcp_hdr,
                                            uint8_t eff_ttl,
                                            uint8_t *out_ttl,
                                            fooling_flags_t *out_fool) {
    fooling_flags_t hfs_fool = (fooling_flags_t)(strat->fooling & ~FOOL_BADSEQ);
    if ((hfs_fool & FOOL_BADTS) && !tcp_packet_has_timestamp(packet, header_len, tcp_hdr)) {
        hfs_fool = (fooling_flags_t)(hfs_fool & ~FOOL_BADTS);
    }

    uint8_t hfs_ttl = eff_ttl;
    int has_l4_fool = (hfs_fool & (FOOL_BADSUM | FOOL_DATANOACK | FOOL_BADTS)) != 0;
    uint8_t measured_hops = 0;
    int hops_found = 0;
    if (strat->autottl_delta > 0) {
        if (ip_hdr != NULL) hops_found = hop_cache_lookup(ip_hdr->DstAddr, &measured_hops);
        else if (ip6_hdr != NULL) hops_found = hop6_cache_lookup(ip6_hdr->DstAddr, &measured_hops);
    }
    int has_safe_ttl = (hops_found && hfs_ttl > 0 && hfs_ttl < measured_hops);

    if (!has_l4_fool && !has_safe_ttl) {
        /* Без гарантированного L4-fooling и без подтверждённого TTL < hops (например,
         * Win10/11 без TCP TS или холодный hop_cache на трассе <= 8 хопов) включаем FOOL_BADSUM,
         * чтобы фейковый SNI гарантированно отбрасывался сервером и не портил ClientHello. */
        hfs_fool = (fooling_flags_t)(hfs_fool | FOOL_BADSUM);
        if (hfs_ttl == 0 && strat->fake_ttl > 0) {
            hfs_ttl = strat->fake_ttl;
        }
    }

    if (out_ttl) *out_ttl = hfs_ttl;
    if (out_fool) *out_fool = hfs_fool;
}

static void resolve_hostfakesplit_params(const strategy_t *strat,
                                         PWINDIVERT_IPHDR ip_hdr,
                                         const uint8_t *packet, UINT header_len,
                                         PWINDIVERT_TCPHDR tcp_hdr,
                                         uint8_t eff_ttl,
                                         uint8_t *out_ttl,
                                         fooling_flags_t *out_fool) {
    resolve_hostfakesplit_params_ex(strat, ip_hdr, NULL, packet, header_len, tcp_hdr, eff_ttl, out_ttl, out_fool);
}

/* Выбирает безопасные параметры для SYNDATA (TCP SYN + payload):
 * На SYN-пакете FOOL_BADSEQ (любой ISN валиден для LISTEN-сокета!), FOOL_DATANOACK (Ack и так 0)
 * и FOOL_BADTS (PAWS не работает до установления соединения) не отбрасывают пакет на сервере.
 * Если нет подтверждённого hop_cache с eff_ttl < measured_hops, принудительно включаем FOOL_BADSUM. */
static void resolve_syndata_params(const strategy_t *strat,
                                   PWINDIVERT_IPHDR ip_hdr,
                                   uint8_t *out_ttl,
                                   fooling_flags_t *out_fool) {
    uint8_t eff_ttl = resolve_effective_fake_ttl(strat, ip_hdr);
    fooling_flags_t syn_fool = (fooling_flags_t)(strat->fooling & FOOL_BADSUM);

    uint8_t measured_hops = 0;
    int has_safe_ttl = (ip_hdr != NULL && strat->autottl_delta > 0 &&
                        hop_cache_lookup(ip_hdr->DstAddr, &measured_hops) &&
                        eff_ttl > 0 && eff_ttl < measured_hops);

    if (!(syn_fool & FOOL_BADSUM) && !has_safe_ttl) {
        syn_fool = (fooling_flags_t)(syn_fool | FOOL_BADSUM);
    }

    if (out_ttl) *out_ttl = eff_ttl;
    if (out_fool) *out_fool = syn_fool;
}

/* zapret2 hostfakesplit: разрезает ClientHello вокруг SNI, в середину вставляет фейк-домен (ya.ru/vk.com/...) */
static int send_hostfakesplit(HANDLE divert, WINDIVERT_ADDRESS *addr,
                              const uint8_t *packet, UINT header_len,
                              PWINDIVERT_IPHDR ip_hdr,
                              PWINDIVERT_IPV6HDR ip6_hdr,
                              PWINDIVERT_TCPHDR tcp_hdr,
                              const uint8_t *payload, UINT payload_len,
                              UINT sni_offset, UINT sni_len,
                              const strategy_t *strat, uint8_t eff_ttl,
                              uint8_t repeats, int allow_fake) {
    if (tcp_hdr == NULL || payload == NULL || payload_len < 4) return 0;
    uint32_t base_seq = ntohl(tcp_hdr->SeqNum);

    if (sni_len == 0 || sni_offset >= payload_len || sni_offset + sni_len > payload_len) {
        UINT mid = payload_len / 2;
        uint16_t eff_ovl = allow_fake ? strat->seqovl : 0u;
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, base_seq, payload, mid, strat->wssize, eff_ovl);
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, base_seq + mid, payload + mid, payload_len - mid, strat->wssize, 0);
        return 1;
    }

    UINT sni_end = sni_offset + sni_len;
    UINT sni_mid = sni_offset + (sni_len / 2);
    if (sni_mid <= sni_offset) sni_mid = sni_offset + 1;
    if (sni_mid >= sni_end) sni_mid = sni_end;

    /* Формируем валидный RFC 1035 фейковый SNI буфер той же длины (sni_len) */
    uint8_t fake_sni[256];
    UINT fs_len = build_hostfakesplit_sni(strat, (sni_len < sizeof(fake_sni)) ? sni_len : (UINT)(sizeof(fake_sni) - 1u), fake_sni);

    fooling_flags_t hfs_fool = FOOL_NONE;
    uint8_t hfs_ttl = eff_ttl;
    resolve_hostfakesplit_params_ex(strat, ip_hdr, ip6_hdr, packet, header_len, tcp_hdr, eff_ttl, &hfs_ttl, &hfs_fool);

    /* 1. Часть до SNI (с опциональным seqovl, отключённым на 2-м сегменте PQ ClientHello) */
    if (sni_offset > 0) {
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, base_seq,
                            payload, sni_offset, strat->wssize, allow_fake ? strat->seqovl : 0u);
    }

    /* 2. Фейковый SNI-пакет перед реальным доменом */
    if (allow_fake) {
        send_fake_raw_segment(divert, addr, packet, header_len,
                              base_seq + sni_offset, fake_sni, fs_len,
                              hfs_ttl, hfs_fool, repeats);
    }

    /* 3. Реальный домен, разрезанный пополам (midhost) */
    if (sni_mid > sni_offset) {
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, base_seq + sni_offset,
                            payload + sni_offset, sni_mid - sni_offset, strat->wssize, 0);
    }
    if (sni_end > sni_mid) {
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, base_seq + sni_mid,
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
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, base_seq + sni_end,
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

    uint16_t eff_ovl = allow_fake ? strat->seqovl : 0u;
    if (!disorder) {
        if (allow_fake) {
            send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                     strat, payload, payload_len, eff_ttl, strat->fooling, 0, 0, repeats);
        }
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, base_seq,
                            payload, split_pos, strat->wssize, eff_ovl);
        if (allow_fake && f2_len > 0) {
            send_fake_raw_segment(divert, addr, packet, header_len, base_seq + split_pos,
                                  g_fake_ch_buf, f2_len, eff_ttl, strat->fooling, repeats);
        }
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, base_seq + split_pos,
                            payload + split_pos, part2_len, strat->wssize, 0);
    } else {
        if (allow_fake && f2_len > 0) {
            send_fake_raw_segment(divert, addr, packet, header_len, base_seq + split_pos,
                                  g_fake_ch_buf, f2_len, eff_ttl, strat->fooling, repeats);
        }
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, base_seq + split_pos,
                            payload + split_pos, part2_len, strat->wssize, 0);
        if (allow_fake) {
            send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                     strat, payload, payload_len, eff_ttl, strat->fooling, 0, 0, repeats);
        }
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, base_seq,
                            payload, split_pos, strat->wssize, eff_ovl);
    }
    return 1;
}

static void send_fake_syndata(HANDLE divert, const WINDIVERT_ADDRESS *addr,
                              const uint8_t *packet, UINT header_len,
                              PWINDIVERT_TCPHDR tcp_hdr, uint8_t fake_ttl,
                              fooling_flags_t fooling, uint8_t repeats) {
    if (addr == NULL || tcp_hdr == NULL || repeats == 0) return;

    /* На TCP SYN не допускаем FOOL_BADSEQ (иначе отравляем сервер чужим ISN) */
    fooling_flags_t safe_fool = (fooling_flags_t)(fooling & FOOL_BADSUM);
    if (!(safe_fool & FOOL_BADSUM) && fake_ttl == 0) {
        safe_fool = FOOL_BADSUM;
    }

    const UINT syndata_len = 64;
    UINT total_len = 0;
    uint32_t real_seq = ntohl(tcp_hdr->SeqNum);
    WINDIVERT_ADDRESS fake_addr = *addr;

    if (!build_fake_tcp_packet(packet, header_len, real_seq,
                               g_real_google_clienthello, syndata_len,
                               fake_ttl, safe_fool, 0,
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

    if (!packet_fits_ip_mtu(packet, len1) || !packet_fits_ip_mtu(packet, len2)) return;

    memcpy(g_work_buf1, packet, header_len);
    memcpy(g_work_buf1 + header_len, payload, split_pos);

    memcpy(g_work_buf2, packet, header_len);
    memcpy(g_work_buf2 + header_len, payload + split_pos, payload_len - split_pos);

    patch_ip_length_pre_parse(g_work_buf1, len1, 1);
    patch_ip_length_pre_parse(g_work_buf2, len2, 1);

    /* Избегаем повторного WinDivertHelperParsePacket на hot path, когда смещение TCP уже известно */
    PWINDIVERT_TCPHDR tcp2 = NULL;
    if (tcp_hdr != NULL && (const uint8_t *)tcp_hdr >= packet) {
        UINT tcp_off = (UINT)((const uint8_t *)tcp_hdr - packet);
        if (tcp_off + 20u <= header_len) {
            tcp2 = (PWINDIVERT_TCPHDR)(g_work_buf2 + tcp_off);
        }
    }
    if (tcp2 == NULL) {
        PWINDIVERT_IPHDR ip1 = NULL, ip2 = NULL;
        PWINDIVERT_IPV6HDR ip6_1 = NULL, ip6_2 = NULL;
        PWINDIVERT_TCPHDR tcp1 = NULL;
        if (!WinDivertHelperParsePacket(g_work_buf1, len1, &ip1, &ip6_1, NULL, NULL, NULL, &tcp1, NULL, NULL, NULL, NULL, NULL) ||
            !WinDivertHelperParsePacket(g_work_buf2, len2, &ip2, &ip6_2, NULL, NULL, NULL, &tcp2, NULL, NULL, NULL, NULL, NULL) ||
            (ip1 == NULL && ip6_1 == NULL) || (ip2 == NULL && ip6_2 == NULL) || tcp1 == NULL || tcp2 == NULL) {
            LOG_W("WinDivertHelperParsePacket (split) failed");
            return;
        }
    }

    if (tcp_hdr != NULL) {
        uint32_t seq = ntohl(tcp_hdr->SeqNum) + split_pos;
        tcp2->SeqNum = htonl(seq);
    }

    if (!WinDivertHelperCalcChecksums(g_work_buf1, len1, addr, 0) ||
        !WinDivertHelperCalcChecksums(g_work_buf2, len2, addr, 0)) {
        LOG_W("WinDivertHelperCalcChecksums (split) failed");
        return;
    }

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
                                 int reverse_order, uint16_t wssize, uint16_t seqovl) {
    (void)packet_len;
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

        /* Применяем seqovl только к первому по смещению фрагменту (frag_start == 0)
         * и wssize ко всем фрагментам, делегируя сборку в send_real_tcp_slice. */
        uint16_t frag_ovl = (frag_start == 0) ? seqovl : 0u;
        send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr,
                            base_seq + frag_start, payload + frag_start, frag_len,
                            wssize, frag_ovl);
    }
}

static int hotpath_log_allow(void) {
    static ULONGLONG s_window_start = 0;
    static int s_window_count = 0;
    ULONGLONG now = GetTickCount64();
    if (now - s_window_start >= 1000ULL) {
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
                                     PWINDIVERT_IPHDR ip_hdr, PWINDIVERT_IPV6HDR ip6_hdr,
                                     PWINDIVERT_TCPHDR tcp_hdr,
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
    uint8_t eff_ttl = resolve_effective_fake_ttl_ex(st, ip_hdr, ip6_hdr);
    /* На 2-м сегменте PQ ClientHello (allow_fake==0) запрещаем seqovl, иначе он перезапишет неподтверждённый key_share */
    uint16_t eff_seqovl = allow_fake ? st->seqovl : 0u;
    int fake_safe_first = (eff_ttl > 0 || (st->fooling & (FOOL_BADSUM | FOOL_BADSEQ | FOOL_DATANOACK | FOOL_BADTS)));
    int do_log = hotpath_log_allow();

    switch (st->method) {
        case DESYNC_FAKE:
            if (!allow_fake && st->wssize == 0 && eff_seqovl == 0) {
                /* На 2-м сегменте без wssize/seqovl ничего не модифицируем -> честный passthrough без роста счётчика */
                return 0;
            }
            if (allow_fake) {
                if (do_log) {
                    LOG_I("Target \"%s\" -> fake (ttl=%u fooling=0x%x mod=0x%x)",
                          log_label, (unsigned)eff_ttl, (unsigned)st->fooling, (unsigned)st->tls_mod);
                }
                send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                         st, payload, payload_len, eff_ttl, st->fooling, 0, 0, reps);
            }
            if ((st->wssize > 0 || eff_seqovl > 0) && tcp_hdr != NULL) {
                send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, ntohl(tcp_hdr->SeqNum),
                                    payload, payload_len, st->wssize, eff_seqovl);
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
            return send_hostfakesplit(divert, addr, packet, header_len, ip_hdr, ip6_hdr, tcp_hdr,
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
            if (eff_seqovl > 0 || st->wssize > 0) {
                uint32_t bseq = tcp_hdr ? ntohl(tcp_hdr->SeqNum) : 0;
                send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, bseq, payload, effective_split_pos, st->wssize, eff_seqovl);
                send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, bseq + effective_split_pos, payload + effective_split_pos, payload_len - effective_split_pos, st->wssize, 0);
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
            if (eff_seqovl > 0 || st->wssize > 0) {
                uint32_t bseq = tcp_hdr ? ntohl(tcp_hdr->SeqNum) : 0;
                send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, bseq + effective_split_pos, payload + effective_split_pos, payload_len - effective_split_pos, st->wssize, 0);
                send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, bseq, payload, effective_split_pos, st->wssize, eff_seqovl);
            } else {
                send_split(divert, addr, packet, packet_len, tcp_hdr,
                           payload, payload_len, effective_split_pos, 1);
            }
            return 1;

        case DESYNC_MULTISPLIT:
            if (do_log) {
                LOG_I("Target \"%s\" -> multisplit (frags=%u wssize=%u seqovl=%u)",
                      log_label, (unsigned)st->fragment_count, (unsigned)st->wssize, (unsigned)eff_seqovl);
            }
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, st->fragment_count, 0, st->wssize, eff_seqovl);
            return 1;

        case DESYNC_MULTIDISORDER:
            if (do_log) {
                LOG_I("Target \"%s\" -> multidisorder (frags=%u wssize=%u seqovl=%u)",
                      log_label, (unsigned)st->fragment_count, (unsigned)st->wssize, (unsigned)eff_seqovl);
            }
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, st->fragment_count, 1, st->wssize, eff_seqovl);
            return 1;

        case DESYNC_FAKE_MULTISPLIT:
            if (do_log) {
                LOG_I("Target \"%s\" -> fake+multisplit (frags=%u ttl=%u fooling=0x%x wssize=%u seqovl=%u)",
                      log_label, (unsigned)st->fragment_count,
                      (unsigned)eff_ttl, (unsigned)st->fooling, (unsigned)st->wssize, (unsigned)eff_seqovl);
            }
            if (allow_fake) {
                send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                         st, payload, payload_len, eff_ttl, st->fooling, 0, 0, reps);
            }
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, st->fragment_count, 0, st->wssize, eff_seqovl);
            return 1;

        case DESYNC_FAKE_MULTIDISORDER:
            if (do_log) {
                LOG_I("Target \"%s\" -> fake+multidisorder (frags=%u ttl=%u fooling=0x%x wssize=%u seqovl=%u)",
                      log_label, (unsigned)st->fragment_count,
                      (unsigned)eff_ttl, (unsigned)st->fooling, (unsigned)st->wssize, (unsigned)eff_seqovl);
            }
            if (allow_fake) {
                send_fake_clienthello_ex(divert, addr, packet, header_len, tcp_hdr, 0,
                                         st, payload, payload_len, eff_ttl, st->fooling, 0, 0, reps);
            }
            send_multisplit_impl(divert, addr, packet, packet_len, tcp_hdr,
                                 payload, payload_len,
                                 sni_offset, sni_len, st->fragment_count, 1, st->wssize, eff_seqovl);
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
            if (eff_seqovl > 0 || st->wssize > 0) {
                uint32_t bseq = tcp_hdr ? ntohl(tcp_hdr->SeqNum) : 0;
                if (!reverse) {
                    send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, bseq, payload, effective_split_pos, st->wssize, eff_seqovl);
                    send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, bseq + effective_split_pos, payload + effective_split_pos, payload_len - effective_split_pos, st->wssize, 0);
                } else {
                    send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, bseq + effective_split_pos, payload + effective_split_pos, payload_len - effective_split_pos, st->wssize, 0);
                    send_real_tcp_slice(divert, addr, packet, header_len, tcp_hdr, bseq, payload, effective_split_pos, st->wssize, eff_seqovl);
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
    ULONGLONG now = GetTickCount64();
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
    slot->created_tick = GetTickCount64();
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
        if (opt_type == 1) { /* NOP: RFC 791 copied bit is 0, never copied to frag2 */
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

    /* BDPI-034: не перефрагментируем уже фрагментированные IPv4-пакеты (MF=1 или FragOff!=0) */
    if (((packet[6] & 0x3Fu) != 0) || packet[7] != 0) {
        return 0;
    }

    UINT header_len = ip_header_len + udp_header_len;
    UINT udp_payload_len = packet_len - header_len;
    UINT frag1_ip_payload_len = udp_header_len + SPLIT;
    UINT frag2_ip_payload_len = udp_payload_len - SPLIT;
    UINT len1 = ip_header_len + frag1_ip_payload_len;

    memcpy(scratch_full, packet, packet_len);
    if (!WinDivertHelperCalcChecksums(scratch_full, packet_len, addr, 0)) {
        return 0;
    }

    UINT frag2_hdr_len = build_frag2_ipv4_header(scratch_full, ip_header_len, buf2);
    UINT len2 = frag2_hdr_len + frag2_ip_payload_len;

    if (len1 > 65535u || len2 > 65535u) {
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

    if (!WinDivertHelperCalcChecksums(buf1, len1, addr, WINDIVERT_HELPER_NO_UDP_CHECKSUM) ||
        !WinDivertHelperCalcChecksums(buf2, len2, addr, WINDIVERT_HELPER_NO_UDP_CHECKSUM)) {
        return 0;
    }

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

static SRWLOCK g_vpn_lock = SRWLOCK_INIT;
static ULONGLONG g_vpn_refresh_tick = 0;
static volatile LONG g_vpn_refresh_inflight = 0;
static DWORD g_known_non_vpn_if[128];
static int g_known_non_vpn_count = 0;

static void add_vpn_if_index_unique_local(DWORD *arr, int *count, DWORD idx, const char *label) {
    if (idx == 0) return;
    for (int i = 0; i < *count; ++i) {
        if (arr[i] == idx) return;
    }
    if (*count < MAX_VPN_IF_INDICES) {
        arr[(*count)++] = idx;
        LOG_I("VPN/TUN adapter detected (IfIdx=%lu, %s) -> auto-passthrough",
              (unsigned long)idx, label);
    }
}

static void refresh_vpn_if_indices(void) {
    DWORD new_vpn[MAX_VPN_IF_INDICES];
    int new_vpn_cnt = 0;
    DWORD new_non_vpn[128];
    int new_non_vpn_cnt = 0;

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
            add_vpn_if_index_unique_local(new_vpn, &new_vpn_cnt, cur->IfIndex, lbl);
            add_vpn_if_index_unique_local(new_vpn, &new_vpn_cnt, cur->Ipv6IfIndex, lbl);
        } else {
            if (cur->IfIndex != 0 && new_non_vpn_cnt < 128) {
                new_non_vpn[new_non_vpn_cnt++] = cur->IfIndex;
            }
            if (cur->Ipv6IfIndex != 0 && cur->Ipv6IfIndex != cur->IfIndex && new_non_vpn_cnt < 128) {
                new_non_vpn[new_non_vpn_cnt++] = cur->Ipv6IfIndex;
            }
        }
    }

    free(addrs);

    AcquireSRWLockExclusive(&g_vpn_lock);
    memcpy(g_vpn_if_indices, new_vpn, (size_t)new_vpn_cnt * sizeof(DWORD));
    g_vpn_if_count = new_vpn_cnt;
    memcpy(g_known_non_vpn_if, new_non_vpn, (size_t)new_non_vpn_cnt * sizeof(DWORD));
    g_known_non_vpn_count = new_non_vpn_cnt;
    g_vpn_refresh_tick = GetTickCount64();
    ReleaseSRWLockExclusive(&g_vpn_lock);
}

static DWORD WINAPI vpn_refresh_async_proc(LPVOID param) {
    (void)param;
    refresh_vpn_if_indices();
    InterlockedExchange(&g_vpn_refresh_inflight, 0);
    return 0;
}

static int is_vpn_if_index(DWORD if_idx) {
    int need_async_refresh = 0;
    AcquireSRWLockShared(&g_vpn_lock);
    for (int i = 0; i < g_vpn_if_count; ++i) {
        if (g_vpn_if_indices[i] == if_idx) {
            ReleaseSRWLockShared(&g_vpn_lock);
            return 1;
        }
    }
    for (int i = 0; i < g_known_non_vpn_count; ++i) {
        if (g_known_non_vpn_if[i] == if_idx) {
            ReleaseSRWLockShared(&g_vpn_lock);
            return 0;
        }
    }
    if ((GetTickCount64() - g_vpn_refresh_tick) >= 5000u) {
        need_async_refresh = 1;
    }
    ReleaseSRWLockShared(&g_vpn_lock);

    /* Обнаружен новый интерфейс после старта — обновляем список асинхронно, НЕ блокируя packet loop */
    if (need_async_refresh && InterlockedCompareExchange(&g_vpn_refresh_inflight, 1, 0) == 0) {
        if (!QueueUserWorkItem(vpn_refresh_async_proc, NULL, WT_EXECUTEDEFAULT)) {
            InterlockedExchange(&g_vpn_refresh_inflight, 0);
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
    if (!packet_fits_ip_mtu(orig_packet, total_len)) {
        return 0;
    }

    memcpy(out_buf, orig_packet, header_len);
    memcpy(out_buf + header_len, g_fake_udp_quic_payload, fake_payload_len);

    patch_ip_length_pre_parse(out_buf, total_len, 1);

    PWINDIVERT_IPHDR fip = NULL;
    PWINDIVERT_IPV6HDR fip6 = NULL;
    PWINDIVERT_UDPHDR fudp = NULL;
    if (!WinDivertHelperParsePacket(out_buf, total_len, &fip, &fip6, NULL, NULL, NULL,
                                    NULL, &fudp, NULL, NULL, NULL, NULL) ||
        (fip == NULL && fip6 == NULL) || fudp == NULL) {
        return 0;
    }

    if (fip != NULL) {
        fip->Length = htons((uint16_t)total_len);
        if (fake_ttl > 0) fip->TTL = fake_ttl;
    } else if (fip6 != NULL) {
        fip6->Length = htons((uint16_t)(total_len - 40));
        if (fake_ttl > 0) fip6->HopLimit = fake_ttl;
    }
    fudp->Length = htons((uint16_t)(8 + fake_payload_len));

    if (!WinDivertHelperCalcChecksums(out_buf, total_len, addr, 0)) {
        return 0;
    }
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

static int tg_voice_flow_should_fake(const uint8_t dst_addr[16], uint8_t is_ipv6, uint16_t dst_port) {
    typedef struct {
        uint8_t   addr[16];
        uint8_t   is_ipv6;
        uint16_t  port;
        uint16_t  count;
        ULONGLONG tick;
    } tg_udp_slot_t;
    static tg_udp_slot_t slots[32];
    static int cursor = 0;

    ULONGLONG now = GetTickCount64();
    size_t addr_len = is_ipv6 ? 16u : 4u;
    for (int i = 0; i < 32; i++) {
        if (slots[i].is_ipv6 == is_ipv6 && slots[i].port == dst_port &&
            slots[i].count > 0 && memcmp(slots[i].addr, dst_addr, addr_len) == 0) {
            if (now - slots[i].tick > 10000ULL) {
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
    memset(&slots[cursor], 0, sizeof(slots[cursor]));
    memcpy(slots[cursor].addr, dst_addr, addr_len);
    slots[cursor].is_ipv6 = is_ipv6;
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
                            PWINDIVERT_UDPHDR orig_udp,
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

    PWINDIVERT_UDPHDR udp = NULL;
    if (orig_udp != NULL && (const uint8_t *)orig_udp >= packet) {
        UINT udp_off = (UINT)((const uint8_t *)orig_udp - packet);
        if (udp_off + 8u <= packet_len) {
            udp = (PWINDIVERT_UDPHDR)(g_work_buf2 + udp_off);
        }
    }
    if (udp == NULL) {
        PWINDIVERT_IPHDR ip = NULL;
        PWINDIVERT_IPV6HDR ip6 = NULL;
        if (!WinDivertHelperParsePacket(g_work_buf2, total_len, &ip, &ip6, NULL, NULL, NULL,
                                        NULL, &udp, NULL, NULL, NULL, NULL) ||
            (ip == NULL && ip6 == NULL) || udp == NULL) {
            if (!WinDivertSend(divert, packet, packet_len, NULL, addr)) {
                LOG_W("WinDivertSend (UDP padded fallback) failed, error=%lu", (unsigned long)GetLastError());
            }
            return;
        }
    }

    uint16_t old_ulen = ntohs(udp->Length);
    if (old_ulen <= (uint16_t)(65535u - pad_inc)) {
        udp->Length = htons((uint16_t)(old_ulen + pad_inc));
    }

    if (!WinDivertHelperCalcChecksums(g_work_buf2, total_len, addr, 0)) {
        if (!WinDivertSend(divert, packet, packet_len, NULL, addr)) {
            LOG_W("WinDivertSend (UDP padded checksum fallback) failed, error=%lu", (unsigned long)GetLastError());
        }
        return;
    }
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
    char      domain[128];
    int       strat_idx;
    int       fail_count;
    ULONGLONG last_fail_tick;
    uint8_t   active;
} circular_domain_t;

typedef struct {
    uint8_t   dst_addr[16];
    uint8_t   is_ipv6;
    uint16_t  src_port;
    uint16_t  dst_port;
    uint32_t  last_seq;
    ULONGLONG tick;
    char      domain[128];
    uint8_t   active;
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
            s.fooling = (fooling_flags_t)(FOOL_BADSUM | FOOL_BADTS);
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
    ULONGLONG now = GetTickCount64();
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
    if (now - d->last_fail_tick > 15000ULL) {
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

static int circular_on_outbound_ch(const char *domain, const uint8_t dst_addr[16], uint8_t is_ipv6,
                                   uint16_t src_port, uint16_t dst_port, uint32_t seq) {
    int rotated = 0, new_idx = 0, cur_idx = 0;
    ULONGLONG now = GetTickCount64();
    size_t addr_len = is_ipv6 ? 16u : 4u;

    AcquireSRWLockExclusive(&g_circ_lock);
    /* Проверяем ретрансмит ClientHello по тому же потоку и SeqNum (IPv4 + IPv6) */
    int flow_idx = -1;
    for (int i = 0; i < CIRCULAR_MAX_FLOWS; i++) {
        if (g_circ_flows[i].active &&
            g_circ_flows[i].is_ipv6 == is_ipv6 &&
            g_circ_flows[i].src_port == src_port &&
            g_circ_flows[i].dst_port == dst_port &&
            memcmp(g_circ_flows[i].dst_addr, dst_addr, addr_len) == 0) {
            flow_idx = i;
            if (g_circ_flows[i].last_seq == seq && (now - g_circ_flows[i].tick) < 12000ULL) {
                circular_mark_failure_locked(domain, "retransmit", &rotated, &new_idx);
            }
            break;
        }
    }
    if (flow_idx < 0) {
        flow_idx = g_circ_flow_cursor;
        g_circ_flow_cursor = (g_circ_flow_cursor + 1) % CIRCULAR_MAX_FLOWS;
    }
    memset(g_circ_flows[flow_idx].dst_addr, 0, sizeof(g_circ_flows[flow_idx].dst_addr));
    memcpy(g_circ_flows[flow_idx].dst_addr, dst_addr, addr_len);
    g_circ_flows[flow_idx].is_ipv6 = is_ipv6;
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

static void circular_on_inbound_rst(const uint8_t src_addr[16], uint8_t is_ipv6,
                                    uint16_t src_port, uint16_t dst_port) {
    char dom[128] = {0};
    int rotated = 0, new_idx = 0;
    ULONGLONG now = GetTickCount64();
    size_t addr_len = is_ipv6 ? 16u : 4u;

    AcquireSRWLockExclusive(&g_circ_lock);
    for (int i = 0; i < CIRCULAR_MAX_FLOWS; i++) {
        if (g_circ_flows[i].active &&
            g_circ_flows[i].is_ipv6 == is_ipv6 &&
            g_circ_flows[i].dst_port == src_port &&
            g_circ_flows[i].src_port == dst_port &&
            memcmp(g_circ_flows[i].dst_addr, src_addr, addr_len) == 0 &&
            (now - g_circ_flows[i].tick) < 6000ULL) {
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

int engine_lua_has_tls_hook(void) {
    return lua_engine_has_tls_hook();
}

int engine_lua_has_udp_hook(void) {
    return lua_engine_has_udp_hook();
}

void engine_lua_set_suspended(int suspended) {
    lua_engine_set_suspended(suspended);
}

static void engine_build_windivert_filter(const strategy_t *strat,
                                          int lua_has_tls, int lua_has_udp,
                                          char *out_buf, size_t out_cap) {
    const int need_syn     = (strat->method == DESYNC_SYNDATA || strat->syndata_on_syn || strat->wssize_scale > 0);
    const int need_autottl = (strat->autottl_delta > 0 || strat->auto_circular || lua_has_tls);
    const int need_rst     = (strat->auto_circular != 0);
    const int need_wg      = (strat->wgobfs != 0 || lua_has_udp);

    /* !loopback исключает перехват 127.0.0.1/::1 (вкл. локальный Telegram SOCKS5 Proxy) */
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
        _snprintf_s(out_buf, out_cap, _TRUNCATE,
                    "!loopback and ((outbound and (%s or %s)) or (inbound and tcp.SrcPort == 443 and ((tcp.Syn and tcp.Ack) or tcp.Rst)))",
                    tcp_out, udp_out);
    } else if (need_autottl) {
        _snprintf_s(out_buf, out_cap, _TRUNCATE,
                    "!loopback and ((outbound and (%s or %s)) or (inbound and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack))",
                    tcp_out, udp_out);
    } else {
        _snprintf_s(out_buf, out_cap, _TRUNCATE,
                    "!loopback and outbound and (%s or %s)", tcp_out, udp_out);
    }
}

static DWORD WINAPI engine_thread_proc(LPVOID param) {
    engine_start_ctx_t *start_ctx = (engine_start_ctx_t *)param;

    ensure_fast_defaults_synced();

    /* Динамически собираем точный WinDivert-фильтр (!loopback + TCP:443 + UDP + Lua hooks) */
    char filter[1024];
    engine_build_windivert_filter(&g_strategy,
                                  lua_engine_has_tls_hook(),
                                  lua_engine_has_udp_hook(),
                                  filter, sizeof(filter));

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

    int consec_recv_errs = 0;
    ULONGLONG last_recv_err_log = 0;

    while (InterlockedCompareExchange(&g_running, 0, 0) != 0) {
        UINT recv_len = 0;
        UINT addr_len = (UINT)sizeof(g_rx_addrs);
        if (!WinDivertRecvEx(divert, g_rx_packet, sizeof(g_rx_packet), &recv_len, 0,
                             g_rx_addrs, &addr_len, NULL)) {
            if (InterlockedCompareExchange(&g_running, 0, 0) == 0) break;
            DWORD err = GetLastError();
            if (err == ERROR_NO_DATA || err == ERROR_OPERATION_ABORTED) break;
            if (err == ERROR_INVALID_HANDLE || err == ERROR_BAD_DEVICE || err == ERROR_DEVICE_REMOVED) {
                LOG_E("WinDivertRecvEx fatal error=%lu, stopping engine loop", (unsigned long)err);
                InterlockedExchange(&g_running, 0);
                break;
            }
            consec_recv_errs++;
            ULONGLONG now = GetTickCount64();
            if (now - last_recv_err_log >= 2000ULL) {
                last_recv_err_log = now;
                LOG_W("WinDivertRecvEx error=%lu (consec=%d)", (unsigned long)err, consec_recv_errs);
            }
            if (consec_recv_errs >= 50) Sleep(20);
            else if (consec_recv_errs >= 5) Sleep(1);
            continue;
        }
        consec_recv_errs = 0;

        UINT pkt_count = addr_len / (UINT)sizeof(WINDIVERT_ADDRESS);
        if (pkt_count == 0 && recv_len > 0) pkt_count = 1;

        uint8_t *cur_pkt = g_rx_packet;
        UINT rem_len = recv_len;

        for (UINT pkt_idx = 0; pkt_idx < pkt_count && rem_len > 0; ++pkt_idx) {
            WINDIVERT_ADDRESS addr = g_rx_addrs[pkt_idx];
            PWINDIVERT_IPHDR ip_hdr = NULL;
            PWINDIVERT_IPV6HDR ip6_hdr = NULL;
            PWINDIVERT_TCPHDR tcp_hdr = NULL;
            PWINDIVERT_UDPHDR udp_hdr = NULL;
            PVOID payload = NULL;
            UINT payload_len = 0;
            PVOID next_pkt = NULL;
            UINT next_len = 0;

            BOOL parsed = WinDivertHelperParsePacket(cur_pkt, rem_len, &ip_hdr, &ip6_hdr, NULL, NULL, NULL,
                                                     &tcp_hdr, &udp_hdr, &payload, &payload_len,
                                                     &next_pkt, &next_len);
            UINT packet_len = (next_pkt != NULL && (const uint8_t *)next_pkt > cur_pkt)
                ? (UINT)((const uint8_t *)next_pkt - cur_pkt)
                : rem_len;

            uint8_t *pkt = cur_pkt;
            cur_pkt = (uint8_t *)next_pkt;
            rem_len = next_len;

            if (!parsed) {
                if (!WinDivertSend(divert, pkt, packet_len, NULL, &addr)) {
                    LOG_W("WinDivertSend (unparsed passthrough) failed, error=%lu", (unsigned long)GetLastError());
                }
                if (cur_pkt == NULL) break;
                continue;
            }

            /* VPN/TUN passthrough проверяем ДО обработки inbound SYN-ACK, чтобы VPN не загрязнял g_hop_cache */
            if (is_vpn_if_index(addr.Network.IfIdx) ||
                (ip_hdr != NULL && (is_vpn_tun_src_ip(ip_hdr->SrcAddr) || is_vpn_tun_src_ip(ip_hdr->DstAddr)))) {
                if (!g_vpn_passthrough_logged) {
                    LOG_W("Detected VPN/TUN traffic (IfIdx=%lu) - passing through untouched",
                          (unsigned long)addr.Network.IfIdx);
                    g_vpn_passthrough_logged = 1;
                }
                if (!WinDivertSend(divert, pkt, packet_len, NULL, &addr)) {
                    LOG_W("WinDivertSend (VPN passthrough) failed, error=%lu", (unsigned long)GetLastError());
                }
                continue;
            }

            if (!addr.Outbound) {
                if (tcp_hdr != NULL) {
                    if (ip_hdr != NULL) {
                        if (tcp_hdr->Syn && tcp_hdr->Ack) {
                            hop_cache_record(ip_hdr->SrcAddr, ip_hdr->TTL);
                        } else if (tcp_hdr->Rst && g_strategy.auto_circular) {
                            uint8_t src_key[16];
                            memset(src_key, 0, sizeof(src_key));
                            memcpy(src_key, &ip_hdr->SrcAddr, 4u);
                            circular_on_inbound_rst(src_key, 0, tcp_hdr->SrcPort, tcp_hdr->DstPort);
                        }
                    } else if (ip6_hdr != NULL) {
                        if (tcp_hdr->Syn && tcp_hdr->Ack) {
                            hop6_cache_record(ip6_hdr->SrcAddr, ip6_hdr->HopLimit);
                        } else if (tcp_hdr->Rst && g_strategy.auto_circular) {
                            uint8_t src_key[16];
                            memcpy(src_key, ip6_hdr->SrcAddr, 16u);
                            circular_on_inbound_rst(src_key, 1, tcp_hdr->SrcPort, tcp_hdr->DstPort);
                        }
                    }
                }
                if (!WinDivertSend(divert, pkt, packet_len, NULL, &addr)) {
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
                        if (!WinDivertSend(divert, pkt, packet_len, NULL, &addr)) {
                            LOG_W("WinDivertSend (Lua UDP pass) failed, error=%lu", (unsigned long)GetLastError());
                        }
                        continue;
                    } else if (l_act == LUA_ACT_UDP_FAKE) {
                        UINT header_len = (UINT)((const uint8_t*)payload - pkt);
                        if (l_reps > 0) {
                            send_fake_udp_voice(divert, &addr, pkt, header_len, l_ttl, l_reps);
                        }
                        send_udp_padded(divert, &addr, pkt, packet_len, udp_hdr, l_pad);
                        InterlockedIncrement64(&g_stat_packets_modified);
                        continue;
                    }
                }

                /* WireGuard handshake obfuscation (wgobfs) */
                if (g_strategy.wgobfs && is_wg_pkt) {
                    UINT header_len = (UINT)((const uint8_t*)payload - pkt);
                    uint8_t wg_ttl = resolve_effective_fake_ttl_ex(&g_strategy, ip_hdr, ip6_hdr);
                    send_fake_udp_voice(divert, &addr, pkt, header_len, wg_ttl, 4);
                    if (!WinDivertSend(divert, pkt, packet_len, NULL, &addr)) {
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
                                UINT ip_header_len = (UINT)((const uint8_t*)udp_hdr - pkt);
                                send_udp_fragmented(divert, &addr, pkt, packet_len, ip_header_len);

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
                        } else if (g_strategy.quic_mode == QUIC_PASS && g_strategy.udplen_inc > 0) {
                            /* RFC 9000: QUIC Initial безопасно допускает trailing padding; в отличие от SRTP/DTLS! */
                            send_udp_padded(divert, &addr, pkt, packet_len, udp_hdr, g_strategy.udplen_inc);
                            InterlockedIncrement64(&g_stat_packets_modified);
                            continue;
                        }
                    }
                } else if (g_strategy.method != DESYNC_NONE && payload != NULL) {
                    const int is_tg_voice_port = ((udp_dst_port >= 596 && udp_dst_port <= 599) ||
                                                  udp_dst_port == 1400 || udp_dst_port == 3478);
                    const int is_voip_sig = is_discord_voice_or_stun((const uint8_t*)payload, payload_len);
                    uint8_t udp_dst_key[16];
                    memset(udp_dst_key, 0, sizeof(udp_dst_key));
                    uint8_t udp_is_v6 = 0;
                    if (ip_hdr != NULL) {
                        memcpy(udp_dst_key, &ip_hdr->DstAddr, 4u);
                    } else if (ip6_hdr != NULL) {
                        udp_is_v6 = 1;
                        memcpy(udp_dst_key, ip6_hdr->DstAddr, 16u);
                    }
                    const int is_tg_reflector_init = (is_tg_voice_port && !is_voip_sig && payload_len >= 16 &&
                                                      tg_voice_flow_should_fake(udp_dst_key, udp_is_v6, udp_dst_port));
                    if (is_voip_sig || is_tg_reflector_init) {
                        UINT header_len = (UINT)((const uint8_t*)payload - pkt);
                        uint8_t fake_reps = is_tg_reflector_init ? 4u : 6u;
                        uint8_t udp_fake_ttl = is_tg_voice_port ? resolve_effective_fake_ttl_ex(&g_strategy, ip_hdr, ip6_hdr) : 0u;
                        send_fake_udp_voice(divert, &addr, pkt, header_len, udp_fake_ttl, fake_reps);
                        /* НЕ применяем udplen_inc к DTLS/SRTP/STUN/Discord IP-Discovery — дописывание байтов ломает AEAD/SRTP и длины! */
                        if (!WinDivertSend(divert, pkt, packet_len, NULL, &addr)) {
                            LOG_W("WinDivertSend (VoIP/Stream real) failed, error=%lu", (unsigned long)GetLastError());
                        }
                        InterlockedIncrement64(&g_stat_packets_modified);
                        {
                            static ULONGLONG s_last_udp_log = 0;
                            ULONGLONG now = GetTickCount64();
                            if (now - s_last_udp_log >= 1000ULL) {
                                s_last_udp_log = now;
                                const uint8_t *upl = (const uint8_t*)payload;
                                const char *kind = is_tg_reflector_init ? "Reflector-Init" :
                                                   (upl[0] == 0x16) ? "DTLS-Stream" :
                                                   (payload_len == 74 || payload_len == 70) ? "IP-Discovery" : "STUN";
                                const char *svc = is_tg_voice_port ? "Telegram Voice" : "Discord";
                                LOG_I("%s %s UDP:%u (%uB) -> %ux QUIC-fake",
                                      svc, kind, (unsigned)udp_dst_port, (unsigned)payload_len, (unsigned)fake_reps);
                            }
                        }
                        continue;
                    }
                }

                if (!WinDivertSend(divert, pkt, packet_len, NULL, &addr)) {
                    LOG_W("WinDivertSend (UDP passthrough) failed, error=%lu", (unsigned long)GetLastError());
                }
                continue;
            }

            int handled = 0;

            /* BDPI-013: при --wssize=W:S патчим TCP Window Scale (Kind=3) на исходящем SYN */
            if (g_strategy.wssize_scale > 0 && tcp_hdr != NULL && tcp_hdr->Syn && !tcp_hdr->Ack && payload_len == 0) {
                if (apply_wssize_scale_to_syn(pkt, packet_len, tcp_hdr, g_strategy.wssize_scale, &addr)) {
                    InterlockedIncrement64(&g_stat_packets_modified);
                }
            }

            /* SYNDATA всегда ограничиваем только ipset (ip_range_contains), даже при --all-domains,
             * чтобы фейковые SYN+data никогда не роняли обычный трафик на мобильных раздачах и CGNAT. */
            if ((g_strategy.method == DESYNC_SYNDATA || g_strategy.syndata_on_syn) &&
                tcp_hdr != NULL && tcp_hdr->Syn && !tcp_hdr->Ack && payload_len == 0 &&
                ip_hdr != NULL && ip_range_contains(ip_hdr->DstAddr)) {

                UINT header_len = (payload != NULL) ? (UINT)((const uint8_t*)payload - pkt) : packet_len;
                uint8_t reps = g_strategy.repeats > 0 ? g_strategy.repeats : 1;
                uint8_t eff_ttl = 0;
                fooling_flags_t syn_fool = FOOL_NONE;
                resolve_syndata_params(&g_strategy, ip_hdr, &eff_ttl, &syn_fool);

                if (hotpath_log_allow()) {
                    LOG_I("SYNDATA matched on SYN: sending %u fake SYN+data (ttl=%u fooling=0x%x)",
                          (unsigned)reps, (unsigned)eff_ttl, (unsigned)syn_fool);
                }

                send_fake_syndata(divert, &addr, pkt, header_len, tcp_hdr,
                                  eff_ttl, syn_fool, reps);

                if (!WinDivertSend(divert, pkt, packet_len, NULL, &addr)) {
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
                                    divert, &addr, pkt, packet_len, ip_hdr, ip6_hdr, tcp_hdr,
                                    pl, payload_len, sni_offset, sni_len, 1, hostname, &lua_strat);
                            }
                        }

                        if (!lua_handled && domain_matched) {
                            strategy_t active_strat = g_strategy;
                            if (g_strategy.auto_circular) {
                                int cidx = circular_on_outbound_ch(hostname, dst_addr_key, is_ipv6,
                                                                   tcp_hdr->SrcPort, tcp_hdr->DstPort,
                                                                   ntohl(tcp_hdr->SeqNum));
                                active_strat = circular_build_strategy(cidx, &g_strategy);
                            }
                            handled = apply_strategy_to_segment(
                                divert, &addr, pkt, packet_len, ip_hdr, ip6_hdr, tcp_hdr,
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
                                    divert, &addr, pkt, packet_len, ip_hdr, ip6_hdr, tcp_hdr,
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

                            /* BDPI-036: вызываем Lua hook на 2-м сегменте PQ ClientHello ДО проверки hostlist,
                             * полностью согласованно с односегментным ClientHello! */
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
                                        divert, &addr, pkt, packet_len, ip_hdr, ip6_hdr, tcp_hdr,
                                        pl, payload_len, local_sni_off, local_sni_len, 0, hostname, &lua_strat);
                                }
                            }
                            if (!seg2_lua_handled && (seg2_matched || slot->ip_matched)) {
                                strategy_t seg2_strat = g_strategy;
                                if (g_strategy.auto_circular) {
                                    int cidx = circular_on_outbound_ch(hostname, dst_addr_key, is_ipv6,
                                                                       tcp_hdr->SrcPort, tcp_hdr->DstPort,
                                                                       ntohl(tcp_hdr->SeqNum));
                                    seg2_strat = circular_build_strategy(cidx, &g_strategy);
                                }
                                handled = apply_strategy_to_segment(
                                    divert, &addr, pkt, packet_len, ip_hdr, ip6_hdr, tcp_hdr,
                                    pl, payload_len, local_sni_off, local_sni_len, 0, hostname, &seg2_strat);
                            }
                            slot->active = 0;
                        } else if (slot->collected >= slot->total_expected || slot->collected >= TLS_FRAG_BUF_SIZE) {
                            if (slot->ip_matched) {
                                handled = apply_strategy_to_segment(
                                    divert, &addr, pkt, packet_len, ip_hdr, ip6_hdr, tcp_hdr,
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
                if (!WinDivertSend(divert, pkt, packet_len, NULL, &addr)) {
                    LOG_W("WinDivertSend (passthrough) failed, error=%lu", (unsigned long)GetLastError());
                }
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
    memset(g_hop6_cache, 0, sizeof(g_hop6_cache));
    memset(g_tls_slots, 0, sizeof(g_tls_slots));
    g_hop_cache_cursor = 0;
    g_hop6_cache_cursor = 0;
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

static int engine_resolve_host_any(const char *host, char *out_ip, int out_ip_len) {
    if (!host || !out_ip || out_ip_len <= 0) return 0;
    out_ip[0] = '\0';

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 0;

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, "443", &hints, &res);
    int ok = 0;
    if (rc == 0 && res != NULL) {
        /* Предпочитаем IPv4 если есть, иначе принимаем IPv6 (поддержка IPv6-only хостов, BDPI-033) */
        struct addrinfo *chosen = NULL;
        for (struct addrinfo *cur = res; cur != NULL; cur = cur->ai_next) {
            if (cur->ai_family == AF_INET) { chosen = cur; break; }
            if (cur->ai_family == AF_INET6 && chosen == NULL) chosen = cur;
        }
        if (chosen != NULL) {
            if (chosen->ai_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)chosen->ai_addr;
                if (InetNtopA(AF_INET, &sin->sin_addr, out_ip, (DWORD)out_ip_len) != NULL) ok = 1;
            } else if (chosen->ai_family == AF_INET6) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)chosen->ai_addr;
                if (InetNtopA(AF_INET6, &sin6->sin6_addr, out_ip, (DWORD)out_ip_len) != NULL) ok = 1;
            }
        }
        freeaddrinfo(res);
    }

    WSACleanup();
    return ok;
}

static int is_dns_sinkhole_ip(const char *ip) {
    if (!ip || ip[0] == '\0') return 1;
    if (strcmp(ip, "0.0.0.0") == 0) return 1;
    if (strncmp(ip, "127.", 4) == 0) return 1;
    if (strncmp(ip, "10.", 3) == 0) return 1;
    if (strncmp(ip, "169.254.", 8) == 0) return 1;
    if (strcmp(ip, "::") == 0 || strcmp(ip, "::1") == 0) return 1;
    if (_strnicmp(ip, "::ffff:127.", 11) == 0 || _strnicmp(ip, "::ffff:0.0.0.0", 14) == 0) return 1;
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

    ULONGLONG startTick = GetTickCount64();

    /* Быстрый пре-чек DNS (IPv4 + IPv6): сразу ловим подмену DNS провайдером (0.0.0.0 / 127.x / 10.x / ::1) или NXDOMAIN */
    char resolved_ip[64] = {0};
    if (!engine_resolve_host_any(hostname, resolved_ip, (int)sizeof(resolved_ip)) ||
        is_dns_sinkhole_ip(resolved_ip)) {
        res.ok = 0;
        res.status = PROBE_ERR_DNS;
        res.latency_ms = (int)(GetTickCount64() - startTick);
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
        res.latency_ms = (int)(GetTickCount64() - startTick);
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
                    if ((GetTickCount64() - startTick) > (ULONGLONG)timeout_ms + 1500ULL) {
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
    res.latency_ms = (int)(GetTickCount64() - startTick);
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

static SRWLOCK g_http_lock = SRWLOCK_INIT;
static volatile LONG g_http_cancel = 0;
static HINTERNET g_active_http_inet = NULL;
static HINTERNET g_active_http_url  = NULL;

void engine_cancel_http(void) {
    InterlockedExchange(&g_http_cancel, 1);
    AcquireSRWLockExclusive(&g_http_lock);
    HINTERNET u = g_active_http_url;
    HINTERNET i = g_active_http_inet;
    g_active_http_url = NULL;
    g_active_http_inet = NULL;
    ReleaseSRWLockExclusive(&g_http_lock);
    if (u) InternetCloseHandle(u);
    if (i) InternetCloseHandle(i);
}

void engine_reset_http_cancel(void) {
    InterlockedExchange(&g_http_cancel, 0);
}

int engine_http_get_text(const char *url, int timeout_ms, char **out_buf, size_t *out_len) {
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    if (!url || url[0] == '\0' || !out_buf) return 0;
    if (InterlockedCompareExchange(&g_http_cancel, 0, 0) != 0) return 0;

    if (timeout_ms < 2000) timeout_ms = 2000;
    if (timeout_ms > 60000) timeout_ms = 60000;
    const ULONGLONG start_tick = GetTickCount64();
    const ULONGLONG total_deadline = (ULONGLONG)timeout_ms * 3u;

    HINTERNET hInternet = InternetOpenA("BypassDPI-ListUpdater/3.2",
                                        INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    if (!hInternet) return 0;

    AcquireSRWLockExclusive(&g_http_lock);
    if (InterlockedCompareExchange(&g_http_cancel, 0, 0) != 0) {
        ReleaseSRWLockExclusive(&g_http_lock);
        InternetCloseHandle(hInternet);
        return 0;
    }
    g_active_http_inet = hInternet;
    ReleaseSRWLockExclusive(&g_http_lock);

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
        AcquireSRWLockExclusive(&g_http_lock);
        if (g_active_http_inet == hInternet) g_active_http_inet = NULL;
        else hInternet = NULL;
        ReleaseSRWLockExclusive(&g_http_lock);
        if (hInternet) InternetCloseHandle(hInternet);
        return 0;
    }

    AcquireSRWLockExclusive(&g_http_lock);
    if (InterlockedCompareExchange(&g_http_cancel, 0, 0) != 0) {
        if (g_active_http_inet == hInternet) g_active_http_inet = NULL;
        else hInternet = NULL;
        ReleaseSRWLockExclusive(&g_http_lock);
        InternetCloseHandle(hUrl);
        if (hInternet) InternetCloseHandle(hInternet);
        return 0;
    }
    g_active_http_url = hUrl;
    ReleaseSRWLockExclusive(&g_http_lock);

    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    int hdr_ok = (HttpQueryInfoA(hUrl, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
                                 &status_code, &status_size, NULL) &&
                  status_code >= 200 && status_code < 300);

    size_t cap = 65536;
    size_t len = 0;
    char *buf = hdr_ok ? (char *)malloc(cap) : NULL;

    const size_t kMaxBytes = 16u * 1024u * 1024u;
    int ok = (hdr_ok && buf != NULL) ? 1 : 0;
    while (ok) {
        if (InterlockedCompareExchange(&g_http_cancel, 0, 0) != 0 ||
            (GetTickCount64() - start_tick) >= total_deadline) {
            ok = 0;
            break;
        }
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

    AcquireSRWLockExclusive(&g_http_lock);
    if (g_active_http_url == hUrl) g_active_http_url = NULL;
    else hUrl = NULL;
    if (g_active_http_inet == hInternet) g_active_http_inet = NULL;
    else hInternet = NULL;
    ReleaseSRWLockExclusive(&g_http_lock);

    if (hUrl) InternetCloseHandle(hUrl);
    if (hInternet) InternetCloseHandle(hInternet);

    if (!ok || len == 0 || len >= cap) {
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

static void sha256_bytes_to_hex(const uint8_t digest[32], char *out_hex, size_t out_cap) {
    static const char kHex[] = "0123456789abcdef";
    if (!out_hex || out_cap < 65) return;
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2]     = kHex[(digest[i] >> 4) & 0x0Fu];
        out_hex[i * 2 + 1] = kHex[digest[i] & 0x0Fu];
    }
    out_hex[64] = '\0';
}

int engine_sha256_file(const wchar_t *path, char *out_sha256_hex, size_t out_sha256_cap) {
    if (!path || !path[0] || !out_sha256_hex || out_sha256_cap < 65) return 0;
    out_sha256_hex[0] = '\0';

    HANDLE hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return 0;

    BY_HANDLE_FILE_INFORMATION fi;
    if (!GetFileInformationByHandle(hFile, &fi) || (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(hFile);
        return 0;
    }

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD obj_len = 0, cb_res = 0;
    uint8_t *hash_obj = NULL;
    uint8_t *io_buf = NULL;
    int ok = 0;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 &&
        BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb_res, 0) == 0 &&
        obj_len > 0 && obj_len <= 65536u) {
        hash_obj = (uint8_t *)malloc(obj_len);
        io_buf = (uint8_t *)malloc(32768u);
        if (hash_obj && io_buf &&
            BCryptCreateHash(hAlg, &hHash, hash_obj, obj_len, NULL, 0, 0) == 0) {
            ok = 1;
            for (;;) {
                DWORD rd = 0;
                if (!ReadFile(hFile, io_buf, 32768u, &rd, NULL)) { ok = 0; break; }
                if (rd == 0) break;
                if (BCryptHashData(hHash, io_buf, rd, 0) != 0) { ok = 0; break; }
            }
            if (ok) {
                uint8_t digest[32];
                if (BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0) {
                    sha256_bytes_to_hex(digest, out_sha256_hex, out_sha256_cap);
                } else {
                    ok = 0;
                }
            }
        }
    }

    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg)  BCryptCloseAlgorithmProvider(hAlg, 0);
    free(hash_obj);
    free(io_buf);
    CloseHandle(hFile);
    return ok;
}

int engine_http_download_file(const char *url, const wchar_t *dest_path, int timeout_ms,
                              size_t max_bytes, char *out_sha256_hex, size_t out_sha256_cap) {
    if (out_sha256_hex && out_sha256_cap > 0) out_sha256_hex[0] = '\0';
    if (!url || _strnicmp(url, "https://", 8) != 0 || !dest_path || !dest_path[0]) return 0;
    if (timeout_ms <= 0) timeout_ms = 30000;
    if (max_bytes == 0 || max_bytes > 128u * 1024u * 1024u) max_bytes = 64u * 1024u * 1024u;
    if (InterlockedCompareExchange(&g_http_cancel, 0, 0) != 0) return 0;

    ULONGLONG start_tick = GetTickCount64();
    ULONGLONG total_deadline = (ULONGLONG)timeout_ms * 4ULL;
    if (total_deadline < 30000ULL) total_deadline = 30000ULL;

    HINTERNET hInternet = InternetOpenA("BypassDPI-Updater/3.2",
                                        INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    if (!hInternet) return 0;

    AcquireSRWLockExclusive(&g_http_lock);
    if (InterlockedCompareExchange(&g_http_cancel, 0, 0) != 0) {
        ReleaseSRWLockExclusive(&g_http_lock);
        InternetCloseHandle(hInternet);
        return 0;
    }
    g_active_http_inet = hInternet;
    ReleaseSRWLockExclusive(&g_http_lock);

    InternetSetOptionA(hInternet, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout_ms, sizeof(timeout_ms));
    InternetSetOptionA(hInternet, INTERNET_OPTION_SEND_TIMEOUT, &timeout_ms, sizeof(timeout_ms));
    InternetSetOptionA(hInternet, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout_ms, sizeof(timeout_ms));

    DWORD flags = INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD | INTERNET_FLAG_PRAGMA_NOCACHE |
                  INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_UI;
    HINTERNET hUrl = InternetOpenUrlA(hInternet, url, "Accept: application/octet-stream,*/*\r\n", 38, flags, 0);
    if (!hUrl) {
        AcquireSRWLockExclusive(&g_http_lock);
        if (g_active_http_inet == hInternet) g_active_http_inet = NULL;
        else hInternet = NULL;
        ReleaseSRWLockExclusive(&g_http_lock);
        if (hInternet) InternetCloseHandle(hInternet);
        return 0;
    }

    AcquireSRWLockExclusive(&g_http_lock);
    if (InterlockedCompareExchange(&g_http_cancel, 0, 0) != 0) {
        if (g_active_http_inet == hInternet) g_active_http_inet = NULL;
        else hInternet = NULL;
        ReleaseSRWLockExclusive(&g_http_lock);
        InternetCloseHandle(hUrl);
        if (hInternet) InternetCloseHandle(hInternet);
        return 0;
    }
    g_active_http_url = hUrl;
    ReleaseSRWLockExclusive(&g_http_lock);

    DWORD status_code = 0, status_size = sizeof(status_code);
    int ok = (HttpQueryInfoA(hUrl, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
                             &status_code, &status_size, NULL) &&
              status_code >= 200 && status_code < 300) ? 1 : 0;

    HANDLE hFile = INVALID_HANDLE_VALUE;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    uint8_t *hash_obj = NULL;
    uint8_t *io_buf = NULL;
    size_t total_written = 0;

    if (ok) {
        hFile = CreateFileW(dest_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (hFile == INVALID_HANDLE_VALUE) {
            ok = 0;
        } else {
            BY_HANDLE_FILE_INFORMATION fi;
            if (!GetFileInformationByHandle(hFile, &fi) || (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                ok = 0;
            }
        }
    }

    if (ok) {
        DWORD obj_len = 0, cb_res = 0;
        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 &&
            BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb_res, 0) == 0 &&
            obj_len > 0 && obj_len <= 65536u) {
            hash_obj = (uint8_t *)malloc(obj_len);
            io_buf = (uint8_t *)malloc(32768u);
            if (!hash_obj || !io_buf || BCryptCreateHash(hAlg, &hHash, hash_obj, obj_len, NULL, 0, 0) != 0) {
                ok = 0;
            }
        } else {
            ok = 0;
        }
    }

    while (ok) {
        if (InterlockedCompareExchange(&g_http_cancel, 0, 0) != 0 ||
            (GetTickCount64() - start_tick) >= total_deadline) {
            ok = 0;
            break;
        }
        DWORD got = 0;
        if (!InternetReadFile(hUrl, io_buf, 32768u, &got)) {
            ok = 0;
            break;
        }
        if (got == 0) break;
        if (total_written + (size_t)got > max_bytes) {
            ok = 0;
            break;
        }
        DWORD wr = 0;
        if (!WriteFile(hFile, io_buf, got, &wr, NULL) || wr != got) {
            ok = 0;
            break;
        }
        if (BCryptHashData(hHash, io_buf, got, 0) != 0) {
            ok = 0;
            break;
        }
        total_written += (size_t)got;
    }

    if (ok && total_written > 0 && out_sha256_hex && out_sha256_cap >= 65) {
        uint8_t digest[32];
        if (BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0) {
            sha256_bytes_to_hex(digest, out_sha256_hex, out_sha256_cap);
        } else {
            ok = 0;
        }
    } else if (total_written == 0) {
        ok = 0;
    }

    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg)  BCryptCloseAlgorithmProvider(hAlg, 0);
    free(hash_obj);
    free(io_buf);
    if (hFile != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(hFile);
        CloseHandle(hFile);
        if (!ok) DeleteFileW(dest_path);
    }

    AcquireSRWLockExclusive(&g_http_lock);
    if (g_active_http_url == hUrl) g_active_http_url = NULL;
    else hUrl = NULL;
    if (g_active_http_inet == hInternet) g_active_http_inet = NULL;
    else hInternet = NULL;
    ReleaseSRWLockExclusive(&g_http_lock);

    if (hUrl) InternetCloseHandle(hUrl);
    if (hInternet) InternetCloseHandle(hInternet);
    return ok;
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
