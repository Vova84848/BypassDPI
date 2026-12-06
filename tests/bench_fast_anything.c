#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Подключаем engine.c напрямую для доступа к C11 и Rust fast-anything путям */
#include "../core/engine.c"

static volatile uint64_t g_bench_sink = 0;

static double qpc_seconds(LARGE_INTEGER start, LARGE_INTEGER end, LARGE_INTEGER freq) {
    return (double)(end.QuadPart - start.QuadPart) / (double)freq.QuadPart;
}

typedef void (*bench_fn_t)(int iters);

typedef struct {
    const char *name;
    bench_fn_t  c_fn;
    bench_fn_t  rust_fn;
    int         iters_per_round;
    int         ops_per_iter;
} bench_case_t;

/* -------------------- 1. Hostlist contains -------------------- */

static const char *g_bench_hosts[64] = {
    "youtube.com", "r2---sn-gvnuxaxjvh-n8vs.googlevideo.com", "gateway.discord.gg",
    "cdn.discordapp.com", "api.github.com", "raw.githubusercontent.com",
    "store.steampowered.com", "steamcommunity.com", "cdn.cloudflare.net",
    "speedtest.net", "twitch.tv", "usher.ttvnw.net", "vimeo.com", "sentry.io",
    "google.com", "gstatic.com", "ytimg.com", "ggpht.com", "discord.media",
    "example.com", "wikipedia.org", "reddit.com", "stackoverflow.com", "microsoft.com",
    "apple.com", "amazon.com", "netflix.com", "openai.com", "anthropic.com",
    "notyoutube.com", "fake-discord.com", "localhost",
    "sub.domain010.bench.net", "edge.domain045.bench.net", "a.b.domain099.bench.net",
    "cdn.domain120.bench.net", "api.domain150.bench.net", "img.domain190.bench.net",
    "video.domain210.bench.net", "auth.domain220.bench.net", "mail.google.com",
    "fonts.googleapis.com", "avatars.githubusercontent.com", "media.steampowered.com",
    "unknown1.invalid", "unknown2.invalid", "unknown3.invalid", "unknown4.invalid",
    "unknown5.invalid", "unknown6.invalid", "unknown7.invalid", "unknown8.invalid",
    "WWW.YOUTUBE.COM", "DISCORD.COM", "SUB.RUTRACKER.ORG", "CLIENT.STEAMSTATIC.COM",
    "x.domain001.bench.net", "y.domain077.bench.net", "z.domain144.bench.net",
    "q.domain199.bench.net", "w.notbench.net", "a.b.c.d.e.f.org",
    "static.twitchcdn.net", "player.vimeo.com"
};

static void setup_bench_hostlist(void) {
    static char buf[16000];
    size_t pos = 0;
    for (int i = 0; g_default_hostlist[i] != NULL; ++i) {
        int w = _snprintf_s(buf + pos, sizeof(buf) - pos, _TRUNCATE, "%s\n", g_default_hostlist[i]);
        if (w > 0) pos += (size_t)w;
    }
    for (int i = 0; i < 200; ++i) {
        int w = _snprintf_s(buf + pos, sizeof(buf) - pos, _TRUNCATE, "domain%03d.bench.net\n", i);
        if (w > 0) pos += (size_t)w;
    }
    engine_set_hostlist(buf);
}

static void bench_hostlist_c(int iters) {
    uint64_t acc = 0;
    for (int i = 0; i < iters; ++i) {
        for (int k = 0; k < 64; ++k) {
            acc += (uint64_t)c_hostlist_contains(g_bench_hosts[k]);
        }
    }
    g_bench_sink ^= acc;
}

static void bench_hostlist_rust(int iters) {
    uint64_t acc = 0;
    for (int i = 0; i < iters; ++i) {
        for (int k = 0; k < 64; ++k) {
            acc += (uint64_t)g_fast_bridge.hostlist_contains(g_bench_hosts[k]);
        }
    }
    g_bench_sink ^= acc;
}

/* -------------------- 2. IPv4 CIDR range contains -------------------- */

static uint32_t g_bench_ips_be[64];

static void setup_bench_ip_ranges(void) {
    static char buf[8192];
    size_t pos = 0;
    for (int i = 0; g_default_ip_ranges[i] != NULL; ++i) {
        int w = _snprintf_s(buf + pos, sizeof(buf) - pos, _TRUNCATE, "%s\n", g_default_ip_ranges[i]);
        if (w > 0) pos += (size_t)w;
    }
    for (int i = 0; i < 124; ++i) {
        int oct1 = 20 + ((i * 3) % 210);
        int oct2 = (i * 19) & 0xFF;
        int oct3 = (i * 16) & 0xF0;
        int w = _snprintf_s(buf + pos, sizeof(buf) - pos, _TRUNCATE, "%d.%d.%d.0/20\n", oct1, oct2, oct3);
        if (w > 0) pos += (size_t)w;
    }
    engine_set_ip_ranges(buf);

    uint32_t rng = 0xCAFEBABEu;
    for (int i = 0; i < 64; ++i) {
        if (i < 4) {
            g_bench_ips_be[i] = htonl(0xA29F8010u + (uint32_t)i); /* 162.159.128.x hit */
        } else if (i < 8) {
            g_bench_ips_be[i] = htonl(0x08080808u + (uint32_t)i); /* 8.8.8.x miss */
        } else {
            rng = rng * 1664525u + 1013904223u;
            g_bench_ips_be[i] = htonl(rng);
        }
    }
}

static void bench_ip_range_c(int iters) {
    uint64_t acc = 0;
    for (int i = 0; i < iters; ++i) {
        for (int k = 0; k < 64; ++k) {
            acc += (uint64_t)c_ip_range_contains(g_bench_ips_be[k]);
        }
    }
    g_bench_sink ^= acc;
}

static void bench_ip_range_rust(int iters) {
    uint64_t acc = 0;
    for (int i = 0; i < iters; ++i) {
        for (int k = 0; k < 64; ++k) {
            acc += (uint64_t)g_fast_bridge.ip_range_contains(g_bench_ips_be[k]);
        }
    }
    g_bench_sink ^= acc;
}

/* -------------------- 3. Hop cache lookup & record -------------------- */

static uint32_t g_bench_hop_ips[64];

static void setup_bench_hop_cache(void) {
    memset(g_hop_cache, 0, sizeof(g_hop_cache));
    g_hop_cache_cursor = 0;
    g_fast_bridge.hop_cache_clear();

    for (int i = 0; i < 64; ++i) {
        uint32_t ip_be = htonl(0x5DB8D800u + (uint32_t)(i * 17));
        g_bench_hop_ips[i] = ip_be;
        uint8_t ttl = (uint8_t)(48 + (i % 16));
        c_hop_cache_record(ip_be, ttl);
        g_fast_bridge.hop_cache_record(ip_be, ttl);
    }
}

static void bench_hop_lookup_c(int iters) {
    uint64_t acc = 0;
    uint8_t hops = 0;
    for (int i = 0; i < iters; ++i) {
        for (int k = 0; k < 64; ++k) {
            if (c_hop_cache_lookup(g_bench_hop_ips[k], &hops)) acc += hops;
        }
    }
    g_bench_sink ^= acc;
}

static void bench_hop_lookup_rust(int iters) {
    uint64_t acc = 0;
    uint8_t hops = 0;
    for (int i = 0; i < iters; ++i) {
        for (int k = 0; k < 64; ++k) {
            if (g_fast_bridge.hop_cache_lookup(g_bench_hop_ips[k], &hops)) acc += hops;
        }
    }
    g_bench_sink ^= acc;
}

static void bench_hop_record_c(int iters) {
    for (int i = 0; i < iters; ++i) {
        for (int k = 0; k < 64; ++k) {
            c_hop_cache_record(g_bench_hop_ips[k], (uint8_t)(52 + (k & 7)));
        }
    }
    g_bench_sink ^= (uint64_t)g_hop_cache[0].hops;
}

static void bench_hop_record_rust(int iters) {
    uint8_t hops = 0;
    for (int i = 0; i < iters; ++i) {
        for (int k = 0; k < 64; ++k) {
            g_fast_bridge.hop_cache_record(g_bench_hop_ips[k], (uint8_t)(52 + (k & 7)));
        }
    }
    g_fast_bridge.hop_cache_lookup(g_bench_hop_ips[0], &hops);
    g_bench_sink ^= hops;
}

/* -------------------- 4. Fused TLS ClientHello inspect -------------------- */

static uint8_t g_ch_miss[517];
static uint8_t g_non_ch[64];

static void setup_bench_tls(void) {
    memcpy(g_ch_miss, g_real_google_clienthello, sizeof(g_real_google_clienthello));
    /* Меняем "dl.google.com" на "dl.googly.org" (не входит в hostlist) */
    g_ch_miss[130] = 'y';
    g_ch_miss[132] = 'o';
    g_ch_miss[133] = 'r';
    g_ch_miss[134] = 'g';
    memset(g_non_ch, 0x17, sizeof(g_non_ch));
}

static void bench_tls_inspect_c(int iters) {
    uint64_t acc = 0;
    for (int i = 0; i < iters; ++i) {
        const uint8_t *pkt = (i & 1) ? g_real_google_clienthello : g_ch_miss;
        UINT plen = (UINT)sizeof(g_real_google_clienthello);
        if ((i & 7) == 7) {
            pkt = g_non_ch;
            plen = (UINT)sizeof(g_non_ch);
        }
        if (is_tls_client_hello(pkt, plen)) {
            UINT off = 0, len = 0;
            if (c_find_sni(pkt, plen, &off, &len)) {
                char hostname[128];
                UINT cl = (len < sizeof(hostname) - 1) ? len : sizeof(hostname) - 1;
                memcpy(hostname, pkt + off, cl);
                hostname[cl] = '\0';
                acc += (uint64_t)c_hostlist_contains(hostname);
            }
        }
    }
    g_bench_sink ^= acc;
}

static void bench_tls_inspect_rust(int iters) {
    uint64_t acc = 0;
    for (int i = 0; i < iters; ++i) {
        const uint8_t *pkt = (i & 1) ? g_real_google_clienthello : g_ch_miss;
        uint32_t plen = (uint32_t)sizeof(g_real_google_clienthello);
        if ((i & 7) == 7) {
            pkt = g_non_ch;
            plen = (uint32_t)sizeof(g_non_ch);
        }
        UINT off = 0, len = 0;
        uint32_t f = g_fast_bridge.inspect_tls_client_hello(pkt, plen, 0, (uint32_t *)&off, (uint32_t *)&len);
        acc += (uint64_t)((f & FA_TLS_DOMAIN_MATCHED) != 0);
    }
    g_bench_sink ^= acc;
}

/* -------------------- 5. Standalone find_sni -------------------- */

static void bench_find_sni_c(int iters) {
    uint64_t acc = 0;
    UINT off = 0, len = 0;
    for (int i = 0; i < iters; ++i) {
        if (c_find_sni(g_real_google_clienthello, (UINT)sizeof(g_real_google_clienthello), &off, &len)) {
            acc += off + len;
        }
    }
    g_bench_sink ^= acc;
}

static void bench_find_sni_rust(int iters) {
    uint64_t acc = 0;
    UINT off = 0, len = 0;
    for (int i = 0; i < iters; ++i) {
        if (g_fast_bridge.find_sni(g_real_google_clienthello, (uint32_t)sizeof(g_real_google_clienthello),
                                   (uint32_t *)&off, (uint32_t *)&len)) {
            acc += off + len;
        }
    }
    g_bench_sink ^= acc;
}

/* -------------------- 6. Multisplit cut points -------------------- */

static void bench_multisplit_c(int iters) {
    uint64_t acc = 0;
    UINT cuts[MAX_FRAGMENTS + 2];
    for (int i = 0; i < iters; ++i) {
        uint8_t frags = (i & 1) ? 16 : 32;
        int n = c_compute_multisplit_cuts(517, 123, 13, frags, cuts, MAX_FRAGMENTS + 2);
        acc += (uint64_t)n + cuts[n > 1 ? 2 : 0];
    }
    g_bench_sink ^= acc;
}

static void bench_multisplit_rust(int iters) {
    uint64_t acc = 0;
    UINT cuts[MAX_FRAGMENTS + 2];
    for (int i = 0; i < iters; ++i) {
        uint8_t frags = (i & 1) ? 16 : 32;
        int n = g_fast_bridge.compute_multisplit_cuts(517, 123, 13, frags, (uint32_t *)cuts, MAX_FRAGMENTS + 2);
        acc += (uint64_t)n + cuts[n > 1 ? 2 : 0];
    }
    g_bench_sink ^= acc;
}

/* -------------------- Interleaved runner -------------------- */

static void run_bench_case(const bench_case_t *bc, int rounds, int quick) {
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);

    int iters = quick ? (bc->iters_per_round / 10) : bc->iters_per_round;
    if (iters < 100) iters = 100;

    /* Warmup */
    bc->c_fn(iters / 10);
    bc->rust_fn(iters / 10);

    double total_c = 0.0;
    double total_rust = 0.0;

    for (int r = 0; r < rounds; ++r) {
        LARGE_INTEGER t0, t1;
        if ((r & 1) == 0) {
            QueryPerformanceCounter(&t0);
            bc->c_fn(iters);
            QueryPerformanceCounter(&t1);
            total_c += qpc_seconds(t0, t1, freq);

            QueryPerformanceCounter(&t0);
            bc->rust_fn(iters);
            QueryPerformanceCounter(&t1);
            total_rust += qpc_seconds(t0, t1, freq);
        } else {
            QueryPerformanceCounter(&t0);
            bc->rust_fn(iters);
            QueryPerformanceCounter(&t1);
            total_rust += qpc_seconds(t0, t1, freq);

            QueryPerformanceCounter(&t0);
            bc->c_fn(iters);
            QueryPerformanceCounter(&t1);
            total_c += qpc_seconds(t0, t1, freq);
        }
    }

    double total_ops = (double)rounds * (double)iters * (double)bc->ops_per_iter;
    double ns_c = (total_c * 1e9) / total_ops;
    double ns_rust = (total_rust * 1e9) / total_ops;
    double speedup = (ns_rust > 0.0) ? (ns_c / ns_rust) : 0.0;

    printf("%-28s | %10.2f ns | %10.2f ns | %7.2fx\n",
           bc->name, ns_c, ns_rust, speedup);
}

int main(int argc, char **argv) {
    int quick = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--quick") == 0) quick = 1;
    }

    fast_bridge_ensure_init();
    if (!fast_bridge_is_loaded()) {
        fprintf(stderr, "ERROR: bypassdpi_fast.dll failed to load.\n");
        return 1;
    }

    setup_bench_hostlist();
    setup_bench_ip_ranges();
    setup_bench_hop_cache();
    setup_bench_tls();

    const bench_case_t cases[] = {
        { "hostlist_contains (256)",    bench_hostlist_c,     bench_hostlist_rust,     5000,   64 },
        { "ip_range_contains (128)",    bench_ip_range_c,     bench_ip_range_rust,     10000,  64 },
        { "hop_cache_lookup (64)",      bench_hop_lookup_c,   bench_hop_lookup_rust,   5000,   64 },
        { "hop_cache_record (64)",      bench_hop_record_c,   bench_hop_record_rust,   5000,   64 },
        { "inspect_tls_client_hello",   bench_tls_inspect_c,  bench_tls_inspect_rust,  200000, 1  },
        { "compute_multisplit_cuts",    bench_multisplit_c,   bench_multisplit_rust,   200000, 1  },
        { "find_sni (standalone)",      bench_find_sni_c,     bench_find_sni_rust,     200000, 1  },
    };

    printf("BypassDPI fast-anything interleaved A/B benchmark (%s mode)\n", quick ? "quick" : "full");
    printf("%-28s | %13s | %13s | %8s\n", "Function", "C11 (ns/call)", "Rust (ns/call)", "Speedup");
    printf("-----------------------------+---------------+---------------+---------\n");

    int rounds = quick ? 4 : 10;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        run_bench_case(&cases[i], rounds, quick);
    }

    return 0;
}
