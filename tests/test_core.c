#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Подключаем engine.c напрямую для доступа к static helper-функциям ядра */
#include "../core/engine.c"

static int g_tests_passed = 0;

#define TEST_ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    printf("Running %s... ", #fn); \
    fn(); \
    g_tests_passed++; \
    printf("OK\n"); \
} while (0)

static UINT build_sample_client_hello(uint8_t *buf, size_t cap, const char *sni) {
    size_t sni_len = strlen(sni);
    /* TLS record (5) + Handshake (4) + ClientVersion (2) + Random (32) +
       SessID len (1) + CipherSuites (4) + Compression (2) + ExtLen (2) +
       SNI ExtType (2) + SNI ExtLen (2) + ServerNameListLen (2) + NameType (1) +
       HostNameLen (2) + sni */
    size_t ext_sni_body = 2 + 1 + 2 + sni_len;
    size_t ext_total = 2 + 2 + ext_sni_body;
    size_t hs_body = 2 + 32 + 1 + 4 + 2 + 2 + ext_total;
    size_t total = 5 + 4 + hs_body;
    TEST_ASSERT(total <= cap);

    memset(buf, 0, total);
    size_t p = 0;

    /* TLS Record Header: Handshake (0x16), TLS 1.0 (0x03 0x01) */
    buf[p++] = 0x16;
    buf[p++] = 0x03;
    buf[p++] = 0x01;
    buf[p++] = (uint8_t)((total - 5) >> 8);
    buf[p++] = (uint8_t)((total - 5) & 0xFF);

    /* Handshake Header: ClientHello (0x01) */
    buf[p++] = 0x01;
    buf[p++] = (uint8_t)(hs_body >> 16);
    buf[p++] = (uint8_t)((hs_body >> 8) & 0xFF);
    buf[p++] = (uint8_t)(hs_body & 0xFF);

    /* Client Version TLS 1.2 */
    buf[p++] = 0x03;
    buf[p++] = 0x03;

    /* 32-byte Random */
    for (size_t i = 0; i < 32; ++i) buf[p++] = (uint8_t)(i + 1);

    /* Session ID length = 0 */
    buf[p++] = 0x00;

    /* Cipher suites length = 2 (one suite: 0x13 0x01) */
    buf[p++] = 0x00;
    buf[p++] = 0x02;
    buf[p++] = 0x13;
    buf[p++] = 0x01;

    /* Compression methods length = 1 (null) */
    buf[p++] = 0x01;
    buf[p++] = 0x00;

    /* Extensions total length */
    buf[p++] = (uint8_t)(ext_total >> 8);
    buf[p++] = (uint8_t)(ext_total & 0xFF);

    /* SNI extension type (0x0000) */
    buf[p++] = 0x00;
    buf[p++] = 0x00;
    buf[p++] = (uint8_t)(ext_sni_body >> 8);
    buf[p++] = (uint8_t)(ext_sni_body & 0xFF);

    /* ServerNameList length */
    size_t list_len = 1 + 2 + sni_len;
    buf[p++] = (uint8_t)(list_len >> 8);
    buf[p++] = (uint8_t)(list_len & 0xFF);

    /* NameType = host_name (0) */
    buf[p++] = 0x00;
    buf[p++] = (uint8_t)(sni_len >> 8);
    buf[p++] = (uint8_t)(sni_len & 0xFF);

    memcpy(buf + p, sni, sni_len);
    p += sni_len;
    TEST_ASSERT(p == total);
    return (UINT)total;
}

static void test_sni_extraction(void) {
    uint8_t pkt[512];
    UINT off = 0, len = 0;

    UINT pkt_len = build_sample_client_hello(pkt, sizeof(pkt), "discord.com");
    TEST_ASSERT(find_sni(pkt, pkt_len, &off, &len) == 1);
    TEST_ASSERT(len == strlen("discord.com"));
    TEST_ASSERT(off + len <= pkt_len);
    TEST_ASSERT(memcmp(pkt + off, "discord.com", len) == 0);

    /* Обрезанный пакет не должен падать и не должен находить SNI */
    off = len = 0;
    TEST_ASSERT(find_sni(pkt, pkt_len - 5, &off, &len) == 0);
    TEST_ASSERT(find_sni(pkt, 10, &off, &len) == 0);

    /* Некорректный заголовок (не TLS Handshake) */
    uint8_t http[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    TEST_ASSERT(find_sni(http, (UINT)sizeof(http) - 1, &off, &len) == 0);
}

static void test_hostlist(void) {
    engine_set_hostlist("custom-test.org\nyoutube.com\ngooglevideo.com\n");

    TEST_ASSERT(hostlist_contains("custom-test.org") == 1);
    TEST_ASSERT(hostlist_contains("sub.custom-test.org") == 1);
    TEST_ASSERT(hostlist_contains("YOUTUBE.COM") == 1);
    TEST_ASSERT(hostlist_contains("r2---sn.googlevideo.com") == 1);

    TEST_ASSERT(hostlist_contains("notcustom-test.org") == 0);
    TEST_ASSERT(hostlist_contains("example.org") == 0);
    TEST_ASSERT(hostlist_contains("") == 0);

    /* Пустой пользовательский список возвращает работу на встроенный g_default_hostlist */
    engine_set_hostlist("");
    TEST_ASSERT(hostlist_contains("custom-test.org") == 0);
    TEST_ASSERT(hostlist_contains("discord.com") == 1);
}

static uint32_t ipv4_be(const char *ip_str) {
    struct in_addr a;
    TEST_ASSERT(inet_pton(AF_INET, ip_str, &a) == 1);
    return a.s_addr;
}

static void test_ip_ranges(void) {
    engine_set_ip_ranges("10.0.0.0/8\n192.168.1.0/24\n162.159.128.0/20\n");

    TEST_ASSERT(ip_range_contains(ipv4_be("10.12.34.56")) == 1);
    TEST_ASSERT(ip_range_contains(ipv4_be("192.168.1.1")) == 1);
    TEST_ASSERT(ip_range_contains(ipv4_be("192.168.2.1")) == 0);
    TEST_ASSERT(ip_range_contains(ipv4_be("162.159.130.5")) == 1);
    TEST_ASSERT(ip_range_contains(ipv4_be("8.8.8.8")) == 0);

    engine_set_ip_ranges("");
    /* Пустой пользовательский список переключается на встроенный g_default_ip_ranges */
    TEST_ASSERT(ip_range_contains(ipv4_be("192.168.1.1")) == 0);
    TEST_ASSERT(ip_range_contains(ipv4_be("162.159.130.5")) == 1);
}

static void test_multisplit_cuts(void) {
    UINT cuts[64];
    int n = compute_multisplit_cuts(200, 100, 12, 8, cuts, 64);
    TEST_ASSERT(n >= 4);
    TEST_ASSERT(cuts[0] == 0);
    TEST_ASSERT(cuts[n - 1] == 200);
    int has_sni_mid = 0;
    for (int i = 0; i < n; ++i) {
        if (i > 0) TEST_ASSERT(cuts[i] > cuts[i - 1]);
        if (cuts[i] == 106) has_sni_mid = 1;
    }
    TEST_ASSERT(has_sni_mid == 1);

    int n_no_sni = compute_multisplit_cuts(120, 0, 0, 6, cuts, 64);
    TEST_ASSERT(n_no_sni >= 3);
    TEST_ASSERT(cuts[0] == 0);
    TEST_ASSERT(cuts[n_no_sni - 1] == 120);
    for (int i = 1; i < n_no_sni; ++i) {
        TEST_ASSERT(cuts[i] > cuts[i - 1]);
    }
}

static void build_ipv4_tcp_template(uint8_t *buf, UINT payload_len) {
    memset(buf, 0, 40 + payload_len);
    WINDIVERT_IPHDR *ip = (WINDIVERT_IPHDR *)buf;
    WINDIVERT_TCPHDR *tcp = (WINDIVERT_TCPHDR *)(buf + 20);

    ip->Version = 4;
    ip->HdrLength = 5;
    ip->Length = htons((uint16_t)(40 + payload_len));
    ip->TTL = 64;
    ip->Protocol = IPPROTO_TCP;
    ip->SrcAddr = ipv4_be("192.168.1.10");
    ip->DstAddr = ipv4_be("1.1.1.1");

    tcp->SrcPort = htons(54321);
    tcp->DstPort = htons(443);
    tcp->SeqNum = htonl(100000);
    tcp->AckNum = htonl(200000);
    tcp->HdrLength = 5;
    tcp->Ack = 1;
    tcp->Psh = 1;
    tcp->Window = htons(65535);
}

static void build_ipv6_tcp_template(uint8_t *buf, UINT payload_len) {
    memset(buf, 0, 60 + payload_len);
    WINDIVERT_IPV6HDR *ip6 = (WINDIVERT_IPV6HDR *)buf;
    WINDIVERT_TCPHDR *tcp = (WINDIVERT_TCPHDR *)(buf + 40);

    ip6->Version = 6;
    ip6->Length = htons((uint16_t)(20 + payload_len));
    ip6->HopLimit = 64;
    ip6->NextHdr = IPPROTO_TCP;
    ip6->SrcAddr[3] = htonl(1);
    ip6->DstAddr[0] = htonl(0x26064700);

    tcp->SrcPort = htons(54321);
    tcp->DstPort = htons(443);
    tcp->SeqNum = htonl(500000);
    tcp->AckNum = htonl(600000);
    tcp->HdrLength = 5;
    tcp->Ack = 1;
    tcp->Psh = 1;
    tcp->Window = htons(65535);
}

static void test_fake_ttl_and_fooling(void) {
    uint8_t orig4[128];
    uint8_t out4[512];
    uint8_t fake_payload[32];
    memset(fake_payload, 0xAA, sizeof(fake_payload));

    build_ipv4_tcp_template(orig4, 20);
    WINDIVERT_ADDRESS addr;
    memset(&addr, 0, sizeof(addr));
    addr.Outbound = 1;

    UINT out_len = 0;
    TEST_ASSERT(build_fake_tcp_packet(
        orig4, 40, 100000, fake_payload, sizeof(fake_payload),
        5, (fooling_flags_t)(FOOL_BADSEQ | FOOL_DATANOACK), 0,
        out4, &out_len, &addr) == 1);

    TEST_ASSERT(out_len == 40 + sizeof(fake_payload));
    WINDIVERT_IPHDR *fip = (WINDIVERT_IPHDR *)out4;
    WINDIVERT_TCPHDR *ftcp = (WINDIVERT_TCPHDR *)(out4 + 20);
    TEST_ASSERT(fip->TTL == 5);
    TEST_ASSERT(ftcp->SeqNum != htonl(100000));
    TEST_ASSERT(ftcp->Ack == 0);

    /* Проверка BADSUM: контрольная сумма TCP должна отличаться от валидной */
    uint8_t out_valid[512], out_badsum[512];
    UINT len_valid = 0, len_badsum = 0;
    TEST_ASSERT(build_fake_tcp_packet(
        orig4, 40, 100000, fake_payload, sizeof(fake_payload),
        4, FOOL_NONE, 0, out_valid, &len_valid, &addr) == 1);
    TEST_ASSERT(build_fake_tcp_packet(
        orig4, 40, 100000, fake_payload, sizeof(fake_payload),
        4, FOOL_BADSUM, 0, out_badsum, &len_badsum, &addr) == 1);
    WINDIVERT_TCPHDR *tv = (WINDIVERT_TCPHDR *)(out_valid + 20);
    WINDIVERT_TCPHDR *tb = (WINDIVERT_TCPHDR *)(out_badsum + 20);
    TEST_ASSERT(tb->Checksum == (uint16_t)(tv->Checksum ^ 0xFFFFu));

    /* Проверка IPv6 HopLimit */
    uint8_t orig6[128];
    uint8_t out6[512];
    build_ipv6_tcp_template(orig6, 20);
    UINT out6_len = 0;
    TEST_ASSERT(build_fake_tcp_packet(
        orig6, 60, 500000, fake_payload, sizeof(fake_payload),
        7, FOOL_BADSEQ, 0, out6, &out6_len, &addr) == 1);
    WINDIVERT_IPV6HDR *fip6 = (WINDIVERT_IPV6HDR *)out6;
    TEST_ASSERT(fip6->HopLimit == 7);
    TEST_ASSERT(out6_len == 60 + sizeof(fake_payload));
}

static uint16_t compute_ipv4_hdr_checksum(const uint8_t *hdr, UINT len) {
    uint32_t sum = 0;
    for (UINT i = 0; i + 1 < len; i += 2) {
        if (i == 10) continue; /* пропускаем поле Checksum */
        sum += ((uint16_t)hdr[i] << 8) | hdr[i + 1];
    }
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFu);
}

static void test_udp_fragmentation_checksum(void) {
    uint8_t pkt[256];
    uint8_t scratch[MAX_PACKET];
    uint8_t frag1[MAX_PACKET];
    uint8_t frag2[MAX_PACKET];

    UINT udp_payload_len = 120;
    UINT total_len = 20 + 8 + udp_payload_len;
    memset(pkt, 0, total_len);

    WINDIVERT_IPHDR *ip = (WINDIVERT_IPHDR *)pkt;
    ip->Version = 4;
    ip->HdrLength = 5;
    ip->Length = htons((uint16_t)total_len);
    ip->Id = htons(0x1234);
    ip->TTL = 64;
    ip->Protocol = IPPROTO_UDP;
    ip->SrcAddr = ipv4_be("192.168.1.10");
    ip->DstAddr = ipv4_be("162.159.135.42");

    WINDIVERT_UDPHDR *udp = (WINDIVERT_UDPHDR *)(pkt + 20);
    udp->SrcPort = htons(51000);
    udp->DstPort = htons(443);
    udp->Length = htons((uint16_t)(8 + udp_payload_len));
    memset(pkt + 28, 0xC3, udp_payload_len);

    WINDIVERT_ADDRESS addr;
    memset(&addr, 0, sizeof(addr));
    addr.Outbound = 1;

    UINT len1 = 0, len2 = 0;
    TEST_ASSERT(build_udp_ip_fragments(pkt, total_len, 20, scratch, frag1, &len1, frag2, &len2, &addr) == 1);
    TEST_ASSERT(len1 > 20 && len2 > 20);

    WINDIVERT_IPHDR *ip1 = (WINDIVERT_IPHDR *)frag1;
    WINDIVERT_IPHDR *ip2 = (WINDIVERT_IPHDR *)frag2;
    uint16_t foff1 = ntohs(ip1->FragOff0);
    uint16_t foff2 = ntohs(ip2->FragOff0);

    TEST_ASSERT((foff1 & 0x2000u) != 0); /* MF = 1 на первом фрагменте */
    TEST_ASSERT((foff1 & 0x1FFFu) == 0); /* offset = 0 */
    TEST_ASSERT((foff2 & 0x2000u) == 0); /* MF = 0 на втором фрагменте */
    TEST_ASSERT((foff2 & 0x1FFFu) == ((len1 - 20) / 8));

    TEST_ASSERT(ntohs(ip1->Checksum) == compute_ipv4_hdr_checksum(frag1, 20));
    TEST_ASSERT(ntohs(ip2->Checksum) == compute_ipv4_hdr_checksum(frag2, 20));
}

static void test_diagnostics_and_start_sync(void) {
    diagnostics_result_t diag;
    memset(&diag, 0, sizeof(diag));
    engine_run_diagnostics(&diag);
    TEST_ASSERT(diag.is_admin == 0 || diag.is_admin == 1);
    TEST_ASSERT(diag.windivert_ok == 0 || diag.windivert_ok == 1);

    /* Без прав администратора engine_start должен синхронно вернуть ошибку, а не ENGINE_OK */
    if (!diag.is_admin) {
        strategy_t s = strategy_preset_fake_multidisorder();
        engine_result_t res = engine_start(&s);
        TEST_ASSERT(res == ENGINE_ERR_NOT_ADMIN || res == ENGINE_ERR_WINDIVERT_OPEN);
        TEST_ASSERT(engine_is_running() == 0);
    }
}

static void test_fast_bridge_loaded_and_env_toggle(void) {
    fast_bridge_ensure_init();
#ifdef HAVE_FAST_ANYTHING
    TEST_ASSERT(fast_bridge_is_loaded() == 1);
    TEST_ASSERT(fast_bridge_is_active() == 1);

    /* FAST_ANYTHING_DISABLE=1 должен мгновенно переключать выполнение на C11 */
    TEST_ASSERT(_putenv_s("FAST_ANYTHING_DISABLE", "1") == 0);
    fast_bridge_reload_from_env();
    TEST_ASSERT(fast_bridge_is_active() == 0);

    engine_set_hostlist("discord.com\nyoutube.com\n");
    TEST_ASSERT(hostlist_contains("gateway.discord.com") == 1);
    TEST_ASSERT(hostlist_contains("example.org") == 0);

    /* Возврат FAST_ANYTHING_DISABLE=0 снова включает Rust-ускорение */
    TEST_ASSERT(_putenv_s("FAST_ANYTHING_DISABLE", "0") == 0);
    fast_bridge_reload_from_env();
    TEST_ASSERT(fast_bridge_is_active() == 1);
    TEST_ASSERT(hostlist_contains("gateway.discord.com") == 1);
    TEST_ASSERT(hostlist_contains("example.org") == 0);

    engine_set_hostlist("");
#else
    /* Fallback C11-only build (-DENABLE_FAST_ANYTHING=OFF): DLL must not be required */
    TEST_ASSERT(fast_bridge_is_loaded() == 0);
    TEST_ASSERT(fast_bridge_is_active() == 0);
    engine_set_hostlist("discord.com\nyoutube.com\n");
    TEST_ASSERT(hostlist_contains("gateway.discord.com") == 1);
    TEST_ASSERT(hostlist_contains("example.org") == 0);
    engine_set_hostlist("");
#endif
}

static void test_fast_anything_parity_corpus(void) {
#ifndef HAVE_FAST_ANYTHING
    printf("(C11-only fallback, Rust parity skipped) ");
    return;
#else
    TEST_ASSERT(fast_bridge_is_loaded() == 1);
    int parity_checks = 0;

    /* 1. Hostlist parity: 250 domains + 160+ lookups (exact, subdomain, case, traps, long >256, comments) */
    char hl_buf[14000];
    size_t pos = 0;
    const char *extra_domains[] = {
        "youtube.com", "googlevideo.com", "discord.com", "steamcommunity.com", "github.com"
    };
    for (int i = 0; i < 5; ++i) {
        int w = _snprintf_s(hl_buf + pos, sizeof(hl_buf) - pos, _TRUNCATE, "  %s  \n", extra_domains[i]);
        TEST_ASSERT(w > 0);
        pos += (size_t)w;
    }
    pos += (size_t)_snprintf_s(hl_buf + pos, sizeof(hl_buf) - pos, _TRUNCATE, "# comment line\n\n");
    for (int i = 0; i < 245; ++i) {
        int w = _snprintf_s(hl_buf + pos, sizeof(hl_buf) - pos, _TRUNCATE, "domain%03d.example.net\n", i);
        TEST_ASSERT(w > 0);
        pos += (size_t)w;
    }
    engine_set_hostlist(hl_buf);

    for (int i = 0; i < 60; ++i) {
        char q[128];
        if (i % 4 == 0) {
            _snprintf_s(q, sizeof(q), _TRUNCATE, "domain%03d.example.net", i * 4);
        } else if (i % 4 == 1) {
            _snprintf_s(q, sizeof(q), _TRUNCATE, "CDN.Edge.Domain%03d.Example.NET", i * 4);
        } else if (i % 4 == 2) {
            _snprintf_s(q, sizeof(q), _TRUNCATE, "xdomain%03d.example.net", i * 4);
        } else {
            _snprintf_s(q, sizeof(q), _TRUNCATE, "domain%03d.example.org", i * 4);
        }
        fast_bridge_set_enabled(0);
        int c_res = hostlist_contains(q);
        fast_bridge_set_enabled(1);
        int r_res = hostlist_contains(q);
        TEST_ASSERT(c_res == r_res);
        parity_checks++;
    }

    char long_hit[320];
    memset(long_hit, 'a', 260);
    long_hit[260] = '.';
    _snprintf_s(long_hit + 261, sizeof(long_hit) - 261, _TRUNCATE, "youtube.com");

    char long_miss[320];
    memset(long_miss, 'a', 260);
    long_miss[260] = '.';
    _snprintf_s(long_miss + 261, sizeof(long_miss) - 261, _TRUNCATE, "notyoutube.com");

    const char *hl_edge_queries[] = {
        "", "com", "youtube.com", "YOUTUBE.COM", "r2---sn.googlevideo.com",
        "notyoutube.com", "bad-discord.com", "youtube.com.", ".youtube.com",
        "a..youtube.com", "a.b.c.d.github.com", "steamcommunity.com",
        "steamcommun1ty.com", "discord.com", "sub.discord.com", "localhost",
        long_hit, long_miss
    };
    for (size_t i = 0; i < sizeof(hl_edge_queries) / sizeof(hl_edge_queries[0]); ++i) {
        fast_bridge_set_enabled(0);
        int c_res = hostlist_contains(hl_edge_queries[i]);
        fast_bridge_set_enabled(1);
        int r_res = hostlist_contains(hl_edge_queries[i]);
        TEST_ASSERT(c_res == r_res);
        parity_checks++;
    }

    /* Проверка сброса и comment-only hostlist */
    engine_set_hostlist("# only a comment\n   \n");
    const char *default_queries[] = { "discord.com", "cdn.discord.com", "unknown.test", "" };
    for (size_t i = 0; i < sizeof(default_queries) / sizeof(default_queries[0]); ++i) {
        fast_bridge_set_enabled(0);
        int c_res = hostlist_contains(default_queries[i]);
        fast_bridge_set_enabled(1);
        int r_res = hostlist_contains(default_queries[i]);
        TEST_ASSERT(c_res == r_res);
        parity_checks++;
    }

    /* 2. IPv4 CIDR range parity: 150 ranges (overlaps, adjacent, /31, /32, /0) + 180 IPs */
    char ip_buf[8192];
    pos = 0;
    const char *edge_cidrs[] = {
        "10.0.0.0/8", "192.168.1.0/24", "192.168.2.0/24",
        "172.16.0.0/12", "172.20.0.0/16", "162.159.128.0/17",
        "1.2.3.4/32", "255.255.255.254/31"
    };
    for (size_t i = 0; i < sizeof(edge_cidrs) / sizeof(edge_cidrs[0]); ++i) {
        int w = _snprintf_s(ip_buf + pos, sizeof(ip_buf) - pos, _TRUNCATE, "%s\n", edge_cidrs[i]);
        TEST_ASSERT(w > 0);
        pos += (size_t)w;
    }
    for (int i = 0; i < 142; ++i) {
        int oct1 = 20 + (i * 3) % 220;
        int oct2 = (i * 17) & 0xFF;
        int oct3 = (i * 16) & 0xF0;
        int w = _snprintf_s(ip_buf + pos, sizeof(ip_buf) - pos, _TRUNCATE, "%d.%d.%d.0/20\n", oct1, oct2, oct3);
        TEST_ASSERT(w > 0);
        pos += (size_t)w;
    }
    engine_set_ip_ranges(ip_buf);

    uint32_t probe_ips_be[180];
    int n_probes = 0;
    const char *fixed_ips[] = {
        "0.0.0.0", "1.2.3.3", "1.2.3.4", "1.2.3.5",
        "9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0",
        "162.159.127.255", "162.159.128.0", "162.159.255.255", "162.160.0.0",
        "172.15.255.255", "172.16.0.0", "172.20.10.5", "172.31.255.255", "172.32.0.0",
        "192.168.0.255", "192.168.1.0", "192.168.1.255", "192.168.2.0", "192.168.2.255", "192.168.3.0",
        "255.255.255.253", "255.255.255.254", "255.255.255.255"
    };
    for (size_t i = 0; i < sizeof(fixed_ips) / sizeof(fixed_ips[0]); ++i) {
        probe_ips_be[n_probes++] = ipv4_be(fixed_ips[i]);
    }
    uint32_t rng = 0x12345678u;
    while (n_probes < 180) {
        rng = rng * 1664525u + 1013904223u;
        probe_ips_be[n_probes++] = htonl(rng);
    }
    for (int i = 0; i < n_probes; ++i) {
        fast_bridge_set_enabled(0);
        int c_res = ip_range_contains(probe_ips_be[i]);
        fast_bridge_set_enabled(1);
        int r_res = ip_range_contains(probe_ips_be[i]);
        TEST_ASSERT(c_res == r_res);
        parity_checks++;
    }

    /* Тест /0 full-range CIDR (проверка отсутствия переполнения u32) */
    engine_set_ip_ranges("0.0.0.0/0\n");
    for (int i = 0; i < 6; ++i) {
        fast_bridge_set_enabled(0);
        int c_res = ip_range_contains(probe_ips_be[i]);
        fast_bridge_set_enabled(1);
        int r_res = ip_range_contains(probe_ips_be[i]);
        TEST_ASSERT(c_res == 1 && r_res == 1);
        parity_checks++;
    }

    engine_set_ip_ranges("# empty ipset\n");
    for (int i = 0; i < 12; ++i) {
        fast_bridge_set_enabled(0);
        int c_res = ip_range_contains(probe_ips_be[i]);
        fast_bridge_set_enabled(1);
        int r_res = ip_range_contains(probe_ips_be[i]);
        TEST_ASSERT(c_res == r_res);
        parity_checks++;
    }

    /* 3. TLS SNI & Fused ClientHello parity (140+ cases) */
    engine_set_hostlist("youtube.com\ndiscord.com\ndl.google.com\n");
    /* Усечённые и полный срезы g_real_google_clienthello */
    UINT ch_total = (UINT)sizeof(g_real_google_clienthello);
    for (UINT len = 0; len <= ch_total; len += (len < 64 ? 1 : 9)) {
        UINT c_off = 0, c_len = 0, r_off = 0, r_len = 0;
        int c_ok = c_find_sni(g_real_google_clienthello, len, &c_off, &c_len);
        int r_ok = g_fast_bridge.find_sni(g_real_google_clienthello, len, &r_off, &r_len);
        TEST_ASSERT(c_ok == r_ok);
        if (c_ok) {
            TEST_ASSERT(c_off == r_off && c_len == r_len);
        }

        UINT f_off = 0, f_len = 0;
        uint32_t flags = g_fast_bridge.inspect_tls_client_hello(
            g_real_google_clienthello, len, 0, &f_off, &f_len);
        int expected_ch = is_tls_client_hello(g_real_google_clienthello, len);
        TEST_ASSERT(((flags & FA_TLS_IS_CLIENT_HELLO) != 0) == (expected_ch != 0));
        if (expected_ch) {
            TEST_ASSERT(((flags & FA_TLS_HAS_SNI) != 0) == (c_ok != 0));
            if (c_ok) {
                TEST_ASSERT(f_off == c_off && f_len == c_len);
                TEST_ASSERT((flags & FA_TLS_DOMAIN_MATCHED) != 0);
            }
        }
        parity_checks++;
    }

    char sni_126[127], sni_127[128], sni_140[141];
    memset(sni_126, 'x', 126); memcpy(sni_126 + 115, "discord.com", 11); sni_126[126] = '\0';
    memset(sni_127, 'y', 127); memcpy(sni_127 + 116, "discord.com", 11); sni_127[127] = '\0';
    memset(sni_140, 'z', 140); memcpy(sni_140 + 129, "discord.com", 11); sni_140[140] = '\0';

    const char *custom_snis[] = {
        "youtube.com", "WWW.YOUTUBE.COM", "gateway.discord.com", "notdiscord.com",
        "example.org", "a", "sub.dl.google.com", sni_126, sni_127, sni_140
    };
    uint8_t custom_pkt[512];
    for (size_t i = 0; i < sizeof(custom_snis) / sizeof(custom_snis[0]); ++i) {
        UINT plen = build_sample_client_hello(custom_pkt, sizeof(custom_pkt), custom_snis[i]);
        for (int all_dom = 0; all_dom <= 1; ++all_dom) {
            UINT c_off = 0, c_len = 0, f_off = 0, f_len = 0;
            int c_sni = c_find_sni(custom_pkt, plen, &c_off, &c_len);
            int c_match = 0;
            if (c_sni) {
                if (all_dom) {
                    c_match = 1;
                } else {
                    char hn[128];
                    UINT cl = (c_len < sizeof(hn) - 1) ? c_len : sizeof(hn) - 1;
                    memcpy(hn, custom_pkt + c_off, cl);
                    hn[cl] = '\0';
                    c_match = c_hostlist_contains(hn);
                }
            }
            uint32_t flags = g_fast_bridge.inspect_tls_client_hello(
                custom_pkt, plen, all_dom, &f_off, &f_len);
            TEST_ASSERT((flags & FA_TLS_IS_CLIENT_HELLO) != 0);
            TEST_ASSERT((flags & FA_TLS_HAS_SNI) != 0);
            TEST_ASSERT(f_off == c_off && f_len == c_len);
            TEST_ASSERT(((flags & FA_TLS_DOMAIN_MATCHED) != 0) == (c_match != 0));
            parity_checks++;
        }
    }

    /* NUL-байт внутри SNI (проверка совпадения семантики char hostname[128]) */
    UINT nul_plen = build_sample_client_hello(custom_pkt, sizeof(custom_pkt), "youtube.com");
    UINT nul_off = 0, nul_len = 0;
    TEST_ASSERT(c_find_sni(custom_pkt, nul_plen, &nul_off, &nul_len) == 1);
    custom_pkt[nul_off + 7] = '\0'; /* превращает строку в "youtube" */
    uint32_t nul_flags = g_fast_bridge.inspect_tls_client_hello(custom_pkt, nul_plen, 0, &nul_off, &nul_len);
    TEST_ASSERT((nul_flags & FA_TLS_HAS_SNI) != 0);
    TEST_ASSERT((nul_flags & FA_TLS_DOMAIN_MATCHED) == 0);
    parity_checks++;

    /* 4. AutoTTL Hop Cache parity (all TTL boundary points) */
    const uint8_t ttls[] = { 0, 1, 2, 32, 56, 63, 64, 65, 100, 127, 128, 129, 200, 254, 255 };
    for (size_t i = 0; i < sizeof(ttls) / sizeof(ttls[0]); ++i) {
        uint32_t ip_be = htonl(0x01020300u + (uint32_t)i);
        c_hop_cache_record(ip_be, ttls[i]);
        g_fast_bridge.hop_cache_record(ip_be, ttls[i]);

        uint8_t c_hops = 0, r_hops = 0;
        int c_found = c_hop_cache_lookup(ip_be, &c_hops);
        int r_found = g_fast_bridge.hop_cache_lookup(ip_be, &r_hops);
        TEST_ASSERT(c_found == 1 && r_found == 1);
        TEST_ASSERT(c_hops == r_hops);
        parity_checks++;
    }

    /* 5. Multisplit cuts parity (150+ combinations across divisors 2..=64) */
    const UINT plens[] = { 1, 2, 3, 15, 64, 120, 200, 517, 1460 };
    const uint8_t frags[] = { 1, 2, 3, 7, 16, 31, 64, 100 };
    const int max_cut_caps[] = { 2, 3, 8, 66 };
    for (size_t pi = 0; pi < sizeof(plens) / sizeof(plens[0]); ++pi) {
        for (size_t fi = 0; fi < sizeof(frags) / sizeof(frags[0]); ++fi) {
            for (size_t mi = 0; mi < sizeof(max_cut_caps) / sizeof(max_cut_caps[0]); ++mi) {
                UINT s_off = (plens[pi] > 40) ? (plens[pi] / 3) : 0;
                UINT s_len = (plens[pi] > 40) ? 14 : 0;
                UINT c_cuts[66] = {0};
                UINT r_cuts[66] = {0};
                int cn = c_compute_multisplit_cuts(plens[pi], s_off, s_len, frags[fi], c_cuts, max_cut_caps[mi]);
                int rn = g_fast_bridge.compute_multisplit_cuts(
                    plens[pi], s_off, s_len, frags[fi], (uint32_t *)r_cuts, max_cut_caps[mi]);
                TEST_ASSERT(cn == rn);
                if (cn > 0) {
                    TEST_ASSERT(memcmp(c_cuts, r_cuts, (size_t)cn * sizeof(UINT)) == 0);
                }
                parity_checks++;
            }
        }
    }

    TEST_ASSERT(parity_checks >= 600);
    printf("(%d parity checks) ", parity_checks);

    engine_set_hostlist("");
    engine_set_ip_ranges("");
    fast_bridge_set_enabled(1);
#endif
}

static void test_discord_voice_udp_and_vpn_bypass(void) {
    /* 1. Discord IP Discovery (74 bytes) & STUN Binding Request (20 bytes) */
    uint8_t ip_disc[74];
    memset(ip_disc, 0, sizeof(ip_disc));
    ip_disc[0] = 0x00; ip_disc[1] = 0x01;
    ip_disc[2] = 0x00; ip_disc[3] = 0x46;
    TEST_ASSERT(is_discord_voice_or_stun(ip_disc, sizeof(ip_disc)) == 1);

    uint8_t stun_req[20];
    memset(stun_req, 0, sizeof(stun_req));
    stun_req[0] = 0x00; stun_req[1] = 0x01;
    stun_req[4] = 0x21; stun_req[5] = 0x12; stun_req[6] = 0xA4; stun_req[7] = 0x42;
    TEST_ASSERT(is_discord_voice_or_stun(stun_req, sizeof(stun_req)) == 1);

    uint8_t rtp_audio[64];
    memset(rtp_audio, 0, sizeof(rtp_audio));
    rtp_audio[0] = 0x80; rtp_audio[1] = 0x78;
    TEST_ASSERT(is_discord_voice_or_stun(rtp_audio, sizeof(rtp_audio)) == 0);
    TEST_ASSERT(is_discord_voice_or_stun(stun_req, 10) == 0);

    /* 1b. Discord Go Live DTLS 1.2 ClientHello, STUN Indication, and 70B legacy IP Discovery */
    uint8_t dtls_ch[128];
    memset(dtls_ch, 0, sizeof(dtls_ch));
    dtls_ch[0] = 0x16; dtls_ch[1] = 0xFE; dtls_ch[2] = 0xFD;
    dtls_ch[3] = 0x00; dtls_ch[4] = 0x00; /* epoch 0 */
    dtls_ch[13] = 0x01; /* ClientHello */
    TEST_ASSERT(is_discord_voice_or_stun(dtls_ch, sizeof(dtls_ch)) == 1);
    dtls_ch[0] = 0x17; /* DTLS AppData must NOT match */
    TEST_ASSERT(is_discord_voice_or_stun(dtls_ch, sizeof(dtls_ch)) == 0);

    uint8_t stun_ind[20];
    memset(stun_ind, 0, sizeof(stun_ind));
    stun_ind[0] = 0x00; stun_ind[1] = 0x11;
    stun_ind[4] = 0x21; stun_ind[5] = 0x12; stun_ind[6] = 0xA4; stun_ind[7] = 0x42;
    TEST_ASSERT(is_discord_voice_or_stun(stun_ind, sizeof(stun_ind)) == 1);

    uint8_t ip_disc70[70];
    memset(ip_disc70, 0, sizeof(ip_disc70));
    ip_disc70[0] = 0x00; ip_disc70[1] = 0x01;
    TEST_ASSERT(is_discord_voice_or_stun(ip_disc70, sizeof(ip_disc70)) == 1);

    /* 1c. Verify updated WinDivert filter compiles cleanly on real WinDivert.dll */
    {
        char filter_obj[4096];
        const char *err_str = NULL;
        UINT err_pos = 0;
        const char *test_flt =
            "(outbound and ((tcp.DstPort == 443 and (tcp.Syn or tcp.PayloadLength > 5)) or "
            "(udp.DstPort == 443 or (((udp.DstPort >= 50000 and udp.DstPort <= 65535) or "
            "(udp.DstPort >= 19294 and udp.DstPort <= 19344)) and udp.PayloadLength >= 14 and udp.PayloadLength <= 600)))) "
            "or (inbound and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack)";
        TEST_ASSERT(WinDivertHelperCompileFilter(test_flt, WINDIVERT_LAYER_NETWORK,
                                                 filter_obj, sizeof(filter_obj), &err_str, &err_pos) == TRUE);
    }

    /* 2. Fake UDP packet build preserves headers and uses non-zero QUIC fake payload */
    uint8_t orig_udp[128];
    uint8_t fake_udp[256];
    memset(orig_udp, 0, sizeof(orig_udp));
    WINDIVERT_IPHDR *ip = (WINDIVERT_IPHDR *)orig_udp;
    ip->Version = 4;
    ip->HdrLength = 5;
    ip->Length = htons(20 + 8 + 74);
    ip->TTL = 128;
    ip->Protocol = IPPROTO_UDP;
    ip->SrcAddr = ipv4_be("192.168.0.105");
    ip->DstAddr = ipv4_be("162.159.135.42");

    WINDIVERT_UDPHDR *udp = (WINDIVERT_UDPHDR *)(orig_udp + 20);
    udp->SrcPort = htons(54321);
    udp->DstPort = htons(50012);
    udp->Length = htons(8 + 74);

    WINDIVERT_ADDRESS addr;
    memset(&addr, 0, sizeof(addr));
    addr.Outbound = 1;

    UINT fake_len = 0;
    TEST_ASSERT(build_fake_udp_packet(orig_udp, 28, 8, fake_udp, &fake_len, &addr) == 1);
    TEST_ASSERT(fake_len == 28 + 64);

    WINDIVERT_IPHDR *fip = (WINDIVERT_IPHDR *)fake_udp;
    WINDIVERT_UDPHDR *fudp = (WINDIVERT_UDPHDR *)(fake_udp + 20);
    TEST_ASSERT(fip->TTL == 8);
    TEST_ASSERT(ntohs(fip->Length) == 28 + 64);
    TEST_ASSERT(ntohs(fudp->Length) == 8 + 64);
    TEST_ASSERT(ntohs(fip->Checksum) == compute_ipv4_hdr_checksum(fake_udp, 20));
    TEST_ASSERT(fake_udp[28] == 0xC3 && fake_udp[32] == 0x01); /* QUIC v1 Long Header */

    /* fake_ttl == 0 must preserve original IP TTL (128) so fake reaches TSPU at any hop count */
    TEST_ASSERT(build_fake_udp_packet(orig_udp, 28, 0, fake_udp, &fake_len, &addr) == 1);
    TEST_ASSERT(fip->TTL == 128);

    /* 3. VPN TUN source IP detection (198.18.0.0/15) */
    TEST_ASSERT(is_vpn_tun_src_ip(ipv4_be("198.18.0.1")) == 1);
    TEST_ASSERT(is_vpn_tun_src_ip(ipv4_be("198.19.255.254")) == 1);
    TEST_ASSERT(is_vpn_tun_src_ip(ipv4_be("192.168.0.105")) == 0);

    /* 4. Gmail must NOT match default hostlist, while YouTube and Discord MUST match */
    engine_set_hostlist("");
    TEST_ASSERT(hostlist_contains("mail.google.com") == 0);
    TEST_ASSERT(hostlist_contains("youtube.com") == 1);
    TEST_ASSERT(hostlist_contains("googlevideo.com") == 1);
    TEST_ASSERT(hostlist_contains("discord.com") == 1);
}

static volatile LONG g_conc_stop = 0;
static volatile LONG g_conc_errors = 0;

static DWORD WINAPI conc_reader_proc(LPVOID param) {
    (void)param;
    while (InterlockedCompareExchange(&g_conc_stop, 0, 0) == 0) {
        int h = hostlist_contains("youtube.com");
        int ip = ip_range_contains(ipv4_be("162.159.135.42"));
        if ((h != 0 && h != 1) || (ip != 0 && ip != 1)) {
            InterlockedIncrement(&g_conc_errors);
        }
    }
    return 0;
}

static void test_p1_regressions(void) {
    /* 1. BDP-002: send_fake_* must NOT mutate caller's WINDIVERT_ADDRESS offload flags */
    uint8_t tcp_pkt[128];
    memset(tcp_pkt, 0, sizeof(tcp_pkt));
    WINDIVERT_IPHDR *ip = (WINDIVERT_IPHDR *)tcp_pkt;
    ip->Version = 4;
    ip->HdrLength = 5;
    ip->Length = htons(40);
    ip->TTL = 128;
    ip->Protocol = IPPROTO_TCP;
    ip->SrcAddr = ipv4_be("192.168.0.105");
    ip->DstAddr = ipv4_be("162.159.135.42");

    WINDIVERT_TCPHDR *tcp = (WINDIVERT_TCPHDR *)(tcp_pkt + 20);
    tcp->SrcPort = htons(51234);
    tcp->DstPort = htons(443);
    tcp->HdrLength = 5;
    tcp->Syn = 1;
    tcp->SeqNum = htonl(0x12345678u);

    WINDIVERT_ADDRESS tcp_addr;
    memset(&tcp_addr, 0, sizeof(tcp_addr));
    tcp_addr.Outbound = 1;
    tcp_addr.IPChecksum = 0;
    tcp_addr.TCPChecksum = 0;

    /* Passing INVALID_HANDLE_VALUE exercises fake build + Send without touching network */
    send_fake_clienthello_ex(INVALID_HANDLE_VALUE, &tcp_addr, tcp_pkt, 40, tcp, 0,
                             &g_strategy, NULL, 0, 8,
                             (fooling_flags_t)(FOOL_BADSUM | FOOL_BADSEQ), 0, 64, 1);
    TEST_ASSERT(tcp_addr.IPChecksum == 0);
    TEST_ASSERT(tcp_addr.TCPChecksum == 0);

    send_fake_syndata(INVALID_HANDLE_VALUE, &tcp_addr, tcp_pkt, 40, tcp,
                      8, FOOL_BADSUM, 1);
    TEST_ASSERT(tcp_addr.IPChecksum == 0);
    TEST_ASSERT(tcp_addr.TCPChecksum == 0);

    uint8_t udp_pkt[128];
    memset(udp_pkt, 0, sizeof(udp_pkt));
    WINDIVERT_IPHDR *uip = (WINDIVERT_IPHDR *)udp_pkt;
    uip->Version = 4;
    uip->HdrLength = 5;
    uip->Length = htons(28 + 74);
    uip->TTL = 128;
    uip->Protocol = IPPROTO_UDP;
    uip->SrcAddr = ipv4_be("192.168.0.105");
    uip->DstAddr = ipv4_be("162.159.135.42");
    WINDIVERT_UDPHDR *udp = (WINDIVERT_UDPHDR *)(udp_pkt + 20);
    udp->SrcPort = htons(54321);
    udp->DstPort = htons(50012);
    udp->Length = htons(8 + 74);

    WINDIVERT_ADDRESS udp_addr;
    memset(&udp_addr, 0, sizeof(udp_addr));
    udp_addr.Outbound = 1;
    udp_addr.IPChecksum = 0;
    udp_addr.UDPChecksum = 0;

    send_fake_udp_voice(INVALID_HANDLE_VALUE, &udp_addr, udp_pkt, 28, 8, 1);
    TEST_ASSERT(udp_addr.IPChecksum == 0);
    TEST_ASSERT(udp_addr.UDPChecksum == 0);

    /* 2. BDP-004: Concurrent hostlist/ip_ranges updates (>16 swaps) with active readers */
    InterlockedExchange(&g_conc_stop, 0);
    InterlockedExchange(&g_conc_errors, 0);
    HANDLE readers[2];
    readers[0] = CreateThread(NULL, 0, conc_reader_proc, NULL, 0, NULL);
    readers[1] = CreateThread(NULL, 0, conc_reader_proc, NULL, 0, NULL);
    TEST_ASSERT(readers[0] != NULL && readers[1] != NULL);

    for (int i = 0; i < 200; i++) {
        engine_set_hostlist((i & 1) ? "youtube.com\ndiscord.com\n" : "github.com\nyoutube.com\n");
        engine_set_ip_ranges((i & 1) ? "162.159.128.0/17\n" : "104.16.0.0/13\n162.159.128.0/17\n");
    }

    InterlockedExchange(&g_conc_stop, 1);
    WaitForMultipleObjects(2, readers, TRUE, 5000);
    CloseHandle(readers[0]);
    CloseHandle(readers[1]);
    TEST_ASSERT(InterlockedCompareExchange(&g_conc_errors, 0, 0) == 0);

    /* Restore default hostlist / ip ranges */
    engine_set_hostlist("");
    engine_set_ip_ranges("");

    /* 3. BDP-015: Single source of truth for default hostlist & ip ranges */
    const char *def_hl = engine_get_default_hostlist();
    const char *def_ip = engine_get_default_ip_ranges();
    TEST_ASSERT(def_hl != NULL && strstr(def_hl, "youtube.com") != NULL && strstr(def_hl, "discord.media") != NULL);
    TEST_ASSERT(def_ip != NULL && strstr(def_ip, "162.159.128.0/17") != NULL);

    /* 4. BDP-016: NULL/empty host safely returns 0 without crashing */
    TEST_ASSERT(engine_test_host_https(NULL, 500, NULL) == 0);
    TEST_ASSERT(engine_test_host_https("", 500, NULL) == 0);

    /* 5. BDP-006: Strict SNI container bounds (ext_len=0 overread & name_len=0 must be rejected) */
    {
        uint8_t bad_ch[96];
        memset(bad_ch, 0, sizeof(bad_ch));
        bad_ch[0] = 0x16; bad_ch[1] = 0x03; bad_ch[2] = 0x01;
        bad_ch[5] = 0x01; /* ClientHello */
        /* pos=43: session_id=0, cipher_suites=0, compression=0 -> ext_total_len at pos=47 */
        bad_ch[47] = 0x00; bad_ch[48] = 0x20;
        /* ext 1 at 49: type=0x0000 (SNI), ext_len=0x0000! */
        bad_ch[49] = 0x00; bad_ch[50] = 0x00; bad_ch[51] = 0x00; bad_ch[52] = 0x00;
        /* fake data right after ext 1 mimicking SNI list */
        bad_ch[53] = 0x00; bad_ch[54] = 0x0E;
        bad_ch[55] = 0x00; bad_ch[56] = 0x00; bad_ch[57] = 0x0B;
        memcpy(bad_ch + 58, "youtube.com", 11);

        UINT off = 0, len = 0;
        TEST_ASSERT(c_find_sni(bad_ch, sizeof(bad_ch), &off, &len) == 0);
#ifdef HAVE_FAST_ANYTHING
        uint32_t roff = 0, rlen = 0;
        TEST_ASSERT(g_fast_bridge.find_sni(bad_ch, (uint32_t)sizeof(bad_ch), &roff, &rlen) == 0);
#endif
        /* Now valid ext_len=5, list_len=3, name_type=0, name_len=0 -> must be rejected */
        bad_ch[51] = 0x00; bad_ch[52] = 0x05;
        bad_ch[53] = 0x00; bad_ch[54] = 0x03;
        bad_ch[55] = 0x00; bad_ch[56] = 0x00; bad_ch[57] = 0x00;
        TEST_ASSERT(c_find_sni(bad_ch, sizeof(bad_ch), &off, &len) == 0);
#ifdef HAVE_FAST_ANYTHING
        TEST_ASSERT(g_fast_bridge.find_sni(bad_ch, (uint32_t)sizeof(bad_ch), &roff, &rlen) == 0);
#endif
    }

    /* 6. BDP-017: Valid 140-byte RFC 1035 SNI ending in .youtube.com must match both C11 and Rust */
    {
        char long_sni[160];
        memset(long_sni, 'a', 128);
        long_sni[63] = '.';
        long_sni[128] = '.';
        memcpy(long_sni + 129, "youtube.com", 12); /* total = 140 bytes */
        uint8_t ch_buf[512];
        UINT ch_len = build_sample_client_hello(ch_buf, sizeof(ch_buf), long_sni);
        TEST_ASSERT(ch_len > 0);

        UINT s_off = 0, s_len = 0;
        int is_ch = 0, has_sni = 0;
        fast_bridge_set_enabled(0);
        int c_match = inspect_tls_payload_for_strategy(ch_buf, ch_len, &s_off, &s_len, &is_ch, &has_sni);
        TEST_ASSERT(is_ch == 1 && has_sni == 1 && c_match == 1 && s_len == 140);
#ifdef HAVE_FAST_ANYTHING
        fast_bridge_set_enabled(1);
        int r_match = inspect_tls_payload_for_strategy(ch_buf, ch_len, &s_off, &s_len, &is_ch, &has_sni);
        TEST_ASSERT(is_ch == 1 && has_sni == 1 && r_match == 1 && s_len == 140);
#endif
    }

    /* 7. BDP-018: Defensive overflow guard + RFC 791 non-copied IPv4 options stripped in frag2 */
    {
        uint8_t out_dummy[128];
        UINT out_len = 0;
        TEST_ASSERT(build_fake_tcp_packet(tcp_pkt, 0xFFFFFFF8u, 1, tcp_pkt, 16, 8, FOOL_NONE, 0,
                                          out_dummy, &out_len, &tcp_addr) == 0);

        /* IPv4 packet with 28-byte header (8B non-copied Record Route option type=7, len=7 + EOL) */
        uint8_t opt_udp[128];
        memset(opt_udp, 0, sizeof(opt_udp));
        opt_udp[0] = 0x47; /* Version=4, IHL=7 (28 bytes) */
        opt_udp[2] = 0; opt_udp[3] = 28 + 8 + 32;
        opt_udp[8] = 64; opt_udp[9] = IPPROTO_UDP;
        opt_udp[20] = 0x07; /* Record Route: copied bit 0x80 == 0 */
        opt_udp[21] = 7;
        opt_udp[27] = 0;
        WINDIVERT_UDPHDR *ou = (WINDIVERT_UDPHDR *)(opt_udp + 28);
        ou->SrcPort = htons(12345); ou->DstPort = htons(443); ou->Length = htons(8 + 32);

        uint8_t sc[256], f1[256], f2[256];
        UINT l1 = 0, l2 = 0;
        TEST_ASSERT(build_udp_ip_fragments(opt_udp, 28 + 8 + 32, 28, sc, f1, &l1, f2, &l2, &udp_addr) == 1);
        TEST_ASSERT((f1[0] & 0x0F) == 7); /* frag1 keeps 28B header */
        TEST_ASSERT((f2[0] & 0x0F) == 5); /* frag2 strips non-copied option -> 20B header */
        TEST_ASSERT(l2 == 20 + (32 - 8));
    }
}

static void test_telegram_ws_proxy_and_hostlist(void) {
    const char *hl = engine_get_default_hostlist();
    TEST_ASSERT(hl != NULL);
    TEST_ASSERT(strstr(hl, "web.telegram.org") != NULL);
    TEST_ASSERT(strstr(hl, "telegram.org") != NULL);
    TEST_ASSERT(strstr(hl, "t.me") != NULL);

#ifdef HAVE_FAST_ANYTHING
    int rc = engine_tg_proxy_start(18089, 0, NULL, NULL, NULL);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(engine_tg_proxy_is_running() == 1);

    tg_proxy_stats_t st;
    engine_tg_proxy_get_stats(&st);
    TEST_ASSERT(st.running == 1);
    TEST_ASSERT(st.port == 18089);
    TEST_ASSERT(st.lan_enabled == 0);

    engine_tg_proxy_stop();
    TEST_ASSERT(engine_tg_proxy_is_running() == 0);
#endif
}

static void test_zapret2_techniques_and_circular(void) {
    /* 1. Dynamic TLS fake ClientHello: rnd + dupsid + custom fake_host ("ya.ru") */
    strategy_t st = strategy_preset_hostfakesplit();
    _snprintf_s(st.fake_host, sizeof(st.fake_host), _TRUNCATE, "ya.ru");
    st.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_DUPSID | TLS_MOD_RNDSNI);

    uint8_t real_ch[128];
    memset(real_ch, 0, sizeof(real_ch));
    real_ch[0] = 0x16; real_ch[5] = 0x01; real_ch[43] = 32;
    for (int i = 0; i < 32; i++) real_ch[44 + i] = (uint8_t)(0xA0 + i);

    uint8_t fake_ch1[768], fake_ch2[768];
    UINT len1 = build_dynamic_fake_clienthello(&st, real_ch, sizeof(real_ch), fake_ch1, sizeof(fake_ch1));
    UINT len2 = build_dynamic_fake_clienthello(&st, real_ch, sizeof(real_ch), fake_ch2, sizeof(fake_ch2));
    TEST_ASSERT(len1 > 150 && len1 == len2);
    /* TLS_MOD_RND must produce different 32B ClientRandom */
    TEST_ASSERT(memcmp(fake_ch1 + 11, fake_ch2 + 11, 32) != 0);
    /* TLS_MOD_DUPSID must copy SessionID from real ClientHello */
    TEST_ASSERT(memcmp(fake_ch1 + 44, real_ch + 44, 32) == 0);
    /* Custom fake_host must produce a structurally valid TLS ClientHello with SNI == "ya.ru" */
    UINT sni_off = 0, sni_len = 0;
    TEST_ASSERT(c_find_sni(fake_ch1, len1, &sni_off, &sni_len) == 1);
    TEST_ASSERT(sni_len == 5 && memcmp(fake_ch1 + sni_off, "ya.ru", 5) == 0);

    /* 2. FOOL_BADTS: decreases TCP Timestamp option TSval by 600000 */
    uint8_t pkt_ts[64];
    memset(pkt_ts, 0, sizeof(pkt_ts));
    WINDIVERT_IPHDR *ip = (WINDIVERT_IPHDR *)pkt_ts;
    ip->Version = 4; ip->HdrLength = 5; ip->Length = htons(52); ip->TTL = 64; ip->Protocol = IPPROTO_TCP;
    WINDIVERT_TCPHDR *tcp = (WINDIVERT_TCPHDR *)(pkt_ts + 20);
    tcp->HdrLength = 8; /* 32 bytes = 20B base + 12B options (NOP, NOP, TS[10]) */
    pkt_ts[40] = 1; pkt_ts[41] = 1; /* NOP, NOP */
    pkt_ts[42] = 8; pkt_ts[43] = 10; /* Kind=8 (TS), Len=10 */
    uint32_t orig_ts = 1000000u;
    pkt_ts[44] = (uint8_t)(orig_ts >> 24);
    pkt_ts[45] = (uint8_t)(orig_ts >> 16);
    pkt_ts[46] = (uint8_t)(orig_ts >> 8);
    pkt_ts[47] = (uint8_t)(orig_ts & 0xFFu);

    TEST_ASSERT(apply_badts_to_tcp_options(tcp, 52, pkt_ts) == 1);
    uint32_t new_ts = ((uint32_t)pkt_ts[44] << 24) | ((uint32_t)pkt_ts[45] << 16) |
                      ((uint32_t)pkt_ts[46] << 8)  | (uint32_t)pkt_ts[47];
    TEST_ASSERT(new_ts == orig_ts - 600000u);

    /* 3. WireGuard Handshake detector */
    uint8_t wg_init[148];
    memset(wg_init, 0, sizeof(wg_init));
    wg_init[0] = 1;
    TEST_ASSERT(is_wireguard_handshake(wg_init, 148) == 1);
    wg_init[1] = 5;
    TEST_ASSERT(is_wireguard_handshake(wg_init, 148) == 0);

    /* 4. Circular Auto-Failover rotates per-domain strategy after 2 retransmits / RSTs */
    engine_circular_reset();
    TEST_ASSERT(engine_circular_learned_count() == 0);
    uint32_t dst_ip = ipv4_be("142.250.74.14");
    uint8_t dst_key1[16] = {0};
    memcpy(dst_key1, &dst_ip, 4);
    int idx0 = circular_on_outbound_ch("youtube.com", dst_key1, 0, 50001, 443, 1000);
    TEST_ASSERT(idx0 == 0);
    /* Retransmit 1 (same seq) -> fail_count=1, still idx 0 */
    int idx1 = circular_on_outbound_ch("youtube.com", dst_key1, 0, 50001, 443, 1000);
    TEST_ASSERT(idx1 == 0);
    /* Retransmit 2 (same seq) -> fail_count=2 -> rotates to idx 1! */
    int idx2 = circular_on_outbound_ch("youtube.com", dst_key1, 0, 50001, 443, 1000);
    TEST_ASSERT(idx2 == 1);
    TEST_ASSERT(engine_circular_learned_count() == 1);
    /* Other domain unaffected (still idx 0) */
    uint32_t dst_ip2 = ipv4_be("162.159.135.42");
    uint8_t dst_key2[16] = {0};
    memcpy(dst_key2, &dst_ip2, 4);
    TEST_ASSERT(circular_on_outbound_ch("discord.com", dst_key2, 0, 50002, 443, 2000) == 0);
    engine_circular_reset();
}

static void test_lua54_sandbox_and_hooks(void) {
    char err[256] = {0};

    /* 1. Sandbox must block os/io/loadfile/dofile */
    const char *sandbox_test =
        "assert(os == nil, 'os must be stripped')\n"
        "assert(io == nil, 'io must be stripped')\n"
        "assert(package == nil, 'package must be stripped')\n"
        "assert(dofile == nil, 'dofile must be stripped')\n"
        "function on_tls(ctx)\n"
        "  if dpi.match_domain(ctx.host, 'youtube.com') then\n"
        "    return dpi.run('hostfakesplit', { fake_host='ya.ru', fooling='badseq,badts', seqovl=20, wssize=2 })\n"
        "  end\n"
        "  if dpi.match_domain(ctx.host, 'blocked.test') then\n"
        "    return dpi.drop()\n"
        "  end\n"
        "  return dpi.pass()\n"
        "end\n"
        "function on_udp(ctx)\n"
        "  if ctx.is_wg then\n"
        "    return dpi.udp_fake({ repeats=3, ttl=4, pad=10 })\n"
        "  end\n"
        "  return dpi.pass()\n"
        "end\n";

    TEST_ASSERT(engine_lua_load_string(sandbox_test, "unit_test.lua", err, sizeof(err)) == 1);
    TEST_ASSERT(engine_lua_is_active() == 1);

    strategy_t base = strategy_preset_fake_multidisorder();
    strategy_t out;
    lua_action_t act = lua_engine_on_tls("r1---sn.youtube.com", "142.250.74.14", 54321, 443, 512, 0, &base, &out);
    TEST_ASSERT(act == LUA_ACT_STRATEGY);
    TEST_ASSERT(out.method == DESYNC_HOSTFAKESPLIT);
    TEST_ASSERT(out.fooling == (FOOL_BADSEQ | FOOL_BADTS));
    TEST_ASSERT(out.seqovl == 20);
    TEST_ASSERT(out.wssize == 2);
    TEST_ASSERT(strcmp(out.fake_host, "ya.ru") == 0);

    act = lua_engine_on_tls("blocked.test", "1.2.3.4", 54321, 443, 512, 0, &base, &out);
    TEST_ASSERT(act == LUA_ACT_DROP);

    act = lua_engine_on_tls("example.org", "93.184.216.34", 54321, 443, 512, 0, &base, &out);
    TEST_ASSERT(act == LUA_ACT_PASS);

    uint8_t reps = 0, ttl = 0, pad = 0;
    lua_action_t uact = lua_engine_on_udp("1.2.3.4", 51820, 51820, 148, 0, 0, 1, &reps, &ttl, &pad);
    TEST_ASSERT(uact == LUA_ACT_UDP_FAKE);
    TEST_ASSERT(reps == 3 && ttl == 4 && pad == 10);

    /* 2. Infinite loop protection (50k instruction hook must abort cleanly, never hang!) */
    const char *inf_loop = "while true do end\n";
    TEST_ASSERT(engine_lua_load_string(inf_loop, "inf.lua", err, sizeof(err)) == 0);
    TEST_ASSERT(strstr(err, "limit") != NULL);

    engine_lua_unload();
    TEST_ASSERT(engine_lua_is_active() == 0);
}

typedef struct {
    int id;
    volatile LONG *errors;
} chaos_thread_arg_t;

static DWORD WINAPI lua_chaos_thread_proc(LPVOID p) {
    chaos_thread_arg_t *arg = (chaos_thread_arg_t *)p;
    strategy_t base = strategy_preset_hostfakesplit();
    strategy_t out;
    char err[128];
    const char *s1 = "function on_tls_client_hello(ctx) return dpi.run('hostfakesplit', { fake_host='ya.ru', seqovl=16 }) end";
    const char *s2 = "function on_udp_packet(ctx) return dpi.udp_fake({ repeats=2, ttl=5, pad=8 }) end";
    for (int i = 0; i < 120; i++) {
        if ((i + arg->id) % 5 == 0) {
            engine_lua_load_string((i & 1) ? s1 : s2, "chaos.lua", err, sizeof(err));
        } else if ((i + arg->id) % 11 == 0) {
            engine_lua_unload();
        } else if ((i & 1) == 0) {
            lua_engine_on_tls("youtube.com", "142.250.74.14", 50000, 443, 512, 0, &base, &out);
        } else {
            uint8_t r = 0, t = 0, pad = 0;
            lua_engine_on_udp("1.1.1.1", 51820, 51820, 148, 0, 0, 1, &r, &t, &pad);
        }
        /* Concurrently hammer Circular failover */
        uint8_t chaos_ip[16] = { 0x04, 0x03, 0x02, 0x01 };
        circular_on_outbound_ch("youtube.com", chaos_ip, 0, (uint16_t)(40000 + arg->id), htons(443), (uint32_t)(1000 + (i / 3)));
        if (i % 7 == 0) {
            circular_on_inbound_rst(chaos_ip, 0, htons(443), (uint16_t)(40000 + arg->id));
        }
        if (i % 40 == 0) {
            engine_circular_reset();
        }
    }
    return 0;
}

static void test_chaos_fuzz_and_security(void) {
    /* 1. Verify g_real_google_clienthello is exact 517B and dynamic SNI patch preserves GREASE 0x2a2a at 114..115 */
    _Static_assert(sizeof(g_real_google_clienthello) == 517u, "g_real_google_clienthello must be 517 bytes");
    TEST_ASSERT(g_real_google_clienthello[112] == 0x01 && g_real_google_clienthello[113] == 0x93);
    TEST_ASSERT(g_real_google_clienthello[114] == 0x2a && g_real_google_clienthello[115] == 0x2a);

    strategy_t st = strategy_preset_hostfakesplit();
    _snprintf_s(st.fake_host, sizeof(st.fake_host), _TRUNCATE, "ya.ru");
    uint8_t fake_buf[768];
    UINT flen = build_dynamic_fake_clienthello(&st, NULL, 0, fake_buf, sizeof(fake_buf));
    TEST_ASSERT(flen == 517u - 8u); /* "dl.google.com" (13) -> "ya.ru" (5), delta = -8 */
    /* GREASE extension type at 114..115 MUST stay intact (0x2a2a) */
    TEST_ASSERT(fake_buf[114] == 0x2a && fake_buf[115] == 0x2a);
    /* Extensions length at 112..113 MUST match flen - 114 */
    uint16_t patched_ext_len = (uint16_t)(((uint16_t)fake_buf[112] << 8) | fake_buf[113]);
    TEST_ASSERT(patched_ext_len == (uint16_t)(flen - 114u));

    /* 2. Hostlist CR-only & IP-range space/semicolon single-line parsing MUST NOT drop entries */
    engine_set_hostlist("a.example.org\rb.example.org\rc.example.org");
    TEST_ASSERT(hostlist_contains("a.example.org") == 1);
    TEST_ASSERT(hostlist_contains("b.example.org") == 1);
    TEST_ASSERT(hostlist_contains("c.example.org") == 1);
    engine_set_hostlist("");

    engine_set_ip_ranges("10.1.0.0/16; 10.2.0.0/16 10.3.0.0/16\t10.4.0.0/16");
    TEST_ASSERT(ip_range_contains(ipv4_be("10.1.5.5")) == 1);
    TEST_ASSERT(ip_range_contains(ipv4_be("10.2.5.5")) == 1);
    TEST_ASSERT(ip_range_contains(ipv4_be("10.3.5.5")) == 1);
    TEST_ASSERT(ip_range_contains(ipv4_be("10.4.5.5")) == 1);
    engine_set_ip_ranges("");

    /* 3. Adversarial Lua 5.4 sandbox attacks: MUST NEVER crash, escape, OOM, or hang! */
    char err[256] = {0};

    /* 3a. Binary bytecode rejected (text-only mode "t") */
    const char bad_bc[] = "\x1bLua54_malicious_bytecode";
    TEST_ASSERT(engine_lua_load_string(bad_bc, "bc.lua", err, sizeof(err)) == 0);

    /* 3b. Dangerous globals stripped (load, collectgarbage, string.dump) */
    const char *stripped_check =
        "assert(load == nil, 'load must be nil')\n"
        "assert(collectgarbage == nil, 'collectgarbage must be nil')\n"
        "assert(string.dump == nil, 'string.dump must be nil')\n";
    TEST_ASSERT(engine_lua_load_string(stripped_check, "sec.lua", err, sizeof(err)) == 1);

    /* 3c. Global __index bomb MUST NOT abort() process on load or dispatch */
    const char *meta_g_bomb =
        "setmetatable(_G, { __index = function() error('crash attempt') end })\n";
    TEST_ASSERT(engine_lua_load_string(meta_g_bomb, "meta_g.lua", err, sizeof(err)) == 1);

    /* 3d. Returned table __index infinite-loop bomb MUST NOT trigger Lua panic outside pcall */
    const char *meta_ret_bomb =
        "function on_tls_client_hello(ctx)\n"
        "  return setmetatable({}, { __index = function() while true do end end })\n"
        "end\n";
    TEST_ASSERT(engine_lua_load_string(meta_ret_bomb, "meta_ret.lua", err, sizeof(err)) == 1);
    strategy_t out_s;
    lua_action_t act = lua_engine_on_tls("youtube.com", "1.1.1.1", 1234, 443, 300, 0, &st, &out_s);
    TEST_ASSERT(act == LUA_ACT_FALLTHROUGH);

    /* 3e. OOM attack (100 MB string.rep) caught cleanly by 4 MB custom allocator */
    const char *oom_bomb = "local x = string.rep('A', 100 * 1024 * 1024)\n";
    TEST_ASSERT(engine_lua_load_string(oom_bomb, "oom.lua", err, sizeof(err)) == 0);

    /* 3f. ReDoS pattern attack caught by quantifier limit */
    const char *redos_bomb = "string.find('aaaaaaaaaaaaaaaaaaaaaab', 'a*a*a*a*c')\n";
    TEST_ASSERT(engine_lua_load_string(redos_bomb, "redos.lua", err, sizeof(err)) == 0);

    /* 3g. Invalid fake_host injection from Lua ignored safely */
    const char *inj_lua =
        "function on_tls_client_hello(ctx)\n"
        "  return dpi.run('hostfakesplit', { fake_host='ya.ru --all-domains', ttl=0 })\n"
        "end\n";
    TEST_ASSERT(engine_lua_load_string(inj_lua, "inj.lua", err, sizeof(err)) == 1);
    st.fake_host[0] = '\0';
    act = lua_engine_on_tls("youtube.com", "1.1.1.1", 1234, 443, 300, 0, &st, &out_s);
    TEST_ASSERT(act == LUA_ACT_STRATEGY);
    TEST_ASSERT(out_s.fake_host[0] == '\0');
    TEST_ASSERT(out_s.fake_ttl == 0);

    /* 4. Multi-threaded Lua + Circular concurrency chaos (4 threads x 120 ops) */
    volatile LONG chaos_errs = 0;
    HANDLE threads[4];
    chaos_thread_arg_t args[4];
    for (int i = 0; i < 4; i++) {
        args[i].id = i;
        args[i].errors = &chaos_errs;
        threads[i] = CreateThread(NULL, 0, lua_chaos_thread_proc, &args[i], 0, NULL);
        TEST_ASSERT(threads[i] != NULL);
    }
    WaitForMultipleObjects(4, threads, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(threads[i]);
    TEST_ASSERT(chaos_errs == 0);

    engine_lua_unload();
    engine_circular_reset();
}

static int is_valid_hostfakesplit_rfc_sni(const uint8_t *buf, UINT len) {
    if (!buf || len < 3 || len > 255) return 0;
    if (buf[0] == '.' || buf[len - 1] == '.') return 0;
    UINT label_len = 0;
    int has_dot = 0;
    for (UINT i = 0; i < len; i++) {
        unsigned char c = buf[i];
        if (c == '.') {
            if (label_len == 0 || label_len > 63) return 0;
            has_dot = 1;
            label_len = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
            label_len++;
            if (label_len > 63) return 0;
        } else {
            return 0;
        }
    }
    return has_dot && label_len > 0 && label_len <= 63;
}

static void test_p0_security_and_desync_regressions(void) {
    char err[256];

    /* 1. BDPI-042: Lua pcall/xpcall MUST NOT swallow timeout hook */
    {
        ULONGLONG t0 = GetTickCount64();
        const char *pcall_bypass = "while true do pcall(function() while true do end end) end\n";
        TEST_ASSERT(engine_lua_load_string(pcall_bypass, "pcall_bypass.lua", err, sizeof(err)) == 0);
        TEST_ASSERT((GetTickCount64() - t0) < 2000u);

        t0 = GetTickCount64();
        const char *xpcall_bypass =
            "while true do xpcall(function() while true do end end, function() while true do end end) end\n";
        TEST_ASSERT(engine_lua_load_string(xpcall_bypass, "xpcall_bypass.lua", err, sizeof(err)) == 0);
        TEST_ASSERT((GetTickCount64() - t0) < 2000u);

        t0 = GetTickCount64();
        const char *xpcall_msgh_loop =
            "xpcall(function() error('boom') end, function() while true do end end)\n";
        TEST_ASSERT(engine_lua_load_string(xpcall_msgh_loop, "xpcall_msgh.lua", err, sizeof(err)) == 0);
        TEST_ASSERT((GetTickCount64() - t0) < 2000u);

        /* pcall timeout inside on_tls hook must also abort cleanly */
        const char *hook_pcall_bomb =
            "function on_tls_client_hello(ctx)\n"
            "  while true do pcall(function() while true do end end) end\n"
            "  return dpi.pass()\n"
            "end\n";
        TEST_ASSERT(engine_lua_load_string(hook_pcall_bomb, "hook_pcall.lua", err, sizeof(err)) == 1);
        strategy_t base = strategy_preset_hostfakesplit();
        strategy_t out;
        t0 = GetTickCount64();
        lua_action_t act = lua_engine_on_tls("youtube.com", "142.250.74.14", 54321, 443, 512, 0, &base, &out);
        TEST_ASSERT(act == LUA_ACT_FALLTHROUGH);
        TEST_ASSERT((GetTickCount64() - t0) < 2000u);

        /* Normal (non-timeout) pcall error handling must still work */
        const char *legit_pcall =
            "local ok, msg = pcall(function() error('expected_err') end)\n"
            "assert(ok == false)\n"
            "function on_tls(ctx) return dpi.pass() end\n";
        TEST_ASSERT(engine_lua_load_string(legit_pcall, "legit_pcall.lua", err, sizeof(err)) == 1);
    }

    /* 2. BDPI-042: ReDoS via '?' quantifier and multi-quantifier on long strings must be blocked */
    {
        const char *q_redos =
            "local s = string.rep('a', 30)\n"
            "local p = string.rep('a?', 20) .. string.rep('a', 20)\n"
            "s:find(p)\n";
        TEST_ASSERT(engine_lua_load_string(q_redos, "q_redos.lua", err, sizeof(err)) == 0);

        const char *cubic_redos =
            "string.find(string.rep('a', 2000), '.*.*b')\n";
        TEST_ASSERT(engine_lua_load_string(cubic_redos, "cubic_redos.lua", err, sizeof(err)) == 0);

        /* Plain search on <=4096 bytes must still succeed */
        const char *legit_plain =
            "local i = string.find(string.rep('a', 2000) .. 'target', 'target', 1, true)\n"
            "assert(i == 2001)\n"
            "local m = string.match('r1---sn.youtube.com', '^[a-z0-9%-]+%.youtube%.com$')\n"
            "assert(m == 'r1---sn.youtube.com')\n";
        TEST_ASSERT(engine_lua_load_string(legit_plain, "legit_plain.lua", err, sizeof(err)) == 1);
        engine_lua_unload();
    }

    /* 3. BDPI-025: SYNDATA on cold hop_cache must drop FOOL_BADSEQ and enforce FOOL_BADSUM */
    {
        uint8_t syn_pkt[64];
        memset(syn_pkt, 0, sizeof(syn_pkt));
        WINDIVERT_IPHDR *ip = (WINDIVERT_IPHDR *)syn_pkt;
        WINDIVERT_TCPHDR *tcp = (WINDIVERT_TCPHDR *)(syn_pkt + 20);
        ip->Version = 4;
        ip->HdrLength = 5;
        ip->Length = htons(40);
        ip->TTL = 64;
        ip->Protocol = IPPROTO_TCP;
        ip->SrcAddr = ipv4_be("192.168.1.10");
        ip->DstAddr = ipv4_be("203.0.113.55");
        tcp->SrcPort = htons(54321);
        tcp->DstPort = htons(443);
        tcp->SeqNum = htonl(0x12345678u);
        tcp->HdrLength = 5;
        tcp->Syn = 1;
        tcp->Window = htons(65535);

        /* Cold hop cache */
        memset(g_hop_cache, 0, sizeof(g_hop_cache));
        if (fast_bridge_is_loaded()) g_fast_bridge.hop_cache_clear();

        strategy_t st = strategy_preset_syndata();
        st.fooling = FOOL_BADSEQ; /* Hostile/legacy config that used to poison TCP 3-way handshake */
        st.autottl_delta = 2;
        st.fake_ttl = 8;

        uint8_t syn_ttl = 0;
        fooling_flags_t syn_fool = FOOL_NONE;
        resolve_syndata_params(&st, ip, &syn_ttl, &syn_fool);
        TEST_ASSERT((syn_fool & FOOL_BADSEQ) == 0);
        TEST_ASSERT((syn_fool & FOOL_BADSUM) != 0);

        WINDIVERT_ADDRESS addr;
        memset(&addr, 0, sizeof(addr));
        addr.Outbound = 1;
        uint8_t out_valid[256], out_fake[256];
        UINT len_valid = 0, len_fake = 0;
        TEST_ASSERT(build_fake_tcp_packet(syn_pkt, 40, 0x12345678u, g_real_google_clienthello, 64,
                                          syn_ttl, FOOL_NONE, 0, out_valid, &len_valid, &addr) == 1);
        TEST_ASSERT(build_fake_tcp_packet(syn_pkt, 40, 0x12345678u, g_real_google_clienthello, 64,
                                          syn_ttl, syn_fool, 0, out_fake, &len_fake, &addr) == 1);
        WINDIVERT_TCPHDR *tv = (WINDIVERT_TCPHDR *)(out_valid + 20);
        WINDIVERT_TCPHDR *tf = (WINDIVERT_TCPHDR *)(out_fake + 20);
        TEST_ASSERT(tf->SeqNum == htonl(0x12345678u));
        TEST_ASSERT(tf->Checksum == (uint16_t)(tv->Checksum ^ 0xFFFFu));

        /* Warm hop cache (measured 12 hops, autottl_delta=2 -> eff_ttl=10 < 12 -> safe TTL without BADSEQ) */
        hop_cache_record(ip->DstAddr, 52); /* initial 64 -> 12 hops */
        resolve_syndata_params(&st, ip, &syn_ttl, &syn_fool);
        TEST_ASSERT(syn_ttl == 10);
        TEST_ASSERT((syn_fool & FOOL_BADSEQ) == 0);
    }

    /* 4. BDPI-026: HOSTFAKESPLIT on Win10/11 (no TCP TS), IPv6, and valid RFC SNI generation */
    {
        uint8_t pkt_no_ts[128];
        build_ipv4_tcp_template(pkt_no_ts, 20);
        WINDIVERT_IPHDR *ip4 = (WINDIVERT_IPHDR *)pkt_no_ts;
        WINDIVERT_TCPHDR *tcp4 = (WINDIVERT_TCPHDR *)(pkt_no_ts + 20);
        ip4->DstAddr = ipv4_be("203.0.113.77");
        TEST_ASSERT(tcp_packet_has_timestamp(pkt_no_ts, 40, tcp4) == 0);

        memset(g_hop_cache, 0, sizeof(g_hop_cache));
        if (fast_bridge_is_loaded()) g_fast_bridge.hop_cache_clear();

        strategy_t hfs = strategy_preset_hostfakesplit();
        hfs.fooling = (fooling_flags_t)(FOOL_BADSEQ | FOOL_BADTS); /* Legacy Win10/11 failing combo */
        uint8_t out_ttl = 0;
        fooling_flags_t out_fool = FOOL_NONE;
        resolve_hostfakesplit_params(&hfs, ip4, pkt_no_ts, 40, tcp4, 8, &out_ttl, &out_fool);
        TEST_ASSERT((out_fool & FOOL_BADSEQ) == 0);
        TEST_ASSERT((out_fool & FOOL_BADTS) == 0); /* Dropped because no TS option in packet */
        TEST_ASSERT((out_fool & FOOL_BADSUM) != 0);

        /* Verify build_fake_tcp_packet preserves exact SeqNum (does NOT fall back to BADSEQ!) */
        WINDIVERT_ADDRESS addr;
        memset(&addr, 0, sizeof(addr));
        addr.Outbound = 1;
        uint8_t out_pkt[256];
        UINT out_len = 0;
        const uint8_t sample[16] = "abcde1234.ya.ru";
        TEST_ASSERT(build_fake_tcp_packet(pkt_no_ts, 40, 100120u, sample, 15,
                                          out_ttl, out_fool, 0, out_pkt, &out_len, &addr) == 1);
        WINDIVERT_TCPHDR *ftcp = (WINDIVERT_TCPHDR *)(out_pkt + 20);
        TEST_ASSERT(ftcp->SeqNum == htonl(100120u));

        /* IPv4 WITH TCP Timestamp option (NOP, NOP, TS Kind=8 Len=10) -> FOOL_BADTS preserved */
        uint8_t pkt_ts[128];
        memset(pkt_ts, 0, sizeof(pkt_ts));
        memcpy(pkt_ts, pkt_no_ts, 40);
        WINDIVERT_IPHDR *ip_ts = (WINDIVERT_IPHDR *)pkt_ts;
        WINDIVERT_TCPHDR *tcp_ts = (WINDIVERT_TCPHDR *)(pkt_ts + 20);
        ip_ts->Length = htons(52 + 20);
        tcp_ts->HdrLength = 8; /* 32 bytes TCP header */
        pkt_ts[40] = 1; pkt_ts[41] = 1; /* NOP, NOP */
        pkt_ts[42] = 8; pkt_ts[43] = 10; /* Kind=8, Len=10 */
        pkt_ts[44] = 0x10; pkt_ts[45] = 0x20; pkt_ts[46] = 0x30; pkt_ts[47] = 0x40;
        TEST_ASSERT(tcp_packet_has_timestamp(pkt_ts, 52, tcp_ts) == 1);
        resolve_hostfakesplit_params(&hfs, ip_ts, pkt_ts, 52, tcp_ts, 8, &out_ttl, &out_fool);
        TEST_ASSERT((out_fool & FOOL_BADSEQ) == 0);
        TEST_ASSERT((out_fool & FOOL_BADTS) != 0);

        /* IPv6 (ip_hdr == NULL) with FOOL_BADSEQ only -> must enforce FOOL_BADSUM */
        uint8_t pkt6[128];
        build_ipv6_tcp_template(pkt6, 20);
        WINDIVERT_TCPHDR *tcp6 = (WINDIVERT_TCPHDR *)(pkt6 + 40);
        hfs.fooling = FOOL_BADSEQ;
        resolve_hostfakesplit_params(&hfs, NULL, pkt6, 60, tcp6, 8, &out_ttl, &out_fool);
        TEST_ASSERT((out_fool & FOOL_BADSEQ) == 0);
        TEST_ASSERT((out_fool & FOOL_BADSUM) != 0);

        /* Valid RFC 1035 fake SNI generation across edge lengths (no "ya.ruaaaaaaaa" TLD garbage!) */
        uint8_t fsni[256];
        _snprintf_s(hfs.fake_host, sizeof(hfs.fake_host), _TRUNCATE, "ya.ru");
        const UINT test_lens[] = { 4, 5, 6, 7, 15, 32, 64, 140 };
        for (size_t i = 0; i < sizeof(test_lens) / sizeof(test_lens[0]); i++) {
            UINT tl = test_lens[i];
            memset(fsni, 0, sizeof(fsni));
            UINT got = build_hostfakesplit_sni(&hfs, tl, fsni);
            TEST_ASSERT(got == tl);
            TEST_ASSERT(is_valid_hostfakesplit_rfc_sni(fsni, got) == 1);
            if (tl == 15) {
                TEST_ASSERT(memcmp(fsni + tl - 6, ".ya.ru", 6) == 0);
            }
        }
    }
}

static void test_p1_audit_regressions(void) {
    char err[256];

    /* 1. BDPI-001 & BDPI-002: Lua load/unload while suspended must not leak or silently skip unload */
    {
        const char *ok_lua = "function on_tls_client_hello(ctx) return dpi.pass() end\n";
        TEST_ASSERT(engine_lua_load_string(ok_lua, "p1_s1.lua", err, sizeof(err)) == 1);
        TEST_ASSERT(engine_lua_is_active() == 1);
        TEST_ASSERT(engine_lua_has_tls_hook() == 1);
        TEST_ASSERT(engine_lua_has_udp_hook() == 0);

        engine_lua_set_suspended(1);
        /* Loading a replacement script while suspended must succeed cleanly (no VM/budget leak) */
        const char *ok_lua2 = "function on_udp_packet(ctx) return dpi.pass() end\n";
        TEST_ASSERT(engine_lua_load_string(ok_lua2, "p1_s2.lua", err, sizeof(err)) == 1);
        TEST_ASSERT(engine_lua_has_tls_hook() == 0);
        TEST_ASSERT(engine_lua_has_udp_hook() == 1);
        /* Unloading while suspended MUST actually unload the VM */
        engine_lua_unload();
        TEST_ASSERT(engine_lua_is_active() == 0);
        engine_lua_set_suspended(0);
    }

    /* 2. BDPI-046: lua_engine_load_file must open UTF-8 paths with Cyrillic characters */
    {
        wchar_t tmpDir[MAX_PATH] = {0};
        DWORD n = GetTempPathW(MAX_PATH, tmpDir);
        TEST_ASSERT(n > 0 && n < MAX_PATH);
        wchar_t wfile[MAX_PATH] = {0};
        _snwprintf_s(wfile, MAX_PATH, _TRUNCATE, L"%sBypassDPI_\x0442\x0435\x0441\x0442_%lu.lua",
                     tmpDir, (unsigned long)GetCurrentProcessId());
        FILE *fp = NULL;
        TEST_ASSERT(_wfopen_s(&fp, wfile, L"wb") == 0 && fp != NULL);
        const char *body = "function on_tls(ctx) return dpi.pass() end\n";
        fwrite(body, 1, strlen(body), fp);
        fclose(fp);

        char utf8Path[1024] = {0};
        int ulen = WideCharToMultiByte(CP_UTF8, 0, wfile, -1, utf8Path, (int)sizeof(utf8Path), NULL, NULL);
        TEST_ASSERT(ulen > 0);
        TEST_ASSERT(engine_lua_load_file(utf8Path, err, sizeof(err)) == 1);
        TEST_ASSERT(engine_lua_is_active() == 1);
        TEST_ASSERT(engine_lua_has_tls_hook() == 1);
        engine_lua_unload();
        DeleteFileW(wfile);
    }

    /* 3. BDPI-031 & BDPI-032: WinDivert filter has !loopback and enables AutoTTL when Lua TLS hook active */
    {
        char flt[1024];
        strategy_t st = strategy_preset_split();
        st.autottl_delta = 0;
        st.auto_circular = 0;
        st.wgobfs = 0;

        engine_build_windivert_filter(&st, 0, 0, flt, sizeof(flt));
        TEST_ASSERT(strncmp(flt, "!loopback and ", 14) == 0);
        TEST_ASSERT(strstr(flt, "inbound and ") == NULL);
        TEST_ASSERT(strstr(flt, "udp.PayloadLength == 148") == NULL);
        TEST_ASSERT(strstr(flt, "tcp.DstPort == 2053") != NULL);
        TEST_ASSERT(strstr(flt, "tcp.DstPort == 8443") != NULL);
        {
            const char *err_str = NULL;
            UINT err_pos = 0;
            char obj[1024];
            TEST_ASSERT(WinDivertHelperCompileFilter(flt, WINDIVERT_LAYER_NETWORK, obj, sizeof(obj), &err_str, &err_pos));
        }

        /* Active Lua TLS hook MUST turn on inbound SYN-ACK capture for AutoTTL (443 + alt TLS ports) */
        engine_build_windivert_filter(&st, 1, 0, flt, sizeof(flt));
        TEST_ASSERT(strncmp(flt, "!loopback and ", 14) == 0);
        TEST_ASSERT(strstr(flt, "inbound and (tcp.SrcPort == 443") != NULL);
        TEST_ASSERT(strstr(flt, "tcp.SrcPort == 8443) and tcp.Syn and tcp.Ack") != NULL);
        {
            const char *err_str = NULL;
            UINT err_pos = 0;
            char obj[1024];
            TEST_ASSERT(WinDivertHelperCompileFilter(flt, WINDIVERT_LAYER_NETWORK, obj, sizeof(obj), &err_str, &err_pos));
        }

        /* Active Lua UDP hook MUST turn on WG/UDP capture */
        engine_build_windivert_filter(&st, 0, 1, flt, sizeof(flt));
        TEST_ASSERT(strstr(flt, "udp.PayloadLength == 148") != NULL);
    }

    /* 3b. FOOL_MD5SIG (RFC 2385 TCP Option 19) on IPv4, IPv4+TS, IPv6, and hostfakesplit NAT-safety */
    {
        uint8_t orig4[128], out4[512];
        uint8_t payload[24];
        memset(payload, 0x5A, sizeof(payload));
        build_ipv4_tcp_template(orig4, 20);
        WINDIVERT_ADDRESS addr;
        memset(&addr, 0, sizeof(addr));
        addr.Outbound = 1;

        /* IPv4 no-options + FOOL_MD5SIG -> +20B TCP options, HdrLength=10, valid parse & untouched payload */
        UINT out_len = 0;
        TEST_ASSERT(build_fake_tcp_packet(orig4, 40, 100000, payload, sizeof(payload),
                                          8, FOOL_MD5SIG, 0, out4, &out_len, &addr) == 1);
        TEST_ASSERT(out_len == 40u + 20u + sizeof(payload));
        PWINDIVERT_IPHDR p_ip = NULL;
        PWINDIVERT_TCPHDR p_tcp = NULL;
        PVOID p_pl = NULL;
        UINT p_pl_len = 0;
        TEST_ASSERT(WinDivertHelperParsePacket(out4, out_len, &p_ip, NULL, NULL, NULL, NULL,
                                               &p_tcp, NULL, &p_pl, &p_pl_len, NULL, NULL));
        TEST_ASSERT(p_ip != NULL && p_tcp != NULL && p_tcp->HdrLength == 10);
        TEST_ASSERT(ntohl(p_tcp->SeqNum) == 100000u);
        TEST_ASSERT(out4[40] == 1u && out4[41] == 1u && out4[42] == 19u && out4[43] == 18u);
        TEST_ASSERT(p_pl_len == sizeof(payload) && memcmp(p_pl, payload, sizeof(payload)) == 0);

        /* IPv4 WITH TCP Timestamp (52B header) + FOOL_MD5SIG|FOOL_BADTS -> 72B header (HdrLength=13), both applied */
        uint8_t orig_ts[128];
        memset(orig_ts, 0, sizeof(orig_ts));
        memcpy(orig_ts, orig4, 40);
        WINDIVERT_IPHDR *ip_ts = (WINDIVERT_IPHDR *)orig_ts;
        WINDIVERT_TCPHDR *tcp_ts = (WINDIVERT_TCPHDR *)(orig_ts + 20);
        tcp_ts->HdrLength = 8; /* 32B TCP header (12B opts) */
        ip_ts->Length = htons(52 + 20);
        orig_ts[40] = 1; orig_ts[41] = 1; orig_ts[42] = 8; orig_ts[43] = 10;
        orig_ts[44] = 0x00; orig_ts[45] = 0x10; orig_ts[46] = 0x00; orig_ts[47] = 0x00; /* TSval = 1048576 */
        out_len = 0;
        TEST_ASSERT(build_fake_tcp_packet(orig_ts, 52, 100000, payload, sizeof(payload),
                                          8, (fooling_flags_t)(FOOL_MD5SIG | FOOL_BADTS), 0, out4, &out_len, &addr) == 1);
        TEST_ASSERT(out_len == 52u + 20u + sizeof(payload));
        p_tcp = (PWINDIVERT_TCPHDR)(out4 + 20);
        TEST_ASSERT(p_tcp->HdrLength == 13);
        TEST_ASSERT(ntohl(p_tcp->SeqNum) == 100000u);
        uint32_t patched_ts = ((uint32_t)out4[44] << 24) | ((uint32_t)out4[45] << 16) |
                              ((uint32_t)out4[46] << 8)  | (uint32_t)out4[47];
        TEST_ASSERT(patched_ts == (1048576u - 600000u));
        TEST_ASSERT(out4[52] == 1u && out4[53] == 1u && out4[54] == 19u && out4[55] == 18u);

        /* IPv6 + FOOL_MD5SIG -> +20B TCP options, ip6->Length updated */
        uint8_t orig6[128], out6[512];
        build_ipv6_tcp_template(orig6, 20);
        out_len = 0;
        TEST_ASSERT(build_fake_tcp_packet(orig6, 60, 500000, payload, sizeof(payload),
                                          8, FOOL_MD5SIG, 0, out6, &out_len, &addr) == 1);
        TEST_ASSERT(out_len == 60u + 20u + sizeof(payload));
        PWINDIVERT_IPV6HDR p_ip6 = NULL;
        TEST_ASSERT(WinDivertHelperParsePacket(out6, out_len, NULL, &p_ip6, NULL, NULL, NULL,
                                               &p_tcp, NULL, &p_pl, &p_pl_len, NULL, NULL));
        TEST_ASSERT(p_ip6 != NULL && p_tcp != NULL && p_tcp->HdrLength == 10);
        TEST_ASSERT(ntohs(p_ip6->Length) == (uint16_t)(40u + sizeof(payload)));
        TEST_ASSERT(out6[60] == 1u && out6[61] == 1u && out6[62] == 19u && out6[63] == 18u);

        /* HostFakeSplit with FOOL_MD5SIG on Win10/11 without TCP TS MUST keep MD5SIG and NOT force BADSUM */
        strategy_t hfs = strategy_preset_hostfakesplit();
        hfs.fooling = (fooling_flags_t)(FOOL_MD5SIG | FOOL_BADTS);
        uint8_t hfs_ttl = 0;
        fooling_flags_t hfs_fool = FOOL_NONE;
        resolve_hostfakesplit_params(&hfs, (PWINDIVERT_IPHDR)orig4, orig4, 40, (PWINDIVERT_TCPHDR)(orig4 + 20), 8, &hfs_ttl, &hfs_fool);
        TEST_ASSERT((hfs_fool & FOOL_MD5SIG) != 0);
        TEST_ASSERT((hfs_fool & FOOL_BADTS) == 0);
        TEST_ASSERT((hfs_fool & FOOL_BADSUM) == 0);
    }

    /* 4. BDPI-028 & BDPI-030: DESYNC_FAKE on 2nd PQ segment (allow_fake=0, wssize=0, seqovl=0) returns 0 */
    {
        uint8_t pkt[128];
        build_ipv4_tcp_template(pkt, 20);
        WINDIVERT_IPHDR *ip = (WINDIVERT_IPHDR *)pkt;
        WINDIVERT_TCPHDR *tcp = (WINDIVERT_TCPHDR *)(pkt + 20);
        WINDIVERT_ADDRESS addr;
        memset(&addr, 0, sizeof(addr));
        addr.Outbound = 1;

        strategy_t st = strategy_preset_fake();
        st.wssize = 0;
        st.seqovl = 16; /* Must be ignored on 2nd segment (allow_fake=0) -> eff_seqovl=0 -> returns 0! */
        int handled = apply_strategy_to_segment(INVALID_HANDLE_VALUE, &addr, pkt, 60, ip, NULL, tcp,
                                                pkt + 40, 20, 0, 0, 0, "pq-seg2", &st);
        TEST_ASSERT(handled == 0);

        /* Truncated packet must fail WinDivertHelperParsePacket cleanly in build_fake_tcp_packet */
        uint8_t bad_orig[10];
        memset(bad_orig, 0, sizeof(bad_orig));
        uint8_t out_bad[64];
        UINT out_bad_len = 0;
        TEST_ASSERT(build_fake_tcp_packet(bad_orig, 10, 1, bad_orig, 4, 8, FOOL_BADSUM, 0,
                                          out_bad, &out_bad_len, &addr) == 0);
    }

    /* 5. BDPI-054: engine_cancel_http aborts engine_http_get_text immediately */
    {
        engine_cancel_http();
        char *buf = NULL;
        size_t len = 0;
        TEST_ASSERT(engine_http_get_text("https://example.com/", 5000, &buf, &len) == 0);
        TEST_ASSERT(buf == NULL && len == 0);
        engine_reset_http_cancel();
    }
}

static void test_p2_audit_regressions(void) {
    /* 1. BDPI-033: IPv6 AutoTTL hop_cache6 + AutoCircular IPv6 + IPv6 DNS sinkhole check */
    {
        uint8_t ip6_a[16] = {0x2a,0x00,0x14,0x50,0x40,0x10,0x0c,0x08,0,0,0,0,0,0,0,0x64};
        uint8_t hops = 0;
        memset(g_hop6_cache, 0, sizeof(g_hop6_cache));
        TEST_ASSERT(hop6_cache_lookup(ip6_a, &hops) == 0);
        hop6_cache_record(ip6_a, 52); /* 64 - 52 = 12 hops */
        TEST_ASSERT(hop6_cache_lookup(ip6_a, &hops) == 1 && hops == 12);

        WINDIVERT_IPV6HDR ip6_hdr;
        memset(&ip6_hdr, 0, sizeof(ip6_hdr));
        memcpy(ip6_hdr.DstAddr, ip6_a, 16);
        strategy_t st = strategy_preset_hostfakesplit();
        st.autottl_delta = 2; st.autottl_min = 3; st.autottl_max = 20; st.fake_ttl = 8;
        TEST_ASSERT(resolve_effective_fake_ttl_ex(&st, NULL, &ip6_hdr) == 10);

        /* IPv6 AutoCircular rotates on 2 IPv6 RSTs */
        engine_circular_reset();
        TEST_ASSERT(circular_on_outbound_ch("ipv6.youtube.com", ip6_a, 1, htons(51000), htons(443), 100) == 0);
        circular_on_inbound_rst(ip6_a, 1, htons(443), htons(51000));
        TEST_ASSERT(circular_on_outbound_ch("ipv6.youtube.com", ip6_a, 1, htons(51001), htons(443), 200) == 0);
        circular_on_inbound_rst(ip6_a, 1, htons(443), htons(51001));
        TEST_ASSERT(circular_on_outbound_ch("ipv6.youtube.com", ip6_a, 1, htons(51002), htons(443), 300) == 1);
        engine_circular_reset();

        TEST_ASSERT(is_dns_sinkhole_ip("::1") == 1);
        TEST_ASSERT(is_dns_sinkhole_ip("::") == 1);
        TEST_ASSERT(is_dns_sinkhole_ip("2606:4700:4700::1111") == 0);
    }

    /* 2. BDPI-034: build_udp_ip_fragments MUST reject already-fragmented IPv4 packets */
    {
        uint8_t udp_pkt[96];
        memset(udp_pkt, 0, sizeof(udp_pkt));
        udp_pkt[0] = 0x45;
        udp_pkt[2] = 0; udp_pkt[3] = 20 + 8 + 32;
        udp_pkt[8] = 64; udp_pkt[9] = IPPROTO_UDP;
        WINDIVERT_UDPHDR *u = (WINDIVERT_UDPHDR *)(udp_pkt + 20);
        u->SrcPort = htons(55555); u->DstPort = htons(443); u->Length = htons(8 + 32);

        WINDIVERT_ADDRESS addr;
        memset(&addr, 0, sizeof(addr));
        addr.Outbound = 1;
        uint8_t sc[128], f1[128], f2[128];
        UINT l1 = 0, l2 = 0;

        /* MF=1 -> must reject */
        udp_pkt[6] = 0x20; udp_pkt[7] = 0x00;
        TEST_ASSERT(build_udp_ip_fragments(udp_pkt, 60, 20, sc, f1, &l1, f2, &l2, &addr) == 0);
        /* Non-zero FragOff -> must reject */
        udp_pkt[6] = 0x00; udp_pkt[7] = 0x02;
        TEST_ASSERT(build_udp_ip_fragments(udp_pkt, 60, 20, sc, f1, &l1, f2, &l2, &addr) == 0);
        /* DF=1, FragOff=0 -> unfragmented, must succeed */
        udp_pkt[6] = 0x40; udp_pkt[7] = 0x00;
        TEST_ASSERT(build_udp_ip_fragments(udp_pkt, 60, 20, sc, f1, &l1, f2, &l2, &addr) == 1);
    }

    /* 3. BDPI-013: apply_wssize_scale_to_syn patches TCP Window Scale (Kind=3, Len=3) & filter captures SYN */
    {
        uint8_t syn_pkt[64];
        memset(syn_pkt, 0, sizeof(syn_pkt));
        WINDIVERT_IPHDR *ip = (WINDIVERT_IPHDR *)syn_pkt;
        ip->Version = 4; ip->HdrLength = 5; ip->Length = htons(48); ip->TTL = 64; ip->Protocol = IPPROTO_TCP;
        WINDIVERT_TCPHDR *tcp = (WINDIVERT_TCPHDR *)(syn_pkt + 20);
        tcp->Syn = 1; tcp->HdrLength = 7; /* 28B TCP header = 20B + 8B options */
        /* MSS(4B) + NOP(1B) + WScale(3B: kind=3, len=3, shift=8) */
        syn_pkt[40] = 2; syn_pkt[41] = 4; syn_pkt[42] = 0x05; syn_pkt[43] = 0xB4;
        syn_pkt[44] = 1;
        syn_pkt[45] = 3; syn_pkt[46] = 3; syn_pkt[47] = 8;

        TEST_ASSERT(apply_wssize_scale_to_syn(syn_pkt, 48, tcp, 6, NULL) == 1);
        TEST_ASSERT(syn_pkt[47] == 6);
        /* Already equal -> returns 0 */
        TEST_ASSERT(apply_wssize_scale_to_syn(syn_pkt, 48, tcp, 6, NULL) == 0);

        strategy_t st = strategy_preset_split();
        st.wssize = 1;
        st.wssize_scale = 6;
        char flt[1024];
        engine_build_windivert_filter(&st, 0, 0, flt, sizeof(flt));
        TEST_ASSERT(strstr(flt, "tcp.Syn") != NULL);
    }

    /* 4. BDPI-059: C11 O(labels) hostlist hash index & O(log M) merged IP intervals accuracy */
    {
        fast_bridge_set_enabled(0);
        engine_set_hostlist("Example.COM\n*.sub.test.org\nfoo.bar.baz\n");
        TEST_ASSERT(c_hostlist_contains("example.com") == 1);
        TEST_ASSERT(c_hostlist_contains("API.EXAMPLE.COM") == 1);
        TEST_ASSERT(c_hostlist_contains("notexample.com") == 0);
        TEST_ASSERT(c_hostlist_contains("a.b.sub.test.org") == 1);
        TEST_ASSERT(c_hostlist_contains("test.org") == 0);

        /* Adjacent & overlapping CIDRs merged cleanly (10.0.0.0/24 + 10.0.1.0/24 + 255.255.255.255/32) */
        engine_set_ip_ranges("10.0.1.0/24\n10.0.0.0/24\n10.0.0.128/25\n255.255.255.255/32\n");
        TEST_ASSERT(c_ip_range_contains(ipv4_be("10.0.0.1")) == 1);
        TEST_ASSERT(c_ip_range_contains(ipv4_be("10.0.1.254")) == 1);
        TEST_ASSERT(c_ip_range_contains(ipv4_be("10.0.2.0")) == 0);
        TEST_ASSERT(c_ip_range_contains(ipv4_be("255.255.255.255")) == 1);
        TEST_ASSERT(c_ip_range_contains(ipv4_be("255.255.255.254")) == 0);

        engine_set_hostlist("");
        engine_set_ip_ranges("");
        fast_bridge_reload_from_env();
    }
}

static void test_p3_audit_regressions(void) {
    /* 1. BDPI-039: RFC 6066 multi-entry ServerNameList + TLS record boundary enforcement (C11 & Rust parity) */
    {
        const char *sni_str = "multi.youtube.com";
        const size_t sni_len = strlen(sni_str);
        const uint8_t unk[6] = { 0x01, 0x00, 0x03, 'f', 'o', 'o' };
        const size_t list_len = sizeof(unk) + 1 + 2 + sni_len;
        const size_t ext_sni_body = 2 + list_len;
        const size_t ext_total = 4 + ext_sni_body;
        const size_t hs_body = 2 + 32 + 1 + 4 + 2 + 2 + ext_total;
        const size_t total = 5 + 4 + hs_body;

        uint8_t ch[256];
        size_t p = 0;
        ch[p++] = 0x16; ch[p++] = 0x03; ch[p++] = 0x01;
        ch[p++] = (uint8_t)((total - 5) >> 8); ch[p++] = (uint8_t)((total - 5) & 0xFF);
        ch[p++] = 0x01;
        ch[p++] = (uint8_t)(hs_body >> 16); ch[p++] = (uint8_t)((hs_body >> 8) & 0xFF); ch[p++] = (uint8_t)(hs_body & 0xFF);
        ch[p++] = 0x03; ch[p++] = 0x03;
        for (int i = 0; i < 32; i++) ch[p++] = (uint8_t)(i + 1);
        ch[p++] = 0x00;
        ch[p++] = 0x00; ch[p++] = 0x02; ch[p++] = 0x13; ch[p++] = 0x01;
        ch[p++] = 0x01; ch[p++] = 0x00;
        ch[p++] = (uint8_t)(ext_total >> 8); ch[p++] = (uint8_t)(ext_total & 0xFF);
        ch[p++] = 0x00; ch[p++] = 0x00;
        ch[p++] = (uint8_t)(ext_sni_body >> 8); ch[p++] = (uint8_t)(ext_sni_body & 0xFF);
        ch[p++] = (uint8_t)(list_len >> 8); ch[p++] = (uint8_t)(list_len & 0xFF);
        memcpy(ch + p, unk, sizeof(unk)); p += sizeof(unk);
        ch[p++] = 0x00;
        ch[p++] = (uint8_t)(sni_len >> 8); ch[p++] = (uint8_t)(sni_len & 0xFF);
        memcpy(ch + p, sni_str, sni_len); p += sni_len;
        TEST_ASSERT(p == total);

        UINT c_off = 0, c_len = 0;
        TEST_ASSERT(c_find_sni(ch, (UINT)p, &c_off, &c_len) == 1);
        TEST_ASSERT(c_len == (UINT)sni_len && memcmp(ch + c_off, sni_str, sni_len) == 0);

        if (fast_bridge_is_loaded()) {
            uint32_t r_off = 0, r_len = 0;
            TEST_ASSERT(g_fast_bridge.find_sni(ch, (uint32_t)p, &r_off, &r_len) == 1);
            TEST_ASSERT(r_off == c_off && r_len == c_len);
        }

        /* Coalesced 2nd TLS record beyond rec_len must NOT be scanned by C11 or Rust */
        uint8_t coalesced[96];
        size_t q = 0;
        coalesced[q++] = 0x16; coalesced[q++] = 0x03; coalesced[q++] = 0x01;
        coalesced[q++] = 0x00; coalesced[q++] = 0x2F;
        coalesced[q++] = 0x01; coalesced[q++] = 0x00; coalesced[q++] = 0x00; coalesced[q++] = 0x2B;
        coalesced[q++] = 0x03; coalesced[q++] = 0x03;
        for (int i = 0; i < 32; i++) coalesced[q++] = (uint8_t)(i + 1);
        coalesced[q++] = 0x00;
        coalesced[q++] = 0x00; coalesced[q++] = 0x02; coalesced[q++] = 0x13; coalesced[q++] = 0x01;
        coalesced[q++] = 0x01; coalesced[q++] = 0x00;
        coalesced[q++] = 0x00; coalesced[q++] = 0x40; /* Claims more extensions than rec_len */
        TEST_ASSERT(q == 5 + 0x2F);
        const uint8_t trail[] = { 0x00, 0x00, 0x00, 0x0C, 0x00, 0x0A, 0x00, 0x00, 0x07, 'b','a','d','.','o','r','g' };
        memcpy(coalesced + q, trail, sizeof(trail)); q += sizeof(trail);

        TEST_ASSERT(c_find_sni(coalesced, (UINT)q, &c_off, &c_len) == 0);
        if (fast_bridge_is_loaded()) {
            uint32_t r_off = 0, r_len = 0;
            TEST_ASSERT(g_fast_bridge.find_sni(coalesced, (uint32_t)q, &r_off, &r_len) == 0);
        }
    }

    /* 2. BDPI-039: 63-byte fake_host support in build_dynamic_fake_clienthello & IPv4/IPv6 MTU check */
    {
        strategy_t st = strategy_preset_hostfakesplit();
        const char *long_host = "sub1.sub2.sub3.long-legitimate-sni-hostname-for-dpi.example.org"; /* 63 chars */
        TEST_ASSERT(strlen(long_host) == 63u);
        _snprintf_s(st.fake_host, sizeof(st.fake_host), _TRUNCATE, "%s", long_host);
        uint8_t fake_buf[768];
        UINT flen = build_dynamic_fake_clienthello(&st, NULL, 0, fake_buf, sizeof(fake_buf));
        TEST_ASSERT(flen == 517u + (63u - 13u));
        UINT s_off = 0, s_len = 0;
        TEST_ASSERT(c_find_sni(fake_buf, flen, &s_off, &s_len) == 1);
        TEST_ASSERT(s_len == 63u && memcmp(fake_buf + s_off, long_host, 63u) == 0);

        const uint8_t ip4_hdr[20] = { 0x45 };
        const uint8_t ip6_hdr[40] = { 0x60 };
        _Static_assert(MAX_PACKET == 65575u, "MAX_PACKET must equal WINDIVERT_MTU_MAX (65575)");
        TEST_ASSERT(packet_fits_ip_mtu(ip4_hdr, 65535u) == 1);
        TEST_ASSERT(packet_fits_ip_mtu(ip4_hdr, 65536u) == 0);
        TEST_ASSERT(packet_fits_ip_mtu(ip6_hdr, 65575u) == 1);
        TEST_ASSERT(packet_fits_ip_mtu(ip6_hdr, 65576u) == 0);
    }

    /* 3. v3.2: engine_sha256_file (NIST "abc" vector) & Lua wssize_scale option */
    {
        wchar_t tmpDir[MAX_PATH] = {0};
        DWORD n = GetTempPathW(MAX_PATH, tmpDir);
        TEST_ASSERT(n > 0 && n < MAX_PATH);
        wchar_t fpath[MAX_PATH] = {0};
        _snwprintf_s(fpath, MAX_PATH, _TRUNCATE, L"%sBypassDPI_sha256_%lu.bin", tmpDir, (unsigned long)GetCurrentProcessId());
        FILE *fp = NULL;
        TEST_ASSERT(_wfopen_s(&fp, fpath, L"wb") == 0 && fp != NULL);
        fwrite("abc", 1, 3, fp);
        fclose(fp);

        char hex[65] = {0};
        TEST_ASSERT(engine_sha256_file(fpath, hex, sizeof(hex)) == 1);
        TEST_ASSERT(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
        DeleteFileW(fpath);

        char err[128] = {0};
        const char *ws_lua =
            "function on_tls_client_hello(ctx)\n"
            "  return dpi.run('fake_multidisorder', { ttl=6, wssize=1, wssize_scale=6, fooling='badseq' })\n"
            "end\n";
        TEST_ASSERT(engine_lua_load_string(ws_lua, "ws_test.lua", err, sizeof(err)) == 1);
        strategy_t base = strategy_preset_split(), out;
        TEST_ASSERT(lua_engine_on_tls("youtube.com", "1.1.1.1", 12345, 443, 300, 0, &base, &out) == LUA_ACT_STRATEGY);
        TEST_ASSERT(out.method == DESYNC_FAKE_MULTIDISORDER && out.wssize == 1 && out.wssize_scale == 6);

        /* 4. v3.2 MCP v2.0: isolated engine_lua_dry_run_tls must NOT disturb active g_L */
        {
            const char *dry_ok =
                "function on_tls_client_hello(ctx)\n"
                "  if dpi.match_domain(ctx.sni, 'googlevideo.com') then\n"
                "    return dpi.run('hostfakesplit', { fake_host='ya.ru', fooling='md5sig,badts', wssize=1, wssize_scale=6 })\n"
                "  end\n"
                "  return nil\n"
                "end\n";
            strategy_t dry_out;
            int dry_act = -1;
            char dry_err[256] = {0};
            TEST_ASSERT(engine_lua_dry_run_tls(dry_ok, "rr1---sn.googlevideo.com", &base, &dry_out, &dry_act, dry_err, sizeof(dry_err)) == 1);
            TEST_ASSERT(dry_act == LUA_ACT_STRATEGY);
            TEST_ASSERT(dry_out.method == DESYNC_HOSTFAKESPLIT);
            TEST_ASSERT(dry_out.fooling == (fooling_flags_t)(FOOL_MD5SIG | FOOL_BADTS));
            TEST_ASSERT(dry_out.wssize == 1 && dry_out.wssize_scale == 6);
            TEST_ASSERT(strcmp(dry_out.fake_host, "ya.ru") == 0);

            /* Syntax error fails cleanly with message */
            dry_err[0] = '\0';
            TEST_ASSERT(engine_lua_dry_run_tls("function broken(", "youtube.com", &base, &dry_out, &dry_act, dry_err, sizeof(dry_err)) == 0);
            TEST_ASSERT(dry_err[0] != '\0');

            /* Infinite loop trips sandbox instruction limit cleanly */
            dry_err[0] = '\0';
            TEST_ASSERT(engine_lua_dry_run_tls("function on_tls_client_hello() while true do end end", "youtube.com", &base, &dry_out, &dry_act, dry_err, sizeof(dry_err)) == 0);
            TEST_ASSERT(dry_err[0] != '\0');

            /* Active g_L must remain intact and unaffected */
            TEST_ASSERT(engine_lua_is_active() == 1);
            TEST_ASSERT(lua_engine_on_tls("youtube.com", "1.1.1.1", 12345, 443, 300, 0, &base, &out) == LUA_ACT_STRATEGY);
            TEST_ASSERT(out.method == DESYNC_FAKE_MULTIDISORDER && out.wssize == 1 && out.wssize_scale == 6);
        }

        /* 5. v3.2 QUIC/HTTP3 RFC 9001 Fake Initial detection & packet build */
        {
            uint8_t qv1_init[32] = { 0xC3, 0x00, 0x00, 0x00, 0x01 };
            uint8_t qv2_init[32] = { 0xD1, 0x6B, 0x33, 0x43, 0xCF };
            uint8_t qv1_hs[32]   = { 0xE3, 0x00, 0x00, 0x00, 0x01 }; /* Handshake, not Initial */
            uint8_t q_1rtt[32]   = { 0x43, 0x00, 0x00, 0x00, 0x01 }; /* Short Header */
            TEST_ASSERT(is_quic_initial(qv1_init, sizeof(qv1_init)) == 1);
            TEST_ASSERT(is_quic_initial(qv2_init, sizeof(qv2_init)) == 1);
            TEST_ASSERT(is_quic_initial(qv1_hs, sizeof(qv1_hs)) == 0);
            TEST_ASSERT(is_quic_initial(q_1rtt, sizeof(q_1rtt)) == 0);
            TEST_ASSERT(is_quic_initial(qv1_init, 10) == 0);

            uint8_t orig_q[128];
            uint8_t fake_q[1500];
            memset(orig_q, 0, sizeof(orig_q));
            WINDIVERT_IPHDR *qip = (WINDIVERT_IPHDR *)orig_q;
            qip->Version = 4;
            qip->HdrLength = 5;
            qip->Length = htons(28 + 64);
            qip->TTL = 128;
            qip->Protocol = IPPROTO_UDP;
            qip->SrcAddr = ipv4_be("192.168.0.105");
            qip->DstAddr = ipv4_be("162.159.136.232");
            WINDIVERT_UDPHDR *qudp = (WINDIVERT_UDPHDR *)(orig_q + 20);
            qudp->SrcPort = htons(54321);
            qudp->DstPort = htons(443);
            qudp->Length = htons(8 + 64);
            orig_q[28] = 0xC3; orig_q[32] = 0x01; /* QUIC v1 */
            WINDIVERT_ADDRESS qaddr;
            memset(&qaddr, 0, sizeof(qaddr));
            qaddr.Outbound = 1;

            UINT flen = 0;
            TEST_ASSERT(build_fake_quic_initial_packet(orig_q, 28, 6, fake_q, &flen, &qaddr) == 1);
            TEST_ASSERT(flen == 28u + 1200u);
            WINDIVERT_IPHDR *fqip = (WINDIVERT_IPHDR *)fake_q;
            WINDIVERT_UDPHDR *fqudp = (WINDIVERT_UDPHDR *)(fake_q + 20);
            TEST_ASSERT(fqip->TTL == 6);
            TEST_ASSERT(ntohs(fqip->Length) == 28 + 1200);
            TEST_ASSERT(ntohs(fqudp->Length) == 8 + 1200);
            TEST_ASSERT(ntohs(fqip->Checksum) == compute_ipv4_hdr_checksum(fake_q, 20));
            TEST_ASSERT(is_quic_initial(fake_q + 28, 1200) == 1);
            /* Q-02: QUIC v2 input MUST produce 1200B QUIC v2 fake (0x6B3343CF) */
            orig_q[28] = 0xD1; orig_q[29] = 0x6B; orig_q[30] = 0x33; orig_q[31] = 0x43; orig_q[32] = 0xCF;
            UINT flen2 = 0;
            TEST_ASSERT(build_fake_quic_initial_packet(orig_q, 28, 6, fake_q, &flen2, &qaddr) == 1);
            TEST_ASSERT(flen2 == 28u + 1200u);
            TEST_ASSERT(is_quic_initial(fake_q + 28, 1200) == 1);
            TEST_ASSERT(fake_q[29] == 0x6B && fake_q[30] == 0x33 && fake_q[31] == 0x43 && fake_q[32] == 0xCF);
        }

        engine_lua_unload();
    }
}

static void test_quic_tcp_p0_audit_regressions(void) {
    /* 1. T-01: FOOL_MD5SIG on IPv6 with Extension Headers (DestOpts + chained Hop-by-Hop/Routing) */
    {
        uint8_t orig6[256];
        uint8_t out6[512];
        memset(orig6, 0, sizeof(orig6));
        orig6[0] = 0x60; /* IPv6 */
        uint16_t ip6_plen = 8u + 20u + 100u; /* DestOpts(8) + TCP(20) + 100B payload */
        orig6[4] = (uint8_t)(ip6_plen >> 8);
        orig6[5] = (uint8_t)(ip6_plen & 0xFFu);
        orig6[6] = 60u;  /* IPPROTO_DSTOPTS */
        orig6[7] = 64u;
        orig6[23] = 1u;  /* ::1 -> ::2 */
        orig6[39] = 2u;
        /* DestOpts (8B): NextHdr=TCP(6), HdrExtLen=0 (8B), PadN */
        orig6[40] = IPPROTO_TCP;
        orig6[41] = 0u;
        orig6[42] = 1u;
        orig6[43] = 4u;
        WINDIVERT_TCPHDR *tcp = (WINDIVERT_TCPHDR *)(orig6 + 48);
        tcp->SrcPort = htons(54321);
        tcp->DstPort = htons(443);
        tcp->HdrLength = 5;
        tcp->Ack = 1;
        tcp->SeqNum = htonl(0x20000000u);

        TEST_ASSERT(find_ipv6_tcp_offset(orig6, 68u) == 48u);

        WINDIVERT_ADDRESS addr;
        memset(&addr, 0, sizeof(addr));
        addr.Outbound = 1;
        const uint8_t fake_pl[] = { 'H','E','L','L','O','_','F','A','K','E' };
        UINT out_len = 0;
        TEST_ASSERT(build_fake_tcp_packet(orig6, 68u, 0x20000000u, fake_pl, 10u,
                                          8u, FOOL_MD5SIG, 0, out6, &out_len, &addr) == 1);
        TEST_ASSERT(out_len == 68u + 20u + 10u);

        PWINDIVERT_IPV6HDR oip6 = NULL;
        PWINDIVERT_TCPHDR otcp = NULL;
        PVOID opl = NULL;
        UINT opl_len = 0;
        TEST_ASSERT(WinDivertHelperParsePacket(out6, out_len, NULL, &oip6, NULL, NULL, NULL,
                                               &otcp, NULL, &opl, &opl_len, NULL, NULL));
        TEST_ASSERT(oip6 != NULL && otcp != NULL && opl != NULL);
        TEST_ASSERT((const uint8_t *)otcp - out6 == 48);
        TEST_ASSERT(otcp->HdrLength == 10u); /* 20B base + 20B MD5SIG */
        TEST_ASSERT(opl_len == 10u && memcmp(opl, fake_pl, 10u) == 0);
        TEST_ASSERT(out6[40] == IPPROTO_TCP); /* DestOpts intact */
        TEST_ASSERT(out6[68] == 1u && out6[69] == 1u && out6[70] == 19u && out6[71] == 18u);

        /* Chained Hop-by-Hop(8) + Routing(16) + DestOpts(8) + TCP(20) = 92B header */
        uint8_t chain[128];
        memset(chain, 0, sizeof(chain));
        chain[0] = 0x60;
        chain[6] = 0u;   /* Hop-by-Hop */
        chain[40] = 43u; chain[41] = 0u; /* Routing next, len=8 */
        chain[48] = 60u; chain[49] = 1u; /* DestOpts next, len=16 */
        chain[64] = IPPROTO_TCP; chain[65] = 0u; /* TCP next, len=8 */
        TEST_ASSERT(find_ipv6_tcp_offset(chain, 92u) == 72u);
        TEST_ASSERT(find_ipv6_tcp_offset(chain, 71u) == 0u); /* truncated safely rejected */
    }

    /* 2. Q-05: build_udp_padded_packet with zero_pad=1 appends 0x00 (RFC 9000 §12.2 safe for QUIC) */
    {
        uint8_t orig_q[128];
        uint8_t padded[256];
        memset(orig_q, 0, sizeof(orig_q));
        WINDIVERT_IPHDR *qip = (WINDIVERT_IPHDR *)orig_q;
        qip->Version = 4;
        qip->HdrLength = 5;
        qip->Length = htons(28 + 32);
        qip->TTL = 128;
        qip->Protocol = IPPROTO_UDP;
        qip->SrcAddr = ipv4_be("192.168.1.10");
        qip->DstAddr = ipv4_be("142.250.74.14");
        WINDIVERT_UDPHDR *qudp = (WINDIVERT_UDPHDR *)(orig_q + 20);
        qudp->SrcPort = htons(54321);
        qudp->DstPort = htons(443);
        qudp->Length = htons(8 + 32);
        orig_q[28] = 0xC3; orig_q[32] = 0x01; /* QUIC v1 Initial */
        WINDIVERT_ADDRESS qaddr;
        memset(&qaddr, 0, sizeof(qaddr));
        qaddr.Outbound = 1;

        UINT plen = 0;
        TEST_ASSERT(build_udp_padded_packet(orig_q, 28u + 32u, qudp, 16u, 1, padded, &plen, &qaddr) == 1);
        TEST_ASSERT(plen == 28u + 48u);
        for (UINT i = 28u + 32u; i < plen; i++) {
            TEST_ASSERT(padded[i] == 0x00u);
        }
        WINDIVERT_IPHDR *pip = (WINDIVERT_IPHDR *)padded;
        WINDIVERT_UDPHDR *pudp = (WINDIVERT_UDPHDR *)(padded + 20);
        TEST_ASSERT(ntohs(pip->Length) == 28 + 48);
        TEST_ASSERT(ntohs(pudp->Length) == 8 + 48);
        TEST_ASSERT(ntohs(pip->Checksum) == compute_ipv4_hdr_checksum(padded, 20));
    }

    /* 3. T-02: engine_build_windivert_filter captures outbound tcp.Syn for AutoCircular & Lua TLS,
     *    and per-IP wssize_scale_cache records/looks up IPv4 & IPv6 without affecting unrelated IPs */
    {
        char flt[1024];
        strategy_t st = strategy_preset_hostfakesplit();
        st.wssize_scale = 0;
        st.syndata_on_syn = 0;
        st.auto_circular = 1;
        engine_build_windivert_filter(&st, 0, 0, flt, sizeof(flt));
        TEST_ASSERT(strstr(flt, "tcp.Syn or") != NULL);
        {
            const char *err_str = NULL;
            UINT err_pos = 0;
            char obj[1024];
            TEST_ASSERT(WinDivertHelperCompileFilter(flt, WINDIVERT_LAYER_NETWORK, obj, sizeof(obj), &err_str, &err_pos));
        }

        st.auto_circular = 0;
        engine_build_windivert_filter(&st, 1, 0, flt, sizeof(flt));
        TEST_ASSERT(strstr(flt, "tcp.Syn or") != NULL);
        {
            const char *err_str = NULL;
            UINT err_pos = 0;
            char obj[1024];
            TEST_ASSERT(WinDivertHelperCompileFilter(flt, WINDIVERT_LAYER_NETWORK, obj, sizeof(obj), &err_str, &err_pos));
        }

        memset(g_wssize_scale_slots, 0, sizeof(g_wssize_scale_slots));
        g_wssize_scale_cursor = 0;
        WINDIVERT_IPHDR ip_gv, ip_other;
        memset(&ip_gv, 0, sizeof(ip_gv));
        memset(&ip_other, 0, sizeof(ip_other));
        ip_gv.DstAddr = ipv4_be("142.250.74.14");
        ip_other.DstAddr = ipv4_be("77.88.55.242");
        wssize_scale_cache_record(&ip_gv, NULL, 6u);
        TEST_ASSERT(wssize_scale_cache_lookup(&ip_gv, NULL) == 6u);
        TEST_ASSERT(wssize_scale_cache_lookup(&ip_other, NULL) == 0u);

        WINDIVERT_IPV6HDR ip6_gv;
        memset(&ip6_gv, 0, sizeof(ip6_gv));
        ip6_gv.DstAddr[0] = htonl(0x2a001450u);
        wssize_scale_cache_record(NULL, &ip6_gv, 6u);
        TEST_ASSERT(wssize_scale_cache_lookup(NULL, &ip6_gv) == 6u);
    }
}

static void test_quic_tcp_p1_audit_regressions(void) {
    /* 1. Q-01 / Q-02 / Q-03: RFC 9001 (v1) & RFC 9369 (v2) 1200B QUIC Initial SNI decryption via Windows CNG */
    {
        char sni1[128] = {0}, sni2[128] = {0};
        _Static_assert(sizeof(g_fake_quic_initial_google) == 1200u, "RFC 9000 §14.1 QUIC v1 Initial must be >=1200B");
        _Static_assert(sizeof(g_fake_quic_initial_v2_google) == 1200u, "RFC 9369 QUIC v2 Initial must be >=1200B");
        TEST_ASSERT(extract_quic_initial_sni(g_fake_quic_initial_google, 1200u, sni1, sizeof(sni1)) == 1);
        TEST_ASSERT(strcmp(sni1, "www.google.com") == 0);
        TEST_ASSERT(extract_quic_initial_sni(g_fake_quic_initial_v2_google, 1200u, sni2, sizeof(sni2)) == 1);
        TEST_ASSERT(strcmp(sni2, "www.google.com") == 0);

        /* Corrupted AEAD tag must fail decryption cleanly (no crash, returns 0) */
        uint8_t bad_q[1200];
        memcpy(bad_q, g_fake_quic_initial_google, 1200u);
        bad_q[1199] ^= 0xFFu;
        char bad_sni[64] = {0};
        TEST_ASSERT(extract_quic_initial_sni(bad_q, 1200u, bad_sni, sizeof(bad_sni)) == 0);

        /* QUIC badsum option corrupts UDP checksum strictly AFTER CalcChecksums */
        uint8_t orig_q[128], good_q[1500], badsum_q[1500];
        memset(orig_q, 0, sizeof(orig_q));
        WINDIVERT_IPHDR *qip = (WINDIVERT_IPHDR *)orig_q;
        qip->Version = 4; qip->HdrLength = 5; qip->Length = htons(28 + 64);
        qip->TTL = 128; qip->Protocol = IPPROTO_UDP;
        qip->SrcAddr = ipv4_be("192.168.1.10"); qip->DstAddr = ipv4_be("142.250.74.14");
        WINDIVERT_UDPHDR *qudp = (WINDIVERT_UDPHDR *)(orig_q + 20);
        qudp->SrcPort = htons(54321); qudp->DstPort = htons(443); qudp->Length = htons(8 + 64);
        orig_q[28] = 0xC3; orig_q[32] = 0x01;
        WINDIVERT_ADDRESS qaddr;
        memset(&qaddr, 0, sizeof(qaddr));
        qaddr.Outbound = 1;
        UINT l_good = 0, l_bad = 0;
        TEST_ASSERT(build_fake_quic_initial_packet_ex(orig_q, 28, 6, 0, good_q, &l_good, &qaddr) == 1);
        TEST_ASSERT(build_fake_quic_initial_packet_ex(orig_q, 28, 6, 1, badsum_q, &l_bad, &qaddr) == 1);
        WINDIVERT_UDPHDR *u_good = (WINDIVERT_UDPHDR *)(good_q + 20);
        WINDIVERT_UDPHDR *u_bad  = (WINDIVERT_UDPHDR *)(badsum_q + 20);
        TEST_ASSERT(u_bad->Checksum != u_good->Checksum && u_bad->Checksum != 0u);

        /* QUIC flow cache records allow/block decisions per 5-tuple */
        memset(g_quic_flow_slots, 0, sizeof(g_quic_flow_slots));
        g_quic_flow_cursor = 0;
        quic_flow_record(qip, NULL, htons(54321), htons(443), 0);
        TEST_ASSERT(quic_flow_lookup(qip, NULL, htons(54321), htons(443)) == 0);
        TEST_ASSERT(quic_flow_lookup(qip, NULL, htons(54322), htons(443)) == -1);
    }

    /* 2. Q-04: WinDivert filter captures inbound QUIC Long Header (udp.SrcPort == 443) for QUIC AutoTTL */
    {
        char flt[1024];
        strategy_t st = strategy_preset_fake_multidisorder();
        st.quic_mode = QUIC_FAKE;
        st.autottl_delta = 2;
        engine_build_windivert_filter(&st, 0, 0, flt, sizeof(flt));
        TEST_ASSERT(strstr(flt, "inbound and udp.SrcPort == 443 and udp.PayloadLength >= 20 and udp.Payload[0] >= 192") != NULL);
        const char *err_str = NULL;
        UINT err_pos = 0;
        char obj[1024];
        TEST_ASSERT(WinDivertHelperCompileFilter(flt, WINDIVERT_LAYER_NETWORK, obj, sizeof(obj), &err_str, &err_pos));
    }

    /* 3. Q-09: build_udp_ip_fragments assigns non-zero IP ID when original DF=1 packet has IP_ID == 0 */
    {
        uint8_t orig[128], sc[256], b1[256], b2[256];
        memset(orig, 0, sizeof(orig));
        WINDIVERT_IPHDR *ip = (WINDIVERT_IPHDR *)orig;
        ip->Version = 4; ip->HdrLength = 5; ip->Length = htons(28 + 64);
        ip->Id = 0; orig[6] = 0x40; orig[7] = 0x00; /* DF=1, ID=0 */
        ip->TTL = 128; ip->Protocol = IPPROTO_UDP;
        ip->SrcAddr = ipv4_be("192.168.1.10"); ip->DstAddr = ipv4_be("1.1.1.1");
        WINDIVERT_UDPHDR *udp = (WINDIVERT_UDPHDR *)(orig + 20);
        udp->SrcPort = htons(55555); udp->DstPort = htons(443); udp->Length = htons(8 + 64);
        WINDIVERT_ADDRESS addr;
        memset(&addr, 0, sizeof(addr));
        addr.Outbound = 1;
        UINT l1 = 0, l2 = 0;
        TEST_ASSERT(build_udp_ip_fragments(orig, 28 + 64, 20, sc, b1, &l1, b2, &l2, &addr) == 1);
        uint16_t id1 = (uint16_t)(((uint16_t)b1[4] << 8) | b1[5]);
        uint16_t id2 = (uint16_t)(((uint16_t)b2[4] << 8) | b2[5]);
        TEST_ASSERT(id1 != 0u && id1 == id2);
    }

    /* 4. T-05: build_seqovl_clienthello(600) produces valid 600B TLS 1.3 ClientHello without 16 03 01 wraparound */
    {
        strategy_t st = strategy_preset_fake_multidisorder();
        st.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_RNDSNI);
        _snprintf_s(st.fake_host, sizeof(st.fake_host), _TRUNCATE, "www.google.com");
        uint8_t ovl[768];
        UINT len = build_seqovl_clienthello(&st, NULL, 0, 600u, ovl, sizeof(ovl));
        TEST_ASSERT(len == 600u);
        UINT rec_len = ((UINT)ovl[3] << 8) | ovl[4];
        UINT hs_len  = ((UINT)ovl[6] << 16) | ((UINT)ovl[7] << 8) | ovl[8];
        TEST_ASSERT(rec_len + 5u == 600u);
        TEST_ASSERT(hs_len + 9u == 600u);
        /* Bytes 517..599 must be zero padding, NOT a wrapped 2nd TLS record header (16 03 01) */
        TEST_ASSERT(ovl[517] == 0x00u && ovl[518] == 0x00u && ovl[599] == 0x00u);
        UINT soff = 0, slen = 0;
        TEST_ASSERT(c_find_sni(ovl, len, &soff, &slen) == 1);
        TEST_ASSERT(slen == 14u && memcmp(ovl + soff, "www.google.com", 14u) == 0);
    }

    /* 5. T-06: prepare_faked_split_halves slices ONE consistent ClientHello with zero overlap and safe PQ tail */
    {
        strategy_t st = strategy_preset_hostfakesplit();
        st.tls_mod = (uint8_t)(TLS_MOD_RND | TLS_MOD_RNDSNI);
        st.fake_host[0] = '\0';
        uint8_t f1[768], f2[768], combined[768];
        UINT f1_len = 0, f2_len = 0;
        prepare_faked_split_halves(&st, g_real_google_clienthello, 517u, 130u,
                                   f1, sizeof(f1), &f1_len, f2, sizeof(f2), &f2_len);
        TEST_ASSERT(f1_len == 130u && f2_len > 0u && f1_len + f2_len <= sizeof(combined));
        memcpy(combined, f1, f1_len);
        memcpy(combined + f1_len, f2, f2_len);
        UINT rec_len = ((UINT)combined[3] << 8) | combined[4];
        TEST_ASSERT(rec_len + 5u == f1_len + f2_len);
        UINT soff = 0, slen = 0;
        TEST_ASSERT(c_find_sni(combined, f1_len + f2_len, &soff, &slen) == 1);

        /* PQ ClientHello with split_pos=1200 (> fch_len): f2 must be 0x00 padding, NOT 0x16 0x03 0x01 */
        uint8_t pq_dummy[1600];
        memset(pq_dummy, 0x41, sizeof(pq_dummy));
        prepare_faked_split_halves(&st, pq_dummy, 1600u, 1200u,
                                   f1, sizeof(f1), &f1_len, f2, sizeof(f2), &f2_len);
        TEST_ASSERT(f2_len == 256u && f2[0] == 0x00u && f2[1] == 0x00u);
    }

    /* 6. T-07: AutoTTL short-path safety (hops=2, delta=2, min=3 -> eff_ttl=1 < hops) */
    {
        strategy_t st = strategy_preset_fake_multidisorder();
        st.autottl_delta = 2; st.autottl_min = 3; st.autottl_max = 20; st.fake_ttl = 8;
        uint32_t ip_short = ipv4_be("10.1.2.3");
        hop_cache_record(ip_short, 62u); /* 64 - 62 = 2 hops */
        WINDIVERT_IPHDR ih;
        memset(&ih, 0, sizeof(ih));
        ih.DstAddr = ip_short;
        uint8_t eff2 = resolve_effective_fake_ttl(&st, &ih);
        TEST_ASSERT(eff2 < 2u && eff2 >= 1u);

        uint32_t ip_3hop = ipv4_be("10.1.2.4");
        hop_cache_record(ip_3hop, 61u); /* 64 - 61 = 3 hops */
        ih.DstAddr = ip_3hop;
        uint8_t eff3 = resolve_effective_fake_ttl(&st, &ih);
        TEST_ASSERT(eff3 < 3u && eff3 >= 1u);
    }
}

/* AUDIT-15: проверка отсутствия in-flight вызовов callback после возврата logger_set_callback(NULL) */
static volatile LONG g_logger_cb_alive = 0;
static volatile LONG g_logger_cb_uaf_detected = 0;
static volatile LONG g_logger_stress_stop = 0;

static void audit_logger_stress_cb(log_level_t lvl, const char *msg) {
    (void)lvl; (void)msg;
    if (InterlockedCompareExchange(&g_logger_cb_alive, 0, 0) == 0) {
        InterlockedIncrement(&g_logger_cb_uaf_detected);
    }
    /* Небольшая задержка внутри колбэка, чтобы увеличить окно гонки без фикса */
    Sleep(0);
    if (InterlockedCompareExchange(&g_logger_cb_alive, 0, 0) == 0) {
        InterlockedIncrement(&g_logger_cb_uaf_detected);
    }
}

static DWORD WINAPI audit_logger_writer_proc(LPVOID arg) {
    (void)arg;
    while (InterlockedCompareExchange(&g_logger_stress_stop, 0, 0) == 0) {
        LOG_I("audit logger race probe");
    }
    return 0;
}

static void test_deep_security_audit_regressions(void) {
    char err[256] = {0};

    /* 1. AUDIT-11: __gc finalizer MUST NOT bypass LUA_MASKCOUNT timeout hook */
    {
        ULONGLONG t0 = GetTickCount64();
        const char *gc_bomb =
            "local t = setmetatable({}, { __gc = function() while true do end end })\n"
            "t = nil\n";
        TEST_ASSERT(engine_lua_load_string(gc_bomb, "gc_bomb.lua", err, sizeof(err)) == 0);
        TEST_ASSERT((GetTickCount64() - t0) < 1500u);
    }

    /* 2. AUDIT-12: Filling ~4MB Lua RAM + calling on_tls / on_udp MUST NOT abort() process */
    {
        const char *near_oom =
            "G = {}\n"
            "local chunk = string.rep('X', 32768)\n"
            "pcall(function()\n"
            "  for i = 1, 200 do G[i] = chunk .. tostring(i) end\n"
            "end)\n"
            "function on_tls_client_hello(ctx) return dpi.pass() end\n"
            "function on_udp_packet(ctx) return dpi.pass() end\n";
        int loaded = engine_lua_load_string(near_oom, "near_oom.lua", err, sizeof(err));
        if (loaded == 1) {
            strategy_t base = strategy_preset_hostfakesplit();
            strategy_t out;
            (void)lua_engine_on_tls("youtube.com", "1.1.1.1", 50000, 443, 400, 0, &base, &out);
            uint8_t r = 0, t = 0, p = 0;
            (void)lua_engine_on_udp("1.1.1.1", 50000, 443, 1200, 0, 1, 0, &r, &t, &p);
        }
        engine_lua_unload();
    }

    /* 3. AUDIT-13: Zero-memory pure-C loops (string.rep, table.move, fake __len insert/remove) blocked instantly */
    {
        ULONGLONG t0 = GetTickCount64();
        TEST_ASSERT(engine_lua_load_string("local x = string.rep('', 1000000000000)", "rep0.lua", err, sizeof(err)) == 1);
        TEST_ASSERT((GetTickCount64() - t0) < 1000u);

        t0 = GetTickCount64();
        TEST_ASSERT(engine_lua_load_string("local x = string.rep('a', 1000000)", "rep_big.lua", err, sizeof(err)) == 0);
        TEST_ASSERT((GetTickCount64() - t0) < 1000u);

        t0 = GetTickCount64();
        TEST_ASSERT(engine_lua_load_string("table.move({}, 1, 1000000000000, 1)", "tmove.lua", err, sizeof(err)) == 0);
        TEST_ASSERT((GetTickCount64() - t0) < 1000u);

        t0 = GetTickCount64();
        TEST_ASSERT(engine_lua_load_string(
            "local t = setmetatable({}, { __len = function() return 1000000000000 end })\n"
            "table.insert(t, 1, 42)", "tins.lua", err, sizeof(err)) == 0);
        TEST_ASSERT((GetTickCount64() - t0) < 1000u);
        engine_lua_unload();
    }

    /* 4. AUDIT-19: Unanchored 2-quantifier O(N^3) ReDoS pattern blocked; anchored 2-quantifier allowed */
    {
        const char *unanchored_2q = "string.find(string.rep('a', 200), '.*.*b')";
        TEST_ASSERT(engine_lua_load_string(unanchored_2q, "redos_unanch.lua", err, sizeof(err)) == 0);
        const char *anchored_2q = "assert(string.match('r1.youtube.com', '^[a-z0-9]+%.youtube%.com$') ~= nil)";
        TEST_ASSERT(engine_lua_load_string(anchored_2q, "anch_ok.lua", err, sizeof(err)) == 1);
        engine_lua_unload();
    }

    /* 5. AUDIT-16: send_split() MUST NOT underflow/crash on payload_len == 0 or 1 */
    {
        uint8_t pkt[64];
        memset(pkt, 0, sizeof(pkt));
        pkt[0] = 0x45;
        WINDIVERT_ADDRESS addr;
        memset(&addr, 0, sizeof(addr));
        send_split(NULL, &addr, pkt, 40u, NULL, pkt + 40, 0u, 0u, 0);
        send_split(NULL, &addr, pkt, 41u, NULL, pkt + 40, 1u, 0u, 0);
    }

    /* 6. AUDIT-23: c_hostlist_index_contains OOM fallback, bounded QUIC fake, UDP pad wraparound, IPv4 IHL<5 */
    {
        c_hostlist_index_t empty_idx;
        memset(&empty_idx, 0, sizeof(empty_idx));
        TEST_ASSERT(c_hostlist_index_contains(&empty_idx, "youtube.com") == -1);
        TEST_ASSERT(c_hostlist_index_contains(&empty_idx, "") == 0);

        uint8_t trunc_v6[48];
        memset(trunc_v6, 0, sizeof(trunc_v6));
        trunc_v6[0] = 0x60; trunc_v6[5] = 20; trunc_v6[6] = IPPROTO_UDP;
        uint8_t out_buf[2048];
        UINT out_len = 0;
        WINDIVERT_ADDRESS addr;
        memset(&addr, 0, sizeof(addr));
        addr.Outbound = 1;
        /* Must not OOB-read past 48-byte buffer even though header claims +20B */
        (void)build_fake_quic_initial_packet_bounded(trunc_v6, sizeof(trunc_v6), 48u, 6u, 0, out_buf, &out_len, &addr);

        /* Wraparound packet_len near UINT_MAX must be rejected */
        TEST_ASSERT(build_udp_padded_packet(trunc_v6, 0xFFFFFFFCu, NULL, 10u, 1, out_buf, &out_len, &addr) == 0);

        /* Malformed IPv4 IHL=2 (<5) must not inject MD5SIG into IPv4 header */
        uint8_t bad_ihl[44];
        memset(bad_ihl, 0, sizeof(bad_ihl));
        bad_ihl[0] = 0x42; /* ver=4, IHL=2 (8 bytes — invalid!) */
        TEST_ASSERT(build_fake_tcp_packet(bad_ihl, 40u, 1u, (const uint8_t *)"abc", 3u, 6u, FOOL_MD5SIG, 0, out_buf, &out_len, &addr) == 0);
    }

    /* 7. AUDIT-15 + Codex-22: logger_set_callback(NULL) guarantees zero UAF without flooding stdout */
    {
        logger_set_stdout_enabled(0);
        InterlockedExchange(&g_logger_cb_uaf_detected, 0);
        InterlockedExchange(&g_logger_stress_stop, 0);
        HANDLE wth = CreateThread(NULL, 0, audit_logger_writer_proc, NULL, 0, NULL);
        TEST_ASSERT(wth != NULL);
        for (int iter = 0; iter < 50; ++iter) {
            InterlockedExchange(&g_logger_cb_alive, 1);
            logger_set_callback(audit_logger_stress_cb);
            Sleep(1);
            logger_set_callback(NULL);
            InterlockedExchange(&g_logger_cb_alive, 0);
            Sleep(1);
        }
        InterlockedExchange(&g_logger_stress_stop, 1);
        WaitForSingleObject(wth, 5000);
        CloseHandle(wth);
        logger_set_stdout_enabled(1);
        TEST_ASSERT(InterlockedCompareExchange(&g_logger_cb_uaf_detected, 0, 0) == 0);
    }

    /* 8. Codex-13: engine_test_host_https_ex bounds synchronous DNS resolution to timeout_ms and respects cancel */
    {
        engine_cancel_http();
        ULONGLONG t0 = GetTickCount64();
        host_probe_result_t pr;
        memset(&pr, 0, sizeof(pr));
        TEST_ASSERT(engine_test_host_https_ex("nonexistent.invalid.bypassdpi.test", 1500, &pr) == 0);
        TEST_ASSERT((GetTickCount64() - t0) < 500u);
        TEST_ASSERT(pr.ok == 0 && (pr.status == PROBE_ERR_TIMEOUT || pr.status == PROBE_ERR_DNS));
        engine_reset_http_cancel();
    }
}

int main(void) {
    RUN_TEST(test_sni_extraction);
    RUN_TEST(test_hostlist);
    RUN_TEST(test_ip_ranges);
    RUN_TEST(test_multisplit_cuts);
    RUN_TEST(test_fake_ttl_and_fooling);
    RUN_TEST(test_udp_fragmentation_checksum);
    RUN_TEST(test_diagnostics_and_start_sync);
    RUN_TEST(test_fast_bridge_loaded_and_env_toggle);
    RUN_TEST(test_fast_anything_parity_corpus);
    RUN_TEST(test_discord_voice_udp_and_vpn_bypass);
    RUN_TEST(test_p1_regressions);
    RUN_TEST(test_telegram_ws_proxy_and_hostlist);
    RUN_TEST(test_zapret2_techniques_and_circular);
    RUN_TEST(test_lua54_sandbox_and_hooks);
    RUN_TEST(test_chaos_fuzz_and_security);
    RUN_TEST(test_p0_security_and_desync_regressions);
    RUN_TEST(test_p1_audit_regressions);
    RUN_TEST(test_p2_audit_regressions);
    RUN_TEST(test_p3_audit_regressions);
    RUN_TEST(test_quic_tcp_p0_audit_regressions);
    RUN_TEST(test_quic_tcp_p1_audit_regressions);
    RUN_TEST(test_deep_security_audit_regressions);
    printf("All %d core unit tests passed.\n", g_tests_passed);
    return 0;
}
