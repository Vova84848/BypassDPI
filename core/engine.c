#include "engine.h"
#include "logger.h"
#include <winsock2.h>
#include <windows.h>
#include <windivert.h>
#include <wininet.h>
#include <string.h>
#include <stdio.h>

#define MAX_PACKET 65535
#define MAX_FRAGMENTS 64

static HANDLE g_thread = NULL;
static volatile int g_running = 0;
static engine_stats_t g_stats = {0};

// SRWLOCK можно инициализировать статически константой SRWLOCK_INIT —
// это убирает race condition, который был при ленивой инициализации
// CRITICAL_SECTION через флаг g_lock_initialized (окно между проверкой
// флага и вызовом InitializeCriticalSection было потенциально небезопасно
// при одновременном старте/остановке движка из разных потоков).
static SRWLOCK g_lock = SRWLOCK_INIT;

static strategy_t g_strategy;
static HANDLE g_divert = NULL;
static int g_quic_warning_logged = 0;

static char g_hostlist_buf[8192] = {0};
static const char *g_hostlist_ptrs[256];
static int g_hostlist_count = 0;

static const char *g_default_hostlist[] = {
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com",
    "googleapis.com", "youtube-nocookie.com", "nhacmp3youtube.com",
    "googleusercontent.com", "gstatic.com", "google.com",
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
    "discordcdn.com", "discord.media", "dis.gd", "discord.co", "discord.dev",
    "discord.design", "discord.gift", "discord.gifts", "discord.new",
    "discord.store", "discordmerch.com", "discordstatus.com",
    "discord-activities.com", "discordpartygames.com",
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

void engine_set_hostlist(const char *newline_separated_domains) {
    AcquireSRWLockExclusive(&g_lock);

    g_hostlist_count = 0;

    if (newline_separated_domains == NULL || newline_separated_domains[0] == '\0') {
        for (int i = 0; g_default_hostlist[i] != NULL && g_hostlist_count < 256; i++) {
            g_hostlist_ptrs[g_hostlist_count++] = g_default_hostlist[i];
        }
        ReleaseSRWLockExclusive(&g_lock);
        return;
    }

    strncpy(g_hostlist_buf, newline_separated_domains, sizeof(g_hostlist_buf) - 1);
    g_hostlist_buf[sizeof(g_hostlist_buf) - 1] = '\0';

    char *saveptr = NULL;
    char *tok = strtok_s(g_hostlist_buf, "\r\n", &saveptr);
    while (tok != NULL && g_hostlist_count < 256) {
        while (*tok == ' ' || *tok == '\t') tok++;
        if (*tok != '\0' && *tok != '#') {
            g_hostlist_ptrs[g_hostlist_count++] = tok;
        }
        tok = strtok_s(NULL, "\r\n", &saveptr);
    }

    ReleaseSRWLockExclusive(&g_lock);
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

static int hostlist_contains(const char *hostname) {
    AcquireSRWLockShared(&g_lock);
    int count = g_hostlist_count;
    ReleaseSRWLockShared(&g_lock);

    if (count == 0) {
        for (int i = 0; g_default_hostlist[i] != NULL; i++) {
            if (hostname_matches(hostname, g_default_hostlist[i])) return 1;
        }
        return 0;
    }

    for (int i = 0; i < count; i++) {
        if (hostname_matches(hostname, g_hostlist_ptrs[i])) return 1;
    }
    return 0;
}

static int is_tls_client_hello(const uint8_t *payload, UINT payload_len) {
    if (payload_len < 6) return 0;
    if (payload[0] != 0x16) return 0;
    if (payload[1] != 0x03) return 0;
    if (payload[5] != 0x01) return 0;
    return 1;
}

static int find_sni(const uint8_t *payload, UINT payload_len, UINT *out_offset, UINT *out_len) {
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
        uint16_t ext_len   = (uint16_t)((payload[pos + 2] << 8) | payload[pos + 3]);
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

static void send_fake_packet(WINDIVERT_ADDRESS *addr, const uint8_t *packet, UINT packet_len, uint8_t fake_ttl) {
    UINT sent = 0;
    uint8_t fake_buf[MAX_PACKET];
    if (packet_len > sizeof(fake_buf)) return;
    memcpy(fake_buf, packet, packet_len);

    PWINDIVERT_IPHDR fake_ip = NULL;
    PVOID fake_payload = NULL;
    UINT fake_payload_len = 0;

    WinDivertHelperParsePacket(fake_buf, packet_len, &fake_ip, NULL, NULL, NULL, NULL,
                                NULL, NULL, &fake_payload, &fake_payload_len, NULL, NULL);

    if (fake_ip != NULL) {
        fake_ip->TTL = fake_ttl;
    }
    if (fake_payload != NULL && fake_payload_len > 0) {
        memset(fake_payload, 0x00, fake_payload_len);
    }

    WinDivertHelperCalcChecksums(fake_buf, packet_len, addr, 0);

    if (!WinDivertSend(g_divert, fake_buf, packet_len, &sent, addr)) {
        LOG_W("WinDivertSend (fake packet) failed, error=%lu", GetLastError());
    }
}

static void send_split(WINDIVERT_ADDRESS *addr, const uint8_t *packet, UINT packet_len,
                        PWINDIVERT_TCPHDR tcp_hdr, const uint8_t *payload, UINT payload_len,
                        uint32_t split_pos, int reverse_order) {
    UINT sent = 0;
    if (split_pos == 0 || split_pos >= payload_len) {
        split_pos = payload_len / 2;
    }
    if (split_pos == 0) split_pos = 1;

    UINT header_len = (UINT)(payload - packet);
    UINT len1 = header_len + split_pos;
    UINT len2 = header_len + (payload_len - split_pos);

    if (len1 > MAX_PACKET || len2 > MAX_PACKET) return;

    uint8_t buf1[MAX_PACKET];
    uint8_t buf2[MAX_PACKET];

    memcpy(buf1, packet, header_len);
    memcpy(buf1 + header_len, payload, split_pos);

    memcpy(buf2, packet, header_len);
    memcpy(buf2 + header_len, payload + split_pos, payload_len - split_pos);

    // WinDivertHelperParsePacket сверяет поле IP Total Length с реальным
    // размером буфера и возвращает NULL-указатели при несовпадении.
    // Оригинальный заголовок ещё содержит старую (большую) длину — правим
    // эти два байта вручную ДО парсинга, иначе парсинг проваливается.
    buf1[2] = (uint8_t)((len1 >> 8) & 0xFF);
    buf1[3] = (uint8_t)(len1 & 0xFF);
    buf2[2] = (uint8_t)((len2 >> 8) & 0xFF);
    buf2[3] = (uint8_t)(len2 & 0xFF);

    PWINDIVERT_IPHDR ip1 = NULL, ip2 = NULL;
    PWINDIVERT_TCPHDR tcp1 = NULL, tcp2 = NULL;

    WinDivertHelperParsePacket(buf1, len1, &ip1, NULL, NULL, NULL, NULL, &tcp1, NULL, NULL, NULL, NULL, NULL);
    WinDivertHelperParsePacket(buf2, len2, &ip2, NULL, NULL, NULL, NULL, &tcp2, NULL, NULL, NULL, NULL, NULL);

    if (ip1 != NULL) ip1->Length = htons((uint16_t)len1);
    if (ip2 != NULL) ip2->Length = htons((uint16_t)len2);

    if (tcp2 != NULL && tcp_hdr != NULL) {
        uint32_t seq = ntohl(tcp_hdr->SeqNum) + split_pos;
        tcp2->SeqNum = htonl(seq);
    }

    BOOL ok1 = WinDivertHelperCalcChecksums(buf1, len1, addr, 0);
    BOOL ok2 = WinDivertHelperCalcChecksums(buf2, len2, addr, 0);
    LOG_D("send_split: calc_checksums ok1=%d ok2=%d ip1=%p tcp1=%p ip1_len=%u ip2=%p tcp2=%p ip2_len=%u", ok1, ok2, (void*)ip1, (void*)tcp1, ip1 ? ntohs(ip1->Length) : 0, (void*)ip2, (void*)tcp2, ip2 ? ntohs(ip2->Length) : 0);

    LOG_D("send_split: len1=%u len2=%u header_len=%u split_pos=%u", len1, len2, header_len, split_pos);
    if (reverse_order) {
        if (!WinDivertSend(g_divert, buf2, len2, &sent, addr))
            LOG_W("WinDivertSend (split part 2) failed, error=%lu", GetLastError());
        if (!WinDivertSend(g_divert, buf1, len1, &sent, addr))
            LOG_W("WinDivertSend (split part 1) failed, error=%lu", GetLastError());
    } else {
        if (!WinDivertSend(g_divert, buf1, len1, &sent, addr))
            LOG_W("WinDivertSend (split part 1) failed, error=%lu", GetLastError());
        if (!WinDivertSend(g_divert, buf2, len2, &sent, addr))
            LOG_W("WinDivertSend (split part 2) failed, error=%lu", GetLastError());
    }
}

static void send_multisplit(WINDIVERT_ADDRESS *addr, const uint8_t *packet, UINT packet_len,
                             PWINDIVERT_TCPHDR tcp_hdr, const uint8_t *payload, UINT payload_len,
                             UINT sni_offset, UINT sni_len, uint8_t fragment_count) {
    UINT sent = 0;
    if (fragment_count < 2) fragment_count = 2;
    if (fragment_count > MAX_FRAGMENTS) fragment_count = MAX_FRAGMENTS;

    UINT header_len = (UINT)(payload - packet);
    uint32_t base_seq = tcp_hdr != NULL ? ntohl(tcp_hdr->SeqNum) : 0;

    UINT cut_points[MAX_FRAGMENTS + 1];
    int n_cuts = 0;

    cut_points[n_cuts++] = 0;
    cut_points[n_cuts++] = 1;

    UINT sni_region_len = sni_len;
    int sni_pieces = fragment_count - 2;
    if (sni_pieces < 1) sni_pieces = 1;

    for (int i = 1; i < sni_pieces; i++) {
        UINT p = sni_offset + (UINT)((uint64_t)sni_region_len * i / sni_pieces);
        if (p > 1 && p < payload_len && p != cut_points[n_cuts - 1]) {
            cut_points[n_cuts++] = p;
        }
    }

    if (payload_len != cut_points[n_cuts - 1]) {
        cut_points[n_cuts++] = payload_len;
    }

    for (int i = 0; i < n_cuts - 1; i++) {
        UINT frag_start = cut_points[i];
        UINT frag_end = cut_points[i + 1];
        UINT frag_len = frag_end - frag_start;
        if (frag_len == 0) continue;

        UINT total_len = header_len + frag_len;
        if (total_len > MAX_PACKET) continue;

        uint8_t buf[MAX_PACKET];
        memcpy(buf, packet, header_len);
        memcpy(buf + header_len, payload + frag_start, frag_len);

        // Та же правка длины, что и в send_split — иначе парсинг фрагмента
        // с несовпадающим полем IP Total Length вернёт NULL.
        buf[2] = (uint8_t)((total_len >> 8) & 0xFF);
        buf[3] = (uint8_t)(total_len & 0xFF);

        PWINDIVERT_IPHDR ip = NULL;
        PWINDIVERT_TCPHDR tcp = NULL;
        WinDivertHelperParsePacket(buf, total_len, &ip, NULL, NULL, NULL, NULL, &tcp, NULL, NULL, NULL, NULL, NULL);

        if (ip != NULL) ip->Length = htons((uint16_t)total_len);
        if (tcp != NULL) tcp->SeqNum = htonl(base_seq + frag_start);

        WinDivertHelperCalcChecksums(buf, total_len, addr, 0);

        if (!WinDivertSend(g_divert, buf, total_len, &sent, addr)) {
            LOG_W("WinDivertSend (multisplit fragment %d/%d) failed, error=%lu",
                  i + 1, n_cuts - 1, GetLastError());
        }
    }
}

static DWORD WINAPI engine_thread_proc(LPVOID param) {
    (void)param;

    static uint8_t packet[MAX_PACKET];
    UINT packet_len;
    WINDIVERT_ADDRESS addr;

    // Фильтр теперь ловит и UDP/443 (QUIC/HTTP3) в дополнение к TCP/443.
    // QUIC-пакеты дропаются (не пересылаются) ниже в цикле — браузер,
    // не получив ответа по QUIC, откатывается на обычный TCP+TLS,
    // к которому уже применяется split/fake/multisplit.
    const char *filter =
        "outbound and ((tcp.DstPort == 443 and tcp.PayloadLength > 5) or udp.DstPort == 443)";

    g_divert = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 0, 0);

    if (g_divert == INVALID_HANDLE_VALUE) {
        LOG_E("WinDivertOpen failed, error=%lu (запусти от администратора)", GetLastError());
        g_running = 0;
        return 0;
    }

    LOG_S("WinDivert engine started (QUIC/UDP-443 blocking enabled)");

    while (g_running) {
        if (!WinDivertRecv(g_divert, packet, sizeof(packet), &packet_len, &addr)) {
            if (!g_running) break;
            DWORD err = GetLastError();
            LOG_W("WinDivertRecv error=%lu", err);
            continue;
        }

        PWINDIVERT_IPHDR ip_hdr = NULL;
        PWINDIVERT_TCPHDR tcp_hdr = NULL;
        PWINDIVERT_UDPHDR udp_hdr = NULL;
        PVOID payload = NULL;
        UINT payload_len = 0;

        WinDivertHelperParsePacket(packet, packet_len, &ip_hdr, NULL, NULL, NULL, NULL,
                                    &tcp_hdr, &udp_hdr, &payload, &payload_len, NULL, NULL);

        AcquireSRWLockExclusive(&g_lock);
        g_stats.packets_processed++;
        g_stats.bytes_processed += packet_len;
        ReleaseSRWLockExclusive(&g_lock);

        // --- QUIC/UDP-443: дропаем, не пересылаем ---
        if (udp_hdr != NULL) {
            AcquireSRWLockExclusive(&g_lock);
            g_stats.quic_packets_blocked++;
            ReleaseSRWLockExclusive(&g_lock);

            if (!g_quic_warning_logged) {
                LOG_W("QUIC (UDP/443) detected and blocked — browser will fall back to TCP+TLS");
                g_quic_warning_logged = 1;
            }
            continue; // не вызываем WinDivertSend — пакет дропается
        }

        int handled = 0;

        if (tcp_hdr != NULL && payload != NULL &&
            is_tls_client_hello((const uint8_t*)payload, payload_len) &&
            g_strategy.method != DESYNC_NONE) {

            UINT sni_offset = 0, sni_len = 0;

            if (find_sni((const uint8_t*)payload, payload_len, &sni_offset, &sni_len)) {
                char hostname[128];
                UINT copy_len = (sni_len < sizeof(hostname) - 1) ? sni_len : sizeof(hostname) - 1;
                memcpy(hostname, (const uint8_t*)payload + sni_offset, copy_len);
                hostname[copy_len] = '\0';

                if (hostlist_contains(hostname)) {
                    uint32_t effective_split_pos = sni_offset + (sni_len / 2);
                    const char *method_name = "split";

                    if (g_strategy.method == DESYNC_FAKE_SPLIT) {
                        method_name = "fake+split";
                        uint8_t reps = g_strategy.repeats > 0 ? g_strategy.repeats : 1;
                        for (uint8_t r = 0; r < reps; r++) {
                            send_fake_packet(&addr, packet, packet_len, g_strategy.fake_ttl);
                        }
                    } else if (g_strategy.method == DESYNC_DISORDER) {
                        method_name = "disorder";
                    } else if (g_strategy.method == DESYNC_MULTISPLIT) {
                        method_name = "multisplit";
                    }

                    LOG_I("Target matched: SNI=\"%s\" method=%s", hostname, method_name);

                    if (g_strategy.method == DESYNC_MULTISPLIT) {
                        send_multisplit(&addr, packet, packet_len, tcp_hdr,
                                         (const uint8_t*)payload, payload_len,
                                         sni_offset, sni_len, g_strategy.fragment_count);
                    } else if (g_strategy.method == DESYNC_SPLIT ||
                               g_strategy.method == DESYNC_FAKE_SPLIT ||
                               g_strategy.method == DESYNC_DISORDER) {
                        int reverse = (g_strategy.method == DESYNC_DISORDER);
                        send_split(&addr, packet, packet_len, tcp_hdr,
                                   (const uint8_t*)payload, payload_len, effective_split_pos, reverse);
                    }

                    AcquireSRWLockExclusive(&g_lock);
                    g_stats.packets_modified++;
                    ReleaseSRWLockExclusive(&g_lock);
                    handled = 1;
                }
            }
        }

        if (!handled) {
            if (!WinDivertSend(g_divert, packet, packet_len, NULL, &addr)) {
                LOG_W("WinDivertSend (passthrough) failed, error=%lu", GetLastError());
            }
        }
    }

    if (g_divert != NULL) {
        WinDivertClose(g_divert);
        g_divert = NULL;
    }
    LOG_I("WinDivert engine stopped");
    return 0;
}

engine_result_t engine_start(const strategy_t *strategy) {
    if (g_running) {
        return ENGINE_ERR_ALREADY_RUNNING;
    }

    g_strategy = (strategy != NULL) ? *strategy : strategy_preset_split();
    g_quic_warning_logged = 0;

    AcquireSRWLockExclusive(&g_lock);
    memset(&g_stats, 0, sizeof(g_stats));
    ReleaseSRWLockExclusive(&g_lock);

    g_running = 1;
    g_thread = CreateThread(NULL, 0, engine_thread_proc, NULL, 0, NULL);
    if (!g_thread) {
        g_running = 0;
        LOG_E("Failed to create engine thread");
        return ENGINE_ERR_UNKNOWN;
    }

    return ENGINE_OK;
}

void engine_stop(void) {
    if (!g_running) return;

    g_running = 0;

    if (g_divert != NULL) {
        WinDivertClose(g_divert);
    }

    if (g_thread) {
        WaitForSingleObject(g_thread, 3000);
        CloseHandle(g_thread);
        g_thread = NULL;
    }
}

int engine_is_running(void) {
    return g_running;
}

void engine_get_stats(engine_stats_t *out_stats) {
    if (!out_stats) return;
    AcquireSRWLockShared(&g_lock);
    *out_stats = g_stats;
    ReleaseSRWLockShared(&g_lock);
}

// --- Диагностика: права администратора + доступность драйвера WinDivert ---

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

// --- Автотест: реальный HTTPS-запрос через WinINet ---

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



