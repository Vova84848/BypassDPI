#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <ctype.h>

static FILE *g_report = NULL;

static void report_printf(const char *fmt, ...) {
    char buf[4096];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    fputs(buf, stdout);
    if (g_report) {
        fputs(buf, g_report);
    }
}

static void format_ipv4_str(uint32_t ip_be, char *out, size_t out_cap) {
    struct in_addr a;
    a.S_un.S_addr = ip_be;
    if (InetNtopA(AF_INET, &a, out, (DWORD)out_cap) == NULL) {
        _snprintf_s(out, out_cap, _TRUNCATE, "?");
    }
}

static int is_sinkhole_or_private_ipv4(uint32_t ip_be) {
    uint32_t ip = ntohl(ip_be);
    uint8_t o1 = (uint8_t)(ip >> 24);
    uint8_t o2 = (uint8_t)((ip >> 16) & 0xFF);
    if (ip == 0) return 1;                          // 0.0.0.0
    if (o1 == 127) return 1;                        // 127.0.0.0/8
    if (o1 == 10) return 1;                         // 10.0.0.0/8
    if (o1 == 192 && o2 == 168) return 1;           // 192.168.0.0/16
    if (o1 == 172 && o2 >= 16 && o2 <= 31) return 1;// 172.16.0.0/12
    if (o1 == 198 && (o2 == 18 || o2 == 19)) return 1;// 198.18.0.0/15 (VPN FakeIP)
    return 0;
}

static void wide_to_utf8(const wchar_t *ws, char *out, size_t cap) {
    if (!ws || !out || cap == 0) {
        if (out && cap > 0) out[0] = '\0';
        return;
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, ws, -1, out, (int)cap, NULL, NULL);
    if (n <= 0) {
        out[0] = '\0';
    }
}

static int str_contains_ci(const char *haystack, const char *needle) {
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

static int is_vpn_adapter(DWORD if_type, const char *name, const char *desc) {
    if (if_type == IF_TYPE_TUNNEL || if_type == 53) return 1;
    const char *keywords[] = {
        "wintun", "wireguard", "tun", "tap", "vpn", "openvpn",
        "sing-box", "nekoray", "v2ray", "xray", "amnezia",
        "clash", "mihomo", "tailscale", "zerotier", "warp", "cloudflare"
    };
    for (size_t i = 0; i < sizeof(keywords) / sizeof(keywords[0]); ++i) {
        if (str_contains_ci(name, keywords[i]) || str_contains_ci(desc, keywords[i])) {
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* 1. Network Adapters & Default Route / VPN Detection                       */
/* ------------------------------------------------------------------------- */

typedef struct {
    int vpn_detected;
    int default_route_is_vpn;
    char default_adapter[256];
} adapter_summary_t;

static void check_adapters(adapter_summary_t *summary) {
    memset(summary, 0, sizeof(*summary));
    report_printf("\n[1/5] СЕТЕВЫЕ АДАПТЕРЫ И МАРШРУТ ПО УМОЛЧАНИЮ\n");
    report_printf("----------------------------------------------------------------\n");

    DWORD best_if = 0;
    uint32_t probe_ip = inet_addr("1.1.1.1");
    if (GetBestInterface(probe_ip, &best_if) != NO_ERROR) {
        best_if = 0;
    }

    ULONG buf_len = 32768;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(buf_len);
    if (!addrs) {
        report_printf("  [ERR] Out of memory\n");
        return;
    }

    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    ULONG rc = GetAdaptersAddresses(AF_INET, flags, NULL, addrs, &buf_len);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        free(addrs);
        addrs = (PIP_ADAPTER_ADDRESSES)malloc(buf_len);
        if (!addrs) return;
        rc = GetAdaptersAddresses(AF_INET, flags, NULL, addrs, &buf_len);
    }

    if (rc != NO_ERROR) {
        report_printf("  [ERR] GetAdaptersAddresses failed: %lu\n", (unsigned long)rc);
        free(addrs);
        return;
    }

    for (PIP_ADAPTER_ADDRESSES cur = addrs; cur != NULL; cur = cur->Next) {
        if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (cur->OperStatus != IfOperStatusUp) continue;

        char fname[256], desc[256];
        wide_to_utf8(cur->FriendlyName, fname, sizeof(fname));
        wide_to_utf8(cur->Description, desc, sizeof(desc));

        int is_default = (best_if != 0 && cur->IfIndex == best_if);
        int is_vpn = is_vpn_adapter(cur->IfType, fname, desc);
        if (is_vpn) summary->vpn_detected = 1;
        if (is_default) {
            _snprintf_s(summary->default_adapter, sizeof(summary->default_adapter),
                        _TRUNCATE, "%s (%s)", fname, desc);
            if (is_vpn) summary->default_route_is_vpn = 1;
        }

        report_printf("  * %s%s%s\n",
                      fname,
                      is_default ? " [DEFAULT ROUTE]" : "",
                      is_vpn ? " [VPN/TUNNEL]" : "");
        report_printf("    Описание: %s | IfType=%lu | MTU=%lu\n",
                      desc, (unsigned long)cur->IfType, (unsigned long)cur->Mtu);

        for (PIP_ADAPTER_UNICAST_ADDRESS ua = cur->FirstUnicastAddress; ua != NULL; ua = ua->Next) {
            if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)ua->Address.lpSockaddr;
                char ipbuf[64];
                format_ipv4_str(sin->sin_addr.S_un.S_addr, ipbuf, sizeof(ipbuf));
                report_printf("    IPv4: %s/%u\n", ipbuf, (unsigned)ua->OnLinkPrefixLength);
            }
        }

        if (cur->FirstGatewayAddress) {
            report_printf("    Gateway:");
            for (PIP_ADAPTER_GATEWAY_ADDRESS_LH gw = cur->FirstGatewayAddress; gw != NULL; gw = gw->Next) {
                if (gw->Address.lpSockaddr && gw->Address.lpSockaddr->sa_family == AF_INET) {
                    struct sockaddr_in *sin = (struct sockaddr_in *)gw->Address.lpSockaddr;
                    char ipbuf[64];
                    format_ipv4_str(sin->sin_addr.S_un.S_addr, ipbuf, sizeof(ipbuf));
                    report_printf(" %s", ipbuf);
                }
            }
            report_printf("\n");
        }

        if (cur->FirstDnsServerAddress) {
            report_printf("    DNS:");
            for (PIP_ADAPTER_DNS_SERVER_ADDRESS dns = cur->FirstDnsServerAddress; dns != NULL; dns = dns->Next) {
                if (dns->Address.lpSockaddr && dns->Address.lpSockaddr->sa_family == AF_INET) {
                    struct sockaddr_in *sin = (struct sockaddr_in *)dns->Address.lpSockaddr;
                    char ipbuf[64];
                    format_ipv4_str(sin->sin_addr.S_un.S_addr, ipbuf, sizeof(ipbuf));
                    report_printf(" %s", ipbuf);
                }
            }
            report_printf("\n");
        }
    }

    free(addrs);
}

/* ------------------------------------------------------------------------- */
/* 2. Direct 1.1.1.1:53 DNS vs System DNS                                    */
/* ------------------------------------------------------------------------- */

static int skip_dns_name(const uint8_t *msg, int len, int pos) {
    int steps = 0;
    while (pos < len && steps < 128) {
        uint8_t c = msg[pos];
        if (c == 0) {
            return pos + 1;
        }
        if ((c & 0xC0u) == 0xC0u) {
            if (pos + 1 >= len) return -1;
            return pos + 2;
        }
        /* RFC 1035: отклоняем зарезервированные типы меток (0x40 / 0x80) */
        if ((c & 0xC0u) != 0) {
            return -1;
        }
        pos += 1 + c;
        steps++;
    }
    return -1;
}

static int query_dns_1111_a(const char *domain, uint32_t *out_ip_be, int *out_ms) {
    uint8_t pkt[512];
    memset(pkt, 0, sizeof(pkt));

    uint16_t txid = (uint16_t)(GetTickCount64() ^ 0x5A3Cu);
    pkt[0] = (uint8_t)(txid >> 8);
    pkt[1] = (uint8_t)(txid & 0xFF);
    pkt[2] = 0x01; // RD=1
    pkt[3] = 0x00;
    pkt[4] = 0x00;
    pkt[5] = 0x01; // QDCOUNT=1

    int pos = 12;
    const char *p = domain;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t lbl_len = dot ? (size_t)(dot - p) : strlen(p);
        if (lbl_len == 0 || lbl_len > 63 || pos + 1 + (int)lbl_len + 5 >= (int)sizeof(pkt)) {
            return 0;
        }
        pkt[pos++] = (uint8_t)lbl_len;
        memcpy(pkt + pos, p, lbl_len);
        pos += (int)lbl_len;
        p += lbl_len;
        if (*p == '.') p++;
    }
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x00; pkt[pos++] = 0x01; // QTYPE = A
    pkt[pos++] = 0x00; pkt[pos++] = 0x01; // QCLASS = IN

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 0;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    if (InetPtonA(AF_INET, "1.1.1.1", &dst.sin_addr) != 1) {
        closesocket(s);
        return 0;
    }

    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }

    ULONGLONG t0 = GetTickCount64();
    if (send(s, (const char *)pkt, pos, 0) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv = { 1, 500000 };
    if (select(0, &rfds, NULL, NULL, &tv) <= 0) {
        closesocket(s);
        return 0;
    }

    uint8_t resp[1024];
    int rlen = recv(s, (char *)resp, sizeof(resp), 0);
    ULONGLONG elapsed = GetTickCount64() - t0;
    closesocket(s);

    if (rlen < 12) return 0;
    if (resp[0] != pkt[0] || resp[1] != pkt[1]) return 0;

    uint16_t qd = (uint16_t)((resp[4] << 8) | resp[5]);
    uint16_t an = (uint16_t)((resp[6] << 8) | resp[7]);
    int rpos = 12;

    for (uint16_t i = 0; i < qd; ++i) {
        rpos = skip_dns_name(resp, rlen, rpos);
        if (rpos < 0 || rpos + 4 > rlen) return 0;
        rpos += 4;
    }

    for (uint16_t i = 0; i < an; ++i) {
        rpos = skip_dns_name(resp, rlen, rpos);
        if (rpos < 0 || rpos + 10 > rlen) return 0;
        uint16_t rtype = (uint16_t)((resp[rpos] << 8) | resp[rpos + 1]);
        uint16_t rclass = (uint16_t)((resp[rpos + 2] << 8) | resp[rpos + 3]);
        uint16_t rdlen = (uint16_t)((resp[rpos + 8] << 8) | resp[rpos + 9]);
        rpos += 10;
        if (rpos + rdlen > rlen) return 0;
        if (rtype == 1 && rclass == 1 && rdlen == 4) {
            uint32_t ip_be = 0;
            memcpy(&ip_be, resp + rpos, 4);
            *out_ip_be = ip_be;
            if (out_ms) *out_ms = (int)elapsed;
            return 1;
        }
        rpos += rdlen;
    }
    return 0;
}

static int query_system_dns_a(const char *domain, uint32_t *out_ip_be) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(domain, "443", &hints, &res) != 0 || !res) {
        return 0;
    }
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    *out_ip_be = sin->sin_addr.S_un.S_addr;
    freeaddrinfo(res);
    return 1;
}

/* ------------------------------------------------------------------------- */
/* 3. Fast ICMP Hop Path Probe                                               */
/* ------------------------------------------------------------------------- */

static int probe_hops_to_1111(void) {
    report_printf("\n[3/5] ТРАССИРОВКА ХОПОВ ДО 1.1.1.1 (AutoTTL-профиль)\n");
    report_printf("----------------------------------------------------------------\n");

    HANDLE icmp = IcmpCreateFile();
    if (icmp == INVALID_HANDLE_VALUE) {
        report_printf("  [WARN] IcmpCreateFile failed (err=%lu)\n", (unsigned long)GetLastError());
        return 0;
    }

    const uint8_t payload[16] = "BypassDPI-Probe";
#ifdef _WIN64
    union {
        ICMP_ECHO_REPLY32 hdr;
        uint8_t raw[sizeof(ICMP_ECHO_REPLY32) + 64];
    } reply_buf;
#else
    union {
        ICMP_ECHO_REPLY hdr;
        uint8_t raw[sizeof(ICMP_ECHO_REPLY) + 64];
    } reply_buf;
#endif
    memset(&reply_buf, 0, sizeof(reply_buf));
    struct in_addr dest_in;
    if (InetPtonA(AF_INET, "1.1.1.1", &dest_in) != 1) {
        IcmpCloseHandle(icmp);
        return 0;
    }
    IPAddr dest = dest_in.S_un.S_addr;

    int reached_hops = 0;
    int consec_timeouts = 0;
    for (int ttl = 1; ttl <= 16; ++ttl) {
        IP_OPTION_INFORMATION opts;
        memset(&opts, 0, sizeof(opts));
        opts.Ttl = (UCHAR)ttl;

        DWORD rc = IcmpSendEcho(icmp, dest, (LPVOID)payload, (WORD)sizeof(payload),
                                &opts, reply_buf.raw, sizeof(reply_buf.raw), 400);
        if (rc == 0) {
            report_printf("  hop %2d: *\n", ttl);
            consec_timeouts++;
            if (consec_timeouts >= 4 && ttl >= 6) break;
            continue;
        }
        consec_timeouts = 0;
#ifdef _WIN64
        PICMP_ECHO_REPLY32 r = &reply_buf.hdr;
#else
        PICMP_ECHO_REPLY r = &reply_buf.hdr;
#endif
        char ipbuf[64];
        format_ipv4_str((uint32_t)r->Address, ipbuf, sizeof(ipbuf));
        report_printf("  hop %2d: %-16s %3lu ms  (status=%lu)\n",
                      ttl, ipbuf, (unsigned long)r->RoundTripTime, (unsigned long)r->Status);
        if (r->Status == IP_SUCCESS || (uint32_t)r->Address == dest) {
            reached_hops = ttl;
            break;
        }
    }

    IcmpCloseHandle(icmp);
    return reached_hops;
}

/* ------------------------------------------------------------------------- */
/* 4. TCP + TLS ClientHello DPI Fingerprinter & SNI Split Test               */
/* ------------------------------------------------------------------------- */

static int build_tls_client_hello(const char *host, uint8_t *buf, int cap, int *out_sni_mid) {
    size_t hlen = strlen(host);
    if (hlen == 0 || hlen > 200 || cap < 512) return 0;

    static const uint8_t kCiphers[] = {
        0x13, 0x01, 0x13, 0x02, 0x13, 0x03,
        0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30,
        0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x13, 0xc0, 0x14
    };
    static const uint8_t kExtRest[] = {
        // ec_point_formats (0x000b)
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
        // supported_groups (0x000a)
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
        // signature_algorithms (0x000d)
        0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c,
        0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x08, 0x06,
        // supported_versions (0x002b) -> TLS 1.3, TLS 1.2
        0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03,
        // psk_key_exchange_modes (0x002d)
        0x00, 0x2d, 0x00, 0x02, 0x01, 0x01,
        // key_share (0x0033) -> x25519 (32 bytes)
        0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,
        0x5b, 0x67, 0xd3, 0xca, 0x98, 0xb7, 0x55, 0x6d, 0x2a, 0xb2, 0xac, 0xba, 0x77, 0x58, 0x43, 0xf5,
        0x90, 0xe6, 0xd9, 0x58, 0x54, 0xc5, 0xfb, 0xfb, 0xe2, 0x57, 0xe4, 0xbe, 0xd9, 0xf4, 0x84, 0x1f,
        // alpn (0x0010) -> h2, http/1.1
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c,
        0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'
    };

    int sni_ext_body = 2 + 1 + 2 + (int)hlen;
    int ext_total = 4 + sni_ext_body + (int)sizeof(kExtRest);
    int hs_body = 2 + 32 + 1 + 2 + (int)sizeof(kCiphers) + 2 + 2 + ext_total;
    int total = 5 + 4 + hs_body;
    if (total > cap) return 0;

    int p = 0;
    buf[p++] = 0x16; buf[p++] = 0x03; buf[p++] = 0x01;
    buf[p++] = (uint8_t)((total - 5) >> 8);
    buf[p++] = (uint8_t)((total - 5) & 0xFF);

    buf[p++] = 0x01;
    buf[p++] = (uint8_t)(hs_body >> 16);
    buf[p++] = (uint8_t)((hs_body >> 8) & 0xFF);
    buf[p++] = (uint8_t)(hs_body & 0xFF);

    buf[p++] = 0x03; buf[p++] = 0x03;
    for (int i = 0; i < 32; ++i) buf[p++] = (uint8_t)(0x41 + (i * 7) % 53);

    buf[p++] = 0x00; // session_id_len = 0
    buf[p++] = 0x00; buf[p++] = (uint8_t)sizeof(kCiphers);
    memcpy(buf + p, kCiphers, sizeof(kCiphers));
    p += (int)sizeof(kCiphers);

    buf[p++] = 0x01; buf[p++] = 0x00; // compression

    buf[p++] = (uint8_t)(ext_total >> 8);
    buf[p++] = (uint8_t)(ext_total & 0xFF);

    buf[p++] = 0x00; buf[p++] = 0x00;
    buf[p++] = (uint8_t)(sni_ext_body >> 8);
    buf[p++] = (uint8_t)(sni_ext_body & 0xFF);
    int list_len = 1 + 2 + (int)hlen;
    buf[p++] = (uint8_t)(list_len >> 8);
    buf[p++] = (uint8_t)(list_len & 0xFF);
    buf[p++] = 0x00;
    buf[p++] = (uint8_t)(hlen >> 8);
    buf[p++] = (uint8_t)(hlen & 0xFF);

    *out_sni_mid = p + (int)(hlen / 2);
    memcpy(buf + p, host, hlen);
    p += (int)hlen;

    memcpy(buf + p, kExtRest, sizeof(kExtRest));
    p += (int)sizeof(kExtRest);
    return p;
}

static SOCKET connect_tcp_nonblocking(uint32_t ip_be, uint16_t port, int timeout_ms, int *out_ms, int *out_err) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        if (out_err) *out_err = WSAGetLastError();
        return INVALID_SOCKET;
    }

    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.S_un.S_addr = ip_be;

    ULONGLONG t0 = GetTickCount64();
    int rc = connect(s, (struct sockaddr *)&sin, sizeof(sin));
    if (rc == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK) {
            if (out_err) *out_err = err;
            closesocket(s);
            return INVALID_SOCKET;
        }
        fd_set wfds, efds;
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(s, &wfds);
        FD_SET(s, &efds);
        struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
        int sr = select(0, NULL, &wfds, &efds, &tv);
        if (sr <= 0 || FD_ISSET(s, &efds)) {
            int so_err = WSAETIMEDOUT;
            int so_len = sizeof(so_err);
            getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &so_len);
            if (sr == 0) so_err = WSAETIMEDOUT;
            if (out_err) *out_err = so_err;
            closesocket(s);
            return INVALID_SOCKET;
        }
        int so_err = 0;
        int so_len = sizeof(so_err);
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &so_len);
        if (so_err != 0) {
            if (out_err) *out_err = so_err;
            closesocket(s);
            return INVALID_SOCKET;
        }
    }

    if (out_ms) *out_ms = (int)(GetTickCount64() - t0);
    if (out_err) *out_err = 0;
    return s;
}

typedef enum {
    TLS_RES_OK = 0,
    TLS_RES_ALERT,
    TLS_RES_NON_TLS,
    TLS_RES_RST,
    TLS_RES_FIN,
    TLS_RES_TIMEOUT,
    TLS_RES_ERR
} tls_probe_status_t;

static tls_probe_status_t probe_tls_once(uint32_t ip_be, const uint8_t *ch, int ch_len,
                                         int split_pos, int timeout_ms,
                                         int *out_tcp_ms, int *out_tls_ms, int *out_err) {
    int tcp_err = 0;
    SOCKET s = connect_tcp_nonblocking(ip_be, 443, timeout_ms, out_tcp_ms, &tcp_err);
    if (s == INVALID_SOCKET) {
        if (out_err) *out_err = tcp_err;
        return (tcp_err == WSAECONNRESET || tcp_err == WSAECONNREFUSED) ? TLS_RES_RST
             : (tcp_err == WSAETIMEDOUT ? TLS_RES_TIMEOUT : TLS_RES_ERR);
    }

    u_long nb = 0;
    ioctlsocket(s, FIONBIO, &nb);

    BOOL nodelay = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));

    ULONGLONG t0 = GetTickCount64();
    if (split_pos > 0 && split_pos < ch_len) {
        if (send(s, (const char *)ch, split_pos, 0) == SOCKET_ERROR) {
            if (out_err) *out_err = WSAGetLastError();
            closesocket(s);
            return TLS_RES_ERR;
        }
        Sleep(15);
        if (send(s, (const char *)(ch + split_pos), ch_len - split_pos, 0) == SOCKET_ERROR) {
            if (out_err) *out_err = WSAGetLastError();
            closesocket(s);
            return TLS_RES_ERR;
        }
    } else {
        if (send(s, (const char *)ch, ch_len, 0) == SOCKET_ERROR) {
            if (out_err) *out_err = WSAGetLastError();
            closesocket(s);
            return TLS_RES_ERR;
        }
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
    int sr = select(0, &rfds, NULL, NULL, &tv);
    if (sr == 0) {
        closesocket(s);
        return TLS_RES_TIMEOUT;
    }
    if (sr < 0) {
        if (out_err) *out_err = WSAGetLastError();
        closesocket(s);
        return TLS_RES_ERR;
    }

    uint8_t buf[64];
    int r = recv(s, (char *)buf, sizeof(buf), 0);
    int err = (r == SOCKET_ERROR) ? WSAGetLastError() : 0;
    if (out_tls_ms) *out_tls_ms = (int)(GetTickCount64() - t0);
    if (out_err) *out_err = err;
    closesocket(s);

    if (r > 0) {
        if (buf[0] == 0x16) return TLS_RES_OK;
        if (buf[0] == 0x15) return TLS_RES_ALERT;
        return TLS_RES_NON_TLS;
    }
    if (r == 0) return TLS_RES_FIN;
    if (err == WSAECONNRESET || err == WSAECONNABORTED) return TLS_RES_RST;
    return TLS_RES_ERR;
}

/* ------------------------------------------------------------------------- */
/* 5. UDP STUN & QUIC Probes                                                 */
/* ------------------------------------------------------------------------- */

static int probe_stun(const char *host, uint16_t port, char *out_ext_ip, size_t cap, int *out_ext_port, int *out_ms) {
    uint32_t ip_be = 0;
    if (!query_system_dns_a(host, &ip_be)) {
        if (!query_dns_1111_a(host, &ip_be, NULL)) return 0;
    }

    uint8_t req[20];
    memset(req, 0, sizeof(req));
    req[0] = 0x00; req[1] = 0x01; // Binding Request
    req[2] = 0x00; req[3] = 0x00; // len = 0
    req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42; // Magic Cookie
    for (int i = 8; i < 20; ++i) req[i] = (uint8_t)(i + 0x31);

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 0;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    dst.sin_addr.S_un.S_addr = ip_be;

    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }

    ULONGLONG t0 = GetTickCount64();
    if (send(s, (const char *)req, sizeof(req), 0) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv = { 1, 500000 };
    if (select(0, &rfds, NULL, NULL, &tv) <= 0) {
        closesocket(s);
        return 0;
    }

    uint8_t resp[512];
    int rlen = recv(s, (char *)resp, sizeof(resp), 0);
    ULONGLONG elapsed = GetTickCount64() - t0;
    closesocket(s);

    if (rlen < 20 || resp[0] != 0x01 || resp[1] != 0x01) return 0;
    if (resp[4] != 0x21 || resp[5] != 0x12 || resp[6] != 0xA4 || resp[7] != 0x42) return 0;
    if (memcmp(resp + 8, req + 8, 12) != 0) return 0;

    int pos = 20;
    while (pos + 4 <= rlen) {
        uint16_t atype = (uint16_t)((resp[pos] << 8) | resp[pos + 1]);
        uint16_t alen  = (uint16_t)((resp[pos + 2] << 8) | resp[pos + 3]);
        pos += 4;
        if (pos + alen > rlen) break;
        if ((atype == 0x0020 || atype == 0x0001) && alen >= 8 && resp[pos + 1] == 0x01) {
            uint16_t xport = (uint16_t)((resp[pos + 2] << 8) | resp[pos + 3]);
            uint32_t xip_be = 0;
            memcpy(&xip_be, resp + pos + 4, 4);
            if (atype == 0x0020) {
                xport ^= 0x2112;
                xip_be ^= htonl(0x2112A442u);
            }
            format_ipv4_str(xip_be, out_ext_ip, cap);
            if (out_ext_port) *out_ext_port = (int)xport;
            if (out_ms) *out_ms = (int)elapsed;
            return 1;
        }
        pos += (alen + 3) & ~3;
    }
    return 0;
}

static int na_hmac_sha256(const uint8_t *key, ULONG klen, const uint8_t *data, ULONG dlen, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    int ok = 0;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        if (BCryptCreateHash(alg, &h, NULL, 0, (PUCHAR)key, klen, 0) == 0) {
            if (BCryptHashData(h, (PUCHAR)data, dlen, 0) == 0 && BCryptFinishHash(h, out, 32u, 0) == 0) ok = 1;
            BCryptDestroyHash(h);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    return ok;
}

static int na_hkdf_expand_label(const uint8_t secret[32], const char *label, uint8_t *out, UINT olen) {
    size_t llen = strlen(label);
    uint8_t info[48];
    UINT p = 0;
    info[p++] = (uint8_t)((olen >> 8) & 0xFFu);
    info[p++] = (uint8_t)(olen & 0xFFu);
    info[p++] = (uint8_t)(6u + llen);
    memcpy(info + p, "tls13 ", 6u); p += 6u;
    memcpy(info + p, label, llen);  p += (UINT)llen;
    info[p++] = 0u;
    info[p++] = 1u;
    uint8_t dig[32];
    if (!na_hmac_sha256(secret, 32u, info, p, dig)) return 0;
    memcpy(out, dig, olen);
    return 1;
}

/* Q-07: Подлинный 1200-байтный RFC 9000/9001 QUIC v1 Initial с реальным SNI и ALPN="h3"
 * (позволяет отличить блокировку всего UDP/443 от SNI-фильтрации QUIC на ТСПУ). */
static int probe_quic_v1_initial_udp443(uint32_t ip_be, const char *sni, int *out_ms, uint8_t *out_first_byte) {
    size_t slen = sni ? strlen(sni) : 0;
    if (slen == 0 || slen > 200u) return 0;

    /* 1. Собираем компактный TLS 1.3 ClientHello (без 5B record header) с SNI + ALPN="h3" + quic_transport_parameters */
    uint8_t exts[384];
    UINT ep = 0;
    /* SNI (0x0000) */
    uint16_t sni_list_len = (uint16_t)(slen + 3u);
    uint16_t sni_ext_len  = (uint16_t)(slen + 5u);
    exts[ep++] = 0x00; exts[ep++] = 0x00;
    exts[ep++] = (uint8_t)(sni_ext_len >> 8);  exts[ep++] = (uint8_t)(sni_ext_len & 0xFFu);
    exts[ep++] = (uint8_t)(sni_list_len >> 8); exts[ep++] = (uint8_t)(sni_list_len & 0xFFu);
    exts[ep++] = 0x00;
    exts[ep++] = (uint8_t)(slen >> 8);         exts[ep++] = (uint8_t)(slen & 0xFFu);
    memcpy(exts + ep, sni, slen); ep += (UINT)slen;
    /* supported_versions (0x002b): TLS 1.3 */
    static const uint8_t kExtTail[] = {
        0x00,0x2b, 0x00,0x03, 0x02, 0x03,0x04,
        0x00,0x0a, 0x00,0x04, 0x00,0x02, 0x00,0x1d,
        0x00,0x0d, 0x00,0x06, 0x00,0x04, 0x04,0x03, 0x08,0x04,
        0x00,0x33, 0x00,0x26, 0x00,0x24, 0x00,0x1d, 0x00,0x20,
        0x3a,0x7c,0x9e,0x21,0xf4,0xb8,0x05,0xd6,0x1c,0x4e,0x8a,0x92,0xb0,0x73,0x5f,0x14,
        0xe8,0x29,0x6c,0x0a,0x4d,0x71,0xb3,0xe5,0x90,0x28,0xf6,0xc1,0xa7,0x3b,0x4e,0x19,
        0x00,0x10, 0x00,0x05, 0x00,0x03, 0x02, 'h','3',
        0x00,0x39, 0x00,0x0b,
        0x01,0x02,0x75,0x30, /* max_idle_timeout=30000 */
        0x04,0x04,0x80,0x10,0x00,0x00, /* initial_max_data=1MB */
        0x0f,0x00 /* initial_source_connection_id="" */
    };
    if (ep + sizeof(kExtTail) > sizeof(exts)) return 0;
    memcpy(exts + ep, kExtTail, sizeof(kExtTail));
    ep += (UINT)sizeof(kExtTail);

    uint8_t ch[512];
    UINT cp = 4u;
    ch[cp++] = 0x03; ch[cp++] = 0x03;
    for (int i = 0; i < 32; i++) ch[cp++] = (uint8_t)(0x41 + i);
    ch[cp++] = 0x00; /* session_id len */
    ch[cp++] = 0x00; ch[cp++] = 0x04; ch[cp++] = 0x13; ch[cp++] = 0x01; ch[cp++] = 0x13; ch[cp++] = 0x02;
    ch[cp++] = 0x01; ch[cp++] = 0x00; /* compression */
    ch[cp++] = (uint8_t)(ep >> 8); ch[cp++] = (uint8_t)(ep & 0xFFu);
    memcpy(ch + cp, exts, ep); cp += ep;
    UINT hs_body = cp - 4u;
    ch[0] = 0x01; ch[1] = (uint8_t)(hs_body >> 16); ch[2] = (uint8_t)(hs_body >> 8); ch[3] = (uint8_t)(hs_body & 0xFFu);

    /* 2. Шифруем QUIC v1 Initial (1200B, PN=0, 2B PN) через BCrypt AES-128-GCM + ECB HP */
    static const uint8_t kSaltV1[20] = {
        0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,
        0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a
    };
    uint8_t dcid[8] = { 0x51,0xb2,0x8c,0x19,0x3f,0xe4,0x72,0x0d };
    dcid[7] ^= (uint8_t)(ip_be & 0xFFu);

    uint8_t init_sec[32], cli_sec[32], key[16], iv[12], hp[16];
    if (!na_hmac_sha256(kSaltV1, 20u, dcid, 8u, init_sec) ||
        !na_hkdf_expand_label(init_sec, "client in", cli_sec, 32u) ||
        !na_hkdf_expand_label(cli_sec, "quic key", key, 16u) ||
        !na_hkdf_expand_label(cli_sec, "quic iv",  iv,  12u) ||
        !na_hkdf_expand_label(cli_sec, "quic hp",  hp,  16u)) {
        return 0;
    }

    uint8_t pt[1164];
    memset(pt, 0, sizeof(pt));
    UINT pp = 0;
    pt[pp++] = 0x06u; /* CRYPTO */
    pt[pp++] = 0x00u; /* offset = 0 */
    pt[pp++] = (uint8_t)(0x40u | ((cp >> 8) & 0x3Fu));
    pt[pp++] = (uint8_t)(cp & 0xFFu);
    if (pp + cp > sizeof(pt)) return 0;
    memcpy(pt + pp, ch, cp);

    uint8_t aad[20];
    aad[0] = 0xC1u;
    aad[1] = 0x00; aad[2] = 0x00; aad[3] = 0x00; aad[4] = 0x01;
    aad[5] = 0x08; memcpy(aad + 6, dcid, 8u);
    aad[14] = 0x00; aad[15] = 0x00; /* scid_len=0, token_len=0 */
    aad[16] = 0x44; aad[17] = 0x9E; /* length = 1182 (2B pn + 1164B pt + 16B tag) */
    aad[18] = 0x00; aad[19] = 0x00; /* pn = 0 */

    uint8_t pkt[1200];
    memcpy(pkt, aad, 20u);
    uint8_t tag[16] = {0};

    BCRYPT_ALG_HANDLE gcm_alg = NULL, ecb_alg = NULL;
    BCRYPT_KEY_HANDLE hGcm = NULL, hHp = NULL;
    int enc_ok = 0;
    if (BCryptOpenAlgorithmProvider(&gcm_alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 &&
        BCryptSetProperty(gcm_alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                          (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM), 0) == 0 &&
        BCryptGenerateSymmetricKey(gcm_alg, &hGcm, NULL, 0, key, 16u, 0) == 0) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
        BCRYPT_INIT_AUTH_MODE_INFO(ai);
        ai.pbNonce = iv; ai.cbNonce = 12u;
        ai.pbAuthData = aad; ai.cbAuthData = 20u;
        ai.pbTag = tag; ai.cbTag = 16u;
        ULONG cb = 0;
        if (BCryptEncrypt(hGcm, pt, (ULONG)sizeof(pt), &ai, NULL, 0, pkt + 20u, (ULONG)sizeof(pt), &cb, 0) == 0 &&
            cb == (ULONG)sizeof(pt)) {
            memcpy(pkt + 20u + sizeof(pt), tag, 16u);
            enc_ok = 1;
        }
    }
    if (hGcm) BCryptDestroyKey(hGcm);
    if (gcm_alg) BCryptCloseAlgorithmProvider(gcm_alg, 0);
    if (!enc_ok) return 0;

    uint8_t mask[16] = {0};
    enc_ok = 0;
    if (BCryptOpenAlgorithmProvider(&ecb_alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 &&
        BCryptSetProperty(ecb_alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                          (ULONG)sizeof(BCRYPT_CHAIN_MODE_ECB), 0) == 0 &&
        BCryptGenerateSymmetricKey(ecb_alg, &hHp, NULL, 0, hp, 16u, 0) == 0) {
        ULONG cb = 0;
        if (BCryptEncrypt(hHp, pkt + 22u, 16u, NULL, NULL, 0, mask, 16u, &cb, 0) == 0 && cb == 16u) {
            pkt[0]  ^= (mask[0] & 0x0Fu);
            pkt[18] ^= mask[1];
            pkt[19] ^= mask[2];
            enc_ok = 1;
        }
    }
    if (hHp) BCryptDestroyKey(hHp);
    if (ecb_alg) BCryptCloseAlgorithmProvider(ecb_alg, 0);
    if (!enc_ok) return 0;

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(443);
    dst.sin_addr.S_un.S_addr = ip_be;
    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }
    ULONGLONG t0 = GetTickCount64();
    if (send(s, (const char *)pkt, (int)sizeof(pkt), 0) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv = { 1, 500000 };
    if (select(0, &rfds, NULL, NULL, &tv) <= 0) {
        closesocket(s);
        return 0;
    }
    uint8_t resp[1500];
    int rlen = recv(s, (char *)resp, sizeof(resp), 0);
    ULONGLONG elapsed = GetTickCount64() - t0;
    closesocket(s);
    if (rlen > 0) {
        if (out_first_byte) *out_first_byte = resp[0];
        if (out_ms) *out_ms = (int)elapsed;
        return 1;
    }
    return 0;
}

static int probe_quic_udp443(uint32_t ip_be, int *out_ms, uint8_t *out_first_byte) {
    uint8_t pkt[1200];
    memset(pkt, 0, sizeof(pkt));
    // Long Header (0xC0) with unsupported GREASE version 0x0A0A0A0A -> forces Version Negotiation
    pkt[0] = 0xC3;
    pkt[1] = 0x0A; pkt[2] = 0x0A; pkt[3] = 0x0A; pkt[4] = 0x0A;
    pkt[5] = 0x08; // DCID len = 8
    for (int i = 0; i < 8; ++i) pkt[6 + i] = (uint8_t)(0xA1 + i);
    pkt[14] = 0x08; // SCID len = 8
    for (int i = 0; i < 8; ++i) pkt[15 + i] = (uint8_t)(0xB1 + i);

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 0;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(443);
    dst.sin_addr.S_un.S_addr = ip_be;

    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }

    ULONGLONG t0 = GetTickCount64();
    if (send(s, (const char *)pkt, sizeof(pkt), 0) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv = { 1, 500000 };
    if (select(0, &rfds, NULL, NULL, &tv) <= 0) {
        closesocket(s);
        return 0;
    }

    uint8_t resp[1500];
    int rlen = recv(s, (char *)resp, sizeof(resp), 0);
    ULONGLONG elapsed = GetTickCount64() - t0;
    closesocket(s);

    if (rlen > 0) {
        if (out_first_byte) *out_first_byte = resp[0];
        if (out_ms) *out_ms = (int)elapsed;
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Main                                                                      */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv) {
    SetConsoleOutputCP(CP_UTF8);

    const char *out_path = NULL;
    int explicit_out = 0;
    int no_pause = 0;
    int dry_run_report = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--no-pause") == 0) {
            no_pause = 1;
        } else if (strcmp(argv[i], "--dry-run-report") == 0) {
            dry_run_report = 1;
        } else if ((strcmp(argv[i], "--out") == 0 || strcmp(argv[i], "-o") == 0) && i + 1 < argc) {
            out_path = argv[++i];
            explicit_out = 1;
        }
    }

    char default_out[MAX_PATH] = "net_report.txt";
    if (!out_path) {
        char exe_path[MAX_PATH];
        DWORD elen = GetModuleFileNameA(NULL, exe_path, MAX_PATH);
        if (elen > 0 && elen < MAX_PATH) {
            char *sep = strrchr(exe_path, '\\');
            if (sep) {
                *(sep + 1) = '\0';
                _snprintf_s(default_out, sizeof(default_out), _TRUNCATE, "%snet_report.txt", exe_path);
            }
        }
        out_path = default_out;
    }

    int report_open_ok = (fopen_s(&g_report, out_path, "w") == 0 && g_report != NULL);
    if (!report_open_ok) {
        g_report = NULL;
        fprintf(stderr, "[WARN] Отчёт НЕ открыт для записи (файл недоступен): %s\n", out_path);
    }

    report_printf("================================================================\n");
    report_printf("  BypassDPI Network & DPI Analyzer\n");
    if (report_open_ok) {
        report_printf("  Отчёт сохраняется в: %s\n", out_path);
    } else {
        report_printf("  Отчёт НЕ сохраняется в файл (вывод только в консоль): %s\n", out_path);
    }
    report_printf("================================================================\n");

    if (dry_run_report) {
        int report_saved_ok = 0;
        if (g_report) {
            report_saved_ok = (ferror(g_report) == 0);
            if (fclose(g_report) != 0) report_saved_ok = 0;
            g_report = NULL;
        }
        if (!report_saved_ok) {
            fprintf(stderr, "[ERROR] Отчёт НЕ удалось сохранить в: %s\n", out_path);
        }
        return (explicit_out && !report_saved_ok) ? 2 : 0;
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        report_printf("[FATAL] WSAStartup failed\n");
        if (g_report) fclose(g_report);
        return 1;
    }

    adapter_summary_t adapter_sum;
    check_adapters(&adapter_sum);

    const char *hosts[] = {
        "example.com",
        "mail.google.com",
        "youtube.com",
        "googlevideo.com",
        "discord.com",
        "gateway.discord.gg",
        "cloudflare.com",
        "rutracker.org",
        "github.com"
    };
    const int n_hosts = (int)(sizeof(hosts) / sizeof(hosts[0]));
    uint32_t resolved_ips[16] = {0};

    report_printf("\n[2/5] ПРОВЕРКА DNS (Системный DNS vs Прямой 1.1.1.1:53)\n");
    report_printf("----------------------------------------------------------------\n");

    int dns_suspicious = 0;
    for (int i = 0; i < n_hosts; ++i) {
        uint32_t sys_ip = 0, cf_ip = 0;
        int sys_ok = query_system_dns_a(hosts[i], &sys_ip);
        int cf_ms = 0;
        int cf_ok = query_dns_1111_a(hosts[i], &cf_ip, &cf_ms);

        char sys_s[64] = "FAILED", cf_s[64] = "TIMEOUT";
        if (sys_ok) format_ipv4_str(sys_ip, sys_s, sizeof(sys_s));
        if (cf_ok) format_ipv4_str(cf_ip, cf_s, sizeof(cf_s));

        const char *flag = "OK";
        if (!sys_ok) {
            flag = "SYS_DNS_FAIL";
            dns_suspicious = 1;
        } else if (is_sinkhole_or_private_ipv4(sys_ip)) {
            flag = "SINKHOLE/FAKE_IP";
            dns_suspicious = 1;
        } else if (!cf_ok) {
            flag = "1.1.1.1_TIMEOUT";
        }

        if (sys_ok && !is_sinkhole_or_private_ipv4(sys_ip)) {
            resolved_ips[i] = sys_ip;
        } else if (cf_ok) {
            resolved_ips[i] = cf_ip;
        } else {
            resolved_ips[i] = sys_ok ? sys_ip : 0;
        }
        report_printf("  %-20s | sys=%-15s | 1.1.1.1=%-15s (%3dms) | %s\n",
                      hosts[i], sys_s, cf_s, cf_ms, flag);
    }

    int hops_1111 = probe_hops_to_1111();

    report_printf("\n[4/5] ПРОВЕРКА TCP + TLS DPI И ТЕСТ SNI-SPLIT (порт 443)\n");
    report_printf("----------------------------------------------------------------\n");

    int tls_blocked_count = 0;
    int split_worked_count = 0;
    for (int i = 0; i < n_hosts; ++i) {
        if (resolved_ips[i] == 0) {
            report_printf("  %-20s | NO_IP\n", hosts[i]);
            continue;
        }
        uint8_t ch[1024];
        int sni_mid = 0;
        int ch_len = build_tls_client_hello(hosts[i], ch, sizeof(ch), &sni_mid);
        if (ch_len <= 0) continue;

        int tcp_ms = 0, tls_ms = 0, err = 0;
        tls_probe_status_t st = probe_tls_once(resolved_ips[i], ch, ch_len, 0, 2500,
                                               &tcp_ms, &tls_ms, &err);
        const char *st_name = "TLS_OK";
        switch (st) {
            case TLS_RES_OK:      st_name = "TLS_OK (ServerHello)"; break;
            case TLS_RES_ALERT:   st_name = "TLS_ALERT"; break;
            case TLS_RES_NON_TLS: st_name = "NON_TLS_RESPONSE (DPI/HTTP?)"; break;
            case TLS_RES_RST:     st_name = "DPI_TCP_RST"; break;
            case TLS_RES_FIN:     st_name = "DPI_FIN_CLOSE"; break;
            case TLS_RES_TIMEOUT: st_name = "DPI_BLACKHOLE_DROP"; break;
            case TLS_RES_ERR:     st_name = "TCP_ERR"; break;
        }

        if (st == TLS_RES_RST || st == TLS_RES_FIN || st == TLS_RES_TIMEOUT || st == TLS_RES_NON_TLS) {
            tls_blocked_count++;
            int stcp_ms = 0, stls_ms = 0, serr = 0;
            tls_probe_status_t sp = probe_tls_once(resolved_ips[i], ch, ch_len, sni_mid, 2500,
                                                   &stcp_ms, &stls_ms, &serr);
            int works = (sp == TLS_RES_OK || sp == TLS_RES_ALERT);
            if (works) split_worked_count++;
            report_printf("  %-20s | tcp=%3dms | %-20s (err=%d) | SNI_SPLIT=%s\n",
                          hosts[i], tcp_ms, st_name, err, works ? "WORKS" : "BLOCKED");
        } else {
            report_printf("  %-20s | tcp=%3dms | tls=%3dms | %s\n",
                          hosts[i], tcp_ms, tls_ms, st_name);
        }
    }

    report_printf("\n[5/5] ПРОВЕРКА UDP: STUN (Discord Voice) И QUIC (UDP/443)\n");
    report_printf("----------------------------------------------------------------\n");

    char ext_ip[64] = {0};
    int ext_port = 0, stun_ms = 0;
    int stun_cf_ok = probe_stun("stun.cloudflare.com", 3478, ext_ip, sizeof(ext_ip), &ext_port, &stun_ms);
    report_printf("  STUN stun.cloudflare.com:3478 -> %s", stun_cf_ok ? "OK" : "TIMEOUT/BLOCKED");
    if (stun_cf_ok) report_printf(" (external=%s:%d, %dms)", ext_ip, ext_port, stun_ms);
    report_printf("\n");

    int stun_g_ok = probe_stun("stun.l.google.com", 19302, ext_ip, sizeof(ext_ip), &ext_port, &stun_ms);
    report_printf("  STUN stun.l.google.com:19302  -> %s", stun_g_ok ? "OK" : "TIMEOUT/BLOCKED");
    if (stun_g_ok) report_printf(" (external=%s:%d, %dms)", ext_ip, ext_port, stun_ms);
    report_printf("\n");

    int quic_cf_ok = 0, quic_yt_ok = 0, quic_cf_sni_ok = 0, quic_yt_sni_ok = 0;
    if (resolved_ips[6] != 0) { // cloudflare.com
        int qms = 0, ims = 0; uint8_t fb = 0, ifb = 0;
        quic_cf_ok = probe_quic_udp443(resolved_ips[6], &qms, &fb);
        quic_cf_sni_ok = probe_quic_v1_initial_udp443(resolved_ips[6], "cloudflare.com", &ims, &ifb);
        report_printf("  QUIC cloudflare.com:443 (VN)  -> %s", quic_cf_ok ? "OK" : "DROP/TIMEOUT");
        if (quic_cf_ok) report_printf(" (reply_byte=0x%02x, %dms)", (unsigned)fb, qms);
        report_printf("\n  QUIC cloudflare.com:443 (SNI) -> %s", quic_cf_sni_ok ? "OK (Server Initial)" : "DPI_DROP/TIMEOUT");
        if (quic_cf_sni_ok) report_printf(" (reply_byte=0x%02x, %dms)", (unsigned)ifb, ims);
        report_printf("\n");
    }
    if (resolved_ips[2] != 0) { // youtube.com
        int qms = 0, ims = 0; uint8_t fb = 0, ifb = 0;
        quic_yt_ok = probe_quic_udp443(resolved_ips[2], &qms, &fb);
        quic_yt_sni_ok = probe_quic_v1_initial_udp443(resolved_ips[2], "youtube.com", &ims, &ifb);
        report_printf("  QUIC youtube.com:443    (VN)  -> %s", quic_yt_ok ? "OK" : "DROP/TIMEOUT");
        if (quic_yt_ok) report_printf(" (reply_byte=0x%02x, %dms)", (unsigned)fb, qms);
        report_printf("\n  QUIC youtube.com:443    (SNI) -> %s", quic_yt_sni_ok ? "OK (Server Initial)" : "DPI_DROP/TIMEOUT");
        if (quic_yt_sni_ok) report_printf(" (reply_byte=0x%02x, %dms)", (unsigned)ifb, ims);
        report_printf("\n");
    }

    report_printf("\n================================================================\n");
    report_printf("  ИТОГОВАЯ СВОДКА\n");
    report_printf("================================================================\n");
    report_printf("  * Активный VPN/туннель : %s%s\n",
                  adapter_sum.vpn_detected ? "YES" : "NO",
                  adapter_sum.default_route_is_vpn ? " (маршрут по умолчанию идёт через VPN)" : "");
    if (adapter_sum.default_adapter[0]) {
        report_printf("  * Default-интерфейс    : %s\n", adapter_sum.default_adapter);
    }
    report_printf("  * Проблема DNS         : %s\n", dns_suspicious ? "YES (см. раздел [2/5])" : "NO");
    report_printf("  * Хопов до 1.1.1.1     : %d\n", hops_1111);
    report_printf("  * Заблокировано TLS    : %d / %d (из них SNI-split пробил: %d)\n",
                  tls_blocked_count, n_hosts, split_worked_count);
    report_printf("  * UDP STUN (голос)     : %s\n", (stun_cf_ok || stun_g_ok) ? "OK" : "BLOCKED/TIMEOUT");
    report_printf("  * UDP QUIC (443)       : %s\n", (quic_cf_ok || quic_yt_ok) ? "OPEN" : "BLOCKED/DROPPED");
    report_printf("================================================================\n");

    WSACleanup();
    int report_saved_ok = 0;
    if (g_report) {
        report_saved_ok = (ferror(g_report) == 0);
        if (fclose(g_report) != 0) {
            report_saved_ok = 0;
        }
        g_report = NULL;
    }
    if (!report_saved_ok) {
        fprintf(stderr, "[WARN] Отчёт НЕ удалось сохранить в файл: %s\n", out_path);
    }

    if (!no_pause) {
        if (report_saved_ok) {
            printf("\nГотово! Отчёт сохранён в: %s\nНажмите Enter для выхода...", out_path);
        } else {
            printf("\nГотово, но отчёт НЕ удалось сохранить в: %s\nНажмите Enter для выхода...", out_path);
        }
        fflush(stdout);
        int ch = getchar();
        (void)ch;
    }
    return (explicit_out && !report_saved_ok) ? 2 : 0;
}
