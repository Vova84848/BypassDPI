#include "cmdline_parser.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>

static std::string toLowerAscii(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static std::string trimAscii(const std::string &s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) b++;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) e--;
    return s.substr(b, e - b);
}

static std::vector<std::string> splitChar(const std::string &s, char sep) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= s.size()) {
        size_t pos = s.find(sep, start);
        std::string part = (pos == std::string::npos) ? s.substr(start) : s.substr(start, pos - start);
        part = trimAscii(part);
        if (!part.empty()) out.push_back(part);
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    return out;
}

static bool parseIntStrict(const std::string &s, int *out) {
    if (s.empty()) return false;
    char *end = nullptr;
    long long v = std::strtoll(s.c_str(), &end, 10);
    if (!end || *end != '\0') return false;
    if (v < -2147483647LL || v > 2147483647LL) return false;
    *out = static_cast<int>(v);
    return true;
}

static std::vector<std::string> tokenize(const std::string &cmdline) {
    std::vector<std::string> out;
    std::string cur;
    bool inQuotes = false;
    char quoteChar = '\0';
    for (char ch : cmdline) {
        if (inQuotes) {
            if (ch == quoteChar) inQuotes = false;
            else cur.push_back(ch);
        } else if (ch == '"' || ch == '\'') {
            inQuotes = true;
            quoteChar = ch;
        } else if (std::isspace(static_cast<unsigned char>(ch))) {
            if (!cur.empty()) {
                out.push_back(cur);
                cur.clear();
            }
        } else {
            cur.push_back(ch);
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

bool CmdlineParser::isValidFakeHost(const std::string &h) {
    if (h.empty() || h.size() > 63) return false;
    if (h.front() == '.' || h.front() == '-' || h.back() == '.' || h.back() == '-') return false;
    for (char ch : h) {
        unsigned char u = static_cast<unsigned char>(ch);
        bool ok = (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') ||
                  (u >= '0' && u <= '9') || u == '.' || u == '-';
        if (!ok) return false;
    }
    return true;
}

int CmdlineParser::foolingModeFromFlags(fooling_flags_t flags) {
    const unsigned f = static_cast<unsigned>(flags);
    if (f == (FOOL_BADSEQ | FOOL_BADSUM)) return 1;
    if (f == FOOL_BADSEQ) return 2;
    if (f == FOOL_BADSUM) return 3;
    if (f == (FOOL_BADSUM | FOOL_DATANOACK)) return 4;
    if (f == FOOL_DATANOACK) return 5;
    if (f == FOOL_NONE) return 6;
    if (f == (FOOL_BADSEQ | FOOL_BADTS)) return 7;
    if (f == FOOL_BADTS) return 8;
    if (f == FOOL_MD5SIG) return 9;
    if (f == (FOOL_BADTS | FOOL_MD5SIG)) return 10;
    if (f == (FOOL_BADSEQ | FOOL_MD5SIG)) return 11;
    return 0;
}

fooling_flags_t CmdlineParser::flagsFromFoolingMode(int mode, fooling_flags_t fallback) {
    switch (mode) {
        case 1:  return static_cast<fooling_flags_t>(FOOL_BADSEQ | FOOL_BADSUM);
        case 2:  return FOOL_BADSEQ;
        case 3:  return FOOL_BADSUM;
        case 4:  return static_cast<fooling_flags_t>(FOOL_BADSUM | FOOL_DATANOACK);
        case 5:  return FOOL_DATANOACK;
        case 6:  return FOOL_NONE;
        case 7:  return static_cast<fooling_flags_t>(FOOL_BADSEQ | FOOL_BADTS);
        case 8:  return FOOL_BADTS;
        case 9:  return FOOL_MD5SIG;
        case 10: return static_cast<fooling_flags_t>(FOOL_BADTS | FOOL_MD5SIG);
        case 11: return static_cast<fooling_flags_t>(FOOL_BADSEQ | FOOL_MD5SIG);
        default: return fallback;
    }
}

const std::vector<PresetInfo>& CmdlineParser::presets() {
    static const std::vector<PresetInfo> list = {
        { "Split SNI",
          "--dpi-desync=split --dpi-desync-split-pos=midsld --quic=fragment" },
        { "Fake + Split",
          "--dpi-desync=fake,split --dpi-desync-split-pos=1 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=2 --quic=block" },
        { "Disorder SNI",
          "--dpi-desync=disorder --dpi-desync-split-pos=midsld --quic=fragment" },
        { "Fake + Disorder",
          "--dpi-desync=fake,disorder --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=2 --quic=block" },
        { "Multisplit (8x)",
          "--dpi-desync=multisplit --dpi-desync-fragments=8 --quic=fragment" },
        { "Fake + Multisplit",
          "--dpi-desync=fake,multisplit --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --quic=block" },
        { "Syndata",
          "--dpi-desync=syndata --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badsum --dpi-desync-repeats=2 --quic=block" },
        { "Fake + Disorder · BadSum",
          "--dpi-desync=fake,disorder --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=2 --quic=block" },
        { "Universal (Multidisorder)",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --quic=block" },
        { "Hard ISP (Syndata)",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --syndata --quic=block" },
        { "HostFakeSplit · ya.ru",
          "--dpi-desync=hostfakesplit --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badts --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=ya.ru --quic=block" },
        { "FakedDisorder · SeqOvl 180",
          "--dpi-desync=fakeddisorder --dpi-desync-split-pos=midsld --dpi-desync-split-seqovl=180 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badts --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=max.ru --quic=block" },
        { "Smart Circular (Auto)",
          "--dpi-desync=hostfakesplit --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badts --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=ya.ru --auto-circular --quic=block" },
        { "Fake TLS Auto · SeqOvl 600",
          "--dpi-desync=fake,multisplit --dpi-desync-fragments=16 --dpi-desync-split-seqovl=600 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=5 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=www.google.com --quic=block" },
        { "YouTube WS · WSSize 1:6",
          "--dpi-desync=hostfakesplit --wssize=1:6 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=md5sig,badts --dpi-desync-repeats=4 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=www.google.com --quic=block" },
        { "HostFakeSplit · ozon.ru",
          "--dpi-desync=hostfakesplit --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=md5sig,badts --dpi-desync-repeats=4 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=ozon.ru --quic=block" },
        { "QUIC/HTTP3 + Fake TLS",
          "--dpi-desync=fake,multisplit --dpi-desync-fragments=16 --dpi-desync-split-seqovl=600 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=6 --dpi-desync-fooling=badseq --dpi-desync-repeats=6 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=www.google.com --quic=fake" },
    };
    return list;
}

const std::vector<PresetInfo>& CmdlineParser::autoTestCandidates() {
    static const std::vector<PresetInfo> list = {
        /* 1. Топовые стратегии Flowseal v2.0 / zapret2 (проверяются ПЕРВЫМИ, NAT-safe без badsum) */
        { "HostFakeSplit · ozon.ru (MD5)",
          "--dpi-desync=hostfakesplit --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=md5sig,badts --dpi-desync-repeats=4 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=ozon.ru --quic=block" },
        { "FakedDisorder · SeqOvl 180 (MD5)",
          "--dpi-desync=fakeddisorder --dpi-desync-split-pos=midsld --dpi-desync-split-seqovl=180 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=md5sig --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=www.google.com --quic=block" },
        { "HostFakeSplit · google (BadSeq)",
          "--dpi-desync=hostfakesplit --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badts --dpi-desync-repeats=4 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=www.google.com --quic=block" },
        { "Fake TLS · SeqOvl 600 (ALT4)",
          "--dpi-desync=fake,multisplit --dpi-desync-fragments=16 --dpi-desync-split-seqovl=600 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=5 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=www.google.com --quic=block" },
        { "Fake TLS · Multidisorder (ALT3)",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=6 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=max.ru --quic=block" },
        { "YouTube WS · WSSize 1:6",
          "--dpi-desync=hostfakesplit --wssize=1:6 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=4 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=www.google.com --quic=block" },
        { "HostFakeSplit · ozon.ru (BadTS)",
          "--dpi-desync=hostfakesplit --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badts --dpi-desync-repeats=4 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=ozon.ru --quic=block" },
        { "FakedDisorder · SeqOvl 180",
          "--dpi-desync=fakeddisorder --dpi-desync-split-pos=midsld --dpi-desync-split-seqovl=180 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badts --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=max.ru --quic=block" },
        { "FakedDisorder · SeqOvl 480",
          "--dpi-desync=fakeddisorder --dpi-desync-split-pos=midsld --dpi-desync-split-seqovl=480 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=max.ru --quic=block" },
        { "FakedDisorder · Anti-16KB",
          "--dpi-desync=fakeddisorder --dpi-desync-split-pos=midsld --dpi-desync-split-seqovl=16 --wssize=1:6 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badts --dpi-desync-repeats=2 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --quic=block" },
        { "HostFakeSplit · ya.ru",
          "--dpi-desync=hostfakesplit --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badsum,badts --dpi-desync-repeats=2 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=ya.ru --quic=block" },
        { "HostFakeSplit · vk.com",
          "--dpi-desync=hostfakesplit --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=6 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=vk.com --quic=block" },
        { "FakedSplit · BadSeq/BadTS",
          "--dpi-desync=fakedsplit --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badts --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --quic=block" },
        { "FakedDisorder · TTL 6",
          "--dpi-desync=fakeddisorder --dpi-desync-split-pos=midsld --dpi-desync-split-seqovl=12 --dpi-desync-ttl=6 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --quic=block" },

        /* 2. Проверенные универсальные Multidisorder / Multisplit с динамическим TLS-фейком */
        { "Universal · Multidisorder",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=4 --dpi-desync-fake-tls-mod=rnd,dupsid --quic=block" },
        { "Hard ISP · Syndata",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badsum --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid --syndata --quic=block" },
        { "Multidisorder · WSSize 1:6",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --wssize=1:6 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=4 --dpi-desync-fake-tls-mod=rnd,dupsid --quic=block" },
        { "Multidisorder · BadSum",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid --quic=block" },
        { "Multidisorder · TTL 6",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=12 --dpi-desync-ttl=6 --dpi-desync-fooling=badseq --dpi-desync-repeats=4 --dpi-desync-fake-tls-mod=rnd,dupsid --quic=block" },
        { "Multidisorder · TTL 4",
          "--dpi-desync=fake,multidisorder --dpi-desync-fragments=12 --dpi-desync-ttl=4 --dpi-desync-fooling=badsum --dpi-desync-repeats=4 --dpi-desync-fake-tls-mod=rnd,dupsid --quic=block" },
        { "Multisplit · AutoTTL",
          "--dpi-desync=fake,multisplit --dpi-desync-fragments=16 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid --quic=block" },

        /* 3. Классические Disorder / Split / Syndata */
        { "Fake + Disorder · BadSum",
          "--dpi-desync=fake,disorder --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badsum,datanoack --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid --quic=block" },
        { "Fake + Disorder · BadTS",
          "--dpi-desync=fake,disorder --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq,badts --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid --quic=block" },
        { "Fake + Split · pos=1",
          "--dpi-desync=fake,split --dpi-desync-split-pos=1 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badseq --dpi-desync-repeats=3 --dpi-desync-fake-tls-mod=rnd,dupsid --quic=block" },
        { "Fake + Split · TTL 6",
          "--dpi-desync=fake,split --dpi-desync-split-pos=midsld --dpi-desync-ttl=6 --dpi-desync-fooling=badsum --dpi-desync-repeats=3 --quic=block" },
        { "Syndata · AutoTTL",
          "--dpi-desync=syndata --dpi-desync-split-pos=midsld --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=8 --dpi-desync-fooling=badsum --dpi-desync-repeats=3 --quic=block" },

        /* 4. Без фейков (идеально для мобильного интернета / строгих роутеров) */
        { "Multidisorder · No Fake",
          "--dpi-desync=multidisorder --dpi-desync-fragments=16 --quic=block" },
        { "Multisplit · No Fake",
          "--dpi-desync=multisplit --dpi-desync-fragments=16 --wssize=1:6 --quic=block" },

        /* 5. Native QUIC/HTTP3 (RFC 9000/9369 1200B Fake Initial — без сброса на TCP) */
        { "QUIC/HTTP3 + Fake TLS",
          "--dpi-desync=fake,multisplit --dpi-desync-fragments=16 --dpi-desync-split-seqovl=600 --dpi-desync-autottl=2:3-20 --dpi-desync-ttl=6 --dpi-desync-fooling=badseq --dpi-desync-repeats=6 --dpi-desync-fake-tls-mod=rnd,dupsid,rndsni --dpi-desync-fake-host=www.google.com --quic=fake" },
    };
    return list;
}

strategy_t CmdlineParser::presetStrategy(int index) {
    strategy_t parsed{};
    if (parse(presetCmdline(index), &parsed, nullptr)) {
        return parsed;
    }
    return strategy_preset_fake_multidisorder();
}

std::string CmdlineParser::presetCmdline(int index) {
    const auto &p = presets();
    if (index >= 0 && index < static_cast<int>(p.size())) {
        return p[static_cast<size_t>(index)].cmdline;
    }
    return p[8].cmdline;
}

bool CmdlineParser::parse(const std::string &cmdline, strategy_t *out, std::string *outError) {
    if (!out) return false;
    const std::string trimmed = trimAscii(cmdline);
    if (trimmed.empty()) {
        if (outError) *outError = "Empty strategy command line.";
        return false;
    }

    strategy_t s;
    std::memset(&s, 0, sizeof(s));
    s.method = DESYNC_NONE;
    s.fooling = FOOL_BADSEQ;
    s.fake_ttl = 8;
    s.split_pos = 0;
    s.repeats = 2;
    s.fragment_count = 16;
    s.quic_mode = QUIC_BLOCK;
    s.autottl_delta = 0;
    s.autottl_min = 3;
    s.autottl_max = 20;

    bool hasDesync = false;
    bool hasFake = false;
    bool hasSplit = false;
    bool hasDisorder = false;
    bool hasMulti = false;
    bool hasSyndata = false;
    bool hasHostFakeSplit = false;
    bool hasFakedSplit = false;
    bool hasFakedDisorder = false;

    const auto tokens = tokenize(trimmed);
    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string &tok = tokens[i];
        std::string key = tok;
        std::string val;

        size_t eq = tok.find('=');
        if (eq != std::string::npos && eq > 0) {
            key = tok.substr(0, eq);
            val = tok.substr(eq + 1);
        } else {
            const std::string kl = toLowerAscii(tok);
            bool takesVal = (kl == "-t" || kl == "--ttl" || kl == "-r" || kl == "--repeats" ||
                             kl == "-s" || kl == "--split" || kl == "-d" || kl == "--disorder" ||
                             kl == "--dpi-desync" ||
                             kl == "--dpi-desync-ttl" || kl == "--dpi-desync-autottl" ||
                             kl == "--dpi-desync-fooling" || kl == "--dpi-desync-split-pos" ||
                             kl == "--dpi-desync-repeats" || kl == "--dpi-desync-fragments" ||
                             kl == "--dpi-desync-split-seqovl" || kl == "--seqovl" ||
                             kl == "--dpi-desync-fake-tls-mod" || kl == "--tls-mod" ||
                             kl == "--dpi-desync-fake-host" || kl == "--dpi-desync-hostfakesplit-mod" ||
                             kl == "--wssize" || kl == "--udplen-increment" || kl == "--udplen" ||
                             kl == "--quic");
            if (takesVal && i + 1 < tokens.size() &&
                (tokens[i + 1].empty() || tokens[i + 1][0] != '-' ||
                 (kl == "--dpi-desync-autottl" && tokens[i + 1].size() >= 2 &&
                  std::isdigit(static_cast<unsigned char>(tokens[i + 1][1]))))) {
                val = tokens[++i];
            }
        }

        key = toLowerAscii(key);
        val = trimAscii(val);

        if (key == "--dpi-desync") {
            auto parts = splitChar(toLowerAscii(val), ',');
            if (parts.empty()) {
                if (outError) *outError = "Missing method in --dpi-desync.";
                return false;
            }
            hasDesync = true;
            for (const auto &p : parts) {
                if (p == "fake") hasFake = true;
                else if (p == "hostfakesplit") hasHostFakeSplit = true;
                else if (p == "fakedsplit") hasFakedSplit = true;
                else if (p == "fakeddisorder") hasFakedDisorder = true;
                else if (p == "split" || p == "split2") hasSplit = true;
                else if (p == "disorder" || p == "disorder2") hasDisorder = true;
                else if (p == "multisplit") { hasSplit = true; hasMulti = true; }
                else if (p == "multidisorder") { hasDisorder = true; hasMulti = true; }
                else if (p == "syndata") { hasSyndata = true; s.syndata_on_syn = 1; }
                else if (p == "none") s.method = DESYNC_NONE;
                else {
                    if (outError) *outError = "Unknown desync method: " + p;
                    return false;
                }
            }
        } else if (key == "--syndata") {
            s.syndata_on_syn = 1;
        } else if (key == "--wgobfs") {
            s.wgobfs = 1;
        } else if (key == "--auto-circular" || key == "--circular") {
            s.auto_circular = 1;
        } else if (key == "--all-domains" || key == "--all") {
            s.all_domains = 1;
        } else if (key == "-s" || key == "--split") {
            hasDesync = true;
            hasSplit = true;
            if (!val.empty()) {
                int pos = 0;
                if (!parseIntStrict(val, &pos) || pos < 0 || pos > 4096) {
                    if (outError) *outError = "Invalid split position: " + val;
                    return false;
                }
                s.split_pos = static_cast<uint32_t>(pos);
            }
        } else if (key == "-d" || key == "--disorder") {
            hasDesync = true;
            hasDisorder = true;
            if (!val.empty()) {
                int pos = 0;
                if (!parseIntStrict(val, &pos) || pos < 0 || pos > 4096) {
                    if (outError) *outError = "Invalid disorder position: " + val;
                    return false;
                }
                s.split_pos = static_cast<uint32_t>(pos);
            }
        } else if (key == "-f" || key == "--fake") {
            hasDesync = true;
            hasFake = true;
        } else if (key == "--dpi-desync-ttl" || key == "-t" || key == "--ttl") {
            int ttl = 0;
            if (!parseIntStrict(val, &ttl) || ttl < 1 || ttl > 255) {
                if (outError) *outError = "Invalid TTL (1..255): " + val;
                return false;
            }
            s.fake_ttl = static_cast<uint8_t>(ttl);
        } else if (key == "--dpi-desync-autottl") {
            std::string vl = toLowerAscii(val);
            if (vl == "0" || vl == "off" || vl == "none") {
                s.autottl_delta = 0;
            } else {
                std::string work = val;
                if (!work.empty() && work[0] == '-') work = work.substr(1);
                size_t sep = work.find_first_of(":,");
                std::string deltaStr = (sep == std::string::npos) ? work : work.substr(0, sep);
                int delta = 0;
                if (!parseIntStrict(deltaStr, &delta) || delta < 1 || delta > 30) {
                    if (outError) *outError = "Invalid autottl delta (1..30): " + val;
                    return false;
                }
                s.autottl_delta = static_cast<uint8_t>(delta);
                if (sep != std::string::npos) {
                    std::string rng = work.substr(sep + 1);
                    size_t dash = rng.find('-');
                    if (dash == std::string::npos) {
                        if (outError) *outError = "Invalid autottl range: " + val;
                        return false;
                    }
                    int minV = 0, maxV = 0;
                    if (!parseIntStrict(rng.substr(0, dash), &minV) ||
                        !parseIntStrict(rng.substr(dash + 1), &maxV) ||
                        minV < 1 || minV > 255 || maxV < minV || maxV > 255) {
                        if (outError) *outError = "Invalid autottl range (1..255): " + val;
                        return false;
                    }
                    s.autottl_min = static_cast<uint8_t>(minV);
                    s.autottl_max = static_cast<uint8_t>(maxV);
                }
            }
        } else if (key == "--dpi-desync-fooling") {
            auto parts = splitChar(toLowerAscii(val), ',');
            if (parts.empty()) {
                if (outError) *outError = "Empty --dpi-desync-fooling value.";
                return false;
            }
            unsigned flags = FOOL_NONE;
            for (const auto &f : parts) {
                if (f == "badseq") flags |= FOOL_BADSEQ;
                else if (f == "badsum") flags |= FOOL_BADSUM;
                else if (f == "datanoack") flags |= FOOL_DATANOACK;
                else if (f == "badts" || f == "ts") flags |= FOOL_BADTS;
                else if (f == "md5sig" || f == "tcp_md5" || f == "md5") flags |= FOOL_MD5SIG;
                else if (f == "none") flags = FOOL_NONE;
                else {
                    if (outError) *outError = "Unknown fooling: " + f;
                    return false;
                }
            }
            s.fooling = static_cast<fooling_flags_t>(flags);
        } else if (key == "--dpi-desync-split-seqovl" || key == "--seqovl") {
            int ovl = 0;
            if (!parseIntStrict(val, &ovl) || ovl < 0 || ovl > 652) {
                if (outError) *outError = "Invalid seqovl (0..652): " + val;
                return false;
            }
            s.seqovl = static_cast<uint16_t>(ovl);
        } else if (key == "--dpi-desync-fake-tls-mod" || key == "--tls-mod") {
            auto parts = splitChar(toLowerAscii(val), ',');
            if (parts.empty()) {
                if (outError) *outError = "Empty --dpi-desync-fake-tls-mod value.";
                return false;
            }
            uint8_t tm = 0;
            for (const auto &m : parts) {
                if (m == "rnd") tm |= TLS_MOD_RND;
                else if (m == "dupsid") tm |= TLS_MOD_DUPSID;
                else if (m == "rndsni" || m == "sni") tm |= TLS_MOD_RNDSNI;
                else if (m == "none") tm = 0;
                else if (m.rfind("sni=", 0) == 0) {
                    std::string host = trimAscii(m.substr(4));
                    if (!isValidFakeHost(host)) {
                        if (outError) *outError = "Invalid fake SNI: " + host;
                        return false;
                    }
                    tm |= TLS_MOD_RNDSNI;
                    std::snprintf(s.fake_host, sizeof(s.fake_host), "%s", host.c_str());
                } else {
                    if (outError) *outError = "Unknown tls-mod: " + m;
                    return false;
                }
            }
            s.tls_mod = tm;
        } else if (key == "--dpi-desync-fake-host" || key == "--dpi-desync-hostfakesplit-mod") {
            std::string hostVal;
            if (key == "--dpi-desync-hostfakesplit-mod") {
                for (const auto &sp : splitChar(val, ',')) {
                    if (toLowerAscii(sp).rfind("host=", 0) == 0) {
                        hostVal = trimAscii(sp.substr(5));
                        break;
                    }
                }
                if (hostVal.empty() && val.find('=') == std::string::npos) hostVal = val;
            } else {
                hostVal = val;
                if (toLowerAscii(hostVal).rfind("host=", 0) == 0) hostVal = trimAscii(hostVal.substr(5));
            }
            if (!hostVal.empty()) {
                if (!isValidFakeHost(hostVal)) {
                    if (outError) *outError = "Invalid fake-host: " + hostVal;
                    return false;
                }
                std::snprintf(s.fake_host, sizeof(s.fake_host), "%s", hostVal.c_str());
            }
        } else if (key == "--wssize") {
            std::string w = val;
            size_t colon = w.find(':');
            int scale = 0;
            if (colon != std::string::npos) {
                if (!parseIntStrict(w.substr(colon + 1), &scale) || scale < 0 || scale > 14) {
                    if (outError) *outError = "Invalid wssize scale (0..14): " + val;
                    return false;
                }
                w.resize(colon);
            }
            int ws = 0;
            if (!parseIntStrict(w, &ws) || ws < 0 || ws > 65535) {
                if (outError) *outError = "Invalid wssize: " + val;
                return false;
            }
            s.wssize = static_cast<uint16_t>(ws);
            s.wssize_scale = static_cast<uint8_t>(scale);
        } else if (key == "--udplen-increment" || key == "--udplen") {
            int inc = 0;
            if (!parseIntStrict(val, &inc) || inc < 0 || inc > 64) {
                if (outError) *outError = "Invalid udplen (0..64): " + val;
                return false;
            }
            s.udplen_inc = static_cast<uint8_t>(inc);
        } else if (key == "--dpi-desync-split-pos") {
            std::string vl = toLowerAscii(val);
            if (vl == "midsld" || vl == "sni") {
                s.split_pos = 0;
            } else {
                int pos = 0;
                if (!parseIntStrict(val, &pos) || pos < 0 || pos > 4096) {
                    if (outError) *outError = "Invalid split-pos (0..4096): " + val;
                    return false;
                }
                s.split_pos = static_cast<uint32_t>(pos);
            }
        } else if (key == "--dpi-desync-repeats" || key == "-r" || key == "--repeats") {
            int reps = 0;
            if (!parseIntStrict(val, &reps) || reps < 1 || reps > 20) {
                if (outError) *outError = "Invalid repeats (1..20): " + val;
                return false;
            }
            s.repeats = static_cast<uint8_t>(reps);
        } else if (key == "--dpi-desync-fragments" || key == "--dpi-desync-split-count") {
            int frags = 0;
            if (!parseIntStrict(val, &frags) || frags < 2 || frags > 64) {
                if (outError) *outError = "Invalid fragments (2..64): " + val;
                return false;
            }
            s.fragment_count = static_cast<uint8_t>(frags);
        } else if (key == "--quic") {
            std::string qv = toLowerAscii(val);
            if (qv == "fragment" || qv == "frag") s.quic_mode = QUIC_FRAGMENT;
            else if (qv == "block" || qv == "drop") s.quic_mode = QUIC_BLOCK;
            else if (qv == "pass" || qv == "off") s.quic_mode = QUIC_PASS;
            else if (qv == "fake" || qv == "desync" || qv == "http3") s.quic_mode = QUIC_FAKE;
            else {
                if (outError) *outError = "Invalid --quic: " + val;
                return false;
            }
        } else {
            if (outError) *outError = "Unknown option: " + tok;
            return false;
        }
    }

    if (!hasDesync) {
        if (outError) *outError = "Missing --dpi-desync (or -s / -d / -f).";
        return false;
    }

    if (hasHostFakeSplit) s.method = DESYNC_HOSTFAKESPLIT;
    else if (hasFakedDisorder) s.method = DESYNC_FAKEDDISORDER;
    else if (hasFakedSplit) s.method = DESYNC_FAKEDSPLIT;
    else if (hasFake && hasDisorder && hasMulti) s.method = DESYNC_FAKE_MULTIDISORDER;
    else if (hasFake && hasSplit && hasMulti) s.method = DESYNC_FAKE_MULTISPLIT;
    else if (hasFake && hasDisorder) s.method = DESYNC_FAKE_DISORDER;
    else if (hasFake && hasSplit) s.method = DESYNC_FAKE_SPLIT;
    else if (hasDisorder && hasMulti) s.method = DESYNC_MULTIDISORDER;
    else if (hasSplit && hasMulti) s.method = DESYNC_MULTISPLIT;
    else if (hasDisorder) s.method = DESYNC_DISORDER;
    else if (hasSplit) s.method = DESYNC_SPLIT;
    else if (hasSyndata) s.method = DESYNC_SYNDATA;
    else if (hasFake) s.method = DESYNC_FAKE;
    else s.method = DESYNC_NONE;

    *out = s;
    return true;
}

std::string CmdlineParser::format(const strategy_t &s) {
    std::vector<std::string> parts;

    std::string desync = "none";
    switch (s.method) {
        case DESYNC_SPLIT:              desync = "split"; break;
        case DESYNC_DISORDER:           desync = "disorder"; break;
        case DESYNC_MULTISPLIT:         desync = "multisplit"; break;
        case DESYNC_MULTIDISORDER:      desync = "multidisorder"; break;
        case DESYNC_FAKE:               desync = "fake"; break;
        case DESYNC_FAKE_SPLIT:         desync = "fake,split"; break;
        case DESYNC_FAKE_DISORDER:      desync = "fake,disorder"; break;
        case DESYNC_FAKE_MULTISPLIT:    desync = "fake,multisplit"; break;
        case DESYNC_FAKE_MULTIDISORDER: desync = "fake,multidisorder"; break;
        case DESYNC_HOSTFAKESPLIT:      desync = "hostfakesplit"; break;
        case DESYNC_FAKEDSPLIT:         desync = "fakedsplit"; break;
        case DESYNC_FAKEDDISORDER:      desync = "fakeddisorder"; break;
        case DESYNC_SYNDATA:            desync = "syndata"; break;
        default:                        desync = "none"; break;
    }
    parts.push_back("--dpi-desync=" + desync);

    if (s.method == DESYNC_SPLIT || s.method == DESYNC_DISORDER ||
        s.method == DESYNC_FAKE_SPLIT || s.method == DESYNC_FAKE_DISORDER ||
        s.method == DESYNC_SYNDATA || s.method == DESYNC_FAKEDSPLIT ||
        s.method == DESYNC_FAKEDDISORDER) {
        parts.push_back(s.split_pos == 0
                        ? "--dpi-desync-split-pos=midsld"
                        : "--dpi-desync-split-pos=" + std::to_string(s.split_pos));
    }
    if (s.seqovl > 0) parts.push_back("--dpi-desync-split-seqovl=" + std::to_string(s.seqovl));

    if (s.method == DESYNC_MULTISPLIT || s.method == DESYNC_MULTIDISORDER ||
        s.method == DESYNC_FAKE_MULTISPLIT || s.method == DESYNC_FAKE_MULTIDISORDER) {
        int frags = std::clamp(static_cast<int>(s.fragment_count), 2, 64);
        parts.push_back("--dpi-desync-fragments=" + std::to_string(frags));
    }

    const bool usesFake = (s.method == DESYNC_FAKE || s.method == DESYNC_FAKE_SPLIT ||
                           s.method == DESYNC_FAKE_DISORDER || s.method == DESYNC_FAKE_MULTISPLIT ||
                           s.method == DESYNC_FAKE_MULTIDISORDER || s.method == DESYNC_SYNDATA ||
                           s.method == DESYNC_HOSTFAKESPLIT || s.method == DESYNC_FAKEDSPLIT ||
                           s.method == DESYNC_FAKEDDISORDER || s.syndata_on_syn || s.auto_circular);
    const bool usesFakeTiming = usesFake || (s.quic_mode == QUIC_FAKE) || (s.wgobfs != 0);
    if (usesFakeTiming) {
        if (s.autottl_delta > 0) {
            int lo = (s.autottl_min > 0) ? static_cast<int>(s.autottl_min) : 3;
            int hi = (s.autottl_max >= lo) ? static_cast<int>(s.autottl_max) : 20;
            parts.push_back("--dpi-desync-autottl=" + std::to_string(s.autottl_delta) + ":" +
                            std::to_string(lo) + "-" + std::to_string(hi));
        }
        if (s.fake_ttl > 0) {
            parts.push_back("--dpi-desync-ttl=" + std::to_string(s.fake_ttl));
        }
    }
    if (usesFake) {
        std::vector<std::string> fools;
        if (s.fooling & FOOL_BADSEQ) fools.push_back("badseq");
        if (s.fooling & FOOL_BADSUM) fools.push_back("badsum");
        if (s.fooling & FOOL_DATANOACK) fools.push_back("datanoack");
        if (s.fooling & FOOL_BADTS) fools.push_back("badts");
        if (s.fooling & FOOL_MD5SIG) fools.push_back("md5sig");
        if (fools.empty()) fools.push_back("none");
        std::string fstr;
        for (size_t i = 0; i < fools.size(); ++i) {
            if (i) fstr += ",";
            fstr += fools[i];
        }
        parts.push_back("--dpi-desync-fooling=" + fstr);
    }
    if (usesFake || s.quic_mode == QUIC_FAKE) {
        int reps = std::clamp(static_cast<int>(s.repeats), 1, 20);
        parts.push_back("--dpi-desync-repeats=" + std::to_string(reps));
    }
    if (usesFake) {
        if (s.tls_mod != 0) {
            std::vector<std::string> tm;
            if (s.tls_mod & TLS_MOD_RND) tm.push_back("rnd");
            if (s.tls_mod & TLS_MOD_DUPSID) tm.push_back("dupsid");
            if (s.tls_mod & TLS_MOD_RNDSNI) tm.push_back("rndsni");
            std::string tstr;
            for (size_t i = 0; i < tm.size(); ++i) {
                if (i) tstr += ",";
                tstr += tm[i];
            }
            parts.push_back("--dpi-desync-fake-tls-mod=" + tstr);
        }
        if (s.fake_host[0] != '\0') {
            parts.push_back(std::string("--dpi-desync-fake-host=") + s.fake_host);
        }
    }

    if (s.wssize > 0) {
        if (s.wssize_scale > 0) {
            parts.push_back("--wssize=" + std::to_string(s.wssize) + ":" + std::to_string(s.wssize_scale));
        } else {
            parts.push_back("--wssize=" + std::to_string(s.wssize));
        }
    }
    if (s.udplen_inc > 0) parts.push_back("--udplen-increment=" + std::to_string(s.udplen_inc));
    if (s.wgobfs) parts.push_back("--wgobfs");
    if (s.auto_circular) parts.push_back("--auto-circular");
    if (s.syndata_on_syn && s.method != DESYNC_SYNDATA) parts.push_back("--syndata");
    if (s.all_domains) parts.push_back("--all-domains");

    std::string q = "fragment";
    if (s.quic_mode == QUIC_BLOCK) q = "block";
    else if (s.quic_mode == QUIC_PASS) q = "pass";
    else if (s.quic_mode == QUIC_FAKE) q = "fake";
    parts.push_back("--quic=" + q);

    std::string out;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i) out += " ";
        out += parts[i];
    }
    return out;
}
