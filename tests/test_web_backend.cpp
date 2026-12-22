#include "cmdline_parser.h"
#include "app_backend.h"
#include "service_win32.h"
#include "lua_engine.h"
#include "logger.h"
#include "../third_party/json/json.hpp"
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using json = nlohmann::json;

static int g_passed = 0;

#define WB_ASSERT(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

#define RUN_WB(fn) do { \
    std::printf("Running %s... ", #fn); \
    fn(); \
    g_passed++; \
    std::printf("OK\n"); \
} while (0)

static void test_web_cmdline_presets_and_fuzz() {
    const auto &presets = CmdlineParser::presets();
    WB_ASSERT(presets.size() == 17);
    {
        strategy_t qf{};
        std::string qerr;
        WB_ASSERT(CmdlineParser::parse("--dpi-desync=fake,multisplit --quic=fake", &qf, &qerr));
        WB_ASSERT(qf.quic_mode == QUIC_FAKE);
        WB_ASSERT(CmdlineParser::format(qf).find("--quic=fake") != std::string::npos);
        strategy_t p16 = CmdlineParser::presetStrategy(16);
        WB_ASSERT(p16.quic_mode == QUIC_FAKE && p16.method == DESYNC_FAKE_MULTISPLIT);

        /* Q-08: format() must preserve TTL/AutoTTL/Repeats for --quic=fake and --wgobfs with non-fake TCP methods */
        const char *udpFakeCmds[] = {
            "--dpi-desync=split --dpi-desync-ttl=6 --dpi-desync-autottl=2:3-20 --dpi-desync-repeats=8 --quic=fake",
            "--dpi-desync=none --dpi-desync-ttl=5 --dpi-desync-repeats=7 --quic=fake",
            "--dpi-desync=multisplit --dpi-desync-fragments=16 --dpi-desync-ttl=6 --dpi-desync-autottl=2:3-20 --wgobfs --quic=pass"
        };
        for (const char *cmd : udpFakeCmds) {
            strategy_t a{}, b{};
            WB_ASSERT(CmdlineParser::parse(cmd, &a, &qerr));
            std::string fmt = CmdlineParser::format(a);
            WB_ASSERT(CmdlineParser::parse(fmt, &b, &qerr));
            WB_ASSERT(a.fake_ttl == b.fake_ttl);
            WB_ASSERT(a.autottl_delta == b.autottl_delta);
            WB_ASSERT(a.quic_mode == b.quic_mode);
            WB_ASSERT(a.wgobfs == b.wgobfs);
            if (a.quic_mode == QUIC_FAKE) {
                WB_ASSERT(a.repeats == b.repeats);
            }
        }
    }
    for (int i = 0; i < static_cast<int>(presets.size()); ++i) {
        strategy_t p1{}, p2{};
        std::string err;
        WB_ASSERT(CmdlineParser::parse(presets[static_cast<size_t>(i)].cmdline, &p1, &err));
        strategy_t fromFn = CmdlineParser::presetStrategy(i);
        WB_ASSERT(p1.method == fromFn.method);
        WB_ASSERT(p1.fooling == fromFn.fooling);
        WB_ASSERT(p1.seqovl == fromFn.seqovl);
        WB_ASSERT(p1.auto_circular == fromFn.auto_circular);
        WB_ASSERT(std::strcmp(p1.fake_host, fromFn.fake_host) == 0);
        WB_ASSERT(CmdlineParser::parse(CmdlineParser::format(p1), &p2, &err));
        WB_ASSERT(p1.method == p2.method && p1.tls_mod == p2.tls_mod && p1.wssize == p2.wssize);
    }

    /* Adversarial fuzzing */
    strategy_t bad{};
    std::string err;
    WB_ASSERT(!CmdlineParser::parse("", &bad, &err));
    WB_ASSERT(!CmdlineParser::parse("--dpi-desync=split --dpi-desync-fake-host=\"ya.ru --all-domains\"", &bad, &err));
    WB_ASSERT(!CmdlineParser::parse("--dpi-desync=fake --fake garbage123", &bad, &err));
    WB_ASSERT(!CmdlineParser::parse("--dpi-desync=fake --dpi-desync-ttl=0", &bad, &err));
    WB_ASSERT(!CmdlineParser::parse("--dpi-desync=fake --tls-mod=unknown_mod", &bad, &err));
    WB_ASSERT(!CmdlineParser::parse("--dpi-desync=split --wssize=1:99", &bad, &err));

    strategy_t ok{};
    WB_ASSERT(CmdlineParser::parse("--dpi-desync=hostfakesplit --dpi-desync-hostfakesplit-mod=altorder=1,host=ozon.ru --dpi-desync-autottl -2", &ok, &err));
    WB_ASSERT(std::strcmp(ok.fake_host, "ozon.ru") == 0 && ok.autottl_delta == 2);

    /* BDPI-013: --wssize=W:S must preserve wssize_scale on parse & format round-trip */
    {
        strategy_t ws1{}, ws2{};
        WB_ASSERT(CmdlineParser::parse("--dpi-desync=split --wssize=1:6", &ws1, &err));
        WB_ASSERT(ws1.wssize == 1 && ws1.wssize_scale == 6);
        std::string formatted = CmdlineParser::format(ws1);
        WB_ASSERT(formatted.find("--wssize=1:6") != std::string::npos);
        WB_ASSERT(CmdlineParser::parse(formatted, &ws2, &err));
        WB_ASSERT(ws2.wssize == 1 && ws2.wssize_scale == 6);
    }

    /* BDPI-050: open_url external allowlist rejects arbitrary/spoofed URLs */
    {
        WB_ASSERT(AppBackend::isAllowedExternalUrl("https://github.com/Vova84848/BypassDPI"));
        WB_ASSERT(AppBackend::isAllowedExternalUrl("https://developer.microsoft.com/microsoft-edge/webview2/"));
        WB_ASSERT(!AppBackend::isAllowedExternalUrl("http://github.com/Vova84848/BypassDPI"));
        WB_ASSERT(!AppBackend::isAllowedExternalUrl("https://github.com.evil.com/phish"));
        WB_ASSERT(!AppBackend::isAllowedExternalUrl("https://github.com@evil.com/phish"));
        WB_ASSERT(!AppBackend::isAllowedExternalUrl("https://evil.com/payload.exe"));
        WB_ASSERT(!AppBackend::isAllowedExternalUrl("https://github.com/a b"));
        WB_ASSERT(!AppBackend::isAllowedExternalUrl("file:///C:/Windows/win.ini"));
    }

    /* FOOL_MD5SIG CLI parse/format & UI fooling_mode round-trip */
    {
        strategy_t m1{}, m2{};
        WB_ASSERT(CmdlineParser::parse("--dpi-desync=hostfakesplit --dpi-desync-fooling=md5sig,badts --dpi-desync-fake-host=ozon.ru", &m1, &err));
        WB_ASSERT(m1.fooling == (FOOL_MD5SIG | FOOL_BADTS));
        WB_ASSERT(CmdlineParser::foolingModeFromFlags(FOOL_MD5SIG) == 9);
        WB_ASSERT(CmdlineParser::foolingModeFromFlags(static_cast<fooling_flags_t>(FOOL_MD5SIG | FOOL_BADTS)) == 10);
        WB_ASSERT(CmdlineParser::foolingModeFromFlags(static_cast<fooling_flags_t>(FOOL_MD5SIG | FOOL_BADSEQ)) == 11);
        WB_ASSERT(CmdlineParser::flagsFromFoolingMode(10, FOOL_NONE) == static_cast<fooling_flags_t>(FOOL_MD5SIG | FOOL_BADTS));
        std::string f = CmdlineParser::format(m1);
        WB_ASSERT(f.find("md5sig") != std::string::npos);
        WB_ASSERT(CmdlineParser::parse(f, &m2, &err));
        WB_ASSERT(m2.fooling == (FOOL_MD5SIG | FOOL_BADTS));
    }

    /* All 29 modernized AutoTest candidates (incl. native QUIC/HTTP3) must parse cleanly and round-trip */
    const auto &cands = CmdlineParser::autoTestCandidates();
    WB_ASSERT(cands.size() == 29);
    int quicFakeCands = 0;
    for (const auto &c : cands) {
        strategy_t cs1{}, cs2{};
        WB_ASSERT(CmdlineParser::parse(c.cmdline, &cs1, &err));
        WB_ASSERT(CmdlineParser::parse(CmdlineParser::format(cs1), &cs2, &err));
        WB_ASSERT(cs1.method == cs2.method && cs1.wssize == cs2.wssize && cs1.seqovl == cs2.seqovl);
        if (cs1.quic_mode == QUIC_FAKE) quicFakeCands++;
    }
    WB_ASSERT(quicFakeCands >= 1);

    /* Probe error classification, bounded DNS timeout (Codex-13), & Lua suspend sanity */
    host_probe_result_t pr{};
    ULONGLONG dnsT0 = GetTickCount64();
    WB_ASSERT(engine_test_host_https_ex("nonexistent.invalid.bypassdpi.test", 1500, &pr) == 0);
    ULONGLONG dnsElapsed = GetTickCount64() - dnsT0;
    WB_ASSERT(pr.ok == 0 && (pr.status == PROBE_ERR_DNS || pr.status == PROBE_ERR_TIMEOUT));
    WB_ASSERT(dnsElapsed < 3000u);
    engine_lua_set_suspended(1);
    engine_lua_set_suspended(0);

    /* BDPI-041: System32 tool path hardening (reject traversal/relative paths) */
    {
        wchar_t sysDir[MAX_PATH] = {0};
        UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
        WB_ASSERT(n > 0 && n < MAX_PATH);
        std::wstring expectedPrefix(sysDir, n);
        if (expectedPrefix.back() != L'\\') expectedPrefix.push_back(L'\\');

        WB_ASSERT(AppBackend::system32ToolPath(L"schtasks.exe") == expectedPrefix + L"schtasks.exe");
        WB_ASSERT(AppBackend::system32ToolPath(L"netsh.exe") == expectedPrefix + L"netsh.exe");
        WB_ASSERT(AppBackend::system32ToolPath(L"..\\evil.exe").empty());
        WB_ASSERT(AppBackend::system32ToolPath(L"sub\\netsh.exe").empty());
        WB_ASSERT(AppBackend::system32ToolPath(L"C:\\evil.exe").empty());
        WB_ASSERT(AppBackend::system32ToolPath(L"").empty());
        WB_ASSERT(AppBackend::system32ToolPath(nullptr).empty());
    }
}

static void test_web_backend_chaos_json_and_flood() {
    std::atomic<int> emitted{0};
    {
        AppBackend backend([&](std::string msg) {
            emitted.fetch_add(1);
            /* Every emitted message MUST be valid UTF-8 JSON */
            json parsed = json::parse(msg);
            WB_ASSERT(parsed.contains("type"));
        });

        /* 1. Full init + rapid preset/toggle/lang/mode mashing */
        backend.handleMessage(R"({"cmd":"ready"})");
        WB_ASSERT(emitted.load() > 0);

        for (int i = 0; i < 16; ++i) {
            backend.handleMessage(json({{"cmd","set_preset"},{"index",i}}).dump());
            backend.handleMessage(json({{"cmd","set_lang"},{"lang",(i&1)?"en":"ru"}}).dump());
            backend.handleMessage(json({{"cmd","set_pro_mode"},{"pro",(i&1)!=0}}).dump());
        }

        /* Theme profile validation & persistence */
        for (const char *th : { "light", "purple", "anime", "cyber", "ocean", "obsidian" }) {
            backend.handleMessage(json({{"cmd","set_theme"},{"theme",th}}).dump());
            WB_ASSERT(backend.theme() == th);
        }
        backend.handleMessage(R"({"cmd":"set_theme","theme":"invalid_xss"})");
        WB_ASSERT(backend.theme() == "obsidian");

        /* 2. Malformed JSON & hostile Lua attacks through IPC bridge */
        backend.handleMessage("{broken json!!!");
        backend.handleMessage(R"JSON({"cmd":"lua_apply","code":"local s=string.rep('A',80*1024*1024)","name":"oom.lua"})JSON");
        WB_ASSERT(engine_lua_is_active() == 0);
        backend.handleMessage(R"JSON({"cmd":"lua_apply","code":"while true do end","name":"inf.lua"})JSON");
        WB_ASSERT(engine_lua_is_active() == 0);
        backend.handleMessage(R"JSON({"cmd":"lua_apply","code":"function on_tls_client_hello(c) return dpi.pass() end","name":"inline.lua"})JSON");
        WB_ASSERT(engine_lua_is_active() == 1);
        backend.handleMessage(R"JSON({"cmd":"lua_apply","code":"   ","name":"inline.lua"})JSON");
        WB_ASSERT(engine_lua_is_active() == 0);

        /* 3. 4-thread 4,000-line log flood + concurrent pollTick */
        logger_set_stdout_enabled(0);
        std::vector<std::thread> ths;
        for (int t = 0; t < 4; ++t) {
            ths.emplace_back([t]() {
                for (int i = 0; i < 1000; ++i) LOG_I("WebBackend flood t=%d i=%d", t, i);
            });
        }
        for (int i = 0; i < 5; ++i) { backend.pollTick(); Sleep(15); }
        for (auto &t : ths) t.join();
        backend.flushLogs();
        logger_set_stdout_enabled(1);

        /* 4. Rapid AutoTest start + immediate cancel */
        backend.handleMessage(R"({"cmd":"autotest_start","hosts":"example.com","suite":0,"quick":false})");
        backend.handleMessage(R"({"cmd":"autotest_stop"})");
        Sleep(100);
    }
    /* Clean destructor with zero crashes/hangs */
    WB_ASSERT(engine_is_running() == 0);
    WB_ASSERT(engine_lua_is_active() == 0);
}

static void test_web_backend_p1_security_and_persistence() {
    /* 1. BDPI-007: lua_read MUST block arbitrary file read outside scripts/ */
    {
        std::string lastLuaCode = "SENTINEL";
        AppBackend backend([&](std::string msg) {
            json p = json::parse(msg);
            if (p.value("type", "") == "lua_loaded") {
                lastLuaCode = p.value("code", "");
            }
        });
        backend.handleMessage(R"({"cmd":"lua_read","path":"C:\\Windows\\win.ini"})");
        WB_ASSERT(lastLuaCode.empty());

        lastLuaCode = "SENTINEL";
        backend.handleMessage(R"({"cmd":"lua_read","path":"..\\..\\CMakeLists.txt"})");
        WB_ASSERT(lastLuaCode.empty());

        WB_ASSERT(AppBackend::resolveScriptPathW("..\\evil.lua").empty());
        WB_ASSERT(AppBackend::resolveScriptPathW("C:\\Windows\\System32\\cmd.exe").empty());
    }

    /* 2. BDPI-008: save_settings custom values MUST survive full AppBackend restart */
    {
        {
            AppBackend b1([](std::string) {});
            b1.handleMessage(R"({"cmd":"set_preset","index":1})");
            b1.handleMessage(R"({"cmd":"save_settings","fake_ttl":11,"split_pos":3,"repeats":5,"seqovl":24,"wssize":2})");
        }
        json initMsg;
        {
            AppBackend b2([&](std::string msg) {
                json p = json::parse(msg);
                if (p.value("type", "") == "init") initMsg = p;
            });
            b2.handleMessage(R"({"cmd":"ready"})");
        }
        WB_ASSERT(initMsg.contains("cfg"));
        WB_ASSERT(initMsg["cfg"]["fake_ttl"].get<int>() == 11);
        WB_ASSERT(initMsg["cfg"]["split_pos"].get<int>() == 3);
        WB_ASSERT(initMsg["cfg"]["repeats"].get<int>() == 5);
        WB_ASSERT(initMsg["cfg"]["seqovl"].get<int>() == 24);
        WB_ASSERT(initMsg["cfg"]["wssize"].get<int>() == 2);
    }

    /* 3. BDPI-058: cached extra list counts keep UI-thread set_preset fast even with large extra_domains.txt */
    {
        std::wstring extraPath = AppBackend::listsDirW() + L"\\extra_domains.txt";
        {
            HANDLE h = CreateFileW(extraPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            WB_ASSERT(h != INVALID_HANDLE_VALUE);
            std::string chunk;
            chunk.reserve(100000 * 18);
            for (int i = 0; i < 100000; ++i) {
                chunk += "dom" + std::to_string(i) + ".example.org\n";
            }
            DWORD written = 0;
            WriteFile(h, chunk.data(), static_cast<DWORD>(chunk.size()), &written, nullptr);
            CloseHandle(h);
        }
        int reportedExt = -1;
        AppBackend b3([&](std::string msg) {
            json p = json::parse(msg);
            if (p.value("type", "") == "init" && p.contains("lists_summary")) {
                reportedExt = p["lists_summary"]["ext_domains"].get<int>();
            }
        });
        ULONGLONG t0 = GetTickCount64();
        for (int i = 0; i < 5; ++i) {
            b3.handleMessage(json({{"cmd","set_preset"},{"index",i}}).dump());
        }
        ULONGLONG elapsed = GetTickCount64() - t0;
        WB_ASSERT(reportedExt == 100000);
        WB_ASSERT(elapsed < 1000);
        DeleteFileW(extraPath.c_str());
    }
}

static void test_web_backend_p3_config_and_sanitization() {
    /* 1. BDPI-051: sanitizeScriptFilename rejects Windows DOS device names, ADS, traversal, and illegal chars */
    {
        WB_ASSERT(AppBackend::sanitizeScriptFilename("my_script-1.lua") == "my_script-1.lua");
        WB_ASSERT(AppBackend::sanitizeScriptFilename("custom") == "custom.lua");
        WB_ASSERT(AppBackend::sanitizeScriptFilename("CON.lua").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("con").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("NUL.lua").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("PRN.lua").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("AUX.lua").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("COM1.lua").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("LPT9.lua").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("a:b.lua").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("../escape.lua").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("..").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename(".hidden.lua").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("bad space.lua").empty());
        WB_ASSERT(AppBackend::sanitizeScriptFilename("dir/file.lua").empty());

        /* Telegram shell command parser & URI validation */
        WB_ASSERT(AppBackend::extractExePathFromShellCommand(L"\"C:\\Users\\player\\Desktop\\aygram\\AyuGram.exe\"  -- \"%1\"") ==
                  L"C:\\Users\\player\\Desktop\\aygram\\AyuGram.exe");
        WB_ASSERT(AppBackend::extractExePathFromShellCommand(L"C:\\Apps\\Telegram.exe -- %1") ==
                  L"C:\\Apps\\Telegram.exe");
        WB_ASSERT(AppBackend::extractExePathFromShellCommand(L"\"C:\\not_an_exe.txt\" \"%1\"").empty());
        WB_ASSERT(AppBackend::extractExePathFromShellCommand(L"").empty());
        WB_ASSERT(!AppBackend::openTelegramUri(nullptr, L"https://evil.com/"));
        WB_ASSERT(!AppBackend::openTelegramUri(nullptr, L"tg://socks?server=127.0.0.1\" --evil"));

        /* System DoH provider allowlist, IPv4 validator, and physical adapter filter */
        for (const char *pid : { "cloudflare", "google", "quad9", "adguard", "dnssb", "geohide", "comss", "malw", "xbox" }) {
            const DohProviderSpec *spec = AppBackend::findDohProvider(pid);
            WB_ASSERT(spec != nullptr);
            WB_ASSERT(AppBackend::isValidIpv4Literal(spec->primary_ip));
            WB_ASSERT(AppBackend::isValidIpv4Literal(spec->secondary_ip));
        }
        WB_ASSERT(AppBackend::findDohProvider("") == nullptr);
        WB_ASSERT(AppBackend::findDohProvider("cloudflare && calc") == nullptr);
        WB_ASSERT(AppBackend::findDohProvider("evil") == nullptr);

        WB_ASSERT(AppBackend::isValidIpv4Literal("1.1.1.1"));
        WB_ASSERT(AppBackend::isValidIpv4Literal("8.8.8.8"));
        WB_ASSERT(AppBackend::isValidIpv4Literal("94.140.14.14"));
        WB_ASSERT(AppBackend::isValidIpv4Literal("91.107.124.176"));
        WB_ASSERT(!AppBackend::isValidIpv4Literal("0.0.0.0"));
        WB_ASSERT(!AppBackend::isValidIpv4Literal("127.0.0.1"));
        WB_ASSERT(!AppBackend::isValidIpv4Literal("169.254.1.1"));
        WB_ASSERT(!AppBackend::isValidIpv4Literal("224.0.0.1"));
        WB_ASSERT(!AppBackend::isValidIpv4Literal("1.1.1.1 & calc"));
        WB_ASSERT(!AppBackend::isValidIpv4Literal("999.1.1.1"));
        WB_ASSERT(!AppBackend::isValidIpv4Literal(""));

        WB_ASSERT(AppBackend::isPhysicalInternetAdapter(71 /* IF_TYPE_IEEE80211 */, L"Intel(R) Wi-Fi 6 AX201 160MHz", L"Беспроводная сеть"));
        WB_ASSERT(AppBackend::isPhysicalInternetAdapter(6 /* IF_TYPE_ETHERNET_CSMACD */, L"Realtek PCIe GbE Family Controller", L"Ethernet"));
        WB_ASSERT(!AppBackend::isPhysicalInternetAdapter(6, L"Xray Tunnel", L"wwan99"));
        WB_ASSERT(!AppBackend::isPhysicalInternetAdapter(6, L"Wintun Userspace Tunnel", L"WireGuard"));
        WB_ASSERT(!AppBackend::isPhysicalInternetAdapter(6, L"Hyper-V Virtual Ethernet Adapter", L"vEthernet (WSL)"));
        WB_ASSERT(!AppBackend::isPhysicalInternetAdapter(24 /* LOOPBACK */, L"Software Loopback", L"Loopback"));

        /* Auto-Update SemVer, SHA-256 extractor, and strict download URL allowlist */
        WB_ASSERT(AppBackend::compareSemVer("v3.2", "3.1.0") > 0);
        WB_ASSERT(AppBackend::compareSemVer("3.2.0", "v3.2") == 0);
        WB_ASSERT(AppBackend::compareSemVer("v3.1", "3.2.0") < 0);
        WB_ASSERT(AppBackend::compareSemVer("v3.10.0", "v3.2.0") > 0);

        const std::string sampleHex = "d15efcdd54134a2d711980afb113db719985b36257754690b703f72fa9f56a6a";
        WB_ASSERT(AppBackend::extractExpectedSha256("sha256:" + sampleHex, "", "BypassDPI-v3.2-win64.zip") == sampleHex);
        WB_ASSERT(AppBackend::extractExpectedSha256("", "SHA-256:\n- BypassDPI-v3.2-win64.zip: `" + sampleHex + "`", "BypassDPI-v3.2-win64.zip") == sampleHex);
        WB_ASSERT(AppBackend::extractExpectedSha256("", "no hash here", "BypassDPI-v3.2-win64.zip").empty());

        WB_ASSERT(AppBackend::isAllowedReleaseDownloadUrl("https://github.com/Vova84848/BypassDPI/releases/download/v3.2/BypassDPI-v3.2-win64.zip"));
        WB_ASSERT(!AppBackend::isAllowedReleaseDownloadUrl("https://evil.com/BypassDPI-v3.2-win64.zip"));
        WB_ASSERT(!AppBackend::isAllowedReleaseDownloadUrl("https://github.com/Vova84848/BypassDPI/releases/download/v3.2/a b.zip"));

        /* Smart Auto-Test 4.0 Combo Lua generator -> compile & execute inside real Lua 5.4.7 sandbox */
        {
            strategy_t baseStrat = CmdlineParser::presetStrategy(0);
            ComboRule r1{};
            r1.host = "www.youtube.com";
            r1.domains = AppBackend::expandServiceDomains(r1.host);
            r1.cand_row = 0;
            r1.cand_name = "HostFakeSplit";
            r1.cand_cmdline = "--dpi-desync=hostfakesplit --dpi-desync-hostfakesplit-mod=host=ya.ru --dpi-desync-fooling=badsum --dpi-desync-ttl=5";
            r1.latency_ms = 180;

            ComboRule r2{};
            r2.host = "discord.com";
            r2.domains = AppBackend::expandServiceDomains(r2.host);
            r2.cand_row = 1;
            r2.cand_name = "Fake+Multidisorder";
            r2.cand_cmdline = "--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1 --dpi-desync-repeats=3 --wssize=1:6 --dpi-desync-fooling=badseq";
            r2.latency_ms = 150;

            std::string luaCode = AppBackend::generateComboLuaScript("Base", baseStrat, { r1, r2 });
            char errBuf[256] = {0};
            WB_ASSERT(engine_lua_load_string(luaCode.c_str(), "auto_combo.lua", errBuf, sizeof(errBuf)) == 1);
            strategy_t out1{}, out2{}, out3{};
            WB_ASSERT(lua_engine_on_tls("r1---sn.googlevideo.com", "1.1.1.1", 50000, 443, 400, 0, &baseStrat, &out1) == LUA_ACT_STRATEGY);
            WB_ASSERT(out1.method == DESYNC_HOSTFAKESPLIT && std::strcmp(out1.fake_host, "ya.ru") == 0);
            WB_ASSERT(lua_engine_on_tls("gateway.discord.gg", "1.1.1.1", 50001, 443, 400, 0, &baseStrat, &out2) == LUA_ACT_STRATEGY);
            WB_ASSERT(out2.method == DESYNC_FAKE_MULTIDISORDER && out2.wssize == 1 && out2.wssize_scale == 6);
            WB_ASSERT(lua_engine_on_tls("example.org", "1.1.1.1", 50002, 443, 400, 0, &baseStrat, &out3) == LUA_ACT_FALLTHROUGH);
            engine_lua_unload();
        }

        /* Bundled scripts/*.lua syntax & runtime sanity in Lua 5.4.7 sandbox */
        {
            strategy_t baseStrat = CmdlineParser::presetStrategy(0);
            strategy_t out{};
            char errBuf[256] = {0};
            uint8_t reps = 0, ttl = 0, pad = 0;

            WB_ASSERT(lua_engine_load_file("scripts\\zapret2_smart.lua", errBuf, sizeof(errBuf)) == 1);
            WB_ASSERT(lua_engine_on_tls("rr1---sn.googlevideo.com", "1.1.1.1", 50000, 443, 400, 0, &baseStrat, &out) == LUA_ACT_STRATEGY);
            WB_ASSERT(out.method == DESYNC_HOSTFAKESPLIT && out.wssize == 1 && out.wssize_scale == 6 &&
                      out.fooling == static_cast<fooling_flags_t>(FOOL_MD5SIG | FOOL_BADTS));
            WB_ASSERT(lua_engine_on_tls("www.youtube.com", "1.1.1.1", 50001, 443, 400, 0, &baseStrat, &out) == LUA_ACT_STRATEGY);
            WB_ASSERT(out.method == DESYNC_FAKE_MULTISPLIT && out.seqovl == 600);
            WB_ASSERT(lua_engine_on_tls("cloudflare-dns.com", "1.1.1.1", 50002, 443, 400, 0, &baseStrat, &out) == LUA_ACT_STRATEGY);
            WB_ASSERT(out.method == DESYNC_FAKE_MULTIDISORDER);
            WB_ASSERT(lua_engine_on_udp("162.159.135.234", 55000, 19300, 74, 0, 0, 0, &reps, &ttl, &pad) == LUA_ACT_UDP_FAKE);
            WB_ASSERT(reps == 6 && pad == 0); /* Q-10: pad=0 prevents breaking Discord Voice/STUN/SRTP */

            WB_ASSERT(lua_engine_load_file("scripts\\anti_16kb_throttle.lua", errBuf, sizeof(errBuf)) == 1);
            WB_ASSERT(lua_engine_on_tls("chatgpt.com", "1.1.1.1", 50003, 443, 400, 0, &baseStrat, &out) == LUA_ACT_STRATEGY);
            WB_ASSERT(out.method == DESYNC_FAKEDDISORDER && out.seqovl == 180 && out.wssize == 1 && out.wssize_scale == 6);

            WB_ASSERT(lua_engine_load_file("scripts\\hostfakesplit_ru.lua", errBuf, sizeof(errBuf)) == 1);
            WB_ASSERT(lua_engine_on_tls("discord.com", "1.1.1.1", 50004, 443, 400, 0, &baseStrat, &out) == LUA_ACT_STRATEGY);
            WB_ASSERT(out.method == DESYNC_HOSTFAKESPLIT && out.fake_host[0] != '\0');

            WB_ASSERT(lua_engine_load_file("scripts\\udp_gaming_wg.lua", errBuf, sizeof(errBuf)) == 1);
            WB_ASSERT(lua_engine_on_udp("162.159.135.234", 55000, 19310, 74, 0, 0, 0, &reps, &ttl, &pad) == LUA_ACT_UDP_FAKE);
            WB_ASSERT(reps == 6 && pad == 0); /* Q-10: pad=0 prevents breaking Discord Voice/STUN/SRTP */
            WB_ASSERT(lua_engine_on_udp("1.1.1.1", 55000, 443, 1200, 0, 1, 0, &reps, &ttl, &pad) == LUA_ACT_DROP);
            engine_lua_unload();
        }
    }

    /* 2. BDPI-051: per-field type-safe loadConfig preserves valid fields when one field has wrong JSON type */
    {
        std::wstring cfgPath = AppBackend::appDataDirW() + L"\\config.json";
        const std::string mixedJson = R"JSON({
            "lang": "en",
            "theme": "ocean",
            "active_preset": 17,
            "custom_cmdline": "--dpi-desync=fake --dpi-desync-ttl=14",
            "autotest_suite": 2,
            "tg_port": "corrupted_string_type",
            "pro_mode": 9999,
            "hostlist": "custom.example.org",
            "tg_lan_pass": "keep_this_secret",
            "autotest_hosts": "www.youtube.com, googlevideo.com, ytimg.com, rbxcdn.com, discord.com",
            "doh_active_id": "invalid_provider",
            "doh_last_id": "comss",
            "doh_backup": [{"if_index": 17, "guid": "{TEST}", "name": "Wi-Fi", "was_static": false, "prev_servers": ""}]
        })JSON";
        HANDLE h = CreateFileW(cfgPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        WB_ASSERT(h != INVALID_HANDLE_VALUE);
        DWORD written = 0;
        WriteFile(h, mixedJson.data(), static_cast<DWORD>(mixedJson.size()), &written, nullptr);
        CloseHandle(h);

        json initMsg, dohMsg;
        {
            AppBackend backend([&](std::string msg) {
                json p = json::parse(msg);
                if (p.value("type", "") == "init") initMsg = p;
                if (p.value("type", "") == "doh_state") dohMsg = p;
            });
            backend.handleMessage(R"({"cmd":"ready"})");
            /* BDPI-057: pollTick must safely reap finished background tasks without blocking */
            backend.pollTick();
        }
        WB_ASSERT(initMsg.contains("cfg"));
        WB_ASSERT(initMsg.contains("doh"));
        WB_ASSERT(initMsg["doh"]["active_id"].get<std::string>().empty()); /* invalid_provider rejected */
        WB_ASSERT(initMsg["doh"]["last_id"].get<std::string>() == "comss");
        WB_ASSERT(initMsg["doh"]["has_backup"].get<bool>() == true);
        WB_ASSERT(dohMsg.value("type", "") == "doh_state");
        WB_ASSERT(dohMsg["last_id"].get<std::string>() == "comss");

        /* Windows Service config sync into isolated BYPASSDPI_SERVICE_DIR */
        {
            wchar_t tmpDir[MAX_PATH] = {0};
            GetTempPathW(MAX_PATH, tmpDir);
            std::wstring svcIso = std::wstring(tmpDir) + L"BypassDPI_SvcTest_" + std::to_wstring(GetCurrentProcessId());
            SetEnvironmentVariableW(L"BYPASSDPI_SERVICE_DIR", svcIso.c_str());
            WB_ASSERT(BypassService::syncConfigFromUserDir(AppBackend::appDataDirW()));
            WB_ASSERT(GetFileAttributesW((svcIso + L"\\config.json").c_str()) != INVALID_FILE_ATTRIBUTES);
            DeleteFileW((svcIso + L"\\config.json").c_str());
            RemoveDirectoryW((svcIso + L"\\lists").c_str());
            RemoveDirectoryW(svcIso.c_str());
            SetEnvironmentVariableW(L"BYPASSDPI_SERVICE_DIR", nullptr);
        }

        /* Local Authenticated Named Pipe Control Server (for bypassdpi-mcp) */
        {
            std::wstring testPipe = L"\\\\.\\pipe\\BypassDPI_TestCtl_" + std::to_wstring(GetCurrentProcessId());
            SetEnvironmentVariableW(L"BYPASSDPI_CONTROL_PIPE", testPipe.c_str());
            {
                AppBackend ctlBackend([](std::string) {});
                Sleep(60); /* let pipe server bind */
                std::wstring tokPath = AppBackend::controlTokenPathW();
                HANDLE tf = CreateFileW(tokPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
                WB_ASSERT(tf != INVALID_HANDLE_VALUE);
                char tokBuf[128] = {0};
                DWORD tokRead = 0;
                WB_ASSERT(ReadFile(tf, tokBuf, sizeof(tokBuf) - 1, &tokRead, nullptr) && tokRead == 64);
                CloseHandle(tf);
                std::string token(tokBuf, tokRead);

                auto pipeRpc = [&](const std::string &req) -> json {
                    HANDLE h = INVALID_HANDLE_VALUE;
                    for (int attempt = 0; attempt < 20; ++attempt) {
                        h = CreateFileW(testPipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
                        if (h != INVALID_HANDLE_VALUE) break;
                        if (GetLastError() == ERROR_PIPE_BUSY) {
                            WaitNamedPipeW(testPipe.c_str(), 500);
                        } else {
                            Sleep(20);
                        }
                    }
                    WB_ASSERT(h != INVALID_HANDLE_VALUE);
                    std::string wire = req + "\n";
                    DWORD wr = 0;
                    WB_ASSERT(WriteFile(h, wire.data(), static_cast<DWORD>(wire.size()), &wr, nullptr));
                    char rbuf[16384] = {0};
                    DWORD rd = 0;
                    WB_ASSERT(ReadFile(h, rbuf, sizeof(rbuf) - 1, &rd, nullptr) && rd > 0);
                    CloseHandle(h);
                    return json::parse(std::string(rbuf, rd));
                };

                /* 1. Reject missing/wrong token */
                json unauth = pipeRpc(R"({"token":"deadbeef","cmd":"ping"})");
                WB_ASSERT(unauth["ok"].get<bool>() == false && unauth["error"] == "unauthorized");

                /* 2. Reject disallowed/unsafe command even with valid token */
                json badCmd = pipeRpc(json({{"token", token}, {"cmd", "lua_read"}, {"path", "C:\\Windows\\win.ini"}}).dump());
                WB_ASSERT(badCmd["ok"].get<bool>() == false);

                /* 3. Valid ping + get_status + set_preset + get_logs */
                json ping = pipeRpc(json({{"token", token}, {"cmd", "ping"}}).dump());
                WB_ASSERT(ping["ok"].get<bool>() == true && ping["version"] == AppBackend::appVersionString());

                json st = pipeRpc(json({{"token", token}, {"cmd", "get_status"}}).dump());
                WB_ASSERT(st["ok"].get<bool>() == true && st.contains("stats") && st.contains("doh"));

                json sp = pipeRpc(json({{"token", token}, {"cmd", "set_preset"}, {"index", 15}}).dump());
                WB_ASSERT(sp["ok"].get<bool>() == true && sp["index"].get<int>() == 15);

                /* 4. Live hostlist management: get_lists / add_host / remove_host */
                json gl = pipeRpc(json({{"token", token}, {"cmd", "get_lists"}}).dump());
                WB_ASSERT(gl["ok"].get<bool>() == true && gl.contains("hostlist") && gl.contains("counts"));

                json ah1 = pipeRpc(json({{"token", token}, {"cmd", "add_host"}, {"domain", "test-mcp-domain.example"}}).dump());
                WB_ASSERT(ah1["ok"].get<bool>() == true && ah1["changed"].get<bool>() == true);
                json ah2 = pipeRpc(json({{"token", token}, {"cmd", "add_host"}, {"domain", "test-mcp-domain.example"}}).dump());
                WB_ASSERT(ah2["ok"].get<bool>() == true && ah2["changed"].get<bool>() == false);

                json ahBad = pipeRpc(json({{"token", token}, {"cmd", "add_host"}, {"domain", "bad domain!;"}}).dump());
                WB_ASSERT(ahBad["ok"].get<bool>() == false && ahBad["error"] == "invalid_domain");

                json rh = pipeRpc(json({{"token", token}, {"cmd", "remove_host"}, {"domain", "test-mcp-domain.example"}}).dump());
                WB_ASSERT(rh["ok"].get<bool>() == true && rh["changed"].get<bool>() == true);

                /* 5. Isolated Lua 5.4.7 dry-run via Named Pipe (valid script + hostile infinite loop) */
                json ltOk = pipeRpc(json({
                    {"token", token},
                    {"cmd", "lua_test"},
                    {"name", "zapret2_smart.lua"},
                    {"domains", {"rr1---sn.googlevideo.com", "example.org"}}
                }).dump());
                WB_ASSERT(ltOk["ok"].get<bool>() == true && ltOk["results"].is_array() && ltOk["results"].size() == 2);
                WB_ASSERT(ltOk["results"][0]["action"] == "strategy");
                WB_ASSERT(ltOk["results"][0]["cmdline"].get<std::string>().find("md5sig") != std::string::npos);
                WB_ASSERT(ltOk["results"][1]["action"] == "fallthrough");

                json ltLoop = pipeRpc(json({
                    {"token", token},
                    {"cmd", "lua_test"},
                    {"code", "function on_tls_client_hello() while true do end end"},
                    {"domains", {"youtube.com"}}
                }).dump());
                WB_ASSERT(ltLoop["ok"].get<bool>() == false && ltLoop.contains("error"));
            }
            /* Token file MUST be deleted on clean shutdown */
            WB_ASSERT(GetFileAttributesW(AppBackend::controlTokenPathW().c_str()) == INVALID_FILE_ATTRIBUTES);
            SetEnvironmentVariableW(L"BYPASSDPI_CONTROL_PIPE", nullptr);
        }
        WB_ASSERT(initMsg["lang"].get<std::string>() == "en");
        WB_ASSERT(initMsg["theme"].get<std::string>() == "ocean");
        WB_ASSERT(initMsg["pro_mode"].get<bool>() == false); /* fallback default for wrong type */
        WB_ASSERT(initMsg["cfg"]["fake_ttl"].get<int>() == 14);
        WB_ASSERT(initMsg["cfg"]["tg_port"].get<int>() == 1080); /* fallback default for corrupt field */
        WB_ASSERT(initMsg["cfg"]["hostlist"].get<std::string>() == "custom.example.org");
        WB_ASSERT(initMsg["cfg"]["tg_lan_pass"].get<std::string>() == "keep_this_secret");
        const std::string migratedHosts = initMsg["cfg"]["autotest_hosts"].get<std::string>();
        WB_ASSERT(migratedHosts.find("googlevideo.com") == std::string::npos);
        WB_ASSERT(migratedHosts.find("rbxcdn.com") == std::string::npos);
        WB_ASSERT(migratedHosts.find("i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg") != std::string::npos);
        WB_ASSERT(migratedHosts.find("clientsettings.roblox.com") != std::string::npos);
    }
}

static void test_web_backend_bugfix_regressions() {
    /* BUG-01: reset_settings MUST preserve theme, close_to_tray, and DoH backup/active state */
    {
        std::wstring cfgPath = AppBackend::appDataDirW() + L"\\config.json";
        const std::string seedJson = R"JSON({
            "lang": "ru",
            "theme": "anime",
            "pro_mode": true,
            "close_to_tray": false,
            "windows_autostart": true,
            "doh_active_id": "cloudflare",
            "doh_last_id": "comss",
            "doh_backup": [{"if_index": 9, "guid": "{KEEP}", "name": "Wi-Fi", "was_static": true, "prev_servers": "192.168.1.1"}]
        })JSON";
        HANDLE h = CreateFileW(cfgPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        WB_ASSERT(h != INVALID_HANDLE_VALUE);
        DWORD wr = 0;
        WriteFile(h, seedJson.data(), static_cast<DWORD>(seedJson.size()), &wr, nullptr);
        CloseHandle(h);

        json lastInit;
        {
            AppBackend b([&](std::string msg) {
                json p = json::parse(msg);
                if (p.value("type", "") == "init") lastInit = p;
            });
            b.handleMessage(R"({"cmd":"reset_settings"})");
            WB_ASSERT(b.theme() == "anime");
            WB_ASSERT(b.closeToTray() == false);
            WB_ASSERT(b.windowsAutoStart() == true);
        }
        WB_ASSERT(lastInit.contains("doh"));
        WB_ASSERT(lastInit["theme"].get<std::string>() == "anime");
        WB_ASSERT(lastInit["doh"]["active_id"].get<std::string>() == "cloudflare");
        WB_ASSERT(lastInit["doh"]["last_id"].get<std::string>() == "comss");
        WB_ASSERT(lastInit["doh"]["has_backup"].get<bool>() == true);
    }

    /* BUG-07: Lua hook with ttl=0 + autottl=2 on non-AutoTTL base & CmdlineParser::format safety */
    {
        strategy_t base = CmdlineParser::presetStrategy(0); /* Split SNI: autottl_delta=0, autottl_min/max may be 0 */
        base.autottl_min = 0;
        base.autottl_max = 0;
        strategy_t out{};
        int act = 0;
        char errBuf[256] = {0};
        const char *luaCode = "function on_tls_client_hello(c) return dpi.run('hostfakesplit', { ttl=0, autottl=2, fooling='badseq' }) end";
        WB_ASSERT(engine_lua_dry_run_tls(luaCode, "youtube.com", &base, &out, &act, errBuf, sizeof(errBuf)) == 1);
        WB_ASSERT(act == 3);
        WB_ASSERT(out.fake_ttl == 0);
        WB_ASSERT(out.autottl_delta == 2 && out.autottl_min == 3 && out.autottl_max == 20);
        std::string fmt = CmdlineParser::format(out);
        WB_ASSERT(fmt.find("--dpi-desync-ttl=0") == std::string::npos);
        strategy_t reparsed{};
        std::string perr;
        WB_ASSERT(CmdlineParser::parse(fmt, &reparsed, &perr));

        /* Also guard format() directly against zeroed fake_ttl / autottl_min/max */
        strategy_t edge{};
        edge.method = DESYNC_FAKE_SPLIT;
        edge.fake_ttl = 0;
        edge.autottl_delta = 2;
        edge.autottl_min = 0;
        edge.autottl_max = 0;
        edge.repeats = 2;
        std::string edgeFmt = CmdlineParser::format(edge);
        WB_ASSERT(edgeFmt.find("--dpi-desync-ttl=0") == std::string::npos);
        WB_ASSERT(CmdlineParser::parse(edgeFmt, &reparsed, &perr));
        WB_ASSERT(reparsed.autottl_min == 3 && reparsed.autottl_max == 20);
    }

    /* BUG-08: save_settings wssize 1..16 defaults wssize_scale to 6; wssize=0 clears wssize_scale */
    {
        json lastInit;
        AppBackend b([&](std::string msg) {
            json p = json::parse(msg);
            if (p.value("type", "") == "init") lastInit = p;
        });
        b.handleMessage(R"({"cmd":"set_preset","index":0})");
        b.handleMessage(R"({"cmd":"save_settings","wssize":2})");
        WB_ASSERT(lastInit["cmdline"].get<std::string>().find("--wssize=2:6") != std::string::npos);
        b.handleMessage(R"({"cmd":"save_settings","wssize":0})");
        WB_ASSERT(lastInit["cmdline"].get<std::string>().find("--wssize") == std::string::npos);
    }
}

static void writeMinimalZip(const std::wstring &path, const std::string &entryName, uint16_t verMade, uint32_t extAttr) {
    /* Valid minimal ZIP (Local File Header + Central Directory + EOCD, 0-byte stored entry) */
    std::vector<uint8_t> z;
    auto pushU16 = [&](uint16_t v) { z.push_back(v & 0xFF); z.push_back((v >> 8) & 0xFF); };
    auto pushU32 = [&](uint32_t v) {
        z.push_back(v & 0xFF); z.push_back((v >> 8) & 0xFF);
        z.push_back((v >> 16) & 0xFF); z.push_back((v >> 24) & 0xFF);
    };
    const uint16_t nlen = static_cast<uint16_t>(entryName.size());
    /* Local file header (30 + nlen) */
    pushU32(0x04034B50u); pushU16(20); pushU16(0); pushU16(0); pushU16(0); pushU16(0);
    pushU32(0); pushU32(0); pushU32(0); pushU16(nlen); pushU16(0);
    z.insert(z.end(), entryName.begin(), entryName.end());
    const uint32_t cdOff = static_cast<uint32_t>(z.size());
    /* Central directory header (46 + nlen) */
    pushU32(0x02014B50u); pushU16(verMade); pushU16(20); pushU16(0); pushU16(0);
    pushU16(0); pushU16(0); pushU32(0); pushU32(0); pushU32(0);
    pushU16(nlen); pushU16(0); pushU16(0); pushU16(0); pushU16(0);
    pushU32(extAttr); pushU32(0);
    z.insert(z.end(), entryName.begin(), entryName.end());
    const uint32_t cdSize = static_cast<uint32_t>(z.size()) - cdOff;
    /* EOCD (22 bytes) */
    pushU32(0x06054B50u); pushU16(0); pushU16(0); pushU16(1); pushU16(1);
    pushU32(cdSize); pushU32(cdOff); pushU16(0);

    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    WB_ASSERT(h != INVALID_HANDLE_VALUE);
    DWORD wr = 0;
    WB_ASSERT(WriteFile(h, z.data(), static_cast<DWORD>(z.size()), &wr, nullptr) && wr == z.size());
    CloseHandle(h);
}

static void test_web_backend_deep_audit_regressions() {
    /* 1. AUDIT-10: strict release download URL allowlist rejects traversal/query/fragment/encoding */
    WB_ASSERT(!AppBackend::isAllowedReleaseDownloadUrl("https://github.com/Vova84848/BypassDPI/releases/download/../../evil/a.zip"));
    WB_ASSERT(!AppBackend::isAllowedReleaseDownloadUrl("https://github.com/Vova84848/BypassDPI/releases/download/v3.3/%2e%2e/a.zip"));
    WB_ASSERT(!AppBackend::isAllowedReleaseDownloadUrl("https://github.com/Vova84848/BypassDPI/releases/download/v3.3/a.zip?x=1"));
    WB_ASSERT(!AppBackend::isAllowedReleaseDownloadUrl("https://github.com/Vova84848/BypassDPI/releases/download/v3.3/a.zip#frag"));
    WB_ASSERT(!AppBackend::isAllowedReleaseDownloadUrl("https://github.com/Vova84848/BypassDPI/releases/download/v3.3\\a.zip"));

    /* 2. AUDIT-10: extractExpectedSha256 binds hash strictly to assetName line */
    const std::string h1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const std::string h2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    std::string body = "- BypassDPI.exe: `" + h1 + "`\n- BypassDPI-v3.3.0-win64.zip: `" + h2 + "`\n";
    WB_ASSERT(AppBackend::extractExpectedSha256("", body, "BypassDPI-v3.3.0-win64.zip") == h2);
    WB_ASSERT(AppBackend::extractExpectedSha256("", "- BypassDPI.exe: `" + h1 + "`", "BypassDPI-v3.3.0-win64.zip").empty());

    /* 3. AUDIT-10: Zip Slip & symlink validator */
    {
        std::wstring zPath = AppBackend::appDataDirW() + L"\\audit_test.zip";
        writeMinimalZip(zPath, "BypassDPI-v3.3.0-win64/BypassDPI.exe", 0, 0);
        WB_ASSERT(AppBackend::validateZipEntriesNoTraversal(zPath));

        writeMinimalZip(zPath, "../../Windows/System32/evil.dll", 0, 0);
        WB_ASSERT(!AppBackend::validateZipEntriesNoTraversal(zPath));

        writeMinimalZip(zPath, "/abs/path/evil.dll", 0, 0);
        WB_ASSERT(!AppBackend::validateZipEntriesNoTraversal(zPath));

        writeMinimalZip(zPath, "dir\\file.exe:ads", 0, 0);
        WB_ASSERT(!AppBackend::validateZipEntriesNoTraversal(zPath));

        /* Unix symlink (verMade high byte = 3, mode = 0120777) must be rejected */
        writeMinimalZip(zPath, "BypassDPI.exe", (3u << 8) | 20u, (0120777u << 16));
        WB_ASSERT(!AppBackend::validateZipEntriesNoTraversal(zPath));
        DeleteFileW(zPath.c_str());
    }

    /* 4. AUDIT-21: transactional save_settings ignores wrong-type fields without corrupting state */
    {
        json lastInit;
        AppBackend b([&](std::string msg) {
            json p = json::parse(msg);
            if (p.value("type", "") == "init") lastInit = p;
        });
        b.handleMessage(R"({"cmd":"set_preset","index":0})");
        b.handleMessage(R"({"cmd":"save_settings","fake_ttl":13,"hostlist":"keep.example.org"})");
        WB_ASSERT(lastInit["cfg"]["fake_ttl"].get<int>() == 13);
        WB_ASSERT(lastInit["cfg"]["hostlist"].get<std::string>() == "keep.example.org");
        /* Send malformed types — must NOT throw or overwrite valid fields */
        b.handleMessage(R"({"cmd":"save_settings","fake_ttl":"not_a_number","hostlist":99999,"all_domains":"yes"})");
        WB_ASSERT(lastInit["cfg"]["fake_ttl"].get<int>() == 13);
        WB_ASSERT(lastInit["cfg"]["hostlist"].get<std::string>() == "keep.example.org");
    }
}

static std::string readRawTestFile(const std::wstring &path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) { CloseHandle(h); return {}; }
    std::string out(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD rd = 0;
    ReadFile(h, out.data(), static_cast<DWORD>(sz.QuadPart), &rd, nullptr);
    CloseHandle(h);
    out.resize(rd);
    return out;
}

static void writeRawTestFile(const std::wstring &path, const std::string &data) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    WB_ASSERT(h != INVALID_HANDLE_VALUE);
    DWORD wr = 0;
    if (!data.empty()) WB_ASSERT(WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &wr, nullptr) && wr == data.size());
    CloseHandle(h);
}

static void test_web_backend_codex23_regressions() {
    /* Helper to reset test hooks on scope exit */
    struct HookGuard {
        ~HookGuard() {
            AppBackend::setTestProcessHook(nullptr);
            AppBackend::setTestAdaptersHook(nullptr);
        }
    } guard;

    const std::wstring cfgPath = AppBackend::appDataDirW() + L"\\config.json";
    const std::wstring cfgTmpDir = cfgPath + L".tmp";
    DeleteFileW(cfgPath.c_str());

    /* 01: Blocked config.json.tmp MUST fail save_settings (rollback in-memory) AND abort doh_apply BEFORE any netsh call */
    {
        std::vector<json> evs;
        std::vector<std::wstring> calls;
        AppBackend::setTestAdaptersHook([]() {
            return std::vector<AppBackend::TestAdapterSpec>{
                { 12, "{GUID-12}", "Ethernet", "10.0.0.53, 10.0.0.54", true, "10.0.0.53,10.0.0.54" }
            };
        });
        AppBackend::setTestProcessHook([&](const std::wstring &, const std::wstring &args) -> DWORD {
            calls.push_back(args);
            return 0;
        });

        AppBackend b([&](std::string msg) { evs.push_back(json::parse(msg)); });
        b.handleMessage(R"({"cmd":"save_settings","fake_ttl":9,"hostlist":"before.example"})");
        evs.clear();
        calls.clear();

        /* Block atomicWriteFileUtf8 by creating config.json.tmp as a directory */
        WB_ASSERT(CreateDirectoryW(cfgTmpDir.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS);
        b.handleMessage(R"({"cmd":"save_settings","fake_ttl":21,"hostlist":"unsaved.example"})");
        bool sawSaveErr = false, sawSavedOk = false;
        json lastInit;
        for (const auto &e : evs) {
            if (e.value("type", "") == "toast") {
                if (e.value("msg", "") == "save_err") sawSaveErr = true;
                if (e.value("msg", "") == "saved") sawSavedOk = true;
            }
            if (e.value("type", "") == "init") lastInit = e;
        }
        WB_ASSERT(sawSaveErr && !sawSavedOk);
        WB_ASSERT(lastInit["cfg"]["fake_ttl"].get<int>() == 9);
        WB_ASSERT(lastInit["cfg"]["hostlist"].get<std::string>() == "before.example");

        evs.clear();
        b.handleMessage(R"({"cmd":"doh_apply","provider":"cloudflare"})");
        b.waitBackgroundIdleForTest();
        WB_ASSERT(calls.empty()); /* ZERO netsh calls when backup cannot be saved! */
        bool sawDohCfgErr = false;
        for (const auto &e : evs) {
            if (e.value("type", "") == "doh_state" && e.value("error", "") == "config_save_failed") {
                sawDohCfgErr = true;
                WB_ASSERT(e.value("active_id", "").empty());
            }
        }
        WB_ASSERT(sawDohCfgErr);
        RemoveDirectoryW(cfgTmpDir.c_str());
    }

    /* 04: Accurate DoH status (plain_fallback vs partial vs doh) */
    {
        std::vector<json> evs;
        AppBackend::setTestAdaptersHook([]() {
            return std::vector<AppBackend::TestAdapterSpec>{
                { 12, "{GUID-12}", "Ethernet", "192.168.1.1", false, "" }
            };
        });
        /* Both netsh dns add encryption fail -> plain_fallback, NOT doh_enabled */
        AppBackend::setTestProcessHook([](const std::wstring &, const std::wstring &args) -> DWORD {
            if (args.find(L"dns add encryption") != std::wstring::npos) return 1;
            return 0;
        });
        {
            AppBackend b([&](std::string msg) { evs.push_back(json::parse(msg)); });
            b.handleMessage(R"({"cmd":"doh_apply","provider":"cloudflare"})");
            b.waitBackgroundIdleForTest();
        }
        bool sawPlainToast = false, sawEnabledToast = false, sawPlainMode = false;
        for (const auto &e : evs) {
            if (e.value("type", "") == "toast") {
                if (e.value("msg", "") == "doh_plain_fallback") sawPlainToast = true;
                if (e.value("msg", "") == "doh_enabled") sawEnabledToast = true;
            }
            if (e.value("type", "") == "doh_state" && !e.value("busy", true)) {
                if (e.value("mode", "") == "plain_fallback") sawPlainMode = true;
            }
        }
        WB_ASSERT(sawPlainToast && !sawEnabledToast && sawPlainMode);

        /* 1 of 2 encryption rules fails -> partial */
        evs.clear();
        int encCalls = 0;
        AppBackend::setTestProcessHook([&](const std::wstring &, const std::wstring &args) -> DWORD {
            if (args.find(L"dns add encryption") != std::wstring::npos) {
                return (++encCalls == 1) ? 0 : 1;
            }
            return 0;
        });
        {
            AppBackend b([&](std::string msg) { evs.push_back(json::parse(msg)); });
            b.handleMessage(R"({"cmd":"doh_apply","provider":"cloudflare"})");
            b.waitBackgroundIdleForTest();
        }
        bool sawPartialMode = false, sawPartialToast = false;
        for (const auto &e : evs) {
            if (e.value("type", "") == "doh_state" && !e.value("busy", true) && e.value("mode", "") == "partial") sawPartialMode = true;
            if (e.value("type", "") == "toast" && e.value("msg", "") == "doh_partial") sawPartialToast = true;
        }
        WB_ASSERT(sawPartialMode && sawPartialToast);
    }

    /* 02 & 07: Partial static DNS restore keeps failed adapter backup; reset_settings preserves doh_applied_ips & emits force_reset */
    {
        DeleteFileW(cfgPath.c_str());
        std::vector<json> evs;
        std::vector<std::wstring> calls;
        AppBackend::setTestAdaptersHook([]() {
            return std::vector<AppBackend::TestAdapterSpec>{
                { 12, "{GUID-12}", "CorpEth", "10.0.0.53, 10.0.0.54", true, "10.0.0.53,10.0.0.54" },
                { 13, "{GUID-13}", "Wi-Fi", "192.168.1.1", false, "" }
            };
        });
        AppBackend::setTestProcessHook([&](const std::wstring &, const std::wstring &args) -> DWORD {
            calls.push_back(args);
            return 0;
        });
        {
            AppBackend b([&](std::string msg) { evs.push_back(json::parse(msg)); });
            b.handleMessage(R"({"cmd":"doh_apply","provider":"cloudflare"})");
            b.waitBackgroundIdleForTest();

            /* 07 + 19: reset_settings must preserve doh_applied_ips & doh_mode and emit force_reset=true */
            evs.clear();
            b.handleMessage(R"({"cmd":"reset_settings"})");
            bool sawForceReset = false;
            for (const auto &e : evs) {
                if (e.value("type", "") == "init" && e.value("force_reset", false)) sawForceReset = true;
            }
            WB_ASSERT(sawForceReset);
            json diskCfg = json::parse(readRawTestFile(cfgPath));
            WB_ASSERT(diskCfg["doh_applied_ips"].is_array() && diskCfg["doh_applied_ips"].size() == 2);
            WB_ASSERT(diskCfg["doh_backup"].is_array() && diskCfg["doh_backup"].size() == 2);

            /* 02: fail secondary static DNS add on CorpEth (IfIndex 12), succeed on Wi-Fi (13) */
            evs.clear();
            AppBackend::setTestProcessHook([](const std::wstring &, const std::wstring &args) -> DWORD {
                if (args.find(L"add dnsservers name=12") != std::wstring::npos) return 1;
                return 0;
            });
            b.handleMessage(R"({"cmd":"doh_restore"})");
            b.waitBackgroundIdleForTest();

            bool sawPartialRestore = false;
            for (const auto &e : evs) {
                if (e.value("type", "") == "toast" && e.value("msg", "") == "doh_restore_partial") sawPartialRestore = true;
            }
            WB_ASSERT(sawPartialRestore);
            diskCfg = json::parse(readRawTestFile(cfgPath));
            WB_ASSERT(diskCfg["doh_backup"].is_array() && diskCfg["doh_backup"].size() == 1);
            WB_ASSERT(diskCfg["doh_backup"][0]["if_index"].get<uint32_t>() == 12u);
            WB_ASSERT(!diskCfg["doh_active_id"].get<std::string>().empty());
        }
    }

    /* 03: Restore without backup MUST NOT force DHCP on static adapters; explicit doh_reset_dhcp DOES */
    {
        json cleanCfg = {
            {"lang", "ru"},
            {"doh_active_id", ""},
            {"doh_backup", json::array()},
            {"doh_applied_ips", json::array()}
        };
        writeRawTestFile(cfgPath, cleanCfg.dump(2));

        std::vector<std::wstring> calls;
        std::vector<json> evs;
        AppBackend::setTestAdaptersHook([]() {
            return std::vector<AppBackend::TestAdapterSpec>{
                { 21, "{GUID-21}", "StaticLAN", "10.10.0.53", true, "10.10.0.53" }
            };
        });
        AppBackend::setTestProcessHook([&](const std::wstring &, const std::wstring &args) -> DWORD {
            calls.push_back(args);
            return 0;
        });

        AppBackend b([&](std::string msg) { evs.push_back(json::parse(msg)); });
        b.handleMessage(R"({"cmd":"doh_restore"})");
        b.waitBackgroundIdleForTest();
        for (const auto &c : calls) {
            WB_ASSERT(c.find(L"source=dhcp") == std::wstring::npos);
        }
        bool sawNoBackup = false;
        for (const auto &e : evs) {
            if (e.value("type", "") == "toast" && e.value("msg", "") == "doh_no_backup") sawNoBackup = true;
        }
        WB_ASSERT(sawNoBackup);

        /* Explicit DHCP reset command works */
        calls.clear(); evs.clear();
        b.handleMessage(R"({"cmd":"doh_reset_dhcp"})");
        b.waitBackgroundIdleForTest();
        bool ranDhcp = false, sawDhcpToast = false;
        for (const auto &c : calls) if (c.find(L"source=dhcp") != std::wstring::npos) ranDhcp = true;
        for (const auto &e : evs) if (e.value("type", "") == "toast" && e.value("msg", "") == "doh_dhcp_reset") sawDhcpToast = true;
        WB_ASSERT(ranDhcp && sawDhcpToast);
    }

    /* 05 & 06: Invalid Lua MUST NOT overwrite working script on disk; draft save works; empty Lua read returns ok=true, missing returns ok=false */
    {
        const std::string validLua = "function on_tls_client_hello(ctx) return dpi.pass() end\n";
        std::wstring goodPath = AppBackend::scriptsDirW() + L"\\codex_test_good.lua";
        std::wstring draftPath = AppBackend::scriptsDirW() + L"\\codex_test_good.draft.lua";
        std::wstring emptyPath = AppBackend::scriptsDirW() + L"\\codex_test_empty.lua";
        writeRawTestFile(goodPath, validLua);
        writeRawTestFile(emptyPath, "");

        std::vector<json> evs;
        {
            AppBackend b([&](std::string msg) { evs.push_back(json::parse(msg)); });

            /* 05: invalid Lua rejected before disk write */
            evs.clear();
            b.handleMessage(R"JSON({"cmd":"lua_save","name":"codex_test_good.lua","code":"function broken( end"})JSON");
            bool sawFail = false;
            for (const auto &e : evs) {
                if (e.value("type", "") == "lua_status" && e.value("ok", true) == false) sawFail = true;
            }
            WB_ASSERT(sawFail);
            WB_ASSERT(readRawTestFile(goodPath) == validLua); /* Untouched on disk! */

            /* 05: draft save writes separate .draft.lua without touching working file */
            evs.clear();
            b.handleMessage(R"JSON({"cmd":"lua_save","name":"codex_test_good.lua","code":"-- wip broken(","draft":true})JSON");
            WB_ASSERT(readRawTestFile(goodPath) == validLua);
            WB_ASSERT(readRawTestFile(draftPath) == "-- wip broken(");

            /* 06: empty file returns ok=true, code=""; missing file returns ok=false */
            evs.clear();
            b.handleMessage(R"JSON({"cmd":"lua_read","path":"codex_test_empty.lua"})JSON");
            bool sawEmptyOk = false;
            for (const auto &e : evs) {
                if (e.value("type", "") == "lua_loaded") {
                    WB_ASSERT(e.value("ok", false) == true);
                    WB_ASSERT(e.value("code", "NONEMPTY").empty());
                    sawEmptyOk = true;
                }
            }
            WB_ASSERT(sawEmptyOk);

            evs.clear();
            b.handleMessage(R"JSON({"cmd":"lua_read","path":"codex_test_missing_xyz.lua"})JSON");
            bool sawMissingErr = false;
            for (const auto &e : evs) {
                if (e.value("type", "") == "lua_loaded") {
                    WB_ASSERT(e.value("ok", true) == false);
                    WB_ASSERT(!e.value("error", "").empty());
                    sawMissingErr = true;
                }
            }
            WB_ASSERT(sawMissingErr);
        }
        DeleteFileW(goodPath.c_str());
        DeleteFileW(draftPath.c_str());
        DeleteFileW(emptyPath.c_str());
    }

    /* 08: Explicitly saved empty hostlist & ip_ranges MUST survive full restart */
    {
        {
            AppBackend b1([](std::string) {});
            b1.handleMessage(R"({"cmd":"save_settings","hostlist":"","ip_ranges":""})");
        }
        json initMsg;
        {
            AppBackend b2([&](std::string msg) {
                json p = json::parse(msg);
                if (p.value("type", "") == "init") initMsg = p;
            });
            b2.handleMessage(R"({"cmd":"ready"})");
        }
        WB_ASSERT(initMsg["cfg"]["hostlist"].get<std::string>().empty());
        WB_ASSERT(initMsg["cfg"]["ip_ranges"].get<std::string>().empty());
    }

    /* 09: Failed clear_lists (read-only file) MUST keep actual disk count and emit list_clear_err */
    {
        std::wstring domPath = AppBackend::listsDirW() + L"\\extra_domains.txt";
        writeRawTestFile(domPath, "a.example\nb.example\nc.example\n");
        WB_ASSERT(SetFileAttributesW(domPath.c_str(), FILE_ATTRIBUTE_READONLY));

        std::vector<json> evs;
        {
            AppBackend b([&](std::string msg) { evs.push_back(json::parse(msg)); });
            evs.clear();
            b.handleMessage(R"({"cmd":"clear_lists"})");
        }
        bool sawErrToast = false;
        int reportedExt = -1;
        for (const auto &e : evs) {
            if (e.value("type", "") == "toast" && e.value("msg", "") == "list_clear_err") sawErrToast = true;
            if (e.value("type", "") == "init" && e.contains("lists_summary")) {
                reportedExt = e["lists_summary"]["ext_domains"].get<int>();
            }
        }
        WB_ASSERT(sawErrToast);
        WB_ASSERT(reportedExt == 3);

        SetFileAttributesW(domPath.c_str(), FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(domPath.c_str());
    }

    /* 10 & 11: syncConfigFromUserDir fails cleanly & rolls back if list copy fails; mirrors active Lua when service_bin exists */
    {
        wchar_t tmpDir[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmpDir);
        std::wstring svcIso = std::wstring(tmpDir) + L"BypassDPI_SvcCodex_" + std::to_wstring(GetCurrentProcessId());
        CreateDirectoryW(svcIso.c_str(), nullptr);
        CreateDirectoryW((svcIso + L"\\lists").c_str(), nullptr);
        SetEnvironmentVariableW(L"BYPASSDPI_SERVICE_DIR", svcIso.c_str());

        writeRawTestFile(AppBackend::listsDirW() + L"\\extra_domains.txt", "dom1.example\n");
        writeRawTestFile(AppBackend::listsDirW() + L"\\extra_ipranges.txt", "192.0.2.0/24\n");

        /* Block svc\lists\extra_ipranges.txt.tmp with a directory -> sync MUST fail and NOT write config.json */
        std::wstring blockTmp = svcIso + L"\\lists\\extra_ipranges.txt.tmp";
        WB_ASSERT(CreateDirectoryW(blockTmp.c_str(), nullptr));
        WB_ASSERT(!BypassService::syncConfigFromUserDir(AppBackend::appDataDirW()));
        WB_ASSERT(GetFileAttributesW((svcIso + L"\\config.json").c_str()) == INVALID_FILE_ATTRIBUTES);
        WB_ASSERT(GetFileAttributesW((svcIso + L"\\lists\\extra_domains.txt").c_str()) == INVALID_FILE_ATTRIBUTES);
        RemoveDirectoryW(blockTmp.c_str());

        /* Unblocked + service_bin exists + active Lua -> sync succeeds and mirrors active Lua script */
        std::wstring luaSrc = AppBackend::scriptsDirW() + L"\\codex_svc_sync.lua";
        writeRawTestFile(luaSrc, "function on_tls_client_hello(c) return dpi.pass() end\n");
        CreateDirectoryW((svcIso + L"\\service_bin").c_str(), nullptr);
        json cfgWithLua = { {"lang", "ru"}, {"active_lua_script", "codex_svc_sync.lua"} };
        writeRawTestFile(cfgPath, cfgWithLua.dump(2));

        WB_ASSERT(BypassService::syncConfigFromUserDir(AppBackend::appDataDirW()));
        WB_ASSERT(GetFileAttributesW((svcIso + L"\\config.json").c_str()) != INVALID_FILE_ATTRIBUTES);
        WB_ASSERT(GetFileAttributesW((svcIso + L"\\service_bin\\scripts\\codex_svc_sync.lua").c_str()) != INVALID_FILE_ATTRIBUTES);

        /* Cleanup */
        DeleteFileW(luaSrc.c_str());
        DeleteFileW((AppBackend::listsDirW() + L"\\extra_domains.txt").c_str());
        DeleteFileW((AppBackend::listsDirW() + L"\\extra_ipranges.txt").c_str());
        DeleteFileW((svcIso + L"\\service_bin\\scripts\\codex_svc_sync.lua").c_str());
        RemoveDirectoryW((svcIso + L"\\service_bin\\scripts").c_str());
        RemoveDirectoryW((svcIso + L"\\service_bin").c_str());
        DeleteFileW((svcIso + L"\\lists\\extra_domains.txt").c_str());
        DeleteFileW((svcIso + L"\\lists\\extra_ipranges.txt").c_str());
        RemoveDirectoryW((svcIso + L"\\lists").c_str());
        DeleteFileW((svcIso + L"\\config.json").c_str());
        RemoveDirectoryW(svcIso.c_str());
        SetEnvironmentVariableW(L"BYPASSDPI_SERVICE_DIR", nullptr);
    }

    /* 15: requestFastShutdown returns immediately (non-blocking) */
    {
        AppBackend b([](std::string) {});
        ULONGLONG t0 = GetTickCount64();
        b.requestFastShutdown();
        WB_ASSERT((GetTickCount64() - t0) < 500u);
    }
}

int main() {
    wchar_t tmpDir[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpDir);
    std::wstring isoDir = std::wstring(tmpDir) + L"BypassDPI_WebBackendTest_" +
                          std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(isoDir.c_str(), nullptr);
    SetEnvironmentVariableW(L"BYPASSDPI_APPDATA_DIR", isoDir.c_str());

    RUN_WB(test_web_cmdline_presets_and_fuzz);
    RUN_WB(test_web_backend_chaos_json_and_flood);
    RUN_WB(test_web_backend_p1_security_and_persistence);
    RUN_WB(test_web_backend_p3_config_and_sanitization);
    RUN_WB(test_web_backend_bugfix_regressions);
    RUN_WB(test_web_backend_deep_audit_regressions);
    RUN_WB(test_web_backend_codex23_regressions);

    /* Best-effort cleanup of temp test config */
    DeleteFileW((isoDir + L"\\config.json").c_str());
    RemoveDirectoryW((isoDir + L"\\lists").c_str());
    RemoveDirectoryW(isoDir.c_str());

    std::printf("All %d web backend tests passed.\n", g_passed);
    return 0;
}
