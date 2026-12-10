#include "cmdline_parser.h"
#include "app_backend.h"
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
    WB_ASSERT(presets.size() == 13);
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

    /* All 22 modernized AutoTest candidates must parse cleanly and round-trip */
    const auto &cands = CmdlineParser::autoTestCandidates();
    WB_ASSERT(cands.size() == 22);
    for (const auto &c : cands) {
        strategy_t cs1{}, cs2{};
        WB_ASSERT(CmdlineParser::parse(c.cmdline, &cs1, &err));
        WB_ASSERT(CmdlineParser::parse(CmdlineParser::format(cs1), &cs2, &err));
        WB_ASSERT(cs1.method == cs2.method && cs1.wssize == cs2.wssize && cs1.seqovl == cs2.seqovl);
    }

    /* Probe error classification & Lua suspend sanity */
    host_probe_result_t pr{};
    WB_ASSERT(engine_test_host_https_ex("nonexistent.invalid.bypassdpi.test", 1500, &pr) == 0);
    WB_ASSERT(pr.ok == 0 && pr.status == PROBE_ERR_DNS);
    engine_lua_set_suspended(1);
    engine_lua_set_suspended(0);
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

        for (int i = 0; i < 13; ++i) {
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
        std::vector<std::thread> ths;
        for (int t = 0; t < 4; ++t) {
            ths.emplace_back([t]() {
                for (int i = 0; i < 1000; ++i) LOG_I("WebBackend flood t=%d i=%d", t, i);
            });
        }
        for (int i = 0; i < 5; ++i) { backend.pollTick(); Sleep(15); }
        for (auto &t : ths) t.join();
        backend.flushLogs();

        /* 4. Rapid AutoTest start + immediate cancel */
        backend.handleMessage(R"({"cmd":"autotest_start","hosts":"example.com","suite":0,"quick":false})");
        backend.handleMessage(R"({"cmd":"autotest_stop"})");
        Sleep(100);
    }
    /* Clean destructor with zero crashes/hangs */
    WB_ASSERT(engine_is_running() == 0);
    WB_ASSERT(engine_lua_is_active() == 0);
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

    /* Best-effort cleanup of temp test config */
    DeleteFileW((isoDir + L"\\config.json").c_str());
    RemoveDirectoryW((isoDir + L"\\lists").c_str());
    RemoveDirectoryW(isoDir.c_str());

    std::printf("All %d web backend tests passed.\n", g_passed);
    return 0;
}
