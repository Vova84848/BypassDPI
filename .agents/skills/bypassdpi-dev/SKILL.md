---
name: bypassdpi-dev
description: >-
  Use this skill when designing, writing, modifying, debugging, or reviewing C11,
  Win32/WinDivert, CMake, Rust FFI, embedded Lua 5.4, or C++17/WebView2 code in the
  BypassDPI 3.0 repository — including new DPI bypass strategies, TLS/QUIC packet
  parsing, threading and locking, WinDivert filters, CLI/profile parsing, autotest
  logic, Telegram SOCKS5/WS proxy, and WebView2 UI pages.
---

# BypassDPI 3.0 — Engineering Skill

Практическое руководство для разработки новых фич, исправления багов и ревью кода в `BypassDPI-2.0` (версия 3.0.0).

## Карта проекта

- **Ядро (`core/`, чистый C11 + WinDivert + Lua 5.4.7):**
  - [core/strategy.h](../../../core/strategy.h) — enum'ы (`desync_method_t`, `fooling_flags_t`, `tls_fake_mod_t`, `quic_mode_t`), структура `strategy_t` и inline-пресеты `strategy_preset_*()`.
  - [core/engine.h](../../../core/engine.h) — публичное C API: `engine_start/stop/is_running/get_stats`, `engine_set_hostlist`, `engine_set_ip_ranges`, `engine_run_diagnostics`, `engine_test_host_https_ex`, `engine_http_get_text`, `engine_lua_*`, `engine_circular_*`, `engine_tg_proxy_*`.
  - [core/engine.c](../../../core/engine.c) — батчевый поток `WinDivertRecvEx` (`engine_thread_proc`), AutoTTL IPv4/IPv6 (`hop_cache_*`/`hop6_cache_*`), AutoCircular, PQ 2-seg ClientHello (`tls_frag_slot_t`), C11 FNV-1a hostlist hash + merged IP binary search, разбор SNI (`c_find_sni`), генерация фейков/сплитов/мультисплитов/фрагментов QUIC.
  - [core/fast_bridge.h](../../../core/fast_bridge.h), [core/fast_bridge.c](../../../core/fast_bridge.c) — единый процессный FFI-мост (`InitOnceExecuteOnce` + `LoadLibraryExW`) к `bypassdpi_fast.dll`.
  - [core/lua_engine.h](../../../core/lua_engine.h), [core/lua_engine.c](../../../core/lua_engine.c) — песочница Lua 5.4.7 (4 МБ RAM cap, неперехватываемый timeout hook, защита `string.*` от ReDoS, без `os`/`io`/`package`/`debug`).
  - [core/logger.h](../../../core/logger.h), [core/logger.c](../../../core/logger.c) — потокобезопасный логгер (`LOG_D/I/S/W/E`) с `SRWLOCK g_callback_lock`.
- **Rust-ускоритель и Telegram Proxy (`fast_ports/bypassdpi_fast/`, Rust 2021 `cdylib`):**
  - [lib.rs](../../../fast_ports/bypassdpi_fast/src/lib.rs) — `#[no_mangle] pub extern "C"` экспорты с `catch_unwind`: суффиксный хэш-индекс доменов, 256-bucket IP CIDR индекс, lock-free hop cache, fused TLS ClientHello инспектор, reciprocal multisplit.
  - [tg_proxy.rs](../../../fast_ports/bypassdpi_fast/src/tg_proxy.rs) — SOCKS5 (TCP + UDP ASSOCIATE, RFC 1929 auth с constant-time и rate-limit) + MTProto obfuscated2 + WebSocket pool + SSRF-защита.
- **Интерфейс и бэкенд (`ui_web/`, C++17 + Win32 + Microsoft Edge WebView2 + `nlohmann/json`, 0 Qt6):**
  - [ui_web/main_win32.cpp](../../../ui_web/main_win32.cpp), [ui_web/app_messages.h](../../../ui_web/app_messages.h) — frameless Win32 окно, системный трей с выгрузкой WebView2 (~4–6 МБ RAM в фоне), `g_wvGeneration`, харденинг WebView2 (`get_Source()`, `NavigationStarting`, `NewWindowRequested`, `AreHostObjectsAllowed(FALSE)`).
  - [ui_web/app_backend.h](../../../ui_web/app_backend.h), [ui_web/app_backend.cpp](../../../ui_web/app_backend.cpp) — JSON IPC, последовательная очередь `m_engineQueue`, `m_tgOpMutex`, кэшированные счётчики списков, AutoTest, деэлевация `openUnelevated`, reparse-point защита `%APPDATA%`.
  - [ui_web/cmdline_parser.h](../../../ui_web/cmdline_parser.h), [ui_web/cmdline_parser.cpp](../../../ui_web/cmdline_parser.cpp) — 13 пресетов, 22 кандидата AutoTest, парсер/форматтер `--dpi-desync=...`.
  - [ui_web/web/index.html](../../../ui_web/web/index.html) — встроенный SPA UI (6 тем, RU/EN `I18N`, строгий CSP).
- **Сборка:** [CMakeLists.txt](../../../CMakeLists.txt) — MSVC x64 only, `project_options` (`/utf-8 /W4 /guard:cf`), `lua54` (без `loslib`/`liolib`/`loadlib`/`ldblib`/`linit`), `core`, `bypassdpi_fast_cargo` (Rust с CFG), `BypassDPI`, `net_analyzer`, `CTest` (4 набора), `install()` + `CPack`.

## Обязательные справочники

- Перед правкой пакетов, фильтров, буферов, потоков или локов в `core/` прочти:
  [Core & WinDivert Reference](./references/core-windivert.md)
- Перед правкой `AppBackend`, `main_win32.cpp`, `CmdlineParser` или `index.html` прочти:
  [UI WebView2 & C/C++ Bridge Reference](./references/ui-qt-bridge.md)

## Проверка и сборка

```powershell
# Сборка и все 4 набора тестов (C11 core, benchmark, C++ web_backend, Rust cargo test)
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure

# Сборка воспроизводимого dist/
cmake --install build --prefix dist/BypassDPI-v3.0-win64
```
