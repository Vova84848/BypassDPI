# UI WebView2 & C/C++ Bridge Reference (`BypassDPI 3.0`)

Справочник по слою `ui_web/` (C++17 + Win32 + Microsoft Edge WebView2 + `nlohmann/json`) и связке с C-ядром `core/`.

## 1. Потоки и жизненный цикл

1. **Win32 UI Thread (Main):** цикл сообщений `wWinMain`, окно `WndProc`, COM-колбэки WebView2 (`g_wvGeneration`), `AppBackend::handleMessage()` и `pollTick()` (раз в 450 мс). Тяжёлый I/O, сетевые запросы и `engine_start`/`engine_stop` здесь запрещены.
2. **Engine Serial Queue Thread (`m_engineThread` в `AppBackend`):** единственная очередь `m_engineQueue` для `engine_start()`, `engine_stop()`, `enqueueEngineRestart()` и `applyListsToCoreAsync()`.
3. **Engine Packet Thread (`CreateThread` в `core/engine.c`):** крутит батчевый `WinDivertRecvEx`, шлёт логи через `logger_log()` → `coreLogTrampoline()` → `m_pendingLogs`.
4. **AutoTest Thread (`m_autoTestThread`):** вызывает `drainEngineQueue()` перед стартом, временно приостанавливает Lua (`engine_lua_set_suspended(1)`), тестирует 22 кандидата из `CmdlineParser::autoTestCandidates()`.
5. **Tracked Background Tasks (`spawnBg` / `m_bgThreads`):** загрузки списков, диагностика, управление Telegram Proxy (`m_tgOpMutex`), настройка Windows Firewall (`m_fwMutex`). Завершившиеся потоки подчищаются в `pollTick()` через `try_lock` + `reapFinishedBgLocked()`.

## 2. Единый источник истины для стратегий (`strategy_t` ↔ CLI ↔ UI)

При добавлении нового поля в `strategy_t` синхронно обнови:
1. `core/strategy.h` — поле и дефолт в `strategy_init_zero()`.
2. `core/engine.c` — обработка в `apply_strategy_to_segment()` / `engine_build_windivert_filter()`.
3. `ui_web/cmdline_parser.cpp` — `parse()`, `format()`, `presets()`, `autoTestCandidates()`.
4. `ui_web/app_backend.h` / `ui_web/app_backend.cpp` — `AppConfig`, пополевое чтение в `loadConfig()`, `saveConfigLocked()`, `syncConfigFieldsFromStrategyLocked()`, `save_settings`.
5. `ui_web/web/index.html` — UI-контрол и двуязычные строки RU/EN в `I18N`.

## 3. Безопасность и IPC-контракт

- Все пользовательские сообщения Win32 вынесены в `ui_web/app_messages.h` (`WM_JS_FLUSH`, `WM_TRAY_UPDATE`, `WM_HIDE_TO_TRAY`, `WM_TRAY_CALLBACK`, `WM_START_DRAG`, `WM_THEME_UPDATE`, `WM_RESTORE_WINDOW`).
- WebView2 работает под строгим CSP (`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;`), блокирует внешнюю навигацию и `NewWindowRequested`, и проверяет `get_Source()` на каждом `WebMessageReceived`.
- Внешние ссылки (`open_url` через allowlist `isAllowedExternalUrl`), `tg_connect_uri` и `lua_open_folder` открываются деэлевированно через `AppBackend::openUnelevated()` (`IShellDispatch2::ShellExecute`).
- Имена Lua-файлов проверяются через `resolveScriptPathW()` и `sanitizeScriptFilename()` (без `..`, `:`, ADS и зарезервированных DOS-имён `CON`/`PRN`/`AUX`/`NUL`/`COM1..9`/`LPT1..9`).
