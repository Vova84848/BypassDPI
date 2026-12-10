# BypassDPI 3.0 — Project Rules

Эти правила действуют постоянно внутри репозитория `BypassDPI-2.0`. Для глубоких гайдов по WinDivert, многопоточности и добавлению стратегий активируй проектный скилл `bypassdpi-dev` (`.agents/skills/bypassdpi-dev/SKILL.md`).

## 1. Жёсткое разделение слоёв (`core` vs `ui_web`)
- **`core/` — строго чистый C11 + Win32 API + WinDivert + embedded Lua 5.4.7 (`ws2_32`, `advapi32`, `wininet`, `iphlpapi`)**. Никакого C++ или STL внутри `core/`. Публичные заголовки (`core/engine.h`, `core/logger.h`, `core/strategy.h`, `core/lua_engine.h`) обязаны оборачиваться в `#ifdef __cplusplus extern "C" { ... } #endif`.
- **`ui_web/` — C++17 + Win32 + Microsoft Edge WebView2 + `nlohmann/json` (ноль Qt6)**. Взаимодействие с движком идёт только через `engine.h`, `logger.h`, `strategy.h`. Не протаскивай `<windivert.h>` в UI-слой.
- При добавлении новых файлов не забывай регистрировать их в `CMakeLists.txt` (`core` или `BypassDPI`).

## 2. Критические инварианты ядра (`core/`)
- **Стек потока `engine_thread_proc`:** дефолтный стек `CreateThread` на Windows — 1 МБ. Не добавляй вложенные вызовы с несколькими локальными буферами `uint8_t buf[MAX_PACKET]` (64 КБ каждый) — старайся переиспользовать один буфер или передавать рабочий буфер сверху, иначе легко поймать `STACK_OVERFLOW`.
- **Порядок модификации пакета для WinDivert:**
  1. Сформировать/изменить payload и длину.
  2. Вызвать `patch_ip_length_pre_parse(...)` ДО `WinDivertHelperParsePacket(...)` (иначе WinDivert может неверно разобрать урезанный/фейковый пакет).
  3. Проставить `ip->Length` / `ip6->Length`, `TTL`/`HopLimit`, `tcp->SeqNum`, `tcp->Ack`.
  4. Вызвать `WinDivertHelperCalcChecksums(...)`.
  5. Применять порчу контрольной суммы (`FOOL_BADSUM`: `tcp->Checksum ^= 0xFFFFu`) **строго ПОСЛЕ** `WinDivertHelperCalcChecksums`.
- **Границы буферов и network byte order:** любой парсинг сети (`find_sni`, TLS ClientHello, `tcp_frag_slot_t`, `parse_cidr`, IPv4/IPv6 заголовки) обязан проверять границы ДО чтения байтов. При смешивании host-order и network-order явно используй `ntohl`/`htonl`/`ntohs`/`htons` и комментарии, в каком порядке хранятся поля.
- **Потокобезопасность в `core/`:**
  - Не делай блокирующие/тяжёлые операции (сеть, `Sleep`, длинный I/O) под `AcquireSRWLockExclusive(&g_lock)` или `g_divert_lock`.
  - Не меняй протокол остановки движка (`g_running = 0` → `WinDivertShutdown(..., WINDIVERT_SHUTDOWN_BOTH)` → `WaitForSingleObject(g_thread, ...)` → `WinDivertClose` в потоке движка) без анализа гонки между `engine_stop()` и `engine_thread_proc()`.
  - При вызове `WinDivertSend` проверяй ошибку (`GetLastError()`) и логируй через `LOG_W`/`LOG_E`, не глотая сбои молча на критических ветках.

## 3. Синхронизация стратегий, UI и локализации
- Новая стратегия/флаг в `core/strategy.h` (`desync_method_t`, `fooling_flags_t`, `quic_mode_t`, поля `strategy_t`) должна синхронно поддерживаться в:
  1. `core/engine.c` (`apply_strategy_to_segment` / фильтр `WinDivertOpen`);
  2. `ui_web/cmdline_parser.cpp` (`presets()`, `autoTestCandidates()`, `parse()`, `format()`);
  3. `ui_web/app_backend.cpp` (`AppConfig`, `loadConfig`, `saveConfigLocked`, `handleMessage`);
  4. `ui_web/web/index.html` — UI-контрол и двуязычные строки RU/EN в `I18N`.
- Вся работа с `engine_start`, `engine_stop`, `engine_test_host_https`, `engine_run_diagnostics` должна выполняться вне главного Win32 UI-потока (через `enqueueEngineTask` / `spawnBg` / поток Автоподбора).

## 4. Верификация после правок
- Перед завершением задачи проверяй компиляцию через CMake (Ninja + MSVC Release) и прогон `ctest --test-dir build --output-on-failure`.
- Работу драйвера WinDivert (`WinDivertOpen`, `BypassDPI.exe`) тестируют на Windows x64 с правами Администратора (в проекте под MSVC прописан UAC `requireAdministrator`).
