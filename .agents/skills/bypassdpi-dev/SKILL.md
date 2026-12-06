---
name: bypassdpi-dev
description: >-
  Use this skill when designing, writing, modifying, debugging, or reviewing C11,
  Win32/WinDivert, CMake, or C++17/Qt6 code in the BypassDPI 2.0 repository —
  including new DPI bypass strategies, TLS/QUIC packet parsing, threading and locking,
  WinDivert filters, CLI/profile parsing, autotest logic, and Qt UI pages.
---

# BypassDPI 2.0 — Engineering Skill

Практическое руководство для разработки новых фич, исправления багов и ревью кода в `BypassDPI-2.0`.

## Карта проекта

- **Ядро (`core/`, C11):**
  - [core/strategy.h](../../../core/strategy.h) — enum'ы (`desync_method_t`, `fooling_flags_t`, `quic_mode_t`), структура `strategy_t` и inline-пресеты `strategy_preset_*()`.
  - [core/engine.h](../../../core/engine.h) — публичное C API: `engine_start/stop/is_running/get_stats`, `engine_set_hostlist`, `engine_set_ip_ranges`, `engine_run_diagnostics`, `engine_test_host_https`, `engine_resolve_host_ipv4`.
  - [core/engine.c](../../../core/engine.c) — поток WinDivert (`engine_thread_proc`), AutoTTL (`hop_cache_*`), склейка 2-сегментных TLS ClientHello (`tls_frag_slot_t`), разбор SNI (`find_sni`), генерация фейков/сплитов/мультисплитов/фрагментов QUIC.
  - [core/logger.h](../../../core/logger.h), [core/logger.c](../../../core/logger.c) — потокобезопасный логгер (`LOG_D/I/S/W/E`) с `SRWLOCK g_callback_lock`.
- **Интерфейс и обвязка (`ui/`, C++17 + Qt 6):**
  - [ui/worker.h](../../../ui/worker.h), [ui/worker.cpp](../../../ui/worker.cpp) — `EngineWorker` в отдельном `QThread` (управляет движком, опрашивает статистику раз в 500 мс, держит `engineLogTrampoline`).
  - [ui/autotestworker.h](../../../ui/autotestworker.h), [ui/autotestworker.cpp](../../../ui/autotestworker.cpp) — автоподбор стратегий (`defaultCandidates()`, базовая проверка `example.com`, отмена через `std::atomic<bool>`).
  - [ui/strategycmdline.h](../../../ui/strategycmdline.h), [ui/strategycmdline.cpp](../../../ui/strategycmdline.cpp) — парсинг/форматирование `--dpi-desync=...` и JSON-профили (`profiles/default.json`).
  - [ui/mainwindow.cpp](../../../ui/mainwindow.cpp) + `ui/pages/` + `ui/widgets/` — frameless-окно на Qt 6, страницы и двуязычный UI (`I18n` / `L("RU", "EN")`).
- **Сборка:** [CMakeLists.txt](../../../CMakeLists.txt) — `core` (C11 static) + `ui` (C++17 static, `Qt6::Core Gui Widgets Svg`) + `BypassDPI` (`WIN32`, `requireAdministrator` в MSVC).

## Обязательные справочники (читай перед правкой соответствующего слоя)

- Перед правкой пакетов, фильтров, буферов, потоков или локов в `core/` прочти:
  [Core & WinDivert Reference](./references/core-windivert.md)
- Перед правкой `EngineWorker`, `AutoTestWorker`, `StrategyCmdline`, страниц или сигналов/слотов в `ui/` прочти:
  [UI, Qt6 & C/C++ Bridge Reference](./references/ui-qt-bridge.md)

## Пошаговый алгоритм добавления новой фичи или стратегии

### Сценарий A: Новая DPI-стратегия или параметр `strategy_t`
1. Прочти [Core & WinDivert Reference](./references/core-windivert.md).
2. Расширь `core/strategy.h` (`desync_method_t` / `fooling_flags_t` / поля `strategy_t` / preset-функции) с сохранением совместимости C11 и дефолтной инициализации во всех `strategy_preset_*()`.
3. Если стратегия требует новых пакетов (например TCP SYN, ACK, входящих ответов, иных портов кроме 443), обнови выбор строки `filter` в `engine_thread_proc()` в `core/engine.c`.
4. Реализуй обработку в `apply_strategy_to_segment()` (и при необходимости в `engine_thread_proc()`), строго соблюдая порядок:
   - проверка длин и границ (`MAX_PACKET = 65535`);
   - `patch_ip_length_pre_parse` -> `WinDivertHelperParsePacket` -> изменение заголовков/SeqNum/TTL -> `WinDivertHelperCalcChecksums` -> `FOOL_BADSUM` XOR.
5. Синхронизируй UI-слой (см. [UI & Qt6 Reference](./references/ui-qt-bridge.md)):
   - `StrategyCmdline::parse()` / `format()` / `presets()` / `presetStrategy()` в `ui/strategycmdline.cpp`;
   - `EngineWorker::rebuildFromPreset()` / `applySettings()` / `setCustomCmdline()` в `ui/worker.cpp`;
   - `AutoTestWorker::defaultCandidates()` в `ui/autotestworker.cpp`;
   - контролы и `retranslateUi()` в `ui/pages/settingspage.cpp` / `dashboardpage.cpp`.

### Сценарий B: Многопоточная правка или работа с сетью (`Win32` / `Qt`)
1. Проверь владение данными и поток-вызыватель (GUI thread / `m_workerThread` / `engine_thread_proc` / поток автотеста).
2. В `core/`:
   - не держи `g_lock` при сетевых операциях или тяжёлом логировании;
   - не вкладывай несколько `uint8_t buf[MAX_PACKET]` (64 КБ) на стек потока `CreateThread`;
   - помни, что `g_tls_slots`, `g_hop_cache` и `g_quic_warning_logged` могут сбрасываться при рестарте движка в `engine_start()`.
3. В `ui/`:
   - никогда не зови `engine_test_host_https`, `engine_run_diagnostics`, `engine_stop` (с `WaitForSingleObject` до 3 с) в главном GUI-потоке;
   - любые данные из `engineLogTrampoline` (поток `engine_thread_proc`) передавай в UI только через queued-сигналы Qt; следи за временем жизни `g_loggingTarget`.

### Сценарий C: Новая страница, пресет или диагностика в UI
1. Следуй стилю frameless-карточек (`QFrame#Card`, `CardTitle`) из `ui/mainwindow.cpp`.
2. Все строки оберни в `L("...", "...")` и обнови метод `retranslateUi()` (иначе переключатель `RU / EN` в шапке сломает консистентность страницы).
3. Если добавляешь новую иконку в `icons/`, зарегистрируй пару `<name>.svg` и `<name>-active.svg` в `icons.qrc`.

## Проверка и сборка

1. **Сборка из директории build:**
   ```powershell
   cmake --build "c:\Project\BypassDPI-2.0\build" --config Release
   ```
   Если реконфигурация CMake падает из-за отсутствующего `C:/vcpkg/scripts/buildsystems/vcpkg.cmake` (или другого пути к `Qt6`), укажи актуальный `-DCMAKE_PREFIX_PATH=<путь_к_Qt6>` или toolchain-файл при настройке, а не ломай существующий `CMakeLists.txt`.
2. **Что проверять после сборки:**
   - Нет предупреждений/ошибок по `C11` vs `C++17` (особенно `extern "C"`, касты указателей `void*`, макросы Win32).
   - В `BypassDPI.exe` / выходном каталоге на месте `WinDivert.dll`, `WinDivert64.sys`, `profiles/`, `platforms/`, `styles/`, `iconengines/`.
   - Если правилась логика перехвата/десинка или диагностики — тестировать запуск строго от имени Администратора на Windows x64 и проверять оба режима: включённый `hostlist` и `all_domains`.
