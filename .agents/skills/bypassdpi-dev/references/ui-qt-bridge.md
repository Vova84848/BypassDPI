# UI, Qt6 & C/C++ Bridge Reference (`BypassDPI-2.0`)

Справочник по слою `ui/` и связке C++17 / Qt 6 с C-ядром `core/`.

## 1. Потоки и жизненный цикл

В приложении могут одновременно существовать до 3 типов потоков:
1. **GUI Thread (Main):** `MainWindow` и все страницы (`DashboardPage`, `AutoTestPage`, `SettingsPage`, `LogsPage`, `DiagnosticsPage`). Любая работа с виджетами — строго здесь.
2. **Worker Thread (`m_workerThread` в `MainWindow`):** сюда через `moveToThread` перенесён `EngineWorker` ([ui/worker.cpp](../../../../ui/worker.cpp)). Управляет `engine_start()`, `engine_stop()`, `applySettings()`, и раз в 500 мс по `QTimer m_pollTimer` опрашивает `engine_is_running()` + `engine_get_stats()`.
3. **Engine Thread (`CreateThread` в `core/engine.c`):** крутит `WinDivertRecv`, вызывает `LOG_*` → `logger_log()` → `engineLogTrampoline()` в `ui/worker.cpp`.
4. **Поток автотеста (`AutoTestWorker`):** прогоняет `defaultCandidates()`, стартуя/останавливая движок и вызывая `engine_test_host_https()`.

### Важные правила на границе потоков
- **`g_loggingTarget` в `ui/worker.cpp`:** `engineLogTrampoline` вызывается из C-потока движка `engine_thread_proc` и дёргает `emit g_loggingTarget->logMessage(...)`. При модификации `EngineWorker` убедись, что движок полностью остановлен (`stop()` → `WaitForSingleObject`) ДО обнуления `g_loggingTarget` и удаления объекта, а соединение `EngineWorker::logMessage` → `LogsPage` использует queued delivery (auto connection между разными потоками).
- **Отмена автотеста:** `AutoTestWorker::requestCancel()` выставляет `std::atomic<bool> m_cancelRequested`; внутренние циклы `AutoTestWorker::runFullTest` проверяют флаг на каждой стратегии и каждом домене, а перед выходом обязательно восстанавливают `engine_set_hostlist(savedHostlist)` и вызывают `engine_stop()`.
- **Блокирующие C-вызовы:** `engine_test_host_https` (WinInet) и `engine_run_diagnostics` (`WinDivertOpen`) нельзя вызывать из слотов, привязанных к GUI-потоку.

## 2. Единый источник истины для стратегий (`strategy_t` ↔ CLI ↔ UI)

При добавлении или изменении стратегии/параметра проверь все 4 места:

1. **`core/strategy.h`:** enum, структура `strategy_t`, `strategy_preset_*()`.
2. **`ui/strategycmdline.cpp`:**
   - `StrategyCmdline::presets()` — отображаемое имя + CLI-строка (флаги `--dpi-desync=...`, `--dpi-desync-split-pos=...`, `--dpi-desync-fragments=...`, `--dpi-desync-ttl=...`, `--dpi-desync-autottl=...`, `--dpi-desync-fooling=...`, `--dpi-desync-repeats=...`, `--quic=...`, `--syndata`, `--all-domains`);
   - `StrategyCmdline::presetStrategy(int)` — индекс обязан совпадать с порядком в `presets()`;
   - `StrategyCmdline::parse(...)` и `StrategyCmdline::format(...)` — round-trip должен сохранять все поля `strategy_t`.
3. **`ui/worker.cpp`:**
   - `EngineWorker::rebuildFromPreset()` — накладывает UI-поля (`m_fakeTtl`, `m_repeats`, `m_fragmentCount`, `m_foolingMode`, `m_quicMode`, `m_autoTtlDelta`, `m_splitPos`, `m_allDomains`, `m_syndataOnSyn`);
   - `EngineWorker::setCustomCmdline()` — обновляет все кэшированные поля `EngineWorker` из распарсенного `strategy_t`.
4. **`ui/autotestworker.cpp` + `profiles/default.json`:**
   - при добавлении перспективной стратегии для подбора добавь её в `AutoTestWorker::defaultCandidates()`.

## 3. Стандарты Qt6 UI

- **Двуязычие (`ui/i18n.h`):** все видимые пользователю подписи, тултипы, заголовки таблиц, сообщения об ошибках писать через `L("Русский", "English")` и обновлять в `retranslateUi()`, подписанном на `&I18n::languageChanged`.
- **Тёмная тема и карточки:** `MainWindow` использует `Qt::FramelessWindowHint` + кастомный `WM_NCHITTEST` (resize за края 6px) + `kStyleSheet` (`#0A0D14`, `#0F131C`, `#131824`, `#Card`, `#CardTitle`). Новые страницы должны вписываться в эту палитру и стиль карточек.
- **QSettings:** настройки сохраняются под `QSettings("BypassDPI", "BypassDPI")`; при смене ключей сохраняй обратную совместимость со старыми сохранёнными профилями.
- **Кодировка:** для MSVC/MinGW в `CMakeLists.txt` включён UTF-8 (`/utf-8` / `-finput-charset=UTF-8`). Сохраняй все `.c`/`.cpp`/`.h` файлы в UTF-8 (без BOM для чистого C11).
