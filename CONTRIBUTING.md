# Contributing to BypassDPI

Спасибо за интерес к развитию **BypassDPI**! Помочь проекту можно не только кодом, но и отчётами о рабочих стратегиях для твоего провайдера.

---

## 1. Поделиться рабочей стратегией (без программирования)

Если Автоподбор нашёл рабочую стратегию на твоём провайдере (или какой-то сервис не пробивается), открой [**ISP Report**](https://github.com/Vova84848/BypassDPI/issues/new?template=isp_report.yml) и приложи скриншот таблицы «Автоподбор». Это помогает улучшать пресеты по умолчанию.

---

## 2. Архитектура репозитория

Проект строго разделён на независимые слои:

| Папка | Технологии | Назначение |
| --- | --- | --- |
| `core/` | **Чистый C11** + Win32 + WinDivert + embedded Lua 5.4.7 | Сетевое ядро, парсер TLS/QUIC/HTTP, стратегии обхода DPI, NRPT/DoH, Lua-движок. **Никакого C++ или STL внутри `core/`.** |
| `ui_web/` | **C++17** + Win32 + Edge WebView2 + `nlohmann/json` | Лёгкий интерфейс (без Qt6), системный трей, служба Windows (`--service`), автообновление. Взаимодействует с ядром только через `core/*.h` (без `<windivert.h>`). |
| `fast_ports/bypassdpi_fast/` | **Rust (`cdylib`)** | Ускорение горячих путей + встроенный Telegram WebSocket/SOCKS5 прокси (TCP + UDP ASSOCIATE). |
| `scripts/` | **Lua 5.4** | Встроенные и пользовательские хуки обхода DPI. |
| `tests/` | **C11 / C++17 / Rust** | Модульные тесты (`test_core`, `test_web_backend`, `fast_anything_bench`, `rust_fast_tests`). |

---

## 3. Локальная сборка и тесты (Windows x64)

### Требования
- **Visual Studio 2022 Build Tools** (MSVC x64)
- **CMake 3.21+** и **Ninja**
- **Rust / Cargo** (`x86_64-pc-windows-msvc`)

Зависимости `WinDivert`, `Lua 5.4.7`, `WebView2 SDK` и `nlohmann/json` уже находятся в репозитории (`lib/`, `third_party/`).

### Команды сборки (из *x64 Native Tools Command Prompt for VS 2022*)

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
cpack --config build/CPackConfig.cmake -B dist
```

---

## 4. Правила для Pull Request

1. **Чистота слоёв:** не добавляй C++/STL в `core/` и не подключай `<windivert.h>` в `ui_web/`.
2. **Синхронизация стратегий:** если добавляется новый флаг или стратегия в `core/strategy.h`, обнови:
   - `core/engine.c`
   - `ui_web/cmdline_parser.cpp` (`presets()`, `autoTestCandidates()`, `parse()`, `format()`)
   - `ui_web/app_backend.cpp`
   - `ui_web/web/index.html` (UI + двуязычный словарь `I18N` RU/EN)
3. **Безопасность пакетов:** проверяй границы буферов до чтения, вызывай `patch_ip_length_pre_parse` до `WinDivertHelperParsePacket`, а порчу чексуммы (`FOOL_BADSUM`) — строго после `WinDivertHelperCalcChecksums`.
4. **Проверка перед PR:** убедись, что Release-сборка чиста и `ctest --test-dir build --output-on-failure` проходит на **100%**.
