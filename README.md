# BypassDPI 2.0

Лёгкое Windows-приложение для обхода DPI (Deep Packet Inspection) на уровне драйвера **WinDivert** с ядром на чистом C11 и интерфейсом на Qt 6.

[English](#english) | [Русский](#русский)

---

<a name="русский"></a>
## Возможности

- **Ядро на чистом C11 + WinDivert**: низкие накладные расходы, поддержка IPv4 и IPv6, фрагментация и обход без установки системных прокси или VPN.
- **Методы десинхронизации TCP (в духе zapret2 / ByeByeDPI)**:
  - `Split`, `Disorder`, `Multisplit` (настраиваемое число фрагментов и позиция разреза, включая `midsld`)
  - `Fake`, `Fake+Split`, `Fake+Disorder`, `Fake+Multisplit`, `Fake+Multidisorder`
  - Фулинг пакетов: `BADSUM`, `BADSEQ`, `DATANOACK`, `MD5SIG`
  - **AutoTTL** (`autottl=delta:min-max`) — автоматический подбор TTL фейковых пакетов по входящему SYN-ACK
  - **Syndata** — отправка ранней фейковой полезной нагрузки на этапе TCP SYN
- **Обработка QUIC / UDP**: режимы `Pass`, `Fragment` и `Block`.
- **Автоподбор стратегии (Strategy Finder)**: проверка кандидатов против целевых доменов и сохранение рабочей конфигурации.
- **Профили и командная строка**: импорт и экспорт стратегий в формате `cmdline` (совместимом с ключевыми флагами ByeByeDPI / zapret2) и JSON-профилей (`.json` / `.txt`).
- **Диагностика и журналы**: фоновая проверка драйвера WinDivert, прав администратора и системного DNS (`127.0.0.1` / `1.1.1.1`), а также просмотр логов движка в реальном времени.
- **Двуязычный интерфейс**: мгновенное переключение `RU / EN`.

## Требования

- Windows 10 / 11 (x64)
- Права администратора (необходимы для загрузки драйвера WinDivert)
- Установленные зависимости для сборки (если собираете из исходников): Visual Studio 2022 Build Tools (MSVC), CMake, Ninja, Qt 6 через `vcpkg`

## Быстрый старт

1. Скачайте последний релиз со страницы [Releases](https://github.com/Vova84848/BypassDPI/releases) и распакуйте архив.
2. Запустите `BypassDPI.exe` (приложение запросит права администратора через UAC).
3. Выберите пресет или запустите **Подбор стратегии**, затем нажмите **Подключиться**.

## Сборка из исходников

```powershell
cmake -B build -G Ninja `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake

cmake --build build --config Release
ctest --test-dir build --output-on-failure
```

---

<a name="english"></a>
## Features

- **Pure C11 + WinDivert Core**: low overhead, IPv4 & IPv6 support, packet-level DPI desynchronization without system proxies or VPN adapters.
- **TCP Desync Methods (zapret2 / ByeByeDPI style)**:
  - `Split`, `Disorder`, `Multisplit` (configurable fragment count and split position, including `midsld`)
  - `Fake`, `Fake+Split`, `Fake+Disorder`, `Fake+Multisplit`, `Fake+Multidisorder`
  - Packet fooling: `BADSUM`, `BADSEQ`, `DATANOACK`, `MD5SIG`
  - **AutoTTL** (`autottl=delta:min-max`) based on incoming SYN-ACK TTL
  - **Syndata** injection on TCP SYN
- **QUIC / UDP Modes**: `Pass`, `Fragment`, and `Block`.
- **Strategy Finder**: automated probing against target domains to locate a working bypass strategy.
- **Profiles & Command Line**: import/export `cmdline` strings and JSON/text profiles (`.json` / `.txt`).
- **Diagnostics & Live Logs**: background WinDivert/admin/DNS diagnostics and real-time engine logs.
- **Bilingual UI**: instant `RU / EN` language switch.

## Quick Start

1. Download the latest archive from [Releases](https://github.com/Vova84848/BypassDPI/releases) and extract it.
2. Run `BypassDPI.exe` (requires Administrator privileges for WinDivert).
3. Pick a preset or run **Strategy Finder**, then click **Connect**.

## Building from Source

```powershell
cmake -B build -G Ninja `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake

cmake --build build --config Release
ctest --test-dir build --output-on-failure
```
