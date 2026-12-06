# BypassDPI 2.1

Лёгкое Windows-приложение для обхода DPI (Deep Packet Inspection) на уровне драйвера **WinDivert** с ядром на чистом C11, опциональным ускорением горячего пути на **Rust** (`fast-anything`) и интерфейсом на **Qt 6**.

[English](#english) | [Русский](#русский)

---

<a name="русский"></a>
## Что нового в v2.1 (относительно v2.0)

- **Ускорение горячего пути на Rust (`fast-anything`, `bypassdpi_fast.dll`)** с автоматическим fallback на чистый C11 и мгновенным переключением через `FAST_ANYTHING_DISABLE=1`:
  - `hostlist_contains` (хэш-таблица суффиксов доменов): **~55–60x** быстрее;
  - `inspect_tls_client_hello` (совмещённая проверка TLS ClientHello + SNI + hostlist): **~37–45x** быстрее;
  - `ip_range_contains` (таблица первого октета + объединённые CIDR-интервалы `ipset`): **~26–28x** быстрее;
  - `hop_cache_lookup` / `hop_cache_record` (lock-free кэш AutoTTL без блокировок): **~10–16x** быстрее.
- **Оптимизации ядра (`core/`)**: lock-free атомарные счётчики статистики (`Interlocked*64`), однократная сборка фейк-пакетов для всех `repeats`, пропуск лишнего консольного вывода в GUI-процессе.
- **Новые стратегии и обход сложных клиентов (относительно базовой v2.0)**:
  - `Fake+Disorder`, `Fake+Multisplit`, `Fake+Multidisorder`, `Syndata` (фейк-нагрузка на TCP SYN по CIDR-списку `ipset`);
  - Фулинг `BADSUM`, `BADSEQ`, `DATANOACK` и **AutoTTL** (`autottl=delta:min-max`) по входящим `SYN-ACK`;
  - Склейка многосегментных TLS ClientHello (актуально для Discord Desktop / Electron / Post-Quantum Kyber) и режим `--all-domains`;
  - Режимы QUIC / UDP (`Pass`, `Fragment`, `Block`).
- **Интерфейс и автоподбор (`ui/`)**: двуязычный интерфейс **RU / EN**, ускоренный **Автоподбор стратегии** (убраны лишние задержки между кандидатами), импорт/экспорт `cmdline` (в стиле zapret2 / ByeByeDPI) и JSON-профилей, ограничение буфера живых логов до 1000 строк.
- **Тесты и бенчмарки**: добавлены `test_core` (в т.ч. 714 проверок эквивалентности C11 ↔ Rust), `test_cmdline` и `bench_fast_anything`.

## Возможности

- **Ядро на C11 + WinDivert + Rust (`bypassdpi_fast.dll`)**: низкие накладные расходы, поддержка IPv4 и IPv6, работа на уровне пакетов без системных прокси или VPN.
- **Методы десинхронизации TCP**:
  - `Split`, `Disorder`, `Multisplit` (настраиваемое число фрагментов и позиция разреза, включая `midsld`)
  - `Fake`, `Fake+Split`, `Fake+Disorder`, `Fake+Multisplit`, `Fake+Multidisorder`
  - Фулинг пакетов: `BADSUM`, `BADSEQ`, `DATANOACK`
  - **AutoTTL** (`autottl=delta:min-max`) — автоматический расчёт TTL по входящему `SYN-ACK`
  - **Syndata** — ранняя фейковая нагрузка на этапе TCP SYN по целевым IP-диапазонам (`ipset`)
- **Обработка QUIC / UDP**: режимы `Pass`, `Fragment` и `Block`.
- **Автоподбор стратегии (Strategy Finder)**: тестирование кандидатов по целевым доменам и применение лучшей строки в один клик.
- **Профили и командная строка**: импорт и экспорт `cmdline` и профилей (`.json` / `.txt`).
- **Диагностика и журналы**: проверка прав администратора, драйвера WinDivert и системного DNS, плюс живые логи движка.
- **Двуязычный интерфейс**: мгновенное переключение `RU / EN`.

## Требования

- Windows 10 / 11 (x64)
- Права администратора (необходимы для загрузки драйвера WinDivert)
- Для сборки из исходников: Visual Studio 2022 Build Tools (MSVC), CMake, Ninja, Qt 6 (`C:/Qt/6.8.3/msvc2022_64` или `vcpkg`) и опционально Rust/Cargo для `bypassdpi_fast.dll` (`-DENABLE_FAST_ANYTHING=ON`)

## Быстрый старт

1. Скачайте последний архив со страницы [Releases](https://github.com/Vova84848/BypassDPI/releases) и распакуйте его (все DLL, включая `bypassdpi_fast.dll`, `WinDivert.dll`, `WinDivert64.sys` и `Qt6*.dll`, должны оставаться рядом с `BypassDPI.exe`).
2. Запустите `BypassDPI.exe` (программа запросит права администратора через UAC).
3. Выберите пресет или запустите **Автоподбор**, затем нажмите **Включить**.

## Сборка из исходников

```powershell
# С официальным Qt 6 (например, установленным в C:/Qt/6.8.3/msvc2022_64):
cmake -S . -B build -G Ninja `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64

# Либо с vcpkg:
# cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake

cmake --build build --config Release
ctest --test-dir build --output-on-failure
```

Для сборки только C11-ядра, Rust-ускорителя и консольных тестов без Qt 6 передайте `-DBUILD_UI=OFF`.

---

<a name="english"></a>
## What's New in v2.1 (since v2.0)

- **Rust `fast-anything` hot-path acceleration (`bypassdpi_fast.dll`)** with automatic C11 fallback and instant runtime toggle via `FAST_ANYTHING_DISABLE=1`:
  - `hostlist_contains` (domain suffix hash index): **~55–60x** faster;
  - `inspect_tls_client_hello` (fused TLS ClientHello + SNI + hostlist check): **~37–45x** faster;
  - `ip_range_contains` (256-bucket first-octet L1 table + merged CIDR intervals): **~26–28x** faster;
  - `hop_cache_lookup` / `hop_cache_record` (lock-free 4-way AutoTTL cache): **~10–16x** faster.
- **Core engine optimizations (`core/`)**: lock-free 64-bit atomic packet/byte counters, single packet build reused across all fake `repeats`, and skipping dead console `printf` overhead in the GUI build.
- **Expanded DPI bypass & protocol support (since base v2.0)**:
  - `Fake+Disorder`, `Fake+Multisplit`, `Fake+Multidisorder`, and `Syndata` (fake payload on TCP SYN for `ipset` CIDRs);
  - `BADSUM`, `BADSEQ`, `DATANOACK` fooling and **AutoTTL** (`autottl=delta:min-max`) from incoming `SYN-ACK`;
  - Multi-segment TLS ClientHello reassembly (Discord Desktop / Electron / Post-Quantum Kyber) and `--all-domains` mode;
  - QUIC / UDP `Pass`, `Fragment`, and `Block` modes.
- **UI & Strategy Finder (`ui/`)**: instant **RU / EN** switch, faster Strategy Finder (removed redundant inter-candidate sleeps), `cmdline` / JSON profile import & export, and 1000-line capped Live Logs.
- **Tests & Benchmarks**: added `test_core` (including 714 C11 ↔ Rust parity checks), `test_cmdline`, and `bench_fast_anything`.

## Features

- **Pure C11 + WinDivert + optional Rust (`bypassdpi_fast.dll`)**: low overhead, IPv4 & IPv6 support, packet-level DPI desynchronization without system proxies or VPN adapters.
- **TCP Desync Methods (zapret2 / ByeByeDPI style)**:
  - `Split`, `Disorder`, `Multisplit` (configurable fragment count and split position, including `midsld`)
  - `Fake`, `Fake+Split`, `Fake+Disorder`, `Fake+Multisplit`, `Fake+Multidisorder`
  - Packet fooling: `BADSUM`, `BADSEQ`, `DATANOACK`
  - **AutoTTL** (`autottl=delta:min-max`) based on incoming `SYN-ACK` TTL
  - **Syndata** injection on TCP SYN for `ipset` CIDR ranges
- **QUIC / UDP Modes**: `Pass`, `Fragment`, and `Block`.
- **Strategy Finder**: automated probing against target domains to locate a working bypass strategy.
- **Profiles & Command Line**: import/export `cmdline` strings and JSON/text profiles (`.json` / `.txt`).
- **Diagnostics & Live Logs**: background WinDivert/admin/DNS diagnostics and real-time engine logs.
- **Bilingual UI**: instant `RU / EN` language switch.

## Quick Start

1. Download the latest archive from [Releases](https://github.com/Vova84848/BypassDPI/releases) and extract it (keep `bypassdpi_fast.dll`, `WinDivert.dll`, `WinDivert64.sys`, and `Qt6*.dll` next to `BypassDPI.exe`).
2. Run `BypassDPI.exe` (requires Administrator privileges for WinDivert).
3. Pick a preset or run **Auto Test**, then click **Enable**.

## Building from Source

```powershell
# With official Qt 6 (e.g. C:/Qt/6.8.3/msvc2022_64):
cmake -S . -B build -G Ninja `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64

# Or with vcpkg:
# cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake

cmake --build build --config Release
ctest --test-dir build --output-on-failure
```

Pass `-DBUILD_UI=OFF` to build only the C11 core, Rust acceleration DLL, and core tests/benchmarks without Qt 6.
