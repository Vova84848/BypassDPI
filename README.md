# BypassDPI 2.2

Лёгкое автономное Windows-приложение для обхода DPI (Deep Packet Inspection) и блокировок без VPN: ядро на чистом **C11 + WinDivert**, высокоскоростное ускорение и встроенный обход **Telegram** на **Rust** (`bypassdpi_fast.dll`), современный интерфейс на **Qt 6** в стиле Obsidian Glass.

[Русский](#русский) | [English](#english)

---

<a name="русский"></a>
## Быстрый старт (всё в сборе — скачал и запустил)

> **Ничего дополнительно устанавливать не нужно!**
> В архиве со страницы [Releases](https://github.com/Vova84848/BypassDPI/releases) уже собрано всё необходимое: `BypassDPI.exe`, библиотеки Qt 6, системный рантайм Microsoft Visual C++ (`vcruntime140`/`msvcp140`), драйвер `WinDivert` и Rust-модуль `bypassdpi_fast.dll`.

1. Скачай последний архив **`BypassDPI-v2.2-win64.zip`** со страницы [Releases](https://github.com/Vova84848/BypassDPI/releases).
2. Распакуй архив целиком в любую папку (например, `C:\BypassDPI` — все `.dll`, `.sys` и папки рядом с `BypassDPI.exe` должны оставаться вместе).
3. Запусти **`BypassDPI.exe`** и подтверди запрос прав администратора (UAC нужен для драйвера WinDivert).
4. Нажми большую круглую кнопку включения по центру. Если какой-то сайт не открывается на твоём провайдере — нажми **«Подобрать лучший режим»**.
5. Для **Telegram без VPN** перейди во вкладку **Telegram**, включи обход и нажми **«Подключить в Telegram (1 клик)»**.

### Системные требования
- **Windows 10 / 11 (64-bit / x64)**
- **Права администратора** (запрашиваются автоматически при запуске)
- *Примечание про антивирус:* некоторые антивирусы и Windows Defender могут выдавать предупреждение на драйвер `WinDivert64.sys` (он используется во всех DPI-инструментах вроде zapret / GoodbyeDPI). При необходимости добавь папку с программой в исключения.

---

## Что нового в v2.2

- **Новый интерфейс «Obsidian Glass & Emerald»**:
  - Живая круглая кнопка-орб `PowerOrbButton` с мягким свечением и плавной анимацией;
  - Переключатель **Простой / Pro** в шапке окна: новичкам — одна кнопка, автоподбор и Telegram, продвинутым — все флаги, профили, статистика и live-логи;
  - Векторные иконки управления окном, сворачивание в системный трей и автозапуск с Windows (`--minimized`).
- **Встроенный обход Telegram без VPN** (вкладка **Telegram**):
  - Нативный асинхронный SOCKS5 → WebSocket прокси на Rust (`wss://kws*.web.telegram.org/apiws`) с поддержкой `obfuscated2`, пулом прогретых соединений и обходом заблокированных маршрутов DC2/DC4;
  - Подключение в 1 клик (`tg://socks`) для Telegram Desktop, AyuGram, 64Gram, Unigram;
  - **Раздача на телефон по домашнему Wi-Fi** (iPhone / Android) с логином/паролем, автоматическим правилом брандмауэра и **QR-кодом** для мгновенного сканирования;
  - Поддержка голосовых звонков Telegram (UDP-порты `596–599`, `1400`) через WinDivert.
- **215 популярных заблокированных и замедленных доменов из коробки**:
  - YouTube, Discord, Telegram, Instagram, X/Twitter, Facebook, Threads, Twitch, Spotify, SoundCloud, Steam/игровые сервисы, ChatGPT/Claude/Gemini/GitHub Copilot, Notion, Figma, Canva, Medium, Rutracker и др.
- **Честный параллельный Автоподбор**:
  - Проверка сразу в 6 потоков с предварительным замером **Baseline (без обхода)**;
  - 4 набора проверок: **Стандартный (10 сайтов)**, **Полный (16 сайтов)**, **YouTube + Discord (6 сайтов)** и **Свой список**;
  - Честный рейтинг `N/M (%)` со списком конкретных недоступных доменов и корректной проверкой TLS-ответов `200..499`.
- **Безопасная работа на мобильной раздаче (CGNAT / хотспот)**:
  - `SYNDATA` строго ограничен целевым `ipset`, а дефолтный универсальный профиль не ломает обычные сайты и мобильные сети.
- **Ускорение горячего пути на Rust (`bypassdpi_fast.dll`)**:
  - До **~60x** ускорения проверки доменов, **~45x** для TLS SNI, **~28x** для CIDR `ipset`, **~16x** для lock-free AutoTTL кэша, с автоматическим fallback на чистый C11 (`FAST_ANYTHING_DISABLE=1`).

---

## Сборка из исходников (только для разработчиков)

Если ты просто хочешь пользоваться программой — **собирать ничего не нужно**, просто скачай готовый ZIP в [Releases](https://github.com/Vova84848/BypassDPI/releases).

Для сборки из кода понадобятся: Visual Studio 2022 Build Tools (MSVC x64), CMake, Ninja, Qt 6 (`6.8+`) и Rust/Cargo (опционально, для `bypassdpi_fast.dll`).

```powershell
# С официальным Qt 6 (например, C:/Qt/6.8.3/msvc2022_64):
cmake -S . -B build -G Ninja `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64

# Либо с vcpkg:
# cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake

cmake --build build --config Release
ctest --test-dir build --output-on-failure
```

Для сборки только C11-ядра, Rust-ускорителя и консольных тестов без Qt 6 передай `-DBUILD_UI=OFF`.

---

<a name="english"></a>
## Quick Start (All-in-One Portable — Download & Run)

> **No extra installation required!**
> The release archive on [Releases](https://github.com/Vova84848/BypassDPI/releases) is 100% self-contained: `BypassDPI.exe`, Qt 6 libraries, Microsoft Visual C++ Runtime (`vcruntime140`/`msvcp140`), `WinDivert` driver, and the Rust `bypassdpi_fast.dll` module are all bundled.

1. Download **`BypassDPI-v2.2-win64.zip`** from [Releases](https://github.com/Vova84848/BypassDPI/releases).
2. Extract the entire archive into any folder (keep all `.dll`, `.sys`, and subfolders next to `BypassDPI.exe`).
3. Run **`BypassDPI.exe`** and accept the Administrator UAC prompt (required to load WinDivert).
4. Click the central circular power button — or run **Auto Test** to automatically find the best strategy for your ISP.
5. For **Telegram without VPN**, open the **Telegram** tab, enable the bypass, and click **Connect in Telegram (1-click)**.

### Requirements
- **Windows 10 / 11 (x64)**
- **Administrator privileges** (requested automatically via UAC)

## What's New in v2.2

- **Obsidian Glass & Emerald UI**: animated `PowerOrbButton`, **Simple / Pro** mode switch, crisp vector window controls, system tray, and Windows autostart (`--minimized`).
- **Built-in Telegram Bypass (No VPN)**: native Rust async SOCKS5 → WebSocket proxy (`wss://kws*.web.telegram.org/apiws`) with `obfuscated2`, pre-warmed connection pool, 1-click `tg://socks` setup, Wi-Fi QR-code sharing for iPhone/Android, and WinDivert UDP support for Telegram Voice calls.
- **215 Preconfigured Domains**: YouTube, Discord, Telegram, Instagram, X, Twitch, Spotify, SoundCloud, gaming & AI/dev services out of the box.
- **Parallel Honest AutoTest**: 6-thread parallel benchmarking with Baseline check, 4 test suites (Standard 10 / Full 16 / YouTube+Discord / Custom), and exact `N/M (%)` per-host diagnostics.
- **Mobile Hotspot / CGNAT-Safe Defaults**: `SYNDATA` strictly scoped to `ipset` CIDRs.
- **Rust `fast-anything` Acceleration (`bypassdpi_fast.dll`)**: up to 60× faster domain matching, 45× TLS ClientHello/SNI inspection, 28× CIDR matching, and 16× lock-free AutoTTL cache with seamless C11 fallback (`FAST_ANYTHING_DISABLE=1`).

## Building from Source

```powershell
cmake -S . -B build -G Ninja `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_PREFIX_PATH=C:/Qt/6.8.3/msvc2022_64

cmake --build build --config Release
ctest --test-dir build --output-on-failure
```

Pass `-DBUILD_UI=OFF` to build only the C11 core, Rust DLL, and core unit tests without Qt 6.
