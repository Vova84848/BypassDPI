# BypassDPI 3.0

Сверхлёгкое автономное Windows-приложение для обхода DPI (Deep Packet Inspection) и блокировок без VPN:
- **Ядро на чистом C11 + WinDivert** с техниками **zapret2** (`HostFakeSplit`, `FakedDisorder + SeqOvl`, `WSSize`, `BadTS`, `Circular Auto-Bypass`);
- **Встроенная безопасная песочница Lua 5.4.7** для кастомных хуков;
- **Rust-ускоритель и встроенный Telegram WS Proxy** (`bypassdpi_fast.dll`);
- **Нативный Win32 + Microsoft Edge WebView2 интерфейс** — **ноль Qt DLL**, вся папка весит ~2.5 МБ (архив ~1.2 МБ), а в системном трее программа потребляет всего **~5 МБ RAM**!

[Русский](#русский) | [English](#english)

---

<a name="русский"></a>
## Быстрый старт (всё в сборе — скачал и запустил)

> **Ничего сложного устанавливать не нужно!**
> В архиве со страницы [Releases](https://github.com/Vova84848/BypassDPI/releases) уже собрано всё необходимое: `BypassDPI.exe`, драйвер `WinDivert`, Rust-модуль `bypassdpi_fast.dll`, библиотеки Microsoft Visual C++ (`vcruntime140`/`msvcp140`), готовые Lua 5.4 скрипты (`scripts/`) и профиль.

1. Скачай **`BypassDPI-v3.0-win64.zip`** со страницы [Releases](https://github.com/Vova84848/BypassDPI/releases).
2. Распакуй архив целиком в любую папку (например, `C:\BypassDPI` — все `.dll`, `.sys` и папки `scripts/` рядом с `BypassDPI.exe` должны оставаться вместе).
3. Запусти **`BypassDPI.exe`** и подтверди запрос прав администратора (UAC нужен для драйвера WinDivert).
4. Нажми большую круглую кнопку включения по центру или **«Подобрать лучший режим»** — умный Автоподбор 3.0 сам найдёт идеальную стратегию для твоего провайдера.
5. Для **Telegram без VPN** открой вкладку **Telegram**, включи прокси и нажми **«Подключить в Telegram (1 клик)»**.

### Системные требования
- **Windows 10 / 11 (64-bit / x64)**
- **Права администратора** (запрашиваются автоматически при запуске)
- **Microsoft Edge WebView2 Runtime** — уже предустановлен в Windows 11 и обновлённой Windows 10. Если на старой сборке Windows 10 появится сообщение о его отсутствии, скачай официальный [WebView2 Evergreen Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).
- *Примечание про антивирус:* некоторые антивирусы и Windows Defender могут реагировать на драйвер `WinDivert64.sys` (используется во всех DPI-утилитах вроде zapret / GoodbyeDPI). При необходимости добавь папку с программой в исключения.

---

## Что нового в v3.0

- **Ультралёгкая архитектура без Qt 6 (в 12× легче v2.2!):**
  - Интерфейс переписан на чистый **Win32 + WebView2** с вшитым фронтендом (`BypassDPI.exe` весит всего **~860 КБ**);
  - **Режим экономии памяти в трее (~5 МБ RAM):** через 3 секунды после сворачивания в трей WebView2 полностью выгружается, а обход и Telegram-прокси продолжают работать в фоне. При автозапуске `--minimized` браузерный движок вообще не стартует до открытия окна.
- **6 авторских профилей стиля (стеклянный дизайн + живые сцены):**
  - **Тёмный · Изумруд**, **Светлый · Фарфор** (с автопереключением DWM-рамки Windows), **Фиолетовый · Космос**, **Аниме · Сакура 🌸** (ветки цветущей сакуры на панелях, Фудзи, тории и падающие лепестки), **Киберпанк · Неон ⚡** и **Океан · Волны**;
  - Встроенные интерактивные подсказки **`?`** простым языком для каждого параметра, DoH-сервера и базы блокировок.
- **Техники нового поколения (`zapret2`):**
  - `HostFakeSplit` (прикрытие `ya.ru` / `vk.com` / `ozon.ru`), `FakedSplit`, `FakedDisorder + SeqOvl` (против 16 КБ троттлинга), `WSSize`, `UDPLen`, `WG Obfs` (маскировка WireGuard / игровых UDP), `BadTS (PAWS)`;
  - Динамические TLS-фейки (`rnd` + `dupsid` + `rndsni`) на каждое соединение;
  - **Circular Auto-Bypass** — самообучающийся автоперебор 6 стратегий по каждому домену при `TCP RST` или ретрансмите.
- **Встроенная песочница Lua 5.4.7:**
  - 4 готовых скрипта в папке `scripts/` + редактор с применением на лету;
  - Строгая песочница: жёсткий лимит 4 МБ RAM, лимит инструкций от зависаний, полностью удалены `os`, `io`, `package`, `debug` и загрузка байткода.
- **Умный Автоподбор 3.0:**
  - 22 современные стратегии (`zapret2` проверяются первыми);
  - Закреплённая строка **Baseline (Без обхода)** + красные маркеры заблокированных сайтов + чтение до **48 КБ** реального трафика (включая YouTube 100KB CDN);
  - Точные коды ошибок в ячейках (`DNS`, `16KB`, `RST`, `TIME`, `RDIR`, `TLS`), 2-этапное ускорение в **2–3×**, честный рейтинг по реально разблокированным сайтам, **быстрый стоп при 100%** и автосортировка победителей вверх.
- **Telegram без VPN + базы блокировок в 1 клик:**
  - Rust SOCKS5 → WebSocket прокси + SOCKS5 UDP (стикеры, эмодзи, голосовые звонки), тест DC1–DC5, свой Cloudflare Worker и Wi-Fi раздача на iPhone/Android с QR-кодом;
  - 268 встроенных доменов + загрузка в 1 клик **AntiFilter Community**, **Full RKN Registry**, **AntiFilter IP Subnets** и **Wildtuna Gist IP** + 6 DoH-серверов (включая Comss / Xbox-DNS / Malw для AI без VPN).

---

## Сборка из исходников (только для разработчиков)

Qt 6 больше **не требуется**! Нужны только: Visual Studio 2022 Build Tools (MSVC x64), CMake, Ninja и Rust/Cargo (для `bypassdpi_fast.dll`). WebView2 SDK, Lua 5.4.7 и `nlohmann/json` уже находятся в `third_party/`.

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

---

<a name="english"></a>
## Quick Start (All-in-One Portable — Download & Run)

> **Self-contained portable bundle (~1.2 MB zip, zero Qt DLLs)!**
> Everything is included in the [Releases](https://github.com/Vova84848/BypassDPI/releases) archive: `BypassDPI.exe`, `WinDivert`, Rust `bypassdpi_fast.dll`, Visual C++ runtime DLLs (`vcruntime140`/`msvcp140`), Lua 5.4.7 scripts, and default profiles.

1. Download **`BypassDPI-v3.0-win64.zip`** from [Releases](https://github.com/Vova84848/BypassDPI/releases).
2. Extract all files into any folder (keep `.dll`, `.sys`, and `scripts/` next to `BypassDPI.exe`).
3. Run **`BypassDPI.exe`** and accept the Administrator UAC prompt.
4. Click the Power Orb — or run **Smart Auto-Test 3.0** to find the best strategy for your ISP.
5. Open the **Telegram** tab for 1-click Telegram WS Proxy + Wi-Fi QR sharing.

### Requirements
- **Windows 10 / 11 (x64)** + **Administrator privileges** (UAC)
- **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 11 and modern Windows 10; if missing on older Windows 10, install the official [WebView2 Evergreen Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)).

## What's New in v3.0

- **Zero-Qt Native Win32 + WebView2 UI (~12× smaller than v2.2):** `BypassDPI.exe` is ~860 KB and automatically unloads WebView2 3 seconds after minimizing to tray (**~5 MB RAM in tray**).
- **6 Bespoke Glassmorphism Themes:** Obsidian Emerald, Porcelain Light, Amethyst Nebula, Sakura Anime (with cherry blossom branches & depth-blurred petals), Cyberpunk Neon, and Nordic Ocean + interactive **`?`** tooltips for every setting & DoH server.
- **`zapret2` Evasion Engine:** `HostFakeSplit`, `FakedSplit`, `FakedDisorder + SeqOvl`, `WSSize`, `UDPLen`, `WG Obfs`, `BadTS (PAWS)`, dynamic TLS fakes (`rnd`/`dupsid`/`rndsni`), and per-domain **Circular Auto-Bypass**.
- **Sandboxed Lua 5.4.7 Engine:** 4 ready scripts in `scripts/`, 4 MB hard RAM cap, instruction-limit guard, and stripped `os`/`io`/`package`/`debug`.
- **Smart Auto-Test 3.0:** 22 strategies (`zapret2` first), pinned Baseline row, 48 KB real payload probing (16 KB throttle detection), exact failure codes (`DNS`, `16KB`, `RST`, `TIME`, `RDIR`, `TLS`), 2-stage 2–3× speedup, blocked-first ranking, fast-stop at 100%, and auto-sorting.
- **Telegram WS Proxy + 1-Click Blocklists:** Rust async SOCKS5/WS + UDP calls, DC1–DC5 probe, Wi-Fi QR code, 268 built-in domains + AntiFilter / RKN / Wildtuna Gist loaders.

## Building from Source

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```
