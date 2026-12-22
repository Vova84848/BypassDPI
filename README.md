<div align="center">

<img src="docs/logo.png" alt="BypassDPI Logo" width="88" height="88" />

# BypassDPI

**Сверхлёгкое Windows-приложение для обхода DPI, QUIC/HTTP3, DNS-блокировок и Telegram без VPN**

[![CI (Windows x64)](https://github.com/Vova84848/BypassDPI/actions/workflows/ci.yml/badge.svg)](https://github.com/Vova84848/BypassDPI/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Vova84848/BypassDPI?color=10b981&label=Release)](https://github.com/Vova84848/BypassDPI/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Vova84848/BypassDPI/total?color=06b6d4&label=Downloads)](https://github.com/Vova84848/BypassDPI/releases)
[![Windows x64](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?logo=windows)](https://github.com/Vova84848/BypassDPI/releases/latest)
[![Telegram](https://img.shields.io/badge/Telegram-@hex__0x00x-26A5E4?logo=telegram)](https://t.me/hex_0x00x)
[![License: MIT](https://img.shields.io/github/license/Vova84848/BypassDPI?color=64748b)](LICENSE)

[**⬇ Скачать последний релиз (.zip)**](https://github.com/Vova84848/BypassDPI/releases/latest) · [**🌐 Отчёт по провайдеру**](https://github.com/Vova84848/BypassDPI/issues/new?template=isp_report.yml) · [**🐞 Сообщить о баге**](https://github.com/Vova84848/BypassDPI/issues/new?template=bug_report.yml) · [**✈ Telegram-канал**](https://t.me/hex_0x00x)

[Интерфейс](#интерфейс) · [Преимущества](#чем-bypassdpi-лучше-bat-сборок) · [Быстрый старт](#русский) · [Архитектура](#архитектура) · [Безопасность](#безопасность-антивирусы-и-virustotal) · [Changelog](CHANGELOG.md) · [English](#english)

</div>

---

## Интерфейс

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/dashboard-sakura.png" alt="Главная — тема Аниме Сакура" />
      <p align="center"><sub><b>Главная (тема Аниме Сакура)</b> — 1 клик включения, QUIC/HTTP3, DoH и Telegram</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/autotest.png" alt="Автоподбор стратегий 4.0" />
      <p align="center"><sub><b>Автоподбор 4.0</b> — 29 стратегий, Baseline, детект 16 КБ и Комбо-профиль</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/telegram.png" alt="Обход Telegram без VPN и Wi-Fi QR" />
      <p align="center"><sub><b>Telegram без VPN</b> — WebSocket-прокси + раздача на iPhone/Android по Wi-Fi QR</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/stats-logs.png" alt="Статистика и живой журнал" />
      <p align="center"><sub><b>Статистика и логи</b> — компактная KPI-полоса + живой журнал с фильтрами</sub></p>
    </td>
  </tr>
</table>

---

## Чем BypassDPI лучше `.bat`-сборок

| Критерий | Обычные `.bat`-сборки | **BypassDPI 3.2** |
|---|---|---|
| **Запуск и интерфейс** | 15–20 консольных `.bat` файлов, перебор руками | **1 кнопка** в современном GUI с **6 темами**, вес архива **~1.5 МБ** (без Qt DLL) |
| **Подбор стратегии** | Вручную перезапускать и проверять сайты | **Автоподбор 4.0 (29 стратегий)** с Baseline, детектом **16 КБ** и **Комбо-профилем (Lua)** |
| **Потребление RAM в фоне** | Постоянная консоль или тяжёлый Electron/Qt | **~5 МБ RAM в трее** (WebView2 автоматически выгружается через 3 сек) |
| **QUIC / HTTP3** | Обычно просто глушат UDP/443 | **Нативный обход QUIC/HTTP3 (`--quic=fake`, RFC 9001)** + Block / Fragment / Pass |
| **Обход DNS-блокировок** | Нужно настраивать DoH руками в Windows/браузере | **Системный DoH в 1 клик** (Cloudflare, Google, AdGuard, Comss, GeoHide и др.) + **откат 1 кнопкой** |
| **Telegram без VPN** | Отдельные сторонние утилиты | **Встроенный Rust WS-прокси** (стикеры, звонки UDP, **раздача на телефон по Wi-Fi QR**) |
| **Автозапуск без UAC** | Всплывающее окно UAC после каждой перезагрузки | **Нативная служба Windows (`--service`)** — тихий старт до входа в систему |
| **Обновления и доверие** | Ручная перекачка, непонятные бинарники | **Автообновление + SHA-256**, 100% сборка на **GitHub Actions** из открытого кода |

---

<a id="русский"></a>
## Быстрый старт за 15 секунд (скачал и запустил)

> **Ничего устанавливать не нужно!**
> Просто скачай портативный архив со страницы релизов — внутри уже есть всё необходимое: `BypassDPI.exe`, `WinDivert`, `bypassdpi_fast.dll`, профили и Lua-скрипты.

1. Скачай **`BypassDPI-v3.2.3-win64.zip`** со страницы [**Releases**](https://github.com/Vova84848/BypassDPI/releases/latest).
2. Распакуй архив целиком в любую папку (например, `C:\BypassDPI` — все `.dll`, `.sys`, `profiles/` и `scripts/` должны лежать рядом с `BypassDPI.exe`).
3. Запусти **`BypassDPI.exe`** от имени администратора (UAC нужен для драйвера WinDivert).
4. Нажми **«Автоподбор»** (Автоподбор 4.0) — и если провайдер подменяет DNS, включи **«🛡 Системный DoH»** в 1 клик прямо на Главной!
5. Для **Telegram без VPN** открой вкладку **Telegram**, включи прокси и нажми **«Подключить в Telegram (1 клик)»** (работает с Telegram Desktop, AyuGram, 64Gram, Kotatogram и др.) — или поставь галочку **Wi-Fi** и отсканируй QR-код с телефона в той же домашней сети.
6. Чтобы не видеть окно UAC после перезагрузки ПК — открой **«Диагностика» → «Служба Windows» → «Установить и запустить службу»**.

### Системные требования
- **Windows 10 / 11 (x64)** + права администратора
- **Microsoft Edge WebView2 Runtime** (предустановлен в Windows 11 и современной Windows 10; если отсутствует на старой Windows 10 — [скачать с сайта Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/))

---

## Архитектура

```mermaid
flowchart LR
  UI["Win32 + Edge WebView2 UI<br/>~5 MB RAM в трее · 6 тем"]
  SVC["Windows Service<br/>BypassDPI.exe --service"]
  CORE["C11 Core Engine<br/>WinDivert + TLS/QUIC + DoH"]
  LUA["Lua 5.4.7 Sandbox<br/>scripts/*.lua + auto_combo.lua"]
  RUST["Rust FFI (bypassdpi_fast.dll)<br/>Hot-path + Telegram WS/SOCKS5"]

  UI <--> CORE
  SVC <--> CORE
  CORE <--> LUA
  CORE <--> RUST
```

- **`core/` (чистый C11):** пакетный движок WinDivert, парсер TLS ClientHello / QUIC v1–v2 Initial (CNG AES-128-GCM + HP), 1-клик системный DoH (NRPT/DNS), изолированный Lua 5.4.7.
- **`ui_web/` (C++17 + Win32 + Edge WebView2):** нативное окно без Qt6 (~1.5 МБ архив), выгрузка WebView2 в трее, автообновление с проверкой `SHA-256`, нативная служба Windows.
- **`fast_ports/bypassdpi_fast/` (Rust `cdylib`):** ускоритель горячих путей и асинхронный Telegram WebSocket / SOCKS5 прокси (TCP + UDP ASSOCIATE для звонков + раздача по домашнему Wi-Fi).

---

## Безопасность, антивирусы и VirusTotal

- **100% прозрачная сборка:** каждый релизный `.zip` собирается **автоматически на серверах GitHub Actions** (`windows-latest`, MSVC x64 + Control Flow Guard `/guard:cf` + Rust) напрямую из этого открытого репозитория, без ручных правок на личном ПК.
- **Проверка целостности:** к каждому релизу прилагаются `SHA256SUMS.txt` и прямые ссылки на **VirusTotal** для архива и `BypassDPI.exe`. Встроенное автообновление проверяет `SHA-256` перед распаковкой и удаляет файл при любом расхождении.
- **Почему 2–4 антивируса могут срабатывать на архив?** Внутри лежит официальный подписанный драйвер перехвата пакетов **`WinDivert64.sys`** (его используют все DPI-утилиты — `zapret`, `GoodbyeDPI` и др.). Некоторые антивирусы помечают любой инструмент с WinDivert как `HackTool` / `PUA` — это стандартное ложное срабатывание. Подробнее: [**SECURITY.md**](SECURITY.md).

---

## Что нового в v3.2.3

- **🛡 Масштабный аудит безопасности и надёжности (47 исправлений):**
  - **Защита службы и бинарников:** изоляция службы Windows в защищённый Admin/SYSTEM-only каталог `%ProgramData%\BypassDPI\service_bin`, `CFG` + `CET` + `SetDefaultDllDirectories(SYSTEM32)`, безопасный `apply_update.cmd` с откатом (`rollback`) и синхронным обновлением `service_bin`.
  - **Надёжный Системный DoH / DNS:** транзакционная проверка записи `config.json` до вызова `netsh`, сохранение бэкапа при частичном откате, отказ от принудительного сброса на DHCP без бэкапа (+ отдельная кнопка «Сбросить на DHCP»), честная индикация `DoH / partial / plain_fallback`.
  - **Песочница Lua 5.4.7 и редактор:** защита от `__gc`-бомб, OOM-крашей, C-циклов и ReDoS; валидация скрипта до записи на диск + режим черновика `.draft.lua`; корректная работа с пустыми файлами.
  - **Стабильность ядра, Telegram-прокси и UI:** жёсткий таймаут `getaddrinfo` в Автоподборе, защита от потери несохранённых правок при переинициализации, неблокирующая остановка при `WM_ENDSESSION`, адаптивная вёрстка на минимальном окне `760×520`, полный перевод RU ↔ EN, усиленная SSRF-защита и fail-closed авторизация Telegram LAN Proxy.

<details>
<summary><b>Предыдущие релизы (v3.2.2, v3.2.1, v3.2.0 и ранее)</b> — полная история в <a href="CHANGELOG.md">CHANGELOG.md</a></summary>

- **v3.2.2:** починена раздача Telegram-прокси на телефон по Wi-Fi (`Public` профиль + UDP звонки через `LocalSubnet`), прозрачные релизы с SHA-256 и VirusTotal.

- **v3.2.1:** нативный обход QUIC/HTTP3 (`--quic=fake`, RFC 9000/9001/9369), исправления P0/P1 TCP/QUIC/UDP, фирменные иконки, кнопка обновления в шапке, объединённый экран «Статистика и логи», 9 фиксов стабильности (`BUG-01..BUG-09`).
- **v3.2.0:** Системный DoH в 1 клик + бэкап/откат, Умный Автоподбор 4.0 (Комбо-профиль `auto_combo.lua`), служба Windows `--service`, автообновление с проверкой `SHA-256`, GitHub Actions CI/CD.
- **v3.0–v3.1:** переход на Zero-Qt (`Win32 + WebView2`), 6 тем, Lua 5.4.7, умное определение Telegram/AyuGram/64Gram/Kotatogram.

</details>

### Обратная связь и помощь проекту
- Поделись рабочей стратегией для своего провайдера: [**ISP Report**](https://github.com/Vova84848/BypassDPI/issues/new?template=isp_report.yml)
- Сообщи о баге: [**GitHub Issue**](https://github.com/Vova84848/BypassDPI/issues/new?template=bug_report.yml)
- Новости релизов, бета-тесты и обратная связь в Telegram: [**@hex_0x00x**](https://t.me/hex_0x00x)

---

## Сборка из исходников (для разработчиков)

Qt 6 **не требуется**! Нужны: Visual Studio 2022 Build Tools (MSVC x64), CMake, Ninja и Rust/Cargo. WebView2 SDK, Lua 5.4.7 и `nlohmann/json` уже находятся в `third_party/`. Подробнее — в [**CONTRIBUTING.md**](CONTRIBUTING.md).

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
cpack --config build/CPackConfig.cmake -B dist
```

---

<a id="english"></a>
## Quick Start (15 Seconds, Portable)

> **Self-contained portable bundle (~1.5 MB zip, zero Qt DLLs), automatically built & tested on GitHub Actions!**

1. Download **`BypassDPI-v3.2.3-win64.zip`** from [**Releases**](https://github.com/Vova84848/BypassDPI/releases/latest).
2. Extract all files into any folder (keep `.dll`, `.sys`, `profiles/`, and `scripts/` next to `BypassDPI.exe`).
3. Run **`BypassDPI.exe`** as Administrator.
4. Click **Auto-Test** (Smart Auto-Test 4.0) — and click **System DoH** if your ISP blocks/spoofs DNS.
5. Open the **Telegram** tab for 1-click Telegram WS Proxy (auto-detects Telegram Desktop, AyuGram, 64Gram, Kotatogram) + Wi-Fi QR sharing to iPhone/Android (works on both Private & Public Windows Wi-Fi profiles via `LocalSubnet` firewall rules).
6. Optional: open **Diagnostics → Windows Service → Install & Start Service** to run silently at boot without UAC prompts.

### Security & VirusTotal Transparency
- Every release archive is built **reproducibly on GitHub Actions** directly from this open-source repository with `/guard:cf` (Control Flow Guard) and verified via `ctest` + Rust `--locked` unit tests.
- Release notes include `SHA256SUMS.txt` and direct **VirusTotal** links for both the `.zip` archive and `BypassDPI.exe`. See [**SECURITY.md**](SECURITY.md).
- Note: 2–4 antivirus engines may flag `WinDivert64.sys` (the signed packet-filtering driver used by `zapret` / `GoodbyeDPI`) as `PUA/HackTool` — this is a standard false positive for DPI bypass tools.

### Building from Source

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
cpack --config build/CPackConfig.cmake -B dist
```

---

## License

Licensed under the [**MIT License**](LICENSE). Third-party component notices (`WinDivert 2.2.2`, `Lua 5.4.7`, `Microsoft Edge WebView2 SDK`, `nlohmann/json`, and Rust crates) are listed in [**THIRD_PARTY_NOTICES.md**](THIRD_PARTY_NOTICES.md).
