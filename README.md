<div align="center">

# BypassDPI 3.2

**Сверхлёгкое Windows-приложение для обхода DPI и DNS-блокировок без VPN**

[![CI (Windows x64)](https://github.com/Vova84848/BypassDPI/actions/workflows/ci.yml/badge.svg)](https://github.com/Vova84848/BypassDPI/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Vova84848/BypassDPI?color=10b981&label=Release)](https://github.com/Vova84848/BypassDPI/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Vova84848/BypassDPI/total?color=06b6d4&label=Downloads)](https://github.com/Vova84848/BypassDPI/releases)
[![Windows x64](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?logo=windows)](https://github.com/Vova84848/BypassDPI/releases/latest)
[![Telegram](https://img.shields.io/badge/Telegram-@hex__0x00x-26A5E4?logo=telegram)](https://t.me/hex_0x00x)
[![License](https://img.shields.io/github/license/Vova84848/BypassDPI?color=64748b)](LICENSE)

[**Скачать последний релиз (.zip)**](https://github.com/Vova84848/BypassDPI/releases/latest) · [**Сообщить о баге**](https://github.com/Vova84848/BypassDPI/issues/new/choose) · [**Telegram-канал автора**](https://t.me/hex_0x00x)

[Русский](#русский) | [English](#english)

</div>

---

## Почему BypassDPI?

| Возможность | Как реализовано в BypassDPI 3.2 |
|---|---|
| **Вес и память** | Архив **~1.5 МБ** (ноль Qt DLL), нативный **Win32 + WebView2**, в системном трее **~5 МБ RAM** |
| **Сетевое ядро** | Чистый **C11 + WinDivert** + **Rust-ускоритель** (`bypassdpi_fast.dll`), техники **zapret2** (`HostFakeSplit`, `FakedDisorder + SeqOvl`, `WSSize`, `BadTS`, `Circular Auto-Bypass`), полная поддержка **IPv4 + IPv6** |
| **Системный DoH в 1 клик** | Включение шифрованного DNS (Cloudflare `1.1.1.1`, Google `8.8.8.8`, AdGuard, Comss, Xbox-DNS, Malw) для всей Windows + кнопка **«Вернуть как было»** с бэкапом исходного DNS |
| **Умный Автоподбор 4.0** | 22 стратегии, Baseline-сравнение, детектор 16 КБ троттлинга и **Комбо-профиль** (разные стратегии для YouTube / Discord / Roblox → автогенерация `scripts/auto_combo.lua`) |
| **Служба Windows (без UAC)** | Нативная служба `BypassDPI.exe --service` — тихий старт ядра до входа в систему без всплывающих окон UAC |
| **Telegram без VPN** | Встроенный Rust **SOCKS5 → WebSocket + UDP** прокси (стикеры, звонки, QR-код на телефон, автопоиск `Telegram` / `AyuGram` / `64Gram`) |
| **Безопасность и доверие** | Открытый код, **автосборка релизов в GitHub Actions**, проверка **SHA-256** при автообновлении, **Control Flow Guard (`/guard:cf`)**, песочница **Lua 5.4.7** без `os`/`io`/`debug` |
| **Дизайн** | **6 авторских тем** (Тёмный Изумруд, Светлый Фарфор, Космос, Аниме Сакура 🌸, Киберпанк ⚡, Океан) + подсказки `?` для каждой настройки |

---

<a name="русский"></a>
## Быстрый старт за 15 секунд (скачал и запустил)

> **Ничего устанавливать не нужно!**
> Релизные архивы собираются автоматически на серверах **GitHub Actions** прямо из открытого исходного кода и уже содержат всё необходимое: `BypassDPI.exe`, `WinDivert`, `bypassdpi_fast.dll`, библиотеки Visual C++, профили и Lua-скрипты.

1. Скачай **`BypassDPI-v3.2-win64.zip`** со страницы [**Releases**](https://github.com/Vova84848/BypassDPI/releases/latest).
2. Распакуй архив целиком в любую папку (например, `C:\BypassDPI` — все `.dll`, `.sys`, `profiles/` и `scripts/` должны лежать рядом с `BypassDPI.exe`).
3. Запусти **`BypassDPI.exe`** от имени администратора (UAC нужен для драйвера WinDivert).
4. Нажми **«Подобрать лучший режим»** (Автоподбор 4.0) — и если сайты ругаются на `DNS`, нажми **«🛡 Включить системный DoH»** прямо на Главной!
5. Для **Telegram без VPN** открой вкладку **Telegram**, включи прокси и нажми **«Подключить в Telegram (1 клик)»** (работает с Telegram Desktop, AyuGram, 64Gram, Kotatogram и др.).
6. Чтобы не видеть окно UAC после перезагрузки ПК — открой **«Диагностика» → «Установить и запустить службу»**.

### Системные требования
- **Windows 10 / 11 (x64)** + права администратора
- **Microsoft Edge WebView2 Runtime** (предустановлен в Windows 11 и современной Windows 10; если отсутствует на старой Windows 10 — [скачать с сайта Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/))
- *Про антивирус:* некоторые антивирусы могут реагировать на драйвер перехвата пакетов `WinDivert64.sys` (используется во всех DPI-утилитах вроде zapret / GoodbyeDPI). При необходимости добавь папку с программой в исключения.

---

## Что нового в v3.2.1

- **🌐 Нативный обход QUIC / HTTP3 (RFC 9000 / RFC 9001 / RFC 9369):**
  - Новый режим `--quic=fake` (пресет **QUIC/HTTP3 + Fake TLS**) с криптографически валидными QUIC v1/v2 1200B Initial-фейками (CNG AES-128-GCM + HP), SNI-фильтрацией по hostlist, поддержкой AutoTTL и IPv6.
  - Исправлен полный пакет P0/P1 багов TCP/QUIC/UDP (IPv6 hop cache, `FOOL_MD5SIG`, TCP segmentation, `wssize_scale`, `pad=0` для Discord Voice/STUN/SRTP).
- **🎨 Обновлённый интерфейс и иконки:**
  - Новая фирменная иконка приложения и 3 чётких состояния иконки в трее (обход ВКЛ / Telegram / ВЫКЛ).
  - Кнопка проверки и установки обновлений прямо в заголовке окна вместо запутывающей иконки трея.
  - Объединённый экран **«Статистика и логи»** с компактной KPI-полосой и живым журналом с фильтрами (`Все` / `OK` / `WARN` / `ERR`), поиском и копированием.
  - Компактные читаемые названия всех 17 пресетов и 29 стратегий Автоподбора.
- **🛠 Исправления стабильности:**
  - `reset_settings` больше не удаляет бэкап системного DNS (`doh_backup`), тему и системные флаги.
  - Надёжный self-updater (ждёт реального завершения PID перед заменой файлов и проверяет `errorlevel`).
  - Мгновенное обновление UI после быстрого Автоподбора и загрузки списков, корректные красные тосты ошибок, сохранение несохранённого ввода при клике по трею.

## Что нового в v3.2

- **🛡 Системный DNS-over-HTTPS (DoH) в 1 клик:**
  - Кнопка прямо на Главной (в Простом и Pro режимах) и во вкладке «Диагностика» — настраивает шифрованный DoH (`Cloudflare 1.1.1.1`, `Google 8.8.8.8`, `AdGuard`, `DNS.SB`, `Comss`, `Xbox-DNS`, `Malw`) через нативный `netsh` по числовому индексу адаптера (пропускает VPN/TUN-адаптеры).
  - Сохраняет бэкап исходного DHCP/статического DNS — кнопка **«Вернуть как было»** полностью откатывает настройки назад.
- **✨ Умный Автоподбор 4.0 (Комбо-профиль):**
  - Если для YouTube лучше работает одна стратегия, а для Discord или Roblox — другая, Автоподбор автоматически собирает **Комбо-профиль** и по кнопке **«Применить комбо-профиль (Lua)»** генерирует и подключает готовый скрипт `scripts/auto_combo.lua`.
- **⚙ Режим службы Windows (`BypassDPI.exe --service`):**
  - Нативная служба Windows (`LocalSystem`), управляемая в 1 клик из вкладки «Диагностика» — тихий запуск обхода и Telegram-прокси до входа в систему без окон UAC (~4 МБ RAM, без WebView2).
- **⬆ Автообновление из GitHub Releases + проверка SHA-256:**
  - Тихая проверка новых релизов на GitHub, кнопка обновления в шапке и во вкладке «О программе», потоковая загрузка с нативной проверкой **SHA-256** (`BCrypt`) перед распаковкой и перезапуском.
- **🤖 GitHub Actions CI/CD:**
  - Автоматическая воспроизводимая сборка релизов, прогон всех тестов (`CTest` + Rust `--locked`) и генерация `SHA256SUMS.txt` прямо на серверах GitHub.

### Нашёл баг или не работает у твоего провайдера?
- Открывай [**GitHub Issue (Баг-репорт)**](https://github.com/Vova84848/BypassDPI/issues/new?template=bug_report.yml) — приложи скриншот вкладок **«Диагностика»** и **«Автоподбор»** (или текст из **«Логи»**), и разберёмся.
- Новости релизов и обратная связь в Telegram: [**@hex_0x00x**](https://t.me/hex_0x00x).

---

## Сборка из исходников (для разработчиков)

Qt 6 **не требуется**! Нужны: Visual Studio 2022 Build Tools (MSVC x64), CMake, Ninja и Rust/Cargo. WebView2 SDK, Lua 5.4.7 и `nlohmann/json` уже находятся в `third_party/`.

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
cpack --config build/CPackConfig.cmake -B dist
```

---

<a name="english"></a>
## Quick Start (15 Seconds, Portable)

> **Self-contained portable bundle (~1.5 MB zip, zero Qt DLLs), automatically built & tested on GitHub Actions!**

1. Download **`BypassDPI-v3.2-win64.zip`** from [**Releases**](https://github.com/Vova84848/BypassDPI/releases/latest).
2. Extract all files into any folder (keep `.dll`, `.sys`, `profiles/`, and `scripts/` next to `BypassDPI.exe`).
3. Run **`BypassDPI.exe`** as Administrator.
4. Click **Find best strategy** (Smart Auto-Test 4.0) — and click **Enable System DoH** if your ISP blocks/spoofs DNS.
5. Open the **Telegram** tab for 1-click Telegram WS Proxy (auto-detects Telegram Desktop, AyuGram, 64Gram, Kotatogram) + Wi-Fi QR sharing.
6. Optional: open **Diagnostics → Install & Start Service** to run silently at boot without UAC prompts.

## What's New in v3.2

- **1-Click System DoH + Restore:** configures Windows encrypted DNS-over-HTTPS (Cloudflare `1.1.1.1`, Google `8.8.8.8`, AdGuard, DNS.SB, Comss, Xbox-DNS, Malw) on physical Ethernet/Wi-Fi adapters with full backup & 1-click restore.
- **Smart Auto-Test 4.0 (Combo Profile):** finds per-service winning strategies and auto-generates `scripts/auto_combo.lua` when combining strategies unblocks more sites than any single strategy.
- **Native Windows Service (`--service`):** silent Session 0 background service without UAC prompts (~4 MB RAM, zero WebView2) managed directly from the Diagnostics tab.
- **GitHub Auto-Update with SHA-256 Verification:** silent version check, 1-click download & strict `BCrypt` SHA-256 verification before applying updates.
- **GitHub Actions CI/CD:** reproducible `windows-latest` builds, full `CTest` + Rust verification, and automated `SHA256SUMS.txt` publishing.

### Found a Bug?
- File a report via [**GitHub Issues**](https://github.com/Vova84848/BypassDPI/issues/new/choose) (attach Diagnostics / Auto-Test screenshot or Logs).
- Author's Telegram channel: [**@hex_0x00x**](https://t.me/hex_0x00x).

## Building from Source

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
cpack --config build/CPackConfig.cmake -B dist
```
