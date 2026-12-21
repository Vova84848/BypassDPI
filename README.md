<div align="center">

# BypassDPI 3.2

**Сверхлёгкое Windows-приложение для обхода DPI, QUIC/HTTP3, DNS-блокировок и Telegram без VPN**

[![CI (Windows x64)](https://github.com/Vova84848/BypassDPI/actions/workflows/ci.yml/badge.svg)](https://github.com/Vova84848/BypassDPI/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Vova84848/BypassDPI?color=10b981&label=Release)](https://github.com/Vova84848/BypassDPI/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Vova84848/BypassDPI/total?color=06b6d4&label=Downloads)](https://github.com/Vova84848/BypassDPI/releases)
[![Windows x64](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?logo=windows)](https://github.com/Vova84848/BypassDPI/releases/latest)
[![Telegram](https://img.shields.io/badge/Telegram-@hex__0x00x-26A5E4?logo=telegram)](https://t.me/hex_0x00x)
[![License](https://img.shields.io/github/license/Vova84848/BypassDPI?color=64748b)](LICENSE)

[**⬇ Скачать последний релиз (.zip)**](https://github.com/Vova84848/BypassDPI/releases/latest) · [**🐞 Сообщить о баге**](https://github.com/Vova84848/BypassDPI/issues/new/choose) · [**✈ Telegram-канал автора**](https://t.me/hex_0x00x)

[Русский](#русский) | [English](#english)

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

## Безопасность, антивирусы и VirusTotal

- **100% прозрачная сборка:** каждый релизный `.zip` собирается **автоматически на серверах GitHub Actions** (`windows-latest`, MSVC x64 + Control Flow Guard `/guard:cf` + Rust) напрямую из этого открытого репозитория, без ручных правок на личном ПК.
- **Проверка целостности:** к каждому релизу прилагаются `SHA256SUMS.txt` и прямые ссылки на **VirusTotal** для архива и `BypassDPI.exe`. Встроенное автообновление проверяет `SHA-256` перед распаковкой и удаляет файл при любом расхождении.
- **Почему 2–4 антивируса могут срабатывать на архив?** Внутри лежит официальный подписанный драйвер перехвата пакетов **`WinDivert64.sys`** (его используют все DPI-утилиты — `zapret`, `GoodbyeDPI` и др.). Некоторые антивирусы помечают любой инструмент с WinDivert как `HackTool` / `PUA` — это ложное срабатывание. Вы всегда можете сверить хеш в `SHA256SUMS.txt` или собрать проект самостоятельно за 1 минуту (инструкция ниже).

---

<a name="русский"></a>
## Быстрый старт за 15 секунд (скачал и запустил)

> **Ничего устанавливать не нужно!**
> Просто скачай портативный архив со страницы релизов — внутри уже есть всё необходимое: `BypassDPI.exe`, `WinDivert`, `bypassdpi_fast.dll`, профили и Lua-скрипты.

1. Скачай **`BypassDPI-v3.2.2-win64.zip`** со страницы [**Releases**](https://github.com/Vova84848/BypassDPI/releases/latest).
2. Распакуй архив целиком в любую папку (например, `C:\BypassDPI` — все `.dll`, `.sys`, `profiles/` и `scripts/` должны лежать рядом с `BypassDPI.exe`).
3. Запусти **`BypassDPI.exe`** от имени администратора (UAC нужен для драйвера WinDivert).
4. Нажми **«Автоподбор»** (Автоподбор 4.0) — и если провайдер подменяет DNS, включи **«🛡 Системный DoH»** в 1 клик прямо на Главной!
5. Для **Telegram без VPN** открой вкладку **Telegram**, включи прокси и нажми **«Подключить в Telegram (1 клик)»** (работает с Telegram Desktop, AyuGram, 64Gram, Kotatogram и др.) — или поставь галочку **Wi-Fi** и отсканируй QR-код с телефона в той же домашней сети.
6. Чтобы не видеть окно UAC после перезагрузки ПК — открой **«Диагностика» → «Служба Windows» → «Установить и запустить службу»**.

### Системные требования
- **Windows 10 / 11 (x64)** + права администратора
- **Microsoft Edge WebView2 Runtime** (предустановлен в Windows 11 и современной Windows 10; если отсутствует на старой Windows 10 — [скачать с сайта Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/))

---

## Что нового в v3.2.2

- **📱 Починена раздача Telegram-прокси на телефон по Wi-Fi (iPhone / Android):**
  - Исправлена блокировка Windows Firewall на домашних Wi-Fi сетях с профилем **`Public` (Общественная сеть)** — правила теперь создаются с `profile=any remoteip=LocalSubnet` (телефон подключается сразу из домашней подсети, порт не открывается в интернет).
  - Исправлено UDP-правило брандмауэра для голосовых звонков Telegram (`SOCKS5 UDP ASSOCIATE` на динамическом порту).
  - Исправлено отображение `Server / Port / User / Pass` в 4 аккуратные строки + добавлена подсказка про единый Wi-Fi роутер.
- **📦 Прозрачные релизы с VirusTotal:**
  - GitHub Actions теперь автоматически вычисляет `SHA-256` и для архива, и для `BypassDPI.exe`, и добавляет прямые ссылки на **VirusTotal** в описание каждого релиза.

## Что нового в v3.2.1

- **🌐 Нативный обход QUIC / HTTP3 (RFC 9000 / RFC 9001 / RFC 9369):**
  - Новый режим `--quic=fake` (пресет **QUIC/HTTP3 + Fake TLS**) с криптографически валидными QUIC v1/v2 1200B Initial-фейками (CNG AES-128-GCM + HP), SNI-фильтрацией по hostlist, поддержкой AutoTTL и IPv6.
  - Исправлен полный пакет P0/P1 багов TCP/QUIC/UDP (IPv6 hop cache, `FOOL_MD5SIG`, TCP segmentation, `wssize_scale`, `pad=0` для Discord Voice/STUN/SRTP).
- **🎨 Обновлённый интерфейс и иконки:**
  - Новая фирменная иконка приложения и 3 чётких состояния иконки в трее (обход ВКЛ / Telegram / ВЫКЛ).
  - Кнопка проверки и установки обновлений прямо в заголовке окна.
  - Объединённый экран **«Статистика и логи»** с компактной KPI-полосой и живым журналом с фильтрами (`Все` / `OK` / `WARN` / `ERR`), поиском и копированием.
  - Компактные читаемые названия всех 17 пресетов и 29 стратегий Автоподбора.
- **🛠 Исправления стабильности (BUG-01..BUG-09):**
  - `reset_settings` больше не удаляет бэкап системного DNS (`doh_backup`), тему и системные флаги.
  - Надёжный self-updater (ждёт фактического выхода PID перед заменой файлов и проверяет `errorlevel`).
  - Мгновенное обновление UI после быстрого Автоподбора и загрузки списков, корректные красные тосты ошибок, сохранение несохранённого ввода при клике по трею.

## Что нового в v3.2

- **🛡 Системный DNS-over-HTTPS (DoH) в 1 клик** + бэкап и откат исходного DNS.
- **✨ Умный Автоподбор 4.0 (Комбо-профиль):** автогенерация `scripts/auto_combo.lua` под разные сервисы.
- **⚙ Режим службы Windows (`BypassDPI.exe --service`)** — тихий старт без UAC (~4 МБ RAM).
- **⬆ Автообновление из GitHub Releases + проверка SHA-256 (`BCrypt`)**.
- **🤖 GitHub Actions CI/CD:** воспроизводимая сборка релизов, CTest и Rust `--locked` тесты.

### Нашёл баг или хочешь помочь с тестом на своём провайдере?
- Открывай [**GitHub Issue**](https://github.com/Vova84848/BypassDPI/issues/new?template=bug_report.yml) — укажи своего провайдера и приложи скриншот **«Автоподбора»** или текст из **«Статистика и логи»**.
- Новости релизов, бета-тесты и обратная связь в Telegram: [**@hex_0x00x**](https://t.me/hex_0x00x).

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

1. Download **`BypassDPI-v3.2.2-win64.zip`** from [**Releases**](https://github.com/Vova84848/BypassDPI/releases/latest).
2. Extract all files into any folder (keep `.dll`, `.sys`, `profiles/`, and `scripts/` next to `BypassDPI.exe`).
3. Run **`BypassDPI.exe`** as Administrator.
4. Click **Auto-Test** (Smart Auto-Test 4.0) — and click **System DoH** if your ISP blocks/spoofs DNS.
5. Open the **Telegram** tab for 1-click Telegram WS Proxy (auto-detects Telegram Desktop, AyuGram, 64Gram, Kotatogram) + Wi-Fi QR sharing to iPhone/Android (works on both Private & Public Windows Wi-Fi profiles via `LocalSubnet` firewall rules).
6. Optional: open **Diagnostics → Windows Service → Install & Start Service** to run silently at boot without UAC prompts.

## Security & VirusTotal Transparency
- Every release archive is built **reproducibly on GitHub Actions** directly from this open-source repository with `/guard:cf` (Control Flow Guard) and verified via `ctest` + Rust unit tests.
- Release notes include `SHA256SUMS.txt` and direct **VirusTotal** links for both the `.zip` archive and `BypassDPI.exe`.
- Note: 2–4 antivirus engines may flag `WinDivert64.sys` (the signed packet-filtering driver used by zapret / GoodbyeDPI) as `PUA/HackTool` — this is a standard false positive for DPI bypass tools.

## Building from Source

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
cpack --config build/CPackConfig.cmake -B dist
```
