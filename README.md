# BypassDPI 🛡️

[![GitHub release](https://shields.io)](https://github.com)
[![Language](https://shields.io)](https://github.com)
[![Platform](https://shields.io)](https://github.com)

**BypassDPI** — это легковесное Windows-приложение на базе **Qt 6**, предназначенное для обхода систем глубокого анализа пакетов (DPI) методом модификации сетевого трафика. Программа осуществляет перехват пакетов через драйвер WinDivert и применяет продвинутые стратегии обхода для восстановления доступа к заблокированным ресурсам.

---

## 📖 Навигация / Navigation
* [🇷🇺 Описание на русском](#-описание-проекта)
  * [Возможности](#-возможности)
  * [Требования и запуск](#-системные-требования-и-запуск)
  * [Сборка из исходников](#%EF%B8%8F-сборка-проекта)
* [🇬🇧 English Description](#-english-description)
  * [Features](#-features)
  * [Requirements](#-system-requirements)

---

## 🇷🇺 Описание проекта

### 🚀 Возможности
* **Современный интерфейс:** Графическая оболочка, написанная на актуальном фреймворке **Qt 6**.
* **Эффективный перехват:** Анализ и перехват трафика на порту TCP/443 с помощью библиотеки WinDivert.
* **Глубокий анализ:** Разбор пакетов TLS ClientHello и точное извлечение SNI.
* **Гибкие стратегии:** Реализация эффективной стратегии фрагментации пакетов (`SPLIT`) для целевых доменов.
* **Списки доменов:** Полноценная поддержка пользовательских списков `hostlist`.
* **Контроль и стабильность:** Встроенная система логирования, страница диагностики и модуль автотестирования соединения.
* **Экспериментальные функции:** Обнаружение и обработка пакетов протоколов QUIC / HTTP3.

### 🛠 Системные требования и запуск
1. **ОС:** Windows 10 / 11 (64-bit).
2. **Права:** Запуск строго от **имени Администратора** (требуется для работы драйвера WinDivert).
3. **Зависимости:** Скачайте актуальный релиз во вкладке [Releases](https://github.com), распакуйте в отдельную папку и запустите исполняемый файл.

⚠️ **Известные ограничения:** Стратегии обхода для протоколов QUIC/HTTP3 находятся в стадии активной доработки. Стабильность их работы может зависеть от вашего интернет-провайдера, используемого браузера или конкретного приложения.

### ⚙️ Сборка проекта

Если вы хотите собрать проект самостоятельно из исходного кода:

**Вам понадобятся:**
* Компилятор с поддержкой C++17/C++20 (MSVC v143 или GCC/MinGW)
* CMake 3.16 или выше
* Фреймворк Qt 6 (компоненты Core, Widgets)
* Библиотека и драйвер WinDivert (подключенные в CMakeLists.txt)

**Команды для сборки:**
```bash
# Клонировать репозиторий
git clone https://github.com.git
cd BypassDPI

# Создать директорию сборки
mkdir build
cd build

# Сконфигурировать и собрать проект
cmake ..
cmake --build . --config Release
```

---

## 🇬🇧 English Description

### 🚀 Features
* **Modern GUI:** Graphical user interface powered by **Qt 6**.
* **Efficient Interception:** TCP/443 traffic interception utilizing the WinDivert library.
* **Deep Analysis:** Disassembly of TLS ClientHello packets and precise SNI extraction.
* **Flexible Evasion:** Implementation of an effective packet fragmentation (`SPLIT`) strategy for target domains.
* **Domain Lists:** Comprehensive `hostlist` support.
* **Monitoring & Diagnostics:** Built-in logging, dedicated diagnostic page, and connection auto-test engine.
* **Experimental Engine:** Detection and handling of QUIC / HTTP3 protocols.

### 🛠 System Requirements
1. **OS:** Windows 10 / 11 (64-bit).
2. **Privileges:** **Administrator access** is strictly required (needed for the WinDivert driver).
3. **Installation:** Download the latest compiled package from the [Releases](https://github.com) section, extract the archive, and run the executable.

⚠️ **Known Limitations:** QUIC/HTTP3 bypass strategies are currently under active development. Performance may vary or be unstable depending on your ISP, web browser, or destination application.

---

## 👥 Благодарности / Acknowledgments

Спасибо всем, кто участвовал в тестировании приложения, присылал логи, оформлял багрепорты и делился идеями по улучшению архитектуры проекта!

Thanks to everyone who tested the application, provided execution logs, submitted bug reports, and shared ideas for improving the project architecture!
