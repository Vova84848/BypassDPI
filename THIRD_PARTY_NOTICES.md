# Third-Party Notices

BypassDPI 3.0 dynamically links against or embeds the following third-party components:

## 1. WinDivert 2.2.2
- **Files:** `include/windivert.h`, `lib/x64/WinDivert.dll`, `lib/x64/WinDivert.lib`, `lib/x64/WinDivert64.sys`
- **Author:** Basil
- **Homepage:** https://reqrypt.org/windivert.html
- **License:** Dual-licensed under the GNU Lesser General Public License v3 (LGPLv3) or GNU General Public License v2 (GPLv2).
- **Compliance Note:** WinDivert is dynamically linked (`WinDivert.dll`) so users may replace `WinDivert.dll` / `WinDivert64.sys` with a compatible build. Source code for WinDivert 2.2.2 is available from the upstream project homepage above.

## 2. Microsoft Visual C++ Runtime
- **Dependencies:** `MSVCP140.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`
- **Requirement:** On clean Windows installations without Visual C++ Redistributable 2015–2022 (x64), install the official Microsoft VC++ Redistributable (x64) or bundle the redistributable runtime DLLs alongside `BypassDPI.exe` (automated via `cmake --install` / CPack).

## 3. Lua 5.4.7
- **Files:** `third_party/lua/*`
- **Copyright:** Copyright © 1994–2024 Lua.org, PUC-Rio.
- **Homepage:** https://www.lua.org/
- **License:** MIT License.
- **Compliance Note:** Lua 5.4.7 is statically compiled into `BypassDPI.exe` in a restricted sandbox (`loslib.c`, `liolib.c`, `loadlib.c`, `ldblib.c`, and `linit.c` excluded from the build; non-catchable instruction-count timeout hook and ReDoS guards enforced) for user-defined DPI bypass hook scripts.

## 4. Microsoft Edge WebView2 SDK
- **Files:** `third_party/webview2/*`
- **License:** Microsoft Software License Terms (see `third_party/webview2/LICENSE.txt`).
- **Homepage:** https://developer.microsoft.com/microsoft-edge/webview2/

## 5. JSON for Modern C++ (`nlohmann/json` v3.11.3)
- **Files:** `third_party/json/json.hpp`
- **Copyright:** Copyright © 2013–2023 Niels Lohmann.
- **License:** MIT License.

## 6. Rust Crates (`bypassdpi_fast.dll`, `x86_64-pc-windows-msvc`)
The optional hot-path accelerator and Telegram WS/SOCKS5 proxy (`fast_ports/bypassdpi_fast/`) statically links the following 52 Rust crates from `Cargo.lock` (all under permissive MIT / Apache-2.0 / BSD-2-Clause / Unlicense / Unicode-3.0 licenses):

- **aes 0.8.4** — MIT OR Apache-2.0
- **block-buffer 0.10.4** — MIT OR Apache-2.0
- **byteorder 1.5.1** — Unlicense OR MIT
- **bytes 1.12.2** — MIT
- **cfg-if 1.0.5** — MIT OR Apache-2.0
- **cipher 0.4.4** — MIT OR Apache-2.0
- **cpufeatures 0.2.17** — MIT OR Apache-2.0
- **crypto-common 0.1.7** — MIT OR Apache-2.0
- **ctr 0.9.2** — MIT OR Apache-2.0
- **data-encoding 2.11.1** — MIT
- **digest 0.10.7** — MIT OR Apache-2.0
- **futures-core 0.3.34** — MIT OR Apache-2.0
- **futures-macro 0.3.34** — MIT OR Apache-2.0
- **futures-sink 0.3.34** — MIT OR Apache-2.0
- **futures-task 0.3.34** — MIT OR Apache-2.0
- **futures-util 0.3.34** — MIT OR Apache-2.0
- **generic-array 0.14.7** — MIT
- **getrandom 0.2.17** — MIT OR Apache-2.0
- **http 1.6.0** — MIT OR Apache-2.0
- **httparse 1.10.1** — MIT OR Apache-2.0
- **inout 0.1.4** — MIT OR Apache-2.0
- **itoa 1.0.19** — MIT OR Apache-2.0
- **log 0.4.35** — MIT OR Apache-2.0
- **mio 1.2.5** — MIT
- **native-tls 0.2.18** — MIT OR Apache-2.0
- **pin-project-lite 0.2.19** — Apache-2.0 OR MIT
- **ppv-lite86 0.2.21** — MIT OR Apache-2.0
- **proc-macro2 1.0.107** — MIT OR Apache-2.0
- **quote 1.0.47** — MIT OR Apache-2.0
- **rand 0.8.8** — MIT OR Apache-2.0
- **rand_chacha 0.3.1** — MIT OR Apache-2.0
- **rand_core 0.6.4** — MIT OR Apache-2.0
- **schannel 0.1.30** — MIT
- **sha1 0.10.7** — MIT OR Apache-2.0
- **slab 0.4.12** — MIT
- **socket2 0.6.5** — MIT OR Apache-2.0
- **syn 2.0.119** — MIT OR Apache-2.0
- **syn 3.0.10** — MIT OR Apache-2.0
- **thiserror 1.0.69** — MIT OR Apache-2.0
- **thiserror-impl 1.0.69** — MIT OR Apache-2.0
- **tokio 1.54.1** — MIT
- **tokio-macros 2.7.2** — MIT
- **tokio-native-tls 0.3.1** — MIT
- **tokio-tungstenite 0.24.0** — MIT
- **tungstenite 0.24.0** — MIT OR Apache-2.0
- **typenum 1.20.1** — MIT OR Apache-2.0
- **unicode-ident 1.0.27** — (MIT OR Apache-2.0) AND Unicode-3.0
- **utf-8 0.7.6** — MIT OR Apache-2.0
- **version_check 0.9.5** — MIT/Apache-2.0
- **windows-link 0.2.1** — MIT OR Apache-2.0
- **windows-sys 0.61.2** — MIT OR Apache-2.0
- **zerocopy 0.8.66** — BSD-2-Clause OR Apache-2.0 OR MIT
