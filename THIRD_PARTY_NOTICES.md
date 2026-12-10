# Third-Party Notices

BypassDPI dynamically links against or embeds the following third-party components:

## 1. WinDivert 2.2.2
- **Files:** `include/windivert.h`, `lib/x64/WinDivert.dll`, `lib/x64/WinDivert.lib`, `lib/x64/WinDivert64.sys`
- **Author:** Basil
- **Homepage:** https://reqrypt.org/windivert.html
- **License:** Dual-licensed under the GNU Lesser General Public License v3 (LGPLv3) or GNU General Public License v2 (GPLv2).
- **Compliance Note:** WinDivert is dynamically linked (`WinDivert.dll`) so users may replace `WinDivert.dll` / `WinDivert64.sys` with a compatible build. Source code for WinDivert 2.2.2 is available from the upstream project homepage above.

## 2. Microsoft Visual C++ Runtime
- **Dependencies:** `MSVCP140.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`
- **Requirement:** On clean Windows installations without Visual C++ Redistributable 2015–2022 (x64), install the official Microsoft VC++ Redistributable (x64) or bundle the redistributable runtime DLLs alongside `BypassDPI.exe`.

## 3. Lua 5.4.7
- **Files:** `third_party/lua/*`
- **Copyright:** Copyright © 1994–2024 Lua.org, PUC-Rio.
- **Homepage:** https://www.lua.org/
- **License:** MIT License.
- **Compliance Note:** Lua 5.4.7 is statically compiled into `BypassDPI.exe` in a restricted sandbox (`os`, `io`, `package`, `debug` libraries removed; instruction-count hook enforced) for user-defined DPI bypass hook scripts.

## 4. Microsoft Edge WebView2 SDK
- **Files:** `third_party/webview2/*`
- **License:** Microsoft Software License Terms (see `third_party/webview2/LICENSE.txt`).
- **Homepage:** https://developer.microsoft.com/microsoft-edge/webview2/

## 5. JSON for Modern C++ (`nlohmann/json` v3.11.3)
- **Files:** `third_party/json/json.hpp`
- **Copyright:** Copyright © 2013–2023 Niels Lohmann.
- **License:** MIT License.
