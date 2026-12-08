# Third-Party Notices

BypassDPI dynamically links against or distributes the following third-party components:

## 1. WinDivert 2.2.2
- **Files:** `include/windivert.h`, `lib/x64/WinDivert.dll`, `lib/x64/WinDivert.lib`, `lib/x64/WinDivert64.sys`
- **Author:** Basil
- **Homepage:** https://reqrypt.org/windivert.html
- **License:** Dual-licensed under the GNU Lesser General Public License v3 (LGPLv3) or GNU General Public License v2 (GPLv2).
- **Compliance Note:** WinDivert is dynamically linked (`WinDivert.dll`) so users may replace `WinDivert.dll` / `WinDivert64.sys` with a compatible build. Source code for WinDivert 2.2.2 is available from the upstream project homepage above.

## 2. Qt 6 (`Qt6Core`, `Qt6Gui`, `Qt6Widgets`, `Qt6Svg`)
- **Homepage:** https://www.qt.io/
- **License:** GNU Lesser General Public License v3 (LGPLv3) / GPLv3 / Commercial.
- **Compliance Note:** Qt 6 libraries are dynamically linked as separate DLLs so end users may replace them with ABI-compatible Qt 6 builds in accordance with LGPLv3.

## 3. Microsoft Visual C++ Runtime
- **Dependencies:** `MSVCP140.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`
- **Requirement:** On clean Windows installations without Visual C++ Redistributable 2015–2022 (x64), install the official Microsoft VC++ Redistributable (x64) or bundle the redistributable runtime DLLs alongside `BypassDPI.exe`.
