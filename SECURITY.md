# Security Policy

## Supported Versions

Only the latest release in the `3.2.x` line receives security fixes and updates:

| Version | Supported |
| --- | --- |
| `3.2.x` | :white_check_mark: Yes |
| `< 3.2.0` | :x: No (please update to the latest release) |

---

## Reporting a Vulnerability

If you discover a security vulnerability in BypassDPI (such as packet-parser out-of-bounds access, Lua sandbox escape, privilege escalation in `--service` mode, or updater integrity bypass):

1. **Do not open a public GitHub issue** with exploit details before a fix is released.
2. Report privately via [GitHub Security Advisories](https://github.com/Vova84848/BypassDPI/security/advisories/new) or contact the maintainer directly on Telegram ([@hex_0x00x](https://t.me/hex_0x00x)).
3. Include reproduction steps, affected version, and (if applicable) packet capture or minimal script.

We aim to acknowledge reports within **48 hours** and publish a patched release as soon as the fix is verified.

---

## Security Architecture & Transparency

- **Reproducible CI Builds:** Every official release archive is built directly on GitHub Actions (`windows-latest`, MSVC x64 + Rust) from this open-source repository.
- **Binary Hardening:** All native C/C++/Rust binaries are compiled with Control Flow Guard (`/guard:cf`), ASLR/DEP, and verified with `ctest` + Rust `--locked` unit tests before publishing.
- **Cryptographic Update Verification:** The built-in updater verifies `SHA-256` via Windows CNG (`BCrypt`) against `SHA256SUMS.txt` before extracting any update and deletes corrupted/mismatched files immediately.
- **Sandboxed Lua 5.4.7:** Embedded Lua excludes `os`, `io`, `package`/`loadlib`, and `debug` libraries, enforces an uncatchable instruction-count timeout hook, and guards against ReDoS patterns.
- **Scoped LAN Firewall Rules:** When Telegram Wi-Fi sharing is enabled, Windows Firewall rules are restricted to `remoteip=LocalSubnet` (never exposed to the public internet) and require SOCKS5 username/password authentication.
- **Antivirus False Positives (`WinDivert64.sys`):** Release packages bundle the official signed [WinDivert 2.2.2](https://reqrypt.org/windivert.html) packet-filtering driver (used by `zapret`, `GoodbyeDPI`, etc.). Some antivirus engines flag any WinDivert-based tool as `PUA` / `HackTool`. Always verify hashes in `SHA256SUMS.txt` or inspect the VirusTotal links attached to each GitHub Release.
