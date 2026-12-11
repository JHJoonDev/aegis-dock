<div align="center">
  <img src="assets/brand/aegis-dock.svg" width="96" height="96" alt="AegisDock monochrome shield emblem" />
  <h1>AegisDock</h1>
  <p><strong>AI Coding Agent Firewall &amp; Desktop Dock for Windows</strong></p>
  <p>
    <a href="README.md"><strong>English</strong></a> ·
    <a href="README.ko.md">한국어</a>
  </p>
  <p>
    <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-111318?style=flat-square" />
    <img alt="Platform: Windows 11 x64" src="https://img.shields.io/badge/Platform-Windows%2011%20x64-111318?style=flat-square" />
    <img alt="Stack: Pure Rust + Win32" src="https://img.shields.io/badge/Stack-Pure%20Rust%20%2B%20Win32-111318?style=flat-square" />
    <img alt="Telemetry: Zero" src="https://img.shields.io/badge/Telemetry-Zero-22C55E?style=flat-square" />
    <img alt="Releases: SHA-256 Verified" src="https://img.shields.io/badge/Releases-SHA--256%20Verified-111318?style=flat-square" />
  </p>
  <p>
    <em>A native Rust Windows dock that launches apps instantaneously and guards Claude Code, Codex, Cursor, and Antigravity against over-permissions, Git secret leaks, and runaway caches — 100% offline, zero telemetry.</em>
  </p>
  <p>
    <img src="docs/media/aegisdock-hero.gif" width="854" alt="AegisDock 10-second demo: native dock, Obsidian Shield HUD, Git Secret Guard, and Session-Safe Cache GC" />
  </p>
  <p>
    <sub><a href="docs/media/aegisdock-hero.mp4">Watch full 1280×720 H.264 demo (167 KB)</a> · 100% synthetic backdrop, zero real desktop data.</sub>
  </p>
</div>

---

## Why AegisDock?

| Capability | AegisDock (Pure Rust + Win32) | Electron Launchers & Dashboards | Standalone CLI Scripts |
| --- | :---: | :---: | :---: |
| Idle Private Memory `< 5 MB` (Measured: **2.73 MB**) | ✓ | — | ✓ |
| Zero Network Listeners & Zero Telemetry | ✓ | — | ✓ |
| Native Win32 Dock + Monochrome Shield HUD (No WebView2 in Dock) | ✓ | — | — |
| 4-Agent Read-Only Permission Audit (Claude / Codex / Cursor / agy) | ✓ | — | — |
| Redacted `pre-push` Git Secret & Policy Guard (`aegis-gitguard`) | ✓ | — | ✓ |
| Fail-Closed Active-Session-Protected Cache GC (`aegis-gc`) | ✓ | — | — |
| Single `Setup.exe` & Portable ZIP (No Python/Node Runtime Required) | ✓ | ✓ | — |

## Three Built-In AI Coding Agent Firewalls

1. **Agent Permission Audit (`aegis-audit`)**:
   - Read-only inspection across **Claude Code**, **Codex**, **Cursor**, and **Antigravity (`agy`)** settings.
   - **Hard Security Invariant**: Never opens or reads credential/token files (`auth.json`, `.credentials.json`, `oauth_creds.json`, `*.pem`, `*.key`, `.env*`).
   - Ranks findings (`High` / `Medium` / `Info` / `Ok`) with opt-in dry-run preview and automatic backup before any hardening edit.
2. **Git Secret & Policy Guard (`aegis-gitguard`)**:
   - Monitors local Git repositories and installs a non-destructive `pre-push` wrapper (`aegis-dock.exe git-guard --hook`), preserving any existing custom hook as `pre-push.sanitizer-original` and never clobbering `core.hooksPath`.
   - **Redacted Fail-Closed Output**: Blocks personal local paths, personal emails (allowing `noreply`), API keys, private keys, `.env*` files, ML model binaries (`.tflite`, `.task`, `.gguf`), and forbidden media API misuse — reporting only abbreviated commit hash, stage, and rule IDs.
3. **Session-Safe Cache GC (`aegis-gc`)**:
   - **Fail-Closed Active Session Lock**: Automatically locks cleanup whenever a live AI coding agent process (`claude`, `codex`, `cursor`, `agy`, `herdr`) or recent session activity (< 10 min) is detected.
   - **Recursive Hard Denylist + NTFS Reparse/Junction Protection**: Never traverses symlinks/junctions or deletes credentials, settings, `.env*`, SQLite DBs, `AGENTS.md`/`CLAUDE.md`, `skills`, `memories`, or `.git`.
   - **Dry-Run Default + Windows Recycle Bin Priority**: Always previews reclaimable bytes first; moves eligible Stage 1 caches (and opt-in 30-day stale Stage 2 build folders) to the Recycle Bin by default.

## Measured Memory & Footprint Benchmark

Reproducible locally with `scripts/bench-memory.ps1` (no mocked numbers, no UPX packing):

| Metric | Legacy `v0.1` Baseline | **AegisDock `v0.2.0` Measured** | Verification Method |
| --- | --- | --- | --- |
| **Resident Dock Private Memory** | 67.50 MB | **2.73 MB** (−96.0%) | `scripts/bench-memory.ps1` median (`PrivateMemorySize64`) |
| **Resident Dock Working Set** | 111.43 MB | **17.77 MB** (−84.1%) | `scripts/bench-memory.ps1` median (`WorkingSet64`) |
| **Settings Console Resident Memory** | 0 MB (on-demand) | **0 MB** (on-demand) | `0` `msedgewebview2.exe` child processes while dock is idle |
| **Release Binaries (x64)** | 22.42 MB + 2.42 MB | **22.27 MB** (incl. 20.7 MB 16 offline OFL fonts) + **2.36 MB** | `target/x86_64-pc-windows-msvc/release` LTO + strip |
| **Outbound Network & Open Sockets** | 0 bytes | **0 TCP / 0 UDP** | `Get-NetTCPConnection` + `Get-NetUDPEndpoint` |

> Why did Private Memory drop from 67.50 MB to 2.73 MB? AegisDock `v0.2.0` loads bundled offline fonts **lazily on demand** — only registering the single font family configured by the user instead of pre-loading all 28 embedded font faces into GDI memory at startup.

## Installation & Quick Start

### Option 1: Prebuilt Windows Releases (Recommended)
Download from GitHub Releases (`SHA256SUMS.txt` verified):
- **Installer**: `AegisDock-0.2.0-Setup.exe` (per-user install, no administrator privileges required)
- **Portable**: `AegisDock-0.2.0-win64-portable.zip` (extract anywhere and run `aegis-dock.exe`)

### Option 2: Build from Source

```powershell
cargo build --release --target x86_64-pc-windows-msvc -p aegis-app -p aegis-settings
.\target\x86_64-pc-windows-msvc\release\aegis-dock.exe
```

### CLI Firewall Subcommands

```powershell
# Read-only 4-agent permission audit (JSON)
aegis-dock.exe audit --json

# Redacted commit range scan
aegis-dock.exe git-guard --repo . --range HEAD

# Session-safe cache GC dry-run preview
aegis-dock.exe gc --dry-run --json
```

## Configuration & Seamless Migration

- Settings are stored atomically in `%APPDATA%\AegisDock\config.toml`.
- Upgrading from a legacy `%APPDATA%\JHJDock\config.toml` installation migrates automatically and losslessly on first launch while preserving the original file untouched as a backup.
- Optional read-only RocketDock import (`Settings.ini` or Windows registry) is available in `DOCK -> Import`.

## Architecture (2-Binary Process Isolation)

```text
aegis-dock.exe            (Pure Rust + Win32 LayeredWindow + tiny-skia, ZERO WebView2)
  ├── Native Dock Bar + 9 Embedded Themes (Default: Obsidian Monochrome)
  ├── Monochrome Shield HUD Drawer (360×440 native tiny-skia, tray click or menu)
  └── CLI Subcommands (audit / git-guard / gc)

aegis-dock-settings.exe   (On-Demand WebView2 Console, CSP: default-src 'none'; connect-src 'none')
  ├── DOCK Group          (General, Icons, Position, Skins, Labels, Behavior, Items, Import)
  └── FIREWALL Group      (Agent Audit, Git Guard, Cache GC)
```

## License & Third-Party Notices

- Self-authored code: [MIT License](LICENSE)
- Bundled offline fonts (16 families): SIL Open Font License 1.1 (`assets/fonts/*/OFL.txt`)
- Full Rust dependency inventory and upstream license texts: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [docs/licenses/rust-dependencies.md](docs/licenses/rust-dependencies.md), [docs/licenses/rust-licenses.txt](docs/licenses/rust-licenses.txt)
- Trademark notice: RocketDock is a trademark of its respective owner. AegisDock is an independent project and is not affiliated with or endorsed by RocketDock or any hardware manufacturer.
