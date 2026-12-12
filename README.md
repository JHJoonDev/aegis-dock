<div align="center">
  <img src="assets/brand/aegis-dock.svg" width="96" height="96" alt="AegisDock monochrome shield emblem" />
  <h1>AegisDock</h1>
  <p><strong>AI Coding Agent Firewall &amp; Desktop Dock for Windows</strong></p>
  <p>
    <a href="README.md"><strong>English</strong></a> ·
    <a href="README.ko.md">한국어</a>
  </p>
  <p>
    <a href="https://github.com/JHJoonDev/aegis-dock/actions/workflows/ci.yml"><img alt="CI Status" src="https://github.com/JHJoonDev/aegis-dock/actions/workflows/ci.yml/badge.svg" /></a>
    <img alt="CLI &amp; Action: Linux · macOS · Windows" src="https://img.shields.io/badge/CLI%20%26%20Action-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-111318?style=flat-square" />
    <img alt="Desktop Dock: Windows 11 x64" src="https://img.shields.io/badge/Desktop%20Dock-Windows%2011%20x64-111318?style=flat-square" />
    <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-111318?style=flat-square" />
    <img alt="Telemetry: Zero" src="https://img.shields.io/badge/Telemetry-Zero-22C55E?style=flat-square" />
    <img alt="Releases: SHA-256 Verified" src="https://img.shields.io/badge/Releases-SHA--256%20Verified-111318?style=flat-square" />
  </p>
  <p>
    <em>Fast native Rust Windows dock with nine built-in offline firewalls for 10 AI coding agents — zero telemetry, zero open sockets.</em>
  </p>
  <p>
    <img src="docs/media/aegis-dock-launch-hero.gif" width="854" alt="AegisDock 15-second 4-shot launch film: native dock, Obsidian Shield HUD, MCP/Skill Guard, Git Secret Guard, and Session-Safe Cache GC" />
  </p>
  <p>
    <sub><a href="docs/media/aegis-dock-launch-16x9.mp4">Watch full 1080p 16:9 launch film (3.08 MB)</a> · 100% synthetic backdrop, zero real desktop data.</sub>
  </p>
</div>

> ### Quick Start (2 Tracks)
>
> **1. Windows Desktop Dock + 9 Built-In Firewalls (`v0.4.0`)**
> Download verified binaries from [GitHub Releases (`latest`)](https://github.com/JHJoonDev/aegis-dock/releases/latest):
> `AegisDock-0.4.0-Setup.exe` (per-user installer, no admin required) · `AegisDock-0.4.0-win64-portable.zip` (portable archive)
>
> **2. macOS / Linux / CI Developers (1-Line GitHub Action &amp; Cross-Platform `aegis-guard` CLI)**
>
> ```yaml
> # .github/workflows/aegis-guard.yml
> - uses: JHJoonDev/aegis-dock@main
> ```
>
> ```bash
> cargo install --git https://github.com/JHJoonDev/aegis-dock aegis-guard
> aegis-guard mcp-guard --path . --no-home --fail-on-high
> aegis-guard git-guard --range HEAD
> ```

- **10-Agent Guard**: Audits permissions, MCP servers, local skills, and Git pushes across Claude Code, Codex, Cursor, Antigravity, OpenCode, Devin, Windsurf, Cline, Roo Code, and Aider/Continue.
- **Fail-Closed Safety**: Locks cache cleanup while AI sessions run, snapshots working trees without touching `.git`, and flags `0.0.0.0`/`::` exposed dev ports.
- **100% Offline Native Win32**: Pure Rust dock with zero WebView2 overhead at idle (`2.73 MB` v0.2.0 baseline / `~14.6 MB` v0.4.0 with all 9 firewalls) and zero outbound traffic.

---

## Why AegisDock?

| Capability | AegisDock (Pure Rust + Win32) | Electron Launchers & Dashboards | Standalone CLI Scripts |
| --- | :---: | :---: | :---: |
| Idle Private Memory `< 5 MB` (Measured: **2.73 MB**) | ✓ | — | ✓ |
| Zero Network Listeners & Zero Telemetry | ✓ | — | ✓ |
| Native Win32 Dock + Monochrome Shield HUD (No WebView2 in Dock) | ✓ | — | — |
| 10-Agent Read-Only Permission Audit (Claude / Codex / Cursor / agy / OpenCode / Devin / Windsurf / Cline / Roo / Aider) | ✓ | — | — |
| Offline MCP &amp; Skill Supply-Chain Scanner (`aegis-mcp-guard`) | ✓ | — | — |
| Redacted `pre-push` Git Secret, Billing API &amp; Model Weight Guard (`aegis-gitguard`) | ✓ | — | ✓ |
| Fail-Closed Active-Session-Protected Cache GC (`aegis-gc`) | ✓ | — | — |
| Built-in Multi-Agent Token Ledger, 30d Heatmap &amp; Thrash Detector (`aegis-ledger`) | ✓ | — | — |
| Single `Setup.exe` & Portable ZIP (No Python/Node Runtime Required) | ✓ | ✓ | — |

## Nine Built-In AI Coding Agent Firewalls & Safeguards (v0.4.0)

1. **10-Agent Permission Audit (`aegis-audit`)**:
   - Read-only inspection across **Claude Code**, **Codex**, **Cursor**, **Antigravity (`agy`)**, **OpenCode**, **Devin**, **Windsurf**, **Cline**, **Roo Code**, and **Aider / Continue**.
   - **Hard Security Invariant**: Never opens or reads credential/token files (`auth.json`, `.credentials.json`, `oauth_creds.json`, `*.pem`, `*.key`, `.env*`, browser cookies/keyrings).
   - Ranks findings (`High` / `Medium` / `Info` / `Ok`) with opt-in dry-run preview and automatic backup before any hardening edit.
2. **MCP & Skill Supply-Chain Scanner (`aegis-mcp-guard`)**:
   - Offline static inspection of MCP server configs and local `SKILL.md` files for unpinned remote execution (`UNPINNED_REMOTE_EXEC`), plaintext secrets (`PLAINTEXT_SECRET_IN_MCP`, strictly `[REDACTED]`), non-loopback plain HTTP / `0.0.0.0` transport (`UNTRUSTED_REMOTE_TRANSPORT`), and prompt-injection/exfiltration risks (`SKILL_PROMPT_OR_EXFIL_RISK`).
3. **Git Secret, Billing & Weight Guard (`aegis-gitguard`)**:
   - Monitors local Git repositories and installs a non-destructive `pre-push` wrapper (`aegis-dock.exe git-guard --hook`), preserving any existing custom hook as `pre-push.sanitizer-original` and never clobbering `core.hooksPath`.
   - **Redacted Fail-Closed Output + 2s Blocked Toast**: Blocks personal local paths, personal emails (allowing `noreply`), API keys, private keys, `.env*` files, ML model binaries (`.tflite`, `.task`, `.gguf`, `.safetensors`, `.onnx`, `.pt`, `.pth`), and forbidden paid media API misuse — displaying a 2-second monochrome slide-up banner on block (respecting reduced-motion).
4. **Session-Safe Cache GC (`aegis-gc`)**:
   - **Fail-Closed Active Session Lock**: Automatically locks cleanup whenever a live AI coding agent process (`claude`, `codex`, `cursor`, `agy`, `herdr`) or recent session activity (< 10 min) is detected.
   - **Recursive Hard Denylist + NTFS Reparse/Junction Protection**: Never traverses symlinks/junctions or deletes credentials, settings, `.env*`, SQLite DBs, `AGENTS.md`/`CLAUDE.md`, `skills`, `memories`, or `.git`.
   - **Dry-Run Default + Windows Recycle Bin Priority**: Always previews reclaimable bytes first; moves eligible Stage 1 caches (and opt-in 30-day stale Stage 2 build folders) to the Recycle Bin by default.
5. **Built-In Multi-Agent Ledger (`aegis-ledger`)**:
   - Read-only local session analytics with an inline 30-day SVG heatmap (zero CDN), per-agent & per-repo token breakdown (`Exact` vs `Est.` badges), and spin-loop / edit-oscillation **Thrash Alerts**.
   - Native **`Ctrl+Shift+A` Keyboard Command Bar** in the Shield HUD (`1`–`9` launch dock items, `/audit`, `/mcp`, `/arm`, `/gc`, `/ledger`, `/rewind`, `/proxy`, `/snap`, `/rollback`, `/settings` with `Tab` autocomplete).
6. **`.git`-Untouched Working-Tree Time Machine (`aegis-rewind`)**:
   - SHA-256 content-addressed local snapshot store (`%LOCALAPPDATA%\AegisDock\rewind\<workspace-hash>\`) that never modifies `.git` objects, index, or history.
   - Automatic `pre-restore` safety snapshot before every rollback, strict Hard Denylist zero-read exclusion, NTFS Junction/symlink non-traversal, and fail-closed path traversal rejection (`aegis-dock.exe rewind save|list|diff|restore`).
7. **Local `stdio` MCP Real-Time Firewall Proxy (`aegis-proxy`) & Official `winget` Manifest Generator**:
   - Zero-socket (`TCP 0, UDP 0`) JSON-RPC 2.0 `stdio` relay (`aegis-dock.exe mcp-proxy --target <cmd> -- <args...>`) blocking Hard Denylist credential paths (`-32001`), destructive shell/remote execution (`-32002`), and forbidden paid media API calls (`-32003`), while redacting plaintext response tokens (`[REDACTED]`).
   - Deterministic WinGet `1.6.0` 4-file manifest generator & verifier (`scripts/generate_winget_manifests.py`).
8. **Lightweight Working-Tree TimeMachine Vault (`aegis-timemachine`)**:
   - SHA-256 content-addressed snapshot store (`%LOCALAPPDATA%\AegisDock\timemachine\<repo-hash>\`) with `8 MiB` per-file / `64 MiB` per-snapshot caps, Hard Denylist zero-read exclusion, model-weight exclusion, retention pruning + orphan blob GC, selective file restore (`--path`), and automatic `pre-restore-safety` backup before atomic rollback (`aegis-dock.exe timemachine snapshot|list|diff|restore`).
9. **Pure Win32 Local Listening Port & Zombie Server Radar (`aegis-portwatch`)**:
   - Zero-socket, zero-subprocess Win32 IP Helper API (`GetExtendedTcpTable` / `GetExtendedUdpTable`) scanner flagging `0.0.0.0`/`::` exposed dev servers and DB ports as `HIGH` while isolating `127.0.0.1`/`::1` as `SAFE`, with Protected Process Allowlist hard-blocking (`ERR_PROTECTED_PROCESS`) before any termination (`aegis-dock.exe portwatch [--json] [--kill <pid>]`).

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
>
> **Note (`v0.4.0`)**: With all nine built-in firewalls active, measured resident memory of `aegis-dock.exe` is **`~14.6 MB`** (still zero WebView2 child processes and `0 TCP / 0 UDP` sockets).

## Installation & Quick Start

### Option 1: Prebuilt Windows Releases (Recommended)
Download from GitHub Releases (`SHA256SUMS.txt` verified):
- **Installer**: `AegisDock-0.4.0-Setup.exe` (per-user install, no administrator privileges required)
- **Portable**: `AegisDock-0.4.0-win64-portable.zip` (extract anywhere and run `aegis-dock.exe`)

### Option 2: Build from Source

```powershell
cargo build --release --target x86_64-pc-windows-msvc -p aegis-app -p aegis-settings
.\target\x86_64-pc-windows-msvc\release\aegis-dock.exe
```

### CLI Firewall Subcommands

```powershell
# Read-only 10-agent permission audit (JSON)
aegis-dock.exe audit --json

# Offline MCP server & local skill supply-chain scan (JSON)
aegis-dock.exe mcp-guard --json

# Redacted commit range scan
aegis-dock.exe git-guard --repo . --range HEAD

# Session-safe cache GC dry-run preview
aegis-dock.exe gc --dry-run --json

# 30-day local multi-agent token ledger & thrash detector (JSON)
aegis-dock.exe ledger --days 30 --json
```

## Configuration & Seamless Migration

- Settings are stored atomically in `%APPDATA%\AegisDock\config.toml`.
- Upgrading from a legacy `%APPDATA%\JHJDock\config.toml` installation migrates automatically and losslessly on first launch while preserving the original file untouched as a backup.
- Optional read-only RocketDock import (`Settings.ini` or Windows registry) is available in `DOCK -> Import`.

## Architecture (2-Binary Process Isolation)

```text
aegis-dock.exe            (Pure Rust + Win32 LayeredWindow + tiny-skia, ZERO WebView2)
  ├── Native Dock Bar + 9 Embedded Themes + 2s Blocked Slide-Up Toast
  ├── Monochrome Shield HUD Drawer (380×516 native tiny-skia, Ctrl+Shift+A Command Bar)
  └── CLI Subcommands (audit / mcp-guard / git-guard / gc / ledger)

aegis-dock-settings.exe   (On-Demand WebView2 Console, CSP: default-src 'none'; connect-src 'none')
  ├── DOCK Group          (General, Icons, Position, Skins, Labels, Behavior, Items, Import)
  └── FIREWALL Group      (Agent Audit 10, MCP & Skill Guard, Git & Billing Guard, Cache GC, Agent Ledger)
```

## License & Third-Party Notices

- Self-authored code: [MIT License](LICENSE)
- Bundled offline fonts (16 families): SIL Open Font License 1.1 (`assets/fonts/*/OFL.txt`)
- Full Rust dependency inventory and upstream license texts: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [docs/licenses/rust-dependencies.md](docs/licenses/rust-dependencies.md), [docs/licenses/rust-licenses.txt](docs/licenses/rust-licenses.txt)
- Trademark notice: RocketDock is a trademark of its respective owner. AegisDock is an independent project and is not affiliated with or endorsed by RocketDock or any hardware manufacturer.
