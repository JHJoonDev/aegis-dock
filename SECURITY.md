# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Supported |
| `< 0.2.0` | Unsupported |

## Security Architecture & Guarantees

AegisDock is engineered as a **100% local, zero-telemetry** Windows desktop launcher and AI coding agent firewall:

- **No network listeners or outbound telemetry**: `aegis-dock.exe` opens zero TCP/UDP sockets and embeds no analytics or crash-reporting SDKs.
- **Process isolation**: The resident dock (`aegis-dock.exe`) never loads WebView2. The Settings & Firewall Console (`aegis-dock-settings.exe`) runs on-demand with a strict CSP (`default-src 'none'; connect-src 'none'`).
- **Read-only permission auditing (`aegis-audit`)**: Never opens or reads credential/token files (`auth.json`, `.credentials.json`, `oauth_creds.json`, `*.pem`, `*.key`, `.env*`). Optional hardening actions require an explicit dry-run preview and write a timestamped backup before atomic replacement.
- **Redacted pre-push scanning (`aegis-gitguard`)**: Fail-closed commit inspection reports only abbreviated commit hashes, locations, and rule IDs — never raw secret values, personal emails, or offending file names.
- **Fail-closed session-safe cache GC (`aegis-gc`)**: Refuses deletion whenever an active AI coding agent process or recent session activity is detected, blocks NTFS reparse points/junctions/symlinks and recursive hard-denied paths, and moves eligible entries to the Windows Recycle Bin by default.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on `JHJoonDev/aegis-dock`. Do not open public issues containing proof-of-concept exploits, tokens, or local machine paths.

We aim to acknowledge reports within 72 hours and publish verified fixes with SHA-256 checksums on GitHub Releases.
