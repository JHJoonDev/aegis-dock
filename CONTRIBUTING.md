# Contributing to AegisDock

Thank you for helping make **AegisDock** (`AI Coding Agent Firewall & Desktop Dock`) safer, faster, and cleaner.

## Development Prerequisites

- Windows 11 x64 (`x86_64-pc-windows-msvc`)
- Rust stable toolchain (`cargo`, `clippy`, `rustfmt`)
- Node.js 20+ (for Settings UI unit tests via `node --test`)
- Python 3.11+ (for `scripts/privacy_scan.py`)
- Optional: Inno Setup 6 (`ISCC.exe`) for building `Setup.exe`

## Required Verification Before Opening a Pull Request

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
node --test crates/aegis-settings/tests/*.test.cjs
py -3.11 scripts/privacy_scan.py --self-test
py -3.11 scripts/privacy_scan.py
```

## Privacy & Licensing Rules

1. **Zero Personal Data**: Never commit absolute user profile paths, personal email addresses, `.env` files, credential files, real desktop screenshots, or ML model binaries.
2. **Zero Telemetry**: Do not introduce external CDN requests, analytics SDKs, or background network sockets.
3. **License Compatibility**: Self-authored code is licensed under MIT. Keep third-party Rust dependencies compatible with MIT distribution (no GPL/AGPL crates) and regenerate `docs/licenses/rust-dependencies.md` and `docs/licenses/rust-licenses.txt` whenever `Cargo.lock` changes.
4. **Minimal, Verified Changes**: Prefer focused PRs with unit/integration tests covering both happy paths and fail-closed safety invariants.
