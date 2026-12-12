<div align="center">
  <img src="assets/brand/aegis-dock.svg" width="96" height="96" alt="AegisDock 모노크롬 방패 엠블럼" />
  <h1>AegisDock</h1>
  <p><strong>Windows용 AI 코딩 에이전트 방화벽 &amp; 네이티브 데스크톱 독</strong></p>
  <p>
    <a href="README.md">English</a> ·
    <a href="README.ko.md"><strong>한국어</strong></a>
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
    <em>10대 AI 코딩 에이전트를 오프라인으로 지켜주는 순수 Rust + Win32 네이티브 데스크톱 독입니다.</em>
  </p>
  <p>
    <img src="docs/media/aegis-dock-launch-hero.gif" width="854" alt="AegisDock 15초 4샷 런치 필름: 네이티브 독, 모노크롬 방패 HUD, MCP·스킬 가드, Git 시크릿 가드, 활성 세션 보호 캐시 GC" />
  </p>
  <p>
    <sub><a href="docs/media/aegis-dock-launch-16x9.mp4">1080p 16:9 런치 필름 원본 보기 (3.08 MB)</a> · 100% 합성 배경, 실제 바탕화면·개인정보 미포함.</sub>
  </p>
</div>

> ### 2트랙 빠른 시작 (Quick Start)
>
> **1. Windows 데스크톱 독 + 9대 방화벽 (`v0.4.0`)**
> [GitHub Releases (`latest`)](https://github.com/JHJoonDev/aegis-dock/releases/latest)에서 SHA-256 해시 검증 바이너리 다운로드:
> `AegisDock-0.4.0-Setup.exe` (관리자 권한 불필요 설치 파일) · `AegisDock-0.4.0-win64-portable.zip` (포터블 압축)
>
> **2. macOS / Linux / CI 개발자 (1줄 GitHub Action &amp; 크로스플랫폼 `aegis-guard` CLI)**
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

- **10대 에이전트 통합 방화벽**: Claude Code·Codex·Cursor·Antigravity·OpenCode·Devin·Windsurf·Cline·Roo Code·Aider/Continue의 권한, MCP·스킬 공급망, Git 푸시 시크릿을 오프라인으로 점검합니다.
- **실수 방지 안전장치**: 활성 AI 세션이 있으면 캐시 정리를 자동 잠그고, `.git`을 건드리지 않는 1초 타임머신 롤백과 `0.0.0.0`/`::` 노출 포트 감시를 제공합니다.
- **초경량·무텔레메트리**: WebView2 없이 순수 Win32로 동작하며(`v0.2.0` 기준 유휴 Private Memory `2.73 MB`, 9대 방화벽 통합 `v0.4.0` 실측 상주 메모리 `~14.6 MB`), 외부 통신과 소켓 오픈이 0건입니다.

---

## 왜 AegisDock인가요?

| 항목 | AegisDock (Pure Rust + Win32) | Electron 런처·대시보드 | 단독 CLI 보안 스크립트 |
| --- | :---: | :---: | :---: |
| 유휴 Private Memory `< 5 MB` (실측: **2.73 MB**) | ✓ | — | ✓ |
| 네트워크 리스너 0개 · 무텔레메트리 | ✓ | — | ✓ |
| 네이티브 Win32 독 + 모노크롬 방패 HUD (독 본체 WebView2 없음) | ✓ | — | — |
| 10대 AI 에이전트 읽기 전용 권한 감사 (Claude / Codex / Cursor / agy / OpenCode / Devin / Windsurf / Cline / Roo / Aider) | ✓ | — | — |
| 오프라인 MCP &amp; 스킬 공급망 스캐너 (`aegis-mcp-guard`) | ✓ | — | — |
| 값 비노출(Redacted) `pre-push` Git 시크릿·과금 API·모델 가중치 가드 (`aegis-gitguard`) | ✓ | — | ✓ |
| 활성 세션 자동 잠금 캐시 정리 (`aegis-gc`) | ✓ | — | — |
| 내장 멀티 에이전트 토큰 원장·30일 히트맵·스래시 루프 탐지 (`aegis-ledger`) | ✓ | — | — |
| 단일 `Setup.exe` & 포터블 ZIP (Python/Node 런타임 불필요) | ✓ | ✓ | — |

## 내장 9대 AI 에이전트 방화벽 & 안전장치 (v0.4.0)

1. **10대 에이전트 권한 감사 (`aegis-audit`)**
   - **Claude Code · Codex · Cursor · Antigravity(`agy`) · OpenCode · Devin · Windsurf · Cline · Roo Code · Aider / Continue** 설정을 읽기 전용으로 점검합니다.
   - `auth.json`, `.credentials.json`, `oauth_creds.json`, `*.pem`, `*.key`, `.env*` 등 자격 증명 파일은 **절대 열람하지 않습니다**.
   - 위험도를 `High / Medium / Info / Ok` 4단계로 분류하며, 선택적 보강 작업은 반드시 Dry-Run 미리보기와 백업 생성 후 원자적으로 적용합니다.
2. **MCP & 스킬 공급망 스캐너 (`aegis-mcp-guard`)**
   - 10대 에이전트의 MCP 설정과 로컬 `SKILL.md`에서 버전 미고정 원격 실행(`UNPINNED_REMOTE_EXEC`), 평문 시크릿(`PLAINTEXT_SECRET_IN_MCP`, `[REDACTED]` 마스킹), 비암호화 외부 HTTP / `0.0.0.0` 바인딩(`UNTRUSTED_REMOTE_TRANSPORT`), 프롬프트 인젝션·유출 패턴(`SKILL_PROMPT_OR_EXFIL_RISK`)을 오프라인 정적 탐지합니다.
3. **Git 시크릿·과금·가중치 가드 (`aegis-gitguard`)**
   - 모니터링 저장소에 `aegis-dock.exe git-guard --hook` 래퍼를 비파괴로 장착합니다(기존 커스텀 훅은 `pre-push.sanitizer-original`로 보존, `core.hooksPath` 비파괴).
   - 로컬 사용자 경로, 개인 이메일(`noreply` 제외), API 토큰·개인키, `.env*`, 모델 가중치(`.tflite`/`.task`/`.gguf`/`.safetensors`/`.onnx`/`.pt`/`.pth`), 유료 미디어 API 오용을 **값 비노출(Redacted)** 방식으로 차단하며 차단 시 독 상단에 **2초 모노크롬 슬라이드업 배너**를 표시합니다(`prefers-reduced-motion` 준수).
4. **활성 세션 보호 캐시 정리 (`aegis-gc`)**
   - **Fail-Closed 활성 세션 잠금**: 실행 중인 코딩 에이전트 프로세스(`claude`, `codex`, `cursor`, `agy`, `herdr`) 또는 최근 10분 내 세션 활동이 감지되면 정리를 자동 잠금합니다.
   - **재귀 Hard Denylist + NTFS 정션/심볼릭 링크 차단**: 자격 증명, 설정, `.env*`, SQLite DB, `AGENTS.md`/`CLAUDE.md`, `skills`, `memories`, `.git`을 절대 보호합니다.
   - 기본 **Dry-Run 미리보기**와 **Windows 휴지통 우선 이동**으로 안전하게 공간을 회수합니다.
5. **내장 에이전트 원장 (`aegis-ledger`) & `Ctrl+Shift+A` 네이티브 커맨드 바**
   - 30일 인라인 SVG 활동 히트맵(Zero-CDN), 에이전트·저장소별 토큰 점유(`Exact` vs `Est.` 구분), **헛도는 루프(`Thrash Alerts`)**를 오프라인 분석합니다.
   - **`Ctrl+Shift+A`**로 네이티브 방패 HUD 커맨드 바를 즉시 열어 숫자(`1`~`9`) 독 항목 실행 및 `/audit`, `/mcp`, `/arm`, `/gc`, `/ledger`, `/rewind`, `/proxy`, `/snap`, `/rollback`, `/settings` 명령(`Tab` 자동완성)을 실행할 수 있습니다.
   - CLI 서브커맨드: `aegis-dock.exe audit --json`, `mcp-guard --json`, `git-guard`, `gc --dry-run --json`, `ledger --days 30 --json`, `rewind save|list|diff|restore`, `mcp-proxy --target <cmd> -- <args...>`, `timemachine snapshot|list|diff|restore`, `portwatch [--json] [--kill <pid>]`.
6. **`.git` 무오염 작업폴더 타임머신 (`aegis-rewind`)**
   - 대상 저장소의 `.git` 인덱스·히스토리를 단 1바이트도 건드리지 않는 격리 SHA-256 CAS 스냅샷 엔진으로, 복원 직전 `pre-restore` 안전 스냅샷을 자동 생성하며 Hard Denylist 자격증명 무열람·NTFS 정션 미추적·경로 순회 즉시 차단을 보장합니다.
7. **로컬 `stdio` MCP 실시간 방화벽 중계기 (`aegis-proxy`) & 공식 `winget` 매니페스트 생성기**
   - 네트워크 소켓 `0건`(`TCP 0, UDP 0`) 로컬 `stdio` 파이프에서 민감 자격증명 경로(`-32001`), 파괴적 셸/원격 실행(`-32002`), 유료 미디어 API 호출(`-32003`)을 실행 전 차단하고 응답 평문 토큰을 `[REDACTED]`로 마스킹합니다.
   - `scripts/generate_winget_manifests.py`로 WinGet `1.6.0` 표준 4개 매니페스트 생성 및 SHA-256·라이선스·프라이버시 정합성을 자체 검증합니다.
8. **초경량 워킹트리 타임머신 금고 (`aegis-timemachine`)**
   - `%LOCALAPPDATA%\AegisDock\timemachine\<repo-hash>\` 기반 SHA-256 CAS 스냅샷(`8 MiB`/파일 · `64 MiB`/스냅샷 상한, Hard Denylist 시크릿·모델 웨이트 제외, 보존 한도 프루닝·고아 블롭 GC), 선택 파일 복원(`--path`), 복원 직전 `pre-restore-safety` 자동 백업 후 원자적 교체를 지원합니다.
9. **순수 Win32 로컬 리스닝 포트 & 좀비 서버 레이더 (`aegis-portwatch`)**
   - 소켓 오픈 `0건`·`netstat` 서브프로세스 `0건` 순수 Win32 `GetExtendedTcpTable`/`GetExtendedUdpTable` FFI로 `0.0.0.0`/`::` 노출 개발 서버·DB 포트를 `HIGH`로 즉시 경고하고, Protected Process Allowlist는 `ERR_PROTECTED_PROCESS`로 종료를 하드 차단합니다.

## 실측 메모리·경량화 벤치마크

누구나 `scripts/bench-memory.ps1`로 로컬에서 동일 조건을 재현할 수 있습니다.

| 측정 항목 | 기존 `v0.1` 기준 | **AegisDock `v0.2.0` 실측** | 측정 방식 |
| --- | --- | --- | --- |
| **상주 독 Private Memory** | 67.50 MB | **2.73 MB** (−96.0%) | `scripts/bench-memory.ps1` 중앙값 |
| **상주 독 Working Set** | 111.43 MB | **17.77 MB** (−84.1%) | `scripts/bench-memory.ps1` 중앙값 |
| **설정 콘솔 상주 메모리** | 0 MB (온디맨드) | **0 MB** (온디맨드) | 독 유휴 시 `msedgewebview2.exe` 자식 0개 |
| **릴리스 바이너리 (x64)** | 22.42 MB + 2.42 MB | **22.27 MB** (내장 16종 OFL 폰트 20.7 MB 포함) + **2.36 MB** | `target/x86_64-pc-windows-msvc/release` LTO + strip |
| **네트워크 소켓** | 0 bytes | **TCP 0 / UDP 0** | `Get-NetTCPConnection` + `Get-NetUDPEndpoint` |

> **참고 (`v0.4.0`)**: 9대 방화벽 기능을 모두 포함한 `v0.4.0` 상주 독(`aegis-dock.exe`) 실측 메모리는 **`~14.6 MB`**이며, 유휴 시 WebView2 자식 프로세스와 네트워크 소켓은 여전히 0건입니다.

## 설치 및 빠른 시작

- **설치 파일**: `AegisDock-0.4.0-Setup.exe` (관리자 권한 불필요, 사용자 단위 설치)
- **포터블 압축**: `AegisDock-0.4.0-win64-portable.zip` (압축 해제 후 `aegis-dock.exe` 실행)
- **자동 설정 마이그레이션**: 기존 `%APPDATA%\JHJDock\config.toml`이 있으면 첫 실행 시 원본을 건드리지 않고 `%APPDATA%\AegisDock\config.toml`로 무손실 자동 복사합니다.

### 소스 빌드 및 검증 명령

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
node --test crates/aegis-settings/tests/*.test.cjs
py -3.11 scripts/privacy_scan.py --self-test
py -3.11 scripts/privacy_scan.py
```

## 라이선스 및 고지

- 자체 코드: [MIT License](LICENSE)
- 내장 오프라인 글꼴 16종: SIL OFL-1.1 (`assets/fonts/*/OFL.txt`)
- 전체 Rust 의존성 및 원문 라이선스: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [docs/licenses/rust-dependencies.md](docs/licenses/rust-dependencies.md), [docs/licenses/rust-licenses.txt](docs/licenses/rust-licenses.txt)
- RocketDock은 해당 소유자의 상표이며, AegisDock은 독립 오픈소스 프로젝트로 RocketDock 또는 물리 암호화 하드웨어 제조사와 무관합니다.
