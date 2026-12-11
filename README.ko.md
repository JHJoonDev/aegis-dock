<div align="center">
  <img src="assets/brand/aegis-dock.svg" width="96" height="96" alt="AegisDock 모노크롬 방패 엠블럼" />
  <h1>AegisDock</h1>
  <p><strong>Windows용 AI 코딩 에이전트 방화벽 &amp; 네이티브 데스크톱 독</strong></p>
  <p>
    <a href="README.md">English</a> ·
    <a href="README.ko.md"><strong>한국어</strong></a>
  </p>
  <p>
    <em>순수 Rust + Win32 네이티브 독에 Claude Code · Codex · Cursor · Antigravity(agy) 권한 감사, Git 시크릿 차단 가드, 활성 세션 보호 캐시 정리를 통합한 100% 오프라인 · 무텔레메트리 오픈소스 도구입니다.</em>
  </p>
  <p>
    <img src="docs/media/aegisdock-hero.gif" width="854" alt="AegisDock 10초 데모 영상" />
  </p>
  <p>
    <sub><a href="docs/media/aegisdock-hero.mp4">1280×720 H.264 데모 보기 (167 KB)</a> · 100% 합성 배경, 실제 바탕화면·개인정보 미포함.</sub>
  </p>
</div>

---

## 왜 AegisDock인가요?

| 항목 | AegisDock (Pure Rust + Win32) | Electron 런처·대시보드 | 단독 CLI 보안 스크립트 |
| --- | :---: | :---: | :---: |
| 유휴 Private Memory `< 5 MB` (실측: **2.73 MB**) | ✓ | — | ✓ |
| 네트워크 리스너 0개 · 무텔레메트리 | ✓ | — | ✓ |
| 네이티브 Win32 독 + 모노크롬 방패 HUD (독 본체 WebView2 없음) | ✓ | — | — |
| 4대 AI 에이전트 읽기 전용 권한 감사 (Claude / Codex / Cursor / agy) | ✓ | — | — |
| 값 비노출(Redacted) `pre-push` Git 시크릿 가드 (`aegis-gitguard`) | ✓ | — | ✓ |
| 활성 세션 자동 잠금 캐시 정리 (`aegis-gc`) | ✓ | — | — |
| 단일 `Setup.exe` & 포터블 ZIP (Python/Node 런타임 불필요) | ✓ | ✓ | — |

## 내장 3대 AI 에이전트 방화벽

1. **에이전트 권한 감사 (`aegis-audit`)**
   - **Claude Code · Codex · Cursor · Antigravity(`agy`)** 설정 파일을 읽기 전용으로 점검합니다.
   - `auth.json`, `.credentials.json`, `oauth_creds.json`, `*.pem`, `*.key`, `.env*` 등 자격 증명 파일은 **절대 열람하지 않습니다**.
   - 위험도를 `High / Medium / Info / Ok` 4단계로 분류하며, 선택적 보강 작업은 반드시 Dry-Run 미리보기와 백업 생성 후 원자적으로 적용합니다.
2. **Git 시크릿·정책 가드 (`aegis-gitguard`)**
   - 모니터링 저장소에 `aegis-dock.exe git-guard --hook` 래퍼를 비파괴로 장착합니다(기존 커스텀 훅은 `pre-push.sanitizer-original`로 보존, `core.hooksPath` 비파괴).
   - 로컬 사용자 경로, 개인 이메일(`noreply` 제외), API 토큰·개인키, `.env*`, 모델 바이너리(`.tflite`/`.task`/`.gguf`), 금지된 미디어 API 오용을 **값 비노출(Redacted)** 방식으로 차단합니다.
3. **활성 세션 보호 캐시 정리 (`aegis-gc`)**
   - **Fail-Closed 활성 세션 잠금**: 실행 중인 코딩 에이전트 프로세스(`claude`, `codex`, `cursor`, `agy`, `herdr`) 또는 최근 10분 내 세션 활동이 감지되면 정리를 자동 잠금합니다.
   - **재귀 Hard Denylist + NTFS 정션/심볼릭 링크 차단**: 자격 증명, 설정, `.env*`, SQLite DB, `AGENTS.md`/`CLAUDE.md`, `skills`, `memories`, `.git`을 절대 보호합니다.
   - 기본 **Dry-Run 미리보기**와 **Windows 휴지통 우선 이동**으로 안전하게 공간을 회수합니다.

## 실측 메모리·경량화 벤치마크

누구나 `scripts/bench-memory.ps1`로 로컬에서 동일 조건을 재현할 수 있습니다.

| 측정 항목 | 기존 `v0.1` 기준 | **AegisDock `v0.2.0` 실측** | 측정 방식 |
| --- | --- | --- | --- |
| **상주 독 Private Memory** | 67.50 MB | **2.73 MB** (−96.0%) | `scripts/bench-memory.ps1` 중앙값 |
| **상주 독 Working Set** | 111.43 MB | **17.77 MB** (−84.1%) | `scripts/bench-memory.ps1` 중앙값 |
| **설정 콘솔 상주 메모리** | 0 MB (온디맨드) | **0 MB** (온디맨드) | 독 유휴 시 `msedgewebview2.exe` 자식 0개 |
| **릴리스 바이너리 (x64)** | 22.42 MB + 2.42 MB | **22.27 MB** (내장 16종 OFL 폰트 20.7 MB 포함) + **2.36 MB** | `target/x86_64-pc-windows-msvc/release` LTO + strip |
| **네트워크 소켓** | 0 bytes | **TCP 0 / UDP 0** | `Get-NetTCPConnection` + `Get-NetUDPEndpoint` |

## 설치 및 빠른 시작

- **설치 파일**: `AegisDock-0.2.0-Setup.exe` (관리자 권한 불필요, 사용자 단위 설치)
- **포터블 압축**: `AegisDock-0.2.0-win64-portable.zip` (압축 해제 후 `aegis-dock.exe` 실행)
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
