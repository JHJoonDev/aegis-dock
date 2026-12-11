# Windows 빌드·배포

## 준비

- Windows 11 x64, Rust stable의 `x86_64-pc-windows-msvc` 툴체인.
- Visual Studio Build Tools의 C++ 빌드 도구와 Windows SDK.
- 설정 창에는 Microsoft Edge WebView2 Runtime이 필요하다. 실행 시 시스템에 설치된 런타임을 사용한다.
- 브랜드 아이콘은 저장소에 포함되어 있어 일반 빌드에 Python은 필요 없다.

## 빌드

저장소 루트에서 실행한다.

```powershell
cargo build --release --target x86_64-pc-windows-msvc -p aegis-app -p aegis-settings
cargo test -p aegis-core -p aegis-compat -p aegis-app
```

결과: `target/x86_64-pc-windows-msvc/release/aegis-dock.exe`, `aegis-dock-settings.exe`.
`CARGO_TARGET_DIR`을 지정한 경우 해당 target 디렉터리 아래에 생성된다.

## ZIP 패키지

```powershell
& '.\scripts\package.ps1'
# 이미 같은 target으로 release 빌드를 마친 경우
& '.\scripts\package.ps1' -SkipBuild
# 검증을 마친 기존 target/release의 실행 파일을 그대로 담기
& '.\scripts\package.ps1' -SkipBuild -ReleaseDirectory '.\target\release'
```

위 예시는 저장소 루트에서 실행한다. 스크립트 자체는 현재 작업 폴더와 관계없이 동작한다. 기본 실행은 두 release 프로그램을 빌드하고,
`dist/AegisDock-<Cargo 버전>-win64.zip`에 프로그램 2개, README, BUILD 안내, MIT LICENSE 공지를 담는다.
배포본에는 `THIRD_PARTY_NOTICES.md`, `docs/licenses/`의 라이선스 문서,
글꼴 OFL/LICENSE·출처 manifest와 테마 LICENSE·manifest도 포함한다. 글꼴·테마 이미지는 실행 파일에 내장한다.
`-Version 0.1.0`으로 패키지 이름의 버전을 지정할 수도 있다.
`-SkipBuild`는 기존 release 파일을 사용하므로 최신 소스로 먼저 빌드해야 한다.
`-ReleaseDirectory`는 `-SkipBuild`와 함께 사용하며 지정한 기존 두 실행 파일을 재빌드 없이 담는다.
이 경우에도 x64 PE 검증을 수행한다.
스크립트는 프로그램을 실행하거나 설치·자동 실행·레지스트리를 변경하지 않는다.
`dist/`는 Git 제외 대상이다. 설치된 RocketDock 리소스·설정·모델·개인 파일은 ZIP에 넣지 않는다.

ZIP을 풀고 `aegis-dock.exe`를 실행한다. `aegis-dock-settings.exe`는 같은 폴더에 둔다.
설정 파일 기본 위치는 `%APPDATA%\AegisDock\config.toml`이다.
설정이 없고 RocketDock 설치가 발견되면 기존 설정을 읽어 AegisDock 설정으로 가져온다.
선택한 스킨/아이콘이 외부 파일을 참조하면 해당 파일은 사용자 PC에 남아 있어야 한다.

## 설치 EXE

Windows용 Inno Setup 6을 설치한 뒤 기존 ZIP으로 Windows 11 x64용 설치 파일을 만든다. Rust 재빌드는 하지 않는다.

```powershell
& '.\scripts\build-installer.ps1' -PackagePath '.\dist\AegisDock-0.1.0-win64.zip'
```

결과: `dist/AegisDock-0.1.0-Setup.exe`와 `.exe.sha256`. 빌드가 끝나면 SHA256을 출력한다.
컴파일러는 `%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe` 등에서 찾는다.
다른 버전은 `-Version`, 컴파일러 위치는 `-CompilerPath`로 지정한다.

설치 대상은 Windows 11 x64이며, 현재 설치 파일에는 코드 서명이 없다.
설치 파일을 실행하면 현재 사용자용 `%LOCALAPPDATA%\Programs\AegisDock`에 설치하고
시작 메뉴 바로가기를 만든다. 바탕 화면 바로가기와 Windows 로그인 시 자동 실행은 선택 사항이다.
자동 실행을 선택하면 이전 실행 경로를 새 설치 경로로 바꾸고 기본 설정 파일을 사용한다.
기존 `--config` 사용자 지정 경로는 이전하지 않으므로 설치 후 기본 설정 위치로 옮기거나 실행 인수를 다시 지정한다.
설정 창에는 별도로 설치된 Microsoft Edge WebView2 Runtime이 필요하다.
제거는 Windows 설정의 설치된 앱에서 AegisDock을 선택한다.
사용자 설정 `%APPDATA%\AegisDock\config.toml`은 제거 후에도 남는다.

## 브랜드 아이콘 재생성

직접 작성한 `assets/brand/aegis-dock.svg`가 원본이다. 외부 로고나 RocketDock 이미지는 사용하지 않았다.

```powershell
py -3.11 -m venv analysis-work/t175/.venv-brand
& analysis-work/t175/.venv-brand/Scripts/python.exe -m pip install -r scripts/brand-requirements.txt
& analysis-work/t175/.venv-brand/Scripts/python.exe scripts/generate_brand.py
```

- `assets/brand/aegis-dock.ico`: 앱·설정 창 공통 아이콘.
- `tray-light.ico`: 밝은 작업 표시줄용 짙은 심볼. `tray-dark.ico`: 어두운 작업 표시줄용 밝은 심볼.
- 각 ICO에 16/20/24/32/48/64/128/256px PNG 프레임을 포함한다.
- PNG 미리보기: Git 제외 `analysis-work/t175/brand/`.
