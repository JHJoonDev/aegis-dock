# 공개 저장소 개인정보 검사

저장소 루트 기준으로 실행한다. Python 3.11 표준 라이브러리만 필요하다.

```powershell
py -3.11 scripts/privacy_scan.py --self-test
py -3.11 scripts/privacy_scan.py
git add -A --dry-run
```

검사 대상은 Git이 추적하는 파일과 `.gitignore`에 제외되지 않은 새 파일이다.
실제 stage·커밋·네트워크 전송은 하지 않는다. 삭제된 파일은 건너뛴다.
경고에는 상대 경로·줄 번호·분류만 출력하고 발견한 개인정보 원문은 출력하지 않는다.
종료 코드0은 경고 없음, 1은 발견한 항목 있음이다. 읽을 수 없는 파일도 실패로 처리한다.

- 이메일, 사용자 프로필 경로·절대 드라이브 경로, 계정·컴퓨터 이름 표기, 창 핸들/레지스트리 덤프 형식을 확인한다.
- 실행 환경에서 알 수 있는 사용자·컴퓨터 이름과 프로젝트 상위 폴더 이름도 검사한다.
- PNG의 일반/압축 텍스트와 EXIF, ICO 안의 PNG 메타데이터, TTF/OTF name table을 검사한다.
- 원본 캡처 CSV·레지스트리 파일·개인 렌더 geometry·자격 증명·빌드 산출물의 공개 후보 포함을 차단한다.
- 예외는 `scripts/privacy_allowlist.json`에 파일 범위·종류·패턴·이유를 기록한다.
  합성 Windows 경로와 원문 라이선스의 공개 저작자 이메일 등 의도적인 일반 예시만 허용한다.

개인 앱 이름·개인 이름·별칭은 Git 제외 파일에만 별도 목록으로 둘 수 있다.
`analysis-work/local-privacy.json`의 형식은 `{"terms":["<개인 이름 또는 앱 이름>"]}`이며 다음처럼 검사한다.

```powershell
py -3.11 scripts/privacy_scan.py --private-rules analysis-work/local-privacy.json `
  --json analysis-work/privacy-result.json
```

이 목록과 실제 캡처·레지스트리·가져온 설정은 공개하지 않는다. 공개 회귀 테스트에는 직접 만든 합성 fixture를 쓴다.
라이선스 저작자 이름·이메일은 사용자 계정 정보와 구분하며, 필요한 출처 표시를 지우지 않는다.

문자열 검사는 이미지 픽셀 속 개인정보와 모든 사람 이름을 인식하는 도구가 아니다.
게시 이미지는 생성한 배경 위의 자체 테마 렌더만 허용하고, 새 자산은 생성 스크립트·manifest·라이선스도 함께 확인한다.
