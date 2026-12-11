# 정지·호버 기하 비교 하네스

기록된 RocketDock 창 좌표와 AegisDock의 headless PNG/JSON을 비교한다. 마우스를 움직이거나
원본 프로그램·설정을 변경하지 않는다. Python 3.11 표준 라이브러리와 Pillow만 사용한다.

```powershell
py -3.11 -m venv analysis-work/t175/fidelity/.venv
& analysis-work/t175/fidelity/.venv/Scripts/python.exe -m pip install -r scripts/fidelity/requirements.txt
& analysis-work/t175/fidelity/.venv/Scripts/python.exe -I scripts/fidelity/test_compare.py
cargo build -p aegis-app
& analysis-work/t175/fidelity/.venv/Scripts/python.exe -I scripts/fidelity/compare.py
$LASTEXITCODE
```

기본 입력은 `analysis-work/head/visual/hover/frames.csv`, 실행 파일은 `target/debug/aegis-dock.exe`다.
다른 작업 폴더에서도 스크립트의 절대 경로로 실행할 수 있다. 실행 파일을 scratch에 복사해
비교 도중 빌드가 갱신되어도 한 버전을 사용한다. 설정도 scratch의 독립 파일을 사용한다.
기본값은 현재 RocketDock 설정을 그 독립 파일로 가져오며, `--config <기존 TOML>`이면 해당 파일을
복사한다. 사용자 `%APPDATA%` 설정을 덮어쓰지 않는다.

```powershell
& analysis-work/t175/fidelity/.venv/Scripts/python.exe -I scripts/fidelity/compare.py `
  --frames analysis-work/head/visual/hover/frames.csv `
  --jdock target/debug/aegis-dock.exe --sample 20 --scale 1.25 `
  --crop-origin 350 1000 --threshold 1
```

현재 녹화는 물리 2560×1440, 배율 125%다. 창 사각형은 physical px이고 모든 오차를 1.25로
나눠 logical px로 보고한다. 다른 화면 배율로 재생성하면 `--scale`을 바꿔야 한다.
실행 파일의 `dpi_scale`이 지정 배율과 다르면 비교를 중단한다.

- 아이콘·배경 사각형이 최소 3프레임 연속 같고, 포인터가 배경 또는 아이콘 위인 프레임만 고른다.
  라벨 창은 별도 표시 지연이 있어 안정 구간 판정에서 제외한다. 후보를 시간순으로 균등하게 최대 20개 선택한다.
- `--hover-at`에는 `기록된 화면 물리 축 좌표 - baseline capture의 x/y`를 전달한다.
  이미지 안의 crop 좌표나 logical 좌표를 전달하지 않는다.
- source RDIconWnd는 축상 순서, capture items는 설정 배열 순서로 대응한다. 개수가 다르면 오류다.
- 각 항목과 배경의 x/y/width/height 절대 차이에서 최대·평균 오차를 계산한다.
  슬롯 폭과 실제 선 폭이 다른 구분자는 capture의 `draw_rect` 또는 `painted_rect`가 필요하다.
  이 필드가 없으면 누락을 명시하고 성공으로 판정하지 않는다.
- capture에 label 사각형도 있으면 RDTitleWnd와의 오차를 보조 지표로 보고한다.
  라벨 지표는 본 하네스의 아이콘·배경 1px 판정과 구분한다.
- 현재 PNG/JSON 계약: PNG와 같은 stem의 `.geometry.json`, `{x,y,width,height,dpi_scale,panel,items}`.
  panel과 items[].rect/draw_rect는 `[left,top,right,bottom]` 화면 physical px다.
- 줌 타이밍은 포인터 진입/이탈, 첫 크기 변화, 안정 시작 사이 간격을 측정하고 선형 ramp 모델과 비교한다.
  캡처 간격 약94ms보다 정밀한 이벤트 시각은 알 수 없다. 이동 중인 포인터와 초기부터 호버 중인 구간은
  정확한 진입 지연 측정에서 제외한다. 내부 peak 대신 최대 아이콘 크기를 대용 지표로 사용한 한계도 기록한다.

결과는 Git 제외 `analysis-work/t175/fidelity/`의 `report.md`, `results.json`, `metrics.csv`,
`worst-f*.png`에 저장한다. 그림은 같은 화면 crop의 원본과 렌더를 나란히 놓은 진단용이다.
원본의 배경화면과 렌더의 투명 배경 차이를 픽셀 일치 점수로 해석하지 않는다.
녹화 PNG에서 잘린 배경 가장자리도 CSV 좌표 비교에는 포함된다.

공개 저장소에는 합성 테스트만 포함한다. 원본 녹화 CSV/화면 PNG, 레지스트리 덤프,
가져온 설정과 geometry/results JSON은 로컬 `analysis-work/`에만 두고 커밋·배포하지 않는다.
Python `__pycache__`·`.pyc`도 제외한다. 미리보기 시스템 글꼴은 `%WINDIR%`에서 찾으며
사용자·머신의 절대 경로를 소스에 기록하지 않는다.

종료 코드: `0`은 모든 기하 오차 ≤1 logical px, `1`은 허용치 초과, `2`는 입력·캡처·메타데이터 미완료다.
`--threshold`를 지정하면 그 값으로 판정하며 실패 보고서와 개별 오차는 그대로 남는다.
계산 테스트는 합성 데이터만 쓰며 원본 리소스를 저장소에 포함하지 않는다.

`--replay analysis-work/t175/fidelity/results.json`은 이미 저장한 PNG/JSON으로 보고서와
타이밍 그래프를 다시 계산하며 앱을 실행하지 않는다. CSV와 설정 해시가 다르면 중단한다.
새 앱 빌드의 수정을 검증할 때는 `--replay` 없이 새 캡처를 생성해야 한다.

## 확인된 편차 허용 목록

기본 임계치는 `--threshold 1.0`이며, 예외는 자동 적용하지 않는다.
`scripts/fidelity/allowlist.json`은 빈 목록이다. 원인을 입증하지 못한 잔여 오차는 그대로 FAIL이다.
확인된 원본의 특성만 별도 JSON으로 기록하고 `--allowlist <파일>`을 명시해 사용한다.

```json
{
  "version": 1,
  "source_sha256": "<실제 frames.csv의 64자리 SHA256으로 교체>",
  "rules": [
    {
      "id": "documented-case",
      "target": "item:1",
      "frames": [0],
      "components": ["width"],
      "max_error_logical": 1.1,
      "reason": "검증된 원인을 구체적으로 기록",
      "evidence": "검증 기록의 경로와 위치"
    }
  ]
}
```

위 예시는 형식 설명용이며 실제 편차를 허용하는 근거가 아니다. 대상은 `item:<ID>` 또는
`background`, 성분은 x/y/width/height다. 프레임은 개별 번호를 명시하며 wildcard를 허용하지 않는다.
CSV 해시가 다르거나 유한한 오차 상한·이유·근거가 없으면 오류로 중단한다.
허용 목록을 사용해도 원래 최대·평균 오차와 모든 임계 초과 값은 보고서/JSON에 남는다.
모든 초과 값이 명시적 범위 안에 있을 때만 `PASS_WITH_KNOWN_DEVIATIONS`로 표시한다.
일반 PASS와 구분하며, 상한을 넘거나 목록에 없는 오차는 종료 코드1이다.
