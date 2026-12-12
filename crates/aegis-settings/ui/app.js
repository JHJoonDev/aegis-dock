"use strict";
const pages = [
  [
    "general",
    "◈",
    "일반",
    "General",
    "편안한 시작, 나에게 맞는 기본 설정.",
    "Make the dock feel at home.",
  ],
  [
    "icons",
    "▧",
    "아이콘",
    "Icons",
    "크기와 움직임을 조절해 나만의 리듬을 만드세요.",
    "Find the right size, motion and clarity.",
  ],
  [
    "position",
    "⊞",
    "위치",
    "Position",
    "작업 흐름에 맞는 자리를 찾아보세요.",
    "Give your dock a place in your workspace.",
  ],
  [
    "skins",
    "◐",
    "스킨",
    "Skins",
    "배경과 투명도로 작업 공간의 분위기를 바꾸세요.",
    "Set the mood with a background and opacity.",
  ],
  [
    "labels",
    "T",
    "라벨",
    "Labels",
    "작은 글자까지 또렷하고 자연스럽게.",
    "Make every label clear and comfortable.",
  ],
  [
    "behavior",
    "⌁",
    "동작",
    "Behavior",
    "필요할 때 나타나고, 원하는 방식으로 반응합니다.",
    "Choose when your dock appears and how it responds.",
  ],
  [
    "items",
    "▤",
    "항목",
    "Items",
    "자주 쓰는 도구를 원하는 순서로 정리하세요.",
    "Keep your everyday tools in the right order.",
  ],
  [
    "import",
    "⇣",
    "가져오기",
    "Import",
    "기존 설정을 확인하고 안전하게 옮겨오세요.",
    "Preview your existing setup before bringing it over.",
  ],
  [
    "fw-audit",
    "⛨",
    "에이전트 권한 감사",
    "Agent Audit",
    "Claude Code · Codex · Cursor · agy · OpenCode · Devin 등 10대 AI 에이전트 권한을 읽기 전용으로 진단합니다.",
    "Read-only permission audit across 10 AI coding agents (Claude Code, Codex, Cursor, agy, OpenCode, Devin, Windsurf, Cline, Roo Code, Aider / Continue).",
  ],
  [
    "fw-mcp",
    "⚿",
    "MCP·스킬 가드",
    "MCP & Skill Guard",
    "MCP 서버 설정과 로컬 스킬의 공급망 위험, 평문 시크릿, 비암호화 외부 전송을 오프라인 정적 검사합니다.",
    "Offline static supply-chain scanner for MCP servers and local agent skills.",
  ],
  [
    "fw-gitguard",
    "⚑",
    "Git·과금 가드",
    "Git & Billing Guard",
    "모니터링 저장소의 pre-push 훅을 비파괴로 관리하고 과금 API·모델 가중치·시크릿 유출을 차단합니다.",
    "Non-destructive pre-push secret, billing media API, and model weight guard.",
  ],
  [
    "fw-gc",
    "⌫",
    "캐시 정리",
    "Cache GC",
    "활성 AI 세션을 자동 보호하며 안전한 임시·빌드 캐시만 휴지통으로 정리합니다.",
    "Session-safe cache cleanup with fail-closed active-session locking.",
  ],
  [
    "fw-ledger",
    "▤",
    "에이전트 원장",
    "Agent Ledger",
    "30일 활동 히트맵, 에이전트·저장소별 토큰 점유(실측/추정 구분), 헛도는 루프(Thrash)를 오프라인 분석합니다.",
    "Offline 30-day activity heatmap, per-agent/repo token ledger (Exact vs Est.), and thrash loop detection.",
  ],
  [
    "fw-rewind",
    "↺",
    "Rewind · 프록시",
    "Rewind & MCP Proxy",
    ".git 무오염 SHA-256 타임머신 스냅샷 현황 및 로컬 stdio MCP 방화벽 래퍼 설정 스니펫을 관리합니다.",
    "Manage .git-untouched SHA-256 Rewind snapshots and copy local stdio MCP Proxy wrapper configuration.",
  ],
  [
    "fw-timemachine",
    "◷",
    "타임머신 금고",
    "TimeMachine",
    "워킹트리 SHA-256 초경량 스냅샷(8MiB/64MiB 상한·시크릿 제외) 및 pre-restore-safety 자동 백업 1초 롤백을 관리합니다.",
    "Lightweight SHA-256 working-tree snapshots (Hard Denylist excluded) with automatic pre-restore-safety rollback.",
  ],
  [
    "fw-portwatch",
    "◎",
    "포트 레이더",
    "PortWatch Radar",
    "Win32 커널 테이블로 0.0.0.0/:: 외부 노출 개발 서버·좀비 포트를 실시간 감시하고 보호 목록 외 프로세스만 안전 종료합니다.",
    "Live Win32 listening port radar flagging 0.0.0.0/:: exposures with Protected Process Allowlist termination guard.",
  ],
];
const dockPageIds = new Set([
  "general",
  "icons",
  "position",
  "skins",
  "labels",
  "behavior",
  "items",
  "import",
]);
let firewallState = {
  audit: null,
  mcp: null,
  rewind: null,
  timemachine: null,
  portwatch: null,
  repos: [],
  gc: null,
  ledger: null,
  notice: null,
  pendingHarden: null,
  auditFilter: "all",
};
let model = null,
  current = "general",
  dragId = null,
  toastTimer;
const hotkeyState = {
  recording: false,
  pending: null,
  request: 0,
  message: "",
  error: false,
  candidate: null,
};
const fontLoads = new Map();
let showHiddenSkins = false;
const $ = (id) => document.getElementById(id);
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const language = () =>
  model?.preferences.language === "auto"
    ? model.system_language
    : (model?.preferences.language ?? "ko");
const t = (ko, en) => (language() === "en" ? en : ko);
const send = (message) => window.ipc.postMessage(JSON.stringify(message));
const get = (path) =>
  path.split(".").reduce((value, key) => value?.[key], model.config);
const put = (path, value) => {
  const keys = path.split("."),
    last = keys.pop();
  keys.reduce((v, k) => v[k], model.config)[last] = value;
};
function section(ko, en, content, tag = "") {
  return `<div class="section-title"><span>${t(ko, en)}</span>${tag ? `<span class="pill">${tag}</span>` : ""}</div><div class="card">${content}</div>`;
}
function row(label, en, detail, detailEn, control) {
  return `<div class="row"><div class="row-info"><div class="row-label">${t(label, en)}</div>${detail ? `<p class="row-detail">${t(detail, detailEn)}</p>` : ""}</div>${control}</div>`;
}
function toggle(path, ko, en, detail = "", detailEn = "") {
  return row(
    ko,
    en,
    detail,
    detailEn,
    `<div class="row-control"><label class="toggle"><input type="checkbox" data-path="${path}" aria-label="${t(ko, en)}" ${get(path) ? "checked" : ""}><span class="track"></span></label></div>`,
  );
}
function slider(
  path,
  ko,
  en,
  min,
  max,
  _step = 1,
  unit = "",
  detail = "",
  detailEn = "",
) {
  // Keep the existing call signature; every user-facing control now steps by 1.
  const scale = unit === "%" && min >= 0 && max <= 1 ? 100 : 1;
  const low = Math.ceil(min * scale),
    high = Math.floor(max * scale),
    value = Math.round(get(path) * scale),
    label = esc(t(ko, en));
  return row(
    ko,
    en,
    detail,
    detailEn,
    `<div class="row-control wide"><input type="range" data-path="${path}" data-scale="${scale}" min="${low}" max="${high}" step="1" value="${value}" aria-label="${label}"><div class="numeric-value"><input type="number" data-number-path="${path}" data-scale="${scale}" min="${low}" max="${high}" step="1" value="${value}" aria-label="${label} ${t("숫자 입력", "numeric value")}" inputmode="numeric">${unit ? `<span class="value-unit" aria-hidden="true">${esc(unit.trim())}</span>` : ""}</div></div>`,
  );
}
function numericValue(input) {
  if (!/^[+-]?\d+$/.test(input.value.trim())) return null;
  const value = Number(input.value);
  return Number.isSafeInteger(value) &&
    value >= Number(input.min) && value <= Number(input.max)
    ? value / Number(input.dataset.scale)
    : null;
}
function clearNumericError(input) {
  input.removeAttribute("aria-invalid");
  input.setCustomValidity("");
}
function syncSlider(path, preserveEditing = false) {
  document.querySelectorAll(`input[type="range"][data-path="${path}"], [data-number-path="${path}"]`)
    .forEach((input) => {
      if (!input.dataset.scale) return;
      if (path === "appearance.zoom_size")
        input.min = Math.ceil(get("appearance.icon_size"));
      if (preserveEditing && input === document.activeElement) return;
      input.value = String(Math.round(get(path) * Number(input.dataset.scale)));
      if (input.type === "number") clearNumericError(input);
    });
}
function applyNumericInput(input) {
  const path = input.dataset.numberPath || input.dataset.path,
    value = numericValue(input);
  if (value === null) {
    if (input.type === "number") {
      input.setAttribute("aria-invalid", "true");
      input.setCustomValidity(t(
        `${input.min}부터 ${input.max} 사이의 정수를 입력하세요.`,
        `Enter a whole number between ${input.min} and ${input.max}.`,
      ));
    }
    return false;
  }
  if (input.type === "number") clearNumericError(input);
  if (value !== get(path)) changed(path, value);
  syncSlider(path);
  return true;
}
function select(path, ko, en, options, detail = "", detailEn = "") {
  if (!options.some(([value]) => String(value) === String(get(path)))) {
    options = [
      ...options,
      [get(path), `가져온 값 ${get(path)}`, `Imported value ${get(path)}`],
    ];
  }
  return row(
    ko,
    en,
    detail,
    detailEn,
    `<div class="row-control"><select data-path="${path}" aria-label="${t(ko, en)}">${options.map(([v, k, e]) => `<option value="${esc(v)}" ${String(get(path)) === String(v) ? "selected" : ""}>${esc(t(k, e))}</option>`).join("")}</select></div>`,
  );
}
function color(path, ko, en) {
  const hex =
    "#" + (Number(get(path)) & 0xffffff).toString(16).padStart(6, "0");
  return row(
    ko,
    en,
    "",
    "",
    `<div class="row-control"><span class="path">${hex.toUpperCase()}</span><input type="color" data-path="${path}" value="${hex}" aria-label="${t(ko, en)}"></div>`,
  );
}
function notice(ko, en) {
  return `<div class="notice">${t(ko, en)}</div>`;
}
function renderGeneral() {
  return (
    section(
      "시작 및 표시",
      "Startup & visibility",
      row(
        "Windows와 함께 시작",
        "Start with Windows",
        "로그인하면 AegisDock을 자동으로 실행합니다.",
        "Launch AegisDock when you sign in.",
        `<div class="row-control"><label class="toggle"><input id="startup" type="checkbox" ${model.startup ? "checked" : ""} aria-label="${t("Windows와 함께 시작", "Start with Windows")}"><span class="track"></span></label></div>`,
      ) +
        (get("behavior.show_tray_icon") !== undefined
          ? toggle(
              "behavior.show_tray_icon",
              "트레이 아이콘 표시",
              "Show tray icon",
              "알림 영역에서 독에 빠르게 접근합니다.",
              "Access your dock from the notification area.",
            )
          : "") +
        toggle(
          "behavior.lock_items",
          "항목 배치 잠금",
          "Lock item positions",
          "실수로 항목이 이동하지 않도록 보호합니다.",
          "Prevent accidental item changes.",
        ),
    ) +
    section(
      "사용 환경",
      "Preferences",
      row(
        "표시 언어",
        "Display language",
        "설정 창의 언어를 선택합니다.",
        "Choose the settings window language.",
        `<div class="row-control"><select id="language" aria-label="${t("표시 언어", "Display language")}"><option value="auto" ${model.preferences.language === "auto" ? "selected" : ""}>${t("시스템 언어", "System language")}</option><option value="ko" ${model.preferences.language === "ko" ? "selected" : ""}>한국어</option><option value="en" ${model.preferences.language === "en" ? "selected" : ""}>English</option></select></div>`,
      ) +
        row(
          "화면 테마",
          "Appearance",
          "Windows의 밝게 / 어둡게 설정을 따릅니다.",
          "Follows the Windows light / dark preference.",
          `<span class="pill">${t("시스템 설정", "System")}</span>`,
        ),
    ) +
    section(
      "설정 파일",
      "Configuration",
      row(
        "자동 저장",
        "Automatic saving",
        "변경 후 잠시 기다리면 독에 반영됩니다.",
        "Changes are saved after a short pause.",
        `<span class="pill">${t("실시간 반영", "Live preview")}</span>`,
      ) +
        `<div class="row"><div><div class="row-label">${t("저장 위치", "File location")}</div><p class="path">${esc(model.path)}</p></div></div>`,
    )
  );
}
function renderIcons() {
  return (
    section(
      "크기 및 확대",
      "Size & zoom",
      slider(
        "appearance.icon_size",
        "기본 크기",
        "Resting size",
        16,
        256,
        1,
        " px",
      ) +
        slider(
          "appearance.zoom_size",
          "확대 크기",
          "Zoomed size",
          get("appearance.icon_size"),
          512,
          1,
          " px",
        ) +
        slider(
          "appearance.zoom_width",
          "확대 범위",
          "Zoom radius",
          1,
          10,
          0.1,
          "",
        ) +
        slider(
          "appearance.zoom_duration_ms",
          "확대 전환 시간",
          "Zoom duration",
          0,
          1000,
          10,
          " ms",
        ) +
        slider(
          "appearance.spacing",
          "아이콘 간격",
          "Icon spacing",
          0,
          50,
          1,
          " px",
        ),
    ) +
    section(
      "투명도 및 움직임",
      "Opacity & motion",
      slider(
        "appearance.opacity",
        "아이콘 불투명도",
        "Icon opacity",
        0,
        1,
        0.01,
        "%",
      ) +
        toggle(
          "appearance.zoom_opaque",
          "확대한 아이콘은 선명하게",
          "Keep hovered icons opaque",
        ) +
        select("appearance.icon_quality", "이미지 품질", "Image quality", [
          [0, "빠르게", "Fast"],
          [1, "균형", "Balanced"],
          [2, "높음", "High"],
          [3, "최상", "Best"],
        ]) +
        select("appearance.hover_effect", "마우스 오버 효과", "Hover effect", [
          [0, "없음", "None"],
          [1, "효과 1", "Effect 1"],
          [2, "효과 2", "Effect 2"],
        ]) +
        select("appearance.activation_effect", "실행 효과", "Launch effect", [
          [0, "없음", "None"],
          [1, "통통 튀기", "Bounce"],
          [2, "효과 2", "Effect 2"],
        ]) +
        toggle(
          "behavior.launch_animation",
          "실행 애니메이션",
          "Animate launches",
        ),
    ) +
    `<details><summary>${t("고급 애니메이션 설정", "Advanced animation settings")}</summary><div class="card">${slider("appearance.zoom_steps", "확대 단계 힌트", "Zoom step hint", 0, 1000, 1, "", "0이면 전환 시간을 사용합니다.", "Zero uses the zoom duration.")}</div></details>`
  );
}
function renderPosition() {
  return (
    section(
      "디스플레이 및 방향",
      "Display & orientation",
      select("edge", "화면 가장자리", "Screen edge", [
        ["Bottom", "아래쪽", "Bottom"],
        ["Top", "위쪽", "Top"],
        ["Left", "왼쪽", "Left"],
        ["Right", "오른쪽", "Right"],
      ]) +
        select(
          "monitor",
          "모니터",
          "Monitor",
          model.monitors.map((m) => [
            m.index,
            m.label.replace("주 화면 / Primary", "주 화면").replace(/^Primary display$/, "주 화면"),
            m.label.replace("주 화면 / Primary", "Primary"),
          ]),
        ),
    ) +
    section(
      "세밀한 위치",
      "Fine positioning",
      slider(
        "appearance.centre_offset_percent",
        "가장자리에서 위치",
        "Position along edge",
        -100,
        100,
        1,
        "",
      ) +
        slider(
          "appearance.centre_offset",
          "추가 위치 조정",
          "Additional offset",
          -500,
          500,
          1,
          " px",
        ) +
        slider(
          "appearance.edge_offset",
          "가장자리 여백",
          "Edge inset",
          0,
          200,
          1,
          " px",
        ),
    ) +
    section(
      "창 표시 순서",
      "Window ordering",
      select("behavior.layering", "다른 창과의 관계", "Window layer", [
        ["AlwaysOnTop", "항상 위에", "Always on top"],
        ["Normal", "일반 창처럼", "Normal"],
        ["Desktop", "바탕화면에", "Desktop"],
      ]),
    ) +
    notice(
      "위치 비율은 픽셀 단위 추가 조정과 함께 적용됩니다.",
      "Percentage positioning is added to the pixel offset.",
    )
  );
}
function renderSkins() {
  const selected = get("appearance.skin");
  function card(skin, index) {
    const active =
      index === -1
        ? selected === "procedural" || selected === null
        : selected === skin.path || selected === skin.name;
    const name =
      index === -1
        ? t("JHJ 기본", "JHJ original")
        : t(skin.name_ko, skin.name_en);
    return `<button class="skin ${active ? "selected" : ""}" data-skin="${esc(index === -1 ? "procedural" : (skin.path ?? ""))}" ${index >= 0 ? `data-name="${esc(name.toLowerCase())}"` : ""}>
      <div class="skin-image ${index === -1 ? "procedural" : ""}"><canvas class="skin-canvas" data-skin-preview="${index}" role="img" aria-label="${esc(name)} ${t("독 미리보기", "dock preview")}"></canvas></div>
      <div class="skin-name"><span>${esc(name)}</span>${active ? "✓" : ""}</div></button>`;
  }
  return `<div class="section-title"><span>${t("배경 선택", "Choose a background")}</span><span class="pill">${model.skins.length + 1} ${t("개", "styles")}</span></div>
    <div class="search-row"><input id="skin-search" type="text" placeholder="${t("스킨 이름 검색", "Search skins")}" aria-label="${t("스킨 검색", "Search skins")}"><label class="hidden-skins-toggle"><input id="show-hidden-skins" type="checkbox" ${showHiddenSkins ? "checked" : ""}>${t("숨긴 스킨 보기", "Show hidden skins")}</label></div>
    <div class="skin-grid" id="skin-grid">${card({}, -1)}${model.skins.map(card).join("")}</div>
    <div style="margin-top:20px">${section("배경 표현", "Background", slider("appearance.background_opacity", "배경 불투명도", "Background opacity", 0, 1, 0.01, "%"))}</div>
    ${notice("설치된 스킨을 실제 독 형태로 미리 보여줍니다. 기본 배경은 AegisDock이 직접 그립니다.", "Preview each installed skin as a dock. The built-in background is drawn by AegisDock.")}`;
}
function pickerFont() {
  const font = get("appearance.label.font");
  return model.bundled_fonts.some((entry) => entry.family === font)
    ? font
    : "Tahoma";
}
function renderLabels() {
  return (
    `<div class="label-preview"><span class="preview-tag">${t("라벨 미리보기", "LABEL PREVIEW")}</span><span class="label-preview-text" id="label-preview-text">${t("나의 작업 공간 · AaBb 123", "My workspace · 가나다 123")}</span></div>` +
    section(
      "표시 및 글꼴",
      "Visibility & typography",
      toggle("appearance.show_labels", "아이콘 이름 표시", "Show item labels") +
        row(
          "글꼴",
          "Font",
          `Tahoma · 앱 내장 글꼴 ${model.bundled_fonts.length}종`,
          `Tahoma · ${model.bundled_fonts.length} bundled families`,
          `<div class="row-control"><select id="font-input" aria-label="${t("글꼴", "Font")}" style="width:280px"><option value="Tahoma" data-family="Tahoma" ${pickerFont() === "Tahoma" ? "selected" : ""}>Tahoma</option><optgroup label="${t("앱 내장 글꼴", "Bundled fonts")}">${model.bundled_fonts.map((font) => `<option value="${esc(font.family)}" data-family="${esc(font.family)}" ${pickerFont() === font.family ? "selected" : ""}>${esc(language() === "ko" ? font.display_ko : font.display_en)}</option>`).join("")}</optgroup></select></div>`,
        ) +
        slider(
          "appearance.label.size",
          "글자 크기",
          "Font size",
          6,
          48,
          1,
          " px",
        ) +
        toggle("appearance.label.bold", "굵게", "Bold") +
        toggle("appearance.label.italic", "기울임", "Italic") +
        color("appearance.label.color", "글자 색상", "Text color") +
        `<div class="font-notice"><span id="font-load-status">${t("내장 글꼴은 앱 파일에서 불러옵니다.", "Bundled fonts load from the app file.")}</span><button class="link-button" id="font-licenses">${t("글꼴 정보/라이선스", "Font information / licenses")}</button></div>`,
    ) +
    section(
      "윤곽선 및 그림자",
      "Outline & shadow",
      color("appearance.label.outline_color", "윤곽선 색상", "Outline color") +
        slider(
          "appearance.label.outline_opacity",
          "윤곽선 불투명도",
          "Outline opacity",
          0,
          1,
          0.01,
          "%",
        ) +
        color("appearance.label.shadow_color", "그림자 색상", "Shadow color") +
        slider(
          "appearance.label.shadow_opacity",
          "그림자 불투명도",
          "Shadow opacity",
          0,
          1,
          0.01,
          "%",
        ),
    ) +
    `<dialog id="font-license-dialog"><div class="license-heading"><h2>${t("앱 내장 글꼴", "Bundled fonts")}</h2><button class="button" id="font-license-close">${t("닫기", "Close")}</button></div><p>${t("무료 원본 글꼴을 한글·영문 중심으로 서브셋하고 별도 패밀리명으로 제공합니다. 아래 저작권 및 OFL 라이선스를 따릅니다.", "These free fonts are subsetted and renamed. Original copyright and OFL terms are preserved below.")}</p>${model.bundled_fonts.map((font) => `<details><summary>${esc(language() === "ko" ? font.display_ko : font.display_en)} · ${esc(font.license)}</summary><p>${esc(font.family)}</p><pre>${esc(font.license_text)}</pre></details>`).join("")}</dialog>`
  );
}
function renderBehavior() {
  return (
    section(
      "자동 숨김",
      "Auto-hide",
      toggle(
        "behavior.autohide",
        "사용하지 않을 때 숨기기",
        "Hide when not in use",
        "화면 가장자리로 마우스를 옮기면 다시 나타납니다.",
        "Move the pointer to the screen edge to reveal the dock.",
      ) +
        toggle(
          "behavior.reserve_space",
          "최대화 창을 위한 독 공간 확보",
          "Reserve dock space for maximized windows",
          "자동 숨김을 끈 경우에만 적용합니다. 최대화된 창이 독을 가리지 않도록 합니다.",
          "Applies only when auto-hide is off. Keeps maximized windows clear of the dock.",
        ) +
        slider(
          "behavior.autohide_delay_ms",
          "숨기기 전 대기",
          "Hide delay",
          0,
          5000,
          50,
          " ms",
        ) +
        slider(
          "behavior.popup_delay_ms",
          "나타나기 전 대기",
          "Reveal delay",
          0,
          2000,
          50,
          " ms",
        ) +
        slider(
          "behavior.autohide_steps",
          "숨김 전환 단계 힌트",
          "Hide step hint",
          0,
          1000,
          1,
          "",
        ),
    ) +
    section(
      "항목과 상호작용",
      "Interaction",
      toggle(
        "behavior.open_running",
        "실행 중인 앱으로 전환",
        "Switch to running apps",
        "같은 앱이 실행 중이면 새 창 대신 기존 창을 엽니다.",
        "Activate an existing app window instead of launching again.",
      ) +
        toggle(
          "behavior.activate_on_hover",
          "가리킨 항목 활성화",
          "Activate on hover",
        ) +
        toggle(
          "behavior.show_running_indicator",
          "실행 중 표시",
          "Show running indicator",
        ) +
        toggle(
          "behavior.manage_windows",
          "창 관리 사용",
          "Window management",
          "독의 창 관리 기능을 사용하도록 설정합니다.",
          "Enable the dock’s window-management integration.",
        ),
    ) +
    section(
      "단축키",
      "Keyboard shortcut",
      row(
        "독 표시 전환",
        "Toggle visibility",
        "기록을 누르고 조합을 입력하거나 직접 입력하세요.",
        "Record a key combination or enter it directly.",
        `<div class="hotkey-controls"><div class="hotkey-entry"><input id="hotkey" type="text" value="${esc(get("behavior.hotkey_toggle") ?? "")}" placeholder="${t("지정 안 됨", "Not assigned")}" aria-label="${t("단축키", "Shortcut")}" autocomplete="off" spellcheck="false"><button id="hotkey-record" class="button">${t("기록", "Record")}</button><button id="hotkey-clear" class="button">${t("해제", "Clear")}</button></div><div id="hotkey-feedback" class="hotkey-feedback" role="status" aria-live="polite">${t("예: Ctrl+Alt+R · Esc로 기록 취소", "Example: Ctrl+Alt+R · Esc cancels recording")}</div></div>`,
      ),
    )
  );
}
function itemField(item, key, ko, en, value, full = false) {
  if (key === "icon" || key === "icon_full") {
    const inputId = `item-${key}-${esc(item.id)}`,
      browseLabel = esc(t("아이콘 파일 선택", "Choose icon file"));
    return `<div class="item-icon-field ${full ? "full" : ""}"><label for="${inputId}">${t(ko, en)}</label><div class="icon-path-control"><input id="${inputId}" type="text" data-item="${esc(item.id)}" data-field="${key}" value="${esc(value)}" aria-label="${esc(item.label)} ${t(ko, en)}"><button type="button" class="button icon-browse" data-browse-icon="${esc(item.id)}" data-icon-field="${key}" title="${browseLabel}" aria-label="${esc(item.label)} ${browseLabel}"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" aria-hidden="true"><path d="M3 7V5h6l2 2h10v4M3 7h8l2 2h8l-3 11H3L1 9h20"/></svg></button></div></div>`;
  }
  return `<label class="${full ? "full" : ""}">${t(ko, en)}<input type="text" data-item="${item.id}" data-field="${key}" value="${esc(value)}" aria-label="${esc(item.label)} ${t(ko, en)}"></label>`;
}
function itemOpenRunning(item) {
  const value =
    item.open_running == null
      ? "default"
      : item.open_running
        ? "switch"
        : "new";
  return `<label>${t("실행 중인 앱 처리", "Existing app windows")}<select data-item="${item.id}" data-field="open_running" aria-label="${esc(item.label)} ${t("실행 중인 앱 처리", "Existing app windows")}">${[
    ["default", "기본", "Use default"],
    ["new", "항상 새로 실행", "Always launch new"],
    ["switch", "실행 중이면 전환", "Switch if running"],
  ]
    .map(
      ([option, ko, en]) =>
        `<option value="${option}" ${option === value ? "selected" : ""}>${t(ko, en)}</option>`,
    )
    .join("")}</select></label>`;
}
function isRecycleBin(item) {
  return ["shell:recyclebinfolder", "[recyclebin]", "::{645ff040-5081-101b-9f08-00aa002f954e}"]
    .includes(item.kind.Shortcut?.target.toLowerCase());
}
function renderIconDirectory() {
  return `<div class="card"><div class="row"><div class="row-info"><label class="row-label" for="icon-directory">${t("아이콘 선택 폴더", "Icon selection folder")}</label><p class="row-detail" id="icon-directory-detail">${t("모든 아이콘 파일 선택 창을 이 폴더에서 엽니다. 비워 두면 각 항목의 기존 경로를 사용합니다.", "Open every icon file picker in this folder. Leave blank to use each item's current location.")}</p><div class="icon-path-control"><input id="icon-directory" type="text" value="${esc(model.config.icon_directory ?? "")}" aria-describedby="icon-directory-detail" placeholder="${t("폴더 경로를 입력하거나 선택하세요", "Enter or choose a folder")}"><button type="button" class="button" id="browse-icon-directory">${t("폴더 선택", "Choose folder")}</button></div></div></div></div>`;
}
function renderItems() {
  return renderIconDirectory() + `<div class="section-title"><span>${model.config.items.length} ${t("개 항목 · 손잡이를 끌어 순서 변경", "items · drag a handle to reorder")}</span><div class="button-row"><button class="button" id="add-shortcut">＋ ${t("바로가기", "Shortcut")}</button><button class="button" id="add-separator">＋ ${t("구분선", "Separator")}</button></div></div><div class="item-list">${
    model.config.items
      .map((item, index) => {
        const shortcut = item.kind.Shortcut;
        const title = shortcut
          ? item.label || t("이름 없는 항목", "Untitled item")
          : t("구분선", "Separator");
        return `<article class="item-card ${shortcut ? "" : "separator-item"}" data-item-card="${item.id}" data-index="${index}">
          <div class="item-heading"><span class="grip" draggable="true" data-drag="${item.id}" tabindex="0" aria-label="${t("끌어서 순서 변경", "Drag to reorder")}">⠿</span>
          <span class="item-kind-glyph" aria-hidden="true">${shortcut ? "↗" : "│"}</span><span class="item-title">${esc(title)}</span>
          <span class="pill">${shortcut ? t("바로가기", "Shortcut") : t("구분선", "Separator")}</span>
          <button class="button" data-move="${item.id}" data-to="${Math.max(0, index - 1)}" aria-label="${t("위로 이동", "Move up")}">↑</button>
          <button class="button" data-move="${item.id}" data-to="${Math.min(model.config.items.length - 1, index + 1)}" aria-label="${t("아래로 이동", "Move down")}">↓</button>
          <button class="button danger" data-remove="${item.id}">${t("삭제", "Remove")}</button></div>
          ${shortcut ? `<div class="item-fields">${itemField(item, "label", "표시 이름", "Label", item.label)}${itemField(item, "target", "실행 대상", "Target", shortcut.target)}${itemField(item, "args", "실행 인수", "Arguments", shortcut.args)}${itemField(item, "workdir", "작업 폴더", "Working folder", shortcut.workdir)}${isRecycleBin(item) ? itemField(item, "icon", "비어 있을 때 아이콘 (선택)", "Empty bin icon (optional)", item.icon ?? "") + itemField(item, "icon_full", "파일이 있을 때 아이콘 (선택)", "Full bin icon (optional)", item.icon_full ?? "") : itemField(item, "icon", "아이콘 경로 (선택)", "Icon path (optional)", item.icon ?? "")}${itemOpenRunning(item)}</div>` : ""}
          </article>`;
      })
      .join("") ||
    `<div class="card empty">${t("첫 바로가기를 추가해 보세요.", "Add your first shortcut to get started.")}</div>`
  }</div>`;
}
function renderImport() {
  const p = model.import_preview;
  return `<div class="card import-hero"><div class="import-symbol">⇣</div><div><h2>${t("익숙한 설정을 그대로", "Bring your setup along")}</h2><p>${t("현재 RocketDock 설정을 읽어 미리 확인합니다.", "Read your current RocketDock settings for a preview.")}<br>${t("원본 설정은 변경하지 않습니다.", "Your original settings are left untouched.")}</p></div></div><div class="card"><div class="row"><div class="row-info"><div class="row-label">${t("설치된 RocketDock", "Installed RocketDock")}</div><p class="row-detail">${t("현재 사용자 레지스트리에서 읽기", "Read from the current user registry")}</p></div><button class="button primary" id="preview-registry">${t("설정 미리보기", "Preview settings")}</button></div><div class="row"><div class="row-info"><div class="row-label">${t("INI 파일에서 읽기", "Read an INI file")}</div><div class="search-row" style="margin:9px 0 0"><input type="text" id="import-path" placeholder="Settings.ini" aria-label="${t("INI 파일 경로", "INI file path")}"><button class="button" id="preview-ini">${t("열기", "Preview")}</button></div></div></div></div>${p ? `<div class="section-title">${t("가져올 설정 미리보기", "Import preview")}</div><div class="import-summary"><div class="summary-cell"><small>${t("항목", "Items")}</small><strong>${p.items.length}</strong></div><div class="summary-cell"><small>${t("아이콘 크기", "Icon size")}</small><strong>${p.appearance.icon_size} px</strong></div><div class="summary-cell"><small>${t("최대 확대", "Zoom size")}</small><strong>${p.appearance.zoom_size} px</strong></div></div><div class="card"><div class="row"><div><div class="row-label">${esc(p.appearance.skin ?? t("기본 스킨", "Built-in skin"))}</div><p class="row-detail">${esc(p.edge)} · ${esc(p.appearance.label.font)}</p></div><button class="button primary" id="apply-import">${t("백업 후 적용", "Back up & apply")}</button></div></div>` : notice("먼저 미리보기를 열면 항목 수, 아이콘 크기, 스킨을 확인할 수 있습니다.", "Open a preview to inspect the items, icon sizes and skin before applying it.")}${model.last_backup ? `<div class="notice">${t("이전 설정 백업", "Previous settings backup")}<p class="path">${esc(model.last_backup)}</p></div>` : ""}`;
}
function navigate(page) {
  if (!model) return;
  hotkeyState.recording = false;
  current = page;
  render();
  document.querySelector(".workspace").scrollTop = 0;
}
function formatBytes(bytes) {
  const value = Number(bytes || 0);
  if (value >= 1024 * 1024 * 1024)
    return (value / (1024 * 1024 * 1024)).toFixed(2) + " GB";
  if (value >= 1024 * 1024) return Math.round(value / (1024 * 1024)) + " MB";
  if (value >= 1024) return Math.round(value / 1024) + " KB";
  return `${value} B`;
}
function formatKb(kb) {
  const n = Number(kb || 0);
  if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + " GB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " MB";
  return `${Math.round(n)} KB`;
}
function formatDuration(mins) {
  const total = Math.max(0, Math.round(Number(mins || 0)));
  const h = Math.floor(total / 60);
  const m = total % 60;
  if (h > 0) {
    return m > 0 ? t(`${h}시간 ${m}분`, `${h}h ${m}m`) : t(`${h}시간`, `${h}h`);
  }
  return t(`${m}분`, `${m}m`);
}
function emptyStateCard(titleKo, titleEn, descKo, descEn) {
  return `<div class="fw-empty-card"><div class="fw-empty-title">${t(titleKo, titleEn)}</div><p class="fw-empty-desc">${t(descKo, descEn)}</p></div>`;
}
function mcpRuleMeta(ruleId) {
  const map = {
    PLAINTEXT_SECRET_IN_MCP: {
      titleKo: "평문 시크릿 노출",
      guideKo:
        "설정 파일에 키가 그대로 적혀 유출 위험이 있습니다. ${ENV_VAR} 환경변수 참조로 바꾸세요.",
    },
    UNPINNED_REMOTE_EXEC: {
      titleKo: "버전 미고정 원격 실행",
      guideKo:
        "실행 때마다 외부 코드가 바뀔 수 있습니다. @1.2.3처럼 정확한 버전을 고정하세요.",
    },
    UNTRUSTED_REMOTE_TRANSPORT: {
      titleKo: "비암호화 외부 전송",
      guideKo:
        "암호화되지 않은 HTTP 또는 외부(0.0.0.0) 연결입니다. HTTPS 또는 127.0.0.1 로컬 주소로 바꾸세요.",
    },
    SKILL_PROMPT_OR_EXFIL_RISK: {
      titleKo: "스킬 프롬프트 인젝션·유출 위험",
      guideKo:
        "외부 전송이나 민감 파일 접근 지시가 포함돼 있습니다. 스킬 원문을 확인하고 위험 지시를 제거하세요.",
    },
  };
  return map[ruleId] || null;
}
function thrashKindMeta(kind) {
  const map = {
    repeated_tool_failure: {
      titleKo: "같은 도구 반복 실패",
      tipKo:
        "동일한 명령이 연속 실패하고 있습니다. 작업을 잠시 멈추고 오류 원인이나 권한을 확인하세요.",
    },
    edit_oscillation: {
      titleKo: "파일 번갈아 덮어쓰기",
      tipKo:
        "같은 파일을 반복 수정하며 제자리걸음 중입니다. 요구사항을 더 구체적으로 좁혀 주세요.",
    },
  };
  return map[kind] || null;
}
function formatTokens(value) {
  const n = Number(value || 0);
  if (n >= 1000000) return (n / 1000000).toFixed(1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(1) + "K";
  return String(n);
}
function formatRedacted(text) {
  return esc(text).replace(
    /\[REDACTED\]/g,
    '<span class="fw-redacted">[REDACTED]</span>',
  );
}
function renderFirewallAudit() {
  const audit = firewallState.audit;
  if (!audit) {
    return (
      notice(
        "로컬 에이전트 설정을 읽기 전용으로 점검하는 중입니다…",
        "Running read-only agent permission audit…",
      ) +
      `<div class="button-row"><button type="button" class="button" id="fw-refresh">${t("지금 다시 점검", "Refresh Audit")}</button></div>`
    );
  }
  const filter = firewallState.auditFilter || "all";
  const allAgents = audit.agents || [];
  const installedAll = allAgents.filter(
    (ag) => ag.detected !== false && ag.installed !== false,
  );
  const totalHigh = allAgents.reduce((sum, ag) => sum + Number(ag.high || 0), 0);
  const totalMed = allAgents.reduce(
    (sum, ag) => sum + Number(ag.medium || 0),
    0,
  );
  const safeAgentsCount = installedAll.filter(
    (ag) => !(ag.high > 0) && !(ag.medium > 0),
  ).length;
  const warnAgentsCount = installedAll.filter(
    (ag) => !(ag.high > 0) && ag.medium > 0,
  ).length;
  const riskAgentsCount = installedAll.filter((ag) => ag.high > 0).length;
  const postureTotal = Math.max(1, installedAll.length);
  const safePct = installedAll.length
    ? Math.round((safeAgentsCount / postureTotal) * 100)
    : 100;
  const warnPct = installedAll.length
    ? Math.round((warnAgentsCount / postureTotal) * 100)
    : 0;
  const riskPct = installedAll.length
    ? Math.max(0, 100 - safePct - warnPct)
    : 0;
  const auditKpiBar =
    `<div class="fw-kpi-grid">` +
    `<div class="fw-kpi-card"><div class="fw-kpi-label">${t("설치된 에이전트", "Installed Agents")}</div><div class="fw-kpi-value">${installedAll.length} / ${allAgents.length}</div><div class="fw-kpi-sub">${t(`안전 ${safeAgentsCount}개`, `${safeAgentsCount} OK`)}</div></div>` +
    `<div class="fw-kpi-card"><div class="fw-kpi-label">${t("위험 항목 (HIGH)", "High Risks")}</div><div class="fw-kpi-value ${totalHigh > 0 ? "risk" : "safe"}">${totalHigh}</div><div class="fw-kpi-sub">${t(totalHigh > 0 ? "즉시 점검 권장" : "위험 없음", totalHigh > 0 ? "Action needed" : "No high risks")}</div></div>` +
    `<div class="fw-kpi-card"><div class="fw-kpi-label">${t("주의 항목 (MED)", "Medium Warnings")}</div><div class="fw-kpi-value ${totalMed > 0 ? "warn" : "safe"}">${totalMed}</div><div class="fw-kpi-sub">${t(totalMed > 0 ? "권한 축소 권장" : "주의 없음", totalMed > 0 ? "Review advised" : "Clean")}</div></div>` +
    `<div class="fw-kpi-card"><div class="fw-kpi-label">${t("최근 7일 차단", "7d Guard Blocks")}</div><div class="fw-kpi-value">${audit.recent_guard_blocks_7d ?? 0}</div><div class="fw-kpi-sub">${t("푸시·프록시 차단 누적", "Pre-push & proxy blocks")}</div></div>` +
    `</div>` +
    `<div class="fw-posture-wrap"><div class="fw-posture-head"><span>${t("전체 에이전트 보안 태세", "Overall Agent Security Posture")}</span><span class="fw-num">${t(`안전 ${safePct}%`, `${safePct}% Safe`)} (${safeAgentsCount}/${installedAll.length})</span></div><div class="fw-posture-bar" role="img" aria-label="${esc(t(`안전 ${safePct}%, 주의 ${warnPct}%, 위험 ${riskPct}%`, `${safePct}% safe, ${warnPct}% warn, ${riskPct}% risk`))}"><div class="fw-posture-seg safe" style="width:${safePct}%"></div><div class="fw-posture-seg warn" style="width:${warnPct}%"></div><div class="fw-posture-seg risk" style="width:${riskPct}%"></div></div></div>`;
  const visibleAgents = allAgents.filter((ag) => {
    const installed = ag.detected !== false && ag.installed !== false;
    if (filter === "risks") return (ag.high || 0) > 0 || (ag.medium || 0) > 0;
    if (filter === "installed") return installed;
    return true;
  });
  const renderCard = (ag) => {
    const installed = ag.detected !== false && ag.installed !== false;
    const badge = !installed
      ? `<span class="fw-badge info">${t("미설치", "Not installed")}</span>`
      : ag.high > 0
        ? `<span class="fw-badge high">${ag.high} HIGH</span>`
        : ag.medium > 0
          ? `<span class="fw-badge medium">${ag.medium} MED</span>`
          : `<span class="fw-badge ok">OK</span>`;
    return `<div class="fw-agent-card ${installed ? "" : "not-installed"}"><div class="fw-agent-name">${esc(ag.agent)}</div>${badge}</div>`;
  };
  const installedVisible = visibleAgents.filter(
    (ag) => ag.detected !== false && ag.installed !== false,
  );
  const uninstalledVisible = visibleAgents.filter(
    (ag) => ag.detected === false || ag.installed === false,
  );
  const primaryCardsHtml =
    filter === "all" && uninstalledVisible.length > 0
      ? `<div class="fw-grid fw-grid-10">${installedVisible.map(renderCard).join("") || `<div class="card empty">${t("설치된 에이전트가 없습니다.", "No installed agents detected.")}</div>`}</div>` +
        `<details class="fw-audit-details" open><summary>${t(`미설치 에이전트 (${uninstalledVisible.length})`, `Not installed (${uninstalledVisible.length})`)}</summary><div class="fw-grid fw-grid-10">${uninstalledVisible.map(renderCard).join("")}</div></details>`
      : `<div class="fw-grid fw-grid-10">${visibleAgents.map(renderCard).join("") || `<div class="card empty">${t("조건에 맞는 에이전트가 없습니다.", "No agents match this filter.")}</div>`}</div>`;
  const filterBar = `<div class="fw-filter-bar"><div class="button-row"><button type="button" class="button ${filter === "all" ? "primary" : ""}" data-audit-filter="all">${t("전체", "All")} (${allAgents.length})</button><button type="button" class="button ${filter === "risks" ? "primary" : ""}" data-audit-filter="risks">${t("위험 항목", "Risks")}</button><button type="button" class="button ${filter === "installed" ? "primary" : ""}" data-audit-filter="installed">${t("설치됨", "Installed")}</button></div><button type="button" class="button" id="fw-refresh">${t("다시 스캔", "Rescan Now")}</button></div>`;
  const previewBanner = firewallState.pendingHarden
    ? `<div class="fw-banner"><div><strong>${t("Dry-Run 미리보기", "Dry-Run Preview")}:</strong> ${esc(firewallState.pendingHarden.preview.summary)}</div><div class="button-row"><button type="button" class="button primary" id="fw-apply-harden">${t("백업 후 적용", "Backup & Apply")}</button><button type="button" class="button" id="fw-cancel-harden">${t("취소", "Cancel")}</button></div></div>`
    : "";
  const rows = (audit.findings || [])
    .map((f, idx) => ({ f, idx }))
    .filter(({ f }) => {
      if (filter === "risks") return f.level === "high" || f.level === "medium";
      return true;
    })
    .map(({ f, idx }) => {
      const btn = f.action
        ? `<button type="button" class="button" data-harden-preview="${idx}">${t("미리보기", "Preview Fix")}</button>`
        : `<span class="fw-mono">—</span>`;
      const isRisk = f.level === "high" || f.level === "medium";
      const koGuide =
        language() !== "en" && isRisk
          ? `<div class="fw-guide">${
              f.action
                ? "우측 '미리보기'로 변경 내용을 확인한 뒤 백업과 함께 안전하게 적용하세요."
                : "해당 에이전트 설정에서 자동 실행이나 외부 폴더 접근을 수동 승인 모드로 제한하세요."
            }</div>`
          : "";
      return `<tr><td><span class="fw-badge ${esc(f.level)}">${esc(f.level.toUpperCase())}</span></td><td>${esc(f.agent)}</td><td>${esc(f.item)}</td><td class="fw-mono">${formatRedacted(f.value)}</td><td>${esc(f.advice || "—")}${koGuide}</td><td>${btn}</td></tr>`;
    })
    .join("");
  return (
    auditKpiBar +
    filterBar +
    primaryCardsHtml +
    previewBanner +
    section(
      "권한 감사 상세 (10대 에이전트 · 자격 증명 파일 절대 미열람)",
      "Permission Findings (10 Agents · Credentials Never Read)",
      `<div class="fw-table-wrap" tabindex="0"><table class="fw-table"><thead><tr><th>${t("위험도", "Level")}</th><th>${t("에이전트", "Agent")}</th><th>${t("항목", "Check")}</th><th>${t("설정값", "Observed")}</th><th>${t("권장 조치", "Advice")}</th><th>${t("보강", "Action")}</th></tr></thead><tbody>${rows || `<tr><td colspan="6" class="empty">${t("탐지된 항목 없음", "No findings")}</td></tr>`}</tbody></table></div>`,
      t(
        `최근 7일 차단 ${audit.recent_guard_blocks_7d ?? 0}건`,
        `7d blocks: ${audit.recent_guard_blocks_7d ?? 0}`,
      ),
    )
  );
}
function renderFirewallMcp() {
  const mcp = firewallState.mcp;
  if (!mcp) {
    return (
      notice(
        "MCP 서버 설정 및 로컬 스킬을 오프라인 정적 스캔하는 중입니다…",
        "Running offline MCP & skill supply-chain scan…",
      ) +
      `<div class="button-row"><button type="button" class="button" id="fw-refresh">${t("지금 다시 스캔", "Rescan")}</button></div>`
    );
  }
  const summaryCards = `<div class="fw-grid"><div class="fw-agent-card"><div class="fw-agent-name">${t("MCP 설정", "MCP Configs")}</div><span class="fw-badge info">${mcp.scanned_mcp_files ?? 0} ${t("파일", "files")}</span></div><div class="fw-agent-card"><div class="fw-agent-name">${t("로컬 스킬", "Local Skills")}</div><span class="fw-badge info">${mcp.scanned_skill_files ?? 0} SKILL.md</span></div><div class="fw-agent-card"><div class="fw-agent-name">HIGH</div><span class="fw-badge ${(mcp.high_count || 0) > 0 ? "high" : "ok"}">${mcp.high_count ?? 0}</span></div><div class="fw-agent-card"><div class="fw-agent-name">MEDIUM</div><span class="fw-badge ${(mcp.medium_count || 0) > 0 ? "medium" : "ok"}">${mcp.medium_count ?? 0}</span></div></div>`;
  const rows = (mcp.findings || [])
    .map((f) => {
      const meta = mcpRuleMeta(f.rule_id);
      const ruleCell =
        language() !== "en" && meta
          ? `<strong>${esc(meta.titleKo)}</strong><div class="fw-mono">${esc(f.rule_id)}</div>`
          : `<span class="fw-mono">${esc(f.rule_id)}</span>`;
      const detailGuide =
        language() !== "en" && meta
          ? `<div class="fw-guide">${esc(meta.guideKo)}</div>`
          : "";
      return `<tr><td><span class="fw-badge ${esc(f.severity)}">${esc(String(f.severity || "").toUpperCase())}</span></td><td>${ruleCell}</td><td>${esc(f.agent)}</td><td class="fw-mono">${esc(f.target)}</td><td class="fw-mono">${esc(f.where_path)}</td><td>${formatRedacted(f.detail)}${detailGuide}</td></tr>`;
    })
    .join("");
  return (
    summaryCards +
    section(
      "MCP & 스킬 공급망 스캔 결과 (원문 시크릿 절대 비노출)",
      "MCP & Skill Supply-Chain Findings (Secrets Strictly Redacted)",
      `<div class="button-row" style="padding:10px 0"><button type="button" class="button" id="fw-refresh">${t("다시 스캔", "Rescan")}</button></div>` +
        `<div class="fw-table-wrap" tabindex="0"><table class="fw-table"><thead><tr><th>${t("위험도", "Severity")}</th><th>${t("규칙", "Rule")}</th><th>${t("에이전트", "Agent")}</th><th>${t("대상", "Target")}</th><th>${t("경로", "Path")}</th><th>${t("상세", "Detail")}</th></tr></thead><tbody>${rows || `<tr><td colspan="6">${emptyStateCard("공급망 위험이 탐지되지 않았습니다", "No supply-chain risks detected", "설치된 MCP 서버와 로컬 스킬에서 평문 시크릿이나 비안전 원격 실행이 발견되지 않았습니다. 새 도구를 추가한 뒤 위의 '다시 스캔'으로 수시 점검하세요.", "No plaintext secrets or unpinned remote executions were found. Click 'Rescan' after adding new MCP servers or skills.")}</td></tr>`}</tbody></table></div>`,
      t(
        `탐지 ${(mcp.findings || []).length}건`,
        `${(mcp.findings || []).length} findings`,
      ),
    )
  );
}
function renderFirewallGitGuard() {
  const repos = firewallState.repos || [];
  const armed = repos.filter((r) => r.protected).length;
  const rows = repos
    .map((r, idx) => {
      const badgeClass = r.protected ? "ok" : "warn";
      const badgeLabel = r.protected
        ? t("보호됨", "ARMED")
        : t("미장착", "UNARMED");
      const toggleBtn = r.protected
        ? `<button type="button" class="button" data-repo-disarm="${idx}">${t("해제", "Disarm")}</button>`
        : `<button type="button" class="button primary" data-repo-arm="${idx}">${t("훅 장착", "Arm Hook")}</button>`;
      return `<tr><td><strong>${esc(r.name)}</strong><div class="fw-mono">${esc(r.note)}</div></td><td><span class="fw-badge ${badgeClass}">${badgeLabel}</span></td><td><div class="button-row">${toggleBtn}<button type="button" class="button" data-repo-scan="${idx}">${t("커밋 스캔", "Scan HEAD")}</button><button type="button" class="button danger" data-repo-remove="${idx}">${t("제거", "Remove")}</button></div></td></tr>`;
    })
    .join("");
  const presets = section(
    "과금 폭탄 & 대용량 모델 가중치 차단 프리셋",
    "Billing & Model Weight Shield Presets",
    toggle(
      "firewall.block_billing_media_api",
      "유료 미디어 생성 API 오용 차단",
      "Block paid media generation API misuse",
      "커밋/푸시 시 유료 이미지·영상 생성 API 호출 패턴을 자동 차단합니다.",
      "Block paid image/video generation API patterns during pre-push checks.",
    ) +
      toggle(
        "firewall.block_model_weights",
        "대용량 AI 모델 가중치 스테이징 차단",
        "Block large AI model weights",
        ".gguf, .safetensors, .onnx, .pt, .pth, .tflite, .task 바이너리 유출을 차단합니다.",
        "Block accidental commits of .gguf, .safetensors, .onnx, .pt, .pth, .tflite, .task files.",
      ),
  );
  return (
    presets +
    section(
      "모니터링 Git 저장소 (Redacted Pre-Push 가드)",
      "Monitored Git Repositories (Redacted Pre-Push Guard)",
      `<div class="button-row" style="padding:10px 0"><button type="button" class="button primary" id="fw-add-repo">＋ ${t("저장소 추가", "Add Repository")}</button><button type="button" class="button" id="fw-refresh">${t("상태 새로고침", "Refresh Status")}</button></div>` +
        `<div class="fw-table-wrap" tabindex="0"><table class="fw-table"><thead><tr><th>${t("저장소", "Repository")}</th><th>${t("훅 상태", "Guard State")}</th><th>${t("작업", "Actions")}</th></tr></thead><tbody>${rows || `<tr><td colspan="3">${emptyStateCard("아직 모니터링 중인 Git 저장소가 없습니다", "No watched repositories yet", "위의 '＋ 저장소 추가'를 눌러 로컬 Git 저장소를 등록하고 '훅 장착'을 켜면, 푸시 전 API 키·개인 경로·모델 가중치 유출을 자동으로 차단합니다.", "Click '+ Add Repository' above and arm the pre-push hook to automatically block secrets, personal paths, and model weights before push.")}</td></tr>`}</tbody></table></div>`,
      t(`${armed} / ${repos.length} 보호 중`, `${armed} / ${repos.length} ARMED`),
    )
  );
}
function renderLedgerHeatmapSvg(heatmap) {
  const days = Array.isArray(heatmap) ? heatmap : [];
  if (!days.length) {
    return emptyStateCard(
      "아직 집계된 30일 활동이 없습니다",
      "No heatmap activity data",
      "AI 코딩 에이전트 세션을 실행하면 최근 30일 토큰 사용량과 활동 패턴이 자동으로 누적됩니다. 위의 '원장 새로고침'으로 최신 로그를 불러올 수 있습니다.",
      "Run an AI coding agent session and click 'Refresh Ledger' to populate your 30-day local activity heatmap.",
    );
  }
  const cols = Math.min(days.length, 30);
  const cell = 14;
  const gap = 4;
  const width = cols * (cell + gap) + 8;
  const height = cell + 16;
  const palette = ["#1f242c", "#14532d", "#166534", "#16a34a", "#22c55e"];
  const sliced = days.slice(-30);
  const rects = sliced
    .map((d, i) => {
      const lvl = Math.max(0, Math.min(4, Number(d.level || 0)));
      const x = 4 + i * (cell + gap);
      const fill = d.thrash_count > 0 ? "#f59e0b" : palette[lvl];
      const title = `${d.date || ""} · ${d.turns || 0} turns · ${formatTokens(d.tokens || 0)} tokens · ${d.thrash_count || 0} thrash`;
      return `<rect x="${x}" y="6" width="${cell}" height="${cell}" rx="3" fill="${fill}"><title>${esc(title)}</title></rect>`;
    })
    .join("");
  const firstDate = sliced[0]?.date || t("30일 전", "30d ago");
  const lastDate = sliced[sliced.length - 1]?.date || t("오늘", "Today");
  const swatches = palette
    .map((c) => `<span class="fw-swatch" style="background:${c}"></span>`)
    .join("");
  return (
    `<svg class="fw-heatmap-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(t("30일 에이전트 활동 히트맵", "30-day agent activity heatmap"))}">${rects}</svg>` +
    `<div class="fw-heatmap-footer">` +
    `<span class="fw-heatmap-axis"><span class="fw-mono">${esc(firstDate)}</span><span>←→</span><span class="fw-mono">${esc(lastDate)}</span></span>` +
    `<span class="fw-heatmap-legend"><span>${t("적음", "Less")}</span>${swatches}<span>${t("많음", "More")}</span><span>·</span><span class="fw-swatch" style="background:#f59e0b"></span><span>${t("주황 = 스래시 경보", "Amber = Thrash alert")}</span></span>` +
    `</div>`
  );
}
function renderFirewallLedger() {
  const ledger = firewallState.ledger;
  if (!ledger) {
    return (
      notice(
        "로컬 멀티 에이전트 세션 원장을 오프라인 집계하는 중입니다…",
        "Analyzing local multi-agent session ledger offline…",
      ) +
      `<div class="button-row"><button type="button" class="button" id="fw-refresh">${t("지금 집계", "Refresh Ledger")}</button></div>`
    );
  }
  const totalTokBadge = ledger.has_estimated
    ? `<span class="fw-badge medium">Est.</span>`
    : `<span class="fw-badge ok">Exact</span>`;
  const summaryCards = `<div class="fw-grid"><div class="fw-agent-card"><div class="fw-agent-name">${t("세션 / 턴", "Sessions / Turns")}</div><span class="fw-badge info">${ledger.total_sessions ?? 0} / ${ledger.total_turns ?? 0}</span></div><div class="fw-agent-card"><div class="fw-agent-name">${t("총 토큰", "Total Tokens")}</div><span class="fw-mono">${formatTokens(ledger.total_tokens)}</span> ${totalTokBadge}</div><div class="fw-agent-card"><div class="fw-agent-name">${t("활성 시간", "Active Time")}</div><span class="fw-badge info">${formatDuration(ledger.active_minutes)}</span></div><div class="fw-agent-card"><div class="fw-agent-name">${t("스래시 경보", "Thrash Alerts")}</div><span class="fw-badge ${(ledger.thrash_count || 0) > 0 ? "warn" : "ok"}">${ledger.thrash_count ?? 0}</span></div></div>`;

  const maxAgentTok = Math.max(
    1,
    ...(ledger.by_agent || []).map((a) => Number(a.total_tokens || 0)),
  );
  const agentBars = (ledger.by_agent || [])
    .map((a) => {
      const pct = Math.max(
        4,
        Math.round((Number(a.total_tokens || 0) / maxAgentTok) * 100),
      );
      const badge = a.estimated
        ? `<span class="fw-badge medium">Est.</span>`
        : `<span class="fw-badge ok">Exact</span>`;
      const statText = t(
        `${formatTokens(a.total_tokens)} 토큰 · ${a.turns ?? 0}턴 · ${a.sessions ?? 0}세션`,
        `${formatTokens(a.total_tokens)} · ${a.turns ?? 0} turns · ${a.sessions ?? 0} sess`,
      );
      return `<div class="fw-bar-row"><div class="fw-bar-head"><span><strong>${esc(a.agent)}</strong> ${badge}</span><span class="fw-mono">${statText}</span></div><div class="fw-bar-track"><div class="fw-bar-fill" style="width:${pct}%"></div></div></div>`;
    })
    .join("");

  const maxRepoTok = Math.max(
    1,
    ...(ledger.by_repo || []).map((r) => Number(r.total_tokens || 0)),
  );
  const repoBars = (ledger.by_repo || [])
    .map((r) => {
      const pct = Math.max(
        4,
        Math.round((Number(r.total_tokens || 0) / maxRepoTok) * 100),
      );
      const statText = t(
        `${formatTokens(r.total_tokens)} 토큰 · ${r.turns ?? 0}턴 · ${r.sessions ?? 0}세션`,
        `${formatTokens(r.total_tokens)} · ${r.turns ?? 0} turns · ${r.sessions ?? 0} sess`,
      );
      return `<div class="fw-bar-row"><div class="fw-bar-head"><span><strong>${esc(r.repo)}</strong></span><span class="fw-mono">${statText}</span></div><div class="fw-bar-track"><div class="fw-bar-fill repo" style="width:${pct}%"></div></div></div>`;
    })
    .join("");

  const thrashRows = (ledger.thrash_alerts || [])
    .map((al) => {
      const meta = thrashKindMeta(al.kind);
      const kindCell =
        language() !== "en" && meta
          ? `<span class="fw-badge warn">${esc(meta.titleKo)}</span><div class="fw-mono">${esc(al.kind)}</div>`
          : `<span class="fw-badge warn">${esc(al.kind)}</span>`;
      const tipHtml =
        language() !== "en" && meta
          ? `<div class="fw-guide">${esc(meta.tipKo)}</div>`
          : "";
      return `<tr><td>${kindCell}</td><td>${esc(al.agent)}</td><td class="fw-mono">${esc(al.target)}</td><td class="fw-mono fw-num">${esc(al.count)}</td><td>${esc(al.summary)}${tipHtml}</td></tr>`;
    })
    .join("");

  const tokenLegend = `<div class="fw-legend"><span class="fw-badge ok">Exact</span> ${t("실측 토큰 (로그 원문 집계)", "Exact tokens from logs")} · <span class="fw-badge medium">Est.</span> ${t("추정 토큰 (텍스트 길이 환산)", "Estimated from text length")}</div>`;

  return (
    summaryCards +
    section(
      `30일 활동 히트맵 (최근 ${ledger.days ?? 30}일)`,
      `30-Day Activity Heatmap (${ledger.days ?? 30}d)`,
      `<div class="button-row" style="padding:8px 0"><button type="button" class="button" id="fw-refresh">${t("원장 새로고침", "Refresh Ledger")}</button></div>` +
        `<div class="fw-heatmap-wrap">${renderLedgerHeatmapSvg(ledger.heatmap)}</div>`,
      t(
        `최근 ${(ledger.heatmap || []).length}일`,
        `${(ledger.heatmap || []).length} days`,
      ),
    ) +
    section(
      "에이전트별 토큰 · 턴 점유 (실측 / 추정)",
      "Per-Agent Token & Turn Share (Exact vs Est.)",
      tokenLegend +
        (agentBars ||
          emptyStateCard(
            "집계된 에이전트 세션이 없습니다",
            "No agent sessions recorded in this window",
            "Claude Code, Codex, Cursor 등을 사용한 뒤 '원장 새로고침'을 눌러 에이전트별 토큰 점유를 확인하세요.",
            "After using Claude Code, Codex, or Cursor, click 'Refresh Ledger' to inspect token usage by agent.",
          )),
    ) +
    section(
      "저장소별 활동 점유",
      "Per-Repository Activity Share",
      repoBars ||
        emptyStateCard(
          "집계된 저장소 활동이 없습니다",
          "No repository activity recorded in this window",
          "로컬 프로젝트에서 에이전트 세션이 기록되면 저장소별 토큰·턴 점유가 자동으로 표시됩니다.",
          "Repository token and turn shares appear automatically once local agent sessions are recorded.",
        ),
    ) +
    section(
      "헛도는 루프 경보 (Thrash Alerts)",
      "Spin-Loop & Edit-Oscillation Thrash Alerts",
      `<div class="fw-table-wrap" tabindex="0"><table class="fw-table"><thead><tr><th>${t("유형", "Kind")}</th><th>${t("에이전트", "Agent")}</th><th>${t("대상", "Target")}</th><th>${t("횟수", "Count")}</th><th>${t("요약", "Summary")}</th></tr></thead><tbody>${thrashRows || `<tr><td colspan="5">${emptyStateCard("탐지된 헛도는 루프가 없습니다", "No thrash loops detected", "같은 도구가 연속 실패하거나 파일을 번갈아 덮어쓰는 루프가 생기면 여기에 경보와 해결 팁이 표시됩니다.", "Spin-loop tool failures and file edit oscillations will be flagged here automatically.")}</td></tr>`}</tbody></table></div>`,
      t(
        `경보 ${(ledger.thrash_alerts || []).length}건`,
        `${(ledger.thrash_alerts || []).length} alerts`,
      ),
    )
  );
}
function renderFirewallGc() {
  const gc = firewallState.gc;
  const busy = Boolean(gc?.busy?.is_busy);
  const busySessions = (gc?.busy?.sessions || [])
    .map((s) => s.label || s.source)
    .filter(Boolean);
  const sessionListText = busySessions.length
    ? t(
        `감지된 활성 세션: ${esc(busySessions.join(", "))} · 작업 중인 AI 세션을 모두 종료하면 정리가 자동으로 열립니다.`,
        `Active sessions: ${esc(busySessions.join(", "))} · Cleanup unlocks automatically once all AI sessions exit.`,
      )
    : t(
        "작업 중인 AI 세션을 모두 종료하면 정리가 자동으로 열립니다.",
        "Cleanup is fail-closed locked while coding agents are active.",
      );
  const lockBanner = busy
    ? `<div class="fw-banner"><span class="fw-badge warn">[LOCK] ${t("활성 AI 세션 보호 중", "Active AI Sessions Protected")} (${(gc.busy.sessions || []).length})</span><span>${sessionListText}</span></div>`
    : `<div class="fw-banner"><span class="fw-badge ok">IDLE</span><span>${t("활성 세션 없음 · 휴지통 우선 정리 가능", "No active sessions · Safe to move to Recycle Bin")}</span></div>`;
  const rows = (gc?.candidates || [])
    .slice(0, 40)
    .map(
      (c) =>
        `<tr><td>${esc(c.label)}</td><td><span class="fw-badge info fw-num">${c.stage === "stage1_safe_cache" ? t("1단계", "Stage 1") : t("2단계", "Stage 2")}</span></td><td class="fw-mono fw-num">${formatBytes(c.bytes)}</td><td class="fw-mono fw-num">${formatDuration(c.age_minutes)}</td></tr>`,
    )
    .join("");
  const totalBytes = Number(gc?.total_bytes ?? 0);
  const stage1Bytes = Number(gc?.stage1_bytes ?? 0);
  const stage2Bytes = Math.max(0, totalBytes - stage1Bytes);
  const s1Pct = totalBytes > 0 ? Math.round((stage1Bytes / totalBytes) * 100) : 0;
  const s2Pct = totalBytes > 0 ? Math.max(0, 100 - s1Pct) : 0;
  const gcCompareBar = `<div class="fw-gc-bar-box"><div class="fw-posture-head"><span>${t("회수 가능 용량 비교 (1단계 안전 캐시 vs 전체)", "Reclaimable Share (Stage 1 Safe Cache vs Total)")}</span><span class="fw-mono fw-num">${t(`1단계 ${formatBytes(stage1Bytes)} (${s1Pct}%) · 2단계 ${formatBytes(stage2Bytes)}`, `Stage 1: ${formatBytes(stage1Bytes)} (${s1Pct}%) · Stage 2: ${formatBytes(stage2Bytes)}`)}</span></div><div class="fw-posture-bar"><div class="fw-posture-seg safe" style="width:${s1Pct}%"></div><div class="fw-posture-seg info" style="width:${s2Pct}%"></div></div></div>`;
  return (
    lockBanner +
    section(
      "캐시 정리 정책",
      "Cache GC Policy",
      toggle(
        "firewall.gc_use_recycle_bin",
        "휴지통으로 우선 이동",
        "Move to Windows Recycle Bin first",
        "영구 삭제 대신 복구 가능한 휴지통 이동을 우선 사용합니다.",
        "Prefer recoverable Recycle Bin transfer over permanent deletion.",
      ) +
        toggle(
          "firewall.gc_stage2_enabled",
          "2단계: 30일 미사용 빌드 캐시 포함",
          "Stage 2: Include 30-day stale build caches",
          "등록된 저장소의 30일 이상 미사용 node_modules/.venv/target을 미리보기에 포함합니다.",
          "Include 30-day stale node_modules/.venv/target folders from watched repos.",
        ),
    ) +
    section(
      "정리 대상 미리보기 (Dry-Run 기본)",
      "Reclaimable Candidates (Dry-Run Default)",
      gcCompareBar +
        `<div class="button-row" style="padding:10px 0"><button type="button" class="button" id="fw-gc-preview">${t("Dry-Run 미리보기", "Dry-Run Preview")}</button><button type="button" class="button primary" id="fw-gc-apply" ${busy ? "disabled" : ""}>${t("안전 캐시 정리 실행", "Clean Safe Cache")}</button></div>` +
        `<div class="fw-table-wrap" tabindex="0"><table class="fw-table"><thead><tr><th>${t("대상", "Target")}</th><th>${t("단계", "Stage")}</th><th>${t("크기", "Size")}</th><th>${t("경과", "Age")}</th></tr></thead><tbody>${rows || `<tr><td colspan="4" class="empty">${t("정리 가능한 오래된 캐시가 없습니다.", "No eligible stale cache items found.")}</td></tr>`}</tbody></table></div>`,
      t(
        `총 ${formatBytes(gc?.total_bytes ?? 0)} (1단계: ${formatBytes(gc?.stage1_bytes ?? 0)})`,
        `Total: ${formatBytes(gc?.total_bytes ?? 0)} (Stage 1: ${formatBytes(gc?.stage1_bytes ?? 0)})`,
      ),
    )
  );
}
function renderFirewallRewind() {
  const rw = firewallState.rewind || {
    workspace: "workspace",
    snapshots: [],
    proxy_snippet: JSON.stringify(
      {
        mcpServers: {
          "aegis-guarded-server": {
            command: "aegis-dock.exe",
            args: [
              "mcp-proxy",
              "--target",
              "npx",
              "--",
              "@modelcontextprotocol/server-filesystem",
              ".",
            ],
          },
        },
      },
      null,
      2,
    ),
  };
  const snaps = rw.snapshots || [];
  const rows = snaps
    .slice(0, 20)
    .map(
      (s) =>
        `<tr><td class="fw-mono fw-num">${esc(s.id)}</td><td>${esc(s.label || "")}${s.pre_restore ? ` <span class="fw-badge info">pre-restore</span>` : ""}</td><td class="fw-mono fw-num">${esc(s.file_count ?? 0)}</td><td class="fw-mono fw-num">${formatBytes(s.total_bytes ?? 0)}</td></tr>`,
    )
    .join("");
  return (
    section(
      "Rewind 작업폴더 타임머신 (.git 무오염 CAS)",
      "Rewind Working-Tree Time Machine (.git-Untouched CAS)",
      `<div class="fw-banner"><span class="fw-badge ok">CAS</span><span>${t("대상 워크스페이스", "Workspace")}: <strong class="fw-mono">${esc(rw.workspace || "workspace")}</strong> · ${t(`스냅샷 ${snaps.length}개`, `${snaps.length} snapshot(s)`)}</span></div>` +
        `<div class="button-row" style="padding:10px 0"><button type="button" class="button primary" id="fw-rewind-save">${t("지금 빠른 스냅샷 저장", "Quick Save Snapshot")}</button><button type="button" class="button" id="fw-refresh">${t("새로고침", "Refresh")}</button></div>` +
        `<div class="fw-table-wrap" tabindex="0"><table class="fw-table"><thead><tr><th>${t("스냅샷 ID", "Snapshot ID")}</th><th>${t("라벨", "Label")}</th><th>${t("파일 수", "Files")}</th><th>${t("크기", "Size")}</th></tr></thead><tbody>${rows || `<tr><td colspan="4">${emptyStateCard("저장된 Rewind 스냅샷이 없습니다", "No Rewind snapshots saved yet", "Git 이력을 건드리지 않고 현재 작업폴더 시점을 보존합니다. 위의 '지금 빠른 스냅샷 저장'을 눌러 첫 안전 시점을 만들어 보세요.", "Preserve your working tree without touching .git history. Click 'Quick Save Snapshot' above to create your first restore point.")}</td></tr>`}</tbody></table></div>`,
      t(`스냅샷 ${snaps.length}개`, `${snaps.length} snap(s)`),
    ) +
    section(
      "MCP Proxy (stdio 실시간 방화벽) 래퍼 설정 스니펫",
      "MCP Proxy (Local stdio Firewall) Wrapper Config Snippet",
      `<div class="fw-banner"><span class="fw-badge ok">TCP 0 · UDP 0</span><span>${t("네트워크 소켓 없이 로컬 stdin/stdout 파이프로 민감 경로·파괴적 셸·시크릿 유출을 실시간 차단합니다.", "Blocks credential paths, destructive shell calls, and leaks over local stdio pipes with zero sockets.")}</span></div>` +
        `<pre id="fw-proxy-snippet" class="fw-mono" style="padding:12px;border-radius:8px;overflow:auto;background:rgba(0,0,0,.28);border:1px solid rgba(255,255,255,.1)">${esc(rw.proxy_snippet || "")}</pre>` +
        `<div class="button-row" style="padding:8px 0"><button type="button" class="button" id="fw-proxy-copy">${t("래퍼 JSON 스니펫 복사", "Copy Wrapper JSON Snippet")}</button></div>`,
    )
  );
}
function renderFirewallTimeMachine() {
  const tm = firewallState.timemachine || {
    workspace: "workspace",
    snapshots: [],
  };
  const snaps = tm.snapshots || [];
  const rows = snaps
    .slice(0, 20)
    .map(
      (s) =>
        `<tr><td class="fw-mono fw-num">${esc(s.id)}</td><td>${esc(s.label || "")}${s.pre_restore ? ` <span class="fw-badge info">pre-restore-safety</span>` : ""}</td><td class="fw-mono fw-num">${esc(s.file_count ?? 0)}</td><td class="fw-mono fw-num">${formatBytes(s.total_bytes ?? 0)}</td><td><button type="button" class="button" data-tm-restore="${esc(s.id)}">${t("안전 롤백", "Safe Rollback")}</button></td></tr>`,
    )
    .join("");
  return section(
    "TimeMachine 워킹트리 스냅샷 & 1초 롤백",
    "TimeMachine Working-Tree Snapshots & 1-Second Rollback",
    `<div class="fw-banner"><span class="fw-badge ok">CAS · 8MiB/64MiB</span><span>${t("대상 워크스페이스", "Workspace")}: <strong class="fw-mono">${esc(tm.workspace || "workspace")}</strong> · ${t(`스냅샷 ${snaps.length}개`, `${snaps.length} snapshot(s)`)} · ${t("롤백 시 직전 상태(pre-restore-safety) 자동 백업", "Auto pre-restore-safety backup on rollback")}</span></div>` +
      `<div class="button-row" style="padding:10px 0"><button type="button" class="button primary" id="fw-tm-snapshot">${t("지금 타임머신 스냅샷 생성", "Create TimeMachine Snapshot")}</button><button type="button" class="button" id="fw-refresh">${t("새로고침", "Refresh")}</button></div>` +
      `<div class="fw-table-wrap" tabindex="0"><table class="fw-table"><thead><tr><th>${t("스냅샷 ID", "Snapshot ID")}</th><th>${t("라벨", "Label")}</th><th>${t("파일 수", "Files")}</th><th>${t("크기", "Size")}</th><th>${t("작업", "Action")}</th></tr></thead><tbody>${rows || `<tr><td colspan="5">${emptyStateCard("저장된 타임머신 스냅샷이 없습니다", "No TimeMachine snapshots saved yet", "위의 '지금 타임머신 스냅샷 생성'을 누르면 현재 코드를 안전하게 저장하며, 롤백 시에도 직전 상태(pre-restore-safety)가 자동 백업됩니다.", "Click 'Create TimeMachine Snapshot' above to save your working tree safely. Every rollback automatically creates a pre-restore-safety backup first.")}</td></tr>`}</tbody></table></div>`,
    t(`스냅샷 ${snaps.length}개`, `${snaps.length} snap(s)`),
  );
}
function renderFirewallPortWatch() {
  const pw = firewallState.portwatch || {
    total_count: 0,
    high_count: 0,
    medium_count: 0,
    safe_count: 0,
    ports: [],
  };
  const ports = pw.ports || [];
  const totalCount = pw.total_count || 0;
  const highCount = pw.high_count || 0;
  const medCount = pw.medium_count || 0;
  const safeCount = pw.safe_count || 0;
  const protectedCount = ports.filter((p) => p.protected).length;
  const ratioDenom = Math.max(1, totalCount);
  const safePct = totalCount ? Math.round((safeCount / ratioDenom) * 100) : 100;
  const medPct = totalCount ? Math.round((medCount / ratioDenom) * 100) : 0;
  const highPct = totalCount ? Math.max(0, 100 - safePct - medPct) : 0;
  const portKpiBar =
    `<div class="fw-kpi-grid">` +
    `<div class="fw-kpi-card"><div class="fw-kpi-label">${t("전체 리스닝 포트", "Listening Ports")}</div><div class="fw-kpi-value">${totalCount}</div><div class="fw-kpi-sub">${t("소켓 오픈 0건", "Zero sockets opened")}</div></div>` +
    `<div class="fw-kpi-card"><div class="fw-kpi-label">${t("외부 노출 (HIGH)", "Exposed (HIGH)")}</div><div class="fw-kpi-value ${highCount > 0 ? "risk" : "safe"}">${highCount}</div><div class="fw-kpi-sub">${t(highCount > 0 ? "0.0.0.0 / :: 주의" : "외부 노출 없음", highCount > 0 ? "0.0.0.0 / :: exposed" : "No wildcards")}</div></div>` +
    `<div class="fw-kpi-card"><div class="fw-kpi-label">${t("로컬 격리 (SAFE)", "Local Only (SAFE)")}</div><div class="fw-kpi-value safe">${safeCount}</div><div class="fw-kpi-sub">${t("127.0.0.1 / ::1", "Loopback isolated")}</div></div>` +
    `<div class="fw-kpi-card"><div class="fw-kpi-label">${t("자동 보호 (Protected)", "Auto-Protected")}</div><div class="fw-kpi-value">${protectedCount}</div><div class="fw-kpi-sub">${t("종료 하드 차단", "Kill-protected")}</div></div>` +
    `</div>` +
    `<div class="fw-posture-wrap"><div class="fw-posture-head"><span>${t("로컬 격리 vs 외부 노출 비율", "Local Isolation vs External Exposure")}</span><span class="fw-num">${t(`안전 ${safePct}% · 외부 노출 ${highPct}%`, `${safePct}% Safe · ${highPct}% Exposed`)}</span></div><div class="fw-posture-bar"><div class="fw-posture-seg safe" style="width:${safePct}%"></div><div class="fw-posture-seg warn" style="width:${medPct}%"></div><div class="fw-posture-seg risk" style="width:${highPct}%"></div></div></div>`;
  const rows = ports
    .slice(0, 60)
    .map((p) => {
      const risk = String(p.risk || "safe").toLowerCase();
      const badge =
        risk === "high"
          ? `<span class="fw-badge high">HIGH</span>`
          : risk === "medium"
            ? `<span class="fw-badge med">MED</span>`
            : `<span class="fw-badge ok">SAFE</span>`;
      const prot = p.protected
        ? ` <span class="fw-badge info">PROTECTED</span>`
        : "";
      const action = p.protected
        ? `<button type="button" class="button" disabled title="ERR_PROTECTED_PROCESS">${t("보호됨", "Protected")}</button>`
        : `<button type="button" class="button" data-portwatch-kill="${esc(p.pid)}">${t("안전 종료", "Terminate")}</button>`;
      const riskGuide =
        risk === "high"
          ? `<div class="fw-guide">${t("외부 네트워크(0.0.0.0/::)로 열려 있음 — 불필요한 개발 서버라면 우측 '안전 종료' 또는 127.0.0.1로 바인딩하세요.", esc(p.reason || "Exposed on 0.0.0.0/:: — terminate if unused or bind to 127.0.0.1."))}</div>`
          : "";
      return `<tr><td class="fw-num">${badge}</td><td class="fw-mono fw-num">${esc(p.protocol || "TCP")}</td><td class="fw-mono fw-num">${esc(p.local_addr || "")}:${esc(p.port ?? 0)}</td><td class="fw-mono fw-num">${esc(p.pid ?? 0)}</td><td>${esc(p.process_name || "")}${prot}${riskGuide}</td><td class="fw-mono fw-num">${formatKb(p.memory_kb)}</td><td>${action}</td></tr>`;
    })
    .join("");
  return (
    portKpiBar +
    section(
      "PortWatch 로컬 리스닝 포트 & 좀비 서버 레이더",
      "PortWatch Local Listening Port & Zombie Server Radar",
      `<div class="fw-banner"><span class="fw-badge ${pw.high_count ? "high" : "ok"}">${pw.high_count || 0} HIGH</span><span>${t("전체", "Total")}: ${pw.total_count || 0} · ${t("주의", "MED")}: ${pw.medium_count || 0} · ${t("안전", "SAFE")}: ${pw.safe_count || 0} · ${t("핵심 시스템·OpenBot·Herdr 프로세스는 실수로 꺼지지 않도록 자동 보호됩니다.", "Zero sockets opened · Protected processes hard-blocked (ERR_PROTECTED_PROCESS)")}</span></div>` +
        `<div class="button-row" style="padding:10px 0"><button type="button" class="button" id="fw-refresh">${t("포트 재스캔", "Rescan Ports")}</button></div>` +
        `<div class="fw-table-wrap" tabindex="0"><table class="fw-table"><thead><tr><th>${t("위험도", "Risk")}</th><th>${t("프로토콜", "Proto")}</th><th>${t("바인딩 주소", "Local Bind")}</th><th>PID</th><th>${t("프로세스", "Process")}</th><th>${t("메모리", "Memory")}</th><th>${t("작업", "Action")}</th></tr></thead><tbody>${rows || `<tr><td colspan="7">${emptyStateCard("감지된 로컬 리스닝 포트가 없습니다", "No listening ports detected", "외부(0.0.0.0/::)로 열린 개발 서버나 좀비 포트가 발견되면 위험도와 함께 표시됩니다. 서버 실행 후 위의 '포트 재스캔'을 눌러 확인하세요.", "Local listening ports and 0.0.0.0/:: exposures will appear here. Click 'Rescan Ports' after starting a dev server.")}</td></tr>`}</tbody></table></div>`,
      t(`포트 ${pw.total_count || 0}개`, `${pw.total_count || 0} port(s)`),
    )
  );
}
function render() {
  const info = pages.find((p) => p[0] === current) || pages[0];
  document.documentElement.lang = language();
  document.title = t("AegisDock · 설정", "AegisDock · Settings");
  $("navigation").setAttribute("aria-label", t("설정 페이지", "Settings pages"));
  $("eyebrow").textContent = current.startsWith("fw-")
    ? t("AI 에이전트 방화벽 콘솔", "AI CODING AGENT FIREWALL")
    : t("나의 작업 공간 설정", "PERSONALIZE YOUR SPACE");
  $("display-language").value = model.preferences.language;
  $("system-language-option").textContent = t("시스템 언어", "System language");
  const dockNav = pages
    .filter((p) => dockPageIds.has(p[0]))
    .map(
      (p) =>
        `<button type="button" class="${p[0] === current ? "active" : ""}" data-page="${p[0]}" ${p[0] === current ? 'aria-current="page"' : ""}><span class="nav-icon">${p[1]}</span>${t(p[2], p[3])}</button>`,
    )
    .join("");
  const fwNav = pages
    .filter((p) => !dockPageIds.has(p[0]))
    .map(
      (p) =>
        `<button type="button" class="${p[0] === current ? "active" : ""}" data-page="${p[0]}" ${p[0] === current ? 'aria-current="page"' : ""}><span class="nav-icon">${p[1]}</span>${t(p[2], p[3])}</button>`,
    )
    .join("");
  $("navigation").innerHTML =
    `<div class="nav-group">DOCK</div>${dockNav}<div class="nav-group">FIREWALL</div>${fwNav}`;
  if (
    typeof window !== "undefined" &&
    window.innerWidth &&
    window.innerWidth <= 720
  ) {
    const activeBtn = document.querySelector("#navigation button.active");
    if (activeBtn && typeof activeBtn.scrollIntoView === "function") {
      activeBtn.scrollIntoView({ inline: "center", block: "nearest" });
    }
  }
  $("page-title").textContent = t(info[2], info[3]);
  $("breadcrumb").textContent = t(info[2], info[3]);
  $("page-description").textContent = t(info[4], info[5]);
  $("page-symbol").textContent = info[1];
  $("brand-subtitle").textContent = t(
    "AI 에이전트 방화벽 & 독",
    "AI Agent Firewall & Dock",
  );
  $("offline-label").textContent = t(
    "오프라인 · 텔레메트리 없음",
    "Offline · Zero Telemetry",
  );
  $("page-footer").textContent = t(
    "변경사항은 자동으로 저장되며 독에 바로 반영됩니다.",
    "Changes save automatically and update your dock.",
  );
  $("content").innerHTML = {
    general: renderGeneral,
    icons: renderIcons,
    position: renderPosition,
    skins: renderSkins,
    labels: renderLabels,
    behavior: renderBehavior,
    items: renderItems,
    import: renderImport,
    "fw-audit": renderFirewallAudit,
    "fw-mcp": renderFirewallMcp,
    "fw-gitguard": renderFirewallGitGuard,
    "fw-gc": renderFirewallGc,
    "fw-ledger": renderFirewallLedger,
    "fw-rewind": renderFirewallRewind,
    "fw-timemachine": renderFirewallTimeMachine,
    "fw-portwatch": renderFirewallPortWatch,
  }[current]();
  bind();
  updateHotkeyControl();
  updatePreviews();
}
function changed(path, value) {
  put(path, value);
  if (path === "appearance.icon_size" && value > get("appearance.zoom_size"))
    put("appearance.zoom_size", value);
  syncSlider(path);
  if (path === "appearance.icon_size") syncSlider("appearance.zoom_size");
  send({ kind: "set", path, value });
  setStatus(t("저장 중…", "Saving…"));
  updatePreviews();
}
function bind() {
  document
    .querySelectorAll("[data-page]")
    .forEach((b) => (b.onclick = () => navigate(b.dataset.page)));
  document.querySelectorAll("[data-path]").forEach((input) => {
    const event =
      input.type === "range" || input.type === "color" ? "oninput" : "onchange";
    input[event] = () => {
      if (input.type === "range") {
        applyNumericInput(input);
        return;
      }
      let value =
        input.type === "checkbox"
          ? input.checked
          : input.type === "color"
              ? (((get(input.dataset.path) >>> 0) & 0xff000000) |
                  parseInt(input.value.slice(1), 16)) >>>
                0
              : input.dataset.path === "monitor" ||
                  [
                    "appearance.icon_quality",
                    "appearance.hover_effect",
                    "appearance.activation_effect",
                  ].includes(input.dataset.path)
                ? Number(input.value)
                : input.value;
      changed(input.dataset.path, value);
    };
  });
  document.querySelectorAll("[data-number-path]").forEach((input) => {
    input.oninput = () => applyNumericInput(input);
    input.onchange = () => applyNumericInput(input);
    input.onblur = () => syncSlider(input.dataset.numberPath);
    input.onkeydown = (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        syncSlider(input.dataset.numberPath);
      } else if (event.key === "Enter") {
        event.preventDefault();
        if (!applyNumericInput(input)) input.reportValidity();
      }
    };
  });
  if ($("startup"))
    $("startup").onchange = () => {
      model.startup = $("startup").checked;
      send({ kind: "startup", enabled: model.startup });
    };
  ["language", "display-language"].forEach((id) => {
    if (!$(id)) return;
    $(id).onchange = () => {
      const value = $(id).value;
      if (!["auto", "ko", "en"].includes(value)) return;
      model.preferences.language = value;
      model.config.ui_language = model.preferences.language;
      hotkeyState.message = hotkeyState.pending !== null
        ? t("단축키를 확인하는 중…", "Checking shortcut…")
        : "";
      send({ kind: "language", language: model.preferences.language });
      render();
      setStatus(t("저장 중…", "Saving…"));
    };
  });
  if ($("font-input"))
    $("font-input").onchange = () =>
      changed("appearance.label.font", $("font-input").value);
  document
    .querySelectorAll("#font-input [data-family]")
    .forEach((option) => (option.style.fontFamily = option.dataset.family));
  if ($("font-licenses"))
    $("font-licenses").onclick = () => $("font-license-dialog").showModal();
  if ($("font-license-close"))
    $("font-license-close").onclick = () => $("font-license-dialog").close();
  if ($("hotkey")) {
    $("hotkey").onchange = () => requestHotkey($("hotkey").value || null);
    $("hotkey").onkeydown = (event) => {
      if (hotkeyState.recording) return;
      if (event.key === "Enter") {
        event.preventDefault();
        $("hotkey").blur();
      }
      if (event.key === "Escape") {
        $("hotkey").value = get("behavior.hotkey_toggle") ?? "";
        $("hotkey").blur();
      }
    };
  }
  if ($("hotkey-record"))
    $("hotkey-record").onclick = () => {
      if (hotkeyState.pending !== null) return;
      hotkeyState.recording = !hotkeyState.recording;
      hotkeyState.message = "";
      hotkeyState.error = false;
      updateHotkeyControl();
      if (hotkeyState.recording) $("hotkey").focus();
    };
  if ($("hotkey-clear")) $("hotkey-clear").onclick = () => requestHotkey(null);
  document.querySelectorAll("[data-skin]").forEach(
    (b) =>
      (b.onclick = () => {
        changed("appearance.skin", b.dataset.skin || null);
        render();
      }),
  );
  if ($("skin-search"))
    $("skin-search").oninput = () => {
      const q = $("skin-search").value.toLowerCase();
      document
        .querySelectorAll("[data-name]")
        .forEach((b) => (b.hidden = !b.dataset.name.includes(q)));
    };
  if ($("show-hidden-skins"))
    $("show-hidden-skins").onchange = () =>
      send({ kind: "show_hidden_skins", show: $("show-hidden-skins").checked });
  document.querySelectorAll("[data-item]").forEach(
    (input) =>
      (input.onchange = () => {
        const item = model.config.items.find(
          (i) => String(i.id) === input.dataset.item,
        );
        const field = input.dataset.field,
          value =
            field === "open_running"
              ? input.value === "default"
                ? null
                : input.value === "switch"
              : input.value;
        if (["target", "args", "workdir"].includes(field))
          item.kind.Shortcut[field] = value;
        else item[field] = ["icon", "icon_full"].includes(field) ? value || null : value;
        if (field === "target") render();
        send({ kind: "edit_item", id: item.id, field, value });
        setStatus(t("저장 중…", "Saving…"));
      }),
  );
  document.querySelectorAll("[data-browse-icon]").forEach((button) => {
    button.onclick = () => {
      const item = model.config.items.find((item) => String(item.id) === button.dataset.browseIcon);
      if (item) send({ kind: "browse_icon", id: item.id, ...(button.dataset.iconField === "icon_full" ? { field: "icon_full" } : {}) });
    };
  });
  if ($("icon-directory"))
    $("icon-directory").onchange = () => changed("icon_directory", $("icon-directory").value.trim() || null);
  if ($("browse-icon-directory"))
    $("browse-icon-directory").onclick = () => send({ kind: "browse_icon_directory" });
  const refreshItems = () => {
    send({ kind: "ready" });
  };
  document.querySelectorAll("[data-remove]").forEach(
    (b) =>
      (b.onclick = () => {
        send({ kind: "remove_item", id: b.dataset.remove });
        refreshItems();
      }),
  );
  document.querySelectorAll("[data-move]").forEach(
    (b) =>
      (b.onclick = () => {
        send({
          kind: "move_item",
          id: b.dataset.move,
          to: Number(b.dataset.to),
        });
        refreshItems();
      }),
  );
  document.querySelectorAll("[data-drag]").forEach(
    (g) =>
      (g.ondragstart = (e) => {
        dragId = g.dataset.drag;
        e.dataTransfer.effectAllowed = "move";
        e.dataTransfer.setData("text/plain", String(dragId));
      }),
  );
  document.querySelectorAll("[data-item-card]").forEach((c) => {
    c.ondragover = (e) => {
      e.preventDefault();
      c.classList.add("drag-over");
    };
    c.ondragleave = () => c.classList.remove("drag-over");
    c.ondrop = (e) => {
      e.preventDefault();
      c.classList.remove("drag-over");
      if (dragId !== null) {
        send({ kind: "move_item", id: dragId, to: Number(c.dataset.index) });
        dragId = null;
        refreshItems();
      }
    };
  });
  if ($("add-shortcut"))
    $("add-shortcut").onclick = () => {
      send({ kind: "add_item", separator: false });
      refreshItems();
    };
  if ($("add-separator"))
    $("add-separator").onclick = () => {
      send({ kind: "add_item", separator: true });
      refreshItems();
    };
  if ($("preview-registry"))
    $("preview-registry").onclick = () =>
      send({ kind: "preview_import", path: null });
  if ($("preview-ini"))
    $("preview-ini").onclick = () => {
      if (!$("import-path").value)
        return toast(t("INI 경로를 입력해 주세요.", "Enter an INI path."));
      send({ kind: "preview_import", path: $("import-path").value });
    };
  if ($("apply-import"))
    $("apply-import").onclick = () => {
      send({ kind: "apply_import" });
      setStatus(t("백업 및 적용 중…", "Backing up & applying…"));
    };
  if ($("fw-refresh"))
    $("fw-refresh").onclick = () => send({ kind: "firewall_refresh" });
  document.querySelectorAll("[data-audit-filter]").forEach((btn) => {
    btn.onclick = () => {
      firewallState.auditFilter = btn.dataset.auditFilter || "all";
      render();
    };
  });
  if ($("fw-add-repo"))
    $("fw-add-repo").onclick = () => send({ kind: "firewall_add_repo" });
  document.querySelectorAll("[data-harden-preview]").forEach((btn) => {
    btn.onclick = () => {
      const f = firewallState.audit?.findings?.[Number(btn.dataset.hardenPreview)];
      if (f?.action) send({ kind: "firewall_harden_preview", action: f.action });
    };
  });
  if ($("fw-apply-harden"))
    $("fw-apply-harden").onclick = () => {
      const pending = firewallState.pendingHarden;
      firewallState.pendingHarden = null;
      if (pending?.action)
        send({ kind: "firewall_harden_apply", action: pending.action });
    };
  if ($("fw-cancel-harden"))
    $("fw-cancel-harden").onclick = () => {
      firewallState.pendingHarden = null;
      render();
    };
  document.querySelectorAll("[data-repo-arm]").forEach((btn) => {
    btn.onclick = () => {
      const r = firewallState.repos?.[Number(btn.dataset.repoArm)];
      if (r) send({ kind: "firewall_arm_repo", path: r.path, dry_run: false });
    };
  });
  document.querySelectorAll("[data-repo-disarm]").forEach((btn) => {
    btn.onclick = () => {
      const r = firewallState.repos?.[Number(btn.dataset.repoDisarm)];
      if (r) send({ kind: "firewall_disarm_repo", path: r.path, dry_run: false });
    };
  });
  document.querySelectorAll("[data-repo-scan]").forEach((btn) => {
    btn.onclick = () => {
      const r = firewallState.repos?.[Number(btn.dataset.repoScan)];
      if (r) send({ kind: "firewall_scan_repo", path: r.path });
    };
  });
  document.querySelectorAll("[data-repo-remove]").forEach((btn) => {
    btn.onclick = () => {
      const r = firewallState.repos?.[Number(btn.dataset.repoRemove)];
      if (r) {
        send({ kind: "firewall_remove_repo", path: r.path });
        setTimeout(() => send({ kind: "firewall_refresh" }), 250);
      }
    };
  });
  if ($("fw-gc-preview"))
    $("fw-gc-preview").onclick = () =>
      send({
        kind: "firewall_gc_preview",
        include_stage2: Boolean(model.config?.firewall?.gc_stage2_enabled),
      });
  if ($("fw-gc-apply"))
    $("fw-gc-apply").onclick = () =>
      send({
        kind: "firewall_gc_apply",
        include_stage2: Boolean(model.config?.firewall?.gc_stage2_enabled),
      });
  if ($("fw-rewind-save"))
    $("fw-rewind-save").onclick = () =>
      send({
        kind: "firewall_rewind_save",
        workspace: null,
        label: "console-quick-save",
      });
  if ($("fw-proxy-copy"))
    $("fw-proxy-copy").onclick = () => {
      const text = $("fw-proxy-snippet")?.textContent || "";
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        navigator.clipboard.writeText(text).catch(() => {});
      }
      toast(t("MCP Proxy 스니펫을 복사했습니다.", "MCP Proxy snippet copied."));
    };
  if ($("fw-tm-snapshot"))
    $("fw-tm-snapshot").onclick = () =>
      send({
        kind: "firewall_timemachine_snapshot",
        workspace: null,
        label: "console-snapshot",
      });
  document.querySelectorAll("[data-tm-restore]").forEach((btn) => {
    btn.onclick = () =>
      send({
        kind: "firewall_timemachine_restore",
        workspace: null,
        snapshot_id: btn.dataset.tmRestore,
        rel_paths: null,
        dry_run: false,
      });
  });
  document.querySelectorAll("[data-portwatch-kill]").forEach((btn) => {
    btn.onclick = () => {
      const pid = Number(btn.dataset.portwatchKill);
      if (Number.isInteger(pid) && pid > 0) {
        send({ kind: "firewall_portwatch_kill", pid });
      }
    };
  });
}
function rgba(color, opacity = 1) {
  color = Number(color) >>> 0;
  return `rgba(${(color >>> 16) & 255},${(color >>> 8) & 255},${color & 255},${((color >>> 24) / 255) * opacity})`;
}
function updatePreviews() {
  if (current === "labels") {
    const faces = model.bundled_fonts.flatMap((font) => [
      requestFont(font.id),
      ...(font.has_bold &&
      font.family === get("appearance.label.font") &&
      get("appearance.label.bold")
        ? [requestFont(font.id + "_bold")]
        : []),
    ]);
    window.bundledFontsReady = Promise.all(faces).then(() => {
      const failed = Array.from(fontLoads.values()).some((load) => load.error);
      if ($("font-load-status"))
        $("font-load-status").textContent = failed
          ? t(
              "앱 글꼴을 읽지 못했습니다. Tahoma를 사용할 수 있습니다.",
              "App fonts could not load. Tahoma remains available.",
            )
          : t(
              "Tahoma + 내장 16종 · 인터넷 연결 없이 사용",
              "Tahoma + 16 bundled families · Available offline",
            );
    });
  }
  window.skinPreviewsReady = Promise.all(
    Array.from(document.querySelectorAll("[data-skin-preview]"), (canvas) => {
      const index = Number(canvas.dataset.skinPreview);
      return window.AegisSkinPreview.render(
        canvas,
        index < 0 ? {} : model.skins[index],
        model.config.appearance,
      );
    }),
  );
  if ($("label-preview-text")) {
    const l = model.config.appearance.label,
      e = $("label-preview-text");
    e.style.fontFamily = pickerFont();
    e.style.fontSize = l.size + "px";
    e.style.fontWeight = l.bold ? "700" : "400";
    e.style.fontStyle = l.italic ? "italic" : "normal";
    e.style.color = rgba(l.color);
    e.style.webkitTextStroke = `${l.outline_opacity ? ".6" : "0"}px ${rgba(l.outline_color, l.outline_opacity)}`;
    e.style.textShadow = `1px 2px 3px ${rgba(l.shadow_color, l.shadow_opacity)}`;
    e.style.opacity = model.config.appearance.show_labels ? 1 : 0.2;
  }
}
function setStatus(text) {
  $("save-state").innerHTML = '<span class="online-dot"></span>' + esc(text);
}
function toast(text) {
  clearTimeout(toastTimer);
  $("toast").textContent = text;
  $("toast").classList.add("visible");
  toastTimer = setTimeout(() => $("toast").classList.remove("visible"), 4500);
}
window.receive = (payload) => {
  if (payload.kind === "skins") {
    model.skins = payload.skins;
    showHiddenSkins = payload.show_hidden;
    if (current === "skins") render();
    return;
  }
  if (payload.kind === "font_data") {
    const entry = fontLoads.get(payload.id);
    if (!entry || entry.done) return;
    if (payload.error) {
      entry.done = true;
      entry.error = true;
      entry.resolve();
      return;
    }
    const face = new FontFace(payload.family, `url("${payload.url}")`, {
      weight: String(payload.weight),
    });
    face
      .load()
      .then((loaded) => {
        document.fonts.add(loaded);
        entry.done = true;
        entry.resolve();
      })
      .catch(() => {
        entry.done = true;
        entry.error = true;
        entry.resolve();
      });
    return;
  }
  if (payload.kind === "state") {
    model = payload.data;
    if (hotkeyState.pending === null) {
      hotkeyState.recording = false;
      hotkeyState.message = "";
      hotkeyState.error = false;
    }
    render();
    setStatus(t("저장됨", "Saved"));
    requestAnimationFrame(() =>
      requestAnimationFrame(() => send({ kind: "smoke_ready" })),
    );
  } else if (payload.kind === "saved") {
    const itemIdsChanged =
      payload.config &&
      JSON.stringify(model.config.items.map((item) => item.id)) !==
        JSON.stringify(payload.config.items.map((item) => item.id));
    if (payload.config) model.config = payload.config;
    setStatus(t("모든 변경사항 저장됨", "All changes saved"));
    if (current === "import" || (current === "items" && itemIdsChanged))
      render();
    else {
      if ($("icon-directory") && $("icon-directory") !== document.activeElement)
        $("icon-directory").value = model.config.icon_directory ?? "";
      document.querySelectorAll("[data-number-path]").forEach((input) =>
        syncSlider(input.dataset.numberPath, true),
      );
      document.querySelectorAll('[data-item][data-field="icon"], [data-item][data-field="icon_full"]').forEach((input) => {
        if (input === document.activeElement) return;
        const item = model.config.items.find((item) => String(item.id) === input.dataset.item);
        if (item) input.value = item[input.dataset.field] ?? "";
      });
    }
  } else if (payload.kind === "error") {
    toast(payload.message);
    setStatus(t("확인 필요", "Needs attention"));
  } else if (payload.kind === "import_preview") {
    model.import_preview = payload.config;
    navigate("import");
  } else if (payload.kind === "backup") {
    model.last_backup = payload.path;
  } else if (payload.kind === "hotkey_result") {
    if (payload.request_id !== hotkeyState.pending) return;
    hotkeyState.pending = null;
    hotkeyState.recording = false;
    put("behavior.hotkey_toggle", payload.value);
    hotkeyState.error = !payload.accepted;
    hotkeyState.message = payload.accepted
      ? payload.value == null
        ? t("단축키를 해제했습니다.", "Shortcut cleared.")
        : payload.unchanged
          ? t("현재 저장된 단축키입니다.", "This shortcut is already saved.")
          : t("사용할 수 있는 단축키입니다.", "This shortcut is available.")
      : `${t("등록할 수 없는 조합입니다.", "This shortcut cannot be registered.")} ${payload.message}`;
    if (payload.accepted) setStatus(t("저장 중…", "Saving…"));
    updateHotkeyControl();
  } else if (payload.kind === "startup") {
    model.startup = payload.enabled;
    if ($("startup")) $("startup").checked = payload.enabled;
    setStatus(t("모든 변경사항 저장됨", "All changes saved"));
  } else if (payload.kind === "firewall") {
    firewallState.audit = payload.data.audit;
    firewallState.mcp = payload.data.mcp || null;
    firewallState.repos = payload.data.repos || [];
    firewallState.gc = payload.data.gc;
    firewallState.ledger = payload.data.ledger || null;
    firewallState.rewind = payload.data.rewind || null;
    firewallState.timemachine = payload.data.timemachine || null;
    firewallState.portwatch = payload.data.portwatch || null;
    firewallState.notice = payload.data.notice || null;
    if (firewallState.notice) toast(firewallState.notice);
    if (current.startsWith("fw-")) render();
  } else if (payload.kind === "firewall_preview") {
    firewallState.pendingHarden = {
      action: payload.action,
      preview: payload.preview,
    };
    if (current === "fw-audit") render();
  }
};
function requestFont(id) {
  if (!fontLoads.has(id)) {
    let resolve;
    const promise = new Promise((done) => (resolve = done));
    fontLoads.set(id, { promise, resolve, done: false, error: false });
    send({ kind: "load_font", id });
  }
  return fontLoads.get(id).promise;
}
function requestHotkey(value) {
  if (hotkeyState.pending !== null) return;
  hotkeyState.recording = false;
  hotkeyState.pending = ++hotkeyState.request;
  hotkeyState.candidate = value;
  hotkeyState.message = t("단축키를 확인하는 중…", "Checking shortcut…");
  hotkeyState.error = false;
  updateHotkeyControl();
  send({ kind: "check_hotkey", value, request_id: hotkeyState.pending });
}
function updateHotkeyControl() {
  if (!$("hotkey")) return;
  const pending = hotkeyState.pending !== null;
  $("hotkey").readOnly = hotkeyState.recording || pending;
  $("hotkey").classList.toggle("recording", hotkeyState.recording);
  if (!hotkeyState.recording)
    $("hotkey").value = pending
      ? (hotkeyState.candidate ?? "")
      : (get("behavior.hotkey_toggle") ?? "");
  $("hotkey-record").disabled = pending;
  $("hotkey-clear").disabled = pending;
  $("hotkey-record").textContent = hotkeyState.recording
    ? t("취소", "Cancel")
    : t("기록", "Record");
  $("hotkey-feedback").classList.toggle("error", hotkeyState.error);
  $("hotkey-feedback").textContent = hotkeyState.recording
    ? t(
        "원하는 조합을 누르세요 · Esc로 취소",
        "Press a key combination · Esc cancels",
      )
    : hotkeyState.message ||
      t(
        "예: Ctrl+Alt+R · Esc로 기록 취소",
        "Example: Ctrl+Alt+R · Esc cancels recording",
      );
}
document.addEventListener(
  "keydown",
  (event) => {
    if (!hotkeyState.recording) return;
    event.preventDefault();
    event.stopPropagation();
    const result = window.JhjHotkeyRecorder.fromEvent(event);
    if (result.kind === "cancel") {
      hotkeyState.recording = false;
      hotkeyState.message = "";
      updateHotkeyControl();
    } else if (result.kind === "modifier") {
      if ($("hotkey")) $("hotkey").value = result.value + "+…";
    } else if (result.kind === "shortcut") requestHotkey(result.value);
    else if (result.kind === "unsupported") {
      hotkeyState.recording = false;
      hotkeyState.error = true;
      hotkeyState.message = t(
        "이 키는 지원하지 않습니다. 다른 조합을 선택하세요.",
        "This key is unsupported. Choose another combination.",
      );
      updateHotkeyControl();
    }
  },
  true,
);
window.addEventListener("blur", () => {
  if (hotkeyState.recording) {
    hotkeyState.recording = false;
    updateHotkeyControl();
  }
});
window.reviewPage = (page) => {
  navigate(page);
  Promise.all([window.skinPreviewsReady, window.bundledFontsReady]).then(() =>
    requestAnimationFrame(() =>
      requestAnimationFrame(() =>
        setTimeout(() => send({ kind: "capture", page }), 250),
      ),
    ),
  );
};
let resizePreviewTimer;
window.addEventListener("resize", () => {
  clearTimeout(resizePreviewTimer);
  resizePreviewTimer = setTimeout(() => {
    if (model) updatePreviews();
  }, 80);
});
send({ kind: "ready" });
