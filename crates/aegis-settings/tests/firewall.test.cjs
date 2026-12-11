const { test } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");

const source = fs.readFileSync(path.join(__dirname, "../ui/app.js"), "utf8");

function makeEnv(language = "en") {
  const messages = [];
  const globals = new Map();
  const element = (id = "") => ({
    id,
    innerHTML: "",
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
    style: {},
    dataset: {},
    attributes: {},
    classList: { add() {}, remove() {}, toggle() {} },
    setAttribute(k, v) {
      this.attributes[k] = String(v);
    },
    removeAttribute(k) {
      delete this.attributes[k];
    },
  });
  for (const id of [
    "navigation",
    "content",
    "page-title",
    "breadcrumb",
    "page-description",
    "page-symbol",
    "brand-subtitle",
    "offline-label",
    "page-footer",
    "eyebrow",
    "display-language",
    "system-language-option",
    "save-state",
    "toast",
  ]) {
    globals.set(id, element(id));
  }
  const document = {
    documentElement: {},
    title: "",
    activeElement: null,
    addEventListener() {},
    fonts: { add() {} },
    getElementById(id) {
      return globals.get(id) || null;
    },
    querySelectorAll() {
      return [];
    },
    querySelector() {
      return { scrollTop: 0 };
    },
  };
  const context = vm.createContext({
    document,
    Map,
    Set,
    Promise,
    setTimeout,
    clearTimeout,
    requestAnimationFrame(cb) {
      cb();
    },
    window: {
      addEventListener() {},
      ipc: {
        postMessage(raw) {
          messages.push(JSON.parse(raw));
        },
      },
      AegisSkinPreview: {
        render() {
          return Promise.resolve();
        },
      },
    },
  });
  vm.runInContext(source, context);
  context.fixture = {
    preferences: { language },
    system_language: language,
    startup: false,
    path: "config.toml",
    bundled_fonts: [],
    skins: [],
    import_preview: null,
    monitors: [{ index: 0, label: "Display 1" }],
    config: {
      ui_language: language,
      edge: "Bottom",
      monitor: 0,
      items: [],
      appearance: { label: { font: "Tahoma", size: 12 } },
      behavior: {},
      firewall: {
        show_shield_pill: true,
        gc_stage2_enabled: false,
        gc_use_recycle_bin: true,
        gc_min_age_minutes: 60,
        watched_repos: [],
      },
    },
  };
  vm.runInContext("model = fixture;", context);
  return { context, globals, messages };
}

test("navigation rail groups DOCK and FIREWALL sections cleanly", () => {
  const { context, globals } = makeEnv("en");
  vm.runInContext('current = "fw-audit"; render();', context);
  const nav = globals.get("navigation").innerHTML;
  assert.match(nav, /<div class="nav-group">DOCK<\/div>/);
  assert.match(nav, /<div class="nav-group">FIREWALL<\/div>/);
  assert.match(nav, /data-page="fw-audit"/);
  assert.match(nav, /data-page="fw-gitguard"/);
  assert.match(nav, /data-page="fw-gc"/);
});

test("firewall pages render audit cards, git guard table, and fail-closed GC lock", () => {
  const { context, globals } = makeEnv("en");
  context.fwPayload = {
    kind: "firewall",
    data: {
      audit: {
        agents: [
          { agent: "Claude Code", high: 0, medium: 0, info: 0 },
          { agent: "Codex", high: 0, medium: 0, info: 0 },
          { agent: "Cursor", high: 0, medium: 0, info: 0 },
          { agent: "agy", high: 0, medium: 1, info: 0 },
        ],
        findings: [
          {
            agent: "agy",
            item: "Non-workspace access",
            value: "allowNonWorkspaceAccess=true",
            level: "medium",
            advice: "Set to false",
            action: { kind: "disable_agy_non_workspace_access", target_path: "settings.json" },
          },
        ],
        recent_guard_blocks_7d: 3,
      },
      repos: [
        { name: "repo-demo", path: "repo-demo", protected: true, note: "Protected by aegis-gitguard" },
      ],
      gc: {
        busy: { is_busy: true, sessions: [{ source: "process", label: "claude.exe" }] },
        candidates: [
          { label: "Claude debug / old.log", stage: "stage1_safe_cache", bytes: 1048576, age_minutes: 90 },
        ],
        stage1_bytes: 1048576,
        total_bytes: 1048576,
      },
      notice: null,
    },
  };
  vm.runInContext("window.receive(fwPayload);", context);

  vm.runInContext('current = "fw-audit"; render();', context);
  const auditHtml = globals.get("content").innerHTML;
  assert.match(auditHtml, /Claude Code/);
  assert.match(auditHtml, /1 MED/);
  assert.match(auditHtml, /data-harden-preview="0"/);

  vm.runInContext('current = "fw-gitguard"; render();', context);
  const gitHtml = globals.get("content").innerHTML;
  assert.match(gitHtml, /repo-demo/);
  assert.match(gitHtml, /1 \/ 1 ARMED/);

  vm.runInContext('current = "fw-gc"; render();', context);
  const gcHtml = globals.get("content").innerHTML;
  assert.match(gcHtml, /\[LOCK\] Active AI Sessions Protected/);
  assert.match(gcHtml, /id="fw-gc-apply" disabled/);
});
