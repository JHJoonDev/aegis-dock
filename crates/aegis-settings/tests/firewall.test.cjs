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

test("fw-audit renders 10 coding agents including Devin/OpenCode and filters by Risks/Installed", () => {
  const { context, globals } = makeEnv("en");
  context.fwPayload = {
    kind: "firewall",
    data: {
      audit: {
        agents: [
          { agent: "Claude Code", detected: true, high: 0, medium: 0, info: 0 },
          { agent: "Codex", detected: true, high: 0, medium: 0, info: 0 },
          { agent: "Cursor", detected: true, high: 0, medium: 0, info: 0 },
          { agent: "agy", detected: true, high: 0, medium: 0, info: 0 },
          { agent: "OpenCode", detected: true, high: 1, medium: 0, info: 0 },
          { agent: "Devin", detected: false, high: 0, medium: 0, info: 0 },
          { agent: "Windsurf", detected: false, high: 0, medium: 0, info: 0 },
          { agent: "Cline", detected: false, high: 0, medium: 0, info: 0 },
          { agent: "Roo Code", detected: false, high: 0, medium: 0, info: 0 },
          { agent: "Aider / Continue", detected: false, high: 0, medium: 0, info: 0 },
        ],
        findings: [
          {
            agent: "OpenCode",
            item: "permission.bash",
            value: "allow",
            level: "high",
            advice: "Require prompt",
          },
        ],
        recent_guard_blocks_7d: 0,
      },
      repos: [],
      gc: null,
      mcp: null,
      ledger: null,
      notice: null,
    },
  };
  vm.runInContext('window.receive(fwPayload); current = "fw-audit"; render();', context);
  const allHtml = globals.get("content").innerHTML;
  for (const name of ["OpenCode", "Devin", "Windsurf", "Cline", "Roo Code", "Aider / Continue"]) {
    assert.ok(allHtml.includes(name), `expected ${name} in fw-audit`);
  }
  assert.match(allHtml, /Not installed/);
  assert.match(allHtml, /data-audit-filter="risks"/);
  assert.match(allHtml, /data-audit-filter="installed"/);

  vm.runInContext('firewallState.auditFilter = "risks"; render();', context);
  const riskHtml = globals.get("content").innerHTML;
  assert.match(riskHtml, /OpenCode/);
  assert.doesNotMatch(riskHtml, /Devin/);

  vm.runInContext('firewallState.auditFilter = "installed"; render();', context);
  const instHtml = globals.get("content").innerHTML;
  assert.match(instHtml, /Claude Code/);
  assert.doesNotMatch(instHtml, /Devin/);
});

test("fw-mcp renders supply-chain findings, redacted highlight, and escapes XSS payloads", () => {
  const { context, globals } = makeEnv("en");
  context.fwPayload = {
    kind: "firewall",
    data: {
      audit: null,
      mcp: {
        scanned_mcp_files: 2,
        scanned_skill_files: 3,
        high_count: 1,
        medium_count: 1,
        info_count: 0,
        findings: [
          {
            rule_id: "PLAINTEXT_SECRET_IN_MCP",
            severity: "high",
            source_kind: "mcp",
            agent: "Cursor",
            where_path: "~/.cursor/mcp.json",
            target: "<script>alert(1)</script>",
            detail: "Plaintext secret in env.API_KEY=[REDACTED]; use ${VAR}.",
          },
          {
            rule_id: "UNPINNED_REMOTE_EXEC",
            severity: "medium",
            source_kind: "mcp",
            agent: "OpenCode",
            where_path: "~/.config/opencode/opencode.json",
            target: "fetch-mcp",
            detail: "Unpinned npx package execution.",
          },
        ],
      },
      repos: [],
      gc: null,
      ledger: null,
      notice: null,
    },
  };
  vm.runInContext('window.receive(fwPayload); current = "fw-mcp"; render();', context);
  const html = globals.get("content").innerHTML;
  assert.match(html, /PLAINTEXT_SECRET_IN_MCP/);
  assert.match(html, /UNPINNED_REMOTE_EXEC/);
  assert.match(html, /class="fw-redacted">\[REDACTED\]<\/span>/);
  assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
});

test("fw-gitguard renders billing media API and model weight shield preset toggles", () => {
  const { context, globals } = makeEnv("en");
  vm.runInContext(
    'model.config.firewall.block_billing_media_api = true; model.config.firewall.block_model_weights = false; current = "fw-gitguard"; render();',
    context,
  );
  const html = globals.get("content").innerHTML;
  assert.match(
    html,
    /data-path="firewall\.block_billing_media_api"[^>]*checked/,
  );
  assert.match(
    html,
    /data-path="firewall\.block_model_weights"(?![^>]*checked)/,
  );
});

test("fw-ledger renders inline 30d SVG heatmap, Exact/Est badges, Thrash Alerts, and escapes XSS", () => {
  const { context, globals } = makeEnv("en");
  context.fwPayload = {
    kind: "firewall",
    data: {
      audit: null,
      mcp: null,
      repos: [],
      gc: null,
      ledger: {
        days: 30,
        total_sessions: 6,
        total_turns: 95,
        exact_tokens: 50000,
        estimated_tokens: 12000,
        total_tokens: 62000,
        has_estimated: true,
        active_minutes: 140,
        thrash_count: 1,
        by_agent: [
          {
            agent: "Claude Code",
            sessions: 4,
            turns: 60,
            exact_tokens: 50000,
            estimated_tokens: 0,
            total_tokens: 50000,
            estimated: false,
            active_minutes: 90,
            thrash_count: 0,
          },
          {
            agent: "Devin",
            sessions: 2,
            turns: 35,
            exact_tokens: 0,
            estimated_tokens: 12000,
            total_tokens: 12000,
            estimated: true,
            active_minutes: 50,
            thrash_count: 1,
          },
        ],
        by_repo: [
          {
            repo: "aegis-dock",
            sessions: 6,
            turns: 95,
            total_tokens: 62000,
            thrash_count: 1,
          },
        ],
        thrash_alerts: [
          {
            kind: "repeated_tool_failure",
            agent: "Devin",
            session_id: "sess-1",
            target: "<img src=x onerror=alert(1)>",
            count: 4,
            window_secs: 0,
            summary: "Tool '<script>x</script>' failed 4 consecutive times.",
          },
        ],
        heatmap: [
          { date: "2026-12-11", sessions: 2, turns: 40, tokens: 20000, thrash_count: 0, level: 2 },
          { date: "2026-12-12", sessions: 4, turns: 55, tokens: 42000, thrash_count: 1, level: 4 },
        ],
      },
      notice: null,
    },
  };
  vm.runInContext('window.receive(fwPayload); current = "fw-ledger"; render();', context);
  const html = globals.get("content").innerHTML;
  assert.match(html, /<svg class="fw-heatmap-svg"/);
  assert.match(html, /<rect /);
  assert.match(html, /Exact/);
  assert.match(html, /Est\./);
  assert.match(html, /repeated_tool_failure/);
  assert.match(html, /aegis-dock/);
  assert.doesNotMatch(html, /<img src=x onerror=alert\(1\)>/);
  assert.doesNotMatch(html, /<script>x<\/script>/);
  assert.match(html, /&lt;script&gt;x&lt;\/script&gt;/);
});

test("fw-rewind renders Rewind snapshots, Quick Save button, MCP Proxy wrapper snippet, and escapes XSS", () => {
  const { context, globals } = makeEnv("en");
  context.fwPayload = {
    kind: "firewall",
    data: {
      audit: null,
      mcp: null,
      repos: [],
      gc: null,
      ledger: null,
      rewind: {
        workspace: "demo-<script>alert(9)</script>",
        snapshots: [
          {
            id: "snap-1000-0001",
            label: "before-<b>refactor</b>",
            file_count: 14,
            total_bytes: 4096,
            pre_restore: false,
          },
          {
            id: "prerestore-2000-0002",
            label: "pre-restore before snap-1000-0001",
            file_count: 14,
            total_bytes: 4096,
            pre_restore: true,
          },
        ],
        proxy_snippet: '{"mcpServers":{"aegis-guarded-server":{"command":"aegis-dock.exe","args":["mcp-proxy","--target","npx"]}}}',
      },
      notice: null,
    },
  };
  vm.runInContext('window.receive(fwPayload); current = "fw-rewind"; render();', context);
  const nav = globals.get("navigation").innerHTML;
  assert.match(nav, /data-page="fw-rewind"/);
  const html = globals.get("content").innerHTML;
  assert.match(html, /id="fw-rewind-save"/);
  assert.match(html, /id="fw-proxy-snippet"/);
  assert.match(html, /id="fw-proxy-copy"/);
  assert.match(html, /mcp-proxy/);
  assert.match(html, /snap-1000-0001/);
  assert.match(html, /pre-restore/);
  assert.doesNotMatch(html, /<script>alert\(9\)<\/script>/);
  assert.match(html, /&lt;script&gt;alert\(9\)&lt;\/script&gt;/);
  assert.doesNotMatch(html, /<b>refactor<\/b>/);
  assert.match(html, /&lt;b&gt;refactor&lt;\/b&gt;/);
});

test("fw-timemachine renders snapshots, Safe Rollback action, pre-restore-safety badge, and escapes XSS", () => {
  const { context, globals } = makeEnv("en");
  context.fwPayload = {
    kind: "firewall",
    data: {
      audit: null,
      mcp: null,
      repos: [],
      gc: null,
      ledger: null,
      rewind: null,
      timemachine: {
        workspace: "ws-<script>xss()</script>",
        snapshots: [
          {
            id: "tm-1700000000-0001",
            label: "before-<img src=x onerror=alert(1)>",
            file_count: 18,
            total_bytes: 8192,
            pre_restore: false,
          },
          {
            id: "pre-1700000100-0002",
            label: "pre-restore-safety",
            file_count: 18,
            total_bytes: 8192,
            pre_restore: true,
          },
        ],
      },
      portwatch: null,
      notice: null,
    },
  };
  vm.runInContext('window.receive(fwPayload); current = "fw-timemachine"; render();', context);
  const nav = globals.get("navigation").innerHTML;
  assert.match(nav, /data-page="fw-timemachine"/);
  const html = globals.get("content").innerHTML;
  assert.match(html, /id="fw-tm-snapshot"/);
  assert.match(html, /data-tm-restore="tm-1700000000-0001"/);
  assert.match(html, /pre-restore-safety/);
  assert.doesNotMatch(html, /<script>xss\(\)<\/script>/);
  assert.match(html, /&lt;script&gt;xss\(\)&lt;\/script&gt;/);
  assert.doesNotMatch(html, /<img src=x onerror=alert\(1\)>/);
});

test("fw-portwatch renders HIGH/SAFE badges, Protected lock, Terminate action, and escapes XSS", () => {
  const { context, globals } = makeEnv("en");
  context.fwPayload = {
    kind: "firewall",
    data: {
      audit: null,
      mcp: null,
      repos: [],
      gc: null,
      ledger: null,
      rewind: null,
      timemachine: null,
      portwatch: {
        total_count: 2,
        high_count: 1,
        medium_count: 0,
        safe_count: 1,
        ports: [
          {
            protocol: "TCP",
            local_addr: "0.0.0.0",
            port: 3000,
            pid: 4242,
            process_name: "node-<script>pwn()</script>.exe",
            memory_kb: 48120,
            risk: "high",
            protected: false,
            reason: "Wildcard 0.0.0.0 exposure on dev server",
          },
          {
            protocol: "TCP",
            local_addr: "127.0.0.1",
            port: 5173,
            pid: 4,
            process_name: "svchost.exe",
            memory_kb: 12000,
            risk: "safe",
            protected: true,
            reason: "Loopback-isolated local listener",
          },
        ],
      },
      notice: null,
    },
  };
  vm.runInContext('window.receive(fwPayload); current = "fw-portwatch"; render();', context);
  const nav = globals.get("navigation").innerHTML;
  assert.match(nav, /data-page="fw-portwatch"/);
  const html = globals.get("content").innerHTML;
  assert.match(html, /class="fw-badge high">HIGH<\/span>/);
  assert.match(html, /class="fw-badge ok">SAFE<\/span>/);
  assert.match(html, /PROTECTED/);
  assert.match(html, /data-portwatch-kill="4242"/);
  assert.match(html, /title="ERR_PROTECTED_PROCESS"/);
  assert.doesNotMatch(html, /<script>pwn\(\)<\/script>/);
  assert.match(html, /&lt;script&gt;pwn\(\)&lt;\/script&gt;/);
});
