const { test } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "../ui/app.js"), "utf8");
const template = fs.readFileSync(path.join(__dirname, "../ui/index.html"), "utf8");

// Small DOM boundary for exercising actual render/bind/IPC handlers, without a
// browser dependency or any native application, files, dialogs or user data.
function fixture(language = "en") {
  const messages = [], globals = new Map();
  let contentNodes = [], navigationNodes = [];
  const dataKey = (name) => name.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
  function element(tag = "div", attributes = {}) {
    return {
      tag, type: attributes.type || "", dataset: {}, attributes,
      value: attributes.value || "", min: attributes.min || "", max: attributes.max || "",
      style: {}, checked: false, disabled: false, textContent: "", validationMessage: "",
      classList: { add() {}, remove() {}, toggle() {} },
      setAttribute(k, v) { this.attributes[k] = String(v); },
      removeAttribute(k) { delete this.attributes[k]; },
      setCustomValidity(v) { this.validationMessage = v; },
      reportValidity() { return !this.validationMessage; },
      showModal() {}, close() {},
    };
  }
  function parse(html) {
    return [...html.matchAll(/<(input|select|button|canvas|div|span|option|dialog)\b([^>]*)>/g)].map(([, tag, raw]) => {
      const attrs = {};
      for (const [, name, a, b] of raw.matchAll(/([\w-]+)(?:="([^"]*)"|='([^']*)')?/g))
        attrs[name] = a ?? b ?? "";
      const node = element(tag, attrs);
      for (const [key, value] of Object.entries(attrs))
        if (key.startsWith("data-")) node.dataset[dataKey(key.slice(5))] = value;
      return node;
    });
  }
  for (const id of ["navigation", "content", "page-title", "breadcrumb", "page-description", "page-symbol",
    "brand-subtitle", "offline-label", "page-footer", "eyebrow", "display-language", "system-language-option", "save-state"])
    globals.set(id, element());
  for (const [id, update] of [["content", (nodes) => { contentNodes = nodes; }],
    ["navigation", (nodes) => { navigationNodes = nodes; }]]) {
    Object.defineProperty(globals.get(id), "innerHTML", {
      set(html) { this.html = html; update(parse(html)); }, get() { return this.html || ""; },
    });
  }
  const all = () => [...globals.values(), ...contentNodes, ...navigationNodes];
  const document = {
    documentElement: {}, title: "", activeElement: null,
    addEventListener() {}, fonts: { add() {} },
    getElementById(id) { return globals.get(id) || all().find((n) => n.attributes.id === id) || null; },
    querySelectorAll(selector) {
      return all().filter((node) => selector.split(",").some((part) => {
        const attributes = [...part.matchAll(/\[([\w-]+)(?:="([^"]*)")?\]/g)];
        return attributes.length && attributes.every(([, key, value]) =>
          key in node.attributes && (value === undefined || node.attributes[key] === value));
      }));
    },
    querySelector(selector) { return this.querySelectorAll(selector)[0] || { scrollTop: 0 }; },
  };
  const context = vm.createContext({ document, Map, Promise, setTimeout, clearTimeout,
    requestAnimationFrame(callback) { callback(); },
    window: { addEventListener() {}, ipc: { postMessage(raw) { messages.push(JSON.parse(raw)); } },
      AegisSkinPreview: { render() { return Promise.resolve(); } } },
  });
  vm.runInContext(source, context);
  const model = {
    preferences: { language }, system_language: "en", startup: false, path: "config.toml",
    bundled_fonts: [], skins: [], import_preview: null,
    monitors: [{ index: 0, label: "Display 1" }],
    config: { ui_language: language, edge: "Bottom", monitor: 0, items: [
      { id: "9007199254740993", label: "Example", icon: null,
        kind: { Shortcut: { target: "example.exe", args: "", workdir: "" } }, open_running: null },
      { id: "2", label: "", kind: "Separator", icon: null },
    ], appearance: { icon_size: 64, zoom_size: 128, zoom_width: 4.5, zoom_duration_ms: 200,
      spacing: 0, zoom_steps: 0, opacity: 0.55, zoom_opaque: true, icon_quality: 2,
      hover_effect: 1, activation_effect: 2, centre_offset_percent: 0, centre_offset: 0,
      edge_offset: 39, skin: null, background_opacity: 0.8, show_labels: true,
      label: { font: "Tahoma", size: 17, color: 0xffffffff, outline_color: 0xff000000,
        shadow_color: 0xff000000, outline_opacity: 0.55, shadow_opacity: 0.25 } },
      behavior: { autohide_delay_ms: 250, popup_delay_ms: 350, autohide_steps: 250,
        layering: "Normal", hotkey_toggle: null } },
  };
  context.fixtureModel = model;
  vm.runInContext("model=fixtureModel", context);
  messages.length = 0;
  const run = (code) => vm.runInContext(code, context);
  const render = (page) => { context.fixturePage = page; run("current=fixturePage;render()"); };
  const number = (p) => document.querySelectorAll(`[data-number-path="${p}"]`)[0];
  const range = (p) => document.querySelectorAll(`[data-path="${p}"]`)[0];
  return { context, document, model, messages, run, render, number, range, globals };
}

test("every rendered range has an integer numeric input, including percentages", () => {
  const f = fixture();
  let total = 0;
  for (const page of ["icons", "position", "skins", "labels", "behavior"]) {
    f.render(page);
    const ranges = f.document.querySelectorAll("[data-path]").filter((n) => n.type === "range");
    total += ranges.length;
    for (const slider of ranges) {
      const input = f.number(slider.dataset.path);
      assert.ok(input, slider.dataset.path);
      for (const attr of ["min", "max", "step", "value"])
        assert.equal(input.attributes[attr], slider.attributes[attr], `${slider.dataset.path}/${attr}`);
      assert.equal(input.attributes.step, "1");
      assert.ok(Number.isInteger(Number(input.value)));
    }
  }
  assert.equal(total, 17);
  f.render("icons");
  assert.equal(f.number("appearance.opacity").value, "55");
  assert.equal(f.number("appearance.opacity").max, "100");
  assert.equal(f.model.config.appearance.zoom_width, 4.5, "rendering must preserve imported fractions");
});

test("typed integers and sliders synchronize and save percentages as fractions", () => {
  const f = fixture(); f.render("icons");
  const number = f.number("appearance.opacity"), range = f.range("appearance.opacity");
  number.value = "73"; number.oninput();
  assert.equal(f.model.config.appearance.opacity, 0.73);
  assert.equal(range.value, "73");
  assert.deepEqual(f.messages.at(-1), { kind: "set", path: "appearance.opacity", value: 0.73 });
  range.value = "42"; range.oninput();
  assert.equal(number.value, "42");
  assert.equal(f.model.config.appearance.opacity, 0.42);
  for (const value of ["0", "100"]) { number.value = value; number.oninput(); }
  assert.equal(f.model.config.appearance.opacity, 1);
  number.onchange();
  assert.equal(f.messages.length, 4, "change after input must not duplicate a save");
});

test("empty, fractional, unsafe and out-of-range drafts cannot save; blur restores", () => {
  const f = fixture(); f.render("icons");
  const input = f.number("appearance.opacity");
  for (const bad of ["", " ", "abc", "NaN", "Infinity", "0.3", "73.0", "1e2", "101", "-1", "9007199254740992"]) {
    input.value = bad; input.oninput();
    assert.equal(f.messages.length, 0, bad);
    assert.equal(f.model.config.appearance.opacity, 0.55);
    assert.equal(input.attributes["aria-invalid"], "true");
    input.onblur();
    assert.equal(input.value, "55");
    assert.equal(input.validationMessage, "");
  }
});

test("signed offsets, coupled zoom limits and non-range controls remain usable", () => {
  const f = fixture(); f.render("position");
  const offset = f.number("appearance.centre_offset");
  offset.value = "-123"; offset.oninput();
  assert.equal(f.model.config.appearance.centre_offset, -123);
  assert.equal(f.range("appearance.centre_offset").value, "-123");
  const edge = f.range("edge"); edge.value = "Top"; edge.onchange();
  assert.equal(edge.value, "Top", "slider sync must not replace select values with NaN");
  f.render("general");
  const lock = f.range("behavior.lock_items");
  lock.value = "on"; lock.checked = true; lock.onchange();
  assert.equal(lock.value, "on", "slider sync must preserve checkbox values");
  assert.equal(f.model.config.behavior.lock_items, true);
  f.render("labels");
  const color = f.range("appearance.label.color");
  color.value = "#123456"; color.oninput();
  assert.equal(color.value, "#123456", "slider sync must preserve color values");
  assert.equal(f.model.config.appearance.label.color, 0xff123456);
  f.model.config.appearance.zoom_size = 80; f.render("icons");
  const quality = f.range("appearance.icon_quality"); quality.value = "3"; quality.onchange();
  assert.equal(quality.value, "3");
  assert.equal(f.model.config.appearance.icon_quality, 3);
  const size = f.number("appearance.icon_size"); size.value = "96"; size.oninput();
  assert.equal(f.number("appearance.zoom_size").min, 96);
  assert.equal(f.number("appearance.zoom_size").value, "96");
  const zoom = f.number("appearance.zoom_size"); zoom.value = "95"; zoom.oninput();
  assert.equal(f.model.config.appearance.zoom_size, 96);
});

test("saved responses preserve a focused draft; Escape and blur restore safely", () => {
  const f = fixture(); f.render("icons");
  const input = f.number("appearance.opacity");
  f.document.activeElement = input;
  input.value = ""; input.oninput();
  const config = structuredClone(f.model.config); config.appearance.opacity = 0.6;
  f.context.payload = { kind: "saved", config }; f.run("window.receive(payload)");
  assert.equal(input.value, "", "background save must not overwrite an in-progress draft");
  assert.equal(f.range("appearance.opacity").value, "60");
  input.onblur();
  assert.equal(input.value, "60");
  input.value = "101"; input.oninput();
  let prevented = false;
  input.onkeydown({ key: "Enter", preventDefault() { prevented = true; } });
  assert.ok(prevented);
  assert.equal(input.attributes["aria-invalid"], "true");
  input.onkeydown({ key: "Escape", preventDefault() {} });
  assert.equal(input.value, "60");
  assert.equal(f.messages.length, 0);
});

test("language remains visible on every page, persists selection and translates chrome", () => {
  assert.match(template, /for="display-language"/);
  assert.match(template, /Language \/ 언어/);
  const f = fixture("auto");
  f.render("items");
  assert.equal(f.globals.get("display-language").value, "auto");
  assert.equal(f.document.documentElement.lang, "en");
  const language = f.globals.get("display-language");
  language.value = "ko"; language.onchange();
  assert.equal(f.model.preferences.language, "ko");
  assert.equal(f.model.config.ui_language, "ko");
  assert.deepEqual(f.messages.at(-1), { kind: "language", language: "ko" });
  assert.equal(f.document.title, "AegisDock · 설정");
  for (const page of ["general", "icons", "position", "skins", "labels", "behavior", "items", "import"]) {
    f.render(page);
    assert.equal(language.value, "ko");
  }
  f.render("general");
  const general = f.document.getElementById("language"); general.value = "en"; general.onchange();
  assert.equal(language.value, "en");
  assert.equal(f.document.title, "AegisDock · Settings");
  assert.equal(f.globals.get("navigation").attributes["aria-label"], "Settings pages");
  assert.match(f.globals.get("save-state").innerHTML, /Saving/);
  f.model.monitors[0].label = "Display 1 · 1920 × 1080 · 주 화면 / Primary";
  f.render("position");
  assert.match(f.globals.get("content").innerHTML, /1920 × 1080 · Primary/);
  assert.doesNotMatch(f.globals.get("content").innerHTML, /주 화면/);
  f.render("import");
  assert.match(f.globals.get("content").innerHTML, /aria-label="INI file path"/);
  assert.doesNotMatch(f.globals.get("content").innerHTML, /INI \?\?/);
});

test("mock icon preview is removed while real skin and label previews remain", () => {
  const f = fixture(); f.render("icons");
  assert.doesNotMatch(f.globals.get("content").innerHTML, /dock-preview|preview-icon|ICON STYLE PREVIEW/);
  f.render("skins"); assert.match(f.globals.get("content").innerHTML, /data-skin-preview/);
  f.render("labels"); assert.match(f.globals.get("content").innerHTML, /label-preview-text/);
});

test("icon browse is a localized right-side folder button and preserves string item ID", () => {
  for (const language of ["ko", "en"]) {
    const f = fixture(language); f.render("items");
    const html = f.globals.get("content").innerHTML;
    assert.match(html, /data-field="icon"[^>]*>[\s\S]*?data-browse-icon=/);
    assert.doesNotMatch(html, /type="file"/);
    const [button] = f.document.querySelectorAll("[data-browse-icon]");
    assert.equal(button.attributes.title, language === "ko" ? "아이콘 파일 선택" : "Choose icon file");
    assert.match(button.attributes["aria-label"], /Example/);
    button.onclick();
    assert.deepEqual(f.messages.at(-1), { kind: "browse_icon", id: "9007199254740993" });
    assert.equal(f.document.querySelectorAll("[data-browse-icon]").length, 1, "separators need no icon field");
    const config = structuredClone(f.model.config); config.items[0].icon = "picked.ico";
    f.context.payload = { kind: "saved", config }; f.run("window.receive(payload)");
    assert.equal(f.document.querySelectorAll('[data-item][data-field="icon"]')[0].value, "picked.ico");
  }
});

test("reserve-space checkbox localizes, saves a boolean and keeps preference under auto-hide", () => {
  for (const language of ["en", "ko"]) {
    const f = fixture(language);
    f.model.config.behavior.reserve_space = true;
    f.render("behavior");
    const html = f.globals.get("content").innerHTML;
    assert.match(html, language === "en"
      ? /Reserve dock space for maximized windows/
      : /최대화 창을 위한 독 공간 확보/);
    assert.match(html, language === "en"
      ? /Applies only when auto-hide is off/
      : /자동 숨김을 끈 경우에만 적용/);
    const input = f.range("behavior.reserve_space");
    input.checked = false; input.onchange();
    assert.deepEqual(f.messages.at(-1), { kind: "set", path: "behavior.reserve_space", value: false });
    f.model.config.behavior.autohide = true;
    f.render("behavior");
    const next = f.range("behavior.reserve_space");
    next.checked = true; next.onchange();
    assert.equal(f.model.config.behavior.autohide, true);
    assert.equal(f.model.config.behavior.reserve_space, true);
  }
});

test("Recycle Bin paths edit and browse independently for native and imported targets", () => {
  for (const language of ["ko", "en"]) {
    for (const target of ["shell:RecycleBinFolder", "[RecycleBin]", "::{645FF040-5081-101B-9F08-00AA002F954E}"]) {
      const f = fixture(language);
      f.model.config.items[0].kind.Shortcut.target = target;
      f.render("items");
      const html = f.globals.get("content").innerHTML;
      assert.match(html, language === "ko" ? /비어 있을 때 아이콘/ : /Empty bin icon/);
      assert.match(html, language === "ko" ? /파일이 있을 때 아이콘/ : /Full bin icon/);
      const [empty, full] = f.document.querySelectorAll("[data-browse-icon]");
      empty.onclick();
      assert.deepEqual(f.messages.at(-1), { kind: "browse_icon", id: "9007199254740993" });
      full.onclick();
      assert.deepEqual(f.messages.at(-1), { kind: "browse_icon", id: "9007199254740993", field: "icon_full" });
      const input = f.document.querySelectorAll('[data-item][data-field="icon_full"]')[0];
      input.value = "full.png"; input.onchange();
      assert.equal(f.model.config.items[0].icon, null);
      assert.equal(f.model.config.items[0].icon_full, "full.png");
      assert.deepEqual(f.messages.at(-1), { kind: "edit_item", id: "9007199254740993", field: "icon_full", value: "full.png" });
      const config = structuredClone(f.model.config); config.items[0].icon_full = "selected.png";
      f.context.payload = { kind: "saved", config }; f.run("window.receive(payload)");
      assert.equal(input.value, "selected.png");
    }
  }
});

test("common icon folder can be typed, browsed, cleared and refreshed after saving", () => {
  for (const language of ["ko", "en"]) {
    const f = fixture(language); f.render("items");
    assert.match(f.globals.get("content").innerHTML, language === "ko" ? /아이콘 선택 폴더/ : /Icon selection folder/);
    const input = f.document.getElementById("icon-directory");
    input.value = "icons"; input.onchange();
    assert.deepEqual(f.messages.at(-1), { kind: "set", path: "icon_directory", value: "icons" });
    f.document.getElementById("browse-icon-directory").onclick();
    assert.deepEqual(f.messages.at(-1), { kind: "browse_icon_directory" });
    const config = structuredClone(f.model.config); config.icon_directory = "new-icons";
    f.context.payload = { kind: "saved", config }; f.run("window.receive(payload)");
    assert.equal(input.value, "new-icons");
    input.value = " "; input.onchange();
    assert.deepEqual(f.messages.at(-1), { kind: "set", path: "icon_directory", value: null });
  }
});
