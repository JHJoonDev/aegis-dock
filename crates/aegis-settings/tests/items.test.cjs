const { test } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "../ui/app.js"), "utf8");
function render(item, language = "ko") {
  const context = vm.createContext({
    document: { addEventListener() {} },
    window: { addEventListener() {}, ipc: { postMessage() {} } },
    Map,
    Promise,
    setTimeout,
    clearTimeout,
  });
  vm.runInContext(source, context);
  context.fixture = { preferences: { language }, config: { items: [item] } };
  return vm.runInContext("model=fixture;renderItems()", context);
}
test("separators have a localized fixed name and glyph with no editable fields", () => {
  for (const label of ["", "legacy name"]) {
    const html = render({
      id: "1",
      label,
      kind: "Separator",
      icon: "unused.ico",
      open_running: true,
    });
    const card = html.match(/<article class="item-card separator-item"[\s\S]*?<\/article>/)[0];
    assert.match(card, /item-title">구분선/);
    assert.match(card, /item-kind-glyph[^>]*>│/);
    assert.doesNotMatch(
      card,
      /item-fields|<input|<select|data-field|이름 없는 항목/,
    );
    assert.match(card, /data-move="1"/);
    assert.match(card, /data-remove="1"/);
  }
  assert.match(
    render({ id: "1", label: "", kind: "Separator" }, "en"),
    /item-title">Separator/,
  );
});
test("shortcuts keep their normal editable fields and per-item override", () => {
  const html = render({
    id: "2",
    label: "Sample",
    kind: { Shortcut: { target: "sample.exe", args: "", workdir: "" } },
    icon: null,
    open_running: null,
  });
  for (const field of [
    "label",
    "target",
    "args",
    "workdir",
    "icon",
    "open_running",
  ])
    assert.ok(html.includes(`data-field="${field}"`), field);
  assert.match(html, /item-title">Sample/);
});
