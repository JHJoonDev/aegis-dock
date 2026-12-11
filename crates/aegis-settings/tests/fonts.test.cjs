const { test } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "../ui/app.js"), "utf8");
const bundled = Array.from({ length: 16 }, (_, index) => ({
  family: `AegisFamily${index}`,
  display_ko: `Bundled KO ${index}`,
  display_en: `Bundled EN ${index}`,
  license: "OFL-1.1",
  license_text: "License",
}));
function render(font, language = "ko") {
  const context = vm.createContext({
    document: { addEventListener() {} },
    window: { addEventListener() {}, ipc: { postMessage() {} } },
    Map,
    Promise,
    setTimeout,
    clearTimeout,
  });
  vm.runInContext(source, context);
  context.fixture = {
    preferences: { language },
    config: { appearance: { label: { font, size: 12 } } },
    bundled_fonts: bundled,
  };
  const html = vm.runInContext("model=fixture;renderLabels()", context);
  return {
    select: html.match(/<select id="font-input"[\s\S]*?<\/select>/)[0],
    selected: vm.runInContext("pickerFont()", context),
    stored: context.fixture.config.appearance.label.font,
  };
}
test("font picker contains exactly Tahoma and the 16 bundled families", () => {
  for (const language of ["ko", "en"]) {
    const { select } = render("Tahoma", language);
    assert.equal((select.match(/<option /g) || []).length, 17);
    assert.equal((select.match(/value="Tahoma"/g) || []).length, 1);
    for (const font of bundled)
      assert.ok(select.includes(`value="${font.family}"`));
    assert.doesNotMatch(select, /System fonts|시스템 글꼴/);
    assert.match(select, /value="Tahoma"[^>]* selected/);
  }
});
test("unsupported configured fonts display Tahoma without rewriting config", () => {
  for (const font of ["Arial", "Segoe UI", "Unknown Family", ""]) {
    const result = render(font);
    assert.equal(result.selected, "Tahoma");
    assert.equal(result.stored, font);
    assert.match(result.select, /value="Tahoma"[^>]* selected/);
    assert.equal((result.select.match(/ selected/g) || []).length, 1);
  }
});
test("each bundled font remains selectable with exactly one selected option", () => {
  for (const font of bundled) {
    const result = render(font.family);
    assert.equal(result.selected, font.family);
    assert.match(result.select, new RegExp(`value="${font.family}"[^>]* selected`));
    assert.equal((result.select.match(/ selected/g) || []).length, 1);
  }
});
