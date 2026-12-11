const { test } = require("node:test");
const assert = require("node:assert/strict");
const { fromEvent } = require("../ui/hotkey-recorder.js");
const event = (key, code, extras = {}) => ({
  key,
  code,
  ctrlKey: false,
  altKey: false,
  shiftKey: false,
  metaKey: false,
  ...extras,
});

test("captures modifier combinations from physical keys across keyboard layouts", () => {
  assert.deepEqual(
    fromEvent(event("r", "KeyR", { ctrlKey: true, altKey: true })),
    { kind: "shortcut", value: "Ctrl+Alt+R" },
  );
  assert.deepEqual(
    fromEvent(event("ㄱ", "KeyR", { ctrlKey: true, altKey: true })),
    { kind: "shortcut", value: "Ctrl+Alt+R" },
  );
  assert.deepEqual(fromEvent(event("F11", "F11", { shiftKey: true })), {
    kind: "shortcut",
    value: "Shift+F11",
  });
  assert.deepEqual(
    fromEvent(event("+", "Equal", { ctrlKey: true, shiftKey: true })),
    { kind: "shortcut", value: "Ctrl+Shift+Plus" },
  );
});
test("cancel, modifiers, repeats and IME composition cannot accidentally assign a hotkey", () => {
  assert.equal(fromEvent(event("Escape", "Escape")).kind, "cancel");
  assert.equal(
    fromEvent(event("Control", "ControlLeft", { ctrlKey: true })).kind,
    "modifier",
  );
  assert.equal(fromEvent(event("r", "KeyR", { repeat: true })).kind, "ignore");
  assert.equal(
    fromEvent(event("Process", "KeyR", { isComposing: true })).kind,
    "ignore",
  );
  assert.equal(fromEvent(event("Unidentified", "")).kind, "unsupported");
});
test("numpad and navigation keys keep distinct Windows-compatible identities", () => {
  assert.deepEqual(fromEvent(event("1", "Numpad1", { altKey: true })), {
    kind: "shortcut",
    value: "Alt+VK0x61",
  });
  assert.deepEqual(
    fromEvent(event("ArrowLeft", "ArrowLeft", { ctrlKey: true })),
    { kind: "shortcut", value: "Ctrl+Left" },
  );
});
