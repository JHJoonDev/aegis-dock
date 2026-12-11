/* KeyboardEvent conversion uses physical key codes, so IME/layout does not rename A-Z keys. */
(function (root) {
  "use strict";
  function fromEvent(event) {
    if (event.repeat || event.isComposing) return { kind: "ignore" };
    if (
      event.key === "Escape" &&
      !event.ctrlKey &&
      !event.altKey &&
      !event.shiftKey &&
      !event.metaKey
    )
      return { kind: "cancel" };
    const modifiers = [];
    if (event.ctrlKey) modifiers.push("Ctrl");
    if (event.altKey) modifiers.push("Alt");
    if (event.shiftKey) modifiers.push("Shift");
    if (event.metaKey) modifiers.push("Win");
    if (["Control", "Alt", "Shift", "Meta", "OS"].includes(event.key))
      return { kind: "modifier", value: modifiers.join("+") };
    let key = null;
    const code = event.code || "";
    if (/^Key[A-Z]$/.test(code)) key = code.slice(3);
    else if (/^Digit[0-9]$/.test(code)) key = code.slice(5);
    else if (/^F([1-9]|1[0-9]|2[0-4])$/.test(code)) key = code;
    else if (/^Numpad[0-9]$/.test(code))
      key = `VK0x${(0x60 + Number(code.slice(6))).toString(16).toUpperCase()}`;
    else
      key =
        {
          Space: "Space",
          Enter: "Enter",
          NumpadEnter: "Enter",
          Escape: "Esc",
          Tab: "Tab",
          Backspace: "Backspace",
          Delete: "Delete",
          Insert: "Insert",
          Home: "Home",
          End: "End",
          PageUp: "PageUp",
          PageDown: "PageDown",
          ArrowLeft: "Left",
          ArrowRight: "Right",
          ArrowUp: "Up",
          ArrowDown: "Down",
          Pause: "Pause",
          CapsLock: "CapsLock",
          PrintScreen: "PrintScreen",
          Equal: "Plus",
          Minus: "Minus",
          Comma: "Comma",
          Period: "Period",
          Slash: "Slash",
          Backslash: "Backslash",
          Semicolon: "Semicolon",
          Quote: "Quote",
          Backquote: "Backtick",
          BracketLeft: "BracketLeft",
          BracketRight: "BracketRight",
          NumpadMultiply: "VK0x6A",
          NumpadAdd: "VK0x6B",
          NumpadSubtract: "VK0x6D",
          NumpadDecimal: "VK0x6E",
          NumpadDivide: "VK0x6F",
        }[code] || null;
    if (!key) return { kind: "unsupported" };
    return { kind: "shortcut", value: [...modifiers, key].join("+") };
  }
  const api = { fromEvent };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.JhjHotkeyRecorder = api;
})(typeof window === "object" ? window : globalThis);
