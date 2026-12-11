//! Windows-compatible hotkey parsing without depending on Windows APIs.

use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Alt modifier flag, matching RegisterHotKey.
pub const ALT: u32 = 0x0001;
/// Control modifier flag, matching RegisterHotKey.
pub const CTRL: u32 = 0x0002;
/// Shift modifier flag, matching RegisterHotKey.
pub const SHIFT: u32 = 0x0004;
/// Windows-key modifier flag, matching RegisterHotKey.
pub const WIN: u32 = 0x0008;

/// Parsed hotkey; its default is unassigned (vk = 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Hotkey {
    /// Bitwise combination of ALT, CTRL, SHIFT, and WIN.
    pub mods: u32,
    /// Windows virtual-key code, from 1 through 255; zero is unassigned.
    pub vk: u32,
}

/// A malformed or unsupported hotkey string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeyError(#[doc = "Human-readable parse failure."] pub String);

impl fmt::Display for HotkeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for HotkeyError {}

impl Hotkey {
    /// Parse a string such as `Ctrl+Alt+R`; spaces and case do not matter.
    pub fn parse(text: &str) -> Result<Self, HotkeyError> {
        text.parse()
    }

    /// Check supported modifier bits and a non-modifier virtual-key code.
    pub fn is_valid(&self) -> bool {
        self.mods & !(ALT | CTRL | SHIFT | WIN) == 0
            && (1..=255).contains(&self.vk)
            && !matches!(self.vk, 0x10..=0x12 | 0x5B | 0x5C | 0xA0..=0xA5)
    }
}

impl FromStr for Hotkey {
    type Err = HotkeyError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut mods = 0;
        let mut vk = None;
        for token in text.split('+') {
            let token = token.trim().to_ascii_lowercase();
            let modifier = match token.as_str() {
                "ctrl" | "control" | "ctl" => Some(CTRL),
                "alt" => Some(ALT),
                "shift" => Some(SHIFT),
                "win" | "windows" | "super" => Some(WIN),
                _ => None,
            };
            if let Some(modifier) = modifier {
                if mods & modifier != 0 {
                    return Err(HotkeyError("duplicate modifier".into()));
                }
                mods |= modifier;
            } else {
                if vk.is_some() {
                    return Err(HotkeyError("a hotkey must contain exactly one key".into()));
                }
                vk = Some(
                    parse_key(&token)
                        .ok_or_else(|| HotkeyError(format!("unsupported hotkey key: {token}")))?,
                );
            }
        }
        let hotkey = Self {
            mods,
            vk: vk.ok_or_else(|| HotkeyError("a hotkey needs a key".into()))?,
        };
        if !hotkey.is_valid() {
            return Err(HotkeyError("invalid virtual key or modifier flags".into()));
        }
        Ok(hotkey)
    }
}

fn parse_key(key: &str) -> Option<u32> {
    if key.len() == 1 {
        let byte = key.as_bytes()[0];
        if byte.is_ascii_alphanumeric() {
            return Some(u32::from(byte.to_ascii_uppercase()));
        }
    }
    if let Some(number) = key
        .strip_prefix('f')
        .and_then(|key| key.parse::<u32>().ok())
    {
        if (1..=24).contains(&number) {
            return Some(0x6F + number);
        }
    }
    if let Some(code) = key
        .strip_prefix("vk0x")
        .and_then(|key| u32::from_str_radix(key, 16).ok())
    {
        return Some(code);
    }
    Some(match key {
        "backspace" | "back" => 0x08,
        "tab" => 0x09,
        "enter" | "return" => 0x0D,
        "pause" => 0x13,
        "capslock" => 0x14,
        "esc" | "escape" => 0x1B,
        "space" | "spacebar" => 0x20,
        "pageup" | "pgup" => 0x21,
        "pagedown" | "pgdn" => 0x22,
        "end" => 0x23,
        "home" => 0x24,
        "left" | "arrowleft" => 0x25,
        "up" | "arrowup" => 0x26,
        "right" | "arrowright" => 0x27,
        "down" | "arrowdown" => 0x28,
        "printscreen" => 0x2C,
        "insert" | "ins" => 0x2D,
        "delete" | "del" => 0x2E,
        "plus" | "oemplus" | "=" => 0xBB,
        "minus" | "-" => 0xBD,
        "comma" | "," => 0xBC,
        "period" | "." => 0xBE,
        "slash" | "/" => 0xBF,
        "semicolon" | ";" => 0xBA,
        "backslash" | "\\" => 0xDC,
        "bracketleft" | "[" => 0xDB,
        "bracketright" | "]" => 0xDD,
        "quote" | "'" => 0xDE,
        "backtick" | "`" => 0xC0,
        _ => return None,
    })
}

fn key_name(vk: u32) -> String {
    if (0x41..=0x5A).contains(&vk) || (0x30..=0x39).contains(&vk) {
        return char::from_u32(vk).unwrap().to_string();
    }
    if (0x70..=0x87).contains(&vk) {
        return format!("F{}", vk - 0x6F);
    }
    match vk {
        0x08 => "Backspace",
        0x09 => "Tab",
        0x0D => "Enter",
        0x13 => "Pause",
        0x14 => "CapsLock",
        0x1B => "Esc",
        0x20 => "Space",
        0x21 => "PageUp",
        0x22 => "PageDown",
        0x23 => "End",
        0x24 => "Home",
        0x25 => "Left",
        0x26 => "Up",
        0x27 => "Right",
        0x28 => "Down",
        0x2C => "PrintScreen",
        0x2D => "Insert",
        0x2E => "Delete",
        0xBB => "Plus",
        0xBD => "Minus",
        0xBC => "Comma",
        0xBE => "Period",
        0xBF => "Slash",
        0xBA => "Semicolon",
        0xDC => "Backslash",
        0xDB => "BracketLeft",
        0xDD => "BracketRight",
        0xDE => "Quote",
        0xC0 => "Backtick",
        _ => return format!("VK0x{vk:02X}"),
    }
    .into()
}

impl fmt::Display for Hotkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (flag, name) in [(CTRL, "Ctrl"), (ALT, "Alt"), (SHIFT, "Shift"), (WIN, "Win")] {
            if self.mods & flag != 0 {
                write!(f, "{name}+")?;
            }
        }
        f.write_str(&key_name(self.vk))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_aliases_and_formats_canonical_names() {
        let hotkey = Hotkey::parse(" control + ALT + r ").unwrap();
        assert_eq!(
            hotkey,
            Hotkey {
                mods: CTRL | ALT,
                vk: 0x52
            }
        );
        assert_eq!(hotkey.to_string(), "Ctrl+Alt+R");
        for text in [
            "F24",
            "Shift+Win+Space",
            "Ctrl+Plus",
            "Alt+PageDown",
            "Ctrl+9",
            "Ctrl+VK0xA6",
        ] {
            let key = Hotkey::parse(text).unwrap();
            assert_eq!(Hotkey::parse(&key.to_string()).unwrap(), key);
        }
    }
    #[test]
    fn rejects_missing_duplicate_or_unknown_keys() {
        for text in [
            "",
            "Ctrl",
            "Ctrl+",
            "Ctrl+Ctrl+R",
            "Alt+A+B",
            "Ctrl+F25",
            "Ctrl+unknown",
            "Ctrl+VK0x100",
            "Ctrl+VK0x10",
        ] {
            assert!(Hotkey::parse(text).is_err(), "accepted {text}");
        }
        assert!(!Hotkey::default().is_valid());
    }
}
