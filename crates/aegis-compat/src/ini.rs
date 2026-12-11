use crate::CompatError;
use std::{collections::BTreeMap, fs, path::Path};

pub(crate) type Values = BTreeMap<String, String>;
#[derive(Default)]
pub(crate) struct Ini(pub BTreeMap<String, Values>);

impl Ini {
    pub fn read(path: &Path) -> Result<Self, CompatError> {
        Ok(Self::parse(&decode(&fs::read(path)?)?))
    }
    pub fn parse(text: &str) -> Self {
        let mut result = Self::default();
        let mut section = String::new();
        for line in text.lines() {
            let line = line.trim().trim_start_matches('\u{feff}');
            if line.is_empty() || line.starts_with([';', '#']) {
                continue;
            }
            if let Some(end) = line
                .strip_prefix('[')
                .and_then(|s| s.find(']').map(|i| i + 1))
            {
                section = line[1..end].trim().to_ascii_lowercase();
            } else if let Some((key, value)) = line.split_once('=') {
                let value = value.trim();
                // Preserve literal backslashes and inline ;/# in Windows paths/arguments.
                let value = value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(value);
                result
                    .0
                    .entry(section.clone())
                    .or_default()
                    .insert(key.trim().to_ascii_lowercase(), value.to_owned());
            }
        }
        result
    }
    pub fn section(&self, name: &str) -> Values {
        self.0
            .get(&name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    }
}

fn decode(bytes: &[u8]) -> Result<String, CompatError> {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        if !(bytes.len() - 2).is_multiple_of(2) {
            return Err(CompatError::Parse("odd UTF-16 byte count".into()));
        }
        let little = bytes[0] == 0xff;
        let units: Vec<_> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| {
                if little {
                    u16::from_le_bytes([b[0], b[1]])
                } else {
                    u16::from_be_bytes([b[0], b[1]])
                }
            })
            .collect();
        return String::from_utf16(&units).map_err(|e| CompatError::Parse(e.to_string()));
    }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Ok(text.to_owned());
    }
    decode_ansi(bytes)
}

#[cfg(windows)]
fn decode_ansi(bytes: &[u8]) -> Result<String, CompatError> {
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
    let len = i32::try_from(bytes.len()).map_err(|_| CompatError::Parse("INI too large".into()))?;
    // SAFETY: explicit source lengths; first call only determines destination size.
    let needed =
        unsafe { MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0) };
    if needed == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut out = vec![0u16; needed as usize];
    // SAFETY: out contains needed writable UTF-16 units, matching the size query.
    let written =
        unsafe { MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len, out.as_mut_ptr(), needed) };
    if written == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    String::from_utf16(&out[..written as usize]).map_err(|e| CompatError::Parse(e.to_string()))
}

#[cfg(not(windows))]
fn decode_ansi(_: &[u8]) -> Result<String, CompatError> {
    Err(CompatError::Parse(
        "legacy ANSI INI requires Windows active code page; use UTF-8/UTF-16".into(),
    ))
}

pub(crate) fn number(values: &Values, key: &str) -> Option<f64> {
    values
        .get(&key.to_ascii_lowercase())?
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite())
}
pub(crate) fn boolean(values: &Values, key: &str) -> Option<bool> {
    match values
        .get(&key.to_ascii_lowercase())?
        .to_ascii_lowercase()
        .as_str()
    {
        "true" | "yes" => Some(true),
        "false" | "no" => Some(false),
        v => v.parse::<i64>().ok().map(|v| v != 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolerant_syntax_preserves_literal_path_and_argument_content() {
        let ini = Ini::parse("# comment\n[Mixed] ; comment\nNAME=\"C:\\folder name\\a.exe\"\nargs=x=y;z#v\nbroken\nname=last\n");
        let section = ini.section("MIXED");
        assert_eq!(section["name"], "last");
        assert_eq!(section["args"], "x=y;z#v");
        assert_eq!(
            Ini::parse("a=\"C:\\folder name\\a.exe\"").section("")["a"],
            r"C:\folder name\a.exe"
        );
    }

    #[test]
    fn rejects_unpaired_utf16_surrogates() {
        assert!(decode(&[0xff, 0xfe, 0x00, 0xd8]).is_err());
    }
}
