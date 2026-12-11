//! Lexical Windows path matching, without matching unrelated executable basenames.
use std::path::Path;

/// Normalize a Windows path's case, separators, extended prefix and dot segments.
/// This lexical form does not access the filesystem or expand environment variables.
pub fn normalize_windows_path(text: &str) -> String {
    let mut text = text.trim().trim_matches('"').replace('/', "\\");
    if text
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("\\\\?\\UNC\\"))
    {
        text = format!("\\\\{}", &text[8..]);
    } else if text.starts_with("\\\\?\\") {
        text = text[4..].to_owned();
    }
    let unc = text.starts_with("\\\\");
    let drive = text.as_bytes().get(1) == Some(&b':');
    let rooted = text.starts_with('\\') || (drive && text.as_bytes().get(2) == Some(&b'\\'));
    let floor = if unc {
        2
    } else if drive {
        1
    } else {
        0
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in text
        .split('\\')
        .filter(|part| !part.is_empty() && *part != ".")
    {
        if part == ".." {
            if parts.len() > floor && parts.last() != Some(&"..") {
                parts.pop();
            } else if !rooted {
                parts.push(part);
            }
        } else {
            parts.push(part);
        }
    }
    let mut result = parts.join("\\");
    if unc {
        result.insert_str(0, "\\\\");
    } else if rooted && !drive {
        result.insert(0, '\\');
    } else if drive && rooted && parts.len() == 1 {
        result.push('\\');
    }
    result.to_lowercase()
}

/// Canonicalize an existing path (including long names and links), then normalize it.
/// Unreadable or absent paths retain their lexical form for deterministic matching.
pub fn normalize_path(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    normalize_windows_path(&canonical.to_string_lossy())
}

/// Match complete executable paths; an equal filename in another directory does not match.
pub fn paths_match(left: &Path, right: &Path) -> bool {
    normalize_path(left) == normalize_path(right)
}

/// Read an AppsFolder/AUMID target while preserving the application identifier itself.
pub(crate) fn aumid_from_target(text: &str) -> Option<String> {
    let text = text.trim().trim_matches('"');
    for prefix in [
        "shell:AppsFolder\\",
        "shell:AppsFolder/",
        "aumid:",
        "::{4234d49b-0245-4df3-b780-3893943456e1}\\",
    ] {
        if text
            .get(..prefix.len())
            .is_some_and(|value| value.eq_ignore_ascii_case(prefix))
        {
            let id = text[prefix.len()..].trim();
            return (!id.is_empty()).then(|| id.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalizes_case_extended_roots_and_dot_segments() {
        assert_eq!(
            normalize_windows_path(r"\\?\C:\Example\sub\..\APP.EXE"),
            r"c:\example\app.exe"
        );
        assert_eq!(
            normalize_windows_path(r"\\?\UNC\Server\Share\folder\..\App.exe"),
            r"\\server\share\app.exe"
        );
        assert_eq!(
            normalize_windows_path("C:/Example//./APP.EXE/"),
            r"c:\example\app.exe"
        );
        assert_eq!(normalize_windows_path(r"C:\..\app.exe"), r"c:\app.exe");
        assert_eq!(
            normalize_windows_path(r"\\server\share\..\app.exe"),
            r"\\server\share\app.exe"
        );
        assert_eq!(normalize_windows_path(r"C:\"), "c:\\");
    }
    #[test]
    fn matching_uses_full_paths_and_aumid_prefixes() {
        assert!(paths_match(
            Path::new(r"C:\Example\APP.EXE"),
            Path::new(r"c:/example/app.exe")
        ));
        assert!(!paths_match(
            Path::new(r"C:\One\app.exe"),
            Path::new(r"C:\Two\app.exe")
        ));
        assert_eq!(
            aumid_from_target(r"shell:AppsFolder\Example.App_123!Main"),
            Some("Example.App_123!Main".into())
        );
        assert!(aumid_from_target("shell:AppsFolder\\").is_none());
        assert!(aumid_from_target(r"C:\Example\app.exe").is_none());
    }
}
