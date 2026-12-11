//! Native window labels follow the same explicit/automatic language preference as the WebView.

/// Resolve the two supported languages without changing the persisted `auto` preference.
pub fn use_korean(preference: &str, system_language: &str) -> bool {
    match preference {
        "ko" => true,
        "en" => false,
        _ => system_language == "ko",
    }
}

/// Title of the native owner window, independent of the document's HTML title.
pub fn window_title(preference: &str, system_language: &str) -> &'static str {
    if use_korean(preference, system_language) {
        "AegisDock · 설정"
    } else {
        "AegisDock · Settings"
    }
}
