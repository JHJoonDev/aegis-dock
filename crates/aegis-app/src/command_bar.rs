//! Pure Rust keyboard-first mini command bar parser and state for the Obsidian Shield HUD.

/// Parsed action emitted when the user submits a command bar entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandBarAction {
    /// Launch the 0-based registered dock shortcut (`1`..=`9` -> `0..=8`).
    LaunchDockItem(usize),
    /// Refresh the 10-agent permission audit.
    Audit,
    /// Re-scan MCP server definitions and local agent skills.
    Mcp,
    /// Non-destructively arm unarmed watched Git repositories.
    Arm,
    /// Execute Stage 1 session-safe cache GC.
    Gc,
    /// Refresh the local Agent Ledger summary.
    Ledger,
    /// Save a quick Rewind snapshot for the active watched workspace.
    Rewind,
    /// Open MCP Proxy settings & wrapper snippet.
    Proxy,
    /// Open the on-demand AegisDock Settings & Firewall console.
    Settings,
    /// Capture a quick TimeMachine snapshot for the active watched workspace.
    Snap,
    /// Open the TimeMachine rollback console / status.
    Rollback,
}

const SLASH_COMMANDS: [&str; 10] = [
    "/audit",
    "/mcp",
    "/arm",
    "/gc",
    "/ledger",
    "/rewind",
    "/proxy",
    "/settings",
    "/snap",
    "/rollback",
];

/// Interactive input state for the native HUD mini command bar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandBarState {
    /// Current raw input buffer.
    pub input: String,
    /// Whether the command bar is actively focused for typing.
    pub active: bool,
}

impl CommandBarState {
    /// Create a new command bar state.
    pub fn new(active: bool) -> Self {
        Self {
            input: String::new(),
            active,
        }
    }

    /// Clear the current input buffer.
    pub fn clear(&mut self) {
        self.input.clear();
    }

    /// Append a printable ASCII command character (`/` or alphanumeric), activating the bar.
    pub fn push_char(&mut self, ch: char) -> bool {
        if !(ch == '/' || ch.is_ascii_alphanumeric()) || self.input.len() >= 32 {
            return false;
        }
        self.active = true;
        self.input.push(ch.to_ascii_lowercase());
        true
    }

    /// Remove the last character from the input buffer.
    pub fn backspace(&mut self) -> bool {
        self.input.pop().is_some()
    }

    /// Return the current autocomplete suggestion, if any.
    pub fn suggestion(&self) -> Option<&'static str> {
        autocomplete(&self.input)
    }

    /// Commit the current autocomplete suggestion into the input buffer (`Tab`).
    pub fn apply_autocomplete(&mut self) -> bool {
        if let Some(full) = autocomplete(&self.input) {
            if self.input != full {
                self.input = full.to_owned();
                self.active = true;
                return true;
            }
        }
        false
    }

    /// Handle `Escape`: clear non-empty input and return `false` (keep HUD open),
    /// or return `true` when already empty (caller should close HUD).
    pub fn handle_escape(&mut self) -> bool {
        if !self.input.is_empty() {
            self.clear();
            false
        } else {
            true
        }
    }

    /// Parse the current input (or unique prefix completion) and clear on success (`Enter`).
    pub fn submit(&mut self) -> Option<CommandBarAction> {
        let action = parse_command(&self.input)
            .or_else(|| autocomplete(&self.input).and_then(parse_command));
        if action.is_some() {
            self.clear();
        }
        action
    }
}

/// Return the first matching slash command for a `/` prefix.
pub fn autocomplete(input: &str) -> Option<&'static str> {
    let trimmed = input.trim().to_ascii_lowercase();
    if !trimmed.starts_with('/') {
        return None;
    }
    SLASH_COMMANDS
        .iter()
        .copied()
        .find(|cmd| cmd.starts_with(&trimmed))
}

/// Parse an exact dock slot (`1`..=`9`) or slash command (`/audit`, `/mcp`, `/arm`, `/gc`, `/ledger`, `/settings`).
pub fn parse_command(input: &str) -> Option<CommandBarAction> {
    let trimmed = input.trim();
    if trimmed.len() == 1 {
        let b = trimmed.as_bytes()[0];
        if (b'1'..=b'9').contains(&b) {
            return Some(CommandBarAction::LaunchDockItem((b - b'1') as usize));
        }
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "/audit" => Some(CommandBarAction::Audit),
        "/mcp" => Some(CommandBarAction::Mcp),
        "/arm" => Some(CommandBarAction::Arm),
        "/gc" => Some(CommandBarAction::Gc),
        "/ledger" => Some(CommandBarAction::Ledger),
        "/rewind" => Some(CommandBarAction::Rewind),
        "/proxy" => Some(CommandBarAction::Proxy),
        "/settings" => Some(CommandBarAction::Settings),
        "/snap" => Some(CommandBarAction::Snap),
        "/rollback" => Some(CommandBarAction::Rollback),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_digits_one_through_nine_to_zero_based_indices() {
        for digit in 1..=9usize {
            assert_eq!(
                parse_command(&digit.to_string()),
                Some(CommandBarAction::LaunchDockItem(digit - 1))
            );
        }
    }

    #[test]
    fn rejects_zero_and_multi_digit_numbers() {
        assert_eq!(parse_command("0"), None);
        assert_eq!(parse_command("10"), None);
        assert_eq!(parse_command("-1"), None);
    }

    #[test]
    fn parses_all_eight_slash_commands_case_insensitively() {
        assert_eq!(parse_command("/audit"), Some(CommandBarAction::Audit));
        assert_eq!(parse_command("/MCP"), Some(CommandBarAction::Mcp));
        assert_eq!(parse_command(" /arm "), Some(CommandBarAction::Arm));
        assert_eq!(parse_command("/gc"), Some(CommandBarAction::Gc));
        assert_eq!(parse_command("/Ledger"), Some(CommandBarAction::Ledger));
        assert_eq!(parse_command("/rewind"), Some(CommandBarAction::Rewind));
        assert_eq!(parse_command("/PROXY"), Some(CommandBarAction::Proxy));
        assert_eq!(parse_command("/settings"), Some(CommandBarAction::Settings));
        assert_eq!(parse_command("/snap"), Some(CommandBarAction::Snap));
        assert_eq!(parse_command("/ROLLBACK"), Some(CommandBarAction::Rollback));
    }

    #[test]
    fn rejects_unknown_slash_and_plain_words() {
        assert_eq!(parse_command("/unknown"), None);
        assert_eq!(parse_command("audit"), None);
        assert_eq!(parse_command(""), None);
        assert_eq!(parse_command("/"), None);
    }

    #[test]
    fn autocomplete_resolves_root_and_prefixes() {
        assert_eq!(autocomplete("/"), Some("/audit"));
        assert_eq!(autocomplete("/a"), Some("/audit"));
        assert_eq!(autocomplete("/ar"), Some("/arm"));
        assert_eq!(autocomplete("/m"), Some("/mcp"));
        assert_eq!(autocomplete("/le"), Some("/ledger"));
        assert_eq!(autocomplete("/r"), Some("/rewind"));
        assert_eq!(autocomplete("/p"), Some("/proxy"));
        assert_eq!(autocomplete("/s"), Some("/settings"));
        assert_eq!(autocomplete("/sn"), Some("/snap"));
        assert_eq!(autocomplete("/ro"), Some("/rollback"));
        assert_eq!(autocomplete("/g"), Some("/gc"));
    }

    #[test]
    fn autocomplete_returns_none_for_non_slash_or_unmatched() {
        assert_eq!(autocomplete(""), None);
        assert_eq!(autocomplete("1"), None);
        assert_eq!(autocomplete("ledger"), None);
        assert_eq!(autocomplete("/zzz"), None);
    }

    #[test]
    fn tab_autocomplete_commits_suggestion_once() {
        let mut bar = CommandBarState::new(true);
        bar.push_char('/');
        bar.push_char('l');
        bar.push_char('e');
        assert_eq!(bar.suggestion(), Some("/ledger"));
        assert!(bar.apply_autocomplete());
        assert_eq!(bar.input, "/ledger");
        assert!(!bar.apply_autocomplete());
    }

    #[test]
    fn backspace_and_escape_behavior() {
        let mut bar = CommandBarState::new(false);
        assert!(bar.push_char('/'));
        assert!(bar.active);
        assert!(bar.push_char('m'));
        assert!(bar.backspace());
        assert_eq!(bar.input, "/");
        // Non-empty input: Escape clears input and keeps HUD open (returns false).
        assert!(!bar.handle_escape());
        assert!(bar.input.is_empty());
        // Empty input: Escape requests HUD close (returns true).
        assert!(bar.handle_escape());
    }

    #[test]
    fn submit_executes_exact_and_prefix_commands_and_clears_buffer() {
        let mut bar = CommandBarState::new(true);
        bar.push_char('3');
        assert_eq!(bar.submit(), Some(CommandBarAction::LaunchDockItem(2)));
        assert!(bar.input.is_empty());

        bar.push_char('/');
        bar.push_char('m');
        assert_eq!(bar.submit(), Some(CommandBarAction::Mcp));
        assert!(bar.input.is_empty());
    }

    #[test]
    fn submit_preserves_invalid_input_and_returns_none() {
        let mut bar = CommandBarState::new(true);
        for ch in "/nope".chars() {
            bar.push_char(ch);
        }
        assert_eq!(bar.submit(), None);
        assert_eq!(bar.input, "/nope");
    }

    #[test]
    fn push_char_filters_control_and_special_characters() {
        let mut bar = CommandBarState::new(false);
        assert!(!bar.push_char('\r'));
        assert!(!bar.push_char('\t'));
        assert!(!bar.push_char(' '));
        assert!(!bar.push_char(';'));
        assert!(!bar.active);
        assert!(bar.push_char('A'));
        assert_eq!(bar.input, "a");
    }

    #[test]
    fn clear_empties_buffer() {
        let mut bar = CommandBarState::new(true);
        bar.push_char('/');
        bar.push_char('g');
        bar.clear();
        assert!(bar.input.is_empty());
    }
}
