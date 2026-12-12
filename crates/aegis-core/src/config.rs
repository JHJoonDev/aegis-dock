//! Versioned TOML settings and atomic persistence.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Screen edge to which the dock is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Edge {
    /// Bottom screen edge.
    #[default]
    Bottom,
    /// Top screen edge.
    Top,
    /// Left screen edge.
    Left,
    /// Right screen edge.
    Right,
}

/// Window stacking policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Layering {
    /// Keep the dock above ordinary windows.
    #[default]
    AlwaysOnTop,
    /// Use ordinary application window stacking.
    Normal,
    /// Place the dock at desktop level.
    Desktop,
}

/// Pixel offsets or nine-slice borders on four sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Insets {
    /// Left inset in pixels.
    pub left: i32,
    /// Top inset in pixels.
    pub top: i32,
    /// Right inset in pixels.
    pub right: i32,
    /// Bottom inset in pixels.
    pub bottom: i32,
}

/// Action performed by an item, or a nonlaunchable separator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ItemKind {
    /// A shell target with optional arguments and working directory.
    Shortcut {
        /// Executable, file, directory, or URL to launch.
        #[serde(default)]
        target: String,
        /// Arguments passed to the target.
        #[serde(default)]
        args: String,
        /// Working directory; empty uses the shell default.
        #[serde(default)]
        workdir: String,
    },
    /// A fixed-size visual division between groups.
    Separator,
}

impl Default for ItemKind {
    fn default() -> Self {
        Self::Shortcut {
            target: String::new(),
            args: String::new(),
            workdir: String::new(),
        }
    }
}

/// An entry with a stable identifier unique within one configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DockItem {
    /// Stable identifier; zero requests assignment during validation.
    pub id: u64,
    /// User-visible item label.
    pub label: String,
    /// Shortcut or separator definition.
    pub kind: ItemKind,
    /// Optional explicit icon file, otherwise inferred from the target.
    pub icon: Option<PathBuf>,
    /// Resource index within an executable or icon library.
    pub icon_index: i32,
    /// Optional icon used for a nonempty Recycle Bin; otherwise `icon` is used.
    pub icon_full: Option<PathBuf>,
    /// Resource index for the nonempty Recycle Bin icon.
    pub icon_full_index: i32,
    /// Per-item override for activating an existing app window; None uses the global behavior.
    pub open_running: Option<bool>,
}

impl DockItem {
    /// Recognize native and imported Recycle Bin shortcuts.
    pub fn is_recycle_bin(&self) -> bool {
        matches!(&self.kind, ItemKind::Shortcut { target, .. }
            if ["shell:RecycleBinFolder", "[RecycleBin]", "::{645FF040-5081-101B-9F08-00AA002F954E}"]
                .iter().any(|value| target.eq_ignore_ascii_case(value)))
    }
}

/// Interaction and window behavior settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Behavior {
    /// Hide the dock while the pointer is away.
    pub autohide: bool,
    /// Reserve the resting dock area from maximized windows while autohide is off.
    /// The preference remains stored while autohide temporarily suspends it.
    pub reserve_space: bool,
    /// Delay before hiding in milliseconds.
    pub autohide_delay_ms: u32,
    /// Autohide animation step hint, capped at 10,000; zero selects renderer defaults.
    pub autohide_steps: u32,
    /// Delay before revealing the dock in milliseconds, capped at 60,000.
    pub popup_delay_ms: u32,
    /// Activate a target when hovered, if supported by the application.
    pub activate_on_hover: bool,
    /// Enable future window-management integration such as minimize-to-dock.
    pub manage_windows: bool,
    /// Optional application-defined hotkey for toggling dock visibility.
    pub hotkey_toggle: Option<String>,
    /// Show the dock's notification-area icon with settings and exit actions.
    pub show_tray_icon: bool,
    /// Activate an existing matching app window instead of launching another instance.
    pub open_running: bool,
    /// Window stacking policy.
    pub layering: Layering,
    /// Animate launched items.
    pub launch_animation: bool,
    /// Draw an indicator for running targets.
    pub show_running_indicator: bool,
    /// Prevent interactive item editing and reordering.
    pub lock_items: bool,
}

impl Default for Behavior {
    fn default() -> Self {
        Self {
            autohide: false,
            reserve_space: true,
            autohide_delay_ms: 500,
            autohide_steps: 0,
            popup_delay_ms: 0,
            activate_on_hover: false,
            manage_windows: false,
            hotkey_toggle: None,
            show_tray_icon: true,
            open_running: true,
            layering: Layering::default(),
            launch_animation: true,
            show_running_indicator: true,
            lock_items: false,
        }
    }
}

/// Hover label typography and colors, using packed `0xAARRGGBB` values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LabelStyle {
    /// Font family, defaulting to Segoe UI.
    pub font: String,
    /// Font size in pixels, validated to 6 through 96.
    pub size: f32,
    /// Use bold font weight.
    pub bold: bool,
    /// Use italic font styling.
    pub italic: bool,
    /// Packed text color including alpha.
    pub color: u32,
    /// Packed outline color including alpha.
    pub outline_color: u32,
    /// Additional outline opacity from zero through one.
    pub outline_opacity: f32,
    /// Packed shadow color including alpha.
    pub shadow_color: u32,
    /// Additional shadow opacity from zero through one.
    pub shadow_opacity: f32,
}

impl Default for LabelStyle {
    fn default() -> Self {
        Self {
            font: "Segoe UI".into(),
            size: 12.0,
            bold: false,
            italic: false,
            color: 0xFFFF_FFFF,
            outline_color: 0xFF00_0000,
            outline_opacity: 1.0,
            shadow_color: 0xFF00_0000,
            shadow_opacity: 0.5,
        }
    }
}

/// Icon, label, skin, and screen-offset settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Appearance {
    /// Resting icon extent in pixels; validated to 16 through 256.
    pub icon_size: u32,
    /// Maximum zoom extent, between `icon_size` and 512.
    pub zoom_size: u32,
    /// Fisheye radius in resting icon pitches, from 1 through 10.
    pub zoom_width: f32,
    /// Zoom transition duration in milliseconds.
    pub zoom_duration_ms: u32,
    /// Animation step hint capped at 10,000; zero uses `zoom_duration_ms`.
    pub zoom_steps: u32,
    /// Nonnegative inter-item spacing in pixels.
    pub spacing: i32,
    /// Padding around icons inside skin outside margins, from zero through 256 pixels.
    pub background_padding: i32,
    /// Separator slot extent as an icon-size fraction, from 0.1 through 1.0.
    pub separator_ratio: f32,
    /// Distance inward from the selected screen edge in pixels.
    pub edge_offset: i32,
    /// Signed displacement along the selected screen edge in pixels.
    pub centre_offset: i32,
    /// Additional displacement along the edge in percent, from -100 through 100.
    pub centre_offset_percent: f32,
    /// Icon opacity from zero through one.
    pub opacity: f32,
    /// Background or skin opacity from zero through one.
    pub background_opacity: f32,
    /// Draw hovered icons fully opaque even when normal icon opacity is lower.
    pub zoom_opaque: bool,
    /// Hover effect hint; zero disables effects, unknown values are preserved.
    pub hover_effect: u32,
    /// Activation effect hint; zero disables effects and one requests a bounce.
    pub activation_effect: u32,
    /// Resampling quality hint; interpretation belongs to the renderer.
    pub icon_quality: u32,
    /// Show hovered item labels.
    pub show_labels: bool,
    /// Deprecated font alias, populated from `label.font` during load and validation.
    pub label_font: String,
    /// Deprecated size alias, populated from `label.size` during load and validation.
    pub label_size: f32,
    /// Canonical hover-label style; omitted font/size migrate from legacy aliases on load.
    pub label: LabelStyle,
    /// Skin identifier or path; None requests procedural rendering.
    pub skin: Option<String>,
    /// Installed skins omitted from the picker unless "show hidden" is enabled.
    /// An explicit list replaces the built-in defaults, so users can unhide individual names.
    pub hidden_skins: Vec<String>,
}

impl Default for Appearance {
    fn default() -> Self {
        Self {
            icon_size: 48,
            zoom_size: 96,
            zoom_width: 3.0,
            zoom_duration_ms: 150,
            zoom_steps: 0,
            spacing: 0,
            background_padding: 6,
            separator_ratio: 0.5,
            edge_offset: 0,
            centre_offset: 0,
            centre_offset_percent: 0.0,
            opacity: 1.0,
            background_opacity: 1.0,
            zoom_opaque: true,
            hover_effect: 0,
            activation_effect: 1,
            icon_quality: 2,
            show_labels: true,
            label_font: "Segoe UI".into(),
            label_size: 12.0,
            label: LabelStyle::default(),
            skin: Some("builtin:graphite".into()),
            hidden_skins: crate::skin::DEFAULT_HIDDEN_SKINS
                .iter()
                .map(|name| (*name).to_owned())
                .collect(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_ledger_days() -> u32 {
    30
}

/// AI coding agent firewall, HUD capsule, Git guard, and cache GC preferences.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallConfig {
    /// Display the compact monochrome Shield Pill on the dock edge.
    pub show_shield_pill: bool,
    /// Optional global hotkey for opening the Shield HUD drawer.
    pub hotkey_hud: Option<String>,
    /// Local Git repository directories monitored by `aegis-gitguard`.
    pub watched_repos: Vec<PathBuf>,
    /// Opt-in Stage 2 GC for 30-day stale build directories (`node_modules`, `.venv`, `target`).
    pub gc_stage2_enabled: bool,
    /// Minimum age in minutes before Stage 1 cache/temp entries become reclaimable.
    pub gc_min_age_minutes: u64,
    /// Prefer moving reclaimed entries to the Windows Recycle Bin instead of permanent removal.
    pub gc_use_recycle_bin: bool,
    /// Block paid Gemini image/video media generation API misuse in `aegis-gitguard`.
    #[serde(default = "default_true")]
    pub block_billing_media_api: bool,
    /// Block accidental staging of large AI model weight binaries in `aegis-gitguard`.
    #[serde(default = "default_true")]
    pub block_model_weights: bool,
    /// Rolling window in days for the local Agent Ledger summary (clamped to `7..=90`).
    #[serde(default = "default_ledger_days")]
    pub ledger_days: u32,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            show_shield_pill: true,
            hotkey_hud: Some("Ctrl+Shift+A".into()),
            watched_repos: Vec::new(),
            gc_stage2_enabled: false,
            gc_min_age_minutes: 60,
            gc_use_recycle_bin: true,
            block_billing_media_api: true,
            block_model_weights: true,
            ledger_days: 30,
        }
    }
}

/// Interaction settings and full dock configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DockConfig {
    /// Configuration schema version; zero upgrades to one.
    pub version: u32,
    /// Settings window display language: `auto`, `ko`, or `en`.
    pub ui_language: String,
    /// Screen edge to which the dock is attached.
    pub edge: Edge,
    /// Zero-based monitor index.
    pub monitor: u32,
    /// Optional shared starting folder for icon pickers.
    pub icon_directory: Option<PathBuf>,
    /// Visual and skin settings.
    pub appearance: Appearance,
    /// Interaction settings.
    pub behavior: Behavior,
    /// AI coding agent firewall preferences.
    pub firewall: FirewallConfig,
    /// Entries in display order.
    pub items: Vec<DockItem>,
}

impl Default for DockConfig {
    fn default() -> Self {
        Self {
            version: 1,
            ui_language: "auto".into(),
            edge: Edge::default(),
            monitor: 0,
            icon_directory: None,
            appearance: Appearance::default(),
            behavior: Behavior::default(),
            firewall: FirewallConfig::default(),
            items: Vec::new(),
        }
    }
}

/// Settings filesystem or TOML encoding/decoding failure.
#[derive(Debug)]
pub enum ConfigError {
    /// Reading, writing, syncing, or replacing a settings file failed.
    Io(io::Error),
    /// TOML parsing or serialization failed, with a diagnostic message.
    Parse(String),
    /// A transaction was declined before validation or any destination write.
    Rejected(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "configuration I/O: {error}"),
            Self::Parse(error) => write!(f, "configuration TOML: {error}"),
            Self::Rejected(error) => write!(f, "configuration update rejected: {error}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Parse(_) | Self::Rejected(_) => None,
        }
    }
}

impl From<io::Error> for ConfigError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn bounded(value: f32, default: f32, low: f32, high: f32) -> f32 {
    if value.is_finite() {
        value.clamp(low, high)
    } else {
        default
    }
}

fn next_free(used: &HashSet<u64>) -> u64 {
    if let Some(next) = used.iter().max().copied().unwrap_or(0).checked_add(1) {
        return next;
    }
    // The number of entries is bounded by address space, so a free u64 exists.
    (1..=u64::MAX)
        .find(|id| !used.contains(id))
        .expect("configuration exhausted all u64 identifiers")
}

impl DockConfig {
    /// Read, modify, validate, and atomically save settings under an exclusive process lock.
    ///
    /// The lock file is the full destination path with `.lock` appended. Its
    /// persistent presence is harmless; the OS releases the lock when its file
    /// handle closes, including on errors or unwinding. Contention times out
    /// after approximately two seconds with an I/O `TimedOut` error.
    ///
    /// All cooperating writers must use this method. `save` remains an atomic
    /// snapshot replacement and does not acquire this transaction lock. The
    /// callback must modify the freshly loaded settings rather than replacing
    /// them with a stale snapshot, and must not recursively update the same file.
    pub fn update<F>(path: &Path, update: F) -> Result<Self, ConfigError>
    where
        F: FnOnce(&mut Self),
    {
        Self::try_update(path, |config| {
            update(config);
            Ok(())
        })
    }

    /// Apply a fallible mutation under the same lock as [`Self::update`].
    ///
    /// A callback error discards all its in-memory changes without validating or
    /// rewriting the destination. The transaction lock is still released.
    pub fn try_update<F>(path: &Path, update: F) -> Result<Self, ConfigError>
    where
        F: FnOnce(&mut Self) -> Result<(), ConfigError>,
    {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(PathBuf::from(lock_path))?;
        let started = Instant::now();
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) => {
                    if started.elapsed() >= Duration::from_secs(2) {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "configuration transaction lock timed out after 2 seconds",
                        )
                        .into());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(fs::TryLockError::Error(error)) => return Err(error.into()),
            }
        }
        let mut config = Self::load(path)?;
        update(&mut config)?;
        config.validate();
        config.save(path)?;
        // Explicit close documents the critical section and releases the OS lock.
        drop(lock);
        Ok(config)
    }

    /// Return `%APPDATA%/AegisDock/config.toml`.
    ///
    /// Without APPDATA, use USERPROFILE/.config, HOME/.config, then `.config`.
    pub fn default_path() -> PathBuf {
        Self::config_base_dir().join("AegisDock").join("config.toml")
    }

    /// Return the legacy `%APPDATA%/JHJDock/config.toml` path for lossless first-run migration.
    pub fn legacy_default_path() -> PathBuf {
        Self::config_base_dir().join("JHJDock").join("config.toml")
    }

    fn config_base_dir() -> PathBuf {
        std::env::var_os("APPDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var_os("USERPROFILE")
                    .or_else(|| std::env::var_os("HOME"))
                    .map(PathBuf::from)
                    .unwrap_or_default()
                    .join(".config")
            })
    }

    /// Losslessly copy a legacy configuration file to `target` when `target` does not yet exist.
    ///
    /// Preserves the legacy source file untouched as a read-only backup and uses atomic
    /// same-directory temp write + rename. Returns `Ok(true)` if migration occurred.
    pub fn migrate_legacy_file(legacy: &Path, target: &Path) -> io::Result<bool> {
        if target.exists() || !legacy.is_file() {
            return Ok(false);
        }
        let bytes = fs::read(legacy)?;
        let parent = target
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let filename = target.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "target path has no filename")
        })?;
        let (mut file, temporary) = loop {
            let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut name = filename.to_os_string();
            name.push(format!(".migrate.{}.{}.tmp", std::process::id(), counter));
            let temporary = parent.join(name);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
            {
                Ok(file) => break (file, TempFile(temporary)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        };
        let write_result = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        write_result?;
        if target.exists() {
            return Ok(false);
        }
        fs::rename(&temporary.0, target)?;
        Ok(true)
    }

    /// Migrate `%APPDATA%/JHJDock/config.toml` to `%APPDATA%/AegisDock/config.toml` when loading
    /// the default path and no AegisDock config exists yet.
    pub fn migrate_default_if_needed(path: &Path) -> io::Result<bool> {
        if path == Self::default_path() {
            Self::migrate_legacy_file(&Self::legacy_default_path(), path)
        } else {
            Ok(false)
        }
    }

    /// Read and validate TOML; a missing file returns default settings.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error.into()),
        };
        let document: toml::Value =
            toml::from_str(&text).map_err(|error| ConfigError::Parse(error.to_string()))?;
        let label = document
            .get("appearance")
            .and_then(|appearance| appearance.get("label"));
        let migrate_font = label.and_then(|label| label.get("font")).is_none();
        let migrate_size = label.and_then(|label| label.get("size")).is_none();
        let mut config: Self = document
            .try_into()
            .map_err(|error: toml::de::Error| ConfigError::Parse(error.to_string()))?;
        if migrate_font {
            config.appearance.label.font = config.appearance.label_font.clone();
        }
        if migrate_size {
            config.appearance.label.size = config.appearance.label_size;
        }
        config.appearance.label.font = normalize_legacy_font_family(&config.appearance.label.font);
        config.validate();
        Ok(config)
    }

    /// Validate a copy, write and sync a same-directory temporary, then rename over the destination.
    ///
    /// Replacement is atomic on supported local filesystems, including Windows.
    /// Any failure preserves the previous destination and removes our temporary.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let mut config = self.clone();
        config.validate();
        let text = toml::to_string_pretty(&config)
            .map_err(|error| ConfigError::Parse(error.to_string()))?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let filename = path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "settings path has no filename")
        })?;
        let (mut file, temporary) = loop {
            let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut name = filename.to_os_string();
            name.push(format!(".{}.{}.tmp", std::process::id(), counter));
            let temporary = parent.join(name);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
            {
                Ok(file) => break (file, TempFile(temporary)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        };
        let write_result = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        write_result?;
        fs::rename(&temporary.0, path)?;
        Ok(())
    }

    /// Insert at a clamped index (or append), assigning and returning a fresh ID.
    pub fn add_item(&mut self, mut item_without_id: DockItem, at: Option<usize>) -> u64 {
        self.validate();
        let used = self.items.iter().map(|item| item.id).collect();
        item_without_id.id = next_free(&used);
        let id = item_without_id.id;
        self.items.insert(
            at.unwrap_or(self.items.len()).min(self.items.len()),
            item_without_id,
        );
        id
    }

    /// Remove an entry by ID, returning whether it existed.
    pub fn remove_item(&mut self, id: u64) -> bool {
        if let Some(index) = self.items.iter().position(|item| item.id == id) {
            self.items.remove(index);
            true
        } else {
            false
        }
    }

    /// Move an existing entry to a clamped final index; return false for an unknown ID.
    pub fn move_item(&mut self, id: u64, to: usize) -> bool {
        if let Some(index) = self.items.iter().position(|item| item.id == id) {
            let item = self.items.remove(index);
            self.items.insert(to.min(self.items.len()), item);
            true
        } else {
            false
        }
    }

    /// Clamp visual values and timing, upgrade version zero, and repair missing or duplicate IDs.
    ///
    /// The first occurrence of a positive ID is preserved, including when later
    /// entries require new IDs. Unknown future schema versions remain unchanged.
    pub fn validate(&mut self) {
        self.version = self.version.max(1);
        if !matches!(self.ui_language.as_str(), "auto" | "ko" | "en") {
            self.ui_language = "auto".into();
        }
        let a = &mut self.appearance;
        a.icon_size = a.icon_size.clamp(16, 256);
        a.zoom_size = a.zoom_size.clamp(a.icon_size, 512);
        a.zoom_width = bounded(a.zoom_width, 3.0, 1.0, 10.0);
        a.zoom_duration_ms = a.zoom_duration_ms.min(10_000);
        a.zoom_steps = a.zoom_steps.min(10_000);
        a.spacing = a.spacing.clamp(0, 256);
        a.background_padding = a.background_padding.clamp(0, 256);
        a.separator_ratio = bounded(a.separator_ratio, 0.5, 0.1, 1.0);
        a.edge_offset = a.edge_offset.clamp(0, 32_768);
        a.centre_offset = a.centre_offset.clamp(-32_768, 32_768);
        a.centre_offset_percent = bounded(a.centre_offset_percent, 0.0, -100.0, 100.0);
        a.opacity = bounded(a.opacity, 1.0, 0.0, 1.0);
        a.background_opacity = bounded(a.background_opacity, 1.0, 0.0, 1.0);
        a.label.size = bounded(a.label.size, 12.0, 6.0, 96.0);
        a.label.outline_opacity = bounded(a.label.outline_opacity, 1.0, 0.0, 1.0);
        a.label.shadow_opacity = bounded(a.label.shadow_opacity, 0.5, 0.0, 1.0);
        if a.label.font.trim().is_empty() {
            a.label.font = "Segoe UI".into();
        }
        a.label_font.clone_from(&a.label.font);
        a.label_size = a.label.size;
        self.behavior.autohide_delay_ms = self.behavior.autohide_delay_ms.min(60_000);
        self.behavior.popup_delay_ms = self.behavior.popup_delay_ms.min(60_000);
        self.behavior.autohide_steps = self.behavior.autohide_steps.min(10_000);
        self.firewall.ledger_days = self.firewall.ledger_days.clamp(7, 90);
        let mut used: HashSet<_> = self
            .items
            .iter()
            .map(|item| item.id)
            .filter(|id| *id != 0)
            .collect();
        let mut seen = HashSet::new();
        for item in &mut self.items {
            if item.id == 0 || !seen.insert(item.id) {
                item.id = next_free(&used);
                used.insert(item.id);
                seen.insert(item.id);
            }
        }
    }
}

fn normalize_legacy_font_family(font: &str) -> String {
    if let Some(rest) = font.strip_prefix("JHJ ") {
        format!("Aegis {rest}")
    } else {
        font.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_theme_defaults_and_explicit_user_overrides_are_preserved() {
        let default = DockConfig::default();
        assert_eq!(default.appearance.skin.as_deref(), Some("builtin:graphite"));
        assert!(default
            .appearance
            .hidden_skins
            .iter()
            .any(|name| name == "AstroLife"));
        let legacy: DockConfig =
            toml::from_str("[appearance]\nskin='Legacy Neutral'\nhidden_skins=[]\n").unwrap();
        assert_eq!(legacy.appearance.skin.as_deref(), Some("Legacy Neutral"));
        assert!(legacy.appearance.hidden_skins.is_empty());
    }

    #[test]
    fn reserve_space_defaults_for_legacy_configs_and_keeps_explicit_preference() {
        assert!(DockConfig::default().behavior.reserve_space);
        let legacy: DockConfig = toml::from_str("[behavior]\nautohide=true\n").unwrap();
        assert!(legacy.behavior.reserve_space);
        for enabled in [false, true] {
            let mut config = DockConfig::default();
            config.behavior.reserve_space = enabled;
            config.behavior.autohide = true;
            config.validate();
            let decoded: DockConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
            assert_eq!(decoded.behavior.reserve_space, enabled);
            assert!(decoded.behavior.autohide);
        }
        assert!(toml::from_str::<DockConfig>("[behavior]\nreserve_space='true'\n").is_err());
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("aegis-core-{}-{counter}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rejected_update_never_writes_and_releases_the_transaction_lock() {
        let dir = TestDir::new();
        let path = dir.0.join("config.toml");
        DockConfig::default().save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        let result = DockConfig::try_update(&path, |latest| {
            latest.behavior.reserve_space = false;
            latest.monitor = 99;
            Err(ConfigError::Rejected("synthetic conflict".into()))
        });
        assert!(matches!(result, Err(ConfigError::Rejected(_))));
        assert_eq!(fs::read(&path).unwrap(), before);
        let config =
            DockConfig::update(&path, |latest| latest.behavior.reserve_space = false).unwrap();
        assert!(!config.behavior.reserve_space);
        assert_eq!(config.monitor, 0);
        let absent = dir.0.join("absent.toml");
        assert!(
            DockConfig::try_update(&absent, |_| Err(ConfigError::Rejected("stop".into()))).is_err()
        );
        assert!(!absent.exists());
    }

    fn shortcut(label: &str) -> DockItem {
        DockItem {
            label: label.into(),
            kind: ItemKind::Shortcut {
                target: "C:\\Example\\실행.exe".into(),
                args: "--example \"two words\"".into(),
                workdir: "C:\\Example".into(),
            },
            icon: Some(PathBuf::from("C:\\Example\\original.ico")),
            icon_index: -12,
            ..DockItem::default()
        }
    }

    #[test]
    fn full_round_trip_and_existing_destination_replacement() {
        let dir = TestDir::new();
        let path = dir.0.join("nested").join("설정.toml");
        let mut config = DockConfig::default();
        config.add_item(shortcut("실행"), None);
        config.behavior.open_running = false;
        config.items[0].open_running = Some(true);
        config.add_item(
            DockItem {
                kind: ItemKind::Separator,
                ..DockItem::default()
            },
            None,
        );
        config.save(&path).unwrap();
        assert_eq!(DockConfig::load(&path).unwrap(), config);
        config.edge = Edge::Left;
        config.appearance.skin = Some("our-own-skin".into());
        config.save(&path).unwrap();
        assert_eq!(DockConfig::load(&path).unwrap(), config);
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn missing_empty_and_partial_settings_use_defaults() {
        let dir = TestDir::new();
        let path = dir.0.join("config.toml");
        assert_eq!(DockConfig::load(&path).unwrap(), DockConfig::default());
        fs::write(&path, "").unwrap();
        assert_eq!(DockConfig::load(&path).unwrap(), DockConfig::default());
        fs::write(
            &path,
            "edge = 'Top'\n[appearance]\nicon_size = 64\n[behavior]\nautohide = true\n",
        )
        .unwrap();
        let loaded = DockConfig::load(&path).unwrap();
        assert_eq!(loaded.edge, Edge::Top);
        assert_eq!(loaded.appearance.icon_size, 64);
        assert_eq!(loaded.appearance.zoom_size, 96);
        assert_eq!(loaded.appearance.spacing, 0);
        assert_eq!(loaded.appearance.background_padding, 6);
        assert_eq!(loaded.appearance.separator_ratio, 0.5);
        assert!(loaded.behavior.autohide);
        assert!(loaded.behavior.open_running);
        assert_eq!(loaded.behavior.autohide_delay_ms, 500);
        let partial: DockConfig = toml::from_str(
            "[[items]]\nlabel = 'older'\n[items.kind.Shortcut]\ntarget = 'app.exe'\n",
        )
        .unwrap();
        assert!(
            matches!(&partial.items[0].kind, ItemKind::Shortcut { args, workdir, .. } if args.is_empty() && workdir.is_empty())
        );
        assert_eq!(partial.items[0].open_running, None);
    }

    #[test]
    fn validation_clamps_values_and_repairs_ids_without_changing_existing_ids() {
        let mut config = DockConfig::default();
        let a = &mut config.appearance;
        a.icon_size = 999;
        a.zoom_size = 0;
        a.zoom_width = f32::NAN;
        a.opacity = f32::INFINITY;
        a.spacing = -50;
        a.edge_offset = -10;
        a.centre_offset = i32::MIN;
        a.label.size = -100.0;
        a.label.font.clear();
        a.zoom_duration_ms = u32::MAX;
        config.behavior.autohide_delay_ms = u32::MAX;
        config.items = [0, 1, 1, u64::MAX, 0]
            .iter()
            .map(|&id| DockItem {
                id,
                ..DockItem::default()
            })
            .collect();
        config.validate();
        assert_eq!(config.appearance.icon_size, 256);
        assert_eq!(config.appearance.zoom_size, 256);
        assert_eq!(config.appearance.zoom_width, 3.0);
        assert_eq!(config.appearance.opacity, 1.0);
        assert_eq!(config.appearance.spacing, 0);
        assert_eq!(config.appearance.edge_offset, 0);
        assert_eq!(config.appearance.centre_offset, -32_768);
        assert_eq!(config.appearance.label_size, 6.0);
        assert_eq!(config.appearance.label_font, "Segoe UI");
        assert_eq!(config.appearance.zoom_duration_ms, 10_000);
        assert_eq!(config.behavior.autohide_delay_ms, 60_000);
        assert_eq!(config.items[1].id, 1);
        assert_eq!(config.items[3].id, u64::MAX);
        let ids: HashSet<_> = config.items.iter().map(|item| item.id).collect();
        assert_eq!(ids.len(), config.items.len());
        assert!(!ids.contains(&0));
        let before = config.clone();
        config.validate();
        assert_eq!(before, config);
        config.appearance.icon_size = 0;
        config.appearance.zoom_size = 999;
        config.appearance.zoom_width = 999.0;
        config.appearance.opacity = -1.0;
        config.validate();
        assert_eq!(config.appearance.icon_size, 16);
        assert_eq!(config.appearance.zoom_size, 512);
        assert_eq!(config.appearance.zoom_width, 10.0);
        assert_eq!(config.appearance.opacity, 0.0);
    }

    #[test]
    fn item_edits_keep_ids_and_use_final_destination_indices() {
        let mut config = DockConfig::default();
        let a = config.add_item(shortcut("a"), None);
        let b = config.add_item(shortcut("b"), None);
        let c = config.add_item(shortcut("c"), Some(0));
        assert_eq!(
            config.items.iter().map(|item| item.id).collect::<Vec<_>>(),
            vec![c, a, b]
        );
        assert!(config.move_item(c, 2));
        assert_eq!(
            config.items.iter().map(|item| item.id).collect::<Vec<_>>(),
            vec![a, b, c]
        );
        assert!(config.move_item(c, 0));
        assert!(config.move_item(a, usize::MAX));
        assert_eq!(
            config.items.iter().map(|item| item.id).collect::<Vec<_>>(),
            vec![c, b, a]
        );
        assert!(!config.move_item(0, 0));
        assert!(config.remove_item(b));
        assert!(!config.remove_item(b));
        let d = config.add_item(shortcut("d"), Some(usize::MAX));
        assert_eq!(config.items.last().unwrap().id, d);
        assert_ne!(d, a);
        assert_ne!(d, c);
    }

    #[test]
    fn parse_and_io_errors_preserve_the_destination_and_remove_temporary() {
        let dir = TestDir::new();
        let path = dir.0.join("config.toml");
        fs::write(&path, "this is not valid TOML [[[").unwrap();
        assert!(matches!(
            DockConfig::load(&path),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(DockConfig::load(&dir.0), Err(ConfigError::Io(_))));
        let destination = dir.0.join("directory");
        fs::create_dir(&destination).unwrap();
        fs::write(destination.join("keep.txt"), "keep").unwrap();
        assert!(matches!(
            DockConfig::default().save(&destination),
            Err(ConfigError::Io(_))
        ));
        assert_eq!(
            fs::read_to_string(destination.join("keep.txt")).unwrap(),
            "keep"
        );
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    #[test]
    fn save_validates_a_copy_without_mutating_the_caller() {
        let dir = TestDir::new();
        let path = dir.0.join("config.toml");
        let mut config = DockConfig::default();
        config.appearance.opacity = f32::NAN;
        config.items.push(DockItem::default());
        config.save(&path).unwrap();
        assert!(config.appearance.opacity.is_nan());
        assert_eq!(config.items[0].id, 0);
        let loaded = DockConfig::load(&path).unwrap();
        assert_eq!(loaded.appearance.opacity, 1.0);
        assert_ne!(loaded.items[0].id, 0);
    }

    #[test]
    fn legacy_label_aliases_migrate_and_explicit_style_takes_precedence() {
        let dir = TestDir::new();
        let path = dir.0.join("config.toml");
        fs::write(
            &path,
            "[appearance]\nlabel_font = 'Legacy Font'\nlabel_size = 18.0\n",
        )
        .unwrap();
        let legacy = DockConfig::load(&path).unwrap();
        assert_eq!(legacy.appearance.label.font, "Legacy Font");
        assert_eq!(legacy.appearance.label.size, 18.0);
        assert_eq!(legacy.appearance.label_font, "Legacy Font");
        assert_eq!(legacy.appearance.label_size, 18.0);
        fs::write(&path, "[appearance]\nlabel_font = 'Legacy Font'\nlabel_size = 18.0\n[appearance.label]\nfont = 'New Font'\nsize = 24.0\nbold = true\n").unwrap();
        let canonical = DockConfig::load(&path).unwrap();
        assert_eq!(canonical.appearance.label_font, "New Font");
        assert_eq!(canonical.appearance.label_size, 24.0);
        assert!(canonical.appearance.label.bold);
        fs::write(&path, "[appearance]\nlabel_font = 'Legacy Font'\nlabel_size = 18.0\n[appearance.label]\nfont = 'Partial Font'\nitalic = true\n").unwrap();
        let partial = DockConfig::load(&path).unwrap();
        assert_eq!(partial.appearance.label_font, "Partial Font");
        assert_eq!(partial.appearance.label_size, 18.0);
        assert!(partial.appearance.label.italic);
        partial.save(&path).unwrap();
        assert_eq!(DockConfig::load(&path).unwrap(), partial);
    }

    #[test]
    fn extended_settings_round_trip_and_partial_defaults() {
        let dir = TestDir::new();
        let path = dir.0.join("config.toml");
        let mut config = DockConfig {
            ui_language: "en".into(),
            ..DockConfig::default()
        };
        config.behavior.show_tray_icon = false;
        config.appearance.background_padding = 9;
        config.appearance.separator_ratio = 0.75;
        let a = &mut config.appearance;
        a.centre_offset_percent = -33.5;
        a.background_opacity = 0.3;
        a.zoom_opaque = false;
        a.zoom_steps = 25;
        a.hover_effect = 3;
        a.activation_effect = 2;
        a.icon_quality = 4;
        a.label = LabelStyle {
            font: "Example".into(),
            size: 21.0,
            bold: true,
            italic: true,
            color: 0xAA12_3456,
            outline_color: 0xBB65_4321,
            outline_opacity: 0.4,
            shadow_color: 0xCC22_3344,
            shadow_opacity: 0.6,
        };
        config.behavior.autohide_steps = 17;
        config.behavior.popup_delay_ms = 350;
        config.behavior.activate_on_hover = true;
        config.behavior.manage_windows = true;
        config.behavior.hotkey_toggle = Some("Ctrl+Alt+D".into());
        config.validate();
        config.save(&path).unwrap();
        assert_eq!(DockConfig::load(&path).unwrap(), config);
        let partial: DockConfig =
            toml::from_str("[appearance.label]\nbold = true\n[behavior]\npopup_delay_ms = 100\n")
                .unwrap();
        assert_eq!(partial.appearance.label.font, "Segoe UI");
        assert_eq!(partial.appearance.background_opacity, 1.0);
        assert_eq!(partial.appearance.zoom_steps, 0);
        assert!(partial.appearance.label.bold);
        assert_eq!(partial.behavior.popup_delay_ms, 100);
        assert!(!partial.behavior.manage_windows);
        assert_eq!(partial.behavior.hotkey_toggle, None);
    }

    #[test]
    fn extended_numeric_bounds_and_unknown_effect_hints() {
        let mut config = DockConfig {
            ui_language: "unsupported".into(),
            ..DockConfig::default()
        };
        let a = &mut config.appearance;
        a.centre_offset_percent = -500.0;
        a.background_opacity = 5.0;
        a.zoom_steps = u32::MAX;
        a.hover_effect = u32::MAX;
        a.activation_effect = u32::MAX;
        a.icon_quality = u32::MAX;
        a.label.font = "  ".into();
        a.label.size = f32::NAN;
        a.label.outline_opacity = -1.0;
        a.label.shadow_opacity = f32::INFINITY;
        config.behavior.autohide_steps = u32::MAX;
        config.behavior.popup_delay_ms = u32::MAX;
        config.validate();
        assert_eq!(config.ui_language, "auto");
        assert!(config.behavior.show_tray_icon);
        let a = &config.appearance;
        assert_eq!(a.centre_offset_percent, -100.0);
        assert_eq!(a.background_opacity, 1.0);
        assert_eq!(a.zoom_steps, 10_000);
        assert_eq!(a.hover_effect, u32::MAX);
        assert_eq!(a.activation_effect, u32::MAX);
        assert_eq!(a.icon_quality, u32::MAX);
        assert_eq!(a.label_font, "Segoe UI");
        assert_eq!(a.label_size, 12.0);
        assert_eq!(a.label.outline_opacity, 0.0);
        assert_eq!(a.label.shadow_opacity, 0.5);
        assert_eq!(config.behavior.autohide_steps, 10_000);
        assert_eq!(config.behavior.popup_delay_ms, 60_000);
        config.appearance.centre_offset_percent = 500.0;
        config.appearance.background_opacity = -1.0;
        config.appearance.label.outline_opacity = f32::NAN;
        config.appearance.label.shadow_opacity = 2.0;
        config.validate();
        assert_eq!(config.appearance.centre_offset_percent, 100.0);
        assert_eq!(config.appearance.background_opacity, 0.0);
        assert_eq!(config.appearance.label.outline_opacity, 1.0);
        assert_eq!(config.appearance.label.shadow_opacity, 1.0);
        config.appearance.centre_offset_percent = f32::NAN;
        config.appearance.background_opacity = f32::NAN;
        config.validate();
        assert_eq!(config.appearance.centre_offset_percent, 0.0);
        assert_eq!(config.appearance.background_opacity, 1.0);
    }

    #[test]
    fn background_padding_and_separator_ratio_bounds() {
        let mut config = DockConfig::default();
        config.appearance.background_padding = -12;
        config.appearance.separator_ratio = f32::NAN;
        config.validate();
        assert_eq!(config.appearance.background_padding, 0);
        assert_eq!(config.appearance.separator_ratio, 0.5);
        config.appearance.background_padding = i32::MAX;
        config.appearance.separator_ratio = -1.0;
        config.validate();
        assert_eq!(config.appearance.background_padding, 256);
        assert_eq!(config.appearance.separator_ratio, 0.1);
        config.appearance.separator_ratio = 9.0;
        config.validate();
        assert_eq!(config.appearance.separator_ratio, 1.0);
    }

    #[test]
    fn update_reads_latest_validates_and_preserves_unrelated_fields() {
        let dir = TestDir::new();
        let path = dir.0.join("nested").join("config.toml");
        DockConfig::update(&path, |config| config.appearance.icon_size = 80).unwrap();
        let updated = DockConfig::update(&path, |config| {
            config.behavior.autohide = true;
            config.appearance.opacity = -1.0;
        })
        .unwrap();
        assert_eq!(updated.appearance.icon_size, 80);
        assert_eq!(updated.appearance.opacity, 0.0);
        assert!(updated.behavior.autohide);
        assert_eq!(DockConfig::load(&path).unwrap(), updated);
        assert!(path.with_file_name("config.toml.lock").is_file());
    }

    #[test]
    fn update_serializes_two_racing_threads() {
        let dir = TestDir::new();
        let path = dir.0.join("config.toml");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..20 {
                        DockConfig::update(&path, |config| {
                            let before = config.monitor;
                            std::thread::sleep(Duration::from_millis(2));
                            config.monitor = before + 1;
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(DockConfig::load(&path).unwrap().monitor, 40);
    }

    #[test]
    fn update_process_worker() {
        let Some(path) = std::env::var_os("AEGIS_DOCK_TRANSACTION_TEST_PATH") else {
            return;
        };
        let root = PathBuf::from(std::env::var_os("AEGIS_DOCK_TRANSACTION_TEST_ROOT").unwrap());
        let id = std::env::var("AEGIS_DOCK_TRANSACTION_TEST_WORKER").unwrap();
        fs::write(root.join(format!("ready-{id}")), "ready").unwrap();
        let started = Instant::now();
        while !root.join("go").exists() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "process start barrier timed out"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        for _ in 0..10 {
            DockConfig::update(Path::new(&path), |config| {
                let before = config.monitor;
                std::thread::sleep(Duration::from_millis(5));
                config.monitor = before + 1;
            })
            .unwrap();
        }
    }

    #[test]
    fn update_serializes_two_racing_processes() {
        let dir = TestDir::new();
        let path = dir.0.join("config.toml");
        let mut children = Vec::new();
        for id in ["one", "two"] {
            children.push(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "config::tests::update_process_worker",
                        "--nocapture",
                    ])
                    .env("AEGIS_DOCK_TRANSACTION_TEST_PATH", &path)
                    .env("AEGIS_DOCK_TRANSACTION_TEST_ROOT", &dir.0)
                    .env("AEGIS_DOCK_TRANSACTION_TEST_WORKER", id)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
        }
        let started = Instant::now();
        while !(dir.0.join("ready-one").exists() && dir.0.join("ready-two").exists()) {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "child processes did not become ready"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::write(dir.0.join("go"), "start").unwrap();
        for child in children {
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "child failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        assert_eq!(DockConfig::load(&path).unwrap().monitor, 20);
    }

    #[test]
    fn update_times_out_without_running_callback_and_unlocks_after_panic() {
        let dir = TestDir::new();
        let path = dir.0.join("config.toml");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.0.join("config.toml.lock"))
            .unwrap();
        lock.lock().unwrap();
        let mut called = false;
        let started = Instant::now();
        let error = DockConfig::update(&path, |_| called = true).unwrap_err();
        assert!(
            matches!(error, ConfigError::Io(ref error) if error.kind() == io::ErrorKind::TimedOut)
        );
        assert!(!called);
        assert!(started.elapsed() >= Duration::from_millis(1900));
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(lock);
        let panic = std::panic::catch_unwind(|| {
            DockConfig::update(&path, |_| panic!("synthetic transaction panic"))
        });
        assert!(panic.is_err());
        let result = DockConfig::update(&path, |config| config.monitor = 7).unwrap();
        assert_eq!(result.monitor, 7);
    }

    #[test]
    fn update_preserves_malformed_file_and_releases_lock_on_load_error() {
        let dir = TestDir::new();
        let path = dir.0.join("config.toml");
        fs::write(&path, "malformed[[[").unwrap();
        let mut called = false;
        assert!(matches!(
            DockConfig::update(&path, |_| called = true),
            Err(ConfigError::Parse(_))
        ));
        assert!(!called);
        assert_eq!(fs::read_to_string(&path).unwrap(), "malformed[[[");
        fs::write(&path, "").unwrap();
        assert!(DockConfig::update(&path, |config| config.monitor = 3).is_ok());
    }

    #[test]
    fn migrate_legacy_file_copies_byte_for_byte_and_preserves_source() {
        let dir = TestDir::new();
        let legacy = dir.0.join("legacy").join("config.toml");
        let target = dir.0.join("AegisDock").join("config.toml");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        let payload = "version = 1\n[appearance.label]\nfont = \"JHJ Modern Sans\"\n";
        fs::write(&legacy, payload).unwrap();

        assert!(DockConfig::migrate_legacy_file(&legacy, &target).unwrap());
        assert_eq!(fs::read(&target).unwrap(), fs::read(&legacy).unwrap());
        assert!(legacy.is_file(), "legacy backup must remain untouched");

        // Second call must never overwrite an existing AegisDock config.
        fs::write(&target, "version = 1\nmonitor = 2\n").unwrap();
        assert!(!DockConfig::migrate_legacy_file(&legacy, &target).unwrap());
        assert_eq!(DockConfig::load(&target).unwrap().monitor, 2);

        // Legacy bundled font family name migrates seamlessly to Aegis prefix.
        let loaded_legacy = DockConfig::load(&legacy).unwrap();
        assert_eq!(loaded_legacy.appearance.label.font, "Aegis Modern Sans");
    }

    #[test]
    fn firewall_v03_fields_default_for_legacy_toml_and_clamp_ledger_days() {
        let mut legacy: DockConfig =
            toml::from_str("[firewall]\nshow_shield_pill = false\ngc_min_age_minutes = 45\n")
                .unwrap();
        assert!(!legacy.firewall.show_shield_pill);
        assert!(legacy.firewall.block_billing_media_api);
        assert!(legacy.firewall.block_model_weights);
        assert_eq!(legacy.firewall.ledger_days, 30);

        legacy.firewall.ledger_days = 2;
        legacy.validate();
        assert_eq!(legacy.firewall.ledger_days, 7);

        legacy.firewall.ledger_days = 365;
        legacy.validate();
        assert_eq!(legacy.firewall.ledger_days, 90);
    }
}
