# AegisDock — core API contract (head-owned)

AegisDock is an original Windows application dock inspired by the *behavior* of
RocketDock. It is a clean-room re-creation:

- No RocketDock code, disassembly, decompiled output, icons, skins, images,
  help text or language strings are copied into this repository.
- RocketDock's on-disk formats (settings, skin .ini) may be *read at runtime*
  from the user's own installation for import/interoperability only
  (`aegis-compat`). Test fixtures must be synthetic, written by us.
- The default look is drawn procedurally or from assets we create ourselves.

## Workspace

| crate | kind | owner | purpose |
|---|---|---|---|
| `crates/aegis-core` | lib | worker t177 | config model, persistence, layout/zoom math, animation, skin spec types. Pure Rust, no Win32. Unit-tested. |
| `crates/aegis-compat` | lib (+example) | worker t175 | RocketDock settings/skin importer → `aegis-core` types. |
| `crates/aegis-app` | bin `jdock` | worker t176 | Win32 layered-window dock: rendering, input, shell icons, launching. |

Dependencies: `aegis-app -> aegis-core (+ aegis-compat)`, `aegis-compat -> aegis-core`.
Shared deps go through `[workspace.dependencies]` in the root `Cargo.toml` (head-owned;
ask the head to add an entry, or use a crate-local version if it is crate-specific).

## aegis-core public API (minimum; may be extended, not renamed)

```rust
pub mod config {
    pub enum Edge { Bottom, Top, Left, Right }                 // default Bottom
    pub enum Layering { AlwaysOnTop, Normal, Desktop }         // default AlwaysOnTop
    pub struct Insets { pub left: i32, pub top: i32, pub right: i32, pub bottom: i32 }

    pub enum ItemKind {
        Shortcut { target: String, args: String, workdir: String },
        Separator,
    }
    pub struct DockItem {
        pub id: u64,                 // stable, unique within config
        pub label: String,
        pub kind: ItemKind,
        pub icon: Option<std::path::PathBuf>, // explicit icon file (.ico/.png/.exe/.dll); None = from target
        pub icon_index: i32,
    }

    pub struct Behavior {
        pub autohide: bool, pub autohide_delay_ms: u32,
        pub layering: Layering,
        pub launch_animation: bool,
        pub show_running_indicator: bool,
        pub lock_items: bool,
    }

    pub struct Appearance {
        pub icon_size: u32,          // resting px (default 48)
        pub zoom_size: u32,          // max hovered px (default 96)
        pub zoom_width: f32,         // influence radius in icons (default 3.0)
        pub zoom_duration_ms: u32,   // ease in/out (default 150)
        pub spacing: i32,            // px between icons (default 6)
        pub edge_offset: i32,        // px from screen edge (default 0)
        pub centre_offset: i32,      // px shift along the edge (default 0)
        pub opacity: f32,            // 0..1 icon opacity (default 1.0)
        pub show_labels: bool,
        pub label_font: String, pub label_size: f32,
        pub skin: Option<String>,    // None = built-in procedural skin; Some(path or name)
    }

    pub struct DockConfig {
        pub version: u32,            // schema version, currently 1
        pub edge: Edge,
        pub monitor: u32,            // 0 = primary
        pub appearance: Appearance,
        pub behavior: Behavior,
        pub items: Vec<DockItem>,
    }

    impl DockConfig {
        pub fn default_path() -> std::path::PathBuf;   // %APPDATA%/AegisDock/config.toml
        pub fn load(path: &std::path::Path) -> Result<Self, ConfigError>;  // missing file => Ok(default)
        pub fn save(&self, path: &std::path::Path) -> Result<(), ConfigError>; // atomic (tmp + rename)
        pub fn add_item(&mut self, item_without_id: DockItem, at: Option<usize>) -> u64;
        pub fn remove_item(&mut self, id: u64) -> bool;
        pub fn move_item(&mut self, id: u64, to: usize) -> bool;
        pub fn validate(&mut self);  // clamp out-of-range values
    }
    pub enum ConfigError { Io(std::io::Error), Parse(String) }
}

pub mod layout {
    pub struct LayoutParams {
        pub icon_size: f32, pub zoom_size: f32, pub zoom_width: f32,
        pub spacing: f32, pub separator_size: f32,
    }
    pub struct ItemSlot { pub center: f32, pub size: f32 } // along the dock axis, px
    /// `kinds[i]` = true if separator. `cursor` = mouse position along the dock axis
    /// relative to the dock's resting start, None = not hovering. `zoom` 0..1 = animation progress.
    pub fn compute(params: &LayoutParams, kinds: &[bool], cursor: Option<f32>, zoom: f32) -> Vec<ItemSlot>;
    pub fn resting_length(params: &LayoutParams, kinds: &[bool]) -> f32;
    pub fn hit_test(slots: &[ItemSlot], pos: f32) -> Option<usize>;
}

pub mod anim {
    pub fn ease_out_cubic(t: f32) -> f32;
    pub struct Tween { /* from, to, start_ms, duration_ms */ }
    impl Tween { pub fn new(from: f32, to: f32, start_ms: u64, duration_ms: u32) -> Self;
                 pub fn value(&self, now_ms: u64) -> f32; pub fn done(&self, now_ms: u64) -> bool;
                 pub fn retarget(&mut self, to: f32, now_ms: u64); }
}

pub mod skin {
    pub struct SkinSpec {
        pub name: String,
        pub background: Option<std::path::PathBuf>, // 9-slice image
        pub slice: super::config::Insets,           // 9-slice border widths in source px
        pub outside: super::config::Insets,         // how far background extends beyond icon area
        pub separator: Option<std::path::PathBuf>,
        pub separator_slice: super::config::Insets,
        pub per_edge: bool,                          // true if images differ per dock edge
    }
}
```

## Contract v1.1 additions (fidelity with the user's RocketDock look)

Add to `config::Appearance` (all `#[serde(default)]`):

```rust
pub centre_offset_percent: f32,   // -100..100, position along edge as % (RocketDock-style); applied on top of centre_offset px
pub background_opacity: f32,      // 0..1 skin/background opacity (default 1.0)
pub zoom_opaque: bool,            // hovered icon drawn fully opaque even if opacity < 1
pub zoom_steps: u32,              // animation smoothness/speed hint (imported from RocketDock), 0 = use zoom_duration_ms
pub hover_effect: u32,            // 0 = none; other values reserved, documented in docs/analysis
pub activation_effect: u32,       // 0 = none, 1 = bounce, ... (documented in docs/analysis)
pub icon_quality: u32,            // resampling quality hint 0..n
pub label: LabelStyle,
```

```rust
pub struct LabelStyle {
    pub font: String,
    pub size: f32,            // UNIT: logical px at 96 DPI (DIP em size), NOT points. Renderer multiplies by monitor scale only. pub bold: bool, pub italic: bool,
    pub color: u32,           // 0xAARRGGBB
    pub outline_color: u32, pub outline_opacity: f32,
    pub shadow_color: u32,  pub shadow_opacity: f32,
}
```

Add to `config::Behavior`: `pub autohide_steps: u32, pub popup_delay_ms: u32, pub activate_on_hover: bool,
pub manage_windows: bool /* minimize-to-dock, later */, pub hotkey_toggle: Option<String>`.

v1.2: `Behavior.show_tray_icon: bool` (default true; aegis-app shows a tray icon with Settings/Exit),
`DockConfig.ui_language: String` (default "auto" = system; "ko", "en"). Start-with-Windows uses the
HKCU Run key directly (not stored in config).

Keep the older `label_font`/`label_size` fields as deprecated aliases that are filled from `label` on load.

All public types derive `Debug, Clone, PartialEq` and `serde::{Serialize, Deserialize}`
where meaningful, and implement `Default` with the defaults above.
