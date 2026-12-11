use aegis_core::config::{DockConfig, Edge};
use tiny_skia::Rect;
use windows::{
    core::*,
    Win32::{Foundation::*, System::Registry::*},
};

#[derive(Clone)]
pub struct Row {
    pub id: u32,
    pub text: &'static str,
    pub glyph: &'static str,
    pub checked: bool,
    pub enabled: bool,
    pub submenu: bool,
    pub separator: bool,
}

pub struct Model {
    pub root: Vec<Row>,
    pub edges: Vec<Row>,
    pub dark: bool,
    pub accent: [u8; 3],
}
impl Model {
    pub fn add_actions(&mut self, korean: bool, undo: bool, preview: bool) {
        self.root.insert(
            3,
            Row {
                id: 8,
                text: if korean {
                    "삭제한 항목 복구"
                } else {
                    "Undo remove item"
                },
                glyph: "\u{e7a7}",
                checked: false,
                enabled: undo,
                submenu: false,
                separator: false,
            },
        );
        self.root.insert(
            2,
            Row {
                id: 9,
                text: if korean {
                    "실행 창 미리보기"
                } else {
                    "Preview windows"
                },
                glyph: "\u{e7f4}",
                checked: false,
                enabled: preview,
                submenu: false,
                separator: false,
            },
        );
    }
    /// Insert the native AegisDock Firewall HUD entry right after Settings.
    pub fn add_firewall_action(&mut self, korean: bool) {
        let pos = self
            .root
            .iter()
            .position(|row| row.id == 7)
            .map(|i| i + 1)
            .unwrap_or(0);
        self.root.insert(
            pos,
            Row {
                id: 15,
                text: if korean {
                    "방화벽 HUD 열기"
                } else {
                    "Open Firewall HUD"
                },
                glyph: "\u{ea18}",
                checked: false,
                enabled: true,
                submenu: false,
                separator: false,
            },
        );
    }
    /// Recycle Bin items get an "Empty Recycle Bin" row at the top of the menu.
    pub fn add_recycle_action(&mut self, korean: bool, nonempty: bool) {
        self.root.insert(
            0,
            Row {
                id: 14,
                text: if korean {
                    "휴지통 비우기"
                } else {
                    "Empty Recycle Bin"
                },
                glyph: "\u{ea99}",
                checked: false,
                enabled: nonempty,
                submenu: false,
                separator: false,
            },
        );
        self.root.insert(
            1,
            Row {
                id: 0,
                text: "",
                glyph: "",
                checked: false,
                enabled: false,
                submenu: false,
                separator: true,
            },
        );
    }
    pub unsafe fn new(config: &DockConfig, selected: bool) -> Self {
        let korean = config.ui_language == "ko"
            || (config.ui_language == "auto"
                && (windows::Win32::Globalization::GetUserDefaultUILanguage() & 0x3ff == 0x12
                    || windows::Win32::Globalization::GetUserDefaultLangID() & 0x3ff == 0x12));
        Self::localized(config, selected, korean, dark_theme())
    }
    pub fn localized(config: &DockConfig, selected: bool, korean: bool, dark: bool) -> Self {
        let text = |en, ko| if korean { ko } else { en };
        let row = |id, text, glyph, checked, enabled, submenu| Row {
            id,
            text,
            glyph,
            checked,
            enabled,
            submenu,
            separator: false,
        };
        let separator = || Row {
            id: 0,
            text: "",
            glyph: "",
            checked: false,
            enabled: false,
            submenu: false,
            separator: true,
        };
        // Glyphs follow Microsoft's Segoe Fluent Icons code-point table.
        // https://learn.microsoft.com/windows/apps/design/iconography/segoe-fluent-icons-font
        let root = vec![
            row(7, text("Settings", "설정"), "\u{e713}", false, true, false),
            row(
                1,
                text("Open target folder", "대상 폴더 열기"),
                "\u{e8b7}",
                false,
                selected,
                false,
            ),
            row(
                2,
                text("Remove item", "항목 삭제"),
                "\u{e74d}",
                false,
                selected && !config.behavior.lock_items,
                false,
            ),
            separator(),
            row(
                3,
                text("Lock items", "항목 잠금"),
                "\u{e72e}",
                config.behavior.lock_items,
                true,
                false,
            ),
            row(
                0,
                text("Dock edge", "독 위치"),
                "\u{e745}",
                false,
                true,
                true,
            ),
            row(
                4,
                text("Automatically hide", "자동 숨기기"),
                "\u{e890}",
                config.behavior.autohide,
                true,
                false,
            ),
            separator(),
            row(
                5,
                text("Open config file", "설정 파일 열기"),
                "\u{e8a5}",
                false,
                true,
                false,
            ),
            row(
                6,
                text("Exit AegisDock", "AegisDock 종료"),
                "\u{e8bb}",
                false,
                true,
                false,
            ),
        ];
        let edges = vec![
            row(
                10,
                text("Bottom", "아래"),
                "\u{e74b}",
                config.edge == Edge::Bottom,
                true,
                false,
            ),
            row(
                11,
                text("Top", "위"),
                "\u{e74a}",
                config.edge == Edge::Top,
                true,
                false,
            ),
            row(
                12,
                text("Left", "왼쪽"),
                "\u{e72b}",
                config.edge == Edge::Left,
                true,
                false,
            ),
            row(
                13,
                text("Right", "오른쪽"),
                "\u{e72a}",
                config.edge == Edge::Right,
                true,
                false,
            ),
        ];
        Self {
            root,
            edges,
            dark,
            accent: unsafe { accent() },
        }
    }
}

pub struct Layout {
    pub width: i32,
    pub height: i32,
    pub root: Rect,
    pub edges: Rect,
    pub scale: f32,
}
impl Layout {
    pub fn preview(model: &Model, scale: f32) -> Self {
        let shadow = 16.0 * scale;
        let root =
            Rect::from_xywh(shadow, shadow, 280.0 * scale, height(&model.root, scale)).unwrap();
        let edges = Rect::from_xywh(
            root.right() + 4.0 * scale,
            root.top()
                + row_top(
                    &model.root,
                    model.root.iter().position(|row| row.submenu).unwrap_or(0),
                    scale,
                )
                - 6.0 * scale,
            168.0 * scale,
            height(&model.edges, scale),
        )
        .unwrap();
        Self {
            width: (edges.right() + shadow).ceil() as i32,
            height: (root.bottom().max(edges.bottom()) + shadow).ceil() as i32,
            root,
            edges,
            scale,
        }
    }
    pub fn hit(&self, rows: &[Row], panel: Rect, point: POINT) -> Option<usize> {
        if (point.x as f32) < panel.left() || point.x as f32 >= panel.right() {
            return None;
        }
        let y = point.y as f32 - panel.top();
        rows.iter()
            .enumerate()
            .find(|(index, row)| {
                !row.separator
                    && y >= row_top(rows, *index, self.scale)
                    && y < row_top(rows, *index, self.scale) + 36.0 * self.scale
            })
            .map(|(i, _)| i)
    }
}
pub fn row_top(rows: &[Row], index: usize, scale: f32) -> f32 {
    6.0 * scale
        + rows[..index]
            .iter()
            .map(|r| if r.separator { 9.0 } else { 36.0 })
            .sum::<f32>()
            * scale
}
pub fn height(rows: &[Row], scale: f32) -> f32 {
    row_top(rows, rows.len(), scale) + 6.0 * scale
}

pub unsafe fn dark_theme() -> bool {
    registry_number(
        w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
        w!("AppsUseLightTheme"),
        1,
    ) == 0
}
unsafe fn accent() -> [u8; 3] {
    let color = registry_number(
        w!("Software\\Microsoft\\Windows\\DWM"),
        w!("ColorizationColor"),
        0xff0078d4,
    );
    [
        ((color >> 16) & 255) as u8,
        ((color >> 8) & 255) as u8,
        (color & 255) as u8,
    ]
}
unsafe fn registry_number(key: PCWSTR, value: PCWSTR, default: u32) -> u32 {
    let mut result = default;
    let mut bytes = 4;
    let _ = RegGetValueW(
        HKEY_CURRENT_USER,
        key,
        value,
        RRF_RT_REG_DWORD,
        None,
        Some((&mut result as *mut u32).cast()),
        Some(&mut bytes),
    );
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn added_actions_keep_edge_submenu_aligned_and_reflect_availability() {
        for korean in [false, true] {
            let mut model = Model::localized(&DockConfig::default(), true, korean, false);
            model.add_actions(korean, true, false);
            assert!(model.root.iter().find(|row| row.id == 8).unwrap().enabled);
            assert!(!model.root.iter().find(|row| row.id == 9).unwrap().enabled);
            let submenu = model.root.iter().position(|row| row.submenu).unwrap();
            for scale in [1.0, 1.25, 2.0] {
                let layout = Layout::preview(&model, scale);
                assert_eq!(
                    layout.edges.top(),
                    layout.root.top() + row_top(&model.root, submenu, scale) - 6.0 * scale
                );
            }
        }
    }
    #[test]
    fn recycle_action_is_added_first_and_tracks_contents() {
        let mut model = Model::localized(&DockConfig::default(), true, true, false);
        let plain = model.root.len();
        model.add_recycle_action(true, false);
        assert_eq!(model.root.len(), plain + 2);
        assert_eq!(model.root[0].id, 14);
        assert_eq!(model.root[0].text, "휴지통 비우기");
        assert!(!model.root[0].enabled);
        assert!(model.root[1].separator);
    }
    #[test]
    fn localization_groups_and_hit_testing_match_the_popup_rows() {
        let model = Model::localized(&DockConfig::default(), true, true, true);
        let layout = Layout::preview(&model, 1.25);
        assert_eq!(model.root[0].text, "설정");
        assert_eq!(model.root.iter().filter(|r| r.separator).count(), 2);
        assert_eq!(
            layout.hit(&model.root, layout.root, POINT { x: 30, y: 35 }),
            Some(0)
        );
        let y = (layout.root.top() + row_top(&model.root, 3, 1.25) + 2.0) as i32;
        assert_eq!(
            layout.hit(&model.root, layout.root, POINT { x: 30, y }),
            None
        );
    }
    #[test]
    fn fluent_popup_previews_use_real_renderer_at_multiple_dpi_scales() {
        for (dark, korean, scale, name) in [
            (true, true, 1.25, "menu-ko-dark"),
            (false, true, 1.25, "menu-ko-light"),
            (true, false, 1.25, "menu-en-dark"),
            (false, false, 1.25, "menu-en-light"),
            (true, true, 2.0, "menu-ko-dark-200"),
        ] {
            let model = Model::localized(&DockConfig::default(), true, korean, dark);
            let layout = Layout::preview(&model, scale);
            let pix =
                unsafe { crate::popup_paint::render(&model, &layout, Some(5), Some(0), true) }
                    .unwrap();
            assert!(pix.pixels().iter().any(|p| p.alpha() > 240));
            assert_eq!(pix.pixel(0, 0).unwrap().alpha(), 0);
            if let Some(root) = std::env::var_os("AEGIS_DOCK_TEST_ARTIFACT_DIR") {
                let root = std::path::PathBuf::from(root);
                std::fs::create_dir_all(&root).unwrap();
                pix.save_png(root.join(format!("{name}-transparent.png")))
                    .unwrap();
                let mut background = tiny_skia::Pixmap::new(pix.width(), pix.height()).unwrap();
                background.fill(if dark {
                    tiny_skia::Color::from_rgba8(20, 22, 27, 255)
                } else {
                    tiny_skia::Color::from_rgba8(235, 238, 243, 255)
                });
                background.draw_pixmap(
                    0,
                    0,
                    pix.as_ref(),
                    &Default::default(),
                    tiny_skia::Transform::identity(),
                    None,
                );
                background
                    .save_png(root.join(format!("{name}.png")))
                    .unwrap();
            }
        }
    }
}
