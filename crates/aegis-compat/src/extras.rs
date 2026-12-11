use aegis_core::{config::DockConfig, skin::SkinSpec};
use std::collections::BTreeMap;

/// Original textual values, including unknown or currently unmodeled properties.
/// Names are ASCII-lowercased; values preserve Unicode and literal path syntax.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extras {
    /// All general values, not only unsupported ones.
    pub settings: BTreeMap<String, String>,
    /// All Icons values, including count and properties of skipped docklets.
    pub icon_values: BTreeMap<String, String>,
}

impl Extras {
    /// Original properties for one zero-based source item, with the index removed.
    pub fn item(&self, index: u32) -> BTreeMap<String, String> {
        let prefix = format!("{index}-");
        self.icon_values
            .iter()
            .filter_map(|(key, value)| {
                key.strip_prefix(&prefix)
                    .map(|key| (key.to_owned(), value.clone()))
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImportedSettings {
    pub config: DockConfig,
    pub extras: Extras,
}

/// Lossless parsed skin metadata. Sections/keys are ASCII-lowercased.
/// Unknown edge/blend/color keys remain available without inventing their semantics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkinExtras {
    pub background_sections: BTreeMap<String, BTreeMap<String, String>>,
    pub separator_sections: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImportedSkin {
    pub spec: SkinSpec,
    pub extras: SkinExtras,
}
