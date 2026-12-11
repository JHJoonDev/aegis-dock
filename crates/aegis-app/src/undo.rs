//! Session-local deleted-item history, committed against the newest configuration.
//!
//! Call before removing anything from `local`. Both deletion and restoration rebase
//! pending app edits through the existing persistence merge under the disk lock.
//! Adopt a successful transaction into BOTH the app's working and saved configs.

use aegis_core::config::{ConfigError, DockConfig, DockItem};
use std::collections::VecDeque;
use std::fmt;
use std::path::{Path, PathBuf};

const DEFAULT_CAPACITY: usize = 32;

/// A committed change that the caller can use to refresh layout and menu state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoOutcome {
    /// This stable ID was removed and added to the undo history.
    Deleted { id: u64 },
    /// Actual committed ID and index; the original ID is retained when free.
    Restored { id: u64, index: usize },
}

/// The committed configuration, never a stale snapshot of unrelated settings.
#[derive(Debug)]
pub struct UndoTransaction {
    pub config: DockConfig,
    pub outcome: UndoOutcome,
}

/// A declined operation never consumes an undo entry or changes the destination.
#[derive(Debug)]
pub enum UndoError {
    Empty,
    Locked,
    MissingItem(u64),
    IdInUse(u64),
    CommandChanged(u64),
    DifferentConfig,
    Merge(String),
    Storage(ConfigError),
}

impl fmt::Display for UndoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "no deleted item to restore"),
            Self::Locked => write!(f, "dock items are locked"),
            Self::MissingItem(id) => write!(f, "dock item {id} no longer exists"),
            Self::IdInUse(id) => write!(f, "dock item ID {id} is already in use"),
            Self::CommandChanged(id) => write!(f, "dock item {id} command changed since selection"),
            Self::DifferentConfig => write!(f, "undo belongs to another configuration"),
            Self::Merge(error) => write!(f, "cannot merge pending edits: {error}"),
            Self::Storage(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for UndoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct Deletion {
    item: DockItem,
    // Nearest first. More distant neighbors survive concurrent neighbor removal.
    left: Vec<u64>,
    right: Vec<u64>,
    fallback: usize,
    path: PathBuf,
}

impl Deletion {
    fn capture(config: &DockConfig, index: usize, path: &Path) -> Self {
        Self {
            item: config.items[index].clone(),
            left: config.items[..index].iter().rev().map(|i| i.id).collect(),
            right: config.items[index + 1..].iter().map(|i| i.id).collect(),
            fallback: index,
            path: path.to_path_buf(),
        }
    }

    fn insertion_index(&self, config: &DockConfig) -> usize {
        // Preserve the remote ordering. Prefer the nearest surviving successor;
        // if neighbors were reordered concurrently, never rearrange them back.
        self.right
            .iter()
            .find_map(|id| config.items.iter().position(|i| i.id == *id))
            .or_else(|| {
                self.left
                    .iter()
                    .find_map(|id| config.items.iter().position(|i| i.id == *id).map(|i| i + 1))
            })
            .unwrap_or(self.fallback.min(config.items.len()))
    }
}

/// Bounded LIFO history owned by one running App; never serialized into settings.
#[derive(Debug)]
pub struct UndoHistory {
    records: VecDeque<Deletion>,
    capacity: usize,
}

impl Default for UndoHistory {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}

impl UndoHistory {
    /// Keep at most 1..=128 recent deletions (32 by default).
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            records: VecDeque::new(),
            capacity: capacity.clamp(1, 128),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn can_undo(&self) -> bool {
        !self.is_empty()
    }

    #[cfg(test)]
    fn peek(&self) -> Option<&DockItem> {
        self.records.back().map(|record| &record.item)
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.records.clear();
    }

    /// Delete by stable ID from a freshly rebased configuration, then record it.
    /// Do not optimistically remove from `local` before this call.
    pub fn delete(
        &mut self,
        path: &Path,
        base: &DockConfig,
        local: &DockConfig,
        id: u64,
    ) -> Result<UndoTransaction, UndoError> {
        if !local.items.iter().any(|item| item.id == id) {
            return Err(UndoError::MissingItem(id));
        }
        let (config, record) = transact(path, base, local, |latest, remote| {
            // The ordinary merge may re-ID a new local item after a concurrent
            // insertion. Never accidentally delete the remote owner of that ID.
            if !base.items.iter().any(|item| item.id == id)
                && remote.items.iter().any(|item| item.id == id)
            {
                return Err(UndoError::IdInUse(id));
            }
            // A stale menu can outlive delete-last/add-new in another writer.
            // Compare the pre-merge remote command against the saved baseline:
            // local merge changes must not mask reuse of the selected ID.
            if let (Some(original), Some(current)) = (
                base.items.iter().find(|item| item.id == id),
                remote.items.iter().find(|item| item.id == id),
            ) {
                if original.kind != current.kind {
                    return Err(UndoError::CommandChanged(id));
                }
            }
            if latest.behavior.lock_items {
                return Err(UndoError::Locked);
            }
            let index = latest
                .items
                .iter()
                .position(|item| item.id == id)
                .ok_or(UndoError::MissingItem(id))?;
            let record = Deletion::capture(latest, index, path);
            latest.items.remove(index);
            Ok(record)
        })?;
        self.records.push_back(record);
        if self.records.len() > self.capacity {
            self.records.pop_front();
        }
        Ok(UndoTransaction {
            config,
            outcome: UndoOutcome::Deleted { id },
        })
    }

    /// Restore only the last deleted item, keeping its original ID when free.
    /// If reused, preserve the foreign item and assign only the restored item a
    /// fresh ID. The transaction reports that actual ID after the save succeeds.
    pub fn restore(
        &mut self,
        path: &Path,
        base: &DockConfig,
        local: &DockConfig,
    ) -> Result<UndoTransaction, UndoError> {
        let record = self.records.back().ok_or(UndoError::Empty)?;
        if record.path.as_path() != path {
            return Err(UndoError::DifferentConfig);
        }
        let original_id = record.item.id;
        let (config, (id, index)) = transact(path, base, local, |latest, _remote| {
            if latest.behavior.lock_items {
                return Err(UndoError::Locked);
            }
            let index = record.insertion_index(latest);
            let id = if latest.items.iter().any(|item| item.id == original_id) {
                latest.add_item(record.item.clone(), Some(index))
            } else {
                latest.items.insert(index, record.item.clone());
                original_id
            };
            Ok((id, index))
        })?;
        self.records.pop_back();
        if id != original_id {
            // Earlier deletions can have used this restored item as an anchor.
            // Stop at an earlier deletion of the same ID: still older anchors
            // belong to that previous generation, not the item just restored.
            for previous in self.records.iter_mut().rev() {
                if previous.item.id == original_id {
                    break;
                }
                for neighbor in previous.left.iter_mut().chain(&mut previous.right) {
                    if *neighbor == original_id {
                        *neighbor = id;
                    }
                }
            }
        }
        Ok(UndoTransaction {
            config,
            outcome: UndoOutcome::Restored { id, index },
        })
    }
}

fn transact<T>(
    path: &Path,
    base: &DockConfig,
    local: &DockConfig,
    operation: impl FnOnce(&mut DockConfig, &DockConfig) -> Result<T, UndoError>,
) -> Result<(DockConfig, T), UndoError> {
    let mut outcome = None;
    let result = DockConfig::try_update(path, |latest| {
        let mutation = crate::persistence::merge(base, local, latest.clone())
            .map_err(UndoError::Merge)
            .and_then(|mut merged| {
                let value = operation(&mut merged, latest)?;
                *latest = merged;
                Ok(value)
            });
        match mutation {
            Ok(value) => {
                outcome = Some(Ok(value));
                Ok(())
            }
            Err(error) => {
                let diagnostic = error.to_string();
                outcome = Some(Err(error));
                Err(ConfigError::Rejected(diagnostic))
            }
        }
    });
    match (result, outcome) {
        (Ok(config), Some(Ok(value))) => Ok((config, value)),
        (Err(_), Some(Err(error))) => Err(error),
        (Err(error), _) => Err(UndoError::Storage(error)),
        (Ok(_), _) => unreachable!("successful transaction runs its callback exactly once"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::config::ItemKind;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        root: PathBuf,
        path: PathBuf,
        config: DockConfig,
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "aegis-undo-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            let path = root.join("config.toml");
            let mut config = DockConfig::default();
            for label in ["A", "B", "C", "D"] {
                config.add_item(
                    DockItem {
                        label: label.into(),
                        ..DockItem::default()
                    },
                    None,
                );
            }
            config.items[1].icon = Some(PathBuf::from("synthetic.ico"));
            config.items[1].icon_index = -7;
            config.items[1].open_running = Some(false);
            config.save(&path).unwrap();
            Self { root, path, config }
        }

        fn delete(&mut self, history: &mut UndoHistory, id: u64) {
            let tx = history
                .delete(&self.path, &self.config, &self.config, id)
                .unwrap();
            assert_eq!(tx.outcome, UndoOutcome::Deleted { id });
            self.config = tx.config;
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn ids(config: &DockConfig) -> Vec<u64> {
        config.items.iter().map(|item| item.id).collect()
    }

    #[test]
    fn restore_preserves_id_metadata_and_concurrent_local_remote_edits() {
        let mut fixture = Fixture::new();
        let original = fixture.config.items[1].clone();
        let mut history = UndoHistory::default();
        fixture.delete(&mut history, original.id);
        let base = fixture.config.clone();
        let mut local = base.clone();
        local.behavior.reserve_space = false;
        local.items[0].label = "local rename".into();
        DockConfig::update(&fixture.path, |remote| {
            remote.ui_language = "en".into();
            remote.items[0].icon = Some(PathBuf::from("remote.ico"));
            remote.items.insert(
                1,
                DockItem {
                    id: 99,
                    label: "remote addition".into(),
                    ..Default::default()
                },
            );
        })
        .unwrap();
        let tx = history.restore(&fixture.path, &base, &local).unwrap();
        let index = tx
            .config
            .items
            .iter()
            .position(|i| i.id == original.id)
            .unwrap();
        assert_eq!(
            tx.outcome,
            UndoOutcome::Restored {
                id: original.id,
                index
            }
        );
        assert_eq!(tx.config.items[index], original);
        assert_eq!(tx.config.ui_language, "en");
        assert!(!tx.config.behavior.reserve_space);
        assert_eq!(tx.config.items[0].label, "local rename");
        assert_eq!(
            tx.config.items[0].icon.as_deref(),
            Some(Path::new("remote.ico"))
        );
        assert!(tx.config.items.iter().any(|i| i.label == "remote addition"));
        assert!(!history.can_undo());
        assert_eq!(DockConfig::load(&fixture.path).unwrap(), tx.config);
    }

    #[test]
    fn deletion_records_the_latest_merged_item_not_the_stale_snapshot() {
        let fixture = Fixture::new();
        let mut history = UndoHistory::default();
        let id = fixture.config.items[1].id;
        let mut local = fixture.config.clone();
        local.items[1].icon_index = 42;
        DockConfig::update(&fixture.path, |remote| {
            remote.items[1].label = "renamed remotely".into();
            remote.items[1].icon = Some(PathBuf::from("remote-update.ico"));
            remote.items[1].open_running = Some(true);
            remote.appearance.spacing = 9;
        })
        .unwrap();
        let deleted = history
            .delete(&fixture.path, &fixture.config, &local, id)
            .unwrap();
        assert_eq!(history.peek().unwrap().label, "renamed remotely");
        assert_eq!(history.peek().unwrap().icon_index, 42);
        assert_eq!(
            history.peek().unwrap().icon.as_deref(),
            Some(Path::new("remote-update.ico"))
        );
        assert_eq!(history.peek().unwrap().open_running, Some(true));
        let restored = history
            .restore(&fixture.path, &deleted.config, &deleted.config)
            .unwrap();
        assert_eq!(restored.config.items[1].label, "renamed remotely");
        assert_eq!(restored.config.items[1].icon_index, 42);
        assert_eq!(restored.config.appearance.spacing, 9);
    }

    #[test]
    fn stale_delete_rejects_reused_highest_id_and_preserves_existing_undo() {
        let mut fixture = Fixture::new();
        fixture.config.items.last_mut().unwrap().kind = ItemKind::Shortcut {
            target: "original.exe".into(),
            args: "--old".into(),
            workdir: "project".into(),
        };
        fixture.config.save(&fixture.path).unwrap();
        let mut history = UndoHistory::default();
        fixture.delete(&mut history, 2);
        DockConfig::update(&fixture.path, |remote| {
            remote.remove_item(4);
            let id = remote.add_item(
                DockItem {
                    label: "foreign replacement".into(),
                    kind: ItemKind::Shortcut {
                        target: "foreign.exe".into(),
                        args: String::new(),
                        workdir: String::new(),
                    },
                    ..Default::default()
                },
                None,
            );
            assert_eq!(id, 4);
        })
        .unwrap();
        let bytes = fs::read(&fixture.path).unwrap();
        assert!(matches!(
            history.delete(&fixture.path, &fixture.config, &fixture.config, 4),
            Err(UndoError::CommandChanged(4))
        ));
        assert_eq!(fs::read(&fixture.path).unwrap(), bytes);
        assert_eq!(history.len(), 1);
        assert_eq!(history.peek().unwrap().id, 2);
        let tx = history
            .restore(&fixture.path, &fixture.config, &fixture.config)
            .unwrap();
        assert!(tx
            .config
            .items
            .iter()
            .any(|i| i.id == 4 && i.label == "foreign replacement"));
        assert_eq!(tx.config.items[1].label, "B");
    }

    #[test]
    fn stale_delete_rejects_each_changed_command_component_and_kind() {
        for component in 0..4 {
            let fixture = Fixture::new();
            DockConfig::update(&fixture.path, |remote| {
                remote.items[3].kind = match component {
                    0 => ItemKind::Shortcut {
                        target: "changed.exe".into(),
                        args: String::new(),
                        workdir: String::new(),
                    },
                    1 => ItemKind::Shortcut {
                        target: String::new(),
                        args: "--changed".into(),
                        workdir: String::new(),
                    },
                    2 => ItemKind::Shortcut {
                        target: String::new(),
                        args: String::new(),
                        workdir: "changed".into(),
                    },
                    _ => ItemKind::Separator,
                };
            })
            .unwrap();
            let bytes = fs::read(&fixture.path).unwrap();
            let mut history = UndoHistory::default();
            assert!(
                matches!(
                    history.delete(&fixture.path, &fixture.config, &fixture.config, 4),
                    Err(UndoError::CommandChanged(4))
                ),
                "component {component}"
            );
            assert_eq!(fs::read(&fixture.path).unwrap(), bytes);
            assert!(history.is_empty());
        }
    }

    #[test]
    fn surviving_neighbors_anchor_restore_without_reordering_remote_items() {
        let mut fixture = Fixture::new();
        let mut history = UndoHistory::default();
        fixture.delete(&mut history, 2);
        DockConfig::update(&fixture.path, |remote| {
            remote.remove_item(3);
            remote.move_item(4, 0);
        })
        .unwrap();
        let restored = history
            .restore(&fixture.path, &fixture.config, &fixture.config)
            .unwrap();
        // C is gone; the next surviving original successor D moved before A.
        assert_eq!(ids(&restored.config), vec![2, 4, 1]);
    }

    #[test]
    fn predecessor_and_index_fallbacks_never_resurrect_other_deleted_items() {
        let mut fixture = Fixture::new();
        let mut history = UndoHistory::default();
        fixture.delete(&mut history, 2);
        DockConfig::update(&fixture.path, |remote| {
            remote.items.retain(|i| i.id == 1);
        })
        .unwrap();
        let tx = history
            .restore(&fixture.path, &fixture.config, &fixture.config)
            .unwrap();
        assert_eq!(ids(&tx.config), vec![1, 2]);
        fixture.config = tx.config;
        fixture.delete(&mut history, 2);
        DockConfig::update(&fixture.path, |remote| remote.items.clear()).unwrap();
        let tx = history
            .restore(&fixture.path, &fixture.config, &fixture.config)
            .unwrap();
        assert_eq!(ids(&tx.config), vec![2]);
    }

    #[test]
    fn reused_id_preserves_foreign_item_and_failure_retains_record_for_retry() {
        let mut fixture = Fixture::new();
        let original = fixture.config.items[1].clone();
        let mut history = UndoHistory::default();
        fixture.delete(&mut history, 2);
        DockConfig::update(&fixture.path, |remote| {
            remote.items.push(DockItem {
                id: 2,
                label: "new owner of ID".into(),
                ..Default::default()
            });
            remote.appearance.icon_size = 80;
            remote.behavior.lock_items = true;
        })
        .unwrap();
        let bytes = fs::read(&fixture.path).unwrap();
        assert!(matches!(
            history.restore(&fixture.path, &fixture.config, &fixture.config),
            Err(UndoError::Locked)
        ));
        assert_eq!(history.len(), 1);
        assert_eq!(fs::read(&fixture.path).unwrap(), bytes);
        DockConfig::update(&fixture.path, |remote| {
            remote.behavior.lock_items = false;
        })
        .unwrap();
        let valid_bytes = fs::read(&fixture.path).unwrap();
        fs::write(&fixture.path, "malformed[[[").unwrap();
        assert!(matches!(
            history.restore(&fixture.path, &fixture.config, &fixture.config),
            Err(UndoError::Storage(_))
        ));
        assert_eq!(history.len(), 1);
        assert_eq!(history.peek().unwrap(), &original);
        fs::write(&fixture.path, valid_bytes).unwrap();
        let restored = history
            .restore(&fixture.path, &fixture.config, &fixture.config)
            .unwrap();
        assert_eq!(restored.config.items[1].label, "B");
        assert_eq!(restored.config.appearance.icon_size, 80);
        let actual_id = restored.config.items[1].id;
        assert_ne!(actual_id, original.id);
        assert_eq!(
            restored.outcome,
            UndoOutcome::Restored {
                id: actual_id,
                index: 1
            }
        );
        let mut expected = original;
        expected.id = actual_id;
        assert_eq!(restored.config.items[1], expected);
        let foreign = restored.config.items.iter().find(|i| i.id == 2).unwrap();
        assert_eq!(foreign.label, "new owner of ID");
        assert_eq!(history.len(), 0);
        assert_eq!(DockConfig::load(&fixture.path).unwrap(), restored.config);
    }

    #[test]
    fn delete_last_add_new_then_undo_restores_both_with_actual_returned_id() {
        let mut fixture = Fixture::new();
        let original = fixture.config.items.last().unwrap().clone();
        let mut history = UndoHistory::default();
        fixture.delete(&mut history, original.id);
        let current = DockConfig::update(&fixture.path, |remote| {
            let assigned = remote.add_item(
                DockItem {
                    label: "new item".into(),
                    ..Default::default()
                },
                None,
            );
            assert_eq!(assigned, original.id);
        })
        .unwrap();
        let foreign = current.items.last().unwrap().clone();
        let tx = history.restore(&fixture.path, &current, &current).unwrap();
        let UndoOutcome::Restored { id, index } = tx.outcome else {
            panic!("expected restore");
        };
        assert_ne!(id, original.id);
        let mut expected = original;
        expected.id = id;
        assert_eq!(tx.config.items[index], expected);
        assert!(tx.config.items.contains(&foreign));
        assert_eq!(tx.config.items.len(), 5);
        assert_eq!(
            ids(&tx.config)
                .into_iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            5
        );
        assert!(!history.can_undo());
    }

    #[test]
    fn restored_fresh_id_rebinds_older_deletions_to_the_original_neighbor() {
        let mut fixture = Fixture::new();
        let mut history = UndoHistory::default();
        fixture.delete(&mut history, 2);
        fixture.delete(&mut history, 3);
        DockConfig::update(&fixture.path, |remote| {
            remote.items.push(DockItem {
                id: 3,
                label: "foreign C ID".into(),
                ..Default::default()
            });
        })
        .unwrap();
        let c = history
            .restore(&fixture.path, &fixture.config, &fixture.config)
            .unwrap();
        let UndoOutcome::Restored { id: new_c_id, .. } = c.outcome else {
            panic!("expected restore");
        };
        assert_ne!(new_c_id, 3);
        let b = history
            .restore(&fixture.path, &c.config, &c.config)
            .unwrap();
        assert_eq!(ids(&b.config), vec![1, 2, new_c_id, 4, 3]);
        assert_eq!(b.config.items.last().unwrap().label, "foreign C ID");
    }

    #[test]
    fn neighbor_rebinding_keeps_distinct_generations_of_a_reused_id_separate() {
        let mut fixture = Fixture::new();
        let mut history = UndoHistory::default();
        fixture.delete(&mut history, 2);
        fixture.delete(&mut history, 3);
        fixture.config = DockConfig::update(&fixture.path, |remote| {
            remote.items.push(DockItem {
                id: 3,
                label: "X".into(),
                ..Default::default()
            });
        })
        .unwrap();
        fixture.delete(&mut history, 3);
        fixture.config = DockConfig::update(&fixture.path, |remote| {
            remote.items.push(DockItem {
                id: 3,
                label: "Y".into(),
                ..Default::default()
            });
        })
        .unwrap();
        for _ in 0..3 {
            let tx = history
                .restore(&fixture.path, &fixture.config, &fixture.config)
                .unwrap();
            fixture.config = tx.config;
        }
        let labels: Vec<_> = fixture
            .config
            .items
            .iter()
            .map(|i| i.label.as_str())
            .collect();
        assert_eq!(labels, vec!["A", "B", "C", "D", "X", "Y"]);
        assert!(history.is_empty());
    }

    #[test]
    fn failed_load_locked_and_wrong_path_do_not_consume_records() {
        let mut fixture = Fixture::new();
        let mut history = UndoHistory::default();
        fixture.delete(&mut history, 2);
        fs::write(&fixture.path, "malformed[[[").unwrap();
        assert!(matches!(
            history.restore(&fixture.path, &fixture.config, &fixture.config),
            Err(UndoError::Storage(_))
        ));
        assert_eq!(history.len(), 1);
        assert_eq!(fs::read_to_string(&fixture.path).unwrap(), "malformed[[[");
        fixture.config.save(&fixture.path).unwrap();
        DockConfig::update(&fixture.path, |remote| remote.behavior.lock_items = true).unwrap();
        let bytes = fs::read(&fixture.path).unwrap();
        assert!(matches!(
            history.restore(&fixture.path, &fixture.config, &fixture.config),
            Err(UndoError::Locked)
        ));
        assert_eq!(fs::read(&fixture.path).unwrap(), bytes);
        assert!(matches!(
            history.restore(
                &fixture.root.join("other.toml"),
                &fixture.config,
                &fixture.config
            ),
            Err(UndoError::DifferentConfig)
        ));
        assert_eq!(history.len(), 1);
    }

    #[test]
    fn missing_or_failed_delete_adds_no_history_and_preserves_file() {
        let fixture = Fixture::new();
        let mut history = UndoHistory::default();
        let bytes = fs::read(&fixture.path).unwrap();
        assert!(matches!(
            history.delete(&fixture.path, &fixture.config, &fixture.config, 999),
            Err(UndoError::MissingItem(999))
        ));
        assert_eq!(fs::read(&fixture.path).unwrap(), bytes);
        DockConfig::update(&fixture.path, |remote| remote.behavior.lock_items = true).unwrap();
        assert!(matches!(
            history.delete(&fixture.path, &fixture.config, &fixture.config, 2),
            Err(UndoError::Locked)
        ));
        assert!(!history.can_undo());
    }

    #[test]
    fn unsaved_addition_id_collision_cannot_delete_the_remote_owner() {
        let fixture = Fixture::new();
        let mut local = fixture.config.clone();
        let id = local.add_item(
            DockItem {
                label: "local new".into(),
                ..Default::default()
            },
            None,
        );
        DockConfig::update(&fixture.path, |remote| {
            remote.add_item(
                DockItem {
                    label: "remote new".into(),
                    ..Default::default()
                },
                None,
            );
        })
        .unwrap();
        let before = fs::read(&fixture.path).unwrap();
        let mut history = UndoHistory::default();
        assert!(matches!(
            history.delete(&fixture.path, &fixture.config, &local, id),
            Err(UndoError::IdInUse(_))
        ));
        assert_eq!(fs::read(&fixture.path).unwrap(), before);
        assert!(history.is_empty());
    }

    #[test]
    fn bounded_history_is_lifo_and_restores_separators_with_their_original_ids() {
        let mut fixture = Fixture::new();
        fixture.config.items[1].kind = ItemKind::Separator;
        fixture.config.save(&fixture.path).unwrap();
        let mut history = UndoHistory::with_capacity(2);
        for id in [1, 2, 3] {
            fixture.delete(&mut history, id);
        }
        assert_eq!(history.len(), 2);
        assert_eq!(history.peek().unwrap().id, 3);
        let tx = history
            .restore(&fixture.path, &fixture.config, &fixture.config)
            .unwrap();
        let tx = history
            .restore(&fixture.path, &tx.config, &tx.config)
            .unwrap();
        assert_eq!(ids(&tx.config), vec![2, 3, 4]);
        assert!(matches!(tx.config.items[0].kind, ItemKind::Separator));
        assert!(matches!(
            history.restore(&fixture.path, &tx.config, &tx.config),
            Err(UndoError::Empty)
        ));
        history.clear();
        assert!(history.is_empty());
    }
}
