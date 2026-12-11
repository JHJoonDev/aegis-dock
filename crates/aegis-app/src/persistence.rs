use aegis_core::config::{DockConfig, DockItem};
use std::collections::{HashMap, HashSet};

/// Rebase only this window's edits onto the newest disk configuration.
pub fn merge(
    base: &DockConfig,
    local: &DockConfig,
    mut remote: DockConfig,
) -> Result<DockConfig, String> {
    let items = merge_items(base, local, &mut remote)?;
    let mut before = toml::Value::try_from(base).map_err(|e| e.to_string())?;
    let mut after = toml::Value::try_from(local).map_err(|e| e.to_string())?;
    let mut latest = toml::Value::try_from(remote).map_err(|e| e.to_string())?;
    for value in [&mut before, &mut after, &mut latest] {
        if let Some(table) = value.as_table_mut() {
            table.remove("items");
        }
    }
    merge_value(&before, &after, &mut latest);
    let mut result: DockConfig = latest
        .try_into()
        .map_err(|e: toml::de::Error| e.to_string())?;
    result.items = items;
    result.validate();
    Ok(result)
}

fn merge_value(base: &toml::Value, local: &toml::Value, remote: &mut toml::Value) {
    if base == local {
        return;
    }
    if let (Some(before), Some(after), Some(latest)) =
        (base.as_table(), local.as_table(), remote.as_table_mut())
    {
        for key in before.keys().chain(after.keys()).collect::<HashSet<_>>() {
            if before.get(key) == after.get(key) {
                continue;
            }
            match (before.get(key), after.get(key), latest.get_mut(key)) {
                (Some(b), Some(l), Some(r)) => merge_value(b, l, r),
                (_, Some(l), _) => {
                    latest.insert(key.clone(), l.clone());
                }
                (_, None, _) => {
                    latest.remove(key);
                }
            }
        }
    } else {
        *remote = local.clone();
    }
}

fn merge_items(
    base: &DockConfig,
    local: &DockConfig,
    remote: &mut DockConfig,
) -> Result<Vec<DockItem>, String> {
    if base.items == local.items {
        return Ok(remote.items.clone());
    }
    let before: HashSet<_> = base.items.iter().map(|i| i.id).collect();
    let after: HashSet<_> = local.items.iter().map(|i| i.id).collect();
    remote
        .items
        .retain(|item| !before.contains(&item.id) || after.contains(&item.id));
    let mut mapped = HashMap::new();
    let mut added = false;
    for (index, item) in local.items.iter().enumerate() {
        if let Some(original) = base.items.iter().find(|i| i.id == item.id) {
            if item != original {
                if let Some(target) = remote.items.iter_mut().find(|i| i.id == item.id) {
                    let mut value = toml::Value::try_from(&*target).map_err(|e| e.to_string())?;
                    merge_value(
                        &toml::Value::try_from(original).map_err(|e| e.to_string())?,
                        &toml::Value::try_from(item).map_err(|e| e.to_string())?,
                        &mut value,
                    );
                    *target = value
                        .try_into()
                        .map_err(|e: toml::de::Error| e.to_string())?;
                }
            }
        } else {
            if remote.items.iter().any(|i| i == item) {
                continue;
            }
            let mut item = item.clone();
            let old_id = item.id;
            if remote.items.iter().any(|i| i.id == item.id) {
                item.id = 0;
            }
            let assigned = remote.add_item(item, Some(index));
            mapped.insert(old_id, assigned);
            added = true;
        }
    }
    let before_order: Vec<_> = base
        .items
        .iter()
        .filter(|i| after.contains(&i.id))
        .map(|i| i.id)
        .collect();
    let after_order: Vec<_> = local
        .items
        .iter()
        .filter(|i| before.contains(&i.id))
        .map(|i| i.id)
        .collect();
    if added || before_order != after_order {
        let order: Vec<_> = local
            .items
            .iter()
            .filter_map(|item| {
                remote
                    .items
                    .iter()
                    .find(|i| i.id == *mapped.get(&item.id).unwrap_or(&item.id))
                    .cloned()
            })
            .collect();
        let ids: HashSet<_> = order.iter().map(|item| item.id).collect();
        let mut order = order.into_iter();
        for item in &mut remote.items {
            if ids.contains(&item.id) {
                *item = order.next().unwrap();
            }
        }
    }
    Ok(remote.items.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_settings_and_stale_app_writers_preserve_both_changes() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("aegis-app-writers-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("config.toml");
        let base = DockConfig::default();
        base.save(&path).unwrap();
        let mut app = crate::app::App::new(base, path.clone());
        let other_path = path.clone();
        let settings = std::thread::spawn(move || {
            for _ in 0..20 {
                DockConfig::update(&other_path, |latest| latest.appearance.centre_offset += 1)
                    .unwrap();
            }
        });
        for i in 0..20 {
            app.config.behavior.lock_items = i % 2 == 0;
            app.save();
        }
        settings.join().unwrap();
        app.config.behavior.lock_items = true;
        app.save();
        let result = DockConfig::load(&path).unwrap();
        assert_eq!(result.appearance.centre_offset, 20);
        assert!(result.behavior.lock_items);
        drop(app);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(root.join("config.toml.lock")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
    fn item(label: &str) -> DockItem {
        DockItem {
            label: label.into(),
            ..Default::default()
        }
    }
    #[test]
    fn concurrent_edits_to_different_fields_of_one_item_survive() {
        let mut base = DockConfig::default();
        base.add_item(item("first"), None);
        let mut local = base.clone();
        let mut remote = base.clone();
        local.items[0].label = "renamed here".into();
        remote.items[0].icon = Some("updated elsewhere.png".into());
        let result = merge(&base, &local, remote).unwrap();
        assert_eq!(result.items[0].label, "renamed here");
        assert_eq!(
            result.items[0].icon.as_deref(),
            Some(std::path::Path::new("updated elsewhere.png"))
        );
    }
    #[test]
    fn unrelated_remote_settings_survive_local_toggle() {
        let base = DockConfig::default();
        let mut local = base.clone();
        let mut remote = base.clone();
        local.behavior.lock_items = true;
        remote.appearance.icon_size = 84;
        remote.ui_language = "ko".into();
        let result = merge(&base, &local, remote).unwrap();
        assert!(result.behavior.lock_items);
        assert_eq!(result.appearance.icon_size, 84);
        assert_eq!(result.ui_language, "ko");
    }
    #[test]
    fn concurrent_additions_with_the_same_id_are_both_retained() {
        let mut base = DockConfig::default();
        base.add_item(item("existing"), None);
        let mut local = base.clone();
        let mut remote = base.clone();
        local.add_item(item("local"), None);
        remote.add_item(item("remote"), None);
        let result = merge(&base, &local, remote).unwrap();
        assert_eq!(result.items.len(), 3);
        assert_eq!(
            result
                .items
                .iter()
                .map(|i| i.id)
                .collect::<HashSet<_>>()
                .len(),
            3
        );
        assert!(result.items.iter().any(|i| i.label == "local"));
        assert!(result.items.iter().any(|i| i.label == "remote"));
    }
    #[test]
    fn local_removal_preserves_remote_addition_and_remote_item_edit() {
        let mut base = DockConfig::default();
        let first = base.add_item(item("first"), None);
        base.add_item(item("second"), None);
        let mut local = base.clone();
        let mut remote = base.clone();
        local.remove_item(first);
        remote.items[1].label = "edited elsewhere".into();
        remote.add_item(item("new remote"), None);
        let result = merge(&base, &local, remote).unwrap();
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.items[0].label, "edited elsewhere");
        assert_eq!(result.items[1].label, "new remote");
    }
}
