//! `TaskCache`, the registry's copy of every task: `Tree` (by path) and `Tasks` (by GUID). Its binary
//! values are not documented by Microsoft; the layouts here come from public research.

use std::collections::{BTreeMap, BTreeSet};

use forensic_rs::prelude::*;

use super::{TaskAction, normalize_clsid};
use crate::bytes::{Bytes, filetime, utf16z};

const BASE: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache";
pub(crate) const MAX_DEPTH: usize = 32;
pub(crate) const MAX_TASKS: usize = 100_000;

/// The times in `DynamicInfo`, which Windows writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicInfo {
    pub registered: Option<ForensicTimestamp>,
    pub last_run: Option<ForensicTimestamp>,
    pub last_success: Option<ForensicTimestamp>,
}

pub fn parse_dynamic_info(bytes: &[u8]) -> ForensicResult<DynamicInfo> {
    let mut b = Bytes::new(bytes, "tasks.DynamicInfo");
    b.u32()?;
    let registered = filetime(b.u64()?);
    let last_run = filetime(b.u64()?);
    // Task state and last error.
    b.take(8)?;
    let last_success = if b.remaining() >= 8 {
        filetime(b.u64()?)
    } else {
        None
    };
    Ok(DynamicInfo {
        registered,
        last_run,
        last_success,
    })
}

fn counted<'a>(b: &mut Bytes<'a>) -> ForensicResult<&'a [u8]> {
    let len = b.u32()? as usize;
    if !len.is_multiple_of(2) {
        return Err(ForensicError::invalid_format(
            "tasks.Actions",
            format!("a UTF-16 string of {len} bytes"),
        ));
    }
    b.take(len)
}

fn string(b: &mut Bytes<'_>) -> ForensicResult<String> {
    counted(b).map(|s| utf16z(s).trim().to_string())
}

fn optional(b: &mut Bytes<'_>) -> ForensicResult<Option<String>> {
    string(b).map(|s| (!s.is_empty()).then_some(s))
}

fn clsid(b: &mut Bytes<'_>) -> ForensicResult<String> {
    let (a, c, d) = (b.u32()?, b.u16()?, b.u16()?);
    let rest = b.take(8)?;
    let hex = |part: &[u8]| part.iter().map(|x| format!("{x:02X}")).collect::<String>();
    Ok(normalize_clsid(&format!(
        "{a:08X}-{c:04X}-{d:04X}-{}-{}",
        hex(&rest[..2]),
        hex(&rest[2..])
    )))
}

/// The `Actions` value. E-mail and message box actions are named, and end the list: their size is
/// not decoded.
pub fn parse_actions(bytes: &[u8]) -> ForensicResult<Vec<TaskAction>> {
    let mut b = Bytes::new(bytes, "tasks.Actions");
    let version = b.u16()?;
    if !(1..=3).contains(&version) {
        return Err(ForensicError::invalid_version(
            "tasks.Actions",
            3,
            u32::from(version),
        ));
    }
    if version >= 2 {
        counted(&mut b)?;
    }
    let mut out = Vec::new();
    while b.remaining() > 0 {
        let magic = b.u16()?;
        // The action's id.
        counted(&mut b)?;
        match magic {
            0x6666 => {
                let command = string(&mut b)?;
                let arguments = optional(&mut b)?;
                let working_dir = optional(&mut b)?;
                if version >= 3 {
                    b.u16()?;
                }
                out.push(TaskAction::Exec {
                    command,
                    arguments,
                    working_dir,
                });
            }
            0x7777 => {
                let class_id = clsid(&mut b)?;
                let data = optional(&mut b)?;
                out.push(TaskAction::ComHandler { class_id, data });
            }
            0x8888 | 0x9999 => {
                let kind = if magic == 0x8888 {
                    "SendEmail"
                } else {
                    "ShowMessage"
                };
                out.push(TaskAction::Other { kind: kind.into() });
                break;
            }
            other => {
                return Err(ForensicError::invalid_format(
                    "tasks.Actions",
                    format!("unknown action type {other:#06x}"),
                ));
            }
        }
    }
    Ok(out)
}

/// One task as `TaskCache` has it.
#[derive(Debug)]
pub struct CacheTask {
    /// `\Folder\Name`.
    pub path: String,
    pub guid: Option<String>,
    pub author: Option<String>,
    pub hash: Option<Vec<u8>>,
    pub actions: Option<Vec<TaskAction>>,
    pub dynamic: Option<DynamicInfo>,
    pub has_sd: bool,
    pub index: Option<u32>,
    /// The `Tree` key's `Id` names no `Tasks` key.
    pub orphan_tree: bool,
    /// No `Tree` key at the task's path points back to this `Tasks` key.
    pub orphan_task: bool,
    /// The registry key the record comes from.
    pub key: String,
    pub key_last_write: Option<ForensicTimestamp>,
}

#[derive(Debug, Default)]
pub struct TaskCache {
    pub tasks: Vec<CacheTask>,
    pub errors: Vec<ForensicError>,
    /// Task path prefixes whose `Tree` keys could not all be read: nothing under them can be
    /// called unregistered.
    pub unlisted: Vec<String>,
}

type Values = Vec<(RegString, RegValue)>;

fn value<'a>(values: &'a Values, name: &str) -> Option<&'a RegValue> {
    values
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

/// A typed value: absent is `None`; a wrong type is `None` and an error.
fn typed<T>(
    key: &str,
    values: &Values,
    name: &str,
    errors: &mut Vec<ForensicError>,
    read: impl FnOnce(&RegValue) -> Option<ForensicResult<T>>,
) -> Option<T> {
    match read(value(values, name)?) {
        Some(Ok(out)) => Some(out),
        Some(Err(e)) => {
            errors.push(e.with_path(format!(r"{key}\{name}")));
            None
        }
        None => {
            errors.push(ForensicError::registry_invalid_type(
                "another type",
                format!(r"{key}\{name}"),
            ));
            None
        }
    }
}

fn text(value: &RegValue) -> Option<ForensicResult<String>> {
    match value {
        RegValue::SZ(s) | RegValue::ExpandSZ(s) => Some(Ok(s.as_str().to_string())),
        _ => None,
    }
}

fn binary(value: &RegValue) -> Option<ForensicResult<&[u8]>> {
    match value {
        RegValue::Binary(b) => Some(Ok(b)),
        _ => None,
    }
}

/// What a `Tasks\{GUID}` key holds.
#[derive(Default)]
struct Definition {
    path: Option<String>,
    author: Option<String>,
    hash: Option<Vec<u8>>,
    actions: Option<Vec<TaskAction>>,
    dynamic: Option<DynamicInfo>,
    last_write: Option<ForensicTimestamp>,
}

fn definition(key: &str, values: &Values, errors: &mut Vec<ForensicError>) -> Definition {
    Definition {
        path: typed(key, values, "Path", errors, text),
        author: typed(key, values, "Author", errors, text),
        hash: typed(key, values, "Hash", errors, |v| {
            binary(v).map(|b| b.map(<[u8]>::to_vec))
        }),
        actions: typed(key, values, "Actions", errors, |v| {
            binary(v).map(|b| b.and_then(parse_actions))
        }),
        dynamic: typed(key, values, "DynamicInfo", errors, |v| {
            binary(v).map(|b| b.and_then(parse_dynamic_info))
        }),
        last_write: None,
    }
}

/// A `Tree` key that names a task.
struct TreeEntry {
    path: String,
    guid: String,
    has_sd: bool,
    index: Option<u32>,
    last_write: Option<ForensicTimestamp>,
}

/// Every subkey name of `key`; `false` when some could not be read.
fn children<T: Registry + ?Sized>(
    key: &forensic_rs::traits::registry::RegKey<'_, T>,
    errors: &mut Vec<ForensicError>,
) -> (Vec<forensic_rs::traits::registry::KeyEntry>, bool) {
    let iter = match key.keys_iter() {
        Ok(iter) => iter,
        Err(e) => {
            errors.push(e);
            return (Vec::new(), false);
        }
    };
    let mut out = Vec::new();
    let mut complete = true;
    for entry in iter {
        match entry {
            Ok(entry) => out.push(entry),
            Err(e) => {
                complete = false;
                errors.push(e);
            }
        }
        if out.len() > MAX_TASKS {
            complete = false;
            errors.push(ForensicError::limit_exceeded(
                "tasks.TaskCache",
                LimitExceeded::EntriesPerContainer {
                    at: out.len() as u64,
                    max: MAX_TASKS as u64,
                },
            ));
            break;
        }
    }
    (out, complete)
}

fn walk_tree<T: Registry + ?Sized>(
    key: &forensic_rs::traits::registry::RegKey<'_, T>,
    path: &str,
    depth: usize,
    max: usize,
    found: &mut Vec<TreeEntry>,
    cache: &mut TaskCache,
) {
    let (entries, complete) = children(key, &mut cache.errors);
    if !complete {
        cache.unlisted.push(path.to_string());
    }
    for entry in entries {
        if found.len() >= max {
            // Everything from here on is unread: say so once, and claim nothing about it.
            if !cache.unlisted.iter().any(String::is_empty) {
                cache.unlisted.push(String::new());
                cache.errors.push(ForensicError::limit_exceeded(
                    "tasks.TaskCache",
                    LimitExceeded::EntriesPerContainer {
                        at: max as u64 + 1,
                        max: max as u64,
                    },
                ));
            }
            return;
        }
        let child_path = format!(r"{path}\{}", entry.name.as_str());
        let child = match key.open_entry(&entry) {
            Ok(child) => child,
            Err(e) => {
                cache.errors.push(e);
                cache.unlisted.push(child_path);
                continue;
            }
        };
        match child.values() {
            Ok(values) => {
                let full = format!(r"{BASE}\Tree{child_path}");
                let id = typed(&full, &values, "Id", &mut cache.errors, text);
                if id.is_none() && value(&values, "Id").is_some() {
                    cache.unlisted.push(child_path.clone());
                }
                if let Some(guid) = id {
                    let index = typed(&full, &values, "Index", &mut cache.errors, |v| match v {
                        RegValue::DWord(v) => Some(Ok(*v)),
                        _ => None,
                    });
                    found.push(TreeEntry {
                        path: child_path.clone(),
                        guid,
                        has_sd: value(&values, "SD").is_some(),
                        index,
                        last_write: entry.last_write,
                    });
                }
            }
            Err(e) => {
                cache.errors.push(e);
                cache.unlisted.push(child_path.clone());
            }
        }
        if depth < MAX_DEPTH {
            walk_tree(&child, &child_path, depth + 1, max, found, cache);
        } else if child.keys().map_or(true, |keys| !keys.is_empty()) {
            cache.errors.push(too_deep(&child_path));
            cache.unlisted.push(child_path);
        }
    }
}

/// A folder below the depth that is read.
pub(crate) fn too_deep(path: &str) -> ForensicError {
    ForensicError::limit_exceeded(
        "tasks.folders",
        LimitExceeded::NestingDepth {
            at: MAX_DEPTH as u32 + 1,
            max: MAX_DEPTH as u32,
        },
    )
    .with_path(path.to_string())
}

/// Reads `TaskCache`. `Ok(None)`: the registry has no such key, so it says nothing about any task.
/// An error: the key is there but `Tree` or `Tasks` can't be opened.
pub fn read_task_cache(registry: &dyn Registry) -> ForensicResult<Option<TaskCache>> {
    read_capped(registry, MAX_TASKS)
}

fn read_capped(registry: &dyn Registry, max: usize) -> ForensicResult<Option<TaskCache>> {
    let base = match registry.key(BASE) {
        Ok(base) => base,
        Err(e) if e.is_registry_not_found() => return Ok(None),
        Err(e) => return Err(e),
    };
    let tree = base.open("Tree")?;
    let tasks = base.open("Tasks")?;
    let mut cache = TaskCache::default();

    let mut definitions: BTreeMap<String, (String, Definition)> = BTreeMap::new();
    // GUIDs whose key is there but unreadable: their `Tree` keys are not orphans.
    let mut unreadable = BTreeSet::new();
    let (entries, complete) = children(&tasks, &mut cache.errors);
    for entry in entries {
        let guid = entry.name.as_str().to_string();
        let opened = tasks
            .open_entry(&entry)
            .and_then(|key| key.values().map(|values| (key, values)));
        match opened {
            Ok((_key, values)) => {
                let full = format!(r"{BASE}\Tasks\{guid}");
                let mut found = definition(&full, &values, &mut cache.errors);
                found.last_write = entry.last_write;
                definitions.insert(guid.to_ascii_lowercase(), (guid, found));
            }
            Err(e) => {
                cache.errors.push(e);
                unreadable.insert(guid.to_ascii_lowercase());
            }
        }
    }

    let mut found = Vec::new();
    walk_tree(&tree, "", 1, max, &mut found, &mut cache);
    // Which paths point at each GUID.
    let mut pointed: BTreeSet<(String, String)> = BTreeSet::new();
    for entry in found {
        let guid = entry.guid.to_ascii_lowercase();
        pointed.insert((guid.clone(), entry.path.to_ascii_lowercase()));
        let definition = definitions.get(&guid).map(|d| &d.1);
        let orphan_tree = definition.is_none() && complete && !unreadable.contains(&guid);
        cache.tasks.push(CacheTask {
            key: format!(r"{BASE}\Tree{}", entry.path),
            path: entry.path,
            guid: Some(entry.guid),
            author: definition.and_then(|d| d.author.clone()),
            hash: definition.and_then(|d| d.hash.clone()),
            actions: definition.and_then(|d| d.actions.clone()),
            dynamic: definition.and_then(|d| d.dynamic.clone()),
            has_sd: entry.has_sd,
            index: entry.index,
            orphan_tree,
            orphan_task: false,
            key_last_write: entry.last_write,
        });
    }
    for (lower, (guid, definition)) in definitions {
        let path = definition
            .path
            .clone()
            .unwrap_or_else(|| format!(r"\{guid}"));
        let folded = path.to_ascii_lowercase();
        let hidden_from_us = cache
            .unlisted
            .iter()
            .any(|prefix| folded.starts_with(&prefix.to_ascii_lowercase()));
        if pointed.contains(&(lower, folded)) {
            continue;
        }
        // Under a path whose Tree keys weren't read, this key may well be pointed at: it is
        // reported, with nothing claimed about the Tree key nobody saw.
        cache.tasks.push(CacheTask {
            key: format!(r"{BASE}\Tasks\{guid}"),
            path,
            guid: Some(guid),
            author: definition.author,
            hash: definition.hash,
            actions: definition.actions,
            dynamic: definition.dynamic,
            // With no Tree key there is no SD to hold; with an unread one, none is claimed
            // missing.
            has_sd: hidden_from_us,
            index: None,
            orphan_tree: false,
            orphan_task: !hidden_from_us,
            key_last_write: definition.last_write,
        });
    }
    Ok(Some(cache))
}

#[cfg(test)]
mod tests {
    use forensic_rs::prelude::testing::TestingRegistry;

    use super::*;

    #[test]
    fn stopping_at_the_task_limit_is_said() {
        let mut reg = TestingRegistry::empty();
        reg.add_key(&format!(r"{BASE}\Tasks"));
        for name in ["a", "b", "c"] {
            reg.add_value(
                &format!(r"{BASE}\Tree\{name}"),
                "Id",
                RegValue::new_sz(name),
            );
        }
        let cache = read_capped(&reg, 2).unwrap().unwrap();
        assert!(
            cache.errors.iter().any(|e| e.limit().is_some()),
            "{:?}",
            cache.errors
        );
        assert_eq!(cache.unlisted, [""]);
    }
}
