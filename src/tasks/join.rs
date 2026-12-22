//! The comparison of the task files with `TaskCache`. Pure: it does no I/O.

use std::collections::{BTreeMap, BTreeSet};

use forensic_rs::prelude::*;

use super::{CacheTask, TaskAction, TaskFile, fold};

/// One task file.
#[derive(Debug)]
pub struct FoundFile {
    /// `\Folder\Name`: the path below its `Tasks` folder.
    pub task_path: String,
    pub path: FPathBuf,
    /// `None`: the file is there and could not be read.
    pub task: Option<TaskFile>,
    pub sha256: Option<[u8; 32]>,
    /// In the Windows installation's own `System32\Tasks`, the tree `TaskCache` describes.
    pub standard: bool,
}

/// What is known about the standard tree and its registry, to say when absence means something.
#[derive(Debug, Default)]
pub struct StandardTree {
    pub present: bool,
    /// Task path prefixes of folders that could not be listed.
    pub unlisted: Vec<String>,
    /// Task path prefixes of `TaskCache\Tree` keys that could not be read.
    pub unlisted_registry: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskAnomaly {
    MissingFile,
    UnregisteredFile,
    MissingSd,
    IndexZero,
    OrphanTreeKey,
    OrphanTaskKey,
    ActionMismatch,
    FileHashMismatch,
    /// `missing_file`, `index_zero` and `orphan_tree_key` at once, with the `SD` in place: what
    /// Windows itself leaves behind on healthy hosts. There is no definition left to run.
    StaleTreeKey,
}

impl TaskAnomaly {
    pub fn name(self) -> &'static str {
        match self {
            Self::MissingFile => "missing_file",
            Self::UnregisteredFile => "unregistered_file",
            Self::MissingSd => "missing_sd",
            Self::IndexZero => "index_zero",
            Self::OrphanTreeKey => "orphan_tree_key",
            Self::OrphanTaskKey => "orphan_task_key",
            Self::ActionMismatch => "action_mismatch",
            Self::FileHashMismatch => "file_hash_mismatch",
            Self::StaleTreeKey => "stale_tree_key",
        }
    }
}

/// One task, from whichever sources have it.
#[derive(Debug)]
pub struct JoinedTask {
    pub task_path: String,
    pub file: Option<FoundFile>,
    pub cache: Option<CacheTask>,
    pub anomalies: Vec<TaskAnomaly>,
}

/// Task path prefixes, looked up by a path's own folders: a hostile source can have a great
/// many, so they are never compared one by one.
pub(super) struct Prefixes(BTreeSet<String>);

impl Prefixes {
    pub fn new(prefixes: &[String]) -> Self {
        Self(prefixes.iter().map(|p| fold(p)).collect())
    }

    /// Whether `path` is one of them or lies below one.
    pub fn covers(&self, path: &str) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let path = fold(path);
        self.0.contains("")
            || self.0.contains(&path)
            || path
                .match_indices('\\')
                .any(|(at, _)| self.0.contains(&path[..at]))
    }
}

/// Whether the two sides would run different things. `false` when one side can't say.
fn differ(file: &[TaskAction], registry: &[TaskAction]) -> bool {
    let undecoded = |a: &TaskAction| matches!(a, TaskAction::Other { .. });
    if file.iter().any(undecoded) || registry.iter().any(undecoded) {
        return false;
    }
    let same = |a: &TaskAction, b: &TaskAction| match (a, b) {
        (
            TaskAction::Exec {
                command: a,
                arguments: x,
                ..
            },
            TaskAction::Exec {
                command: b,
                arguments: y,
                ..
            },
        ) => a == b && x.as_deref().unwrap_or_default() == y.as_deref().unwrap_or_default(),
        (
            TaskAction::ComHandler { class_id: a, .. },
            TaskAction::ComHandler { class_id: b, .. },
        ) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    file.len() != registry.len() || !file.iter().zip(registry).all(|(a, b)| same(a, b))
}

/// Joins the standard tree's files with `TaskCache` by task path, ignoring case. Files from other
/// trees are tasks of their own, with no anomalies. `cache` is `None` when no registry can say.
/// Sorted by task path, then file path.
pub fn join(
    files: Vec<FoundFile>,
    cache: Option<Vec<CacheTask>>,
    tree: &StandardTree,
) -> Vec<JoinedTask> {
    let registry_known = cache.is_some();
    let mut out: Vec<JoinedTask> = Vec::new();
    // A case-sensitive copy can hold several files under one name.
    let mut by_path: BTreeMap<String, Vec<FoundFile>> = BTreeMap::new();
    for file in files {
        if file.standard {
            by_path.entry(fold(&file.task_path)).or_default().push(file);
        } else {
            out.push(JoinedTask {
                task_path: file.task_path.clone(),
                file: Some(file),
                cache: None,
                anomalies: Vec::new(),
            });
        }
    }
    let unlisted = Prefixes::new(&tree.unlisted);
    let unlisted_registry = Prefixes::new(&tree.unlisted_registry);
    let mut cache = cache.unwrap_or_default();
    // A `Tree` key takes the file before a `Tasks` key nothing points at.
    cache.sort_by_key(|task| task.orphan_task);
    let mut taken: BTreeSet<String> = BTreeSet::new();
    for task in cache {
        let key = fold(&task.path);
        // The file spelled as the registry spells it, when there are several.
        let file = by_path
            .get_mut(&key)
            .filter(|files| !files.is_empty())
            .map(|files| {
                let exact = files.iter().position(|f| f.task_path == task.path);
                files.remove(exact.unwrap_or(0))
            });
        let had_file = file.is_some() || taken.contains(&key);
        if file.is_some() {
            taken.insert(key);
        }
        let mut anomalies = Vec::new();
        if !had_file && tree.present && !unlisted.covers(&task.path) {
            anomalies.push(TaskAnomaly::MissingFile);
        }
        if !task.has_sd && !task.orphan_task {
            anomalies.push(TaskAnomaly::MissingSd);
        }
        if task.index == Some(0) {
            anomalies.push(TaskAnomaly::IndexZero);
        }
        if task.orphan_tree {
            anomalies.push(TaskAnomaly::OrphanTreeKey);
        }
        if task.orphan_task {
            anomalies.push(TaskAnomaly::OrphanTaskKey);
        }
        if let Some(file) = &file {
            if let (Some(xml), Some(registry)) = (&file.task, &task.actions)
                && differ(&xml.actions, registry)
            {
                anomalies.push(TaskAnomaly::ActionMismatch);
            }
            if let (Some(actual), Some(recorded)) = (&file.sha256, &task.hash)
                && recorded.len() == actual.len()
                && recorded[..] != actual[..]
            {
                anomalies.push(TaskAnomaly::FileHashMismatch);
            }
        }
        if task.has_sd && !task.orphan_task {
            let leftover = [
                TaskAnomaly::MissingFile,
                TaskAnomaly::IndexZero,
                TaskAnomaly::OrphanTreeKey,
            ];
            if anomalies == leftover {
                anomalies = vec![TaskAnomaly::StaleTreeKey];
            }
        }
        out.push(JoinedTask {
            task_path: task.path.clone(),
            file,
            cache: Some(task),
            anomalies,
        });
    }
    for file in by_path.into_values().flatten() {
        let mut anomalies = Vec::new();
        if registry_known && !unlisted_registry.covers(&file.task_path) {
            anomalies.push(TaskAnomaly::UnregisteredFile);
        }
        out.push(JoinedTask {
            task_path: file.task_path.clone(),
            file: Some(file),
            cache: None,
            anomalies,
        });
    }
    out.sort_by(|a, b| {
        let path = |t: &JoinedTask| t.file.as_ref().map(|f| f.path.clone());
        a.task_path
            .cmp(&b.task_path)
            .then_with(|| path(a).cmp(&path(b)))
    });
    out
}
