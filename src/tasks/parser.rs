//! [`ScheduledTasksParserFactory`]: one record per task, from its file and `TaskCache`.

use forensic_rs::dictionary;
use forensic_rs::prelude::*;
use sha2::{Digest, Sha256};

use super::cache::{MAX_TASKS, too_deep};
use super::xml::MAX_FILE;
use super::{
    FoundFile, JoinedTask, StandardTree, TaskAction, TaskAnomaly, join, parse_task_xml,
    read_task_cache,
};
use crate::locate::{canonical, is_windows_volume, read_bounded, resolve_dirs};

/// The ForensicArtifacts definition of the task files. A pipeline locks its inputs by it; the
/// parser finds its files itself, as the definition's legacy `.job` half is not read.
pub const DEFINITION: &str = "WindowsScheduledTasks";

/// Deep enough for `<collection>/<host>/C/Windows.old/Windows/System32/Tasks`.
const SEARCH_DEPTH: u32 = 10;
/// The deepest folder below a `Tasks` folder that is read.
const TREE_DEPTH: usize = super::cache::MAX_DEPTH;

pub const FIELDS: &[FieldSpec] = &[
    FieldSpec::required(dictionary::EVENT_ACTION, FieldType::Text),
    FieldSpec::required(dictionary::ARTIFACT_PATH, FieldType::Text),
    FieldSpec::required("task.path", FieldType::Text),
    FieldSpec::required("task.name", FieldType::Text),
    FieldSpec::required("task.sources", FieldType::Array),
    FieldSpec::optional(dictionary::TIMESTAMP, FieldType::Date),
    FieldSpec::optional(dictionary::ARTIFACT_LOCATED_BY, FieldType::Text),
    FieldSpec::optional(dictionary::PROCESS_COMMAND_LINE, FieldType::Text),
    FieldSpec::optional(dictionary::REGISTRY_PATH, FieldType::Text),
    FieldSpec::optional("task.guid", FieldType::Text),
    FieldSpec::optional("task.author", FieldType::Text),
    FieldSpec::optional("task.user", FieldType::Text),
    FieldSpec::optional("task.run_level", FieldType::Text),
    FieldSpec::optional("task.enabled", FieldType::Bool),
    FieldSpec::optional("task.hidden", FieldType::Bool),
    FieldSpec::optional("task.actions", FieldType::Array),
    FieldSpec::optional("task.xml.actions", FieldType::Array),
    FieldSpec::optional("task.registry.actions", FieldType::Array),
    FieldSpec::optional("task.triggers", FieldType::Array),
    // The XML `Date`, which the task's creator controls.
    FieldSpec::optional("task.registration_date", FieldType::Text),
    FieldSpec::optional("task.registered", FieldType::Date),
    FieldSpec::optional("task.last_run", FieldType::Date),
    FieldSpec::optional("task.last_success", FieldType::Date),
    FieldSpec::optional("task.anomalies", FieldType::Array),
];

/// Emits one record per task, joining the files of `System32\Tasks` with the registry's
/// `TaskCache` and flagging where they disagree. `@timestamp` is the registration time the
/// registry recorded.
pub struct ScheduledTasksParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for ScheduledTasksParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.scheduled_tasks",
                "Scheduled tasks",
                "Scheduled tasks from their XML files and the TaskCache registry keys, with \
                 hidden and tampered tasks flagged",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::ScheduledTasks)])
            .with_fields(FIELDS)
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(
                DEFINITION,
            ))]),
        }
    }
}

impl ScheduledTasksParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

/// The task files read so far, and what got in the way.
#[derive(Default)]
struct Collected {
    cancellation: CancellationToken,
    files: Vec<FoundFile>,
    errors: Vec<ForensicError>,
    /// The limit on files was reported.
    full: bool,
    /// The standard tree was found by searching.
    searched: bool,
}

impl Collected {
    /// Reads every file below `folder`. `unlisted` gets the task path prefixes it could not see.
    fn tree(
        &mut self,
        fs: &dyn FileSystem,
        folder: &FPath,
        task_path: &str,
        depth: usize,
        standard: bool,
        unlisted: &mut Vec<String>,
    ) {
        let entries = match fs.read_dir(folder) {
            Ok(entries) => entries,
            Err(e) => {
                self.errors.push(e.with_path(folder.to_string()));
                unlisted.push(task_path.to_string());
                return;
            }
        };
        for entry in entries {
            if self.cancellation.is_cancelled() {
                return;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    self.errors.push(e);
                    unlisted.push(task_path.to_string());
                    continue;
                }
            };
            let name = entry.path.as_path().file_name().unwrap_or_default();
            let child = format!(r"{task_path}\{name}");
            match entry.file_type {
                VFileType::Directory if depth < TREE_DEPTH => self.tree(
                    fs,
                    entry.path.as_path(),
                    &child,
                    depth + 1,
                    standard,
                    unlisted,
                ),
                VFileType::File if self.files.len() < MAX_TASKS => {
                    self.file(fs, entry.path, child, standard)
                }
                VFileType::File => {
                    unlisted.push(child);
                    if !self.full {
                        self.full = true;
                        self.errors.push(ForensicError::limit_exceeded(
                            "tasks.files",
                            LimitExceeded::EntriesPerContainer {
                                at: self.files.len() as u64 + 1,
                                max: MAX_TASKS as u64,
                            },
                        ));
                    }
                }
                VFileType::Directory => {
                    self.errors.push(too_deep(&child));
                    unlisted.push(child);
                }
                _ => unlisted.push(child),
            }
        }
    }

    fn file(&mut self, fs: &dyn FileSystem, path: FPathBuf, task_path: String, standard: bool) {
        let mut task = None;
        let mut sha256 = None;
        match read_bounded(fs, path.as_path(), MAX_FILE) {
            Ok(bytes) => {
                // Windows hashes the file without the UTF-16 byte order mark it writes.
                let hashed = bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(&bytes);
                sha256 = Some(Sha256::digest(hashed).into());
                match parse_task_xml(&bytes) {
                    Ok(parsed) => task = Some(parsed),
                    Err(e) => self.errors.push(e.with_path(path.clone())),
                }
            }
            Err(e) => self.errors.push(e),
        }
        self.files.push(FoundFile {
            task_path,
            path,
            task,
            sha256,
            standard,
        });
    }
}

/// Every `System32\Tasks` and `SysWOW64\Tasks` folder of the source, in any layout.
fn task_folders(
    fs: &dyn FileSystem,
    cancellation: &CancellationToken,
    errors: &mut Vec<ForensicError>,
) -> Vec<FPathBuf> {
    let opts = forensic_rs::core::fs::walk::WalkOptions::default()
        .with_max_depth(Some(SEARCH_DEPTH))
        .with_skip_errors(false);
    let mut out = Vec::new();
    for item in fs.walk(FPath::new(""), &opts) {
        if cancellation.is_cancelled() {
            break;
        }
        match item {
            Ok(e) if e.file_type == VFileType::Directory => {
                let mut parts = e.path.as_str().rsplit('/');
                let name = parts.next().unwrap_or_default();
                let parent = parts.next().unwrap_or_default();
                if name.eq_ignore_ascii_case("Tasks")
                    && (parent.eq_ignore_ascii_case("System32")
                        || parent.eq_ignore_ascii_case("SysWOW64"))
                {
                    out.push(e.path);
                }
            }
            Ok(_) => {}
            Err(e) => errors.push(e),
        }
    }
    out.sort();
    out
}

/// The task folders of a Windows volume besides its own `System32\Tasks`.
const OTHER_TASK_FOLDERS: [&[&str]; 3] = [
    &["Windows", "SysWOW64", "Tasks"],
    &["Windows.old", "Windows", "System32", "Tasks"],
    &["Windows.old", "Windows", "SysWOW64", "Tasks"],
];

/// A `System32\Tasks` folder of an installation, not of one an upgrade left behind.
fn is_installation_tree(folder: &str) -> bool {
    let mut parts = folder.rsplit('/').skip(1);
    parts
        .next()
        .is_some_and(|p| p.eq_ignore_ascii_case("System32"))
        && !folder
            .split('/')
            .any(|p| p.eq_ignore_ascii_case("Windows.old"))
}

/// Each legacy `.job` task, which this parser does not read.
fn job_files(fs: &dyn FileSystem, errors: &mut Vec<ForensicError>) {
    for folder in resolve_dirs(fs, "C:", &["Windows", "Tasks"]) {
        job_files_in(fs, folder, errors);
    }
}

fn job_files_in(fs: &dyn FileSystem, folder: FPathBuf, errors: &mut Vec<ForensicError>) {
    let entries = match fs.read_dir(folder.as_path()) {
        Ok(entries) => entries,
        Err(e) => return errors.push(e.with_path(folder)),
    };
    for entry in entries {
        match entry {
            Ok(e) if e.path.as_str().to_ascii_lowercase().ends_with(".job") => errors.push(
                ForensicError::unsupported("legacy .job task", e.path.to_string()),
            ),
            Ok(_) => {}
            Err(e) => errors.push(e),
        }
    }
}

/// The task files of `fs`: the standard tree first, then every other one.
fn collect(
    fs: &dyn FileSystem,
    cancellation: &CancellationToken,
    tree: &mut StandardTree,
) -> Collected {
    let mut out = Collected {
        cancellation: cancellation.clone(),
        ..Collected::default()
    };
    let mut standard = resolve_dirs(fs, "C:", &["Windows", "System32", "Tasks"]);
    // A Windows volume is read where Windows keeps tasks; anything else is searched.
    let folders: Vec<FPathBuf> = if is_windows_volume(fs) {
        OTHER_TASK_FOLDERS
            .iter()
            .flat_map(|names| resolve_dirs(fs, "C:", names))
            .collect()
    } else {
        let found = task_folders(fs, cancellation, &mut out.errors);
        // A collection with its own layout: its only installation's tree is the one the
        // registry describes. With several, nothing says which.
        let mut installed = found.iter().filter(|f| is_installation_tree(f.as_str()));
        if let (Some(only), None) = (installed.next(), installed.next()) {
            standard.push(only.clone());
            out.searched = true;
        }
        found
    };
    for folder in &standard {
        tree.present = true;
        out.tree(fs, folder.as_path(), "", 0, true, &mut tree.unlisted);
    }
    for folder in folders {
        let is_standard = standard
            .iter()
            .any(|s| canonical(s.as_str()).eq_ignore_ascii_case(canonical(folder.as_str())));
        if !is_standard {
            out.tree(fs, folder.as_path(), "", 0, false, &mut Vec::new());
        }
    }
    job_files(fs, &mut out.errors);
    out
}

fn skipped(what: &str) -> ForensicError {
    ForensicError::other("tasks", what.to_string())
}

fn texts(actions: &[TaskAction]) -> Field {
    Field::Array(actions.iter().map(|a| Text::Owned(a.text())).collect())
}

/// What one run needs to turn a joined task into a record, owned so that records stay lazy.
struct Run {
    host: String,
    acquisition: Acquisition,
    provenance: ProvenanceStore,
    /// The standard tree was found by searching.
    searched: bool,
}

impl Run {
    fn record(&self, task: JoinedTask) -> ForensicData {
        let JoinedTask {
            task_path,
            file,
            cache,
            anomalies,
        } = task;
        let source = match (&file, &cache) {
            (Some(file), _) => file.path.to_string(),
            (None, Some(cache)) => cache.key.clone(),
            (None, None) => task_path.clone(),
        };
        let id = self
            .provenance
            .register_source(SourceKey::Path(source.clone()))
            .mint(self.acquisition, Recovery::Allocated);
        let mut data = ForensicData::new(
            &self.host,
            Artifact::from(WindowsArtifacts::ScheduledTasks),
            id,
        );
        data.set(dictionary::ARTIFACT_PATH, source);
        let name = task_path
            .rsplit('\\')
            .next()
            .unwrap_or_default()
            .to_string();
        data.set("task.name", name);
        data.set("task.path", task_path);

        let mut sources = Vec::new();
        let xml = file.as_ref().and_then(|f| f.task.as_ref());
        if let Some(file) = &file {
            sources.push(Text::Borrowed("xml"));
            let found_by = if file.standard && !self.searched {
                FoundBy::Location
            } else {
                FoundBy::FileName
            };
            data.set(dictionary::ARTIFACT_LOCATED_BY, found_by.as_str());
        }
        let mut author = None;
        if let Some(xml) = xml {
            author = xml.author.clone();
            data.set("task.enabled", xml.enabled);
            data.set("task.hidden", xml.hidden);
            for (field, value) in [
                ("task.user", &xml.user),
                ("task.run_level", &xml.run_level),
                ("task.registration_date", &xml.date),
            ] {
                if let Some(value) = value {
                    data.set(field, value.clone());
                }
            }
            data.insert(
                Text::Borrowed("task.triggers"),
                Field::Array(xml.triggers.iter().cloned().map(Text::Owned).collect()),
            );
        }
        let mut registered = None;
        let mut registry_actions = None;
        if let Some(cache) = cache {
            sources.push(Text::Borrowed("registry"));
            data.set(dictionary::REGISTRY_PATH, cache.key);
            if let Some(guid) = cache.guid {
                data.set("task.guid", guid);
            }
            author = author.or(cache.author);
            if let Some(dynamic) = cache.dynamic {
                registered = dynamic.registered;
                for (field, value) in [
                    ("task.registered", dynamic.registered),
                    ("task.last_run", dynamic.last_run),
                    ("task.last_success", dynamic.last_success),
                ] {
                    if let Some(value) = value {
                        data.set(field, value);
                    }
                }
            }
            registry_actions = cache.actions;
        }
        data.insert(Text::Borrowed("task.sources"), Field::Array(sources));
        if let Some(author) = author {
            data.set("task.author", author);
        }
        // The file's actions when both have them.
        let actions = xml
            .map(|x| x.actions.as_slice())
            .or(registry_actions.as_deref());
        if let Some(actions) = actions {
            data.insert(Text::Borrowed("task.actions"), texts(actions));
            if let Some(command) = actions
                .iter()
                .find(|a| matches!(a, TaskAction::Exec { .. }))
            {
                data.set(dictionary::PROCESS_COMMAND_LINE, command.text());
            }
        }
        if anomalies.contains(&TaskAnomaly::ActionMismatch)
            && let (Some(xml), Some(registry)) = (xml, &registry_actions)
        {
            data.insert(Text::Borrowed("task.xml.actions"), texts(&xml.actions));
            data.insert(Text::Borrowed("task.registry.actions"), texts(registry));
        }
        match registered {
            Some(at) => {
                data.set(dictionary::TIMESTAMP, at);
                data.set(dictionary::EVENT_ACTION, "task-registered");
            }
            None => data.set(dictionary::EVENT_ACTION, "task-configured"),
        }
        if !anomalies.is_empty() {
            data.insert(
                Text::Borrowed("task.anomalies"),
                Field::Array(anomalies.iter().map(|a| Text::Borrowed(a.name())).collect()),
            );
        }
        data
    }
}

impl ArtifactParserFactory for ScheduledTasksParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some() || ctx.registry().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let mut tree = StandardTree::default();
        let collected = match ctx.vfs() {
            Some(fs) => collect(fs.as_ref(), ctx.cancellation(), &mut tree),
            None => Collected::default(),
        };
        let mut errors = collected.errors;
        let mut unreadable = false;
        let cache = match ctx.registry() {
            Some(registry) => match read_task_cache(registry.as_ref()) {
                Ok(cache) => cache,
                Err(e) => {
                    unreadable = true;
                    errors.push(e);
                    None
                }
            },
            None => None,
        };
        // With neither a task folder, a task file nor a TaskCache there is nothing to check.
        let nothing = !tree.present && collected.files.is_empty() && cache.is_none() && !unreadable;
        if !tree.present && !nothing {
            errors.push(skipped(
                "no Windows\\System32\\Tasks folder: missing_file, unregistered_file, \
                 action_mismatch and file_hash_mismatch were not checked",
            ));
        }
        let cache = match cache {
            Some(cache) => {
                errors.extend(cache.errors);
                tree.unlisted_registry = cache.unlisted;
                Some(cache.tasks)
            }
            None => {
                if !nothing {
                    errors.push(skipped(
                        "no readable TaskCache: hidden, unregistered and mismatching tasks were \
                         not checked",
                    ));
                }
                None
            }
        };
        let joined = join(collected.files, cache, &tree);
        let run = Run {
            host: ctx.host().to_string(),
            acquisition: ctx.acquisition(),
            provenance: ctx.provenance_store().clone(),
            searched: collected.searched,
        };
        let cancellation = ctx.cancellation().clone();
        Ok(ParserRun::pull(
            errors
                .into_iter()
                .map(Err)
                .chain(joined.into_iter().map(move |task| Ok(run.record(task))))
                .take_while(move |_| !cancellation.is_cancelled()),
        ))
    }
}
