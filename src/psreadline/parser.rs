//! [`PowerShellHistoryParserFactory`]: one record per command.

use std::collections::BTreeMap;
use std::sync::Arc;

use forensic_rs::dictionary;
use forensic_rs::prelude::*;

use super::{HistoryCommand, HistoryReader, MAX_FILE};
use crate::locate::{
    canonical, is_windows_volume, locate_files, resolve_dirs, subdirectories, walk_files,
};

/// The ForensicArtifacts definition of the console host's history.
pub const DEFINITION: &str = "WindowsPowerShellHistory";
const HISTORY_DIR: [&str; 6] = [
    "AppData",
    "Roaming",
    "Microsoft",
    "Windows",
    "PowerShell",
    "PSReadLine",
];
/// Deep enough for `<collection>/<host>/C/Users/<user>/AppData/.../PSReadLine/<file>`.
const MAX_DEPTH: u32 = 16;
const SUFFIX: &str = "_history.txt";

pub const FIELDS: &[FieldSpec] = &[
    FieldSpec::required(dictionary::EVENT_ACTION, FieldType::Text),
    FieldSpec::required(dictionary::PROCESS_COMMAND_LINE, FieldType::Text),
    FieldSpec::required(dictionary::ARTIFACT_PATH, FieldType::Text),
    FieldSpec::required(dictionary::ARTIFACT_LOCATED_BY, FieldType::Text),
    FieldSpec::required("powershell.host", FieldType::Text),
    FieldSpec::required("powershell.line", FieldType::U64),
    FieldSpec::optional(dictionary::USER_NAME, FieldType::Text),
    // The file's modification time: it bounds only the last command.
    FieldSpec::optional("powershell.file.mtime", FieldType::Date),
    FieldSpec::optional("powershell.anomalies", FieldType::Array),
    FieldSpec::optional(dictionary::ARTIFACT_DEFINITION, FieldType::Text),
];

/// Emits one record per command of every `*_history.txt` in a `PSReadLine` folder. The file
/// records no times, so no record has `@timestamp`.
pub struct PowerShellHistoryParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for PowerShellHistoryParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.powershell.history",
                "PowerShell history",
                "PSReadLine history files: the commands typed into interactive PowerShell hosts",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::PowerShellHistory)])
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(
                DEFINITION,
            ))])
            .with_fields(FIELDS),
        }
    }
}

impl PowerShellHistoryParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

/// The host's name, from `<host>_history.txt`.
fn host_of(path: &str) -> Option<&str> {
    let name = path.rsplit('/').next().unwrap_or_default();
    let split = name.len().checked_sub(SUFFIX.len())?;
    name.get(split..)?
        .eq_ignore_ascii_case(SUFFIX)
        .then(|| &name[..split])
}

/// The profile folder, when the file is under a user's, a service's or SYSTEM's profile.
fn user_of(path: &str) -> Option<&str> {
    let parts: Vec<&str> = path.split('/').collect();
    // The last match: a collection may itself sit under folders with these names.
    (0..parts.len().saturating_sub(1)).rev().find_map(|i| {
        let (part, next) = (parts[i], parts[i + 1]);
        if part.eq_ignore_ascii_case("Users") || part.eq_ignore_ascii_case("ServiceProfiles") {
            (i + 2 < parts.len()).then_some(next)
        } else {
            (part.eq_ignore_ascii_case("config") && next.eq_ignore_ascii_case("systemprofile"))
                .then_some(next)
        }
    })
}

fn is_in_psreadline(path: &str) -> bool {
    let parent = path.rsplit('/').nth(1);
    host_of(path).is_some() && parent.is_some_and(|p| p.eq_ignore_ascii_case("PSReadLine"))
}

/// Every history in every profile's `PSReadLine` folder.
fn profile_histories(
    fs: &dyn FileSystem,
    cancellation: &CancellationToken,
    errors: &mut Vec<ForensicError>,
) -> Vec<FPathBuf> {
    let mut out = Vec::new();
    let mut profiles: Vec<FPathBuf> = Vec::new();
    // The installation and the one an upgrade left behind.
    for base in [&[][..], &["Windows.old"][..]] {
        let below = |names: &[&str]| resolve_dirs(fs, "C:", &[base, names].concat());
        for names in [&["Users"][..], &["Windows", "ServiceProfiles"][..]] {
            for parent in below(names) {
                profiles.extend(subdirectories(fs, parent.as_str(), errors));
            }
        }
        // SYSTEM's profile, 64 and 32 bit.
        for system in ["System32", "SysWOW64"] {
            profiles.extend(below(&["Windows", system, "config", "systemprofile"]));
        }
    }
    for user in profiles {
        for folder in resolve_dirs(fs, user.as_str(), &HISTORY_DIR) {
            out.extend(walk_files(
                fs,
                folder.as_str(),
                1,
                |p| host_of(p).is_some(),
                cancellation,
                errors,
            ));
        }
    }
    out
}

struct HistoryFile {
    path: FPathBuf,
    found_by: FoundBy,
    by_catalog: bool,
}

/// What one run needs to turn a file into records, owned so that records stay lazy.
struct Run {
    fs: Arc<dyn FileSystem>,
    host: String,
    acquisition: Acquisition,
    provenance: ProvenanceStore,
}

type Records = Box<dyn Iterator<Item = ForensicResult<ForensicData>>>;

impl Run {
    fn file(&self, file: HistoryFile) -> Records {
        let path = file.path.clone();
        let opened = self.fs.metadata(path.as_path()).and_then(|meta| {
            if meta.size > MAX_FILE {
                return Err(ForensicError::limit_exceeded(
                    "psreadline.history",
                    LimitExceeded::MaterializedBytes {
                        at: meta.size,
                        max: MAX_FILE,
                    },
                ));
            }
            Ok((meta.times.modified, self.fs.open(path.as_path())?))
        });
        let (modified, handle) = match opened {
            Ok(opened) => opened,
            Err(e) => return Box::new(std::iter::once(Err(e.with_path(path)))),
        };
        let source = self
            .provenance
            .register_source(SourceKey::Path(path.to_string()));
        let (host, acquisition) = (self.host.clone(), self.acquisition);
        Box::new(HistoryReader::new(handle).map(move |command| {
            command
                .map_err(|e| e.with_path(path.clone()))
                .map(|command| {
                    let id = source.mint(acquisition, Recovery::Allocated);
                    record(&host, id, &file, modified, command)
                })
        }))
    }
}

fn record(
    host: &str,
    id: ProvenanceId,
    file: &HistoryFile,
    modified: Option<ForensicTimestamp>,
    command: HistoryCommand,
) -> ForensicData {
    let mut data = ForensicData::new(
        host,
        Artifact::from(WindowsArtifacts::PowerShellHistory),
        id,
    );
    let path = file.path.as_str();
    data.set(dictionary::EVENT_ACTION, "command-history");
    data.set(dictionary::PROCESS_COMMAND_LINE, command.command);
    data.set(dictionary::ARTIFACT_PATH, path.to_string());
    data.set(dictionary::ARTIFACT_LOCATED_BY, file.found_by.as_str());
    if file.by_catalog {
        data.set(dictionary::ARTIFACT_DEFINITION, DEFINITION);
    }
    data.set(
        "powershell.host",
        host_of(path).unwrap_or_default().to_string(),
    );
    data.set("powershell.line", command.line);
    if let Some(user) = user_of(path) {
        data.set(dictionary::USER_NAME, user.to_string());
    }
    if let Some(modified) = modified {
        data.set("powershell.file.mtime", modified);
    }
    let mut anomalies: Vec<Text> = Vec::new();
    if command.truncated {
        anomalies.push(Text::Borrowed("truncated"));
    }
    if command.invalid_encoding {
        anomalies.push(Text::Borrowed("invalid_encoding"));
    }
    if !anomalies.is_empty() {
        data.insert(
            Text::Borrowed("powershell.anomalies"),
            Field::Array(anomalies),
        );
    }
    data
}

impl ArtifactParserFactory for PowerShellHistoryParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new("PowerShellHistoryParserFactory"),
            )
        })?;
        // The definition names only the console host, so the profiles are always listed too.
        let located = locate_files(ctx, fs.as_ref(), DEFINITION, |_| (Vec::new(), Vec::new()))?;
        let by_catalog = located.by_catalog;
        let mut errors = located.errors;
        // Every history the profiles list, each its own file even when names differ only by case.
        let mut files: Vec<HistoryFile> =
            profile_histories(fs.as_ref(), ctx.cancellation(), &mut errors)
                .into_iter()
                .map(|path| HistoryFile {
                    path,
                    found_by: FoundBy::Location,
                    by_catalog: false,
                })
                .collect();
        let no_profile_history = files.is_empty();
        let key = |path: &FPathBuf| canonical(path.as_str()).to_ascii_lowercase();
        let mut seen: BTreeMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, file)| (key(&file.path), i))
            .collect();
        // What the catalog and the name search find may be one of those, spelled another way.
        // The catalog's spelling is the one an inventory or a lock names, so it wins.
        let mut add =
            |files: &mut Vec<HistoryFile>, found: HistoryFile| match seen.get(&key(&found.path)) {
                Some(&at) => {
                    let listed = &mut files[at];
                    listed.by_catalog |= found.by_catalog;
                    if found.by_catalog
                        && canonical(listed.path.as_str()) == canonical(found.path.as_str())
                    {
                        listed.path = found.path;
                    }
                }
                None => {
                    seen.insert(key(&found.path), files.len());
                    files.push(found);
                }
            };
        for (path, found_by) in located.files {
            add(
                &mut files,
                HistoryFile {
                    path,
                    found_by,
                    by_catalog,
                },
            );
        }
        // Nothing in a profile: a collection with its own layout, which the catalog's name
        // search only covers for the console host.
        if no_profile_history && !is_windows_volume(fs.as_ref()) {
            for path in walk_files(
                fs.as_ref(),
                "",
                MAX_DEPTH,
                is_in_psreadline,
                ctx.cancellation(),
                &mut errors,
            ) {
                add(
                    &mut files,
                    HistoryFile {
                        path,
                        found_by: FoundBy::FileName,
                        by_catalog: false,
                    },
                );
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let run = Run {
            fs: fs.clone(),
            host: ctx.host().to_string(),
            acquisition: ctx.acquisition(),
            provenance: ctx.provenance_store().clone(),
        };
        let cancellation = ctx.cancellation().clone();
        let records = files.into_iter().flat_map(move |file| run.file(file));
        Ok(ParserRun::pull(
            errors
                .into_iter()
                .map(Err)
                .chain(records)
                .take_while(move |_| !cancellation.is_cancelled()),
        ))
    }
}
