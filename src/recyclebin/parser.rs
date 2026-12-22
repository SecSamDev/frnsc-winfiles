//! [`RecycleBinParserFactory`]: one record per item in the Recycle Bin.

use std::collections::BTreeMap;
use std::sync::Arc;

use forensic_rs::dictionary;
use forensic_rs::prelude::*;

use super::{RecycleFormat, RecycledItem, read_i_file, read_info2};
use crate::locate::{
    MAX_FOUND, canonical, is_windows_volume, locate_files, read_bounded, resolve_dirs,
    subdirectories, walk_files,
};

/// The ForensicArtifacts definition of the Recycle Bin's metadata files.
pub const DEFINITION: &str = "WindowsRecycleBinMetadata";
// `Recycled` is XP and earlier on FAT.
const BIN_ROOTS: [&str; 3] = ["$Recycle.Bin", "Recycler", "Recycled"];
const MAX_DEPTH: u32 = 8;
const MAX_I_FILE: u64 = 128 * 1024;
const MAX_INFO2: u64 = 16 * 1024 * 1024;

pub const FIELDS: &[FieldSpec] = &[
    FieldSpec::required(dictionary::EVENT_ACTION, FieldType::Text),
    FieldSpec::required(dictionary::ARTIFACT_PATH, FieldType::Text),
    FieldSpec::required(dictionary::ARTIFACT_LOCATED_BY, FieldType::Text),
    FieldSpec::optional(dictionary::TIMESTAMP, FieldType::Date),
    FieldSpec::optional(dictionary::FILE_PATH, FieldType::Text),
    FieldSpec::optional(dictionary::FILE_NAME, FieldType::Text),
    FieldSpec::optional(dictionary::FILE_SIZE, FieldType::U64),
    FieldSpec::optional("recyclebin.size_on_disk", FieldType::U64),
    FieldSpec::optional(dictionary::USER_ID, FieldType::Text),
    FieldSpec::optional("recyclebin.content_path", FieldType::Text),
    FieldSpec::optional("recyclebin.format", FieldType::Text),
    FieldSpec::optional("recyclebin.anomalies", FieldType::Array),
    FieldSpec::optional(dictionary::ARTIFACT_DEFINITION, FieldType::Text),
];

/// Emits one record per deleted item, with `@timestamp` = when it was deleted. Content with no
/// metadata (`orphan_content`) is a record without a path or a time.
pub struct RecycleBinParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for RecycleBinParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.recyclebin",
                "Recycle Bin",
                "Recycle Bin metadata ($I files and INFO2): what was deleted, when and by which SID",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::RecycleBin)])
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(
                DEFINITION,
            ))])
            .with_fields(FIELDS),
        }
    }
}

impl RecycleBinParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

/// `$I` and at least six more characters (`$I30` is an NTFS index), or `INFO2`.
fn is_metadata(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    name.eq_ignore_ascii_case("INFO2")
        || (name.len() >= 8 && name.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("$I")))
}

/// Whether the file is inside a deleted folder, where names mean nothing.
fn in_deleted_folder(path: &str) -> bool {
    let mut parent = "";
    let mut parts = path.split('/').peekable();
    while let Some(p) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        let vista = p.get(..2).is_some_and(|x| x.eq_ignore_ascii_case("$R"))
            && !p.eq_ignore_ascii_case("$Recycle.Bin");
        // XP's `Dc<n>`, only under a SID folder: a host may well be called DC1.
        let xp = parent
            .get(..4)
            .is_some_and(|x| x.eq_ignore_ascii_case("S-1-"))
            && p.get(..2).is_some_and(|x| x.eq_ignore_ascii_case("Dc"))
            && p.len() > 2
            && p.bytes().skip(2).all(|b| b.is_ascii_digit());
        if vista || xp {
            return true;
        }
        parent = p;
    }
    false
}

/// The subdirectories of the bin roots: one per SID.
fn bin_folders(fs: &dyn FileSystem, errors: &mut Vec<ForensicError>) -> Vec<String> {
    let mut out = Vec::new();
    for root in bin_roots(fs) {
        out.extend(
            subdirectories(fs, root.as_str(), errors)
                .into_iter()
                .map(|p| p.to_string()),
        );
    }
    out
}

/// The bin roots this source has, in whatever case it stores them.
fn bin_roots(fs: &dyn FileSystem) -> Vec<FPathBuf> {
    BIN_ROOTS
        .iter()
        .flat_map(|name| resolve_dirs(fs, "C:", &[name]))
        .collect()
}

fn own_search(
    fs: &dyn FileSystem,
    cancellation: &CancellationToken,
) -> (Vec<(FPathBuf, FoundBy)>, Vec<ForensicError>) {
    let mut errors = Vec::new();
    let mut files = Vec::new();
    for root in bin_roots(fs) {
        files.extend(walk_files(
            fs,
            root.as_str(),
            2,
            is_metadata,
            cancellation,
            &mut errors,
        ));
    }
    let mut found_by = FoundBy::Location;
    if files.is_empty() && !is_windows_volume(fs) {
        files = walk_files(fs, "", MAX_DEPTH, is_metadata, cancellation, &mut errors);
        found_by = FoundBy::FileName;
    }
    (files.into_iter().map(|p| (p, found_by)).collect(), errors)
}

/// What one run needs to turn a folder into records, owned so that records stay lazy.
struct Run {
    fs: Arc<dyn FileSystem>,
    host: String,
    acquisition: Acquisition,
    provenance: ProvenanceStore,
    by_catalog: bool,
}

/// A folder's entries by lower-cased name: the stored path.
type Listing = BTreeMap<String, FPathBuf>;

fn list(fs: &dyn FileSystem, folder: &str, errors: &mut Vec<ForensicError>) -> Option<Listing> {
    list_capped(fs, folder, MAX_FOUND, errors)
}

fn list_capped(
    fs: &dyn FileSystem,
    folder: &str,
    max: usize,
    errors: &mut Vec<ForensicError>,
) -> Option<Listing> {
    let entries = match fs.read_dir(FPath::new(folder)) {
        Ok(entries) => entries,
        Err(e) => {
            errors.push(e.with_path(folder.to_string()));
            return None;
        }
    };
    let mut out = Listing::new();
    let mut complete = true;
    for entry in entries {
        match entry {
            Ok(_) if out.len() >= max => {
                errors.push(
                    ForensicError::limit_exceeded(
                        "recyclebin.folder",
                        LimitExceeded::EntriesPerContainer {
                            at: max as u64 + 1,
                            max: max as u64,
                        },
                    )
                    .with_path(folder.to_string()),
                );
                complete = false;
                break;
            }
            Ok(e) => {
                let name = e.path.as_path().file_name().unwrap_or_default();
                out.insert(name.to_ascii_lowercase(), e.path.clone());
            }
            Err(e) => {
                complete = false;
                errors.push(e);
            }
        }
    }
    // A partial listing can't say that something is absent.
    complete.then_some(out)
}

impl Run {
    fn record(&self, source: &FPathBuf, found_by: FoundBy, action: &'static str) -> ForensicData {
        let id = self
            .provenance
            .register_source(SourceKey::Path(source.to_string()))
            .mint(self.acquisition, Recovery::Allocated);
        let mut data =
            ForensicData::new(&self.host, Artifact::from(WindowsArtifacts::RecycleBin), id);
        data.set(dictionary::EVENT_ACTION, action);
        data.set(dictionary::ARTIFACT_PATH, source.to_string());
        data.set(dictionary::ARTIFACT_LOCATED_BY, found_by.as_str());
        if self.by_catalog {
            data.set(dictionary::ARTIFACT_DEFINITION, DEFINITION);
        }
        let sid = source
            .as_str()
            .rsplit('/')
            .nth(1)
            .filter(|p| p.starts_with("S-1-"));
        if let Some(sid) = sid {
            data.set(dictionary::USER_ID, sid.to_string());
        }
        data
    }

    fn item_record(
        &self,
        source: &FPathBuf,
        found_by: FoundBy,
        item: RecycledItem,
        listing: Option<&Listing>,
    ) -> ForensicData {
        let mut data = self.record(source, found_by, "file-deleted");
        let name = item.original_path.rsplit('\\').next().unwrap_or_default();
        data.set(dictionary::FILE_NAME, name.to_string());
        // `INFO2` records the space the file took, rounded up to the disk's unit: not its length.
        match item.format {
            RecycleFormat::Info2Ansi | RecycleFormat::Info2Unicode => {
                data.set("recyclebin.size_on_disk", item.size)
            }
            _ => data.set(dictionary::FILE_SIZE, item.size),
        }
        data.set("recyclebin.format", item.format.as_str());
        if let Some(deleted) = item.deleted {
            data.set(dictionary::TIMESTAMP, deleted);
        }
        let content_name = match (item.index, item.drive) {
            (Some(index), Some(drive)) if drive < 26 => {
                let letter = char::from(b'a' + drive as u8);
                let extension = name.rfind('.').map_or("", |at| &name[at..]);
                Some(format!("d{letter}{index}{extension}").to_ascii_lowercase())
            }
            (Some(_), _) => None,
            (None, _) => source
                .as_path()
                .file_name()
                .and_then(|n| n.get(2..))
                .map(|rest| format!("$r{}", rest.to_ascii_lowercase())),
        };
        data.set(dictionary::FILE_PATH, item.original_path);
        let mut anomalies: Vec<Text> = Vec::new();
        if let (Some(listing), Some(content_name)) = (listing, content_name) {
            match listing.get(&content_name) {
                Some(content) => data.set("recyclebin.content_path", content.to_string()),
                None => anomalies.push(Text::Borrowed("content_missing")),
            }
        }
        if item.removed {
            anomalies.push(Text::Borrowed("removed_from_bin"));
        }
        set_anomalies(&mut data, anomalies);
        data
    }

    /// The records of one metadata file.
    fn file(
        &self,
        path: &FPathBuf,
        found_by: FoundBy,
        listing: Option<&Listing>,
    ) -> Vec<ForensicResult<ForensicData>> {
        let is_info2 = path
            .as_path()
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("INFO2"));
        let max = if is_info2 { MAX_INFO2 } else { MAX_I_FILE };
        let items = read_bounded(self.fs.as_ref(), path.as_path(), max).and_then(|bytes| {
            let items = if is_info2 {
                read_info2(&bytes)
            } else {
                read_i_file(&bytes).map(|item| vec![Ok(item)])
            };
            items.map_err(|e| e.with_path(path.clone()))
        });
        match items {
            Ok(items) => items
                .into_iter()
                .map(|item| match item {
                    Ok(item) => Ok(self.item_record(path, found_by, item, listing)),
                    Err(e) => Err(e.with_path(path.clone())),
                })
                .collect(),
            Err(e) => vec![Err(e)],
        }
    }

    fn orphan(&self, path: &FPathBuf, found_by: FoundBy) -> ForensicData {
        let mut data = self.record(path, found_by, "recycled-content");
        data.set("recyclebin.content_path", path.to_string());
        set_anomalies(&mut data, vec![Text::Borrowed("orphan_content")]);
        data
    }
}

/// The records of one bin folder, one file at a time: its metadata files, then content no
/// `$I` accounts for.
fn folder_records(
    run: Arc<Run>,
    folder: &str,
    files: Vec<(FPathBuf, FoundBy)>,
) -> impl Iterator<Item = ForensicResult<ForensicData>> + use<> {
    let mut errors = Vec::new();
    let listing = Arc::new(list(run.fs.as_ref(), folder, &mut errors));
    let found_by = files.first().map_or(FoundBy::Location, |f| f.1);
    let orphans: Vec<FPathBuf> = listing
        .iter()
        .flatten()
        .filter(|(name, _)| {
            name.strip_prefix("$r").is_some_and(|rest| {
                !listing
                    .as_ref()
                    .as_ref()
                    .is_some_and(|l| l.contains_key(&format!("$i{rest}")))
            })
        })
        .map(|(_, path)| path.clone())
        .collect();
    let reader = run.clone();
    let items = files
        .into_iter()
        .flat_map(move |(path, found_by)| reader.file(&path, found_by, listing.as_ref().as_ref()));
    errors.into_iter().map(Err).chain(items).chain(
        orphans
            .into_iter()
            .map(move |path| Ok(run.orphan(&path, found_by))),
    )
}

fn set_anomalies(data: &mut ForensicData, anomalies: Vec<Text>) {
    if !anomalies.is_empty() {
        data.insert(
            Text::Borrowed("recyclebin.anomalies"),
            Field::Array(anomalies),
        );
    }
}

impl ArtifactParserFactory for RecycleBinParserFactory {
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
                CompactString::const_new("RecycleBinParserFactory"),
            )
        })?;
        let located = locate_files(ctx, fs.as_ref(), DEFINITION, |fs| {
            own_search(fs, ctx.cancellation())
        })?;
        let mut errors = located.errors;
        let mut folders: BTreeMap<String, Vec<(FPathBuf, FoundBy)>> = BTreeMap::new();
        // The bin folders by the form their names are compared in.
        let mut spelled: BTreeMap<String, String> = BTreeMap::new();
        for folder in bin_folders(fs.as_ref(), &mut errors) {
            spelled.insert(canonical(&folder).to_ascii_lowercase(), folder.clone());
            folders.entry(folder).or_default();
        }
        for (path, found_by) in located.files {
            if !is_metadata(path.as_str()) || in_deleted_folder(path.as_str()) {
                continue;
            }
            let parent = path
                .as_path()
                .parent()
                .map(|p| p.to_string())
                .unwrap_or_default();
            // A folder listed above keeps its own spelling; a second one differing only by
            // case is its own folder.
            let folder = match spelled.get(&canonical(&parent).to_ascii_lowercase()) {
                Some(listed) if !folders.contains_key(&parent) => listed.clone(),
                _ => parent,
            };
            folders.entry(folder).or_default().push((path, found_by));
        }
        let run = Arc::new(Run {
            fs: fs.clone(),
            host: ctx.host().to_string(),
            acquisition: ctx.acquisition(),
            provenance: ctx.provenance_store().clone(),
            by_catalog: located.by_catalog,
        });
        let cancellation = ctx.cancellation().clone();
        let records = folders
            .into_iter()
            .flat_map(move |(folder, files)| folder_records(run.clone(), &folder, files));
        Ok(ParserRun::pull(
            errors
                .into_iter()
                .map(Err)
                .chain(records)
                .take_while(move |_| !cancellation.is_cancelled()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use forensic_rs::utils::testing::InMemoryVirtualFileSystem;

    use super::*;

    #[test]
    fn a_folder_past_the_limit_says_so_and_claims_nothing() {
        let mut fs = InMemoryVirtualFileSystem::new();
        for name in ["a", "b", "c"] {
            fs.add_file(format!("d/{name}"), "x");
        }
        let mut errors = Vec::new();
        assert!(list_capped(&fs, "d", 2, &mut errors).is_none());
        assert!(errors.iter().any(|e| e.limit().is_some()), "{errors:?}");
        errors.clear();
        assert_eq!(list_capped(&fs, "d", 3, &mut errors).unwrap().len(), 3);
        assert!(errors.is_empty());
    }
}
