#![allow(dead_code)]
//! Synthetic fixtures.

use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::{DirEntry, VMetadata};
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, assert_records_conform, collect_run};

/// A catalog holding one file definition, restated from ForensicArtifacts.
pub fn catalog(name: &'static str, paths: &'static [&'static str]) -> Arc<dyn ArtifactCatalog> {
    use std::borrow::Cow;
    let def = ArtifactDefinition {
        name: Cow::Borrowed(name),
        aliases: Cow::Borrowed(&[]),
        doc: Cow::Borrowed(""),
        sources: Cow::Owned(vec![SourceEntry {
            source: ArtifactSource::File {
                paths: Cow::Owned(paths.iter().map(|p| Cow::Borrowed(*p)).collect()),
                separator: Separator::Backslash,
            },
            supported_os: Cow::Borrowed(&[]),
        }]),
        supported_os: Cow::Borrowed(&[Os::Windows]),
        urls: Cow::Borrowed(&[]),
    };
    Arc::new(SliceCatalog::new(vec![def]).unwrap())
}

/// Runs a parser over `sources`, checking its records against its declared fields.
pub fn run(
    parser: &dyn ArtifactParserFactory,
    sources: TriageSources,
) -> Vec<ForensicResult<ForensicData>> {
    let triage = TriageContext::new("HOST", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    assert!(parser.can_parse(&ctx));
    let items = collect_run(parser.open(&ctx).unwrap()).unwrap();
    let records: Vec<&ForensicData> = items.iter().filter_map(|r| r.as_ref().ok()).collect();
    if !records.is_empty() {
        assert_records_conform(parser.descriptor(), records);
    }
    items
}

pub fn oks(items: &[ForensicResult<ForensicData>]) -> Vec<&ForensicData> {
    items.iter().filter_map(|r| r.as_ref().ok()).collect()
}

pub fn errs(items: &[ForensicResult<ForensicData>]) -> Vec<&ForensicError> {
    items.iter().filter_map(|r| r.as_ref().err()).collect()
}

pub fn string_of<'a>(record: &'a ForensicData, field: &'static str) -> Option<&'a str> {
    record.field_as_str(field)
}

/// The strings of an array field; empty when absent.
pub fn list(record: &ForensicData, field: &'static str) -> Vec<String> {
    match record.field(field) {
        Some(Field::Array(values)) => values.iter().map(|v| v.to_string()).collect(),
        _ => Vec::new(),
    }
}

pub const TASK_CACHE: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache";

/// A length-prefixed UTF-16 string, as `Actions` stores them.
pub fn counted(s: &str) -> Vec<u8> {
    let text = utf16(s);
    let mut out = (text.len() as u32).to_le_bytes().to_vec();
    out.extend(text);
    out
}

pub fn exec_action(version: u16, command: &str, arguments: &str) -> Vec<u8> {
    let mut out = 0x6666u16.to_le_bytes().to_vec();
    out.extend(counted(""));
    out.extend(counted(command));
    out.extend(counted(arguments));
    out.extend(counted(""));
    if version >= 3 {
        out.extend(0u16.to_le_bytes());
    }
    out
}

/// {58FB76B9-AC85-4E55-AC04-427593B1D060} in its binary form.
pub const CLSID: [u8; 16] = [
    0xB9, 0x76, 0xFB, 0x58, 0x85, 0xAC, 0x55, 0x4E, 0xAC, 0x04, 0x42, 0x75, 0x93, 0xB1, 0xD0, 0x60,
];

pub fn com_action(data: &str) -> Vec<u8> {
    let mut out = 0x7777u16.to_le_bytes().to_vec();
    out.extend(counted(""));
    out.extend(CLSID);
    out.extend(counted(data));
    out
}

pub fn actions(version: u16, items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = version.to_le_bytes().to_vec();
    if version >= 2 {
        out.extend(counted("Author"));
    }
    out.extend(items.concat());
    out
}

pub fn dynamic_info(registered: u64, last_run: u64, last_success: u64) -> Vec<u8> {
    let mut out = 3u32.to_le_bytes().to_vec();
    out.extend(registered.to_le_bytes());
    out.extend(last_run.to_le_bytes());
    out.extend([0u8; 8]);
    out.extend(last_success.to_le_bytes());
    out
}

pub const T: u64 = 133_514_430_230_000_000;

pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn padded(mut bytes: Vec<u8>, len: usize) -> Vec<u8> {
    assert!(bytes.len() <= len);
    bytes.resize(len, 0);
    bytes
}

pub fn i_v1(path: &str, size: u64, filetime: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [1, size, filetime] {
        out.extend(v.to_le_bytes());
    }
    out.extend(padded(utf16(path), 520));
    out
}

pub fn i_v2(path: &str, size: u64, filetime: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [2, size, filetime] {
        out.extend(v.to_le_bytes());
    }
    let mut name = utf16(path);
    name.extend([0, 0]);
    out.extend(((name.len() / 2) as u32).to_le_bytes());
    out.extend(name);
    out
}

/// One `INFO2` record. `removed` zeroes the first ANSI byte, as Windows does.
pub struct Rec {
    pub path: &'static str,
    pub index: u32,
    pub drive: u32,
    pub removed: bool,
}

pub fn info2(record_size: u32, records: &[Rec]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [5u32, 0, 0, record_size, 0] {
        out.extend(v.to_le_bytes());
    }
    for r in records {
        let mut ansi = padded(r.path.bytes().collect(), 260);
        if r.removed {
            ansi[0] = 0;
        }
        out.extend(ansi);
        out.extend(r.index.to_le_bytes());
        out.extend(r.drive.to_le_bytes());
        out.extend(T.to_le_bytes());
        out.extend(4096u32.to_le_bytes());
        if record_size == 800 {
            out.extend(padded(utf16(r.path), 520));
        }
    }
    out
}

/// A filesystem that notes what is read, and can cancel the run when it reaches a path.
pub struct Watched {
    pub inner: InMemoryVirtualFileSystem,
    pub read: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    pub cancel_at: (&'static str, CancellationToken),
}

impl Watched {
    fn note(&self, what: &str, path: &FPath) {
        self.read.lock().unwrap().push(format!("{what} {path}"));
        if path.to_string().contains(self.cancel_at.0) {
            self.cancel_at.1.cancel();
        }
    }
}

impl FileSystem for Watched {
    fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        self.note("open", path);
        self.inner.open(path)
    }
    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        self.inner.metadata(path)
    }
    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        self.note("list", path);
        self.inner.read_dir(path)
    }
    fn source(&self) -> SourceKind {
        self.inner.source()
    }
}

/// Opens `parser` over `inner`, cancelling at `cancel_at`, and returns what was read.
pub fn cancelled_reads(
    parser: &dyn ArtifactParserFactory,
    inner: InMemoryVirtualFileSystem,
    cancel_at: &'static str,
) -> Vec<String> {
    let cancellation = CancellationToken::new();
    let read = std::sync::Arc::default();
    let fs: std::sync::Arc<dyn FileSystem> = std::sync::Arc::new(Watched {
        inner,
        read: std::sync::Arc::clone(&read),
        cancel_at: (cancel_at, cancellation.clone()),
    });
    let sources = TriageSources::builder().vfs(fs).build();
    let triage = TriageContext::new("HOST", "t");
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    drop(parser.open(&ctx));
    let out = read.lock().unwrap().clone();
    drop(read);
    out
}

/// The files as evidence is opened: a folder behind a `ChRootFileSystem`, where `C:` is implied
/// and a search spells paths without it.
pub fn mounted(files: &[(&str, Vec<u8>)]) -> std::sync::Arc<dyn FileSystem> {
    let mut inner = InMemoryVirtualFileSystem::new();
    for (path, bytes) in files {
        inner.add_file(format!("evidence/{path}"), bytes.clone());
    }
    std::sync::Arc::new(ChRootFileSystem::new(
        "evidence",
        std::sync::Arc::new(inner),
    ))
}

/// Runs `parser` over `fs` without and with `definition`.
pub fn run_mounted(
    parser: &dyn ArtifactParserFactory,
    fs: std::sync::Arc<dyn FileSystem>,
    definition: std::sync::Arc<dyn ArtifactCatalog>,
) -> [Vec<ForensicResult<ForensicData>>; 2] {
    [
        run(parser, TriageSources::builder().vfs(fs.clone()).build()),
        run(
            parser,
            TriageSources::builder().vfs(fs).catalog(definition).build(),
        ),
    ]
}
