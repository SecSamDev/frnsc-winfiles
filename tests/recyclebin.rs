mod common;

use std::sync::Arc;

use common::*;
use forensic_rs::dictionary;
use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::{DirEntry, VMetadata};
use forensic_rs::utils::testing::InMemoryVirtualFileSystem;
use frnsc_winfiles::recyclebin::{RecycleBinParserFactory, RecycleFormat, read_i_file, read_info2};

#[test]
fn reads_both_i_versions() {
    for bytes in [i_v1(r"C:\a\b.txt", 7, T), i_v2(r"C:\a\b.txt", 7, T)] {
        let item = read_i_file(&bytes).unwrap();
        assert_eq!((item.original_path.as_str(), item.size), (r"C:\a\b.txt", 7));
        assert_eq!(item.deleted, Some(ForensicTimestamp::from_win_filetime(T)));
    }
}

#[test]
fn accepts_the_543_byte_v1() {
    assert!(read_i_file(&i_v1("x", 0, T)[..543]).is_ok());
}

#[test]
fn bad_i_files_are_errors() {
    let mut version = i_v1("x", 0, T);
    version[0] = 3;
    let with_len = |len: u32| {
        let mut bytes = i_v2("x", 0, T);
        bytes[24..28].copy_from_slice(&len.to_le_bytes());
        bytes
    };
    for bytes in [version, with_len(u32::MAX), with_len(500)] {
        assert!(read_i_file(&bytes).is_err());
    }
    for full in [i_v2("abc", 1, T), i_v1("abc", 1, T)[..543].to_vec()] {
        for n in 0..full.len() {
            assert!(read_i_file(&full[..n]).is_err(), "{n}");
        }
    }
}

#[test]
fn zero_filetime_is_no_time() {
    assert_eq!(read_i_file(&i_v2("x", 0, 0)).unwrap().deleted, None);
}

#[test]
fn info2_reads_both_record_sizes_and_removed_entries() {
    let rec = |removed| Rec {
        path: r"C:\dir\file.exe",
        index: 3,
        drive: 2,
        removed,
    };
    let items = read_info2(&info2(280, &[rec(true)])).unwrap();
    let item = items[0].as_ref().unwrap();
    assert_eq!(item.original_path, r"C:\dir\file.exe");
    assert!(item.removed);
    assert_eq!(item.format, RecycleFormat::Info2Ansi);

    let items = read_info2(&info2(800, &[rec(false)])).unwrap();
    let item = items[0].as_ref().unwrap();
    assert_eq!(item.original_path, r"C:\dir\file.exe");
    assert_eq!(item.format, RecycleFormat::Info2Unicode);
    assert_eq!(
        (item.index, item.drive, item.size, item.removed),
        (Some(3), Some(2), 4096, false)
    );
    assert_eq!(item.deleted, Some(ForensicTimestamp::from_win_filetime(T)));
}

#[test]
fn info2_bad_record_size_and_truncated_tail_are_errors() {
    for size in [0u32, 279, 1_000_000] {
        let mut bytes = info2(280, &[]);
        bytes[12..16].copy_from_slice(&size.to_le_bytes());
        assert!(read_info2(&bytes).is_err(), "{size}");
    }
    let rec = Rec {
        path: r"C:\a",
        index: 1,
        drive: 2,
        removed: false,
    };
    let mut bytes = info2(280, &[rec]);
    bytes.extend([1u8; 100]);
    let items = read_info2(&bytes).unwrap();
    assert_eq!(items.len(), 2);
    assert!(items[0].is_ok() && items[1].is_err());
    assert!(read_info2(&bytes[..19]).is_err());
}

const BIN: &str = "C:/$Recycle.Bin/S-1-5-21-1-2-3-1001";

/// Each test runs twice: with the catalog definition and with the parser's own search.
fn run_both(fs: InMemoryVirtualFileSystem) -> [Vec<ForensicResult<ForensicData>>; 2] {
    let fs: Arc<dyn FileSystem> = Arc::new(fs);
    let definition = catalog(
        "WindowsRecycleBinMetadata",
        &[r"\$Recycle.Bin\*\$I*", r"\Recycler\*\INFO2"],
    );
    let parser = RecycleBinParserFactory::new();
    [
        run(&parser, TriageSources::builder().vfs(fs.clone()).build()),
        run(
            &parser,
            TriageSources::builder().vfs(fs).catalog(definition).build(),
        ),
    ]
}

#[test]
fn one_record_per_item_with_sid_and_content() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(
            format!("{BIN}/$IAAAAAA.txt"),
            i_v2(r"C:\Users\a\secret.txt", 9, T),
        )
        .with_file(format!("{BIN}/$RAAAAAA.txt"), "123456789");
    for items in run_both(fs) {
        assert!(errs(&items).is_empty(), "{items:?}");
        let records = oks(&items);
        assert_eq!(records.len(), 1);
        let r = records[0];
        assert_eq!(
            string_of(r, dictionary::FILE_PATH),
            Some(r"C:\Users\a\secret.txt")
        );
        assert_eq!(string_of(r, dictionary::FILE_NAME), Some("secret.txt"));
        assert_eq!(r.field(dictionary::FILE_SIZE), Some(&Field::U64(9)));
        assert_eq!(
            string_of(r, dictionary::USER_ID),
            Some("S-1-5-21-1-2-3-1001")
        );
        assert_eq!(string_of(r, dictionary::EVENT_ACTION), Some("file-deleted"));
        assert_eq!(string_of(r, "recyclebin.format"), Some("i_v2"));
        assert!(
            string_of(r, "recyclebin.content_path")
                .unwrap()
                .ends_with("$RAAAAAA.txt")
        );
        assert!(r.field(dictionary::TIMESTAMP).is_some());
        assert!(list(r, "recyclebin.anomalies").is_empty());
    }
}

#[test]
fn missing_and_orphan_content_are_facts() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{BIN}/$IAAAAAA.txt"), i_v2(r"C:\a.txt", 1, T))
        .with_file(format!("{BIN}/$RBBBBBB.doc"), "x")
        // A SID folder with content and no index at all.
        .with_file("C:/$Recycle.Bin/S-1-5-18/$RCCCCCC.exe", "x");
    for items in run_both(fs) {
        let records = oks(&items);
        assert_eq!(records.len(), 3, "{items:?}");
        let by_anomaly = |name: &str| {
            records
                .iter()
                .filter(|r| list(r, "recyclebin.anomalies") == [name])
                .collect::<Vec<_>>()
        };
        assert_eq!(by_anomaly("content_missing").len(), 1);
        let orphans = by_anomaly("orphan_content");
        assert_eq!(orphans.len(), 2);
        for r in orphans {
            assert!(r.field(dictionary::TIMESTAMP).is_none());
            assert!(r.field(dictionary::FILE_PATH).is_none());
            assert_eq!(
                string_of(r, dictionary::EVENT_ACTION),
                Some("recycled-content")
            );
        }
    }
}

#[test]
fn desktop_ini_index_streams_and_folder_contents_are_ignored() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{BIN}/desktop.ini"), "x")
        .with_file(format!("{BIN}/$IBBBBBB"), i_v2(r"C:\dir", 4, T))
        .with_file(format!("{BIN}/$RBBBBBB/inner/$IZZZZZZ.txt"), "not an index")
        .with_file("C:/$Extend/$I30", "ntfs index");
    for items in run_both(fs) {
        assert!(errs(&items).is_empty(), "{items:?}");
        assert_eq!(oks(&items).len(), 1, "{items:?}");
    }
}

#[test]
fn a_broken_file_is_one_err_and_the_rest_go_on() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{BIN}/$IAAAAAA.txt"), "abc")
        .with_file(format!("{BIN}/$IBBBBBB.txt"), i_v2(r"C:\b.txt", 1, T));
    for items in run_both(fs) {
        assert_eq!(errs(&items).len(), 1, "{items:?}");
        assert_eq!(oks(&items).len(), 1);
    }
}

#[test]
fn info2_entries_become_records() {
    let dir = "C:/Recycler/S-1-5-21-9-9-9-500";
    let rec = |path, index| Rec {
        path,
        index,
        drive: 2,
        removed: false,
    };
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(
            format!("{dir}/INFO2"),
            info2(800, &[rec(r"C:\one.txt", 1), rec(r"C:\two.txt", 2)]),
        )
        .with_file(format!("{dir}/Dc1.txt"), "x");
    for items in run_both(fs) {
        let records = oks(&items);
        assert_eq!(records.len(), 2, "{items:?}");
        assert!(
            string_of(records[0], "recyclebin.content_path")
                .unwrap()
                .ends_with("Dc1.txt")
        );
        assert!(list(records[0], "recyclebin.anomalies").is_empty());
        assert_eq!(
            list(records[1], "recyclebin.anomalies"),
            ["content_missing"]
        );
        assert_eq!(
            string_of(records[0], dictionary::USER_ID),
            Some("S-1-5-21-9-9-9-500")
        );
    }
}

#[test]
fn an_oversized_i_file_is_a_limit_error() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{BIN}/$IAAAAAA.txt"), vec![0u8; 128 * 1024 + 1]);
    for items in run_both(fs) {
        assert!(oks(&items).is_empty());
        assert!(errs(&items)[0].limit().is_some(), "{items:?}");
    }
}

#[test]
fn a_collection_in_its_own_layout_is_found_by_name() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("host/files/bin/$IAAAAAA.txt", i_v2(r"C:\a.txt", 1, T));
    for items in run_both(fs) {
        let records = oks(&items);
        assert_eq!(records.len(), 1, "{items:?}");
        assert_eq!(
            string_of(records[0], dictionary::ARTIFACT_LOCATED_BY),
            Some("file_name")
        );
    }
}

#[test]
fn bin_folders_are_found_whatever_their_case() {
    // Content with no index: only listing the bin folder can see it.
    let fs =
        InMemoryVirtualFileSystem::new().with_file("C:/$RECYCLE.BIN/S-1-5-18/$RCCCCCC.exe", "x");
    for items in run_both(fs) {
        assert_eq!(oks(&items).len(), 1, "{items:?}");
    }
}

/// Counts the files opened, to see that records are read one at a time.
struct Counting {
    inner: InMemoryVirtualFileSystem,
    opens: Arc<std::sync::atomic::AtomicUsize>,
}

impl FileSystem for Counting {
    fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        self.opens.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.open(path)
    }
    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        self.inner.metadata(path)
    }
    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        self.inner.read_dir(path)
    }
    fn source(&self) -> SourceKind {
        self.inner.source()
    }
}

#[test]
fn a_large_bin_is_read_one_file_at_a_time() {
    let mut inner = InMemoryVirtualFileSystem::new();
    for n in 0..5 {
        inner.add_file(format!("{BIN}/$IAAAAA{n}.txt"), i_v2(r"C:\a.txt", 1, T));
    }
    let opens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fs: Arc<dyn FileSystem> = Arc::new(Counting {
        inner,
        opens: opens.clone(),
    });
    let sources = TriageSources::builder().vfs(fs).build();
    let triage = TriageContext::new("HOST", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let ParserRun::Pull(mut records) = RecycleBinParserFactory::new().open(&ctx).unwrap() else {
        panic!("a pull run");
    };
    records.next().unwrap().unwrap();
    assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(records.count(), 4);
}

#[test]
fn files_inside_an_xp_deleted_folder_are_ignored() {
    let rec = Rec {
        path: r"C:\dir",
        index: 1,
        drive: 2,
        removed: false,
    };
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("host/Recycler/S-1-5-21-1/INFO2", info2(800, &[rec]))
        .with_file("host/Recycler/S-1-5-21-1/Dc1/INFO2", "not an index")
        .with_file("host/Recycler/S-1-5-21-1/Dc1/$IAAAAAA.txt", "not an index");
    for items in run_both(fs) {
        assert!(errs(&items).is_empty(), "{items:?}");
        assert_eq!(oks(&items).len(), 1, "{items:?}");
    }
}

#[test]
fn an_800_byte_info2_record_is_labelled_by_its_layout() {
    let rec = Rec {
        path: r"C:\a",
        index: 1,
        drive: 2,
        removed: false,
    };
    let mut bytes = info2(800, &[rec]);
    bytes[20 + 280..].fill(0);
    let item = read_info2(&bytes).unwrap().remove(0).unwrap();
    assert_eq!(
        (item.original_path.as_str(), item.format),
        (r"C:\a", RecycleFormat::Info2Unicode)
    );
}

#[test]
fn a_host_folder_called_dc1_is_not_a_deleted_folder() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("cases/DC1/$IAAAAAA.txt", i_v2(r"C:\a.txt", 1, T));
    for items in run_both(fs) {
        assert_eq!(oks(&items).len(), 1, "{items:?}");
    }
}

#[test]
fn a_cancelled_run_stops_the_name_search() {
    let mut fs = InMemoryVirtualFileSystem::new();
    fs.add_file("host/a/b/c/d/$IAAAAAA.txt", "x");
    let read = cancelled_reads(&RecycleBinParserFactory::new(), fs, "host");
    assert!(!read.iter().any(|r| r.contains("host/a/b")), "{read:?}");
}

/// INFO2 records the space the file took on disk, not its length.
#[test]
fn an_info2_size_is_not_reported_as_the_file_size() {
    let rec = Rec {
        path: r"C:\a.exe",
        index: 1,
        drive: 2,
        removed: false,
    };
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("C:/RECYCLER/S-1-5-21-1/INFO2", info2(800, &[rec]))
        .with_file("C:/RECYCLER/S-1-5-21-1/Dc1.exe", "x");
    for items in run_both(fs) {
        let record = oks(&items)[0];
        assert!(record.field("file.size").is_none(), "{record:?}");
        assert!(
            record.field("recyclebin.size_on_disk").is_some(),
            "{record:?}"
        );
    }
}

#[test]
fn a_windows_volume_is_not_searched_by_name() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("C:/Windows/notepad.exe", "x")
        .with_file("C:/backup/$IAAAAAA.txt", i_v2(r"C:\a.txt", 1, T));
    let items = run(
        &RecycleBinParserFactory::new(),
        TriageSources::builder().vfs(Arc::new(fs)).build(),
    );
    assert!(items.is_empty(), "{items:?}");
}

#[test]
fn the_fat_recycled_folder_is_a_standard_place() {
    let rec = Rec {
        path: r"C:\a.exe",
        index: 1,
        drive: 2,
        removed: false,
    };
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("C:/WINDOWS/notepad.exe", "x")
        .with_file("C:/Recycled/INFO2", info2(800, &[rec]))
        .with_file("C:/Recycled/Dc1.exe", "x");
    for items in run_both(fs) {
        assert_eq!(oks(&items).len(), 1, "{items:?}");
        assert!(errs(&items).is_empty(), "{items:?}");
    }
}

#[test]
fn a_mounted_folder_reports_an_orphan_once_with_or_without_a_catalog() {
    let fs = mounted(&[
        (
            "$Recycle.Bin/S-1-5-21-1/$IAAAAAA.txt",
            i_v2(r"C:\a.txt", 1, T),
        ),
        ("$Recycle.Bin/S-1-5-21-1/$RBBBBBB.txt", vec![1]),
        ("Windows/a", vec![]),
    ]);
    let definition = catalog("WindowsRecycleBinMetadata", &[r"\$Recycle.Bin\*\$I*"]);
    for items in run_mounted(&RecycleBinParserFactory::new(), fs, definition) {
        assert_eq!(oks(&items).len(), 2, "{items:?}");
    }
}
