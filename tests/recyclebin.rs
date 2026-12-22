mod common;

use common::*;
use forensic_rs::prelude::*;
use frnsc_winfiles::recyclebin::{RecycleFormat, read_i_file, read_info2};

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
