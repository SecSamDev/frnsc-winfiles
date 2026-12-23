mod common;

use std::sync::Arc;

use common::*;
use forensic_rs::dictionary;
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::InMemoryVirtualFileSystem;
use frnsc_winfiles::psreadline::{HistoryCommand, HistoryReader, PowerShellHistoryParserFactory};

fn commands(bytes: &[u8]) -> Vec<HistoryCommand> {
    HistoryReader::new(bytes).map(Result::unwrap).collect()
}

fn read(bytes: &[u8]) -> Vec<(String, u64)> {
    commands(bytes)
        .into_iter()
        .map(|c| (c.command, c.line))
        .collect()
}

fn own(expected: &[(&str, u64)]) -> Vec<(String, u64)> {
    expected.iter().map(|(c, l)| (c.to_string(), *l)).collect()
}

#[test]
fn joins_backtick_continuations_and_numbers_first_lines() {
    let got = read(b"\xEF\xBB\xBFdir\r\nGet-ChildItem `\r\n  -Recurse\r\n\r\nwhoami\r\n");
    assert_eq!(
        got,
        own(&[("dir", 1), ("Get-ChildItem \n  -Recurse", 2), ("whoami", 5)])
    );
}

#[test]
fn a_trailing_backtick_at_eof_is_still_emitted() {
    assert_eq!(read(b"a `"), own(&[("a ", 1)]));
    assert_eq!(read(b"a `\n"), own(&[("a ", 1)]));
}

#[test]
fn decodes_utf16_with_bom() {
    let text = "whoami\r\nhostname \u{1F600}\r\n";
    for big in [false, true] {
        let mut bytes = if big {
            vec![0xFE, 0xFF]
        } else {
            vec![0xFF, 0xFE]
        };
        for unit in text.encode_utf16() {
            bytes.extend(if big {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            });
        }
        let got = commands(&bytes);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].command, "whoami");
        assert_eq!(got[1].command, "hostname \u{1F600}");
        assert!(got.iter().all(|c| !c.invalid_encoding));
    }
}

#[test]
fn bad_utf8_is_replaced_and_flagged() {
    let got = commands(b"a\xFFb\nok\n");
    assert_eq!(got[0].command, "a\u{FFFD}b");
    assert!(got[0].invalid_encoding);
    assert!(!got[1].invalid_encoding);
}

#[test]
fn a_huge_line_is_cut_and_flagged() {
    let mut bytes = vec![b'a'; 200_000];
    bytes.extend(b"\nok\n");
    let got = commands(&bytes);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].command.len(), 65536);
    assert!(got[0].truncated && !got[0].invalid_encoding);
    assert_eq!(
        (got[1].command.as_str(), got[1].line, got[1].truncated),
        ("ok", 2, false)
    );
}

#[test]
fn a_cut_multibyte_character_is_not_an_encoding_error() {
    let mut bytes = vec![b'a'; 65535];
    bytes.extend("é\n".as_bytes());
    let got = commands(&bytes);
    assert!(got[0].truncated && !got[0].invalid_encoding);
}

fn history_path(user: &str, file: &str) -> String {
    format!("C:/Users/{user}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadline/{file}")
}

const DEFINITION_PATHS: &[&str] =
    &[r"%%users.appdata%%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"];

fn run_both(fs: InMemoryVirtualFileSystem) -> [Vec<ForensicResult<ForensicData>>; 2] {
    let fs: Arc<dyn FileSystem> = Arc::new(fs);
    let definition = catalog("WindowsPowerShellHistory", DEFINITION_PATHS);
    let parser = PowerShellHistoryParserFactory::new();
    [
        run(&parser, TriageSources::builder().vfs(fs.clone()).build()),
        run(
            &parser,
            TriageSources::builder().vfs(fs).catalog(definition).build(),
        ),
    ]
}

#[test]
fn records_have_user_host_and_no_timestamp() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(history_path("j.doe", "ConsoleHost_history.txt"), "whoami\n")
        .with_file(
            history_path("j.doe", "Visual Studio Code Host_history.txt"),
            "dir\n",
        )
        .with_file("C:/Users/j.doe/other_history.txt", "no");
    for items in run_both(fs) {
        assert!(errs(&items).is_empty(), "{items:?}");
        let records = oks(&items);
        assert_eq!(records.len(), 2, "{items:?}");
        let mut hosts: Vec<_> = records
            .iter()
            .map(|r| string_of(r, "powershell.host").unwrap())
            .collect();
        hosts.sort();
        assert_eq!(hosts, ["ConsoleHost", "Visual Studio Code Host"]);
        for r in records {
            assert_eq!(string_of(r, dictionary::USER_NAME), Some("j.doe"));
            assert_eq!(
                string_of(r, dictionary::EVENT_ACTION),
                Some("command-history")
            );
            assert!(string_of(r, dictionary::PROCESS_COMMAND_LINE).is_some());
            assert_eq!(r.field("powershell.line"), Some(&Field::U64(1)));
            assert!(r.field(dictionary::TIMESTAMP).is_none());
        }
    }
}

#[test]
fn a_collection_in_its_own_layout_is_found_by_name() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("host/x/PSReadLine/ConsoleHost_history.txt", "whoami\n");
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
fn a_collection_with_two_users_reads_every_host_with_or_without_a_catalog() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("host/C/Users/a/PSReadLine/ConsoleHost_history.txt", "one\n")
        .with_file(
            "host/C/Users/b/PSReadLine/Visual Studio Code Host_history.txt",
            "two\n",
        );
    for items in run_both(fs) {
        assert_eq!(oks(&items).len(), 2, "{items:?}");
    }
}

#[test]
fn system_and_service_profiles_are_read_too() {
    let tail = "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt";
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(history_path("bob", "ConsoleHost_history.txt"), "a\n")
        .with_file(
            format!("C:/Windows/System32/config/systemprofile/{tail}"),
            "b\n",
        )
        .with_file(
            format!("C:/Windows/ServiceProfiles/LocalService/{tail}"),
            "c\n",
        );
    for items in run_both(fs) {
        let mut users: Vec<_> = oks(&items)
            .iter()
            .map(|r| {
                string_of(r, dictionary::USER_NAME)
                    .unwrap_or("-")
                    .to_string()
            })
            .collect();
        users.sort();
        assert_eq!(users, ["LocalService", "bob", "systemprofile"], "{items:?}");
    }
}

#[test]
fn utf16_without_a_bom_is_recognised() {
    let text = "whoami\r\ndir\r\n";
    for big in [false, true] {
        let bytes: Vec<u8> = text
            .encode_utf16()
            .flat_map(|u| {
                if big {
                    u.to_be_bytes()
                } else {
                    u.to_le_bytes()
                }
            })
            .collect();
        assert_eq!(read(&bytes), own(&[("whoami", 1), ("dir", 2)]), "big={big}");
    }
    assert_eq!(read(b"a\nb"), own(&[("a", 1), ("b", 2)]));
}

#[test]
fn the_user_is_the_profile_not_an_earlier_folder_called_users() {
    let fs = InMemoryVirtualFileSystem::new().with_file(
        "cases/Users/x/host/C/Users/alice/PSReadLine/ConsoleHost_history.txt",
        "a\n",
    );
    for items in run_both(fs) {
        assert_eq!(
            string_of(oks(&items)[0], dictionary::USER_NAME),
            Some("alice")
        );
    }
}

#[test]
fn a_cancelled_run_stops_the_name_search() {
    let mut fs = InMemoryVirtualFileSystem::new();
    fs.add_file("host/a/b/c/d/PSReadLine/x_history.txt", "x");
    let read = cancelled_reads(&PowerShellHistoryParserFactory::new(), fs, "host");
    assert!(!read.iter().any(|r| r.contains("host/a/b")), "{read:?}");
}

#[test]
fn a_windows_volume_is_not_searched_by_name() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("C:/Windows/notepad.exe", "x")
        .with_file("C:/backup/PSReadLine/x_history.txt", "one\n");
    let items = run(
        &PowerShellHistoryParserFactory::new(),
        TriageSources::builder().vfs(Arc::new(fs)).build(),
    );
    assert!(items.is_empty(), "{items:?}");
}

#[test]
fn histories_of_a_previous_installation_are_read() {
    let tail = "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt";
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("C:/Windows/notepad.exe", "x")
        .with_file(format!("C:/Windows.old/Users/bob/{tail}"), "old\n");
    for items in run_both(fs) {
        assert_eq!(oks(&items).len(), 1, "{items:?}");
    }
}

const HISTORY_TAIL: &str =
    "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt";

#[test]
fn a_mounted_folder_reads_each_command_once_with_or_without_a_catalog() {
    let path = format!("Users/bob/{HISTORY_TAIL}");
    let fs = mounted(&[(&path, b"whoami\n".to_vec()), ("Windows/a", vec![])]);
    let definition = catalog("WindowsPowerShellHistory", DEFINITION_PATHS);
    for items in run_mounted(&PowerShellHistoryParserFactory::new(), fs, definition) {
        assert_eq!(oks(&items).len(), 1, "{items:?}");
    }
}

/// Real collections hold both `System32` and `system32`.
#[test]
fn folders_that_differ_only_by_case_are_all_read() {
    for (first, second) in [("System32", "system32"), ("system32", "System32")] {
        let system = format!("C:/Windows/{second}/config/systemprofile/{HISTORY_TAIL}");
        let fs = InMemoryVirtualFileSystem::new()
            .with_file(format!("C:/Windows/{first}/other"), "")
            .with_file(system, "a\n");
        for items in run_both(fs) {
            assert_eq!(oks(&items).len(), 1, "{second}: {items:?}");
        }
    }
}

/// The run's catalog names the files an inventory or a lock knows: a file the profiles list too
/// is read, and reported, under the catalog's spelling.
#[test]
fn a_file_the_catalog_finds_keeps_the_catalogs_spelling() {
    let path = format!("Users/bob/{HISTORY_TAIL}");
    let fs = mounted(&[(&path, b"whoami\n".to_vec()), ("Windows/a", vec![])]);
    let definition = catalog("WindowsPowerShellHistory", DEFINITION_PATHS);
    let [_, with] = run_mounted(&PowerShellHistoryParserFactory::new(), fs, definition);
    let record = oks(&with)[0];
    let spelled = string_of(record, dictionary::ARTIFACT_PATH).unwrap();
    assert!(!spelled.starts_with("C:"), "{spelled}");
}

#[test]
fn a_mounted_collection_reads_each_command_once() {
    let path = format!("Users/bob/{HISTORY_TAIL}");
    let fs = mounted(&[(&path, b"whoami\n".to_vec())]);
    let definition = catalog("WindowsPowerShellHistory", DEFINITION_PATHS);
    for items in run_mounted(&PowerShellHistoryParserFactory::new(), fs, definition) {
        assert_eq!(oks(&items).len(), 1, "{items:?}");
    }
}
