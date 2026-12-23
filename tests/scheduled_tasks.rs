mod common;

use std::sync::Arc;

use common::*;
use forensic_rs::dictionary;
use forensic_rs::prelude::testing::TestingRegistry;
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::InMemoryVirtualFileSystem;
use frnsc_winfiles::tasks::{
    FoundFile, ScheduledTasksParserFactory, StandardTree, TaskAnomaly, join, parse_task_xml,
    read_task_cache,
};
use sha2::{Digest, Sha256};

const TASKS: &str = "C:/Windows/System32/Tasks";
const GUID: &str = "{11111111-1111-1111-1111-111111111111}";

fn xml(actions: &str) -> Vec<u8> {
    format!(
        "<Task><RegistrationInfo><Author>me</Author><Date>2020-01-01T00:00:00</Date></RegistrationInfo>\
         <Settings><Hidden>true</Hidden></Settings><Actions>{actions}</Actions></Task>"
    )
    .into_bytes()
}

fn exec(command: &str) -> String {
    format!("<Exec><Command>{command}</Command></Exec>")
}

fn healthy_xml() -> Vec<u8> {
    xml(&exec("a.exe"))
}

/// The registry's side of the task `\Name`, matching `xml`.
struct Reg {
    path: &'static str,
    guid: &'static str,
    command: &'static str,
    hash: Vec<u8>,
    index: u32,
    sd: bool,
}

impl Reg {
    fn of(xml: &[u8]) -> Self {
        Self {
            path: r"\Updater",
            guid: GUID,
            command: "a.exe",
            hash: Sha256::digest(xml).to_vec(),
            index: 3,
            sd: true,
        }
    }

    fn tree(&self, reg: &mut TestingRegistry) {
        let key = format!(r"{TASK_CACHE}\Tree{}", self.path);
        reg.add_value(&key, "Id", RegValue::new_sz(self.guid));
        reg.add_value(&key, "Index", RegValue::DWord(self.index));
        if self.sd {
            reg.add_value(&key, "SD", RegValue::Binary(vec![1]));
        }
    }

    fn task(&self, reg: &mut TestingRegistry) {
        let key = format!(r"{TASK_CACHE}\Tasks\{}", self.guid);
        reg.add_value(&key, "Path", RegValue::new_sz(self.path));
        let actions = actions(3, &[exec_action(3, self.command, "")]);
        reg.add_value(&key, "Actions", RegValue::Binary(actions));
        reg.add_value(
            &key,
            "DynamicInfo",
            RegValue::Binary(dynamic_info(T, T + 1, T + 2)),
        );
        reg.add_value(&key, "Hash", RegValue::Binary(self.hash.clone()));
    }

    fn registry(&self) -> TestingRegistry {
        let mut reg = empty_cache();
        self.tree(&mut reg);
        self.task(&mut reg);
        reg
    }
}

fn empty_cache() -> TestingRegistry {
    let mut reg = TestingRegistry::empty();
    reg.add_key(&format!(r"{TASK_CACHE}\Tree"));
    reg.add_key(&format!(r"{TASK_CACHE}\Tasks"));
    reg
}

fn files(entries: &[(&str, Vec<u8>)]) -> InMemoryVirtualFileSystem {
    let mut fs = InMemoryVirtualFileSystem::new();
    for (path, bytes) in entries {
        fs.add_file(*path, bytes.clone());
    }
    fs
}

fn one_file(bytes: Vec<u8>) -> InMemoryVirtualFileSystem {
    files(&[(&format!("{TASKS}/Updater"), bytes)])
}

fn parse(
    fs: Option<InMemoryVirtualFileSystem>,
    reg: Option<TestingRegistry>,
) -> Vec<ForensicResult<ForensicData>> {
    let mut sources = TriageSources::builder();
    if let Some(fs) = fs {
        sources = sources.vfs(Arc::new(fs));
    }
    if let Some(reg) = reg {
        sources = sources.registry(Arc::new(reg));
    }
    run(&ScheduledTasksParserFactory::new(), sources.build())
}

fn task<'a>(items: &'a [ForensicResult<ForensicData>], path: &str) -> &'a ForensicData {
    let found: Vec<_> = oks(items)
        .into_iter()
        .filter(|r| string_of(r, "task.path") == Some(path))
        .collect();
    assert_eq!(found.len(), 1, "{path}: {items:?}");
    found[0]
}

fn anomalies(items: &[ForensicResult<ForensicData>], path: &str) -> Vec<String> {
    list(task(items, path), "task.anomalies")
}

#[test]
fn a_healthy_task_is_one_record_with_both_sources() {
    let xml = healthy_xml();
    let items = parse(Some(one_file(xml.clone())), Some(Reg::of(&xml).registry()));
    assert!(errs(&items).is_empty(), "{items:?}");
    assert_eq!(oks(&items).len(), 1);
    let r = task(&items, r"\Updater");
    assert!(list(r, "task.anomalies").is_empty(), "{r:?}");
    assert_eq!(list(r, "task.sources"), ["xml", "registry"]);
    assert_eq!(list(r, "task.actions"), ["a.exe"]);
    assert_eq!(string_of(r, "task.name"), Some("Updater"));
    assert_eq!(string_of(r, "task.guid"), Some(GUID));
    assert_eq!(string_of(r, "task.author"), Some("me"));
    assert_eq!(
        string_of(r, "task.registration_date"),
        Some("2020-01-01T00:00:00")
    );
    assert_eq!(r.field("task.hidden"), Some(&Field::from(true)));
    assert_eq!(
        string_of(r, dictionary::PROCESS_COMMAND_LINE),
        Some("a.exe")
    );
    assert_eq!(
        string_of(r, dictionary::EVENT_ACTION),
        Some("task-registered")
    );
    for field in [
        dictionary::TIMESTAMP,
        "task.registered",
        "task.last_run",
        "task.last_success",
    ] {
        assert!(r.field(field).is_some(), "{field}");
    }
}

#[test]
fn each_anomaly() {
    let xml_bytes = healthy_xml();
    let good = || Reg::of(&xml_bytes);
    let with = |reg: TestingRegistry| parse(Some(one_file(xml_bytes.clone())), Some(reg));
    let only = |items: &[ForensicResult<ForensicData>], name: &str| {
        assert_eq!(anomalies(items, r"\Updater"), [name], "{items:?}");
    };

    // The folder is there, the file is not.
    let other = files(&[(&format!("{TASKS}/Other"), healthy_xml())]);
    let items = parse(Some(other), Some(good().registry()));
    only(&items, "missing_file");
    assert_eq!(anomalies(&items, r"\Other"), ["unregistered_file"]);

    only(
        &with(
            Reg {
                sd: false,
                ..good()
            }
            .registry(),
        ),
        "missing_sd",
    );
    only(&with(Reg { index: 0, ..good() }.registry()), "index_zero");
    only(
        &with(
            Reg {
                command: "evil.exe",
                ..good()
            }
            .registry(),
        ),
        "action_mismatch",
    );
    only(
        &with(
            Reg {
                hash: vec![0; 32],
                ..good()
            }
            .registry(),
        ),
        "file_hash_mismatch",
    );

    let mut tree_only = empty_cache();
    good().tree(&mut tree_only);
    only(&with(tree_only), "orphan_tree_key");

    let mut task_only = empty_cache();
    good().task(&mut task_only);
    only(&with(task_only), "orphan_task_key");
}

#[test]
fn a_mismatch_keeps_both_values_and_reports_the_file() {
    let xml = healthy_xml();
    let reg = Reg {
        command: "evil.exe",
        ..Reg::of(&xml)
    }
    .registry();
    let items = parse(Some(one_file(xml)), Some(reg));
    let r = task(&items, r"\Updater");
    assert_eq!(list(r, "task.xml.actions"), ["a.exe"]);
    assert_eq!(list(r, "task.registry.actions"), ["evil.exe"]);
    assert_eq!(list(r, "task.actions"), ["a.exe"]);
}

#[test]
fn path_case_does_not_split_a_task() {
    let xml = healthy_xml();
    let reg = Reg {
        path: r"\UPDATER",
        ..Reg::of(&xml)
    }
    .registry();
    let items = parse(Some(one_file(xml)), Some(reg));
    assert_eq!(oks(&items).len(), 1, "{items:?}");
    assert!(list(oks(&items)[0], "task.anomalies").is_empty());
}

#[test]
fn com_tasks_and_missing_actions_do_not_mismatch() {
    let com =
        xml("<ComHandler><ClassId>{58fb76b9-ac85-4e55-ac04-427593b1d060}</ClassId></ComHandler>");
    let reg = Reg::of(&com);
    let mut registry = empty_cache();
    reg.tree(&mut registry);
    reg.task(&mut registry);
    let key = format!(r"{TASK_CACHE}\Tasks\{GUID}");
    registry.add_value(
        &key,
        "Actions",
        RegValue::Binary(actions(3, &[com_action("")])),
    );
    let items = parse(Some(one_file(com)), Some(registry));
    let r = task(&items, r"\Updater");
    assert!(list(r, "task.anomalies").is_empty(), "{r:?}");
    assert!(r.field(dictionary::PROCESS_COMMAND_LINE).is_none());

    let xml = healthy_xml();
    let reg = Reg::of(&xml);
    let mut registry = empty_cache();
    reg.tree(&mut registry);
    registry.add_value(
        &format!(r"{TASK_CACHE}\Tasks\{GUID}"),
        "Path",
        RegValue::new_sz(r"\Updater"),
    );
    let items = parse(Some(one_file(xml)), Some(registry));
    assert!(anomalies(&items, r"\Updater").is_empty(), "{items:?}");
}

/// A source with no scheduled tasks at all has nothing to check: a pipeline counts every parser
/// error as a loss.
#[test]
fn a_source_with_neither_task_files_nor_taskcache_says_nothing() {
    let other = || InMemoryVirtualFileSystem::new().with_file("C:/Windows/notes.txt", "x");
    for (fs, reg) in [
        (Some(other()), None),
        (Some(other()), Some(TestingRegistry::empty())),
    ] {
        let items = parse(fs, reg);
        assert!(items.is_empty(), "{items:?}");
    }
}

/// A collection folder answers to `C:/…` without holding a `C:` folder. An inventory or a lock
/// names its files without the drive, so the parser must open them that way.
#[test]
fn a_source_without_a_drive_folder_is_read_without_the_drive() {
    let fs = mounted(&[("Windows/System32/Tasks/Updater", healthy_xml())]);
    let items = run(
        &ScheduledTasksParserFactory::new(),
        TriageSources::builder().vfs(fs).build(),
    );
    let records = oks(&items);
    assert_eq!(records.len(), 1, "{items:?}");
    let path = string_of(records[0], dictionary::ARTIFACT_PATH).unwrap();
    assert_eq!(path, "Windows/System32/Tasks/Updater");
}

/// A pipeline plans a parser, and locks its inputs, by the definitions it declares.
#[test]
fn the_parser_declares_the_scheduled_tasks_definition() {
    let factory = ScheduledTasksParserFactory::new();
    let declared = &factory.descriptor().requirements;
    assert!(
        matches!(&declared[..], [Requirement::Artifact(a)] if &*a.name == "WindowsScheduledTasks"),
        "{declared:?}"
    );
}

#[test]
fn an_unavailable_source_raises_no_accusation() {
    let xml = healthy_xml();
    for (fs, reg) in [
        (Some(one_file(xml.clone())), None),
        (None, Some(Reg::of(&xml).registry())),
        (Some(one_file(xml.clone())), Some(TestingRegistry::empty())),
    ] {
        let items = parse(fs, reg);
        assert_eq!(errs(&items).len(), 1, "{items:?}");
        assert!(anomalies(&items, r"\Updater").is_empty(), "{items:?}");
    }
}

#[test]
fn unlisted_folder_and_unreadable_file_are_not_missing() {
    let xml = healthy_xml();
    let reg = Reg {
        path: r"\Folder\Updater",
        ..Reg::of(&xml)
    }
    .registry();
    let cache = read_task_cache(&reg).unwrap().unwrap();
    let tree = StandardTree {
        present: true,
        unlisted: vec![r"\folder".into()],
        unlisted_registry: Vec::new(),
    };
    let joined = join(Vec::new(), Some(cache.tasks), &tree);
    assert!(joined[0].anomalies.is_empty(), "{:?}", joined[0].anomalies);

    let found = FoundFile {
        task_path: r"\A\B".into(),
        path: FPathBuf::from("C:/x"),
        task: parse_task_xml(&xml).ok(),
        sha256: None,
        standard: true,
    };
    let tree = StandardTree {
        present: true,
        unlisted: Vec::new(),
        unlisted_registry: vec![r"\A".into()],
    };
    let joined = join(vec![found], Some(Vec::new()), &tree);
    assert!(joined[0].anomalies.is_empty(), "{:?}", joined[0].anomalies);
    assert_eq!(TaskAnomaly::UnregisteredFile.name(), "unregistered_file");

    let items = parse(
        Some(one_file(b"<Task".to_vec())),
        Some(Reg::of(&xml).registry()),
    );
    assert_eq!(errs(&items).len(), 1, "{items:?}");
    let r = task(&items, r"\Updater");
    assert_eq!(list(r, "task.anomalies"), ["file_hash_mismatch"]);
}

#[test]
fn other_trees_are_reported_not_compared() {
    let xml = healthy_xml();
    let fs = files(&[
        (&format!("{TASKS}/Updater"), xml.clone()),
        ("C:/Windows/SysWOW64/Tasks/Wow", xml.clone()),
        ("C:/Windows.old/Windows/System32/Tasks/Old", xml.clone()),
    ]);
    let items = parse(Some(fs), Some(Reg::of(&xml).registry()));
    assert!(errs(&items).is_empty(), "{items:?}");
    assert_eq!(oks(&items).len(), 3, "{items:?}");
    for path in [r"\Updater", r"\Wow", r"\Old"] {
        assert!(anomalies(&items, path).is_empty(), "{path}");
    }
    assert_eq!(list(task(&items, r"\Wow"), "task.sources"), ["xml"]);
}

#[test]
fn job_files_are_unsupported_errors() {
    let xml = healthy_xml();
    let fs = files(&[
        (&format!("{TASKS}/Updater"), xml.clone()),
        ("C:/Windows/Tasks/At1.job", vec![0; 4]),
        ("C:/Windows/Tasks/SA.DAT", vec![0; 4]),
    ]);
    let items = parse(Some(fs), Some(Reg::of(&xml).registry()));
    assert_eq!(errs(&items).len(), 1, "{items:?}");
    assert!(errs(&items)[0].is_unsupported());
}

/// Windows writes task files as UTF-16 with a BOM and hashes them without it.
#[test]
fn the_registry_hash_is_of_the_file_without_its_bom() {
    let text = String::from_utf8(healthy_xml()).unwrap();
    let body = utf16(&text);
    let mut with_bom = vec![0xFF, 0xFE];
    with_bom.extend(&body);
    let items = parse(Some(one_file(with_bom)), Some(Reg::of(&body).registry()));
    assert!(errs(&items).is_empty(), "{items:?}");
    assert!(anomalies(&items, r"\Updater").is_empty(), "{items:?}");
}

/// Past the depth limit the task must still be seen, and the cut said.
#[test]
fn a_deeply_nested_task_does_not_vanish() {
    let xml = healthy_xml();
    let path: &'static str = Box::leak(format!(r"{}\evil", r"\a".repeat(40)).into_boxed_str());
    let file = format!("{TASKS}{}", path.replace('\\', "/"));
    let reg = Reg {
        path,
        ..Reg::of(&xml)
    }
    .registry();
    let items = parse(Some(files(&[(&file, xml.clone())])), Some(reg));
    assert!(
        errs(&items).iter().any(|e| e.limit().is_some()),
        "{items:?}"
    );
    assert!(anomalies(&items, path).is_empty(), "{items:?}");
}

#[test]
fn a_tree_key_with_a_bad_id_does_not_make_its_file_unregistered() {
    let xml = healthy_xml();
    let mut reg = empty_cache();
    let key = format!(r"{TASK_CACHE}\Tree\Updater");
    reg.add_value(&key, "Id", RegValue::DWord(1));
    let items = parse(Some(one_file(xml)), Some(reg));
    assert_eq!(errs(&items).len(), 1, "{items:?}");
    assert!(anomalies(&items, r"\Updater").is_empty(), "{items:?}");
}

/// What Windows itself leaves behind: an Index 0 Tree key with its SD, no Tasks key, no file.
#[test]
fn a_stock_leftover_tree_key_has_one_name_of_its_own() {
    let xml = healthy_xml();
    let leftover = |sd| {
        let mut reg = Reg::of(&xml).registry();
        Reg {
            path: r"\Old",
            guid: "{22222222-2222-2222-2222-222222222222}",
            index: 0,
            sd,
            ..Reg::of(&xml)
        }
        .tree(&mut reg);
        parse(Some(one_file(xml.clone())), Some(reg))
    };
    assert_eq!(anomalies(&leftover(true), r"\Old"), ["stale_tree_key"]);
    // Without the SD it is how a task is hidden: every fact stays.
    assert_eq!(
        anomalies(&leftover(false), r"\Old"),
        [
            "missing_file",
            "missing_sd",
            "index_zero",
            "orphan_tree_key"
        ]
    );
    // Without the Tasks folder, nobody saw that there is no file.
    let mut reg = empty_cache();
    Reg {
        index: 0,
        ..Reg::of(&xml)
    }
    .tree(&mut reg);
    let items = parse(None, Some(reg));
    assert_eq!(
        anomalies(&items, r"\Updater"),
        ["index_zero", "orphan_tree_key"]
    );
}

#[test]
fn task_paths_match_whatever_the_case_of_any_letter() {
    let xml = healthy_xml();
    let reg = Reg {
        path: r"\ACTUALIZACIÓN",
        ..Reg::of(&xml)
    }
    .registry();
    let fs = files(&[(&format!("{TASKS}/Actualización"), xml)]);
    let items = parse(Some(fs), Some(reg));
    assert_eq!(oks(&items).len(), 1, "{items:?}");
    assert!(list(oks(&items)[0], "task.anomalies").is_empty());
}

#[test]
fn two_files_differing_only_by_case_are_both_reported() {
    let xml = healthy_xml();
    let fs = files(&[
        (&format!("{TASKS}/Updater"), xml.clone()),
        (&format!("{TASKS}/updater"), xml.clone()),
    ]);
    let items = parse(Some(fs), Some(Reg::of(&xml).registry()));
    assert_eq!(oks(&items).len(), 2, "{items:?}");
}

#[test]
fn booleans_are_read_whatever_their_case() {
    let task = parse_task_xml(
        b"<Task><Settings><Enabled>False</Enabled><Hidden>TRUE</Hidden></Settings></Task>",
    )
    .unwrap();
    assert!(!task.enabled && task.hidden);
}

#[test]
fn a_cancelled_run_stops_reading_task_files() {
    let fs = files(&[
        (&format!("{TASKS}/a"), healthy_xml()),
        (&format!("{TASKS}/b"), healthy_xml()),
        (&format!("{TASKS}/c"), healthy_xml()),
    ]);
    let read = cancelled_reads(&ScheduledTasksParserFactory::new(), fs, "Tasks/a");
    assert_eq!(
        read.iter().filter(|r| r.starts_with("open ")).count(),
        1,
        "{read:?}"
    );
}

#[test]
fn a_windows_volume_reports_its_other_task_folders_and_no_stray_ones() {
    let xml = healthy_xml();
    let fs = files(&[
        ("C:/Windows/SysWOW64/Tasks/wow", xml.clone()),
        ("C:/Windows.old/Windows/System32/Tasks/old", xml.clone()),
        ("C:/backup/Windows/System32/Tasks/stray", xml),
    ]);
    let items = parse(Some(fs), None);
    let mut paths: Vec<_> = oks(&items)
        .iter()
        .map(|r| string_of(r, "task.path").unwrap().to_string())
        .collect();
    paths.sort();
    assert_eq!(paths, [r"\old", r"\wow"], "{items:?}");
}

/// Behind a `ChRootFileSystem`, as evidence is opened, a search spells paths without `C:`.
#[test]
fn each_task_file_is_reported_once_from_a_mounted_folder() {
    let xml = healthy_xml();
    let mut inner = InMemoryVirtualFileSystem::new();
    inner.add_file("evidence/Windows/System32/Tasks/Updater", xml.clone());
    let fs: std::sync::Arc<dyn FileSystem> = std::sync::Arc::new(ChRootFileSystem::new(
        "evidence",
        std::sync::Arc::new(inner),
    ));
    let sources = TriageSources::builder().vfs(fs).build();
    let items = run(&ScheduledTasksParserFactory::new(), sources);
    assert_eq!(oks(&items).len(), 1, "{items:?}");
}

#[test]
fn tasks_under_a_second_spelling_of_system32_are_read() {
    let xml = healthy_xml();
    for (first, second) in [("System32", "system32"), ("system32", "System32")] {
        let fs = files(&[
            (&format!("C:/Windows/{first}/other"), Vec::new()),
            (&format!("C:/Windows/{second}/Tasks/Updater"), xml.clone()),
        ]);
        let items = parse(Some(fs), Some(Reg::of(&xml).registry()));
        assert!(errs(&items).is_empty(), "{second}: {items:?}");
        assert!(anomalies(&items, r"\Updater").is_empty(), "{second}");
    }
}

#[test]
fn a_source_that_does_not_know_c_is_read_from_its_root() {
    let xml = healthy_xml();
    let fs = files(&[("Windows/System32/Tasks/Updater", xml.clone())]);
    let items = parse(Some(fs), Some(Reg::of(&xml).registry()));
    assert!(errs(&items).is_empty(), "{items:?}");
    assert_eq!(oks(&items).len(), 1, "{items:?}");
    assert_eq!(list(oks(&items)[0], "task.sources"), ["xml", "registry"]);
}

/// A hostile tree can leave a great many unread folders: the join must not compare each with each.
#[test]
fn the_join_stays_fast_with_many_unread_folders() {
    let tree = StandardTree {
        present: true,
        unlisted: (0..30_000).map(|n| format!(r"\gone{n}")).collect(),
        unlisted_registry: Vec::new(),
    };
    let found = (0..30_000)
        .map(|n| FoundFile {
            task_path: format!(r"\task{n}"),
            path: FPathBuf::from("x"),
            task: None,
            sha256: None,
            standard: true,
        })
        .collect();
    let started = std::time::Instant::now();
    let joined = join(
        found,
        Some(Vec::new()),
        &StandardTree {
            unlisted_registry: tree.unlisted.clone(),
            ..tree
        },
    );
    assert_eq!(joined.len(), 30_000);
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

#[test]
fn a_collection_with_one_tasks_folder_is_compared_with_the_registry() {
    let xml = healthy_xml();
    let fs = files(&[
        ("host/C/Windows/System32/Tasks/Updater", xml.clone()),
        // Neither of these is a second installation to choose between.
        ("host/C/Windows/SysWOW64/Tasks/Wow", xml.clone()),
        ("host/C/Windows.old/Windows/System32/Tasks/Old", xml.clone()),
    ]);
    let items = parse(Some(fs), Some(Reg::of(&xml).registry()));
    assert!(errs(&items).is_empty(), "{items:?}");
    assert_eq!(oks(&items).len(), 3, "{items:?}");
    let updater = task(&items, r"\Updater");
    assert_eq!(list(updater, "task.sources"), ["xml", "registry"]);
    assert!(list(updater, "task.anomalies").is_empty(), "{updater:?}");
    // It was found by searching, and says so.
    assert_eq!(
        string_of(updater, dictionary::ARTIFACT_LOCATED_BY),
        Some("file_name")
    );
}

#[test]
fn a_collection_with_two_tasks_folders_is_not_compared() {
    let xml = healthy_xml();
    let fs = files(&[
        ("a/C/Windows/System32/Tasks/Updater", xml.clone()),
        ("b/C/Windows/System32/Tasks/Updater", xml.clone()),
    ]);
    let items = parse(Some(fs), Some(Reg::of(&xml).registry()));
    assert_eq!(errs(&items).len(), 1, "{items:?}");
    assert_eq!(oks(&items).len(), 3, "{items:?}");
    assert!(
        oks(&items)
            .iter()
            .all(|r| list(r, "task.anomalies").is_empty())
    );
}
