mod common;

use common::*;
use forensic_rs::prelude::testing::TestingRegistry;
use forensic_rs::prelude::*;
use frnsc_winfiles::tasks::{
    CacheTask, TaskAction, TaskCache, parse_actions, parse_dynamic_info, read_task_cache,
};

#[test]
fn dynamic_info_36_and_28_bytes() {
    let at = |v| Some(ForensicTimestamp::from_win_filetime(v));
    let info = parse_dynamic_info(&dynamic_info(T, T + 1, T + 2)).unwrap();
    assert_eq!(
        (info.registered, info.last_run, info.last_success),
        (at(T), at(T + 1), at(T + 2))
    );
    let short = parse_dynamic_info(&dynamic_info(T, 0, 0)[..28]).unwrap();
    assert_eq!(
        (short.registered, short.last_run, short.last_success),
        (at(T), None, None)
    );
    assert!(parse_dynamic_info(&dynamic_info(T, 0, 0)[..27]).is_err());
}

#[test]
fn actions_of_every_version_exec_and_com() {
    for version in [1, 2, 3] {
        let bytes = actions(
            version,
            &[exec_action(version, "cmd.exe", "/c x"), com_action("d")],
        );
        assert_eq!(
            parse_actions(&bytes).unwrap(),
            [
                TaskAction::Exec {
                    command: "cmd.exe".into(),
                    arguments: Some("/c x".into()),
                    working_dir: None,
                },
                TaskAction::ComHandler {
                    class_id: "{58FB76B9-AC85-4E55-AC04-427593B1D060}".into(),
                    data: Some("d".into()),
                },
            ]
        );
    }
}

#[test]
fn bad_actions_are_errors() {
    let good = actions(3, &[exec_action(3, "cmd.exe", "")]);
    let unknown = actions(3, &[0x1234u16.to_le_bytes().to_vec(), counted("")]);
    let mut huge = actions(3, &[exec_action(3, "a", "")]);
    huge[2..6].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut odd = actions(3, &[]);
    odd[2..6].copy_from_slice(&11u32.to_le_bytes());
    for bad in [actions(9, &[]), unknown, huge, odd] {
        assert!(parse_actions(&bad).is_err());
    }
    // The context alone is a valid, empty list; every other cut is an error.
    let header = actions(3, &[]).len();
    for n in (0..good.len()).filter(|n| *n != header) {
        assert!(parse_actions(&good[..n]).is_err(), "{n}");
    }
}

struct Task {
    path: &'static str,
    guid: &'static str,
}

fn add(reg: &mut TestingRegistry, task: &Task) {
    let tree = format!(r"{TASK_CACHE}\Tree{}", task.path);
    reg.add_value(&tree, "Id", RegValue::new_sz(task.guid));
    reg.add_value(&tree, "Index", RegValue::DWord(3));
    reg.add_value(&tree, "SD", RegValue::Binary(vec![1, 2, 3]));
    add_task_key(reg, task);
}

fn add_task_key(reg: &mut TestingRegistry, task: &Task) {
    let key = format!(r"{TASK_CACHE}\Tasks\{}", task.guid);
    reg.add_value(&key, "Path", RegValue::new_sz(task.path));
    reg.add_value(&key, "Author", RegValue::new_sz("me"));
    reg.add_value(
        &key,
        "Actions",
        RegValue::Binary(actions(3, &[exec_action(3, "a.exe", "")])),
    );
    reg.add_value(&key, "DynamicInfo", RegValue::Binary(dynamic_info(T, 0, 0)));
    reg.add_value(&key, "Hash", RegValue::Binary(vec![7; 32]));
}

const NESTED: Task = Task {
    path: r"\A\B",
    guid: "{11111111-1111-1111-1111-111111111111}",
};

fn cache(reg: &TestingRegistry) -> TaskCache {
    read_task_cache(reg).unwrap().unwrap()
}

fn find<'a>(cache: &'a TaskCache, path: &str) -> &'a CacheTask {
    cache.tasks.iter().find(|t| t.path == path).unwrap()
}

#[test]
fn reads_tree_and_tasks() {
    let mut reg = TestingRegistry::empty();
    add(&mut reg, &NESTED);
    let cache = cache(&reg);
    assert!(
        cache.errors.is_empty() && cache.unlisted.is_empty(),
        "{:?}",
        cache.errors
    );
    assert_eq!(cache.tasks.len(), 1);
    let task = find(&cache, r"\A\B");
    assert_eq!(task.guid.as_deref(), Some(NESTED.guid));
    assert_eq!(task.author.as_deref(), Some("me"));
    assert_eq!(task.hash.as_deref(), Some(&[7u8; 32][..]));
    assert_eq!(task.actions.as_ref().unwrap()[0].text(), "a.exe");
    assert!(task.dynamic.as_ref().unwrap().registered.is_some());
    assert_eq!((task.has_sd, task.index), (true, Some(3)));
    assert!(!task.orphan_tree && !task.orphan_task);
    assert!(task.key.ends_with(r"Tree\A\B"));
}

#[test]
fn missing_sd_and_orphans_are_reported() {
    let mut reg = TestingRegistry::empty();
    add(&mut reg, &NESTED);
    let hidden = format!(r"{TASK_CACHE}\Tree\Hidden");
    reg.add_value(
        &hidden,
        "Id",
        RegValue::new_sz("{22222222-2222-2222-2222-222222222222}"),
    );
    add_task_key(
        &mut reg,
        &Task {
            path: r"\Lost",
            guid: "{33333333-3333-3333-3333-333333333333}",
        },
    );
    let cache = cache(&reg);
    let hidden = find(&cache, r"\Hidden");
    assert!(!hidden.has_sd && hidden.orphan_tree && hidden.actions.is_none());
    let lost = find(&cache, r"\Lost");
    assert!(lost.orphan_task && lost.actions.is_some());
}

#[test]
fn bad_values_are_errors_beside_the_task() {
    let mut reg = TestingRegistry::empty();
    add(&mut reg, &NESTED);
    let key = format!(r"{TASK_CACHE}\Tasks\{}", NESTED.guid);
    reg.add_value(&key, "Actions", RegValue::Binary(vec![9]));
    reg.add_value(&key, "DynamicInfo", RegValue::DWord(1));
    let cache = cache(&reg);
    assert_eq!(cache.errors.len(), 2, "{:?}", cache.errors);
    let task = find(&cache, r"\A\B");
    assert!(task.actions.is_none() && task.dynamic.is_none());
    assert!(task.hash.is_some());
}

#[test]
fn no_task_cache_is_none() {
    assert!(
        read_task_cache(&TestingRegistry::empty())
            .unwrap()
            .is_none()
    );
}
