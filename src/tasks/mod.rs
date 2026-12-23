//! Scheduled tasks: the XML files under `System32\Tasks` and the registry's `TaskCache`.

mod cache;
mod join;
mod parser;
mod xml;

pub use cache::{
    CacheTask, DynamicInfo, TaskCache, parse_actions, parse_dynamic_info, read_task_cache,
};
pub use join::{FoundFile, JoinedTask, StandardTree, TaskAnomaly, join};
pub use parser::{DEFINITION, FIELDS, ScheduledTasksParserFactory};
pub use xml::{TaskFile, parse_task_xml};

/// One thing a task does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TaskAction {
    Exec {
        command: String,
        arguments: Option<String>,
        working_dir: Option<String>,
    },
    ComHandler {
        /// Upper case, with braces.
        class_id: String,
        data: Option<String>,
    },
    /// An action this crate names but does not decode (e-mail, message box).
    Other { kind: String },
}

impl TaskAction {
    /// The action as one line: what would run.
    pub fn text(&self) -> String {
        let with = |head: String, tail: &Option<String>| match tail {
            Some(tail) if !tail.is_empty() => format!("{head} {tail}"),
            _ => head,
        };
        match self {
            Self::Exec {
                command, arguments, ..
            } => with(command.clone(), arguments),
            Self::ComHandler { class_id, data } => with(format!("com:{class_id}"), data),
            Self::Other { kind } => kind.clone(),
        }
    }
}

/// A CLSID as the registry writes it.
pub(crate) fn normalize_clsid(text: &str) -> String {
    format!("{{{}}}", text.trim_matches(['{', '}'])).to_ascii_uppercase()
}

/// The form task paths are compared in: Windows ignores the case of any letter.
fn fold(path: &str) -> String {
    path.to_lowercase()
}
