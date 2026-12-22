//! The task file: UTF-16 (or UTF-8) XML in the Task Scheduler schema.

use std::borrow::Cow;

use forensic_rs::prelude::*;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::Event;

use super::{TaskAction, normalize_clsid};

/// The largest task file that is read.
pub(crate) const MAX_FILE: u64 = 1024 * 1024;
const MAX_DEPTH: usize = 64;
const WHAT: &str = "tasks.xml";

/// What a task file says. The file's creator controls all of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskFile {
    pub author: Option<String>,
    /// `RegistrationInfo/Date` as written.
    pub date: Option<String>,
    /// The principal's `UserId`, else its `GroupId`.
    pub user: Option<String>,
    pub run_level: Option<String>,
    pub enabled: bool,
    pub hidden: bool,
    /// Element name, then `start=` and `every=` when the trigger has them.
    pub triggers: Vec<String>,
    pub actions: Vec<TaskAction>,
}

fn invalid(reason: impl Into<CompactString>) -> ForensicError {
    ForensicError::invalid_format(WHAT, reason)
}

/// UTF-8 text from a file in any encoding the Task Scheduler reads.
fn decode(bytes: &[u8]) -> ForensicResult<Cow<'_, str>> {
    let (body, big_endian) = match bytes {
        [0xFF, 0xFE, rest @ ..] => (rest, Some(false)),
        [0xFE, 0xFF, rest @ ..] => (rest, Some(true)),
        [b'<', 0, ..] => (bytes, Some(false)),
        [0xEF, 0xBB, 0xBF, rest @ ..] => (rest, None),
        _ => (bytes, None),
    };
    let Some(big_endian) = big_endian else {
        return std::str::from_utf8(body)
            .map(Cow::Borrowed)
            .map_err(|e| invalid(format!("not UTF-8: {e}")));
    };
    if !body.len().is_multiple_of(2) {
        return Err(invalid("odd number of bytes in a UTF-16 file"));
    }
    let units = body.chunks_exact(2).map(|c| {
        let pair = [c[0], c[1]];
        if big_endian {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        }
    });
    Ok(Cow::Owned(
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
    ))
}

#[derive(Default)]
struct Trigger {
    kind: String,
    start: Option<String>,
    every: Option<String>,
}

#[derive(Default)]
struct Builder {
    author: Option<String>,
    date: Option<String>,
    user_id: Option<String>,
    group_id: Option<String>,
    run_level: Option<String>,
    enabled: Option<bool>,
    hidden: bool,
    triggers: Vec<Trigger>,
    actions: Vec<TaskAction>,
}

impl Builder {
    /// An element opened; `path` ends with it.
    fn open(&mut self, path: &[String]) {
        match path {
            [_, section, name] if section == "Triggers" => self.triggers.push(Trigger {
                kind: name.clone(),
                ..Trigger::default()
            }),
            [_, section, name] if section == "Actions" => self.actions.push(match name.as_str() {
                "Exec" => TaskAction::Exec {
                    command: String::new(),
                    arguments: None,
                    working_dir: None,
                },
                "ComHandler" => TaskAction::ComHandler {
                    class_id: String::new(),
                    data: None,
                },
                _ => TaskAction::Other { kind: name.clone() },
            }),
            _ => {}
        }
    }

    /// An element closed, holding `text`; `path` still ends with it.
    fn close(&mut self, path: &[String], text: String) {
        let names: Vec<&str> = path.iter().skip(1).map(String::as_str).collect();
        match names.as_slice() {
            ["RegistrationInfo", "Author"] => self.author = Some(text),
            ["RegistrationInfo", "Date"] => self.date = Some(text),
            ["Principals", "Principal", "UserId"] => self.user_id = Some(text),
            ["Principals", "Principal", "GroupId"] => self.group_id = Some(text),
            ["Principals", "Principal", "RunLevel"] => self.run_level = Some(text),
            ["Settings", "Enabled"] => {
                self.enabled = Some(!text.eq_ignore_ascii_case("false") && text != "0")
            }
            ["Settings", "Hidden"] => {
                self.hidden = text.eq_ignore_ascii_case("true") || text == "1"
            }
            ["Triggers", _, "StartBoundary"] => {
                if let Some(trigger) = self.triggers.last_mut() {
                    trigger.start = Some(text);
                }
            }
            ["Triggers", _, "Repetition", "Interval"] => {
                if let Some(trigger) = self.triggers.last_mut() {
                    trigger.every = Some(text);
                }
            }
            ["Actions", _, field] => {
                let field = *field;
                match self.actions.last_mut() {
                    Some(TaskAction::Exec {
                        command,
                        arguments,
                        working_dir,
                    }) => match field {
                        "Command" => *command = text,
                        "Arguments" => *arguments = Some(text),
                        "WorkingDirectory" => *working_dir = Some(text),
                        _ => {}
                    },
                    Some(TaskAction::ComHandler { class_id, data }) => match field {
                        "ClassId" => *class_id = normalize_clsid(&text),
                        "Data" => *data = Some(text),
                        _ => {}
                    },
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn finish(self) -> TaskFile {
        TaskFile {
            author: self.author,
            date: self.date,
            user: self.user_id.or(self.group_id),
            run_level: self.run_level,
            enabled: self.enabled.unwrap_or(true),
            hidden: self.hidden,
            triggers: self
                .triggers
                .into_iter()
                .map(|t| {
                    let mut out = t.kind;
                    if let Some(start) = t.start {
                        out.push_str(&format!(" start={start}"));
                    }
                    if let Some(every) = t.every {
                        out.push_str(&format!(" every={every}"));
                    }
                    out
                })
                .collect(),
            actions: self.actions,
        }
    }
}

/// Reads one task file. A file with a DTD, one that is not a `Task`, and one that is cut short are
/// errors.
pub fn parse_task_xml(bytes: &[u8]) -> ForensicResult<TaskFile> {
    if bytes.len() as u64 > MAX_FILE {
        return Err(ForensicError::limit_exceeded(
            WHAT,
            LimitExceeded::MaterializedBytes {
                at: bytes.len() as u64,
                max: MAX_FILE,
            },
        ));
    }
    let text = decode(bytes)?;
    let mut reader = quick_xml::Reader::from_str(&text);
    reader.config_mut().expand_empty_elements = true;

    let mut builder = Builder::default();
    let mut path: Vec<String> = Vec::new();
    let mut content = String::new();
    let mut rooted = false;
    loop {
        let event = reader
            .read_event()
            .map_err(|e| invalid(format!("at byte {}: {e}", reader.buffer_position())))?;
        match event {
            Event::Start(start) => {
                let name = start.local_name().as_ref().to_string();
                if path.is_empty() {
                    if rooted || name != "Task" {
                        return Err(invalid("the document is not one Task element"));
                    }
                    rooted = true;
                }
                if path.len() >= MAX_DEPTH {
                    return Err(ForensicError::limit_exceeded(
                        WHAT,
                        LimitExceeded::NestingDepth {
                            at: path.len() as u32 + 1,
                            max: MAX_DEPTH as u32,
                        },
                    ));
                }
                path.push(name);
                content.clear();
                builder.open(&path);
            }
            Event::End(_) => {
                builder.close(&path, content.trim().to_string());
                content.clear();
                path.pop();
            }
            Event::Text(t) => content.push_str(&t.xml10_content()),
            Event::CData(t) => content.push_str(&t.xml10_content()),
            Event::GeneralRef(r) => {
                if let Some(c) = r
                    .resolve_char_ref()
                    .map_err(|e| invalid(format!("character reference: {e}")))?
                {
                    content.push(c);
                } else {
                    let name = r.into_inner();
                    let value = resolve_predefined_entity(&name)
                        .ok_or_else(|| invalid(format!("unknown entity {name:.40}")))?;
                    content.push_str(value);
                }
            }
            Event::DocType(_) => return Err(invalid("a DTD is not accepted")),
            Event::Eof => break,
            _ => {}
        }
    }
    if !rooted || !path.is_empty() {
        return Err(invalid("the document ends early"));
    }
    Ok(builder.finish())
}
