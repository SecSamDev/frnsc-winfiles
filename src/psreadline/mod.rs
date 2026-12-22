//! PSReadLine history: the commands typed into interactive PowerShell hosts.

mod parser;
mod utf16;

use std::io::{BufRead, BufReader, Chain, Cursor, Read};

use forensic_rs::prelude::*;

pub use parser::{DEFINITION, FIELDS, PowerShellHistoryParserFactory};
use utf16::Utf16ToUtf8;

/// The most bytes of one command that are kept.
const MAX_COMMAND: usize = 64 * 1024;
/// The most bytes of one history that are read.
pub(crate) const MAX_FILE: u64 = 256 * 1024 * 1024;

/// One command, as typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryCommand {
    pub command: String,
    /// The line it starts on, from 1.
    pub line: u64,
    /// It was longer than 64 KiB and was cut.
    pub truncated: bool,
    /// Bytes that are not the file's encoding were replaced.
    pub invalid_encoding: bool,
}

type Source<R> = Chain<Cursor<Vec<u8>>, R>;

enum Decoded<R: Read> {
    Utf8(Source<R>),
    Utf16(Utf16ToUtf8<Source<R>>),
}

impl<R: Read> Read for Decoded<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Utf8(r) => r.read(buf),
            Self::Utf16(r) => r.read(buf),
        }
    }
}

enum State<R: Read> {
    /// The encoding is not known yet.
    Start(R),
    Lines(BufReader<Decoded<R>>),
    Done,
}

/// The commands of one history file, read a line at a time. Lines PSReadLine joined with a
/// trailing backtick are one command; empty lines are skipped.
pub struct HistoryReader<R: Read> {
    state: State<R>,
    line: u64,
    read: u64,
}

/// One physical line: its kept bytes, whether some were dropped, and whether it ends in a
/// backtick (which a cut line can't say from the kept bytes).
struct Line {
    bytes: Vec<u8>,
    cut: bool,
    continues: bool,
}

impl<R: Read> HistoryReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            state: State::Start(reader),
            line: 0,
            read: 0,
        }
    }

    fn open(mut reader: R) -> std::io::Result<BufReader<Decoded<R>>> {
        let mut start = [0u8; 4];
        let mut len = 0;
        while len < start.len() {
            match reader.read(&mut start[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let (skip, big_endian) = match start[..len] {
            [0xFF, 0xFE, ..] => (2, Some(false)),
            [0xFE, 0xFF, ..] => (2, Some(true)),
            [0xEF, 0xBB, 0xBF, ..] => (3, None),
            // No mark, but two characters each padded with a zero byte: UTF-16.
            [a, 0, b, 0] if a != 0 && b != 0 => (0, Some(false)),
            [0, a, 0, b] if a != 0 && b != 0 => (0, Some(true)),
            _ => (0, None),
        };
        let source = Cursor::new(start[skip..len].to_vec()).chain(reader);
        Ok(BufReader::new(match big_endian {
            Some(big_endian) => Decoded::Utf16(Utf16ToUtf8::new(source, big_endian)),
            None => Decoded::Utf8(source),
        }))
    }

    /// The next physical line without its line ending; `None` at the end of the file.
    fn next_line(&mut self) -> ForensicResult<Option<Line>> {
        let State::Lines(reader) = &mut self.state else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        let mut cut = false;
        // The last two bytes of the line, kept or not.
        let mut tail = [0u8; 2];
        let mut any = false;
        loop {
            let chunk = match reader.fill_buf() {
                Ok(chunk) => chunk,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if chunk.is_empty() {
                break;
            }
            any = true;
            let end = chunk.iter().position(|b| *b == b'\n');
            let part = &chunk[..end.unwrap_or(chunk.len())];
            let room = (MAX_COMMAND + 1).saturating_sub(bytes.len());
            bytes.extend_from_slice(&part[..part.len().min(room)]);
            cut |= part.len() > room;
            for b in &part[part.len().saturating_sub(2)..] {
                tail = [tail[1], *b];
            }
            let used = part.len() + usize::from(end.is_some());
            reader.consume(used);
            self.read += used as u64;
            if self.read > MAX_FILE {
                return Err(ForensicError::limit_exceeded(
                    "psreadline.history",
                    LimitExceeded::MaterializedBytes {
                        at: self.read,
                        max: MAX_FILE,
                    },
                ));
            }
            if end.is_some() {
                break;
            }
        }
        if !any {
            return Ok(None);
        }
        self.line += 1;
        let returned = tail[1] == b'\r';
        if returned && !cut {
            bytes.pop();
        }
        let continues = if returned { tail[0] } else { tail[1] } == b'`';
        Ok(Some(Line {
            bytes,
            cut,
            continues,
        }))
    }

    fn next_command(&mut self) -> ForensicResult<Option<HistoryCommand>> {
        let mut command: Vec<u8> = Vec::new();
        let mut first = 0;
        let mut truncated = false;
        while let Some(mut line) = self.next_line()? {
            if first == 0 {
                if line.bytes.is_empty() {
                    continue;
                }
                first = self.line;
            }
            if line.continues && !line.cut {
                line.bytes.pop();
            }
            let room = MAX_COMMAND.saturating_sub(command.len());
            truncated |= line.cut || line.bytes.len() > room;
            command.extend_from_slice(&line.bytes[..line.bytes.len().min(room)]);
            if !line.continues {
                return Ok(Some(finish(command, first, truncated)));
            }
            if command.len() < MAX_COMMAND {
                command.push(b'\n');
            }
        }
        // The file ended inside a continued command: the join that never happened goes.
        if command.last() == Some(&b'\n') {
            command.pop();
        }
        Ok((first != 0).then(|| finish(command, first, truncated)))
    }
}

fn finish(mut bytes: Vec<u8>, line: u64, truncated: bool) -> HistoryCommand {
    // A cut can split the last character; that is the cut, not the file's encoding.
    if truncated
        && let Err(e) = std::str::from_utf8(&bytes)
        && e.error_len().is_none()
    {
        bytes.truncate(e.valid_up_to());
    }
    let (command, invalid_encoding) = match String::from_utf8(bytes) {
        Ok(command) => (command, false),
        Err(e) => (String::from_utf8_lossy(e.as_bytes()).into_owned(), true),
    };
    HistoryCommand {
        command,
        line,
        truncated,
        invalid_encoding,
    }
}

impl<R: Read> Iterator for HistoryReader<R> {
    type Item = ForensicResult<HistoryCommand>;

    fn next(&mut self) -> Option<Self::Item> {
        if let State::Start(_) = self.state {
            let State::Start(reader) = std::mem::replace(&mut self.state, State::Done) else {
                return None;
            };
            match Self::open(reader) {
                Ok(lines) => self.state = State::Lines(lines),
                Err(e) => return Some(Err(e.into())),
            }
        }
        match self.next_command() {
            Ok(Some(command)) => Some(Ok(command)),
            Ok(None) => {
                self.state = State::Done;
                None
            }
            Err(e) => {
                self.state = State::Done;
                Some(Err(e))
            }
        }
    }
}
