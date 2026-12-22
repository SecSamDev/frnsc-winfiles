//! Recycle Bin metadata: `$I` files (Vista and later) and `INFO2` (XP and earlier).

mod parser;

use forensic_rs::prelude::*;

use crate::bytes::{Bytes, filetime, latin1z, utf16z};

pub use parser::{DEFINITION, FIELDS, RecycleBinParserFactory};

/// The path field of a version 1 `$I` file and the Unicode path of an `INFO2` record.
const WIDE_PATH: usize = 520;
/// Some version 1 files are one byte short of the path field.
const SHORT_V1_PATH: usize = WIDE_PATH - 1;
const ANSI_PATH: usize = 260;

/// Which layout an item was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecycleFormat {
    IndexV1,
    IndexV2,
    Info2Ansi,
    Info2Unicode,
}

impl RecycleFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IndexV1 => "i_v1",
            Self::IndexV2 => "i_v2",
            Self::Info2Ansi => "info2_ansi",
            Self::Info2Unicode => "info2_unicode",
        }
    }
}

/// One deleted item. For `INFO2`, `size` is the space on disk rather than the file's length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecycledItem {
    pub original_path: String,
    pub size: u64,
    pub deleted: Option<ForensicTimestamp>,
    pub format: RecycleFormat,
    /// `INFO2` only: the number in the content file's `D<letter><index>` name.
    pub index: Option<u32>,
    /// `INFO2` only: 0 is `A:`.
    pub drive: Option<u32>,
    /// `INFO2` only: the entry was restored or removed from the bin.
    pub removed: bool,
}

/// Reads one `$I` file.
pub fn read_i_file(bytes: &[u8]) -> ForensicResult<RecycledItem> {
    let mut b = Bytes::new(bytes, "recyclebin.$I");
    let version = b.u64()?;
    let size = b.u64()?;
    let deleted = filetime(b.u64()?);
    let (format, path) = match version {
        1 => {
            let len = b.remaining().clamp(SHORT_V1_PATH, WIDE_PATH);
            (RecycleFormat::IndexV1, b.take(len)?)
        }
        2 => {
            let len = (b.u32()? as usize).saturating_mul(2);
            (RecycleFormat::IndexV2, b.take(len)?)
        }
        other => {
            return Err(ForensicError::invalid_version(
                "recyclebin.$I",
                2,
                u32::try_from(other).unwrap_or(u32::MAX),
            ));
        }
    };
    Ok(RecycledItem {
        original_path: utf16z(path),
        size,
        deleted,
        format,
        index: None,
        drive: None,
        removed: false,
    })
}

/// Reads an `INFO2` file. The outer error is a header that can't be read; a truncated last
/// record is one inner error after the whole ones.
pub fn read_info2(bytes: &[u8]) -> ForensicResult<Vec<ForensicResult<RecycledItem>>> {
    let mut b = Bytes::new(bytes, "recyclebin.INFO2");
    let version = b.u32()?;
    if !matches!(version, 4 | 5) {
        return Err(ForensicError::invalid_version(
            "recyclebin.INFO2",
            5,
            version,
        ));
    }
    b.take(8)?;
    let record_size = b.u32()? as usize;
    b.u32()?;
    let unicode = match record_size {
        280 => false,
        800 => true,
        other => {
            return Err(ForensicError::invalid_format(
                "recyclebin.INFO2",
                format!("record size {other} is neither 280 nor 800"),
            ));
        }
    };
    let mut items = Vec::new();
    while b.remaining() > 0 {
        match b.take(record_size) {
            Ok(record) => items.push(info2_record(record, unicode)),
            Err(e) => {
                items.push(Err(e));
                break;
            }
        }
    }
    Ok(items)
}

fn info2_record(record: &[u8], unicode: bool) -> ForensicResult<RecycledItem> {
    let mut b = Bytes::new(record, "recyclebin.INFO2");
    let ansi = b.take(ANSI_PATH)?;
    let index = b.u32()?;
    let drive = b.u32()?;
    let deleted = filetime(b.u64()?);
    let size = u64::from(b.u32()?);
    let removed = ansi.first() == Some(&0);
    let mut original_path = if unicode {
        utf16z(b.take(WIDE_PATH)?)
    } else {
        String::new()
    };
    let format = if unicode {
        RecycleFormat::Info2Unicode
    } else {
        RecycleFormat::Info2Ansi
    };
    if original_path.is_empty() {
        // Removing an entry zeroes the drive letter; the drive number still gives it.
        original_path = match ansi {
            [0, rest @ ..] if drive < 26 => {
                format!("{}{}", char::from(b'A' + drive as u8), latin1z(rest))
            }
            [0, rest @ ..] => latin1z(rest),
            _ => latin1z(ansi),
        };
    }
    Ok(RecycledItem {
        original_path,
        size,
        deleted,
        format,
        index: Some(index),
        drive: Some(drive),
        removed,
    })
}
