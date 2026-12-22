//! Checked reads from evidence bytes.

use forensic_rs::prelude::*;

/// A reader of little-endian fields that fails, naming `what`, instead of running past the end.
pub(crate) struct Bytes<'a> {
    data: &'a [u8],
    pos: usize,
    what: &'static str,
}

impl<'a> Bytes<'a> {
    pub fn new(data: &'a [u8], what: &'static str) -> Self {
        Self { data, pos: 0, what }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn take(&mut self, len: usize) -> ForensicResult<&'a [u8]> {
        if len > self.remaining() {
            return Err(ForensicError::invalid_format(
                self.what,
                format!(
                    "needs {len} bytes at offset {}, {} left",
                    self.pos,
                    self.remaining()
                ),
            ));
        }
        let out = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> ForensicResult<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub fn u16(&mut self) -> ForensicResult<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> ForensicResult<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> ForensicResult<u64> {
        self.array().map(u64::from_le_bytes)
    }
}

/// UTF-16LE up to the first NUL; unpaired surrogates are replaced.
pub(crate) fn utf16z(data: &[u8]) -> String {
    let units = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0);
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Latin-1 up to the first NUL: the system code page is not known from the file.
pub(crate) fn latin1z(data: &[u8]) -> String {
    data.iter()
        .take_while(|b| **b != 0)
        .map(|b| *b as char)
        .collect()
}

/// A FILETIME, or `None` for zero, which means unset rather than 1601.
pub(crate) fn filetime(value: u64) -> Option<ForensicTimestamp> {
    (value != 0).then(|| ForensicTimestamp::from_win_filetime(value))
}
