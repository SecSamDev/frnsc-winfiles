//! UTF-16 history files (rewritten by an editor or a redirect) as a UTF-8 stream.

use std::io::Read;

/// An unpaired surrogate becomes this byte, which no UTF-8 holds, so the line is flagged.
const INVALID: u8 = 0xFF;

pub(crate) struct Utf16ToUtf8<R> {
    inner: R,
    big_endian: bool,
    out: Vec<u8>,
    pos: usize,
    /// A byte or a high surrogate waiting for its other half.
    half_unit: Option<u8>,
    high: Option<u16>,
    ended: bool,
}

impl<R: Read> Utf16ToUtf8<R> {
    pub fn new(inner: R, big_endian: bool) -> Self {
        Self {
            inner,
            big_endian,
            out: Vec::new(),
            pos: 0,
            half_unit: None,
            high: None,
            ended: false,
        }
    }

    fn unit(&mut self, unit: u16) {
        if let Some(high) = self.high.take() {
            if (0xDC00..0xE000).contains(&unit) {
                let code = 0x10000 + (u32::from(high - 0xD800) << 10) + u32::from(unit - 0xDC00);
                self.push(char::from_u32(code));
                return;
            }
            self.out.push(INVALID);
        }
        if (0xD800..0xDC00).contains(&unit) {
            self.high = Some(unit);
        } else {
            self.push(char::from_u32(u32::from(unit)));
        }
    }

    fn push(&mut self, c: Option<char>) {
        match c {
            Some(c) => self
                .out
                .extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
            None => self.out.push(INVALID),
        }
    }

    fn fill(&mut self) -> std::io::Result<()> {
        let mut chunk = [0u8; 4096];
        let n = self.inner.read(&mut chunk)?;
        self.out.clear();
        self.pos = 0;
        if n == 0 {
            self.ended = true;
            if self.half_unit.take().is_some() || self.high.take().is_some() {
                self.out.push(INVALID);
            }
        }
        for &byte in &chunk[..n] {
            match self.half_unit.take() {
                None => self.half_unit = Some(byte),
                Some(first) => {
                    let pair = [first, byte];
                    self.unit(if self.big_endian {
                        u16::from_be_bytes(pair)
                    } else {
                        u16::from_le_bytes(pair)
                    });
                }
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for Utf16ToUtf8<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.pos == self.out.len() && !self.ended {
            self.fill()?;
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
