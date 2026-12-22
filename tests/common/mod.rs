#![allow(dead_code)]
//! Synthetic fixtures.

pub const T: u64 = 133_514_430_230_000_000;

pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn padded(mut bytes: Vec<u8>, len: usize) -> Vec<u8> {
    assert!(bytes.len() <= len);
    bytes.resize(len, 0);
    bytes
}

pub fn i_v1(path: &str, size: u64, filetime: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [1, size, filetime] {
        out.extend(v.to_le_bytes());
    }
    out.extend(padded(utf16(path), 520));
    out
}

pub fn i_v2(path: &str, size: u64, filetime: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [2, size, filetime] {
        out.extend(v.to_le_bytes());
    }
    let mut name = utf16(path);
    name.extend([0, 0]);
    out.extend(((name.len() / 2) as u32).to_le_bytes());
    out.extend(name);
    out
}

/// One `INFO2` record. `removed` zeroes the first ANSI byte, as Windows does.
pub struct Rec {
    pub path: &'static str,
    pub index: u32,
    pub drive: u32,
    pub removed: bool,
}

pub fn info2(record_size: u32, records: &[Rec]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [5u32, 0, 0, record_size, 0] {
        out.extend(v.to_le_bytes());
    }
    for r in records {
        let mut ansi = padded(r.path.bytes().collect(), 260);
        if r.removed {
            ansi[0] = 0;
        }
        out.extend(ansi);
        out.extend(r.index.to_le_bytes());
        out.extend(r.drive.to_le_bytes());
        out.extend(T.to_le_bytes());
        out.extend(4096u32.to_le_bytes());
        if record_size == 800 {
            out.extend(padded(utf16(r.path), 520));
        }
    }
    out
}
