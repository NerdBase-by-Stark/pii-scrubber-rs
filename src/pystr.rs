//! Text that may hold lone surrogates, as Python's `str` can (spec 6.1).
//!
//! The Python edition records a file name that is not valid UTF-8 with
//! `surrogateescape`: each undecodable byte becomes U+DC80..U+DCFF. Such a
//! character cannot live in a Rust `String`, so map strings are kept as
//! WTF-8 bytes. Valid text is plain UTF-8; a lone surrogate is its three-byte
//! generalised UTF-8 form. JSON writes a lone surrogate as `\udcXX`.

use std::fmt;

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct PyStr(Box<[u8]>);

impl PyStr {
    pub fn new(s: &str) -> Self {
        PyStr(s.as_bytes().into())
    }

    /// Already WTF-8 (for example from the JSON reader).
    pub fn from_wtf8(b: &[u8]) -> Self {
        PyStr(b.into())
    }

    /// Bytes of a file name, decoded as Python's `surrogateescape` would. On Windows a
    /// name is held as WTF-8 (`osname`), so a lone surrogate there is the name's own
    /// character and is kept as it is, as the Python edition on Windows keeps it.
    pub fn from_os_bytes(b: &[u8]) -> Self {
        Self::from_os_bytes_as(b, cfg!(windows))
    }

    /// As `from_os_bytes`; `wtf8` keeps a lone surrogate in WTF-8 form as itself.
    pub fn from_os_bytes_as(b: &[u8], wtf8: bool) -> Self {
        let mut out = Vec::with_capacity(b.len());
        let mut rest = b;
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    out.extend_from_slice(s.as_bytes());
                    break;
                }
                Err(e) => {
                    let ok = e.valid_up_to();
                    out.extend_from_slice(&rest[..ok]);
                    if wtf8 && surrogate_at(&rest[ok..]).is_some() {
                        out.extend_from_slice(&rest[ok..ok + 3]);
                        rest = &rest[ok + 3..];
                        continue;
                    }
                    let bad = e.error_len().unwrap_or(rest.len() - ok);
                    for &byte in &rest[ok..ok + bad] {
                        push_code_point(&mut out, 0xDC00 + byte as u32);
                    }
                    rest = &rest[ok + bad..];
                }
            }
        }
        PyStr(out.into())
    }

    pub fn as_wtf8(&self) -> &[u8] {
        &self.0
    }

    /// The text, when it holds no lone surrogate.
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// For messages: lone surrogates shown as U+FFFD.
    pub fn lossy(&self) -> String {
        self.code_points()
            .map(|cp| char::from_u32(cp).unwrap_or('\u{fffd}'))
            .collect()
    }

    /// Code points, lone surrogates included.
    pub fn code_points(&self) -> CodePoints<'_> {
        CodePoints { b: &self.0, i: 0 }
    }

    /// Bytes as Python's `surrogateescape` writes them: U+DC80..U+DCFF become the
    /// single byte they stand for; any other lone surrogate stays in WTF-8 form.
    pub fn to_escaped_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.0.len());
        for cp in self.code_points() {
            if (0xDC80..=0xDCFF).contains(&cp) {
                out.push((cp - 0xDC00) as u8);
            } else {
                push_code_point(&mut out, cp);
            }
        }
        out
    }
}

impl fmt::Debug for PyStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.lossy())
    }
}

impl From<&str> for PyStr {
    fn from(s: &str) -> Self {
        PyStr::new(s)
    }
}

impl From<String> for PyStr {
    fn from(s: String) -> Self {
        PyStr(s.into_bytes().into())
    }
}

/// The character UTF-8 encodes at the start of `b`, and its length in bytes.
pub fn char_at(b: &[u8]) -> Option<(char, usize)> {
    let len = match *b.first()? {
        0x00..=0x7F => 1,
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    let s = std::str::from_utf8(b.get(..len)?).ok()?;
    s.chars().next().map(|c| (c, len))
}

/// The lone surrogate written in WTF-8 form (three bytes) at the start of `b`.
pub fn surrogate_at(b: &[u8]) -> Option<u16> {
    match b {
        [0xED, b1 @ 0xA0..=0xBF, b2 @ 0x80..=0xBF, ..] => {
            Some(0xD000 | (u16::from(b1 & 0x3F) << 6) | u16::from(b2 & 0x3F))
        }
        _ => None,
    }
}

pub fn push_code_point(out: &mut Vec<u8>, cp: u32) {
    if cp < 0x80 {
        out.push(cp as u8);
    } else if cp < 0x800 {
        out.push(0xC0 | (cp >> 6) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    } else if cp < 0x10000 {
        out.push(0xE0 | (cp >> 12) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    } else {
        out.push(0xF0 | (cp >> 18) as u8);
        out.push(0x80 | ((cp >> 12) & 0x3F) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    }
}

pub struct CodePoints<'a> {
    b: &'a [u8],
    i: usize,
}

impl Iterator for CodePoints<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        let b = self.b;
        let i = self.i;
        let first = *b.get(i)?;
        let (len, init) = match first {
            0x00..=0x7F => (1, first as u32),
            0xC0..=0xDF => (2, (first & 0x1F) as u32),
            0xE0..=0xEF => (3, (first & 0x0F) as u32),
            _ => (4, (first & 0x07) as u32),
        };
        let mut cp = init;
        for k in 1..len {
            cp = (cp << 6) | (b.get(i + k).copied().unwrap_or(0x80) & 0x3F) as u32;
        }
        self.i = (i + len).min(b.len());
        Some(cp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surrogateescape_round_trip() {
        let raw = b"caf\xe9-\xff.log";
        let p = PyStr::from_os_bytes(raw);
        assert!(p.as_str().is_none());
        assert_eq!(p.to_escaped_bytes(), raw);
        let cps: Vec<u32> = p.code_points().collect();
        assert_eq!(cps[3], 0xDCE9);
    }
}
