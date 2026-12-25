//! Text decoding rules (spec 8.3): a byte-order mark decides; otherwise UTF-8 when the
//! whole file is valid UTF-8, else cp1252 when every byte is defined in Python's cp1252,
//! else the file is withheld. Output keeps the encoding, mark and byte order (I-079).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Enc {
    Utf8,
    Utf8Sig,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
    Cp1252,
}

impl Enc {
    /// The manifest's name for the encoding, as the Python edition writes it: the byte
    /// order of UTF-16 and UTF-32 is in the output's mark, not in the name (spec 6.5).
    pub fn name(self) -> &'static str {
        match self {
            Enc::Utf8 => "utf-8",
            Enc::Utf8Sig => "utf-8-sig",
            Enc::Utf16Le | Enc::Utf16Be => "utf-16",
            Enc::Utf32Le | Enc::Utf32Be => "utf-32",
            Enc::Cp1252 => "cp1252",
        }
    }

    pub fn bom(self) -> &'static [u8] {
        match self {
            Enc::Utf8Sig => b"\xEF\xBB\xBF",
            Enc::Utf16Le => b"\xFF\xFE",
            Enc::Utf16Be => b"\xFE\xFF",
            Enc::Utf32Le => b"\xFF\xFE\x00\x00",
            Enc::Utf32Be => b"\x00\x00\xFE\xFF",
            Enc::Utf8 | Enc::Cp1252 => b"",
        }
    }
}

/// What the content of a file is, by the rules of 8.3 and the NUL test of 7.2.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Text(Enc),
    Binary,
    Undecodable,
}

const NUL_WINDOW: usize = 4096;

/// The byte-order mark at the start of `head`, UTF-32 before UTF-16 as Python checks.
pub fn bom_of(head: &[u8]) -> Option<Enc> {
    if head.starts_with(b"\xEF\xBB\xBF") {
        Some(Enc::Utf8Sig)
    } else if head.starts_with(b"\xFF\xFE\x00\x00") {
        Some(Enc::Utf32Le)
    } else if head.starts_with(b"\x00\x00\xFE\xFF") {
        Some(Enc::Utf32Be)
    } else if head.starts_with(b"\xFF\xFE") {
        Some(Enc::Utf16Le)
    } else if head.starts_with(b"\xFE\xFF") {
        Some(Enc::Utf16Be)
    } else {
        None
    }
}

/// Classifies a file fed in chunks of any size; the answer never depends on the sizes.
pub struct Classifier {
    head: Vec<u8>,
    bom: Option<Option<Enc>>,
    binary: bool,
    dec_bom: Option<Decoder>,
    bom_ok: bool,
    utf8: Decoder,
    utf8_ok: bool,
    cp_ok: bool,
    scratch: String,
}

impl Default for Classifier {
    fn default() -> Self {
        Self::new()
    }
}

impl Classifier {
    pub fn new() -> Self {
        Classifier {
            head: Vec::new(),
            bom: None,
            binary: false,
            dec_bom: None,
            bom_ok: true,
            utf8: Decoder::new(Enc::Utf8),
            utf8_ok: true,
            cp_ok: true,
            scratch: String::new(),
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if self.bom.is_none() {
            let need = 4usize.saturating_sub(self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..need]);
            if self.head.len() < 4 {
                // the whole chunk went into `head`: wait for four bytes or the end
                return;
            }
            self.decide_bom();
            let head = std::mem::take(&mut self.head);
            self.feed_body(&head);
            self.feed_body(&chunk[need..]);
            return;
        }
        self.feed_body(chunk);
    }

    fn decide_bom(&mut self) {
        let b = bom_of(&self.head);
        if let Some(e) = b {
            self.dec_bom = Some(Decoder::new(e));
        }
        self.bom = Some(b);
    }

    fn feed_body(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        match self.bom {
            Some(Some(_)) => {
                if self.bom_ok
                    && let Some(d) = self.dec_bom.as_mut()
                {
                    self.scratch.clear();
                    if d.decode(chunk, &mut self.scratch).is_err() {
                        self.bom_ok = false;
                    }
                }
            }
            _ => {
                let seen = self.utf8.consumed;
                if (seen as usize) < NUL_WINDOW {
                    let take = (NUL_WINDOW - seen as usize).min(chunk.len());
                    if chunk[..take].contains(&0) {
                        self.binary = true;
                    }
                }
                if self.utf8_ok {
                    self.scratch.clear();
                    if self.utf8.decode(chunk, &mut self.scratch).is_err() {
                        self.utf8_ok = false;
                    }
                } else {
                    self.utf8.consumed += chunk.len() as u64;
                }
                if self.cp_ok && chunk.iter().any(|&b| cp1252_char(b).is_none()) {
                    self.cp_ok = false;
                }
            }
        }
    }

    pub fn finish(mut self) -> Kind {
        if self.bom.is_none() {
            self.decide_bom();
            let head = std::mem::take(&mut self.head);
            self.feed_body(&head);
        }
        match self.bom {
            Some(Some(e)) => {
                let ok = self.bom_ok && self.dec_bom.as_mut().is_some_and(|d| d.finish().is_ok());
                if ok { Kind::Text(e) } else { Kind::Undecodable }
            }
            _ => {
                if self.binary {
                    Kind::Binary
                } else if self.utf8_ok && self.utf8.finish().is_ok() {
                    Kind::Text(Enc::Utf8)
                } else if self.cp_ok {
                    Kind::Text(Enc::Cp1252)
                } else {
                    Kind::Undecodable
                }
            }
        }
    }
}

pub fn classify(data: &[u8]) -> Kind {
    let mut c = Classifier::new();
    c.feed(data);
    c.finish()
}

#[derive(Debug)]
pub struct DecodeError;

/// Streaming decoder. Skips the byte-order mark of encodings that have one.
pub struct Decoder {
    enc: Enc,
    pending: Vec<u8>,
    bom_left: usize,
    consumed: u64,
}

impl Decoder {
    pub fn new(enc: Enc) -> Self {
        Decoder {
            enc,
            pending: Vec::new(),
            bom_left: enc.bom().len(),
            consumed: 0,
        }
    }

    pub fn decode(&mut self, input: &[u8], out: &mut String) -> Result<(), DecodeError> {
        self.consumed += input.len() as u64;
        let mut input = input;
        if self.bom_left > 0 {
            let k = self.bom_left.min(input.len());
            self.bom_left -= k;
            input = &input[k..];
        }
        let joined;
        let data: &[u8] = if self.pending.is_empty() {
            input
        } else {
            let mut v = std::mem::take(&mut self.pending);
            v.extend_from_slice(input);
            joined = v;
            &joined
        };
        let used = match self.enc {
            Enc::Utf8 | Enc::Utf8Sig => decode_utf8(data, out)?,
            Enc::Cp1252 => {
                out.reserve(data.len());
                for &b in data {
                    out.push(cp1252_char(b).ok_or(DecodeError)?);
                }
                data.len()
            }
            Enc::Utf16Le | Enc::Utf16Be => decode_utf16(data, self.enc == Enc::Utf16Be, out)?,
            Enc::Utf32Le | Enc::Utf32Be => decode_utf32(data, self.enc == Enc::Utf32Be, out)?,
        };
        self.pending.extend_from_slice(&data[used..]);
        Ok(())
    }

    pub fn finish(&mut self) -> Result<(), DecodeError> {
        if self.pending.is_empty() && self.bom_left == 0 {
            Ok(())
        } else if self.bom_left > 0 && self.enc.bom().len() == self.bom_left {
            // empty input for an encoding with a mark cannot happen (the mark chose it)
            Ok(())
        } else {
            Err(DecodeError)
        }
    }
}

fn decode_utf8(data: &[u8], out: &mut String) -> Result<usize, DecodeError> {
    match std::str::from_utf8(data) {
        Ok(s) => {
            out.push_str(s);
            Ok(data.len())
        }
        Err(e) => {
            let ok = e.valid_up_to();
            out.push_str(std::str::from_utf8(&data[..ok]).map_err(|_| DecodeError)?);
            if e.error_len().is_some() {
                Err(DecodeError)
            } else {
                Ok(ok)
            }
        }
    }
}

fn decode_utf16(data: &[u8], be: bool, out: &mut String) -> Result<usize, DecodeError> {
    let unit = |i: usize| -> u16 {
        if be {
            u16::from_be_bytes([data[i], data[i + 1]])
        } else {
            u16::from_le_bytes([data[i], data[i + 1]])
        }
    };
    let mut i = 0;
    while i + 2 <= data.len() {
        let u = unit(i);
        if (0xD800..0xDC00).contains(&u) {
            if i + 4 > data.len() {
                break;
            }
            let lo = unit(i + 2);
            if !(0xDC00..0xE000).contains(&lo) {
                return Err(DecodeError);
            }
            let cp = 0x10000 + (((u as u32) - 0xD800) << 10) + ((lo as u32) - 0xDC00);
            out.push(char::from_u32(cp).ok_or(DecodeError)?);
            i += 4;
        } else if (0xDC00..0xE000).contains(&u) {
            return Err(DecodeError);
        } else {
            out.push(char::from_u32(u as u32).ok_or(DecodeError)?);
            i += 2;
        }
    }
    Ok(i)
}

fn decode_utf32(data: &[u8], be: bool, out: &mut String) -> Result<usize, DecodeError> {
    let mut i = 0;
    while i + 4 <= data.len() {
        let b = [data[i], data[i + 1], data[i + 2], data[i + 3]];
        let cp = if be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        };
        out.push(char::from_u32(cp).ok_or(DecodeError)?);
        i += 4;
    }
    Ok(i)
}

/// Append `s` in encoding `enc` (no mark). Fails on a character the encoding lacks.
pub fn encode(enc: Enc, s: &str, out: &mut Vec<u8>) -> Result<(), char> {
    match enc {
        Enc::Utf8 | Enc::Utf8Sig => out.extend_from_slice(s.as_bytes()),
        Enc::Cp1252 => {
            for c in s.chars() {
                out.push(cp1252_byte(c).ok_or(c)?);
            }
        }
        Enc::Utf16Le | Enc::Utf16Be => {
            let mut buf = [0u16; 2];
            for c in s.chars() {
                for u in c.encode_utf16(&mut buf) {
                    let b = if enc == Enc::Utf16Be {
                        u.to_be_bytes()
                    } else {
                        u.to_le_bytes()
                    };
                    out.extend_from_slice(&b);
                }
            }
        }
        Enc::Utf32Le | Enc::Utf32Be => {
            for c in s.chars() {
                let v = c as u32;
                out.extend_from_slice(&if enc == Enc::Utf32Be {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                });
            }
        }
    }
    Ok(())
}

const CP1252_HIGH: [u16; 32] = [
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC,
    0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
];

/// Python's cp1252: 0x81, 0x8D, 0x8F, 0x90 and 0x9D are undefined.
pub fn cp1252_char(b: u8) -> Option<char> {
    match b {
        0x80..=0x9F => match CP1252_HIGH[(b - 0x80) as usize] {
            0 => None,
            cp => char::from_u32(cp as u32),
        },
        _ => Some(b as char),
    }
}

pub fn cp1252_byte(c: char) -> Option<u8> {
    let cp = c as u32;
    if cp < 0x80 || (0xA0..=0xFF).contains(&cp) {
        return Some(cp as u8);
    }
    CP1252_HIGH
        .iter()
        .position(|&x| x != 0 && x as u32 == cp)
        .map(|i| 0x80 + i as u8)
}

#[cfg(test)]
mod tests {

    #[test]
    fn manifest_names_are_the_python_editions() {
        let names: Vec<&str> = [
            Enc::Utf8,
            Enc::Utf8Sig,
            Enc::Utf16Le,
            Enc::Utf16Be,
            Enc::Utf32Le,
            Enc::Utf32Be,
            Enc::Cp1252,
        ]
        .iter()
        .map(|e| e.name())
        .collect();
        assert_eq!(
            names,
            [
                "utf-8",
                "utf-8-sig",
                "utf-16",
                "utf-16",
                "utf-32",
                "utf-32",
                "cp1252"
            ]
        );
    }

    use super::*;

    #[test]
    fn decision_rules() {
        assert_eq!(classify(b"plain"), Kind::Text(Enc::Utf8));
        assert_eq!(classify(b"caf\xe9"), Kind::Text(Enc::Cp1252));
        assert_eq!(classify(b"bad \x81"), Kind::Undecodable);
        assert_eq!(classify(b"nul \x00"), Kind::Binary);
        assert_eq!(classify(b"\xff\xfea\x00"), Kind::Text(Enc::Utf16Le));
        assert_eq!(classify(b"\xff\xfe\x00\xd8"), Kind::Undecodable);
        assert_eq!(classify(b""), Kind::Text(Enc::Utf8));
    }

    #[test]
    fn chunking_never_changes_the_answer() {
        let mut data = b"x".repeat(5000);
        data.extend_from_slice("caf\u{e9}".as_bytes());
        data.push(0xe9);
        for size in [1, 2, 3, 7, 4096, 9999] {
            let mut c = Classifier::new();
            for ch in data.chunks(size) {
                c.feed(ch);
            }
            assert_eq!(c.finish(), Kind::Text(Enc::Cp1252), "chunk size {size}");
        }
    }

    #[test]
    fn cp1252_round_trip() {
        for b in 0u8..=255 {
            if let Some(c) = cp1252_char(b) {
                assert_eq!(cp1252_byte(c), Some(b));
            }
        }
    }
}
