//! Accounting for every byte of a tar stream (spec 7.4 item 6, 9.5). The tar reader
//! hands over names, link targets, owner names, extended headers and member data; this
//! module finds the rest: the bytes the `tar` crate reads for itself (header blocks and
//! the padding after each member's data), and the header fields nothing reads. What it
//! finds goes to verify to be searched, and to a repack, which drops it with a warning.

use std::cell::RefCell;
use std::io::{self, Read};

/// A tar block: one header, or one step of padding.
pub const BLOCK: usize = 512;

/// The most bytes kept between two members: the padding of one member and the next
/// header block. Member data is never kept, so more than this is a reader fault, not
/// a large archive.
const KEPT_MAX: usize = 64 << 10;

/// The bytes a tar reader takes in itself, kept while `on`.
pub struct Kept {
    on: bool,
    /// Bytes read so far through the tap.
    pos: u64,
    /// The stream offset of `buf[0]`.
    start: u64,
    buf: Vec<u8>,
}

impl Kept {
    pub fn new() -> RefCell<Kept> {
        RefCell::new(Kept {
            on: true,
            pos: 0,
            start: 0,
            buf: Vec::new(),
        })
    }

    /// Keep what is read from here on.
    pub fn resume(&mut self) {
        self.on = true;
        self.start = self.pos;
        self.buf.clear();
    }

    /// Stop keeping (member data follows): the bytes kept, and the stream offset of
    /// the first.
    pub fn pause(&mut self) -> (u64, Vec<u8>) {
        self.on = false;
        (self.start, std::mem::take(&mut self.buf))
    }

    /// Bytes read through the tap.
    pub fn total(&self) -> u64 {
        self.pos
    }
}

/// A reader that counts what passes and keeps it while its `Kept` is on.
pub struct Tap<'k, R> {
    inner: R,
    kept: &'k RefCell<Kept>,
}

impl<'k, R: Read> Tap<'k, R> {
    pub fn new(inner: R, kept: &'k RefCell<Kept>) -> Self {
        Tap { inner, kept }
    }
}

impl<R: Read> Read for Tap<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let mut k = self.kept.borrow_mut();
        if k.on {
            if k.buf.len() + n > KEPT_MAX {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many bytes between two tar members",
                ));
            }
            k.buf.extend_from_slice(&buf[..n]);
        }
        k.pos += n as u64;
        Ok(n)
    }
}

/// Which of a header's text fields the reader used: the name (with the ustar prefix),
/// the link name, and the owner names.
#[derive(Clone, Copy)]
pub struct Used {
    pub name: bool,
    pub link: bool,
    pub owners: bool,
}

/// What of one header block nothing else accounts for.
#[derive(Default, Debug)]
pub struct Rest {
    /// Name text the reader did not use: a header name that a long name or an
    /// extended header replaced, a link name on a member that is not a link, the
    /// fields of an extended header's own block. Metadata, like owner names: verify
    /// searches it and a repack drops it without a warning.
    pub moved: Vec<Vec<u8>>,
    /// Every other byte that is not NUL, a well-formed number, a known magic, or text
    /// read elsewhere. Bytes next to each other in the block stay together, so a value
    /// that runs across two fields is searched whole; each other stretch starts a new
    /// line. Searched by verify; a repack warns that it was dropped.
    pub loose: Vec<u8>,
}

/// Sorts the fields of one block.
struct Sort<'b> {
    b: &'b [u8; BLOCK],
    loose: [bool; BLOCK],
    moved: Vec<Vec<u8>>,
}

impl Sort<'_> {
    fn loose(&mut self, s: usize, e: usize) {
        self.loose[s..e].fill(true);
    }

    /// A field that must be zero.
    fn zero(&mut self, s: usize, e: usize) {
        if self.b[s..e].iter().any(|&c| c != 0) {
            self.loose(s, e);
        }
    }

    fn number(&mut self, s: usize, e: usize) {
        let f = &self.b[s..e];
        if matches!(f.first(), Some(0x80 | 0xff)) {
            // a base-256 number: any bytes are a number, so they are searched as
            // metadata (in every reading, with no finding for bytes that are not text)
            let t = trim(&f[1..]);
            if !t.is_empty() {
                self.moved.push(t.to_vec());
            }
        } else if !octal(f) {
            self.loose(s, e);
        }
    }

    /// A text field: when used, the reader took it up to its first NUL, and what
    /// follows that NUL must be zero; when not, the whole field is moved.
    fn text(&mut self, s: usize, e: usize, used: bool) {
        let f = &self.b[s..e];
        if used {
            if let Some(p) = f.iter().position(|&c| c == 0) {
                self.zero(s + p, e);
            }
        } else {
            let t = trim(f);
            if !t.is_empty() {
                self.moved.push(t.to_vec());
            }
        }
    }

    fn done(self) -> Rest {
        Rest {
            loose: join_marked(self.b, &self.loose),
            moved: self.moved,
        }
    }
}

/// The marked bytes of `b`, each stretch of marked bytes next to each other on a line
/// of its own, without NULs at its ends. A value that runs across two fields is
/// searched whole, and NULs inside a stretch stay, so text in UTF-16 is not broken up.
pub fn join_marked(b: &[u8], marked: &[bool]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut k = 0;
    while k < b.len() {
        if !marked.get(k).copied().unwrap_or(false) {
            k += 1;
            continue;
        }
        let s = k;
        while k < b.len() && marked.get(k).copied().unwrap_or(false) {
            k += 1;
        }
        let t = trim(&b[s..k]);
        if !t.is_empty() {
            out.extend_from_slice(t);
            out.push(b'\n');
        }
    }
    out
}

/// `f` without NULs at either end.
fn trim(f: &[u8]) -> &[u8] {
    let s = f.iter().position(|&c| c != 0).unwrap_or(f.len());
    let e = f.iter().rposition(|&c| c != 0).map_or(s, |p| p + 1);
    &f[s..e]
}

/// An octal numeric field as writers lay it out: optional leading spaces or NULs, one
/// run of octal digits, then only spaces or NULs. Digits split into groups are not a
/// number, so they are searched.
fn octal(f: &[u8]) -> bool {
    let pad = |c: &u8| matches!(c, b' ' | 0);
    let digits = &f[f.iter().take_while(|c| pad(c)).count()..];
    let tail = &digits[digits
        .iter()
        .take_while(|c| c.is_ascii_digit() && **c <= b'7')
        .count()..];
    tail.iter().all(pad)
}

const USTAR: &[u8] = b"ustar\x0000";
const GNU: &[u8] = b"ustar  \x00";

/// Sort the bytes of header block `b` (ustar, GNU or old-style layout) into what the
/// reader used (dropped from the result), moved name text and loose bytes. The type
/// flag (byte 156) and the GNU sparse flag (byte 482) are single bytes read as such.
pub fn header_rest(b: &[u8; BLOCK], used: Used) -> Rest {
    let mut r = Sort {
        b,
        loose: [false; BLOCK],
        moved: Vec::new(),
    };
    let ustar = &b[257..265] == USTAR;
    let gnu = &b[257..265] == GNU;
    r.text(0, 100, used.name);
    // mode, uid, gid, size, mtime, checksum
    for (s, e) in [
        (100, 108),
        (108, 116),
        (116, 124),
        (124, 136),
        (136, 148),
        (148, 156),
    ] {
        r.number(s, e);
    }
    r.text(157, 257, used.link);
    if !(ustar || gnu) {
        // an old-style header: nothing after the link name is read
        r.zero(257, BLOCK);
        return r.done();
    }
    r.text(265, 297, used.owners);
    r.text(297, 329, used.owners);
    r.number(329, 337);
    r.number(337, 345);
    if ustar {
        // the prefix is part of the name
        r.text(345, 500, used.name);
        r.zero(500, BLOCK);
    } else {
        // atime, ctime, multi-volume offset, then four sparse entries of offset and
        // size, then the real size
        for s in [345, 357, 369] {
            r.number(s, s + 12);
        }
        r.zero(381, 386);
        for s in (386..482).step_by(12) {
            r.number(s, s + 12);
        }
        r.number(483, 495);
        r.zero(495, BLOCK);
    }
    r.done()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(magic: &[u8]) -> [u8; BLOCK] {
        let mut h = [0u8; BLOCK];
        h[..5].copy_from_slice(b"a.log");
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(b"00000000012\0");
        h[136..148].copy_from_slice(b"14715033415\0");
        h[148..156].copy_from_slice(b"012345\0 ");
        h[156] = b'0';
        h[257..265].copy_from_slice(magic);
        h[265..269].copy_from_slice(b"user");
        h
    }

    const ALL: Used = Used {
        name: true,
        link: true,
        owners: true,
    };

    #[test]
    fn a_well_formed_header_leaves_nothing() {
        for magic in [USTAR, GNU] {
            let r = header_rest(&header(magic), ALL);
            assert!(r.moved.is_empty() && r.loose.is_empty(), "{r:?}");
        }
        // a base-256 size is a number
        let mut h = header(GNU);
        h[124..136].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0]);
        assert!(header_rest(&h, ALL).loose.is_empty());
    }

    #[test]
    fn every_unread_field_is_handed_over() {
        let ip = b"10.9.8.7";
        let cases: [(usize, &[u8], &[u8]); 7] = [
            (500, USTAR, b"ustar tail"),
            (345, GNU, b"gnu prefix area"),
            (108, USTAR, ip),
            (300, b"\0\0\0\0\0\0\0\0", b"old layout"),
            (10, USTAR, b"after the name"),
            (420, GNU, b"sparse map"),
            (498, GNU, b"gnu tail"),
        ];
        for (at, magic, text) in cases {
            let mut h = header(magic);
            h[at..at + text.len()].copy_from_slice(text);
            let r = header_rest(&h, ALL);
            assert!(
                r.loose.windows(text.len()).any(|w| w == text),
                "{at}: {:?}",
                String::from_utf8_lossy(&r.loose)
            );
        }
        // text across two neighbouring fields is handed over whole
        let mut h = header(GNU);
        h[353..361].copy_from_slice(b"10.4.4.4");
        assert_eq!(header_rest(&h, ALL).loose, b"10.4.4.4\n");
        // and so is text in UTF-16, NULs and all
        let mut h = header(USTAR);
        h[500..510].copy_from_slice(b"1\x000\x00.\x004\x00.\x00");
        assert_eq!(header_rest(&h, ALL).loose, b"1\x000\x00.\x004\x00.\n");
        // a base-256 field is searched as metadata, whatever its bytes
        let mut h = header(GNU);
        h[108] = 0x80;
        h[109..116].copy_from_slice(b"1.2.3.4");
        assert_eq!(header_rest(&h, ALL).moved, [b"1.2.3.4".to_vec()]);
        // octal digits split into groups are not a number
        let mut h = header(USTAR);
        h[136..148].copy_from_slice(b"10 0 0 1 77\0");
        assert!(!header_rest(&h, ALL).loose.is_empty());
        // writers' layouts of a number are numbers
        for f in [
            &b"   644 \0"[..],
            b"0000644\0",
            b"\0\0\0\0\0\0\0\0",
            b"     0\0 ",
        ] {
            let mut h = header(USTAR);
            h[100..108].copy_from_slice(f);
            assert!(header_rest(&h, ALL).loose.is_empty(), "{f:?}");
        }
    }

    #[test]
    fn name_text_the_reader_did_not_use_is_moved() {
        let mut h = header(USTAR);
        h[157..165].copy_from_slice(b"10.1.1.1");
        h[345..351].copy_from_slice(b"prefix");
        let r = header_rest(
            &h,
            Used {
                name: false,
                link: false,
                owners: false,
            },
        );
        assert_eq!(
            r.moved,
            [
                b"a.log".to_vec(),
                b"10.1.1.1".to_vec(),
                b"user".to_vec(),
                b"prefix".to_vec()
            ]
        );
        assert!(r.loose.is_empty());
    }

    #[test]
    fn the_tap_keeps_only_while_on() {
        let kept = Kept::new();
        let mut t = Tap::new(&b"headDATApad"[..], &kept);
        let mut b = [0u8; 4];
        t.read_exact(&mut b).unwrap();
        let (s, k) = kept.borrow_mut().pause();
        assert_eq!((s, k.as_slice()), (0, &b"head"[..]));
        t.read_exact(&mut b).unwrap();
        kept.borrow_mut().resume();
        let mut rest = Vec::new();
        t.read_to_end(&mut rest).unwrap();
        let (s, k) = kept.borrow_mut().pause();
        assert_eq!((s, k.as_slice()), (8, &b"pad"[..]));
        assert_eq!(kept.borrow().total(), 11);
    }
}
