//! Verify inside archives (spec 7.4, 9.5): every member's name, link target, metadata
//! and content is put through checks 1 and 2, nested archives to the depth limit. An
//! archive that cannot be read to its end is a finding (`archive-scan-truncated`), so
//! is a member that is not text (`unreadable`), and bytes that belong to no member are
//! searched like content.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use super::read::{self, Budget, Kind, Member, Res, Src, Stop, Visitor};
use super::{HOLD_BYTES, Limits, format_of, name_parts};
use crate::encoding::{Classifier, Enc};
use crate::engine::{Engine, Uses};
use crate::error::{Error, Result};
use crate::fsutil;
use crate::names;
use crate::pystr::PyStr;
use crate::scrub::{self, End, Fail, Mode, Source};
use crate::to_check::ToCheck;

/// A private folder for member data too large to hold in memory, made on first use.
pub struct Spill {
    dir: PathBuf,
    made: bool,
    next: u64,
    /// The folder must not exist yet: it is in a folder others can write to.
    fresh: bool,
    /// Why the folder could not be made private.
    warning: Option<String>,
}

impl Spill {
    pub fn new(dir: PathBuf) -> Self {
        Spill {
            dir,
            made: false,
            next: 0,
            fresh: false,
            warning: None,
        }
    }

    /// A spill folder in a shared folder (the system temporary folder): made new,
    /// private to the current user, and never taken over if it is already there.
    pub fn fresh(dir: PathBuf) -> Self {
        Spill {
            fresh: true,
            ..Spill::new(dir)
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The warning, once, when the folder could not be made private (spec 12.3).
    pub fn take_warning(&mut self) -> Option<String> {
        self.warning.take()
    }

    /// A new private file in the folder.
    pub fn file(&mut self) -> io::Result<(PathBuf, fsutil::Guarded)> {
        if !self.made {
            if self.fresh {
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut b = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    b.mode(0o700);
                }
                b.create(&self.dir)?;
                // on Windows a new folder has its parent's access list until it is locked
                self.warning = fsutil::private_dir(&self.dir)?;
            } else {
                // inside the sensitive zone, which is private already
                fsutil::private_subdir(&self.dir)?;
            }
            self.made = true;
        }
        self.next += 1;
        let p = self.dir.join(format!("m{}", self.next));
        let f = fsutil::create(&p, true)?;
        Ok((p, f))
    }

    /// Remove the folder and everything in it.
    pub fn clear(&mut self) {
        if self.made {
            let _ = fs::remove_dir_all(&self.dir);
            self.made = false;
        }
    }
}

/// Member data, held to be read more than once: in memory up to `HOLD_BYTES`, else in
/// a spill file.
pub enum Held {
    Mem(Vec<u8>),
    File(PathBuf),
}

impl Held {
    pub fn src(&self) -> Src<'_> {
        match self {
            Held::Mem(b) => Src::Mem(b),
            Held::File(p) => Src::File(p),
        }
    }

    pub fn source(&self) -> Source<'_> {
        match self {
            Held::Mem(b) => Source::Bytes(b),
            Held::File(p) => Source::File(p),
        }
    }

    /// Remove a spill file.
    pub fn drop_file(self) {
        if let Held::File(p) = self {
            let _ = fs::remove_file(p);
        }
    }
}

fn spill_err(e: io::Error) -> Stop {
    Stop::Run(Error::Op(format!(
        "cannot write a scratch copy of an archive member: {e}"
    )))
}

/// Read all of `data`, holding it in memory or, past `HOLD_BYTES`, in a spill file.
pub fn hold(data: &mut dyn Read, spill: &mut Spill) -> Res<Held> {
    let mut buf = Vec::new();
    data.take(HOLD_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(read::stop_of)?;
    if buf.len() <= HOLD_BYTES {
        return Ok(Held::Mem(buf));
    }
    let (p, mut f) = spill.file().map_err(spill_err)?;
    let res = f
        .write_all(&buf)
        .map_err(spill_err)
        .and_then(|_| copy_into(data, &mut f));
    if let Err(e) = res {
        let _ = fs::remove_file(&p);
        return Err(e);
    }
    Ok(Held::File(p))
}

/// Copy a member's data into a spill file: a read error is the archive's, a write
/// error the run's.
fn copy_into(data: &mut dyn Read, f: &mut dyn Write) -> Res<()> {
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = data.read(&mut buf).map_err(read::stop_of)?;
        if n == 0 {
            return Ok(());
        }
        f.write_all(&buf[..n]).map_err(spill_err)?;
    }
}

/// What a held piece of data is, by the rules of 8.3 and the NUL test of 7.2.
pub fn classify(h: &Held) -> Result<crate::encoding::Kind> {
    Ok(match h {
        Held::Mem(b) => crate::encoding::classify(b),
        Held::File(p) => {
            let mut c = Classifier::new();
            let mut f =
                fs::File::open(p).map_err(|e| Error::io("cannot read a scratch copy", p, e))?;
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = f
                    .read(&mut buf)
                    .map_err(|e| Error::io("cannot read a scratch copy", p, e))?;
                if n == 0 {
                    break;
                }
                c.feed(&buf[..n]);
            }
            c.finish()
        }
    })
}

/// Each finding: the path shown for the member, the line and the category.
pub type Found<'f> = &'f mut dyn FnMut(&PyStr, usize, &str) -> Result<()>;

pub struct Checker<'a, 'e> {
    pub engine: &'a Engine<'e>,
    pub limits: Limits,
    pub spill: &'a mut Spill,
    pub scratch: &'a mut scrub::Scratch,
    /// Where the places to check by hand in the members' text go (ruling R41 c).
    pub places: &'a mut ToCheck,
}

impl Checker<'_, '_> {
    /// Check the archive at `src` whose file name is `name`, shown as `shown` in
    /// findings. A name that is no archive type is not looked at.
    pub fn check(&mut self, src: Src, name: &[u8], shown: &PyStr, found: Found) -> Result<()> {
        let Some(fmt) = format_of(name) else {
            return Ok(());
        };
        let budget = Budget::new(self.limits);
        let r = self.check_at(src, fmt, name, shown, 1, &budget, found);
        self.spill.clear();
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn check_at(
        &mut self,
        src: Src,
        fmt: super::Format,
        name: &[u8],
        shown: &PyStr,
        depth: u64,
        budget: &Budget,
        found: Found,
    ) -> Result<()> {
        let mut v = CheckV {
            c: self,
            shown,
            depth,
            budget,
            single: matches!(fmt, super::Format::Single(_)),
            found: &mut *found,
        };
        match read::visit(src, fmt, name, budget, &mut v) {
            Ok(()) => Ok(()),
            Err(Stop::Run(e)) => Err(e),
            // as verify reports a plain file it cannot read
            Err(Stop::Source(e)) => Err(Error::Op(format!("cannot read {}: {e}", shown.lossy()))),
            Err(Stop::Encrypted) => found(shown, 0, "unreadable"),
            Err(Stop::Corrupt(_) | Stop::Limit(_)) => found(shown, 0, "archive-scan-truncated"),
        }
    }

    /// Checks 1 and 2 over text, each finding reported for `shown`.
    fn check_text(
        &mut self,
        source: Source,
        enc: Enc,
        shown: &PyStr,
        found: Found,
    ) -> Result<bool> {
        let mut uses = Uses::default();
        let end = scrub::scrub(
            self.engine,
            source,
            enc,
            Mode::Check(&mut |l, c| found(shown, l, c)),
            &mut io::sink(),
            &mut uses,
            false,
            self.scratch,
        )
        .map_err(|e| match e {
            Fail::Read(e) | Fail::Write(e) => {
                Error::Op(format!("cannot read a member of {}: {e}", shown.lossy()))
            }
            Fail::Stop(e) => e,
        })?;
        Ok(matches!(end, End::Done))
    }

    /// Checks 1 and 2 over held data that should be text; data that is not is
    /// reported as `what`. With `view`, the data is a member of that name, read as the
    /// verify command reads a file of that name (`verify::check_as`): a `.json`,
    /// `.jsonl` or `.csv` member, or the text of a database (`x.db.txt`), a trailing
    /// `.dupN` aside, is also read through its
    /// decoded strings or fields, so a value written with escapes is found inside an
    /// archive as it is in a file (spec 9.5: 7.4 applies to each member's content).
    fn check_held(
        &mut self,
        h: &Held,
        view: Option<&str>,
        shown: &PyStr,
        what: &str,
        found: Found,
    ) -> Result<()> {
        let crate::encoding::Kind::Text(enc) = classify(h)? else {
            return found(shown, 0, what);
        };
        let readable = match view.filter(|n| crate::decoded::view_kind(n).is_some()) {
            None => self.check_text(h.source(), enc, shown, found)?,
            Some(name) => self.check_viewed(h, enc, name, shown, found)?,
        };
        if !readable {
            found(shown, 0, what)?;
        }
        Ok(())
    }

    /// `verify::check_as` over held member data, which reads a file: data held in
    /// memory is written to a private spill file first and removed after.
    fn check_viewed(
        &mut self,
        h: &Held,
        enc: Enc,
        name: &str,
        shown: &PyStr,
        found: Found,
    ) -> Result<bool> {
        let (path, temp) = match h {
            Held::File(p) => (p.clone(), false),
            Held::Mem(b) => {
                let spill_err = |e: io::Error| {
                    Error::Op(format!(
                        "cannot write a scratch copy of an archive member: {e}"
                    ))
                };
                let (p, mut f) = self.spill.file().map_err(spill_err)?;
                if let Err(e) = f.write_all(b) {
                    let _ = fs::remove_file(&p);
                    return Err(spill_err(e));
                }
                (p, true)
            }
        };
        let rel = || format!("a member of {}", shown.lossy());
        let r = crate::verify::check_as(
            self.engine,
            &path,
            &rel,
            enc,
            name,
            self.scratch,
            &mut |l, c| found(shown, l, c),
        );
        if temp {
            let _ = fs::remove_file(&path);
        }
        r
    }
}

/// Does a name, split into parts, hold anything checks 1 and 2 find (7.4 check 3)?
fn name_bad(engine: &Engine, parts: &[Vec<u8>], last_is_file: bool) -> bool {
    let last = parts.len().saturating_sub(1);
    parts.iter().enumerate().any(|(k, p)| {
        let parent = k.checked_sub(1).map(|j| parts[j].as_slice());
        !names::check_part(engine, parent, p, last_is_file && k == last).is_empty()
    })
}

struct CheckV<'v, 'a, 'e, 'f> {
    c: &'v mut Checker<'a, 'e>,
    shown: &'v PyStr,
    depth: u64,
    budget: &'v Budget,
    /// A single compressed file: its member's name is the file's own, already checked.
    single: bool,
    found: Found<'f>,
}

impl CheckV<'_, '_, '_, '_> {
    /// Checks 1 and 2 over metadata, which may hold binary data by its format (zip extra
    /// fields and attributes): each reading of `readings` is searched in turn, and the
    /// first that finds anything is reported. Data that does not read as text is not a
    /// finding here.
    fn meta_text(&mut self, text: &[u8], shown: &PyStr) -> Res<()> {
        self.search(readings(text, true), shown)
    }

    /// Checks 1 and 2 over each of `forms` in turn, until one finds anything.
    fn search(&mut self, forms: Vec<String>, shown: &PyStr) -> Res<()> {
        for s in forms {
            let mut hit = false;
            let found = &mut *self.found;
            self.c.check_text(
                Source::Bytes(s.as_bytes()),
                Enc::Utf8,
                shown,
                &mut |p: &PyStr, l: usize, c: &str| {
                    hit = true;
                    found(p, l, c)
                },
            )?;
            if hit {
                break;
            }
        }
        Ok(())
    }
}

/// The ways a piece of metadata can hold text, each as a string to search: as UTF-8
/// (bytes that are not UTF-8 shown as U+FFFD) and, when it is not UTF-8, as cp1252;
/// with `strip_nul`, the same two with every NUL byte removed, which reads text written
/// in UTF-16 or UTF-32 of either byte order, with or without a mark and at any offset
/// inside binary data, as long as it is Latin-1; as UTF-16 of both byte orders from
/// both of the first two bytes, for any other text in UTF-16; and as UTF-32 of both
/// byte orders from each of the first four bytes. The UTF-16 and UTF-32 readings keep
/// a NUL unit as a NUL character, so neighbouring numbers stay apart. Identical
/// readings are given once.
fn readings(b: &[u8], strip_nul: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    let eight = |b: &[u8], add: &mut dyn FnMut(String)| {
        add(String::from_utf8_lossy(b).into_owned());
        if std::str::from_utf8(b).is_err() {
            add(b
                .iter()
                .map(|&c| crate::encoding::cp1252_char(c).unwrap_or('\u{FFFD}'))
                .collect());
        }
    };
    eight(b, &mut add);
    if strip_nul && b.contains(&0) {
        let stripped: Vec<u8> = b.iter().copied().filter(|&c| c != 0).collect();
        eight(&stripped, &mut add);
    }
    for skip in 0..2 {
        let rest = b.get(skip..).unwrap_or_default();
        if rest.len() < 2 {
            continue;
        }
        let units = |be: bool| {
            rest.as_chunks::<2>().0.iter().map(move |&p| {
                if be {
                    u16::from_be_bytes(p)
                } else {
                    u16::from_le_bytes(p)
                }
            })
        };
        for be in [false, true] {
            add(char::decode_utf16(units(be))
                .map(|c| c.unwrap_or('\u{FFFD}'))
                .collect());
        }
    }
    for skip in 0..4 {
        let rest = b.get(skip..).unwrap_or_default();
        if rest.len() < 4 {
            continue;
        }
        for be in [false, true] {
            add(rest
                .as_chunks::<4>()
                .0
                .iter()
                .map(|&q| {
                    let u = if be {
                        u32::from_be_bytes(q)
                    } else {
                        u32::from_le_bytes(q)
                    };
                    char::from_u32(u).unwrap_or('\u{FFFD}')
                })
                .collect());
        }
    }
    out
}

impl Visitor for CheckV<'_, '_, '_, '_> {
    fn member(&mut self, m: &Member, data: &mut dyn Read) -> Res<()> {
        let parts = name_parts(&m.name);
        let is_file = m.kind != Kind::Dir;
        let shown_name = names::shown_path(self.c.engine, &parts, is_file);
        let shown = PyStr::from(format!("{}!{}", self.shown.lossy(), shown_name.lossy()));
        if !self.single && name_bad(self.c.engine, &parts, is_file) {
            (self.found)(&shown, 0, "name")?;
        }
        if let Kind::Symlink(t) | Kind::Hardlink(t) = &m.kind
            && name_bad(self.c.engine, &name_parts(t), true)
        {
            (self.found)(&shown, 0, "name")?;
        }
        for t in &m.meta {
            self.meta_text(t, &shown)?;
        }
        if m.kind != Kind::File {
            return Ok(());
        }
        if let Some(fmt) = format_of(&m.name) {
            if self.depth >= self.c.limits.max_depth {
                (self.found)(&shown, 0, "archive-scan-truncated")?;
                return Ok(());
            }
            let h = hold(data, self.c.spill)?;
            let r = self.c.check_at(
                h.src(),
                fmt,
                &m.name,
                &shown,
                self.depth + 1,
                self.budget,
                self.found,
            );
            h.drop_file();
            return r.map_err(Stop::Run);
        }
        let h = hold(data, self.c.spill)?;
        // read under the name it has in the archive, as a file of that name is read
        let last = parts
            .last()
            .map(|p| String::from_utf8_lossy(p).into_owned());
        let r = self
            .c
            .check_held(&h, last.as_deref(), &shown, "unreadable", self.found)
            .and_then(|()| {
                let dets = self.c.engine.dets;
                self.c.places.scan(dets, h.source(), "", &|| shown.lossy())
            });
        h.drop_file();
        r.map_err(Stop::Run)
    }

    fn outside(&mut self, data: &mut dyn Read) -> Res<()> {
        let mut buf = Vec::new();
        data.take(HOLD_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(read::stop_of)?;
        if buf.len() > HOLD_BYTES {
            (self.found)(self.shown, 0, "archive-scan-truncated")?;
            return Ok(());
        }
        let start = buf.iter().position(|&b| b != 0).unwrap_or(buf.len());
        let end = buf.iter().rposition(|&b| b != 0).map_or(start, |p| p + 1);
        if start >= end {
            return Ok(());
        }
        let h = Held::Mem(buf[start..end].to_vec());
        let shown = self.shown;
        self.c
            .check_held(&h, None, shown, "archive-scan-truncated", self.found)?;
        Ok(())
    }

    fn stray_meta(&mut self, text: &[u8]) -> Res<()> {
        let shown = self.shown;
        self.meta_text(text, shown)
    }

    /// Zip record fields are numbers side by side: removing NULs would join
    /// neighbouring small numbers into digits that were never written as text, so they
    /// are read as 8-bit text, as UTF-16 and as UTF-32, each unit kept whole.
    fn fields(&mut self, b: &[u8]) -> Res<()> {
        let shown = self.shown;
        self.search(readings(b, false), shown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found_in(b: &[u8], value: &str) -> bool {
        readings(b, true).iter().any(|s| s.contains(value))
    }

    #[test]
    fn metadata_is_read_in_every_text_form() {
        let v = "10.1.2.3";
        let le: Vec<u8> = v.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<u8> = v.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let bom = [&[0xff, 0xfe][..], &le].concat();
        let odd = [&[7u8][..], &be, &[0xfe, 0x01]].concat();
        let in_binary = [&[0x81, 0x00, 0x8d][..], &le, &[0x00, 0x90]].concat();
        for (case, b) in [
            ("le", le),
            ("be", be),
            ("bom", bom),
            ("odd", odd),
            ("binary", in_binary),
        ] {
            assert!(found_in(&b, v), "{case}");
        }
        // cp1252 text that is not UTF-8, and UTF-16 text outside Latin-1
        assert!(found_in(b"Jos\xe9", "Jos\u{e9}"));
        let greek: Vec<u8> = "\u{3b1}\u{3b2}\u{3b3}"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(found_in(&greek, "\u{3b1}\u{3b2}\u{3b3}"));
        // plain text: once as 8-bit text, four times as UTF-16, and once as UTF-32
        // (each 32-bit reading of it is one unit past U+10FFFF, so all four are the
        // same replacement character); nothing twice
        assert_eq!(readings(b"plain", true).len(), 6);
        assert_eq!(readings(b"", true).len(), 1);
    }

    #[test]
    fn record_fields_are_read_in_utf16_and_utf32_without_joining_numbers() {
        let v = "10.1.2.3";
        let found = |b: &[u8]| readings(b, false).iter().any(|s| s.contains(v));
        let pad = |b: Vec<u8>, k: usize| [&[0x50u8, 0x4b, 0x01, 0x02][..k], &b, &[0, 0]].concat();
        for k in 0..4 {
            let u16le: Vec<u8> = v.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let u16be: Vec<u8> = v.encode_utf16().flat_map(u16::to_be_bytes).collect();
            let u32le: Vec<u8> = v.chars().flat_map(|c| (c as u32).to_le_bytes()).collect();
            let u32be: Vec<u8> = v.chars().flat_map(|c| (c as u32).to_be_bytes()).collect();
            for (case, b) in [
                ("16le", u16le),
                ("16be", u16be),
                ("32le", u32le),
                ("32be", u32be),
            ] {
                assert!(found(&pad(b, k)), "{case} at offset {k}");
            }
        }
        // small numbers side by side (each digit's code in a 16-bit or 32-bit field,
        // with the NULs of the wider field between them) are not joined into one
        let mut nums = Vec::new();
        for c in ["1", "0", ".", "1", ".", "2", ".", "3"] {
            nums.extend_from_slice(&u64::from(c.as_bytes()[0]).to_le_bytes());
        }
        assert!(!found(&nums), "eight 64-bit fields read as one address");
    }

    #[test]
    fn a_fresh_spill_folder_is_never_taken_over() {
        let base = std::env::temp_dir().join(format!("piiscrub-spill-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let mut s = Spill::fresh(base.clone());
        assert!(s.file().is_err());
        s.clear();
        assert!(base.is_dir());
        let mut s = Spill::fresh(base.join("new"));
        assert!(s.file().is_ok());
        assert_eq!(s.take_warning(), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&base.join("new")), 0o700);
        }
        s.clear();
        assert!(!base.join("new").exists());
        fs::remove_dir_all(&base).unwrap();
    }
}
