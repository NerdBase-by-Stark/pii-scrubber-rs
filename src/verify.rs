//! Verify (spec 7.4): walks every file and folder under a tree and fails closed.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use crate::decoded;
use crate::encoding::{Classifier, Enc, Kind};
use crate::engine::{Engine, Uses};
use crate::error::{Error, Result};
use crate::interrupt;
use crate::names;
use crate::pystr::PyStr;
use crate::records;
use crate::scrub::{self, End, Fail, Mode};
use crate::structured;
use crate::to_check::ToCheck;
use crate::walk::os_bytes;

#[derive(Clone, Debug)]
pub struct Leak {
    pub file: PyStr,
    pub category: String,
    pub line: usize,
}

/// How many findings or leaks are kept in memory: the summary shows the first 50
/// (spec 2.4, 7.4).
pub const KEEP: usize = 50;

/// One file's findings with flat memory: how many there were, the first `KEEP` in
/// order, and whether one was `unreadable` (spec 7.4, audit 4 B2).
#[derive(Clone, Debug, Default)]
pub struct Findings {
    pub count: u64,
    pub first: Vec<(usize, String)>,
    pub unreadable: bool,
    /// One of them is not `known-value` (a detector, a name, unreadable).
    pub not_known: bool,
}

impl Findings {
    pub fn push(&mut self, line: usize, category: &str) {
        self.count += 1;
        self.unreadable |= category == "unreadable";
        self.not_known |= category != "known-value";
        if self.first.len() < KEEP {
            self.first.push((line, category.to_string()));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Is there nothing here a correction could change: no finding, or an output that
    /// cannot be read back?
    pub fn settled(&self) -> bool {
        self.is_empty() || self.unreadable
    }

    /// Add another check's findings to these.
    pub fn extend(&mut self, other: Findings) {
        let rest = other.count - other.first.len() as u64;
        for (l, c) in &other.first {
            self.push(*l, c);
        }
        self.count += rest;
        self.unreadable |= other.unreadable;
        self.not_known |= other.not_known;
    }

    /// Are all of them in `first`?
    pub fn complete(&self) -> bool {
        self.count == self.first.len() as u64
    }
}

/// Every leak found in a tree, with flat memory: a count, the first `KEEP` for the
/// summary, and with a spool file the rest, written there as they are found, for the
/// report, which lists them all (spec 7.4, audit 4 B2). `verify` keeps no spool: its
/// summary is all it prints.
pub struct LeakLog {
    pub count: u64,
    pub first: Vec<Leak>,
    spool: Option<Spool>,
}

struct Spool {
    path: PathBuf,
    file: Option<std::io::BufWriter<crate::fsutil::Guarded>>,
}

impl LeakLog {
    /// A log; `spool` names a file in a private folder for leaks past the first `KEEP`.
    pub fn new(spool: Option<PathBuf>) -> Self {
        LeakLog {
            count: 0,
            first: Vec::new(),
            spool: spool.map(|path| Spool { path, file: None }),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn push(&mut self, file: &PyStr, category: &str, line: usize) -> Result<()> {
        self.count += 1;
        let leak = Leak {
            file: file.clone(),
            category: category.to_string(),
            line,
        };
        if self.first.len() < KEEP {
            self.first.push(leak);
            return Ok(());
        }
        let Some(sp) = &mut self.spool else {
            return Ok(());
        };
        let err = |e: std::io::Error| Error::io("cannot write the leak list", &sp.path, e);
        if sp.file.is_none() {
            let f = crate::fsutil::create(&sp.path, true).map_err(err)?;
            sp.file = Some(std::io::BufWriter::new(f));
        }
        let w = sp.file.as_mut().expect("opened");
        // each item as the report writes it, after the comma that ends the one before
        std::io::Write::write_all(w, b",\n    ")
            .and_then(|_| crate::json::write_value(w, &leak.to_json(), 2, false))
            .map_err(|e| Error::io("cannot write the leak list", &sp.path, e))
    }

    /// Write the report's `leaks` list (the items, without brackets), every leak in the
    /// order found.
    pub fn write_items(&mut self, w: &mut dyn Write) -> std::io::Result<()> {
        for (i, l) in self.first.iter().enumerate() {
            if i > 0 {
                w.write_all(b",\n")?;
            }
            w.write_all(b"    ")?;
            crate::json::write_value(w, &l.to_json(), 2, false)?;
        }
        if let Some(sp) = &mut self.spool
            && let Some(f) = &mut sp.file
        {
            f.flush()?;
            std::io::copy(&mut File::open(&sp.path)?, w)?;
        }
        Ok(())
    }
}

impl Leak {
    /// `{file, category, line}`, the shape the summary and the report use.
    pub fn to_json(&self) -> crate::json::J {
        use crate::json::{J, Obj};
        Obj::new()
            .put("file", J::Str(self.file.clone()))
            .put("category", J::s(&self.category))
            .put("line", J::Int(self.line as i64))
            .build()
    }
}

const SENSITIVE: &[&str] = &[
    "decode.json",
    "map.json",
    "legend.json",
    "manifest.json",
    "manifest_log.jsonl",
    "report.json",
    "report.html",
    "scan_report.json",
    "scan_report.html",
    "entities_starter.csv",
    ".lock",
];

/// A name matching the staging patterns (`.piiscrub-stage-*`, `*.piiscrub-stage-*`).
pub fn is_stage_name(n: &str) -> bool {
    n.starts_with(".piiscrub-stage-") || n.contains(".piiscrub-stage-")
}

/// Is this path (parts) one of the tool's sensitive files or folders (7.4 item 4)?
fn sensitive(parts: &[String], is_dir: bool) -> bool {
    let Some(last) = parts.last() else {
        return false;
    };
    if is_stage_name(last) {
        return true;
    }
    if is_dir {
        let n = parts.len();
        return last == "quarantine" && n >= 2 && parts[n - 2] == "_pii";
    }
    if parts.len() == 2
        && parts[0] == "_pii"
        && matches!(
            last.as_str(),
            "manifest.json" | "reconcile_report.json" | "reconcile_map.json"
        )
    {
        return false;
    }
    SENSITIVE.contains(&last.as_str())
}

/// Is the last of these output path parts a name verify would report as one of the
/// tool's own files or folders (7.4 item 4), compared without regard to letter case?
/// Such a name is written with `.dupN` added (spec 8.5, R19).
pub fn reserved_name(parts: &[Vec<u8>], is_dir: bool) -> bool {
    let text: Vec<String> = parts
        .iter()
        .map(|b| String::from_utf8_lossy(b).to_lowercase())
        .collect();
    sensitive(&text, is_dir)
}

/// A check's findings, reported one by one as `(line, category)`.
pub type Sink<'a> = &'a mut dyn FnMut(usize, &str) -> Result<()>;

/// Check one text file's content, reporting each finding to `found`. Returns false
/// when the file is not text this build can read. `rel` names the file in an error
/// message (spec 2.4: never a raw path below the source or target).
pub fn check_content(
    engine: &Engine,
    path: &Path,
    rel: &dyn Fn() -> String,
    found: Sink,
) -> Result<bool> {
    check_content_with(engine, path, rel, &mut scrub::Scratch::default(), found)
}

/// As `check_content`, collecting the findings with flat memory; an unreadable file is
/// one finding, `unreadable`.
pub fn findings_of(engine: &Engine, path: &Path, rel: &dyn Fn() -> String) -> Result<Findings> {
    let mut f = Findings::default();
    let readable = check_content(engine, path, rel, &mut |l, c| {
        f.push(l, c);
        Ok(())
    })?;
    if !readable {
        f.push(0, "unreadable");
    }
    Ok(f)
}

/// As `findings_of`, reading the file as a file named `name` is read in a target.
pub fn findings_as(
    engine: &Engine,
    path: &Path,
    rel: &dyn Fn() -> String,
    name: &str,
) -> Result<Findings> {
    let mut f = Findings::default();
    let readable = check_content_as(
        engine,
        path,
        rel,
        name,
        &mut scrub::Scratch::default(),
        &mut |l, c| {
            f.push(l, c);
            Ok(())
        },
    )?;
    if !readable {
        f.push(0, "unreadable");
    }
    Ok(f)
}

/// As `check_content`, reusing buffers across files.
pub fn check_content_with(
    engine: &Engine,
    path: &Path,
    rel: &dyn Fn() -> String,
    scratch: &mut scrub::Scratch,
    found: Sink,
) -> Result<bool> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    check_content_as(engine, path, rel, &name, scratch, found)
}

/// As `check_content`, reading the file as a file named `name` is read in a target (a
/// staged output is checked by the name it will be published under).
pub fn check_content_as(
    engine: &Engine,
    path: &Path,
    rel: &dyn Fn() -> String,
    name: &str,
    scratch: &mut scrub::Scratch,
    found: Sink,
) -> Result<bool> {
    let read_err = |e: std::io::Error| Error::Op(format!("cannot read {}: {e}", rel()));
    let mut c = Classifier::new();
    {
        let mut f = File::open(path).map_err(read_err)?;
        let buf = &mut scratch.data;
        buf.resize(1 << 20, 0);
        loop {
            let n = std::io::Read::read(&mut f, buf).map_err(read_err)?;
            if n == 0 {
                break;
            }
            c.feed(&buf[..n]);
        }
    }
    let Kind::Text(enc) = c.finish() else {
        return Ok(false);
    };
    check_as(engine, path, rel, enc, name, scratch, found)
}

/// Check a file whose encoding is known, as a file named `name` is read in a target.
/// The text is checked as written; a `.json`, `.jsonl` or `.csv` file, or the text of a
/// database (`x.db.txt`), a trailing `.dupN` aside, is also read through its decoded strings or fields (see `decoded`),
/// and a UTF-8 `.jsonl` file's record lines through their decoded text. A finding the
/// decoded view shares with the text as written (same line, same category) is reported
/// once. Findings of the text as written stream to `found`; only the decoded view's
/// own findings are held, as `decoded::check` collects them.
pub fn check_as(
    engine: &Engine,
    path: &Path,
    rel: &dyn Fn() -> String,
    enc: Enc,
    name: &str,
    scratch: &mut scrub::Scratch,
    found: Sink,
) -> Result<bool> {
    let Some(kind) = decoded::view_kind(name) else {
        return check_staged(engine, path, rel, enc, scratch, found);
    };
    let row_records = decoded::holds_row_records(name);
    // the decoded view first: a file it cannot read is unreadable whatever the text
    // as written holds, and its findings are what must be held to merge the two
    let Some(mut extra) = decoded::check(engine, path, rel, enc, kind, row_records)? else {
        return Ok(false);
    };
    extra.sort_by_key(|f| f.0);
    let mut merge = Merge {
        keys: extra.iter().cloned().collect(),
        hit: HashSet::new(),
        extra: extra.into_iter().peekable(),
        found,
    };
    let readable = if kind == structured::Kind::Jsonl && enc == Enc::Utf8 {
        check_jsonl(engine, path, rel, scratch, &mut merge)?
    } else {
        check_staged(engine, path, rel, enc, scratch, &mut |l, c| merge.raw(l, c))?
    };
    merge.finish()?;
    Ok(readable)
}

/// Merges the decoded view's findings (held, in line order) into the stream of the
/// text as written, dropping those the text as written also reports.
struct Merge<'f, 's> {
    keys: HashSet<(usize, String)>,
    hit: HashSet<(usize, String)>,
    extra: std::iter::Peekable<std::vec::IntoIter<(usize, String)>>,
    found: &'f mut (dyn FnMut(usize, &str) -> Result<()> + 's),
}

impl Merge<'_, '_> {
    /// Hand on the decoded view's findings before `line` that the text as written did
    /// not also report.
    fn flush_before(&mut self, line: usize) -> Result<()> {
        while let Some(f) = self.extra.next_if(|f| f.0 < line) {
            if !self.hit.contains(&f) {
                (self.found)(f.0, &f.1)?;
            }
        }
        Ok(())
    }

    /// A finding of the text as written.
    fn raw(&mut self, line: usize, category: &str) -> Result<()> {
        self.flush_before(line)?;
        let key = (line, category.to_string());
        if self.keys.contains(&key) {
            self.hit.insert(key);
        }
        (self.found)(line, category)
    }

    fn finish(&mut self) -> Result<()> {
        self.flush_before(usize::MAX)
    }
}

/// A record line longer than this is checked as written.
const RECORD_LINE_MAX: usize = 8 * 1024 * 1024;

/// A UTF-8 `.jsonl` file is read line by line. A record line (spec 8.6) is checked
/// through its decoded `text`, as the text file it came from was checked, so an escape
/// such as `\t` before a token is not read as part of a value, and a value written
/// with escapes is seen as it reads; its `src` and its `ts` are checked by themselves.
/// A line is a record line only when its `n` is its own line number, as the writer
/// numbers them, so `n` carries nothing of its own. Every other line is checked as
/// written.
fn check_jsonl(
    engine: &Engine,
    path: &Path,
    rel: &dyn Fn() -> String,
    scratch: &mut scrub::Scratch,
    merge: &mut Merge,
) -> Result<bool> {
    // the look-ahead for a private-key END line (R4) may open the text a second time;
    // only the first reader reports `src` and `ts` findings
    let alone: RefCell<Vec<(usize, String)>> = RefCell::new(Vec::new());
    let opened = Cell::new(0u32);
    let open = || -> std::io::Result<Box<dyn Read + '_>> {
        let f = File::open(path)?;
        let first = opened.get() == 0;
        opened.set(opened.get() + 1);
        Ok(Box::new(RecordView::new(
            engine,
            f,
            first.then_some(&alone),
        )))
    };
    let mut uses = Uses::default();
    let end = scrub::scrub(
        engine,
        scrub::Source::Open(&open),
        Enc::Utf8,
        Mode::Check(&mut |l, c| merge.raw(l, c)),
        &mut std::io::sink(),
        &mut uses,
        false,
        scratch,
    )
    .map_err(|e| match e {
        Fail::Read(e) | Fail::Write(e) => Error::Op(format!("cannot read {}: {e}", rel())),
        Fail::Stop(e) => e,
    })?;
    let mut alone = alone.into_inner();
    alone.sort_by_key(|f| f.0);
    for (l, c) in alone {
        merge.raw(l, &c)?;
    }
    Ok(matches!(end, End::Done))
}

/// The text verify reads from a `.jsonl` file (see `check_jsonl`): one line out for
/// each line in, so line numbers stay those of the file.
struct RecordView<'a, 'e, R: BufRead> {
    engine: &'a Engine<'e>,
    src: R,
    /// The line being read.
    line: Vec<u8>,
    /// Text ready to be read, from `pos`.
    out: Vec<u8>,
    pos: usize,
    /// The number of the line being read.
    n: usize,
    /// Passing an over-long line through as written.
    raw: bool,
    last_src: Option<String>,
    /// Where findings in `src` and `ts` values go (none for a second reader).
    found: Option<&'a RefCell<Vec<(usize, String)>>>,
}

impl<'a, 'e> RecordView<'a, 'e, BufReader<File>> {
    fn new(
        engine: &'a Engine<'e>,
        file: File,
        found: Option<&'a RefCell<Vec<(usize, String)>>>,
    ) -> Self {
        RecordView {
            engine,
            src: BufReader::with_capacity(1 << 16, file),
            line: Vec::new(),
            out: Vec::new(),
            pos: 0,
            n: 1,
            raw: false,
            last_src: None,
            found,
        }
    }
}

impl<R: BufRead> RecordView<'_, '_, R> {
    /// Make the next piece of text ready; false at the end of the file.
    fn fill(&mut self) -> std::io::Result<bool> {
        let avail = self.src.fill_buf()?;
        if avail.is_empty() {
            if self.line.is_empty() {
                return Ok(false);
            }
            let line = std::mem::take(&mut self.line);
            self.end_line(&line, false);
            return Ok(true);
        }
        let used = match avail.iter().position(|&b| b == b'\n') {
            Some(i) if self.raw => {
                self.out.extend_from_slice(&avail[..=i]);
                self.raw = false;
                self.n += 1;
                i + 1
            }
            Some(i) => {
                let mut line = std::mem::take(&mut self.line);
                line.extend_from_slice(&avail[..i]);
                self.end_line(&line, true);
                line.clear();
                self.line = line;
                i + 1
            }
            None if self.raw => {
                self.out.extend_from_slice(avail);
                avail.len()
            }
            None if self.line.len() + avail.len() > RECORD_LINE_MAX => {
                self.out.append(&mut self.line);
                self.out.extend_from_slice(avail);
                self.raw = true;
                avail.len()
            }
            None => {
                self.line.extend_from_slice(avail);
                avail.len()
            }
        };
        self.src.consume(used);
        Ok(true)
    }

    fn end_line(&mut self, line: &[u8], newline: bool) {
        let n = self.n;
        self.n += 1;
        let record = std::str::from_utf8(line)
            .ok()
            .and_then(records::read_line)
            .filter(|r| r.n == n.to_string());
        match record {
            Some(r) => {
                if self.last_src.as_deref() != Some(r.src.as_str()) {
                    self.check_alone(&r.src, n);
                    self.last_src = Some(r.src);
                }
                if let Some(ts) = r.ts.as_deref() {
                    self.check_alone(ts, n);
                }
                self.out.extend_from_slice(r.text.as_bytes());
            }
            None => self.out.extend_from_slice(line),
        }
        if newline {
            self.out.push(b'\n');
        }
    }

    fn check_alone(&mut self, s: &str, line: usize) {
        let Some(sink) = self.found else {
            return;
        };
        let (_, found) = self.engine.whole(None, s, false, &[], &mut Uses::default());
        sink.borrow_mut()
            .extend(found.into_iter().map(|f| (line, f.category)));
    }
}

impl<R: BufRead> Read for RecordView<'_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.pos == self.out.len() {
            self.out.clear();
            self.pos = 0;
            if !self.fill()? {
                return Ok(0);
            }
        }
        let k = buf.len().min(self.out.len() - self.pos);
        buf[..k].copy_from_slice(&self.out[self.pos..self.pos + k]);
        self.pos += k;
        Ok(k)
    }
}

/// Check a file whose encoding is already known (a strip's own staged output).
pub fn check_staged(
    engine: &Engine,
    path: &Path,
    rel: &dyn Fn() -> String,
    enc: crate::encoding::Enc,
    scratch: &mut scrub::Scratch,
    found: Sink,
) -> Result<bool> {
    let mut uses = Default::default();
    let end = scrub::scrub(
        engine,
        scrub::Source::File(path),
        enc,
        Mode::Check(found),
        &mut std::io::sink(),
        &mut uses,
        false,
        scratch,
    )
    .map_err(|e| match e {
        Fail::Read(e) | Fail::Write(e) => Error::Op(format!("cannot read {}: {e}", rel())),
        Fail::Stop(e) => e,
    })?;
    Ok(matches!(end, End::Done))
}

/// Verify a whole tree, every leak into `log`. Returns the tool's own files found in
/// it (7.4 item 4). `skip` leaves out paths (relative parts) that a strip is about to
/// replace, and the strip's own staging folder. Archives are opened, with these limits
/// and this private folder for members too large to hold in memory (spec 9.5). The places to
/// check by hand go to `places` (ruling R41 c).
pub fn verify_tree(
    engine: &Engine,
    root: &Path,
    skip: &dyn Fn(&[Vec<u8>]) -> bool,
    log: &mut LeakLog,
    arch: (crate::archive::Limits, &mut crate::archive::check::Spill),
    places: &mut ToCheck,
) -> Result<Vec<PyStr>> {
    let (limits, spill) = arch;
    let mut scratch = scrub::Scratch::default();
    let mut stray = Vec::new();
    // a folder below the root is named with every value shown as its category (2.4)
    let shown_dir = |parts: &[Vec<u8>]| -> PathBuf {
        if parts.is_empty() {
            root.to_path_buf()
        } else {
            root.join(names::shown_path(engine, parts, false).lossy())
        }
    };
    let mut stack: Vec<(PathBuf, Vec<Vec<u8>>)> = vec![(root.to_path_buf(), Vec::new())];
    while let Some((dir, parts)) = stack.pop() {
        interrupt::check()?;
        let rd = std::fs::read_dir(&dir)
            .map_err(|e| Error::io("cannot read the folder", &shown_dir(&parts), e))?;
        let mut kids: Vec<_> = rd
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|e| Error::io("cannot read the folder", &shown_dir(&parts), e))?;
        kids.sort_by_key(|k| k.file_name());
        for ent in kids.into_iter().rev() {
            let name = os_bytes(&ent.file_name());
            let mut p = parts.clone();
            p.push(name.clone());
            if skip(&p) {
                continue;
            }
            let ft = ent
                .file_type()
                .map_err(|e| Error::io("cannot read", &shown_dir(&p), e))?;
            let is_dir = ft.is_dir();
            let is_file = ft.is_file();
            let rel = names::shown_path(engine, &p, is_file);
            let text_parts: Vec<String> = p
                .iter()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .collect();
            if sensitive(&text_parts, is_dir) {
                stray.push(rel.clone());
                continue;
            }
            let parent = parts.last().map(Vec::as_slice);
            if !names::check_part(engine, parent, &name, is_file).is_empty() {
                log.push(&rel, "name", 0)?;
            }
            if is_dir {
                stack.push((ent.path(), p));
                continue;
            }
            if !is_file {
                log.push(&rel, "unreadable", 0)?;
                continue;
            }
            if crate::archive::format_of(&name).is_some() {
                // inside archives even with --no-extract: a clean target holds only
                // archives the tool wrote (spec 9.5)
                let mut checker = crate::archive::check::Checker {
                    engine,
                    limits,
                    spill: &mut *spill,
                    scratch: &mut scratch,
                    places: &mut *places,
                };
                let path = ent.path();
                checker.check(
                    crate::archive::read::Src::File(&path),
                    &name,
                    &rel,
                    &mut |f, l, c| log.push(f, c, l),
                )?;
                continue;
            }
            let readable = check_content(engine, &ent.path(), &|| rel.lossy(), &mut |l, c| {
                log.push(&rel, c, l)
            })?;
            if !readable {
                log.push(&rel, "unreadable", 0)?;
            }
            // line records are read as the lines they were, as `strip` looked through them
            let path = ent.path();
            let lines = || -> std::io::Result<Box<dyn Read + '_>> {
                Ok(Box::new(RecordView::new(engine, File::open(&path)?, None)))
            };
            let kind = decoded::view_kind(&String::from_utf8_lossy(&name));
            let src = match kind {
                Some(structured::Kind::Jsonl) => scrub::Source::Open(&lines),
                _ => scrub::Source::File(&path),
            };
            places.scan(engine.dets, src, "", &|| rel.lossy())?;
        }
    }
    Ok(stray)
}
