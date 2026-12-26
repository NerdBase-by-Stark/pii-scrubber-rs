//! `scan` and `strip` (spec 2.6): walk the source, scrub each text file into private
//! staging, bring the run to convergence under the known-value rule, verify, publish
//! only what passed, then write the map, reports and manifest.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{ErrorKind, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::archive::read::Stop;
use crate::config::Config;
use crate::decoded;
use crate::defect;
use crate::encoding::{Enc, Kind};
use crate::engine::{Engine, KnownSet, Uses};
use crate::error::{Error, Result};
use crate::extract::{self, Allowance};
use crate::fault;
use crate::fsutil;
use crate::interrupt;
use crate::json::{self, J, Obj};
use crate::names;
use crate::outtree::Places;
use crate::pcap;
use crate::pystr::PyStr;
use crate::records;
use crate::report::{self, PROMISE};
use crate::scrub::{self, End, Fail, Mode, Source};
use crate::second_pass::SecondPass;
use crate::setup::{self, Common, Prepared};
use crate::starter;
use crate::structured;
use crate::to_check::ToCheck;
use crate::vault::Vault;
use crate::verify::{self, Findings, LeakLog};
use crate::walk::{self, Filter, Item, os_bytes};

mod archives;
mod jobs;
mod place;
mod pool;

use jobs::{ItemFeed, Job, OutputView, Task};
pub(crate) use place::own_places;

pub const NOTICE: &str = "_WITHHELD.txt";

/// Extractor names by file ending, longest ending first (spec 9.4).
const OWNERS: &[(&str, &str)] = &[
    (".tar.bz2", "archive"),
    (".tar.gz", "archive"),
    (".tar.xz", "archive"),
    (".sqlite3", "sqlite"),
    (".pcapng", "pcap"),
    (".sqlite", "sqlite"),
    (".jsonl", "structured"),
    (".tbz2", "archive"),
    (".docx", "office"),
    (".pptx", "office"),
    (".xlsx", "office"),
    (".json", "structured"),
    (".pcap", "pcap"),
    (".tbz", "archive"),
    (".tgz", "archive"),
    (".txz", "archive"),
    (".zip", "archive"),
    (".tar", "archive"),
    (".csv", "structured"),
    (".cap", "pcap"),
    (".bz2", "archive"),
    (".gz", "archive"),
    (".xz", "archive"),
    (".db", "sqlite"),
];

/// Binary types by ending (spec 7.2), beside the NUL test on content.
const BINARY_ENDINGS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".tif", ".tiff", ".webp", ".heic", ".pdf",
    ".7z", ".rar", ".doc", ".xls", ".ppt", ".odt", ".ods", ".odp", ".odg", ".evtx", ".etl", ".exe",
    ".dll", ".so", ".dylib", ".msi", ".sys", ".mp3", ".mp4", ".wav", ".avi", ".mov", ".mkv",
    ".flac", ".ogg", ".m4a", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".class", ".pyc", ".o",
    ".a", ".lib", ".obj", ".bin", ".dat", "-wal", "-journal", "-shm",
];

/// The name a staged output is checked by: its source file's name, whose ending its
/// output keeps (spec 8.5), with the ending its extractor adds, so it is read as the
/// verify command reads the target.
fn view_name(r: &Rec) -> String {
    let mut n = r.name();
    if let Some(x) = r.extractor {
        n.push_str(extract::ending(x, &n));
    }
    n
}

/// What verify reads besides the text as written in a file of one name (`decoded`).
type View = (Option<structured::Kind>, bool);

fn view_of(name: &str) -> View {
    (decoded::view_kind(name), decoded::holds_row_records(name))
}

/// The last check of a staged output: with which map, by its number of entries (a map
/// only grows), and as a file of which name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Checked {
    size: usize,
    view: View,
}

/// The name a record's staged output is checked by: the one it is published under, once
/// that is final (an archive member's is its archive's business), and until then its
/// source file's name (`view_name`).
fn rec_view_name(r: &Rec) -> String {
    match r.out_parts.last() {
        Some(n) => String::from_utf8_lossy(n).into_owned(),
        None => view_name(r),
    }
}

pub(crate) fn owner_of(name: &str) -> Option<&'static str> {
    let low = names::kind_name(name);
    OWNERS.iter().find(|(e, _)| low.ends_with(e)).map(|x| x.1)
}

pub(crate) fn binary_ending(name: &str) -> bool {
    let low = names::kind_name(name);
    BINARY_ENDINGS.iter().any(|e| low.ends_with(e))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Status {
    Text,
    Withheld(&'static str),
    Link,
    /// An archive repacked with its members scrubbed (spec 9.5).
    Archive,
}

impl Status {
    /// Does the item have an output to publish?
    fn output(self) -> bool {
        matches!(self, Status::Text | Status::Archive)
    }
}

/// How a text item is scrubbed: as plain text, or field by field (spec 9.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Form {
    Plain,
    Fields(structured::Kind),
}

struct Rec {
    item: Item,
    status: Status,
    form: Form,
    /// Written as records (`--out-format csv|jsonl`, spec 8.6): the `src` of each
    /// record, the output name without the ending the records add.
    records: Option<PyStr>,
    name_uses: Uses,
    content: Uses,
    enc: Option<Enc>,
    src_sha: String,
    out_sha: String,
    stage: Option<PathBuf>,
    /// Output path parts (tokenised) and the same as text with `/`.
    out_parts: Vec<Vec<u8>>,
    out_rel: PyStr,
    /// What the last check of the staged output found (flat memory, audit 4 B2).
    findings: Findings,
    /// That check; `None` once the output has changed since. Nothing is published that
    /// was not last checked with the map as it is then (ruling R35 a).
    checked: Option<Checked>,
    /// The output still holds known values applied with a smaller map than the final
    /// one when the rounds ran out (see `converge_strip`).
    stale: bool,
    /// An output name part fails the name check (spec 7.4 item 3).
    name_bad: bool,
    /// The size of the map whose known values the staged output holds; `None` while it
    /// holds only what the detectors found (see `converge_strip`).
    known_at: Option<usize>,
    /// The extractor whose derivative this item's output is (`pcap`, `office`,
    /// `sqlite`), or `None` for a text file scrubbed as it is.
    extractor: Option<&'static str>,
    /// Whether the item was read as an archive, which has no extractor name; it says
    /// so after the archive is left out too, for the hint in the report.
    archive: bool,
    /// Where the item's content is read from when that is not the source file: a scratch
    /// file with the text an extractor recovered, or with what a single compressed file
    /// holds.
    content_at: Option<PathBuf>,
    /// For a single compressed file replaced by the derivative of the file inside it
    /// (spec 9.5): that file's name, which the derivative is named after.
    inner: Option<OsString>,
    /// The extractor's warnings for the report, from its last read of the source, or why
    /// its text is left out.
    notes: Vec<String>,
    /// The `dns` setting of every engine that scrubs or checks this item's output: the
    /// hostname detector for a capture derivative, so the publish gate applies the same
    /// DNS-name rule as the scrub pass (spec 7.3, 9.3), and `None` for anything else.
    dns: Option<u16>,
    /// Field-aware files: read field by field once, so never scrubbed as plain text.
    fields_done: bool,
    /// Field-aware files: a correction broke the format, so it is not corrected again.
    no_touch_up: bool,
    /// Field-aware files that could not be read field by field and were scrubbed as
    /// plain text instead: the reason they are left out with if that output still
    /// fails the check (`limit` or `extract-failed`; rulings 4 and 6).
    fell_back: Option<&'static str>,
    /// Text, or fields, that hold escapes: the size of the map when it was last scrubbed
    /// from its source with every value known (see `correct_item`, R36).
    spelled_at: Option<usize>,
    /// Field-aware files: the size of the map when the field pass last ran again from
    /// the source with every value known (see `correct_item`).
    redone_at: Option<usize>,
    /// For an archive member, the record of the archive in the source that holds it
    /// (at any depth); it is written into that archive's repack, not into the target.
    parent: Option<usize>,
    /// For an archive, its members.
    arch: Option<Box<archives::Tree>>,
}

impl Rec {
    fn new(item: Item) -> Rec {
        Rec {
            item,
            status: Status::Text,
            name_uses: Uses::default(),
            content: Uses::default(),
            enc: None,
            src_sha: String::new(),
            out_sha: String::new(),
            stage: None,
            out_parts: Vec::new(),
            out_rel: PyStr::default(),
            findings: Findings::default(),
            checked: None,
            stale: false,
            name_bad: false,
            known_at: None,
            form: Form::Plain,
            records: None,
            extractor: None,
            archive: false,
            content_at: None,
            inner: None,
            notes: Vec::new(),
            dns: None,
            fields_done: false,
            no_touch_up: false,
            fell_back: None,
            spelled_at: None,
            redone_at: None,
            parent: None,
            arch: None,
        }
    }

    /// The path parts its output is named after; an item that is left out is listed
    /// under its own name.
    fn name_parts(&self) -> Vec<Vec<u8>> {
        let mut parts = item_parts(&self.item);
        if let (Status::Text, Some(n), Some(last)) = (self.status, &self.inner, parts.last_mut()) {
            *last = os_bytes(n);
        }
        parts
    }

    /// The file name its output is named after.
    fn name(&self) -> String {
        self.inner
            .as_ref()
            .or(self.item.parts.last())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// The ending its derivative adds to that name; nothing for any other output.
    fn ending(&self) -> &'static str {
        self.extractor
            .map_or("", |x| extract::ending(x, &self.name()))
    }

    /// The file its content is read from.
    fn content_path(&self) -> &Path {
        self.content_at.as_deref().unwrap_or(&self.item.path)
    }

    /// How the map names the place its content's values were found: the file, and for
    /// an Office file its body, as the Python edition writes it.
    fn content_label(&self) -> PyStr {
        let mut l = self.item.rel.as_wtf8().to_vec();
        if self.extractor == Some("office") {
            l.extend_from_slice(b"!body");
        }
        PyStr::from_wtf8(&l)
    }

    /// Does `--out-format csv|jsonl` turn its output into records (spec 8.6)? Plain
    /// text and the text derivatives, a database's included; not what is already in
    /// fields.
    fn reshaped(&self) -> bool {
        self.form == Form::Plain || self.extractor == Some("sqlite")
    }

    /// A check made now, with a map of `size` entries.
    fn checked_now(&self, size: usize) -> Checked {
        Checked {
            size,
            view: view_of(&rec_view_name(self)),
        }
    }

    /// Did the output fail its last check?
    fn failed(&self) -> bool {
        !self.findings.is_empty() || self.stale || self.name_bad
    }

    /// Does the staged output hold known values applied with a smaller map than one of
    /// `size` entries? Such an output can hide part of a value minted since, which no
    /// check of the output can see (audit 3 B1).
    fn stale_known(&self, size: usize) -> bool {
        self.known_at.is_some_and(|n| n != size)
    }

    /// Does its text ask for it (`Uses::reread`), and was it not yet scrubbed from its source with the
    /// known values of a map of `size` entries (R36)?
    fn spelled_again(&self, size: usize) -> bool {
        self.content.reread && self.spelled_at != Some(size)
    }
}

/// An item's relative path parts as raw names.
fn item_parts(item: &Item) -> Vec<Vec<u8>> {
    item.parts.iter().map(|p| os_bytes(p)).collect()
}

/// An item's own name, as text.
fn item_name(item: &Item) -> String {
    item.parts
        .last()
        .map(|p| String::from_utf8_lossy(&os_bytes(p)).into_owned())
        .unwrap_or_default()
}

/// Tokenise the parts of a relative path, each with its parent folder's name.
fn tokenise_parts(
    engine: &Engine,
    vault: &mut Vault,
    parts: &[Vec<u8>],
    uses: &mut Uses,
) -> Vec<Vec<u8>> {
    let last = parts.len().saturating_sub(1);
    parts
        .iter()
        .enumerate()
        .map(|(k, p)| {
            let parent = k.checked_sub(1).map(|j| parts[j].as_slice());
            names::tokenise_part(engine, vault, p, k == last, parent, uses)
        })
        .collect()
}

struct HashSink<W: Write> {
    inner: W,
    h: Sha256,
}

impl<W: Write> Write for HashSink<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(b)?;
        self.h.update(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn hex(d: impl AsRef<[u8]>) -> String {
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Removes the staging folder on every exit path (spec 7.3). A folder that cannot be
/// removed (on Windows another program may hold a file in it open for a moment) is
/// tried again briefly and then named in a `warning:` line, because it holds unverified
/// copies (audit C7-1, issue 3): in the run's own stderr on the ordinary way out, on
/// stderr straight away on an early one (an error or an interrupt).
struct StageGuard(Option<PathBuf>);

impl StageGuard {
    fn remove(&mut self) -> Option<String> {
        remove_working_dir(&self.0.take()?)
    }
}

impl Drop for StageGuard {
    fn drop(&mut self) {
        if let Some(w) = self.remove() {
            eprintln!("{w}");
        }
    }
}

/// Remove a run's staging or scratch folder, trying again after short waits; the
/// warning line when it is still there.
fn remove_working_dir(p: &Path) -> Option<String> {
    let mut last = None;
    for wait_ms in [0, 50, 200, 500] {
        std::thread::sleep(std::time::Duration::from_millis(wait_ms));
        match fs::remove_dir_all(p) {
            Ok(()) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => last = Some(e),
        }
    }
    let e = last.expect("an error after the last try");
    Some(format!(
        "warning: cannot remove the run's working folder {}: {e}; it holds unverified copies, remove it by hand",
        p.display()
    ))
}

/// A folder this run created: removed on the way out if it is still empty, so a run
/// that fails early leaves no empty folder behind (R15).
struct MadeDir(Option<PathBuf>);

impl Drop for MadeDir {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = fs::remove_dir(p);
        }
    }
}

/// Holds the vault lock and removes it on every exit path, panics included (spec 6.4).
pub struct Lock {
    path: PathBuf,
    _made: MadeDir,
}

impl Lock {
    pub fn take(vault: &Path) -> Result<Lock> {
        let made = MadeDir((!vault.is_dir()).then(|| vault.to_path_buf()));
        fsutil::private_dir(vault)
            .map_err(|e| Error::io("cannot create the vault folder", vault, e))?;
        let p = vault.join(".lock");
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        match o.open(&p) {
            Ok(mut f) => {
                let _ = write!(f, "{}", std::process::id());
                Ok(Lock {
                    path: p,
                    _made: made,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::Locked(format!(
                "the vault is locked ({}); another run may be active. If no run is active, delete that file",
                p.display()
            ))),
            Err(e) => Err(Error::io("cannot lock the vault", &p, e)),
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // the vault folder, if this run made it and it is empty, goes after this
        let _ = fs::remove_file(&self.path);
    }
}

pub struct RunArgs {
    pub source: PathBuf,
    pub target: Option<PathBuf>,
    pub common: Common,
    pub pii_dir: Option<PathBuf>,
    /// Write a starter entity table (spec 5.5, I-062).
    pub emit_entities: bool,
    /// How many workers read files (strip only, F12). No output depends on it.
    pub jobs: usize,
}

/// What `main` prints and exits with.
pub struct Outcome {
    pub summary: J,
    pub code: i32,
    pub stderr: Vec<String>,
}

struct Paths {
    src: PathBuf,
    dst: Option<PathBuf>,
    zone: PathBuf,
    vault: Option<PathBuf>,
}

fn check_paths(a: &RunArgs) -> Result<Paths> {
    let src = fsutil::resolve(&a.source)
        .map_err(|e| Error::io("cannot resolve the source", &a.source, e))?;
    if !src.is_dir() {
        return Err(Error::Op(format!(
            "source is not an existing folder ({})",
            src.display()
        )));
    }
    let dst = match &a.target {
        Some(t) => {
            let d = fsutil::resolve(t).map_err(|e| Error::io("cannot resolve the target", t, e))?;
            if fsutil::same_path(&d, &src) {
                return Err(Error::Op(format!(
                    "source and target must differ ({})",
                    d.display()
                )));
            }
            if fsutil::is_within(&d, &src) || fsutil::is_within(&src, &d) {
                return Err(Error::Op(format!(
                    "source and target must not be inside each other ({}, {})",
                    src.display(),
                    d.display()
                )));
            }
            if d.exists() && !d.is_dir() {
                return Err(Error::Op(format!(
                    "target exists and is not a folder ({})",
                    d.display()
                )));
            }
            Some(d)
        }
        None => None,
    };
    let vault = match &a.common.project {
        Some(p) => {
            let v = fsutil::resolve(p).map_err(|e| Error::io("cannot resolve the vault", p, e))?;
            if fsutil::is_within(&v, &src) || dst.as_ref().is_some_and(|d| fsutil::is_within(&v, d))
            {
                return Err(Error::Op(format!(
                    "the vault must not be inside the source or the target ({})",
                    v.display()
                )));
            }
            Some(v)
        }
        None => None,
    };
    let zone = match &a.pii_dir {
        Some(p) => {
            let z = fsutil::resolve(p).map_err(|e| Error::io("cannot resolve --pii-dir", p, e))?;
            let clash = |o: &Path| fsutil::is_within(&z, o) || fsutil::is_within(o, &z);
            if clash(&src) || dst.as_deref().is_some_and(clash) {
                return Err(Error::Op(format!(
                    "--pii-dir must not be, hold or sit inside the source or the target ({})",
                    z.display()
                )));
            }
            if vault.as_deref().is_some_and(|v| fsutil::same_path(v, &z)) {
                return Err(Error::Op(format!(
                    "--pii-dir must not be the vault ({})",
                    z.display()
                )));
            }
            z
        }
        None => src.join("_pii"),
    };
    Ok(Paths {
        src,
        dst,
        zone,
        vault,
    })
}

#[cfg(unix)]
fn path_of(base: &Path, parts: &[Vec<u8>]) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let mut p = base.to_path_buf();
    for part in parts {
        p.push(OsString::from_vec(part.clone()));
    }
    p
}

#[cfg(not(unix))]
fn path_of(base: &Path, parts: &[Vec<u8>]) -> PathBuf {
    let mut p = base.to_path_buf();
    for part in parts {
        p.push(crate::osname::from_bytes(part));
    }
    p
}

struct Run<'a> {
    prep: &'a Prepared,
    vault: Vault,
    base: KnownSet,
    run: KnownSet,
    base_len: usize,
    run_built: usize,
    stage: Option<PathBuf>,
    recs: Vec<Rec>,
    progress: bool,
    scratch: scrub::Scratch,
    /// Rounds of correction before a file that still fails verify is withheld.
    rounds: usize,
    /// `warning:` lines for stderr, besides the fixed ones.
    stderr: Vec<String>,
    /// The LLM pass, in `piiscrub-rs-llm` with `--llm` only (spec 11).
    second: Option<SecondPass>,
    /// Files that could not be read field by field, and why (spec 9.2).
    warnings: Vec<String>,
    /// A private folder in the sensitive zone that archive members are read into
    /// (made on first use, removed on every exit path).
    raw: crate::archive::check::Spill,
    /// The item being scrubbed, for the line a defect prints (spec 13, R24).
    current: Option<usize>,
    /// The tokenised output path of each item with its uses, made with the values known
    /// when the map had `named_at` entries (`learn_names`).
    named: Vec<(Vec<Vec<u8>>, Uses)>,
    named_at: usize,
    /// The map's size when the names were last checked (`final_names`).
    names_checked_at: Option<usize>,
    /// How many of the walk's items there are, and how many pass one has read.
    items: usize,
    read: usize,
    /// Worker threads (`--jobs`); 1 starts none.
    jobs: usize,
}

fn mk_engine<'e>(prep: &'e Prepared, known: Vec<&'e KnownSet>) -> Engine<'e> {
    Engine {
        dets: &prep.dets,
        known,
        structured: prep.cfg.structured,
        dns: None,
    }
}

/// The detector that claims the names a capture's DNS decoder read (spec 9.3, I-105):
/// the built-in hostname detector, unless the operator turned it off.
fn host_detector(prep: &Prepared) -> Option<u16> {
    prep.dets
        .infos
        .iter()
        .position(|d| d.builtin && d.category == "fqdn")
        .and_then(|p| u16::try_from(p).ok())
}

/// A capture read for scrubbing; its warnings are kept for the report when the read
/// ends (the stream may open a second reader to look ahead, which ends first).
struct NotedCapture<'n> {
    cap: pcap::Capture<std::io::BufReader<File>>,
    notes: &'n std::cell::RefCell<Vec<String>>,
}

impl Read for NotedCapture<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.cap.read(buf)
    }
}

impl Drop for NotedCapture<'_> {
    fn drop(&mut self) {
        *self.notes.borrow_mut() = self.cap.warnings().to_vec();
    }
}
/// Where `scrub_text` reads an item's text from.
enum Input<'d> {
    /// The source file's bytes, already read.
    Data(&'d [u8]),
    /// The source file.
    Source,
    /// The item's own staged output (a correction pass; tokens in it stay as they are).
    Staged,
}

/// What `Run::scrub_text` did.
struct Scrubbed {
    /// A known value was replaced.
    applied_known: bool,
    /// Something was replaced.
    changed: bool,
    /// A correction could not read its input back (the output is left as it was).
    unreadable: bool,
}

/// The tokeniser a field-aware file hands its values to (spec 9.2).
struct FieldCells<'a, 'e> {
    engine: &'a Engine<'e>,
    vault: &'a mut Vault,
    uses: &'a mut Uses,
}

impl structured::Cells for FieldCells<'_, '_> {
    fn cell(&mut self, s: &str) -> String {
        self.cell_under("", s)
    }

    fn cell_under(&mut self, key: &str, s: &str) -> String {
        if s.is_empty() {
            return String::new();
        }
        let header = self.engine.dets.header_cands(key, s);
        self.engine
            .whole(Some(&mut *self.vault), s, false, &header, self.uses)
            .0
    }

    fn member_key(&self, key: &str) -> bool {
        crate::engine::key_may_claim(key)
    }

    fn member(&mut self, shown: &str, at: usize, value: &str) -> Option<String> {
        // the detector decides, as verify reads `shown`: a quoted value is a value as
        // written, an unquoted one needs a letter or digit (R32b)
        let det = self.engine.key_value_claim(shown, at)?;
        Some(self.engine.mint(self.vault, det, value, self.uses))
    }
}

/// Does a field-aware output, in its encoding, still read as its format?
fn still_parses(kind: structured::Kind, enc: Enc, data: &[u8]) -> bool {
    let mut text = String::new();
    let mut dec = crate::encoding::Decoder::new(enc);
    dec.decode(data, &mut text).is_ok() && dec.finish().is_ok() && structured::parses(kind, &text)
}

/// Rounds of correction before a file that still fails verify is withheld.
const CONVERGE_ROUNDS: usize = 8;

/// What an item in the source is, by its kind, size and name: its status, how it is
/// scrubbed, and its extractor. Its content can still change the status.
fn decide(cfg: &Config, item: &Item) -> (Status, Form, Option<&'static str>) {
    let left_out = |why| (Status::Withheld(why), Form::Plain, None);
    match item.kind {
        walk::Kind::Link => return (Status::Link, Form::Plain, None),
        walk::Kind::Special => return left_out("no-extractor"),
        walk::Kind::OwnName => return left_out("name"),
        walk::Kind::File(size) if size > cfg.max_bytes => return left_out("oversize"),
        walk::Kind::File(_) => {}
    }
    let name = item_name(item);
    let disabled = |x: &str| !cfg.extract_enabled || cfg.extract_disable.iter().any(|d| d == x);
    match owner_of(&name) {
        Some("structured") => {
            let form = structured::kind_of(&name)
                .filter(|_| !disabled("structured"))
                .map_or(Form::Plain, Form::Fields);
            (Status::Text, form, None)
        }
        Some(x @ ("pcap" | "office" | "sqlite")) if !disabled(x) => {
            (Status::Text, Form::Plain, Some(x))
        }
        Some("archive") if !disabled("archive") => (Status::Archive, Form::Plain, None),
        Some(_) => left_out("no-extractor"),
        None if binary_ending(&name) => left_out("no-extractor"),
        None => (Status::Text, Form::Plain, None),
    }
}

/// Report each verify finding of a record's staged output to `found`; returns false
/// for an output that cannot be read back.
fn check_rec_with(
    engine: &Engine,
    r: &Rec,
    scratch: &mut scrub::Scratch,
    found: verify::Sink,
) -> Result<bool> {
    let stage = r.stage.as_deref().expect("staged");
    let enc = r.enc.expect("text item");
    check_output_with(engine, r.dns, stage, enc, &output_view(r), scratch, found)
}

/// How a record's staged output is checked.
fn output_view(r: &Rec) -> OutputView {
    OutputView {
        parts: item_parts(&r.item),
        name: rec_view_name(r),
    }
}

/// Check the staged output at `stage`, read as the verify command will read the published
/// file. A capture derivative is checked with the `dns` setting it was scrubbed with; its
/// path in an error message is shown as any other.
fn check_output_with(
    engine: &Engine,
    dns: Option<u16>,
    stage: &Path,
    enc: Enc,
    view: &OutputView,
    scratch: &mut scrub::Scratch,
    found: verify::Sink,
) -> Result<bool> {
    let shown = || names::shown_path(engine, &view.parts, true).lossy();
    let own = Engine {
        dets: engine.dets,
        known: engine.known.clone(),
        structured: engine.structured,
        dns,
    };
    verify::check_as(&own, stage, &shown, enc, &view.name, scratch, found)
}

/// Verify findings of a staged output (an unreadable output is a finding).
fn check_output(
    engine: &Engine,
    dns: Option<u16>,
    stage: &Path,
    enc: Enc,
    view: &OutputView,
    scratch: &mut scrub::Scratch,
) -> Result<Findings> {
    let mut f = Findings::default();
    let mut push = |l: usize, c: &str| {
        f.push(l, c);
        Ok(())
    };
    let readable = check_output_with(engine, dns, stage, enc, view, scratch, &mut push)?;
    if !readable {
        f.push(0, "unreadable");
    }
    Ok(f)
}

/// Verify findings of a record's staged output.
fn check_rec(engine: &Engine, r: &Rec, scratch: &mut scrub::Scratch) -> Result<Findings> {
    let stage = r.stage.as_deref().expect("staged");
    let enc = r.enc.expect("text item");
    check_output(engine, r.dns, stage, enc, &output_view(r), scratch)
}

/// Can the platform hold every part of this output path?
fn all_fit(parts: &[Vec<u8>]) -> bool {
    parts.iter().all(|p| crate::osname::fits(p))
}

/// A unique suffix for a staging folder.
fn stage_id() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    )
}

/// Would an output at these parts be written through a symlinked folder already in
/// the target? Such a file is never published (spec 7.3, R22).
fn through_link(dst: &Path, parts: &[Vec<u8>]) -> bool {
    (1..parts.len()).any(|n| {
        fs::symlink_metadata(path_of(dst, &parts[..n])).is_ok_and(|m| m.file_type().is_symlink())
    })
}

impl Run<'_> {
    /// The values minted in this run so far; with `base` they are every known value.
    fn full_known(&self) -> KnownSet {
        KnownSet::build(
            &self.vault,
            self.base_len..self.vault.len(),
            &self.prep.known_skip(),
        )
    }

    fn rebuild_run_known(&mut self) {
        let pending = self.vault.len() - self.run_built;
        let size = self.run_built - self.base_len;
        if pending >= 64.max(size) {
            self.run = KnownSet::build(
                &self.vault,
                self.base_len..self.vault.len(),
                &self.prep.known_skip(),
            );
            self.run_built = self.vault.len();
        }
    }

    /// The tokenised output path of item `i` with the known values given.
    fn name_of(&mut self, i: usize, known: &[&KnownSet]) -> (Vec<Vec<u8>>, Uses) {
        let parts = self.recs[i].name_parts();
        let mut uses = Uses::default();
        let prep = self.prep;
        let engine = Engine {
            dets: &prep.dets,
            known: known.to_vec(),
            structured: prep.cfg.structured,
            dns: None,
        };
        let out = tokenise_parts(&engine, &mut self.vault, &parts, &mut uses);
        uses.finish();
        (out, uses)
    }

    /// Item `i`'s source path as it may be printed: each value a check finds in it is
    /// shown as its category (spec 2.4, R2). Checked against every value in the map as
    /// it stands, not the cached set of this run, which can lag behind; this is only
    /// called on the way to an error, so building the full set here costs nothing in
    /// a run that goes well.
    fn shown_src(&self, i: usize) -> String {
        let full = self.full_known();
        let engine = mk_engine(self.prep, vec![&self.base, &full]);
        names::shown_path(&engine, &item_parts(&self.recs[i].item), true).lossy()
    }

    /// The path of item `i` as `shown_path` shows it, for a file or an archive member; a
    /// member is named by its archive's path, any archive it is nested in and its own.
    fn shown_item(&self, engine: &Engine, i: usize) -> String {
        let r = &self.recs[i];
        let show = |p: &[Vec<u8>]| names::shown_path(engine, p, true).lossy();
        let Some(top) = r.parent.map(|t| &self.recs[t].item) else {
            return show(&item_parts(&r.item));
        };
        let label = r.item.rel.as_wtf8();
        let inside = label.get(top.rel.as_wtf8().len() + 1..).unwrap_or(label);
        let split = |b: &[u8], at: u8| -> Vec<Vec<u8>> {
            b.split(|&c| c == at).map(<[u8]>::to_vec).collect()
        };
        let steps: Vec<String> = split(inside, b'!')
            .iter()
            .map(|n| show(&split(n, b'/')))
            .collect();
        // read once more as a whole: a `!` can also be part of a name, and of a value
        let whole = show(&split(steps.join("!").as_bytes(), b'/'));
        format!("{}!{whole}", show(&item_parts(top)))
    }

    /// Has every file been read? Only then is a name final: until then a later file
    /// can make a value in it known (spec 14.2).
    fn names_final(&self) -> bool {
        self.read == self.items
    }

    /// The file being processed, as a defect's line may name it (spec 13, R24; 2.4): its
    /// path with every value shown as its category once names are final, and before that
    /// its place in walk order only, because no check can yet know what its name holds.
    /// An archive member is named by its archive.
    fn defect_item(&self) -> Option<String> {
        let i = self.current?;
        let top = self.recs[i].parent.unwrap_or(i);
        if !self.names_final() {
            return Some(format!("file {} of {}", top + 1, self.items));
        }
        // every value in the map, read afresh: the panic may have caught the run with
        // its own sets lent out
        let known = KnownSet::build(&self.vault, 0..self.vault.len(), &self.prep.known_skip());
        let engine = mk_engine(self.prep, vec![&known]);
        Some(names::shown_path(&engine, &item_parts(&self.recs[top].item), true).lossy())
    }

    fn read_err(&self, i: usize, e: std::io::Error) -> Error {
        Error::Op(format!("cannot read {}: {e}", self.shown_src(i)))
    }

    /// The output path of item `i` before clashes are resolved: its tokenised name, with
    /// `.txt` or `.csv` added for a derivative (spec 9.1, 9.4).
    fn output_name(&mut self, i: usize, known: &[&KnownSet]) -> (Vec<Vec<u8>>, Uses) {
        let (mut parts, uses) = self.name_of(i, known);
        if self.recs[i].status == Status::Text
            && let Some(last) = parts.last_mut()
        {
            last.extend_from_slice(self.recs[i].ending().as_bytes());
        }
        (parts, uses)
    }

    /// Decide what an item is and, for text, scrub it (pass one, walk order). `feed` is
    /// what a worker found for it (`first_job`).
    fn first_pass(&mut self, i: usize, feed: Option<ItemFeed>) -> Result<()> {
        // a defect in an extractor or the archive reader names this file (R24)
        self.current = Some(i);
        // the name before the content (spec 5.3), so its values are numbered first
        let known = std::mem::take(&mut self.base);
        let run = std::mem::take(&mut self.run);
        let parts = item_parts(&self.recs[i].item);
        {
            let prep = self.prep;
            let engine = Engine {
                dets: &prep.dets,
                known: vec![&known, &run],
                structured: prep.cfg.structured,
                dns: None,
            };
            let mut uses = Uses::default();
            // numbers the values in the name; its text is made with the final names
            tokenise_parts(&engine, &mut self.vault, &parts, &mut uses);
        }
        self.base = known;
        self.run = run;
        let item = self.recs[i].item.clone();
        let (status, form, extractor) = decide(&self.prep.cfg, &item);
        self.recs[i].form = form;
        self.recs[i].extractor = extractor;
        self.recs[i].archive = status == Status::Archive;
        self.recs[i].status = status;
        if status == Status::Text && self.recs[i].extractor.is_some() {
            self.extract_first(i, &Allowance::new(self.prep.cfg.extract_limits))?;
            self.side_file_notes(i, &|end| {
                let mut p = item.path.clone().into_os_string();
                p.push(end);
                fs::symlink_metadata(p).is_ok()
            });
        } else if status == Status::Text {
            self.scrub_first(i, feed)?;
        } else if let (Status::Archive, Some(fmt)) = (
            status,
            crate::archive::format_of(item_name(&item).as_bytes()),
        ) && let Some(why) = self.first_pass_archive(i, fmt)?
        {
            self.recs[i].status = Status::Withheld(why);
        }
        self.rebuild_run_known();
        Ok(())
    }

    /// Warn, when item `i` is a database, that SQLite left a side file beside it whose
    /// content is not in the copy (spec 9.7); `beside` says whether the one with this
    /// ending (`-wal`, `-journal`) exists.
    fn side_file_notes(&mut self, i: usize, beside: &dyn Fn(&str) -> bool) {
        if self.recs[i].extractor != Some("sqlite") || self.recs[i].status != Status::Text {
            return;
        }
        if beside("-wal") {
            self.recs[i].notes.push(
                "a -wal file exists beside this database; content in it that is not yet merged into the database was not read"
                    .into(),
            );
        }
        if beside("-journal") {
            self.recs[i].notes.push(
                "a -journal file exists beside this database; a change that was not finished may have left the database incomplete"
                    .into(),
            );
        }
    }

    /// Pass one of a file with an extractor: a file it cannot read is withheld (a
    /// capture with no valid header, spec 9.3; an Office file or a database, spec 9.6
    /// and 9.7); otherwise its derivative text is scrubbed. As for a text file, pass one
    /// writes what the detectors find; the known values are applied in convergence (fix
    /// pass 3, B1).
    fn extract_first(&mut self, i: usize, allowance: &Allowance) -> Result<()> {
        let extractor = self.recs[i].extractor.unwrap_or_default();
        if extract::is_container(extractor) {
            if let Some(why) = self.extract_text(i, extractor, allowance)? {
                self.recs[i].status = Status::Withheld(why);
                return Ok(());
            }
            if extract::is_rows(extractor, &self.recs[i].name()) {
                self.recs[i].form = Form::Fields(structured::Kind::Csv);
            }
        } else {
            let f = File::open(self.recs[i].content_path()).map_err(|e| self.read_err(i, e))?;
            if pcap::open(f, self.prep.cfg.extract_limits.max_out_bytes)
                .map_err(|e| self.read_err(i, e))?
                .is_none()
            {
                self.recs[i].status = Status::Withheld("extract-failed");
                return Ok(());
            }
            self.recs[i].dns = host_detector(self.prep);
        }
        // derivatives are UTF-8 with LF line endings (spec 9.1)
        self.recs[i].enc = Some(Enc::Utf8);
        self.scrub_text(i, Input::Source, &[], None)?;
        Ok(())
    }

    /// Read Office file or database `i` once, into a private scratch file in the
    /// sensitive zone that every pass then scrubs. Returns why it is left out, if it is.
    fn extract_text(
        &mut self,
        i: usize,
        extractor: &str,
        allowance: &Allowance,
    ) -> Result<Option<&'static str>> {
        fault::panic_point(&self.recs[i].item.rel.lossy(), self.names_final());
        let name = self.recs[i].name();
        let (text, mut f) = self.raw.file().map_err(|e| {
            Error::Op(format!(
                "cannot write a scratch copy of an extracted text: {e}"
            ))
        })?;
        let from = self.recs[i].content_path();
        let r = extract::extract(extractor, from, &name, allowance, &mut self.raw, &mut f);
        let why = match r {
            Ok(notes) => {
                // what the text was read from is not needed again: a member's scratch copy
                let r = &mut self.recs[i];
                r.notes = notes;
                let old = r.content_at.replace(text);
                let copy = old.or_else(|| r.parent.map(|_| r.item.path.clone()));
                if let Some(p) = copy {
                    let _ = fs::remove_file(p);
                }
                return Ok(None);
            }
            Err(Stop::Run(e)) => return Err(e),
            Err(Stop::Source(e)) => return Err(self.read_err(i, e)),
            Err(Stop::Encrypted) => "encrypted",
            Err(Stop::Limit(_)) => "limit",
            Err(Stop::Corrupt(_)) => "extract-failed",
        };
        let _ = fs::remove_file(text);
        Ok(Some(why))
    }

    /// The job of item `i` in pass one, if it is a plain text file (F12). The rest is
    /// done by the run itself: what has fields, an extractor or members.
    fn first_job(&self, i: usize) -> Option<Job> {
        let item = &self.recs[i].item;
        let walk::Kind::File(size) = item.kind else {
            return None;
        };
        let plain = decide(&self.prep.cfg, item) == (Status::Text, Form::Plain, None);
        (plain && !fault::raw_stage(&item.rel.lossy())).then(|| Job {
            path: item.path.clone(),
            dns: None,
            task: Task::First { size },
        })
    }

    /// Pass one of a file that is read as it is.
    fn scrub_first(&mut self, i: usize, mut feed: Option<ItemFeed>) -> Result<()> {
        let path = self.recs[i].item.path.clone();
        let size = match self.recs[i].item.kind {
            walk::Kind::File(s) => s,
            _ => 0,
        };
        let fields = matches!(self.recs[i].form, Form::Fields(_));
        // CSV is streamed, so only `max_out_bytes` limits it (spec 9.1); JSON and JSONL
        // are parsed whole
        let csv = matches!(self.recs[i].form, Form::Fields(structured::Kind::Csv));
        let max_out = self.prep.cfg.extract_limits.max_out_bytes;
        let limit = if csv {
            max_out
        } else {
            structured::MAX_SOURCE_BYTES.min(max_out)
        };
        let too_big = fields && size > limit;
        // small files are read once (JSON and JSONL whole); large ones are classified
        // in a first read
        let small = jobs::is_small(size) || (fields && !csv && !too_big);
        let read = match &mut feed {
            Some(f) => f.source(),
            None => jobs::read_source(&path, small, &mut self.scratch.data),
        };
        let (kind, sha) = read.map_err(|f| match f {
            Fail::Read(e) | Fail::Write(e) => self.read_err(i, e),
            Fail::Stop(e) => e,
        })?;
        self.recs[i].src_sha = sha;
        match kind {
            Kind::Binary => self.recs[i].status = Status::Withheld("no-extractor"),
            Kind::Undecodable => self.recs[i].status = Status::Withheld("undecodable"),
            Kind::Text(enc) => {
                self.recs[i].enc = Some(enc);
                if too_big && !self.fall_back(i, structured::TOO_BIG, &Input::Source)? {
                    return Ok(());
                }
                let data =
                    (small && feed.is_none()).then(|| std::mem::take(&mut self.scratch.data));
                let input = match &data {
                    Some(d) => Input::Data(d),
                    None => Input::Source,
                };
                // pass one writes what the detectors find; the known values are applied
                // in convergence, with the map they will be checked against (5.7)
                let r = self.scrub_text(i, input, &[], feed);
                if let Some(d) = data {
                    self.scratch.data = d;
                }
                r?;
            }
        }
        Ok(())
    }

    /// A structured file that cannot be read field by field is scrubbed as plain text
    /// instead, with a warning (spec 9.2), and true is returned. A JSON or JSONL file
    /// that holds escapes is left out instead (false): detectors do not decode them in plain
    /// text, so a new value written as `\u0031\u0030.1.2.3` would stay in clear (decision Q1, "a
    /// file it cannot make safe is left out and listed"; see the build notes).
    fn fall_back(&mut self, i: usize, why: &'static str, input: &Input) -> Result<bool> {
        let rel = self.recs[i].item.rel.clone();
        let json = matches!(
            self.recs[i].form,
            Form::Fields(structured::Kind::Json | structured::Kind::Jsonl)
        );
        let reason = if structured::is_limit(why) {
            "limit"
        } else {
            "extract-failed"
        };
        self.recs[i].form = Form::Plain;
        if self.recs[i].extractor.is_some() {
            // its cells were written to be read back one by one: never as plain text
            self.recs[i].notes = vec![format!("left out because {why}")];
            self.withhold(i, reason);
            return Ok(false);
        }
        let escapes = json && {
            let enc = self.recs[i].enc.expect("text item");
            let r = match input {
                Input::Data(d) => decoded::holds_json_escape(&mut &d[..], enc),
                _ => File::open(&self.recs[i].item.path)
                    .and_then(|mut f| decoded::holds_json_escape(&mut f, enc)),
            };
            r.map_err(|e| self.read_err(i, e))?
        };
        if !escapes {
            self.warnings.push(format!(
                "{}: not read field by field because {why}; scrubbed as plain text",
                rel.lossy()
            ));
            self.recs[i].fell_back = Some(reason);
            return Ok(true);
        }
        self.warnings.push(format!(
            "{}: left out because it is not read field by field ({why}) and it holds JSON escapes, which detectors do not decode in plain text",
            rel.lossy()
        ));
        self.withhold(i, reason);
        Ok(false)
    }

    /// Item `i` is left out with `why`: it has no output and counts nothing.
    fn withhold(&mut self, i: usize, why: &'static str) {
        self.recs[i].status = Status::Withheld(why);
        self.recs[i].content = Uses::default();
        if let Some(sp) = self.recs[i].stage.take() {
            let _ = fs::remove_file(sp);
        }
    }

    /// A field-aware file read field by field before cannot be read so again (its
    /// output now goes over `max_out_bytes`, say, because more values are known). It
    /// is never scrubbed as plain text afterwards, so it is left out: `limit` for a
    /// limit (spec 9.1), `extract-failed` otherwise.
    fn later_pass_failed(&mut self, i: usize, why: &'static str) {
        let line = format!("left out because a later field-by-field pass failed ({why})");
        if self.recs[i].extractor.is_some() {
            self.recs[i].notes = vec![line];
        } else {
            let rel = self.recs[i].item.rel.lossy();
            self.warnings.push(format!("{rel}: {line}"));
        }
        let reason = if structured::is_limit(why) {
            "limit"
        } else {
            "extract-failed"
        };
        self.withhold(i, reason);
    }

    /// Field-aware scrub of item `i` (spec 9.2) into its staging file. The inner error
    /// says why the file cannot be read field by field; nothing is staged then.
    fn scrub_fields(
        &mut self,
        i: usize,
        kind: structured::Kind,
        input: &Input,
        known: &[&KnownSet],
    ) -> Result<std::result::Result<(), &'static str>> {
        if kind == structured::Kind::Csv {
            return self.scrub_csv(i, input, known);
        }
        let enc = self.recs[i].enc.expect("text item");
        let owned;
        let data: &[u8] = match input {
            Input::Data(d) => d,
            _ => {
                owned = fs::read(&self.recs[i].item.path).map_err(|e| self.read_err(i, e))?;
                &owned
            }
        };
        // UTF-8 is read in place: a structured file is held whole, so not twice
        let text: std::borrow::Cow<str> = if enc == Enc::Utf8 {
            match std::str::from_utf8(data) {
                Ok(t) => t.into(),
                Err(_) => return Ok(Err("it does not decode")),
            }
        } else {
            let mut text = String::with_capacity(data.len());
            let mut dec = crate::encoding::Decoder::new(enc);
            if dec.decode(data, &mut text).is_err() || dec.finish().is_err() {
                return Ok(Err("it does not decode"));
            }
            text.into()
        };
        let prep = self.prep;
        let engine = mk_engine(prep, known.to_vec());
        let mut uses = Uses::default();
        let mut cells = FieldCells {
            engine: &engine,
            vault: &mut self.vault,
            uses: &mut uses,
        };
        let out = structured::scrub(
            kind,
            &text,
            enc,
            prep.cfg.extract_limits.max_out_bytes,
            &mut cells,
        );
        drop(text);
        let bytes = match out {
            Ok(b) => b,
            Err(why) => return Ok(Err(why)),
        };
        uses.finish();
        // a staging file is only listed once it is complete; scan stages as strip
        // does, so its counts come from the same passes (R21)
        let old = self.recs[i].stage.take();
        let sp = self
            .stage
            .clone()
            .expect("staging folder")
            .join(i.to_string());
        if let Err(e) = fsutil::write_atomic(&sp, &bytes, false) {
            if let Some(o) = old {
                let _ = fs::remove_file(o);
            }
            return Err(Error::Op(format!(
                "cannot write the output of {}: {e}",
                self.shown_src(i)
            )));
        }
        self.recs[i].stage = Some(sp);
        self.recs[i].out_sha = hex(Sha256::digest(&bytes));
        self.recs[i].content = uses;
        Ok(Ok(()))
    }

    /// Field-aware scrub of CSV item `i`, streamed a record at a time from the source
    /// into its staging file, so only `max_out_bytes` limits it (spec 9.1, 9.2). The
    /// inner error says why the file cannot be read field by field; nothing is staged
    /// then.
    fn scrub_csv(
        &mut self,
        i: usize,
        input: &Input,
        known: &[&KnownSet],
    ) -> Result<std::result::Result<(), &'static str>> {
        let enc = self.recs[i].enc.expect("text item");
        // an extractor writes its rows with commas; a CSV file's delimiter is found
        let delim = self.recs[i].extractor.map(|_| b',');
        let path = self.recs[i].content_path().to_path_buf();
        let mut src: Box<dyn Read + '_> = match input {
            Input::Data(d) => Box::new(*d),
            _ => Box::new(File::open(&path).map_err(|e| self.read_err(i, e))?),
        };
        let prep = self.prep;
        let engine = mk_engine(prep, known.to_vec());
        let max_out = prep.cfg.extract_limits.max_out_bytes;
        let mut uses = Uses::default();
        let mut cells = FieldCells {
            engine: &engine,
            vault: &mut self.vault,
            uses: &mut uses,
        };
        // a staging file is only listed once it is complete
        let old = self.recs[i].stage.take();
        let sp = self
            .stage
            .clone()
            .expect("staging folder")
            .join(i.to_string());
        let r = match fsutil::create(&sp, false) {
            Err(e) => Err(Fail::Write(e)),
            Ok(f) => {
                let mut sink = HashSink {
                    inner: f,
                    h: Sha256::new(),
                };
                structured::csv_stream(&mut src, enc, delim, max_out, &mut cells, &mut sink)
                    .and_then(|r| sink.flush().map(|_| r).map_err(Fail::Write))
                    .map(|r| (r, hex(sink.h.finalize())))
            }
        };
        drop(src);
        let (r, sha) = match r {
            Ok(x) => x,
            Err(f) => {
                let _ = fs::remove_file(&sp);
                if let Some(o) = old.filter(|o| *o != sp) {
                    let _ = fs::remove_file(o);
                }
                return Err(match f {
                    Fail::Read(e) => self.read_err(i, e),
                    Fail::Write(e) => Error::Op(format!(
                        "cannot write the output of {}: {e}",
                        self.shown_src(i)
                    )),
                    Fail::Stop(e) => e,
                });
            }
        };
        if let Err(why) = r {
            // no partial output remains (spec 9.1)
            let _ = fs::remove_file(&sp);
            return Ok(Err(why));
        }
        uses.finish();
        self.recs[i].stage = Some(sp);
        self.recs[i].out_sha = sha;
        self.recs[i].content = uses;
        Ok(Ok(()))
    }

    /// Does item `i`'s staged output still read as its format? Always true for a file
    /// that is not field-aware. A correction pass works on the text as written, so it
    /// can break a field-aware file (text that only reads as a value across two cells).
    fn fields_still_read(&self, i: usize) -> Result<bool> {
        let Form::Fields(kind) = self.recs[i].form else {
            return Ok(true);
        };
        let Some(sp) = self.recs[i].stage.as_deref() else {
            return Ok(true);
        };
        let enc = self.recs[i].enc.expect("text item");
        let err = |e| {
            Error::Op(format!(
                "cannot read the output of {}: {e}",
                self.shown_src(i)
            ))
        };
        if kind == structured::Kind::Csv {
            let mut f = File::open(sp).map_err(err)?;
            let delim = self.recs[i].extractor.map(|_| b',');
            match structured::csv_reads(&mut f, enc, delim) {
                Ok(ok) => Ok(ok),
                Err(Fail::Read(e) | Fail::Write(e)) => Err(err(e)),
                Err(Fail::Stop(e)) => Err(e),
            }
        } else {
            let data = fs::read(sp).map_err(err)?;
            Ok(still_parses(kind, enc, &data))
        }
    }

    /// A field-aware file read field by field before is read so again from its source
    /// with every value of `known` applied in its fields (spec 9.2). It is never
    /// scrubbed as plain text afterwards: plain text does not decode the format's
    /// escapes, so values the field pass found could reach the output in another
    /// spelling. If the field pass cannot run now, the file is left out (`limit` or
    /// `extract-failed`). Returns what the pass did, as `scrub_text` does.
    fn redo_fields(&mut self, i: usize, size: usize, known: &[&KnownSet]) -> Result<Scrubbed> {
        let done = self.scrub_text(i, Input::Source, known, None)?;
        self.recs[i].known_at = Some(size);
        self.recs[i].redone_at = Some(size);
        Ok(done)
    }

    /// Scrub item `i` into its staging file. A field-aware file is read field by field
    /// from its source (spec 9.2); a correction (`Input::Staged`) works on the text as
    /// written for every file. With `feed` a worker has read the text and looked through
    /// it with the same engine; only the rest is done here.
    fn scrub_text(
        &mut self,
        i: usize,
        input: Input,
        known: &[&KnownSet],
        feed: Option<ItemFeed>,
    ) -> Result<Scrubbed> {
        let touch = matches!(input, Input::Staged);
        if let Form::Fields(kind) = self.recs[i].form
            && !touch
            && !fault::raw_stage(&self.recs[i].item.rel.lossy())
        {
            let none = Scrubbed {
                applied_known: false,
                changed: false,
                unreadable: false,
            };
            // a defect names the file as plain text does (R24)
            self.current = Some(i);
            fault::panic_point(&self.recs[i].item.rel.lossy(), self.names_final());
            self.recs[i].checked = None;
            match self.scrub_fields(i, kind, &input, known)? {
                Ok(()) => {
                    self.recs[i].fields_done = true;
                    let c = &self.recs[i].content;
                    return Ok(Scrubbed {
                        applied_known: !c.known.is_empty(),
                        changed: c.replacements > 0,
                        unreadable: false,
                    });
                }
                // read field by field before: left out rather than weakened
                Err(why) if self.recs[i].fields_done => {
                    self.later_pass_failed(i, why);
                    return Ok(none);
                }
                Err(why) => {
                    if !self.fall_back(i, why, &input)? {
                        return Ok(none);
                    }
                }
            }
        }
        let enc = self.recs[i].enc.expect("text item");
        let prep = self.prep;
        let capture = self.recs[i].extractor == Some("pcap");
        let engine = Engine {
            dets: &prep.dets,
            known: known.to_vec(),
            structured: prep.cfg.structured,
            dns: self.recs[i].dns,
        };
        let path = self.recs[i].content_path().to_path_buf();
        // a staging file is only listed once it is complete
        let staged = self.recs[i].stage.take();
        let from_capture = capture && matches!(input, Input::Source);
        if from_capture {
            let f = File::open(&path).map_err(|e| self.read_err(i, e))?;
            if pcap::open(f, prep.cfg.extract_limits.max_out_bytes)
                .map_err(|e| self.read_err(i, e))?
                .is_none()
            {
                // the file changed since pass one
                self.recs[i].status = Status::Withheld("extract-failed");
                if let Some(sp) = staged {
                    let _ = fs::remove_file(sp);
                }
                return Ok(Scrubbed {
                    applied_known: false,
                    changed: false,
                    unreadable: false,
                });
            }
        }
        let notes = std::cell::RefCell::new(Vec::new());
        let max_out = prep.cfg.extract_limits.max_out_bytes;
        let open_capture = || -> std::io::Result<Box<dyn Read + '_>> {
            match pcap::open(File::open(&path)?, max_out)? {
                Some(cap) => Ok(Box::new(NotedCapture { cap, notes: &notes })),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "the capture changed while it was read",
                )),
            }
        };
        let src = match input {
            Input::Data(d) => Source::Bytes(d),
            Input::Source if capture => Source::Open(&open_capture),
            Input::Source => Source::File(&path),
            Input::Staged => Source::File(staged.as_deref().expect("staged")),
        };
        let rel = self.recs[i].item.rel.lossy();
        self.current = Some(i);
        if !touch {
            fault::panic_point(&rel, self.names_final());
        }
        let raw = !touch && fault::raw_stage(&rel);
        let mut uses = Uses::default();
        let stage = self.stage.clone().expect("staging folder");
        let fin = stage.join(i.to_string());
        let sp = if touch {
            stage.join(format!("{i}.next"))
        } else {
            fin.clone()
        };
        let r = match fsutil::create(&sp, false) {
            Err(e) => Err(Fail::Write(e)),
            Ok(f) => {
                // each window is written in one call, so no extra buffer is needed
                let mut sink = HashSink {
                    inner: f,
                    h: Sha256::new(),
                };
                match feed {
                    None => scrub::scrub(
                        &engine,
                        src,
                        enc,
                        Mode::Strip(&mut self.vault),
                        &mut sink,
                        &mut uses,
                        raw,
                        &mut self.scratch,
                    ),
                    Some(mut f) => scrub::replay(
                        &engine,
                        enc,
                        &mut self.vault,
                        &mut sink,
                        &mut uses,
                        &mut self.scratch,
                        &mut || f.step(),
                    ),
                }
                .and_then(|end| sink.flush().map(|_| end).map_err(Fail::Write))
                .map(|end| (end, hex(sink.h.finalize())))
            }
        };
        let (end, sha) = match r {
            Ok(x) => x,
            // a capture whose text would pass its output limit (spec 9.1, 9.3)
            Err(Fail::Read(e)) if pcap::is_limit(&e) => (End::Limit, String::new()),
            Err(Fail::Read(e)) => return Err(self.read_err(i, e)),
            Err(Fail::Write(e)) => {
                return Err(Error::Op(format!(
                    "cannot write the output of {}: {e}",
                    self.shown_src(i)
                )));
            }
            Err(Fail::Stop(e)) => return Err(e),
        };
        if from_capture {
            self.recs[i].notes = notes.take();
        }
        uses.finish();
        if touch {
            // a correction that replaced nothing is a check that found nothing: the
            // output stays as it was; one that cannot be read back stays too and is a
            // finding (audit 4 B2)
            let done = matches!(end, End::Done);
            if !done || uses.replacements == 0 {
                let _ = fs::remove_file(&sp);
                self.recs[i].stage = Some(fin);
                return Ok(Scrubbed {
                    applied_known: false,
                    changed: false,
                    unreadable: !done,
                });
            }
            fs::rename(&sp, &fin).map_err(|e| {
                Error::Op(format!(
                    "cannot write the output of {}: {e}",
                    self.shown_src(i)
                ))
            })?;
        }
        self.recs[i].stage = Some(fin);
        self.recs[i].checked = None;
        let applied_known = !uses.known.is_empty();
        let changed = uses.replacements > 0;
        match end {
            End::Done if touch => {
                self.recs[i].content.add_touch_up(&uses);
                self.recs[i].out_sha = sha;
            }
            End::Done => {
                self.recs[i].content = uses;
                self.recs[i].out_sha = sha;
            }
            End::Limit => self.withhold(i, "limit"),
            End::Undecodable => self.withhold(i, "undecodable"),
        }
        Ok(Scrubbed {
            applied_known,
            changed,
            unreadable: false,
        })
    }

    fn text_items(&self) -> Vec<usize> {
        (0..self.recs.len())
            .filter(|&i| self.recs[i].status == Status::Text)
            .collect()
    }

    /// Bring contents and names to one map (spec 5.7 rule 9, ruling R35 a): a value that
    /// only a name teaches (one that a token in the name uncovers, say) goes back through
    /// every content, and what the contents then teach goes back through the names, until
    /// the names add nothing to a map the contents are done with. Nothing after this adds
    /// to the map.
    ///
    /// It ends: another turn is made only when names added an entry, and there are at
    /// most `rounds` turns of at most `rounds` rounds each (8 of 8, so 64 rounds). If the
    /// last turn still added one, no name is made again: every content is checked with
    /// the final map as it stands, and so is every name (`final_names`), and what does
    /// not pass is withheld.
    fn converge(&mut self) -> Result<()> {
        for _ in 0..self.rounds {
            self.converge_strip()?;
            let size = self.vault.len();
            self.learn_names()?;
            if self.vault.len() == size {
                return Ok(());
            }
        }
        self.check_all()
    }

    /// Tokenise every output name and archive member name with the values known now.
    fn learn_names(&mut self) -> Result<()> {
        let size = self.vault.len();
        let full = self.full_known();
        let base = std::mem::take(&mut self.base);
        self.named.clear();
        let r = (|| {
            for i in 0..self.recs.len() {
                interrupt::check()?;
                // an archive member is named inside its repack
                let named = match self.recs[i].parent {
                    Some(_) => Default::default(),
                    None => self.output_name(i, &[&base, &full]),
                };
                self.named.push(named);
            }
            self.learn_member_names(&base, &full)
        })();
        self.base = base;
        self.named_at = size;
        r
    }

    /// Strip: bring every staged output to what a run that knew the final map from the
    /// start writes (spec 5.7 rules 3 and 9). Pass one wrote what the detectors found.
    /// Each round corrects the staged outputs with every value now known: tokens stay
    /// as they are and only the text between them changes, so a neighbour that became
    /// a token can complete a match, and known values are replaced with the map of that
    /// round. A correction that replaces nothing is exactly a check that found nothing
    /// (the same analysis), so the first round corrects every output without checking
    /// it first; later rounds check an output and correct it only if the check finds
    /// something, since by then most are right (audit 4 B2). Known values applied with a map
    /// that has grown since can hide part of a value minted later (audit 3 B1), so such
    /// an output is built again from its source and corrected afresh.
    fn converge_strip(&mut self) -> Result<()> {
        let mut todo = self.text_items();
        for &i in &todo {
            self.recs[i].stale = false;
        }
        for round in 0..self.rounds {
            todo.retain(|&i| self.recs[i].status == Status::Text);
            let size = self.vault.len();
            let full = self.full_known();
            let base = std::mem::take(&mut self.base);
            let r = self.correct_round(&todo, size, &base, &full, round > 0);
            self.base = base;
            let again = r?;
            if again.is_empty() && self.vault.len() == size {
                return Ok(());
            }
            todo = if self.vault.len() == size {
                again
            } else {
                self.text_items()
            };
        }
        // the rounds ran out while files were still being corrected
        self.check_all()
    }

    /// Check every staged output against the map as it is, so none is published
    /// unchecked (spec 5.7 rule 9, R20); a file that fails is withheld as
    /// `verify-failed`, and so is one whose known values came from a smaller map, which a
    /// check cannot see through.
    fn check_all(&mut self) -> Result<()> {
        let full = self.full_known();
        let size = self.vault.len();
        let engine = mk_engine(self.prep, vec![&self.base, &full]);
        for i in self.text_items() {
            interrupt::check()?;
            let r = &mut self.recs[i];
            r.findings = check_rec(&engine, r, &mut self.scratch)?;
            r.checked = Some(r.checked_now(size));
            r.stale = r.stale_known(size);
        }
        Ok(())
    }

    /// Check again each staged output whose last check was with a smaller map, or as a
    /// file verify reads otherwise than one of the name it is published under. After
    /// `converge` the first never happens; the second does, for records and for a name
    /// whose ending became part of a token.
    fn check_unchecked(&mut self, full: &KnownSet) -> Result<()> {
        let size = self.vault.len();
        let engine = mk_engine(self.prep, vec![&self.base, full]);
        for i in self.text_items() {
            let r = &mut self.recs[i];
            r.stale |= r.stale_known(size);
            if r.stage.is_some() && r.checked != Some(r.checked_now(size)) {
                interrupt::check()?;
                r.findings = check_rec(&engine, r, &mut self.scratch)?;
                r.checked = Some(r.checked_now(size));
            }
        }
        Ok(())
    }

    /// The rule of the publish gate, whatever the order of work before it: every output
    /// and every name was last checked with a map as large as the one being published.
    /// Anything else is a defect, and nothing is published.
    fn all_checked(&self) -> Result<()> {
        let size = self.vault.len();
        let late = self
            .recs
            .iter()
            .filter(|r| r.status.output() && r.parent.is_none())
            .filter(|r| r.stale_known(size) || r.checked.is_none_or(|c| c.size != size))
            .count();
        if late == 0 && self.names_checked_at == Some(size) {
            return Ok(());
        }
        Err(Error::Op(format!(
            "nothing was published: the map grew after the last check of the names or of {late} output(s); this is a defect in the tool"
        )))
    }

    /// The LLM pass over every staged output that passed verify (spec 11), in walk
    /// order. Returns whether it added a value; the caller then converges again so the
    /// new values are replaced in every file (stale outputs are built again from their
    /// source, fix pass 3 B1).
    fn second_pass(&mut self) -> Result<bool> {
        let Some(mut pass) = self.second.take() else {
            return Ok(false);
        };
        let known_skip = self.prep.known_skip();
        let skip = |cat: &str, orig: &str| known_skip(cat, orig, false);
        let before = self.vault.len();
        pass.begin(&self.vault, &known_skip);
        let mut result = Ok(());
        for i in self.text_items() {
            let r = &self.recs[i];
            // a file still failing verify is withheld: its text is never sent
            if r.failed() || pass.failure().is_some() {
                continue;
            }
            let (Some(stage), Some(enc)) = (r.stage.clone(), r.enc) else {
                continue;
            };
            let view = decoded::view_kind(&rec_view_name(r));
            result = pass.review_file(&stage, enc, view, &mut self.vault, &skip);
            if result.is_err() {
                break;
            }
        }
        pass.end();
        self.second = Some(pass);
        result.map(|()| self.vault.len() > before)
    }

    /// One round of `converge_strip` over `todo`, with the map of `size` entries; with
    /// `check_first` an output is corrected only when a check finds something. Returns
    /// the items that changed and must be looked at again.
    fn correct_round(
        &mut self,
        todo: &[usize],
        size: usize,
        base: &KnownSet,
        full: &KnownSet,
        check_first: bool,
    ) -> Result<Vec<usize>> {
        let prep = self.prep;
        let known = [base, full];
        pool::with(
            self.jobs,
            todo.len(),
            |job, scratch, out| jobs::run(prep, &known, job, scratch, out),
            |pool: &mut jobs::Pool| {
                let mut again = Vec::new();
                for (at, &i) in todo.iter().enumerate() {
                    interrupt::check()?;
                    let feed = pool.turn(at, |k| self.round_job(todo[k], size, check_first));
                    if self.correct_item(i, size, known, check_first, feed)? {
                        again.push(i);
                    }
                }
                Ok(again)
            },
        )
    }

    /// Is item `i` read field by field, and does verify read its output through a
    /// decoded view? A file verify also reads through a decoded view (`.json`,
    /// `.jsonl`, `.csv`, read field by field or not) is always checked before it is
    /// corrected: a correction of its text as written that replaced nothing is not a
    /// clean check.
    fn fields_and_view(&self, i: usize) -> (bool, bool) {
        let r = &self.recs[i];
        let fields = matches!(r.form, Form::Fields(_)) && r.fields_done;
        (fields, decoded::view_kind(&rec_view_name(r)).is_some())
    }

    /// The job of item `i` in a round: what `correct_item` does with it first, as far as
    /// that needs no map. Every value here is the item's own, or fixed for the round.
    fn round_job(&self, i: usize, size: usize, check_first: bool) -> Option<Job> {
        let r = &self.recs[i];
        let enc = r.enc?;
        if fault::raw_stage(&r.item.rel.lossy()) {
            return None;
        }
        let spelled = r.spelled_again(size);
        if spelled || r.stale_known(size) {
            // built again from the source; fields and captures by the run itself
            let plain = r.form == Form::Plain && r.extractor != Some("pcap");
            return plain.then(|| Job {
                path: r.content_path().to_path_buf(),
                dns: r.dns,
                task: Task::Rebuild {
                    enc,
                    known: spelled,
                },
            });
        }
        let (fields, viewed) = self.fields_and_view(i);
        let check = (check_first || viewed).then(|| output_view(r));
        // what follows a check that found something in fields depends on the map as it
        // then stands
        let correct = check.is_none() || !fields;
        Some(Job {
            path: r.stage.clone()?,
            dns: r.dns,
            task: Task::Round {
                enc,
                check,
                correct,
            },
        })
    }

    /// Bring item `i` one step nearer to its final output, in a round with the `known`
    /// values of a map of `size` entries. Returns whether it must be looked at again.
    /// `feed` is what a worker found for it (`round_job`).
    fn correct_item(
        &mut self,
        i: usize,
        size: usize,
        known: [&KnownSet; 2],
        check_first: bool,
        mut feed: Option<ItemFeed>,
    ) -> Result<bool> {
        let (fields, viewed) = self.fields_and_view(i);
        let raw = fault::raw_stage(&self.recs[i].item.rel.lossy());
        // Where a value is written with escapes, a detector may have seen only a part of
        // it, and that part is a token in the staged output: such a text is read once
        // more from its source, known values and detectors together (R36). What is left
        // is corrected as in any other file.
        if !raw && self.recs[i].spelled_again(size) {
            if fields {
                self.redo_fields(i, size, &known)?;
            } else {
                let done = self.scrub_text(i, Input::Source, &known, feed)?;
                self.recs[i].known_at = done.applied_known.then_some(size);
            }
            self.recs[i].spelled_at = Some(size);
            return Ok(true);
        }
        if self.recs[i].stale_known(size) {
            if fields {
                // its known values are applied in its fields, never as plain text
                self.redo_fields(i, size, &known)?;
            } else {
                self.scrub_text(i, Input::Source, &[], feed)?;
                self.recs[i].known_at = None;
            }
            return Ok(true);
        }
        if raw || check_first || viewed {
            // the test-faults hook: a raw output is never corrected, only checked
            let found = match &mut feed {
                Some(f) => f.checked()?,
                None => {
                    let engine = mk_engine(self.prep, known.to_vec());
                    check_rec(&engine, &self.recs[i], &mut self.scratch)?
                }
            };
            let settled = raw || found.settled();
            let only_known = !found.not_known;
            self.recs[i].findings = found;
            self.recs[i].checked = Some(self.recs[i].checked_now(size));
            if settled {
                return Ok(false);
            }
            if fields {
                // the worker's part ends with the check
                feed = None;
                // a value known only in another spelling (an escape) is replaced by
                // the field pass with every value known, once per map size
                if only_known && self.recs[i].redone_at != Some(self.vault.len()) {
                    self.recs[i].findings = Findings::default();
                    self.redo_fields(i, size, &known)?;
                    return Ok(true);
                }
                if self.recs[i].no_touch_up {
                    // withheld after the loop
                    return Ok(false);
                }
            }
        }
        let done = self.scrub_text(i, Input::Staged, &known, feed)?;
        if !done.changed && !viewed {
            // it looked at the whole text with every value of this map
            self.recs[i].checked = Some(self.recs[i].checked_now(size));
        }
        if done.changed || !(check_first || viewed) {
            // what a check found is kept unless the correction changed the output
            self.recs[i].findings = Findings::default();
        }
        if done.unreadable {
            // beyond correcting: withheld after the loop
            self.recs[i].findings.push(0, "unreadable");
            return Ok(false);
        }
        if !done.changed {
            return Ok(false);
        }
        if done.applied_known {
            self.recs[i].known_at = Some(size);
        }
        if fields && !self.fields_still_read(i)? {
            // the correction broke the format: the field pass runs again from the
            // source with every value now known (the correction's too), and the file
            // is not corrected again
            self.recs[i].no_touch_up = true;
            let fresh = self.full_known();
            let now = self.vault.len();
            self.redo_fields(i, now, &[known[0], &fresh])?;
        }
        Ok(true)
    }

    /// The names of `learn_names`, checked and with clashes resolved; adds nothing to the
    /// map. A name that clashes with another output, ignoring case (as a whole path, or as a
    /// file where the other needs a folder, `Places`), or that is one of the
    /// tool's own file names gets `.dupN` and a warning (spec 8.5, R19); a name matching
    /// a staging pattern is withheld as `name`. Derivatives are placed last, so a file
    /// the source holds keeps its own name, even when it is left out, and a derivative
    /// that clashes with it gets `.dupN` (spec 8.5).
    fn final_names(&mut self, warnings: &mut Vec<String>) -> Result<()> {
        let full = self.full_known();
        let base = std::mem::take(&mut self.base);
        let mut all = Vec::with_capacity(self.recs.len());
        for i in 0..self.recs.len() {
            if let Err(e) = interrupt::check() {
                self.base = base;
                return Err(e);
            }
            if self.recs[i].parent.is_some() {
                // an archive member is named inside its repack (`archive_names`)
                all.push(Vec::new());
                continue;
            }
            let (mut parts, uses) = std::mem::take(&mut self.named[i]);
            self.recs[i].name_uses = uses;
            // record output (spec 8.6): a plain text file's output name adds the
            // records' ending, and a text derivative's takes the place of `.txt`;
            // `src` in each record is the output path without that ending
            if let Some(f) = self.prep.cfg.out_format
                && self.recs[i].status == Status::Text
                && self.recs[i].reshaped()
                && !parts.is_empty()
            {
                let k = parts.len() - 1;
                let keep = parts[k].len().saturating_sub(self.recs[i].ending().len());
                parts[k].truncate(keep);
                self.recs[i].records = Some(PyStr::from_os_bytes(&parts.join(&b'/')));
                parts[k].extend_from_slice(f.suffix().as_bytes());
            }
            all.push(parts);
        }
        let mut given = Places::default();
        given.add_file(&[NOTICE.as_bytes().to_vec()]);
        // archive members are named inside their repacks, not here
        let (derived, own): (Vec<usize>, Vec<usize>) = (0..self.recs.len())
            .filter(|&i| self.recs[i].parent.is_none())
            .partition(|&i| self.recs[i].extractor.is_some());
        // the names of the source's own files that are left out stay theirs
        let left_out: HashSet<Vec<u8>> = own
            .iter()
            .filter(|&&i| !self.recs[i].status.output())
            .map(|&i| given.key(&all[i]))
            .collect();
        for i in own.into_iter().chain(derived) {
            let mut parts = std::mem::take(&mut all[i]);
            let derivative = self.recs[i].extractor.is_some();
            let stage_named = parts
                .iter()
                .any(|p| verify::is_stage_name(&String::from_utf8_lossy(p).to_lowercase()));
            // an archive is read by its name: one that no longer says what it is, because
            // its ending became part of a token, would be read as something else
            let format = |n: Option<&Vec<u8>>| n.and_then(|n| crate::archive::format_of(n));
            let odd_archive = self.recs[i].status == Status::Archive
                && format(parts.last()) != format(item_parts(&self.recs[i].item).last());
            if (stage_named || odd_archive || !all_fit(&parts)) && self.recs[i].status.output() {
                self.withhold(i, "name");
            }
            if self.recs[i].status.output() {
                let reserved = verify::reserved_name(&parts, false);
                let also = |p: &[Vec<u8>]| {
                    verify::reserved_name(p, false)
                        || (derivative && left_out.contains(&given.key(p)))
                };
                if let Some(moved) = given.free(&parts, false, &also, &all_fit) {
                    parts = moved;
                    let why = if reserved {
                        "the name is one of the tool's own"
                    } else {
                        "another output has the same name"
                    };
                    if !all_fit(&parts) {
                        // the suffix made the name too long to write: withheld, so the
                        // run goes on and lists it (spec 7.2, 8.5)
                        self.recs[i].status = Status::Withheld("name");
                        if let Some(sp) = self.recs[i].stage.take() {
                            let _ = fs::remove_file(sp);
                        }
                    } else {
                        let engine = mk_engine(self.prep, vec![&base, &full]);
                        let shown =
                            names::shown_path(&engine, &item_parts(&self.recs[i].item), true);
                        // the output name is checked only below, so it is shown masked too
                        let line = format!(
                            "{}: written as {} because {why}",
                            shown.lossy(),
                            names::shown_path(&engine, &parts, true).lossy()
                        );
                        self.stderr.push(format!("warning: {line}"));
                        warnings.push(line);
                    }
                }
                if self.recs[i].status.output() {
                    given.add_file(&parts);
                }
            }
            self.recs[i].out_rel = PyStr::from_os_bytes(&parts.join(&b'/'));
            self.recs[i].out_parts = parts;
        }
        self.base = base;
        // names are checked like content (spec 7.4 item 3); known values applied to one
        // with a smaller map can hide part of a newer value, as in content
        let size = self.vault.len();
        let engine = mk_engine(self.prep, vec![&self.base, &full]);
        for i in 0..self.recs.len() {
            let r = &self.recs[i];
            if !r.status.output() || r.parent.is_some() {
                continue;
            }
            let hides = |u: &Uses| !u.known.is_empty();
            let stale = self.named_at != size
                && (hides(&r.name_uses) || self.member_name_uses(i).into_iter().any(hides));
            let last = r.out_parts.len() - 1;
            let bad = r.out_parts.iter().enumerate().any(|(k, p)| {
                let parent = k.checked_sub(1).map(|j| r.out_parts[j].as_slice());
                !names::check_part(&engine, parent, p, k == last).is_empty()
            });
            self.recs[i].name_bad = bad || stale;
        }
        self.names_checked_at = Some(size);
        Ok(())
    }

    /// The extractors' warnings for the report, in walk order, and a hint for each file an
    /// extractor could not read (spec 7.2). Paths are shown with their values masked; the
    /// report's own lists hold them as they are.
    fn extract_warnings(&self) -> Vec<String> {
        let mut found: Vec<(usize, &str)> = Vec::new();
        for (i, r) in self.recs.iter().enumerate() {
            found.extend(r.notes.iter().map(|n| (i, n.as_str())));
            // a compressed Office file or database keeps the hint of what is inside it
            let kind = r.extractor.or(r.archive.then_some("archive"));
            let hint = match (kind, r.status) {
                (Some("pcap"), Status::Withheld("extract-failed")) => {
                    "not a readable packet capture; export it to text with a capture tool and scrub the text"
                }
                (Some("office"), Status::Withheld("extract-failed")) => {
                    "not a readable Office file; open it in its own program, save it as text or CSV and scrub that"
                }
                (Some("office"), Status::Withheld("encrypted")) => {
                    "password-protected; save a copy without the password and scrub that"
                }
                (Some("sqlite"), Status::Withheld("extract-failed")) => {
                    "not a readable SQLite database; export its tables to text and scrub that"
                }
                (Some("office" | "sqlite"), Status::Withheld("limit")) => {
                    "over the extraction limits; export the part you need to text and scrub that"
                }
                (Some("archive"), Status::Withheld("extract-failed")) => {
                    "not a readable archive; unpack it with its own program and scrub the folder"
                }
                (Some("archive"), Status::Withheld("encrypted")) => {
                    "holds a password-protected file; unpack it with the password and scrub the folder"
                }
                (Some("archive"), Status::Withheld("limit")) => {
                    "over the extraction limits; unpack it and scrub the folder, or raise the [extract] limits in the config file"
                }
                _ => continue,
            };
            found.push((i, hint));
        }
        if found.is_empty() {
            return Vec::new();
        }
        let full = self.full_known();
        let engine = mk_engine(self.prep, vec![&self.base, &full]);
        found
            .iter()
            .map(|(i, line)| format!("{}: {line}", self.shown_item(&engine, *i)))
            .collect()
    }

    fn show_progress(&self, done: usize, of: usize) {
        // counts only: a name read in pass one is not final, since a later file can
        // make a value in it known (spec 14.2); names are reported as files publish
        crate::progress::report(done, of, "");
        if self.progress {
            let total = of.max(1);
            let filled = done * 24 / total;
            let bar: String = "#".repeat(filled) + &"-".repeat(24 - filled);
            let mut e = std::io::stderr().lock();
            let _ = write!(e, "\r[{bar}] {done}/{of}");
            if done == of {
                let _ = writeln!(e);
            }
        }
    }
}

/// Records of the run in the shape every report and the manifest use.
struct Totals {
    processed: u64,
    /// Derivatives, structured files written field by field and repacked archives:
    /// source path, output path, kind (`derivative` or `repack`) and counts (for a
    /// derivative only `replacements`, those in its content).
    extracted: Vec<(PyStr, PyStr, &'static str, archives::MemberTotals)>,
    withheld: Vec<(PyStr, &'static str)>,
    links: Vec<PyStr>,
    /// Archive members left out of repacks: label, path for the notice, reason.
    members_left: Vec<(PyStr, Vec<u8>, &'static str)>,
    replacements: u64,
    partial: u64,
    preexisting: u64,
    top_known: Vec<(String, i64)>,
}

impl Totals {
    fn left_out(&self) -> usize {
        self.withheld.len() + self.members_left.len() + self.links.len()
    }

    fn files_total(&self) -> usize {
        self.processed as usize + self.extracted.len() + self.withheld.len()
    }
}

fn totals(run: &Run) -> Totals {
    let mut t = Totals {
        processed: 0,
        extracted: Vec::new(),
        withheld: Vec::new(),
        links: Vec::new(),
        members_left: Vec::new(),
        replacements: 0,
        partial: 0,
        preexisting: 0,
        top_known: Vec::new(),
    };
    let mut known: HashMap<u32, i64> = HashMap::new();
    let mut count = |u: &Uses, t: &mut Totals| {
        t.replacements += u.replacements;
        t.partial += u.partial;
        t.preexisting += u.preexisting_tokens;
        for &(eid, n) in &u.known {
            *known.entry(eid).or_default() += i64::from(n);
        }
    };
    for (i, r) in run.recs.iter().enumerate() {
        if r.parent.is_none() {
            match r.status {
                Status::Text if r.extractor.is_some() || r.form != Form::Plain => {
                    let m = archives::MemberTotals {
                        replacements: r.content.replacements,
                        ..Default::default()
                    };
                    t.extracted
                        .push((r.item.rel.clone(), r.out_rel.clone(), "derivative", m));
                }
                Status::Text => t.processed += 1,
                Status::Withheld(why) => t.withheld.push((r.item.rel.clone(), why)),
                Status::Link => t.links.push(r.item.rel.clone()),
                Status::Archive => {
                    let m = run.member_totals(i, &r.out_parts.join(&b'/'));
                    t.members_left.extend(m.left.iter().cloned());
                    t.extracted
                        .push((r.item.rel.clone(), r.out_rel.clone(), "repack", m));
                }
            }
            for u in run.member_name_uses(i) {
                count(u, &mut t);
            }
        }
        for u in [&r.name_uses, &r.content] {
            count(u, &mut t);
        }
    }
    let vault = &run.vault;
    let mut top: Vec<(String, i64)> = known
        .into_iter()
        .map(|(e, n)| (vault.entries[e as usize].token.to_string(), n))
        .collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top.truncate(10);
    t.top_known = top;
    t
}

fn by_category(vault: &Vault) -> J {
    let mut m: std::collections::BTreeMap<String, (i64, i64)> = Default::default();
    for e in &vault.entries {
        let row = m.entry(vault.category(e).to_string()).or_default();
        row.0 += 1;
        row.1 += e.count;
    }
    J::Obj(
        m.into_iter()
            .map(|(k, (u, o))| {
                (
                    PyStr::new(&k),
                    Obj::new()
                        .put("unique", J::Int(u))
                        .put("occurrences", J::Int(o))
                        .build(),
                )
            })
            .collect(),
    )
}

/// Every use into the map's counts and `files` lists, in walk order; an archive's
/// members follow it, each under its own label.
fn apply_uses(run: &mut Run) {
    for i in 0..run.recs.len() {
        let r = &run.recs[i];
        if r.parent.is_some() {
            continue;
        }
        for (label, u) in [
            (r.item.rel.clone(), &r.name_uses),
            (r.content_label(), &r.content),
        ] {
            let fid = run.vault.file_id(&label);
            for &(eid, n) in &u.order {
                run.vault.add_use(eid, fid, i64::from(n));
            }
        }
        run.apply_member_uses(i);
    }
}

#[allow(clippy::too_many_arguments)]
fn report_json(
    mode: &str,
    p: &Paths,
    ts: &str,
    t: &Totals,
    vault: &Vault,
    excluded: u64,
    prep: &Prepared,
    notice: Option<&str>,
    digest: Option<&str>,
    warnings: &[String],
    verify: Option<&str>,
    disclaimer: Option<&str>,
) -> J {
    let left = t.left_out();
    let o = Obj::new()
        .put("promise", J::s(PROMISE))
        .put("mode", J::s(mode))
        .put("tool", J::s("piiscrub-rs"))
        .put("version", J::s(&report::version_line()))
        .put("timestamp", J::s(ts))
        .put("source", J::s(&p.src.to_string_lossy()))
        .put(
            "target",
            J::opt_s(p.dst.as_ref().map(|d| d.to_string_lossy()).as_deref()),
        )
        .put("files_total", J::Int(t.files_total() as i64))
        .put("files_processed", J::Int(t.processed as i64))
        .put("files_extracted", J::Int(t.extracted.len() as i64))
        .put("files_withheld", J::Int(t.withheld.len() as i64))
        .put("members_withheld", J::Int(t.members_left.len() as i64))
        .put("links_skipped", J::Int(t.links.len() as i64))
        .put("left_out", J::Int(left as i64))
        .put("files_excluded", J::Int(excluded as i64))
        .put(
            "config_file",
            J::opt_s(
                prep.cfg
                    .config_file
                    .as_ref()
                    .map(|c| c.to_string_lossy())
                    .as_deref(),
            ),
        )
        .put("withheld_notice", J::opt_s(notice))
        .put("total_replacements", J::Int(t.replacements as i64))
        .put("partial_replacements", J::Int(t.partial as i64))
        .put("unique_values", J::Int(vault.len() as i64))
        .put("entities", J::Int(vault.entity_count() as i64))
        .put("run_digest_sha256", J::opt_s(digest))
        .put("by_category", by_category(vault))
        .put(
            "withheld",
            J::Arr(
                t.withheld
                    .iter()
                    .map(|(f, r)| (f, *r))
                    .chain(t.members_left.iter().map(|(l, _, r)| (l, *r)))
                    .map(|(f, r)| {
                        Obj::new()
                            .put("file", J::Str(f.clone()))
                            .put("reason", J::s(r))
                            .build()
                    })
                    .collect(),
            ),
        )
        .put(
            "skipped_links",
            J::Arr(t.links.iter().map(|f| J::Str(f.clone())).collect()),
        )
        .put(
            "extracted",
            J::Arr(
                t.extracted
                    .iter()
                    .map(|(f, o, kind, m)| {
                        Obj::new()
                            .put("file", J::Str(f.clone()))
                            .put("output_file", J::Str(o.clone()))
                            .put("kind", J::s(kind))
                            .put("replacements", J::Int(m.replacements as i64))
                            .put("members_processed", J::Int(m.processed as i64))
                            .put("members_withheld", J::Int(m.left.len() as i64))
                            .build()
                    })
                    .collect(),
            ),
        )
        .put("preexisting_tokens", J::Int(t.preexisting as i64))
        .put(
            "top_known_values",
            J::Arr(
                t.top_known
                    .iter()
                    .map(|(k, n)| {
                        Obj::new()
                            .put("token", J::s(k))
                            .put("occurrences", J::Int(*n))
                            .build()
                    })
                    .collect(),
            ),
        )
        .put(
            "warnings",
            J::Arr(warnings.iter().map(|w| J::s(w)).collect()),
        )
        .put("verify", J::opt_s(verify))
        .put("disclaimer", J::opt_s(disclaimer))
        .put("stated_limits", report::limits_json());
    o.build()
}

/// Write `report.json`: the document, with every leak in `log` as its last key,
/// `leaks`, streamed from the log so the list is never held in memory (audit 4 B2).
fn write_report(path: &Path, rep: &J, log: &mut LeakLog) -> Result<()> {
    fsutil::write_atomic_with(path, true, false, |w| {
        let body = json::to_file_bytes(rep);
        if log.is_empty() {
            return w.write_all(&body);
        }
        // the document ends with a newline, `}` and a newline; the key goes before them
        w.write_all(&body[..body.len() - 3])?;
        w.write_all(b",\n  \"leaks\": [\n")?;
        log.write_items(w)?;
        w.write_all(b"\n  ]\n}\n")
    })
    .map_err(|e| Error::io("cannot write", path, e))
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    fsutil::write_atomic(path, data, true).map_err(|e| Error::io("cannot write", path, e))
}

fn zone_dir(dir: &Path, warnings: &mut Vec<String>) -> Result<()> {
    if let Some(w) = fsutil::private_dir(dir)
        .map_err(|e| Error::io("cannot create the sensitive folder", dir, e))?
    {
        warnings.push(w);
    }
    Ok(())
}

fn no_name_list(prep: &Prepared, vault: &Vault) -> bool {
    prep.rows.is_empty() && !vault.has_entities() && prep.cfg.denylist.iter().all(|w| w.is_empty())
}

/// `scan` and `strip`.
pub fn run(a: &RunArgs) -> Result<Outcome> {
    run_rounds(a, CONVERGE_ROUNDS, None)
}

/// Builds the LLM pass from the run's settings.
pub type MakePass<'a> = dyn Fn(&Config) -> Result<SecondPass> + 'a;

/// `strip` with the LLM pass (spec 11). `second` builds the pass from the run's
/// settings; it is called before anything is created, so a refusal (endpoint, key,
/// model) leaves no trace (spec 2.6 step 1).
pub fn run_with(a: &RunArgs, second: Option<&MakePass>) -> Result<Outcome> {
    run_rounds(a, CONVERGE_ROUNDS, second)
}

/// As `run_with`, with the number of correction rounds given (tests use fewer).
fn run_rounds(a: &RunArgs, rounds: usize, second: Option<&MakePass>) -> Result<Outcome> {
    let strip = a.target.is_some();
    let paths = check_paths(a)?;
    let prep = setup::prepare(&a.common)?;
    let second = match second {
        Some(make) if strip => Some(make(&prep.cfg)?),
        _ => None,
    };
    let filter = Filter::new(&prep.cfg.include, &prep.cfg.exclude);
    // project mode: strip takes the lock; scan reads without it (spec 6.4)
    let _lock = match (&paths.vault, strip) {
        (Some(v), true) => Some(Lock::take(v)?),
        _ => None,
    };
    let mut vault = match &paths.vault {
        Some(v) if v.join("map.json").is_file() => setup::read_map(&v.join("map.json"), false)?,
        _ => Vault::new(),
    };
    // entries whose key is not a token were left out when the map was read
    let map_warning = setup::map_warning(&vault, strip);
    setup::apply_entities(&mut vault, &prep.rows, &prep.classifier);
    let base = KnownSet::build(&vault, 0..vault.len(), &prep.known_skip());
    // the sensitive zone (and in project mode the vault's runs folder) is made or
    // checked before any input is read or anything is staged, so a zone that cannot be
    // written stops the run before the copy is built (spec 2.6 step 1, audit 3 B3); a
    // folder the run made is removed again if the run ends and leaves it empty; a
    // warning that the zone cannot be made private comes when the run writes into it
    let _made_zone = MadeDir((!paths.zone.is_dir()).then(|| paths.zone.clone()));
    zone_dir(&paths.zone, &mut Vec::new())?;
    let runs = paths
        .vault
        .as_ref()
        .filter(|_| strip)
        .map(|v| v.join("runs"));
    let _made_runs = MadeDir(runs.clone().filter(|r| !r.is_dir()));
    if let Some(r) = &runs {
        zone_dir(r, &mut Vec::new())?;
    }
    let raw_guard = StageGuard(Some(
        paths.zone.join(format!(".piiscrub-raw-{}", stage_id())),
    ));
    let mut stage_guard = StageGuard(None);
    // a line for stderr only: the reports of a run do not depend on `--jobs` (F12.2)
    let (jobs, lowered) = pool::usable(a.jobs, prep.cfg.extract_limits.max_depth);
    let mut stale_warnings: Vec<String> = lowered
        .into_iter()
        .chain(map_warning.iter().map(|w| format!("warning: {w}")))
        .collect();
    match &paths.dst {
        Some(dst) => {
            stale_warnings.extend(remove_stale_staging(dst));
            stage_guard.0 = Some(make_staging(dst)?);
        }
        None => {
            // a scan keeps its scratch copy in a private folder inside the zone, so its
            // counts come from the same passes as a strip's (spec 2.6, R21)
            let sp = paths.zone.join(format!(".piiscrub-scan-{}", stage_id()));
            fsutil::private_dir(&sp)
                .map_err(|e| Error::io("cannot create a scratch folder", &paths.zone, e))?;
            stage_guard.0 = Some(sp);
        }
    }
    let show = |parts: &[OsString]| -> String {
        let engine = mk_engine(&prep, vec![&base]);
        let raw: Vec<Vec<u8>> = parts.iter().map(|p| os_bytes(p)).collect();
        names::shown_path(&engine, &raw, false).lossy()
    };
    let (items, excluded) = walk::walk(&paths.src, &filter, &show)?;
    let ts = report::now_iso();
    let base_len = vault.len();
    let progress = !a.common.no_progress && std::io::stderr().is_terminal();
    let recs: Vec<Rec> = items.into_iter().map(Rec::new).collect();
    let items = recs.len();
    let mut run = Run {
        prep: &prep,
        vault,
        base,
        run: KnownSet::default(),
        base_len,
        run_built: base_len,
        stage: stage_guard.0.clone(),
        recs,
        progress,
        scratch: scrub::Scratch::default(),
        rounds,
        stderr: stale_warnings,
        second,
        warnings: Vec::new(),
        raw: crate::archive::check::Spill::new(
            raw_guard.0.clone().expect("scratch folder for archives"),
        ),
        current: None,
        named: Vec::new(),
        named_at: 0,
        names_checked_at: None,
        items,
        read: 0,
        jobs,
    };
    let worked = defect::naming(&mut run, work, Run::defect_item);
    if let Err(e) = worked {
        if strip && matches!(e, Error::Op(_)) {
            publish_verified(&mut run, paths.dst.as_deref().expect("target"));
        }
        return Err(e);
    }
    let mut warnings = run.extract_warnings();
    if let Some(w) = &map_warning {
        warnings.insert(0, w.clone());
    }
    let nnl = no_name_list(&prep, &run.vault);
    if nnl {
        warnings.push(report::NO_NAME_LIST.to_string());
    }
    warnings.append(&mut run.warnings);
    run.final_names(&mut warnings)?;
    run.archive_names(&mut warnings)?;
    run.dropped_warnings(&mut warnings);
    interrupt::check()?;
    let mut out = if strip {
        finish_strip(
            run,
            &paths,
            &prep,
            excluded,
            &ts,
            warnings,
            nnl,
            &stage_guard,
            a.emit_entities,
        )
    } else {
        finish_scan(
            run,
            &paths,
            &prep,
            excluded,
            &ts,
            warnings,
            nnl,
            a.emit_entities,
        )
    }?;
    out.stderr.extend(stage_guard.remove());
    Ok(out)
}

/// Pass one and convergence.
fn work(run: &mut Run) -> Result<()> {
    // the walk's items; archive members are added after them as they are read
    let n = run.items;
    let prep = run.prep;
    pool::with(
        run.jobs,
        n,
        // pass one uses the detectors alone
        |job, scratch, out| jobs::run(prep, &[], job, scratch, out),
        |pool: &mut jobs::Pool| {
            for i in 0..n {
                interrupt::check()?;
                let feed = pool.turn(i, |k| run.first_job(k));
                run.first_pass(i, feed)?;
                run.read = i + 1;
                run.show_progress(i + 1, n);
            }
            Ok(())
        },
    )?;
    run.converge()?;
    if run.second_pass()? {
        run.converge()?;
    }
    Ok(())
}

/// After an error that stops the run (spec 13): files already staged complete are
/// published only if they pass verify now; nothing else reaches the target.
fn publish_verified(run: &mut Run, dst: &Path) {
    // a file meant as records is turned into them only after convergence, so its
    // staged text is not the output and is never published here
    let records = run.prep.cfg.out_format.is_some();
    let ready: Vec<usize> = (0..run.recs.len())
        .filter(|&i| {
            let r = &run.recs[i];
            r.status == Status::Text
                && r.parent.is_none()
                && r.stage.is_some()
                && !(records && r.reshaped())
        })
        .collect();
    // every name before any file is checked: what a name adds to the map must be looked
    // for in all of them (ruling R35 a)
    let mut turns = 0;
    let (full, named) = loop {
        let full = run.full_known();
        let size = run.vault.len();
        let base = std::mem::take(&mut run.base);
        let known = [&base, &full];
        let named: Vec<_> = ready
            .iter()
            .map(|&i| run.output_name(i, &known).0)
            .collect();
        run.base = base;
        if run.vault.len() == size {
            break (full, named);
        }
        turns += 1;
        if turns == run.rounds {
            return;
        }
    };
    let size = run.vault.len();
    for (i, parts) in ready.into_iter().zip(named) {
        let prep = run.prep;
        let r = &run.recs[i];
        if r.stale_known(size) {
            continue;
        }
        let mut engine = mk_engine(prep, vec![&run.base, &full]);
        engine.dns = r.dns;
        let stage = r.stage.clone().expect("staged");
        let src = item_parts(&r.item);
        let shown = || names::shown_path(&engine, &src, true).lossy();
        let last = parts.len() - 1;
        let name = String::from_utf8_lossy(&parts[last]);
        let names_ok = parts.iter().enumerate().all(|(k, p)| {
            let parent = k.checked_sub(1).map(|j| parts[j].as_slice());
            crate::osname::fits(p)
                && !verify::is_stage_name(&String::from_utf8_lossy(p).to_lowercase())
                && names::check_part(&engine, parent, p, k == last).is_empty()
        });
        // read as the verify command will read the published file
        let clean = names_ok
            && !verify::reserved_name(&parts, false)
            && !through_link(dst, &parts)
            && matches!(verify::findings_as(&engine, &stage, &shown, &name), Ok(f) if f.is_empty());
        if clean {
            let target = path_of(dst, &parts);
            if let Some(parent) = target.parent()
                && fs::create_dir_all(parent).is_ok()
                && !target.exists()
            {
                let _ = fs::rename(&stage, &target);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_scan(
    mut run: Run,
    paths: &Paths,
    prep: &Prepared,
    excluded: u64,
    ts: &str,
    mut warnings: Vec<String>,
    nnl: bool,
    emit: bool,
) -> Result<Outcome> {
    apply_uses(&mut run);
    let t = totals(&run);
    zone_dir(&paths.zone, &mut warnings)?;
    let rep = report_json(
        "scan", paths, ts, &t, &run.vault, excluded, prep, None, None, &warnings, None, None,
    );
    write_private(
        &paths.zone.join("scan_report.json"),
        &json::to_file_bytes(&rep),
    )?;
    write_private(
        &paths.zone.join("scan_report.html"),
        report::html(&rep).as_bytes(),
    )?;
    let left = t.left_out();
    let mut s = Obj::new()
        .put("mode", J::s("scan"))
        .put("files_total", J::Int(t.files_total() as i64))
        .put("files_processed", J::Int(t.processed as i64))
        .put("files_withheld", J::Int(t.withheld.len() as i64))
        .put("members_withheld", J::Int(t.members_left.len() as i64))
        .put("links_skipped", J::Int(t.links.len() as i64))
        .put("left_out", J::Int(left as i64))
        .put("files_excluded", J::Int(excluded as i64))
        .put("would_replace", J::Int(t.replacements as i64))
        .put(
            "report",
            J::s(&paths.zone.join("scan_report.html").to_string_lossy()),
        );
    if emit {
        emit_starter(&run.vault, &paths.zone, &mut s)?;
    }
    let mut stderr = std::mem::take(&mut run.stderr);
    warn_private(&warnings, &mut s, &mut stderr);
    if nnl {
        s.push("no_name_list", J::Bool(true));
        stderr.push(format!("warning: {}", report::NO_NAME_LIST));
    }
    if left > 0 {
        stderr.push(format!(
            "warning: {left} item(s) would be left out of the copy; see the scan report"
        ));
    }
    Ok(Outcome {
        summary: s.build(),
        code: 0,
        stderr,
    })
}

/// A sensitive folder that could not be made private is warned about loudly (spec
/// 12.3, I-125): the first such warning goes into the summary as `warning`, as the
/// Python edition puts it, and every one onto stderr, once (the zone is made private
/// at more than one step of a run, each with the same warning).
fn warn_private(warnings: &[String], s: &mut Obj, stderr: &mut Vec<String>) {
    let mut private: Vec<&String> = Vec::new();
    for w in warnings.iter().filter(|w| w.starts_with("could not make")) {
        if !private.contains(&w) {
            private.push(w);
        }
    }
    if let Some(w) = private.first() {
        s.push("warning", J::s(w));
    }
    stderr.extend(private.iter().map(|w| format!("warning: {w}")));
}

/// Could `tail` be a staging folder's id? `stage_id` writes decimal digits, a hyphen
/// and decimal digits; the frozen test `c1.gate.stale_staging_removed` plants a hex id,
/// so any non-empty run of hex digits and hyphens counts, and nothing else.
fn is_stage_id(tail: &str) -> bool {
    !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Remove staging folders a stopped run left beside or inside the target (spec 7.3:
/// the name is the mark). Only a real folder whose name is exactly a staging name
/// with an id of the shape `is_stage_id` accepts is removed; one that cannot be removed is named in
/// a `warning:` line (returned), and verify still reports it.
fn remove_stale_staging(dst: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    let (Some(parent), Some(name)) = (dst.parent(), dst.file_name()) else {
        return warnings;
    };
    let beside = format!("{}.piiscrub-stage-", name.to_string_lossy());
    for (dir, prefix) in [(parent, beside.as_str()), (dst, ".piiscrub-stage-")] {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for e in rd.flatten() {
            let file_name = e.file_name();
            let Some(tail) = file_name
                .to_str()
                .and_then(|n| fsutil::strip_name_prefix(n, prefix))
            else {
                continue;
            };
            let path = e.path();
            let real_dir = fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_dir());
            if !real_dir || !is_stage_id(tail) {
                continue;
            }
            if let Err(err) = fs::remove_dir_all(&path) {
                warnings.push(format!(
                    "warning: cannot remove the leftover staging folder {}: {err}",
                    path.display()
                ));
            }
        }
    }
    warnings
}

fn make_staging(dst: &Path) -> Result<PathBuf> {
    let id = stage_id();
    let name = dst
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mk = |p: &Path| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(p)
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(p)
        }
    };
    let sibling = dst.with_file_name(format!("{name}.piiscrub-stage-{id}"));
    if mk(&sibling).is_ok() {
        if !place::on_another_drive(&sibling, dst) {
            return Ok(sibling);
        }
        // inside the target instead (spec 7.3)
        let _ = fs::remove_dir(&sibling);
    }
    let inside = dst.join(format!(".piiscrub-stage-{id}"));
    fs::create_dir_all(dst)
        .and_then(|_| mk(&inside))
        .map_err(|e| {
            Error::io(
                "cannot create the staging folder beside or inside the target",
                dst,
                e,
            )
        })?;
    Ok(inside)
}

pub(crate) fn unique_dir(base: &Path, id: &str) -> PathBuf {
    let mut p = base.join(id);
    let mut k = 2;
    while p.exists() {
        p = base.join(format!("{id}-{k}"));
        k += 1;
    }
    p
}

/// The files `finish_strip` saves once the outputs are published: is each place free?
fn own_places_of(paths: &Paths, quarantined: bool, emit: bool) -> Result<()> {
    let zone = &paths.zone;
    let mut files = vec![
        zone.join("report.json"),
        zone.join("report.html"),
        zone.join("manifest.json"),
    ];
    if emit {
        files.push(zone.join(starter::FILE));
    }
    let home = match &paths.vault {
        Some(v) => {
            files.extend(["map.json", "legend.json", "manifest_log.jsonl"].map(|n| v.join(n)));
            v
        }
        None => {
            files.push(zone.join("decode.json"));
            zone
        }
    };
    let folders = quarantined.then(|| home.join("quarantine"));
    own_places(&files, folders.as_slice())
}

#[allow(clippy::too_many_arguments)]
fn finish_strip(
    mut run: Run,
    paths: &Paths,
    prep: &Prepared,
    excluded: u64,
    ts: &str,
    mut warnings: Vec<String>,
    nnl: bool,
    stage_guard: &StageGuard,
    emit: bool,
) -> Result<Outcome> {
    let dst = paths.dst.clone().expect("strip has a target");
    let stage = stage_guard.0.clone().expect("staging");
    let id = report::run_id(ts);
    let run_dir = paths
        .vault
        .as_ref()
        .map(|v| unique_dir(&v.join("runs"), &id));
    let run_name = run_dir
        .as_ref()
        .and_then(|d| d.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| id.clone());
    // files whose output failed verify are withheld and quarantined (spec 7.3); every
    // leak goes to the log, which spools all past the first 50 into the private staging
    // folder for the report (audit 4 B2)
    let mut leaks = LeakLog::new(Some(stage.join("leaks.part")));
    let mut failed: Vec<usize> = Vec::new();
    // staged outputs of archive members left out as `verify-failed`, each with the
    // name it is quarantined under, next to where its archive is published
    let mut member_quar: Vec<(Vec<Vec<u8>>, PathBuf)> = Vec::new();
    if let Some(v) = fault::late_value("names") {
        run.vault.resolve_plain("login", "LOGIN", &v, true);
    }
    let full = run.full_known();
    // the places in what is delivered that a person should check (ruling R41 c), read with the
    // map as it stands now, to which nothing is added after this
    let mut places = ToCheck::new(&run.vault);
    let mut found = match prep.cfg.out_format {
        Some(fmt) => to_records(&mut run, fmt, &full, &places)?,
        None => HashMap::new(),
    };
    run.check_unchecked(&full)?;
    // taken out while archives are written, which needs the run itself; an error ends
    // the run, so it is only put back on the way on
    let base = std::mem::take(&mut run.base);
    {
        let engine = mk_engine(prep, vec![&base, &full]);
        look_through(&run.recs, run.jobs, &engine, &places, &mut found)?;
        for i in 0..run.recs.len() {
            if run.recs[i].parent.is_some() {
                continue;
            }
            let r = &mut run.recs[i];
            // only a complete staged output is ever published
            if r.status == Status::Text && r.stage.is_none() {
                r.findings.push(0, "unreadable");
            }
            // a file that could not be read field by field and whose plain-text
            // output still fails the check is left out with that reason: nothing of
            // it reached the copy (rulings 4 and 6)
            if r.status == Status::Text
                && (!r.findings.is_empty() || r.stale)
                && let Some(why) = r.fell_back
            {
                warnings.push(format!(
                    "{}: left out because it is not read field by field and its plain-text output still fails the check",
                    r.item.rel.lossy()
                ));
                // its values were found and counted, as for a file that fails verify
                r.status = Status::Withheld(why);
                if let Some(sp) = r.stage.take() {
                    let _ = fs::remove_file(sp);
                }
                continue;
            }
            // never published through a symlinked folder already in the target (R22)
            if r.status.output() && through_link(&dst, &r.out_parts) {
                r.status = Status::Withheld("name");
                if let Some(sp) = r.stage.take() {
                    let _ = fs::remove_file(sp);
                }
            }
            if r.status == Status::Archive {
                // the repack is written now, from its staged members, and must pass
                // verify's own archive check (spec 7.3, 9.5)
                let shown = names::shown_path(&engine, &r.out_parts, true);
                // a member whose own output fails its check is left out and listed, as
                // a file is withheld; a single compressed file whose one member is left
                // out is withheld whole
                let mut quar = Vec::new();
                let single_left =
                    run.leave_out_failed(i, &engine, &mut leaks, &mut warnings, &shown, &mut quar)?;
                let parent = &run.recs[i].out_parts[..run.recs[i].out_parts.len() - 1];
                for (name, sp) in quar {
                    let mut parts = parent.to_vec();
                    parts.push(name);
                    member_quar.push((parts, sp));
                }
                if let Some(why) = single_left {
                    run.recs[i].status = Status::Withheld(why);
                    if why == "verify-failed" {
                        failed.push(i);
                    }
                    continue;
                }
                let mut inside = places.another();
                let passed = run.assemble_and_check(i, &engine, &mut leaks, &shown, &mut inside)?;
                if run.recs[i].name_bad {
                    leaks.push(&shown, "name", 0)?;
                } else if passed {
                    places.merge(inside);
                    continue;
                }
                run.recs[i].status = Status::Withheld("verify-failed");
                failed.push(i);
                continue;
            }
            if r.status == Status::Text
                && !r.failed()
                && let Some(found) = found.remove(&i)
            {
                places.merge(found);
            }
            if r.status != Status::Text || !r.failed() {
                continue;
            }
            let shown = names::shown_path(&engine, &r.out_parts, true);
            let r = &run.recs[i];
            if r.findings.complete() {
                for (line, cat) in &r.findings.first {
                    leaks.push(&shown, cat, *line)?;
                }
            } else {
                // more than were kept: the output is read once more, its findings
                // straight into the log
                let readable = check_rec_with(&engine, r, &mut run.scratch, &mut |l, c| {
                    leaks.push(&shown, c, l)
                })?;
                if !readable {
                    leaks.push(&shown, "unreadable", 0)?;
                }
            }
            if r.stale {
                leaks.push(&shown, "known-value", 0)?;
            }
            if r.name_bad {
                leaks.push(&shown, "name", 0)?;
            }
            run.recs[i].status = Status::Withheld("verify-failed");
            failed.push(i);
        }
    }
    run.base = base;
    // the notice of what was left out (feature F8), staged and verified like any output
    // one line per item left out, in walk order: a withheld file or skipped link, or a
    // member left out of a repack that is published, written `<archive>!<member>`
    // (spec 7.2, F8); `item` marks a line written as `(item <k>)` (F8.4)
    let mut left: Vec<(Vec<u8>, &'static str, bool)> = Vec::new();
    for i in 0..run.recs.len() {
        let r = &run.recs[i];
        if r.parent.is_some() {
            continue;
        }
        let odd = |p: &[u8]| p.iter().any(|&b| b == b'\n' || b == b'\r');
        match r.status {
            Status::Text => {}
            Status::Archive => {
                for (_, path, why) in run.member_totals(i, &r.out_parts.join(&b'/')).left {
                    let item = why == "name" || archives::needs_item(&path);
                    left.push((path, why, item));
                }
            }
            Status::Withheld(_) | Status::Link => {
                let why = match r.status {
                    Status::Withheld(w) => w,
                    _ => "symlink",
                };
                let path = r.out_parts.join(&b'/');
                let item = why == "name" || odd(&path);
                left.push((path, why, item));
            }
        }
    }
    let anything_left = !left.is_empty();
    let notice_path = dst.join(NOTICE);
    let mut notice_staged = None;
    // a notice path in the target that is not a regular file (a link, a pipe, a
    // folder) is never read and never replaced: strip does not write through a link
    // (spec 7.3, R22), and verify reports it below, so the run exits 10
    let notice_meta = fs::symlink_metadata(&notice_path).ok();
    let notice_odd = notice_meta
        .as_ref()
        .is_some_and(|m| !m.file_type().is_file());
    // nor is one that cannot be read, since the lines of an earlier run would be lost
    let notice_read = (anything_left && !notice_odd).then(|| fs::read(&notice_path));
    let notice_unread = matches!(&notice_read, Some(Err(e)) if e.kind() != ErrorKind::NotFound);
    if anything_left && (notice_odd || notice_unread) {
        leaks.push(&PyStr::new(NOTICE), "unreadable", 0)?;
    }
    if let Some(read) = notice_read.filter(|_| !notice_unread) {
        // what an earlier run wrote, then this run's own fixed lines: the header when
        // the file is new, and the line naming the run
        let (earlier, mut fixed) = match read {
            Ok(old) => {
                let mut t = old;
                if !t.is_empty() && !t.ends_with(b"\n") {
                    t.push(b'\n');
                }
                (t, Vec::new())
            }
            Err(_) => (
                Vec::new(),
                // the header explains the reasons itself: its reader has no report
                crate::reconcile::NOTICE_HEADER
                    .lines()
                    .map(str::to_string)
                    .collect(),
            ),
        };
        fixed.push(format!("# run {run_name}"));
        // line numbers (from 1) of this run's fixed lines
        let fixed_from = earlier.iter().filter(|&&b| b == b'\n').count() + 1;
        // the line before this run's first entry
        let first = fixed_from + fixed.len() - 1;
        // one entry per left-out item: its tokenised path, or `(item <k>)` for an item
        // withheld for its name or a path that would not stay on one line (F8.4)
        let mut entries = left;
        let sp = stage.join("notice");
        let engine = mk_engine(run.prep, vec![&run.base, &full]);
        // a line whose path still reads as a value once its parts are joined is written
        // as `(item <k>)` and the notice built again, so the notice is never dropped
        // because of the lines this run wrote (F8.10, R17)
        loop {
            let mut text = earlier.clone();
            for l in &fixed {
                text.extend_from_slice(l.as_bytes());
                text.push(b'\n');
            }
            let mut k = 0;
            for (path, why, item) in &entries {
                if *item {
                    k += 1;
                    text.extend_from_slice(format!("(item {k})").as_bytes());
                } else {
                    text.extend_from_slice(path);
                }
                text.extend_from_slice(format!("\t{why}\n").as_bytes());
            }
            fsutil::write_atomic(&sp, &text, false)
                .map_err(|e| Error::io("cannot write the notice", &sp, e))?;
            let found = verify::findings_of(&engine, &sp, &|| NOTICE.to_string())?;
            if found.is_empty() {
                notice_staged = Some((sp, hex(Sha256::digest(&text))));
                break;
            }
            let mut changed = false;
            for (line, _) in &found.first {
                // one of this run's fixed lines reads as a value (a short known value
                // such as `12` in the run's time): it holds none, so it is written as
                // a bare `#` (R17: never dropped or failed for what this run wrote)
                if let Some(l) = line
                    .checked_sub(fixed_from)
                    .and_then(|j| fixed.get_mut(j))
                    .filter(|l| l.as_str() != "#")
                {
                    *l = "#".to_string();
                    changed = true;
                    continue;
                }
                if let Some(e) = line
                    .checked_sub(first + 1)
                    .and_then(|j| entries.get_mut(j))
                    .filter(|e| !e.2)
                {
                    e.2 = true;
                    changed = true;
                }
            }
            if !changed {
                // a finding in what an earlier run wrote: reported, the notice kept back
                let name = PyStr::new(NOTICE);
                if found.complete() {
                    for (line, cat) in &found.first {
                        leaks.push(&name, cat, *line)?;
                    }
                } else {
                    let readable = verify::check_content(
                        &engine,
                        &sp,
                        &|| NOTICE.to_string(),
                        &mut |l, c| leaks.push(&name, c, l),
                    )?;
                    if !readable {
                        leaks.push(&name, "unreadable", 0)?;
                    }
                }
                break;
            }
        }
    }
    if let Some((sp, _)) = &notice_staged {
        places.scan(&prep.dets, scrub::Source::File(sp), "", &|| {
            NOTICE.to_string()
        })?;
    }
    // verify what is already in the target and will stay there (spec 7.3)
    let outputs: HashSet<Vec<Vec<u8>>> = run
        .recs
        .iter()
        .filter(|r| r.status.output() && r.parent.is_none())
        .map(|r| r.out_parts.clone())
        .collect();
    let stage_parts: Option<Vec<u8>> = stage
        .strip_prefix(&dst)
        .ok()
        .map(|p| os_bytes(p.as_os_str()));
    // the notice path is left to the checks below unless this run stages a new
    // notice over a regular file, or already reported it as unreadable or as not a
    // regular file (only a link or the like: a real folder there is still walked)
    let notice_dir = notice_meta.as_ref().is_some_and(|m| m.file_type().is_dir());
    let skip_notice =
        notice_staged.is_some() || notice_unread || (notice_odd && !notice_dir && anything_left);
    if dst.is_dir() {
        let engine = mk_engine(run.prep, vec![&run.base, &full]);
        let skip = |p: &[Vec<u8>]| {
            outputs.contains(p)
                || stage_parts
                    .as_ref()
                    .is_some_and(|s| p.len() == 1 && &p[0] == s)
                || (skip_notice && p.len() == 1 && p[0] == NOTICE.as_bytes())
        };
        let mut spill = crate::archive::check::Spill::new(run.raw.dir().join("verify"));
        let arch = (prep.cfg.extract_limits, &mut spill);
        let stray = verify::verify_tree(&engine, &dst, &skip, &mut leaks, arch, &mut places)?;
        for s in stray {
            leaks.push(&s, "sensitive-file", 0)?;
        }
    }
    interrupt::check()?;
    // an output path as it may be printed: below the folder the operator gave, each
    // value a check finds is shown as its category (spec 2.4, R2)
    let shown_engine = mk_engine(run.prep, vec![&run.base, &full]);
    let shown_at =
        |root: &Path, parts: &[Vec<u8>]| names::shown_at(&shown_engine, root, parts, true);
    // ruling R34: nothing is moved unless every output can be placed and the run's own
    // files can be saved after them
    let quarantined = !failed.is_empty() || !member_quar.is_empty();
    own_places_of(paths, quarantined, emit)?;
    let notice_parts = [NOTICE.as_bytes().to_vec()];
    let mut placed: Vec<&[Vec<u8>]> = run
        .recs
        .iter()
        .filter(|r| r.status.output() && r.parent.is_none())
        .map(|r| r.out_parts.as_slice())
        .collect();
    if notice_staged.is_some() || (notice_dir && anything_left) {
        placed.push(&notice_parts);
    }
    if let Some(r) = place::check(&dst, &stage, &placed)? {
        let shown = names::shown_at(&shown_engine, &dst, &r.at, r.is_file);
        return Err(r.error(&shown));
    }
    if let Some(v) = fault::late_value("publish") {
        run.vault.resolve_plain("login", "LOGIN", &v, true);
    }
    run.all_checked()?;
    // publish what passed; quarantine what failed
    let total = run.recs.iter().filter(|r| r.parent.is_none()).count();
    for r in run
        .recs
        .iter()
        .filter(|r| r.status.output() && r.parent.is_none())
    {
        interrupt::check()?;
        // its final name, which passed verify with the file, so it holds no value
        crate::progress::report(
            total,
            total,
            &String::from_utf8_lossy(&r.out_parts.join(&b'/')),
        );
        let target = path_of(&dst, &r.out_parts);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                Error::io(
                    "cannot create a target folder",
                    &shown_at(&dst, &r.out_parts[..r.out_parts.len() - 1]),
                    e,
                )
            })?;
        }
        let sp = r.stage.as_ref().expect("staged");
        fs::rename(sp, &target)
            .map_err(|e| Error::io("cannot publish", &shown_at(&dst, &r.out_parts), e))?;
    }
    if let Some((sp, _)) = &notice_staged {
        fs::create_dir_all(&dst).map_err(|e| Error::io("cannot create the target", &dst, e))?;
        fs::rename(sp, &notice_path).map_err(|e| Error::io("cannot publish", &notice_path, e))?;
    }
    if paths.vault.is_none() || !failed.is_empty() || !member_quar.is_empty() {
        zone_dir(&paths.zone, &mut warnings)?;
    }
    if !failed.is_empty() || !member_quar.is_empty() {
        let qbase = match &paths.vault {
            Some(v) => v.join("quarantine"),
            None => paths.zone.join("quarantine"),
        };
        let qdir = qbase.join(&run_name);
        zone_dir(&qdir, &mut warnings)?;
        // the places taken in the quarantine folder
        let mut held = Places::default();
        for &i in &failed {
            let r = &mut run.recs[i];
            if let Some(sp) = r.stage.take() {
                let q = path_of(&qdir, &r.out_parts);
                held.add_file(&r.out_parts);
                if let Some(parent) = q.parent() {
                    // a quarantined name can still hold a value: printed masked
                    let shown = shown_at(&qdir, &r.out_parts[..r.out_parts.len() - 1]);
                    let made = fsutil::private_dir(parent)
                        .map_err(|e| Error::io("cannot create the sensitive folder", &shown, e))?;
                    if made.is_some() {
                        warnings.push(format!(
                            "could not make {} private to the current user; protect it by hand",
                            shown.display()
                        ));
                    }
                }
                fsutil::move_into_zone(&sp, &q).map_err(|e| {
                    Error::io("cannot quarantine", &shown_at(&qdir, &r.out_parts), e)
                })?;
                if let Err(e) = fsutil::private_file(&q) {
                    warnings.push(format!(
                        "could not make {} private to the current user ({e}); protect it by hand",
                        shown_at(&qdir, &r.out_parts).display()
                    ));
                }
            }
            r.out_sha.clear();
        }
        // a member left out as `verify-failed`: its name was made here, not by the
        // source, so one that cannot be used (too long, taken) is not the run's
        // failure; its findings are in the report either way
        for (parts, sp) in member_quar {
            // two members can come to one name here (`x/y` and `x!y`): the later one
            // gets `.dupN`, so neither replaces the other
            let parts = held
                .free(&parts, false, &|_| false, &all_fit)
                .unwrap_or(parts);
            let moved = if all_fit(&parts) {
                let q = path_of(&qdir, &parts);
                q.parent()
                    .map_or(Ok(None), fsutil::private_dir)
                    .and_then(|w| fsutil::move_into_zone(&sp, &q).map(|()| (w, q)))
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidFilename,
                    "its name cannot be a file name here",
                ))
            };
            match moved {
                Ok((folder_warning, q)) => {
                    held.add_file(&parts);
                    if folder_warning.is_some() {
                        warnings.push(format!(
                            "could not make {} private to the current user; protect it by hand",
                            shown_at(&qdir, &parts[..parts.len() - 1]).display()
                        ));
                    }
                    if let Err(e) = fsutil::private_file(&q) {
                        warnings.push(format!(
                            "could not make {} private to the current user ({e}); protect it by hand",
                            shown_at(&qdir, &parts).display()
                        ));
                    }
                }
                Err(e) => {
                    let _ = fs::remove_file(&sp);
                    let line = format!(
                        "could not quarantine an archive member that failed verify ({e}); its findings are in the report"
                    );
                    run.stderr.push(format!("warning: {line}"));
                    warnings.push(line);
                }
            }
        }
    }
    // the map, the reports and the manifest (spec 2.6 step 7)
    apply_uses(&mut run);
    let t = totals(&run);
    let mut records: Vec<(Vec<u32>, J)> = Vec::new();
    let mut digest = Sha256::new();
    let repacked: HashMap<&PyStr, u64> = t
        .extracted
        .iter()
        .filter(|(_, _, kind, _)| *kind == "repack")
        .map(|(f, _, _, m)| (f, m.replacements))
        .collect();
    let mut sorted: Vec<&Rec> = run
        .recs
        .iter()
        .filter(|r| r.status != Status::Link && r.parent.is_none())
        .collect();
    sorted.sort_by_cached_key(|r| r.item.rel.code_points().collect::<Vec<u32>>());
    for r in &sorted {
        let (status, out_file, out_sha) = match r.status {
            Status::Text if r.extractor.is_some() || r.form != Form::Plain => {
                ("extracted", J::Str(r.out_rel.clone()), r.out_sha.clone())
            }
            Status::Text => ("processed", J::Str(r.out_rel.clone()), r.out_sha.clone()),
            Status::Archive => ("extracted", J::Str(r.out_rel.clone()), r.out_sha.clone()),
            _ => ("withheld", J::s(""), String::new()),
        };
        let src_sha = if r.src_sha.is_empty() {
            hash_file(&r.item.path)?
        } else {
            r.src_sha.clone()
        };
        digest.update(r.item.rel.to_escaped_bytes());
        digest.update(b"\0");
        digest.update(src_sha.as_bytes());
        digest.update(b"\0");
        digest.update(out_sha.as_bytes());
        digest.update(b"\0");
        let mut o = Obj::new()
            .put("file", J::Str(r.item.rel.clone()))
            .put("output_file", out_file)
            .put("status", J::s(status));
        if let Status::Withheld(why) = r.status {
            o.push("reason", J::s(why));
        }
        o.push(
            "encoding",
            J::s(if r.status == Status::Text {
                r.enc.map(Enc::name).unwrap_or("")
            } else {
                ""
            }),
        );
        o.push(
            "replacements",
            J::Int(match r.status {
                Status::Text => r.content.replacements as i64,
                Status::Archive => repacked.get(&r.item.rel).copied().unwrap_or(0) as i64,
                _ => 0,
            }),
        );
        o.push("source_sha256", J::s(&src_sha));
        o.push("output_sha256", J::s(&out_sha));
        o.push("timestamp", J::s(ts));
        records.push((Vec::new(), o.build()));
    }
    let digest = hex(digest.finalize());
    let mut man = Obj::new()
        .put("tool", J::s("piiscrub-rs"))
        .put("version", J::s(&report::version_line()))
        .put("timestamp", J::s(ts))
        .put("source", J::s(&paths.src.to_string_lossy()))
        .put("target", J::s(&dst.to_string_lossy()))
        .put("file_count", J::Int(records.len() as i64))
        .put("run_digest_sha256", J::s(&digest))
        .put("files", J::Arr(records.into_iter().map(|x| x.1).collect()));
    if let Some((_, sha)) = &notice_staged {
        man.push(
            "notice",
            Obj::new()
                .put("file", J::s(NOTICE))
                .put("sha256", J::s(sha))
                .build(),
        );
    }
    let man = man.build();
    // a failed model call (spec 11): a warning, or exit 11 with --llm-strict
    let llm_failed = run
        .second
        .as_ref()
        .and_then(|p| p.failure().map(|why| (why.to_string(), p.strict())));
    if let Some((why, _)) = &llm_failed {
        warnings.push(format!(
            "The LLM pass stopped at a failed model call ({why}); the text after that point \
             was not reviewed by the model, and the copy holds the detectors' result."
        ));
    }
    let verify = if leaks.is_empty() { "PASS" } else { "FAIL" };
    let notice_name = notice_staged.as_ref().map(|_| NOTICE);
    let disclaimer = report::disclaimer(places.count > 0);
    let rep = report_json(
        "strip",
        paths,
        ts,
        &t,
        &run.vault,
        excluded,
        prep,
        notice_name,
        Some(&digest),
        &[&warnings[..], &places.lines()[..]].concat(),
        Some(verify),
        Some(&disclaimer),
    );
    zone_dir(&paths.zone, &mut warnings)?;
    let man_bytes = json::to_file_bytes(&man);
    let decode_loc;
    if let Some(v) = &paths.vault {
        let mp = v.join("map.json");
        fsutil::write_atomic_with(&mp, true, true, |w| run.vault.write_map(w))
            .map_err(|e| Error::io("cannot write", &mp, e))?;
        write_private(
            &v.join("legend.json"),
            &json::to_file_bytes(&run.vault.legend()),
        )?;
        let rd = run_dir.clone().expect("run folder");
        zone_dir(&rd, &mut warnings)?;
        write_report(&rd.join("report.json"), &rep, &mut leaks)?;
        write_private(&rd.join("manifest.json"), &man_bytes)?;
        let line = Obj::new()
            .put("timestamp", J::s(ts))
            .put("version", J::s(&report::version_line()))
            .put("source", J::s(&paths.src.to_string_lossy()))
            .put("target", J::s(&dst.to_string_lossy()))
            .put(
                "file_count",
                man.get("file_count").cloned().unwrap_or(J::Int(0)),
            )
            .put("run_digest_sha256", J::s(&digest))
            .build();
        let log = v.join("manifest_log.jsonl");
        let mut f = fsutil::append_private(&log).map_err(|e| Error::io("cannot write", &log, e))?;
        let mut l = json::to_compact_line(&line);
        l.push(b'\n');
        f.write_all(&l)
            .map_err(|e| Error::io("cannot write", &log, e))?;
        if let Some(w) =
            fsutil::private_dir(v).map_err(|e| Error::io("cannot protect the vault", v, e))?
        {
            warnings.push(w);
        }
        decode_loc = v.join("map.json");
    } else {
        decode_loc = paths.zone.join("decode.json");
        fsutil::write_atomic_with(&decode_loc, true, true, |w| run.vault.write_decode(w))
            .map_err(|e| Error::io("cannot write", &decode_loc, e))?;
    }
    write_report(&paths.zone.join("report.json"), &rep, &mut leaks)?;
    write_private(
        &paths.zone.join("report.html"),
        report::html(&rep).as_bytes(),
    )?;
    write_private(&paths.zone.join("manifest.json"), &man_bytes)?;
    let left_n = t.left_out();
    let mut starter = Obj::new();
    if emit {
        emit_starter(&run.vault, &paths.zone, &mut starter)?;
    }
    let mut s = Obj::new()
        .put("mode", J::s("strip"))
        .put("files_processed", J::Int(t.processed as i64))
        .put("files_copied_unprocessed", J::Int(0))
        .put("files_withheld", J::Int(t.withheld.len() as i64))
        .put("members_withheld", J::Int(t.members_left.len() as i64))
        .put("links_skipped", J::Int(t.links.len() as i64))
        .put("left_out", J::Int(left_n as i64))
        .put("files_excluded", J::Int(excluded as i64))
        .put("replacements", J::Int(t.replacements as i64))
        .put("entities", J::Int(run.vault.entity_count() as i64))
        .put("decode_map", J::s(&decode_loc.to_string_lossy()))
        .put(
            "report",
            J::s(&paths.zone.join("report.html").to_string_lossy()),
        )
        .put(
            "manifest",
            J::s(&paths.zone.join("manifest.json").to_string_lossy()),
        )
        .put("run_digest", J::s(&digest))
        .put("verify", J::s(verify));
    if let J::Obj(items) = starter.build() {
        for (k, v) in items {
            s.push(&k.lossy(), v);
        }
    }
    if !leaks.is_empty() {
        s.push(
            "leaks",
            J::Arr(leaks.first.iter().map(verify::Leak::to_json).collect()),
        );
    }
    let mut stderr = std::mem::take(&mut run.stderr);
    warn_private(&warnings, &mut s, &mut stderr);
    if nnl {
        s.push("no_name_list", J::Bool(true));
        stderr.push(format!("warning: {}", report::NO_NAME_LIST));
    }
    if left_n > 0 {
        stderr.push(format!(
            "warning: {left_n} item(s) left out of the copy; see {NOTICE} in the target and the report"
        ));
    }
    stderr.extend(
        places.notes("listed under Warnings in the report (at most 10 a file and 200 lines)"),
    );
    let strict_failed = match &llm_failed {
        Some((why, strict)) => {
            stderr.push(format!(
                "warning: the LLM pass stopped at a failed model call ({why}); the copy holds the detectors' result"
            ));
            if *strict {
                s.push("llm_strict_failed", J::s(why));
            }
            *strict
        }
        None => false,
    };
    let code = if !leaks.is_empty() {
        stderr.push(format!(
            "error: verify found {} problem(s) in the target; see the report",
            leaks.count
        ));
        10
    } else if strict_failed {
        11
    } else if left_n > 0 {
        12
    } else {
        0
    };
    Ok(Outcome {
        summary: s.build(),
        code,
        stderr,
    })
}

/// Write the starter entity table into the sensitive zone and name it in the summary
/// (spec 5.5, I-062).
fn emit_starter(vault: &Vault, zone: &Path, s: &mut Obj) -> Result<()> {
    let mut ignored = Vec::new();
    zone_dir(zone, &mut ignored)?;
    let p = zone.join(starter::FILE);
    let n = starter::write(vault, &p)?;
    s.push("entities_starter", J::s(&p.to_string_lossy()));
    s.push("entities_rows", J::Int(n as i64));
    Ok(())
}

/// Add to `found` the places to check in each staged text that passed its check (ruling R41 c),
/// those written as records aside, which `to_records` looks through. With more than one job
/// the workers read the texts and this thread takes what they find in list order.
fn look_through(
    recs: &[Rec],
    jobs: usize,
    engine: &Engine,
    places: &ToCheck,
    found: &mut HashMap<usize, ToCheck>,
) -> Result<()> {
    let own = |r: &Rec| r.status == Status::Text && r.parent.is_none() && r.records.is_none();
    let todo: Vec<(usize, &Path)> = recs
        .iter()
        .enumerate()
        .filter(|(_, r)| own(r) && !r.failed())
        .filter_map(|(i, r)| Some((i, r.stage.as_deref()?)))
        .collect();
    let look = |(i, path): (usize, &Path)| {
        let shown = || names::shown_path(engine, &recs[i].out_parts, true).lossy();
        let mut list = places.another();
        list.scan(engine.dets, Source::File(path), "", &shown)?;
        Ok(list)
    };
    pool::with(
        jobs,
        todo.len(),
        |item, _, out| drop(out.put(look(item), 0)),
        |pool| {
            for (at, &item) in todo.iter().enumerate() {
                let feed = pool.turn(at, |k| Some(todo[k]));
                let list = feed.map_or_else(|| look(item), |mut f| f.take())?;
                if list.count > 0 {
                    found.insert(item.0, list);
                }
            }
            Ok(())
        },
    )
}

/// Record output (spec 8.6): each plain text output, already scrubbed and converged,
/// becomes a record file at write time. The record file is what is verified and
/// published, so its findings are added to the item's. Returns the places to check of each
/// item (ruling R41 c), looked for while the text still is the lines it was; `places` is the
/// list they will go to.
fn to_records(
    run: &mut Run,
    fmt: records::Format,
    full: &KnownSet,
    places: &ToCheck,
) -> Result<HashMap<usize, ToCheck>> {
    let mut in_records = HashMap::new();
    let stage = run.stage.clone().expect("staging");
    let engine = mk_engine(run.prep, vec![&run.base, full]);
    for (i, r) in run.recs.iter_mut().enumerate() {
        interrupt::check()?;
        let Some(src_name) = r.records.clone() else {
            continue;
        };
        if r.status != Status::Text {
            continue;
        }
        let Some(sp) = r.stage.clone() else { continue };
        let rp = stage.join(format!("{i}.records{}", fmt.suffix()));
        let mut src = File::open(&sp).map_err(|e| Error::io("cannot read", &sp, e))?;
        let src_parts = item_parts(&r.item);
        let write_err = |e: std::io::Error| {
            Error::Op(format!(
                "cannot write the output of {}: {e}",
                names::shown_path(&engine, &src_parts, true).lossy()
            ))
        };
        let f = fsutil::create(&rp, false).map_err(write_err)?;
        let sink = HashSink {
            inner: std::io::BufWriter::with_capacity(1 << 16, f),
            h: Sha256::new(),
        };
        let mut w = records::Writer::new(sink, fmt, src_name).map_err(write_err)?;
        let enc = r.enc.expect("text item");
        // a capture derivative gives one record per packet, anything else one per line
        let packets = r.extractor == Some("pcap");
        let head = if packets { "# packet " } else { "" };
        let shown = || names::shown_path(&engine, &r.out_parts, true).lossy();
        let mut list = places.another();
        list.scan(&run.prep.dets, Source::File(&sp), head, &shown)?;
        in_records.insert(i, list);
        let converted = if packets {
            records::convert_packets(&mut src, &mut w)
        } else {
            records::convert(&mut src, enc, &mut w)
        };
        match converted {
            Ok(()) => {}
            Err(records::Fail::Limit) => {
                drop(w);
                let _ = fs::remove_file(&rp);
                let _ = fs::remove_file(&sp);
                r.stage = None;
                r.status = Status::Withheld("limit");
                continue;
            }
            Err(records::Fail::Read(e)) => return Err(Error::io("cannot read", &sp, e)),
            Err(records::Fail::Write(e)) => return Err(write_err(e)),
            Err(records::Fail::Stop(e)) => return Err(e),
        }
        let mut sink = w.into_inner();
        sink.flush().map_err(write_err)?;
        let HashSink { inner, h } = sink;
        inner.into_inner().map_err(|e| write_err(e.into_error()))?;
        drop(src);
        let _ = fs::remove_file(&sp);
        r.stage = Some(rp.clone());
        r.out_sha = hex(h.finalize());
        r.enc = Some(Enc::Utf8);
        // the record file is what is published: its findings join the item's
        let found = check_rec(&engine, r, &mut run.scratch)?;
        r.findings.extend(found);
        r.checked = Some(r.checked_now(run.vault.len()));
    }
    Ok(in_records)
}

/// The SHA-256 of a source file that was never read (withheld by its size or type),
/// or an empty string when it cannot be read. Only regular files are opened: a pipe or
/// a device would block or never end (spec 13). Stops on an interrupt.
fn hash_file(p: &Path) -> Result<String> {
    if !fs::symlink_metadata(p).is_ok_and(|m| m.is_file()) {
        return Ok(String::new());
    }
    let Ok(mut f) = File::open(p) else {
        return Ok(String::new());
    };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Ok(String::new());
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        interrupt::check()?;
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Ok(String::new()),
        }
    }
    Ok(hex(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch folder for one test: under `target/` on Linux; in the temporary folder
    /// on Windows, so the cross-built test program carries no path of the build machine.
    fn unit_tmp(name: &str) -> PathBuf {
        #[cfg(unix)]
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/unit-tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir().join("piiscrub-unit-tmp");
        base.join(name)
    }

    #[test]
    fn every_staged_file_is_checked_against_the_final_map_when_the_rounds_run_out() {
        // R20, audit 2 N1: with one round, the file corrected in it is checked again
        // against the final map before anything is published
        let d = unit_tmp("final_verify");
        let _ = fs::remove_dir_all(&d);
        let src = d.join("src");
        fs::create_dir_all(&src).unwrap();
        let (kw, val) = (format!("pass{}", "word"), format!("!Zed9{}", "Pass"));
        fs::write(
            src.join("a.log"),
            format!("open /home/acct146/x {kw}={val} ok\nlater acct146{val} seen\n"),
        )
        .unwrap();
        let args = RunArgs {
            source: src,
            target: Some(d.join("out")),
            common: Common {
                no_progress: true,
                ..Common::default()
            },
            pii_dir: Some(d.join("zone")),
            emit_entities: false,
            jobs: 1,
        };
        let out = run_rounds(&args, 1, None).unwrap();
        assert_eq!(out.code, 0, "{:?}", out.stderr);
        let a = fs::read_to_string(d.join("out/a.log")).unwrap();
        assert!(!a.contains("acct146") && !a.contains(&val), "{a}");
    }

    #[test]
    fn known_values_applied_with_a_map_that_grew_are_never_published_unchecked() {
        // audit 3 B1: `a1.log` gets its known value in the first round, while a
        // neighbour completing an address in `b.log` mints a value in the same round.
        // With one round there is no time to build `a1.log` again with the final map,
        // so it is withheld; with the usual rounds every file converges.
        let d = unit_tmp("stale_known");
        let _ = fs::remove_dir_all(&d);
        let src = d.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a0.log"), "open /home/jdoe/x\n").unwrap();
        fs::write(src.join("a1.log"), "seen jdoe here\n").unwrap();
        fs::write(
            src.join("b.log"),
            "word&2001:db8:e90c:c521::740_u9743.q57@mail77.example.org ok\n",
        )
        .unwrap();
        let args = |n: &str| RunArgs {
            source: src.clone(),
            target: Some(d.join(format!("out{n}"))),
            common: Common {
                no_progress: true,
                ..Common::default()
            },
            pii_dir: Some(d.join(format!("zone{n}"))),
            emit_entities: false,
            jobs: 1,
        };
        let out = run_rounds(&args("1"), 1, None).unwrap();
        assert_eq!(out.code, 10, "{:?}", out.stderr);
        assert!(!d.join("out1/a1.log").exists());
        assert!(d.join("out1/b.log").exists() && d.join("out1/a0.log").exists());
        let out = run_rounds(&args("8"), CONVERGE_ROUNDS, None).unwrap();
        assert_eq!(out.code, 0, "{:?}", out.stderr);
        assert_eq!(
            fs::read_to_string(d.join("out8/a1.log")).unwrap(),
            "seen <WINUSER_1> here\n"
        );
        assert_eq!(
            fs::read_to_string(d.join("out8/b.log")).unwrap(),
            "word&<IPV6_1><EMAIL_1> ok\n"
        );
    }

    #[test]
    fn a_value_a_name_teaches_when_the_turns_run_out_withholds_what_holds_it() {
        // R35 (a): with one turn there is no time to take the address the name gives up
        // back to `a.log`, so that file fails its last check; with the usual ones it is
        // replaced
        let d = unit_tmp("late_name");
        let _ = fs::remove_dir_all(&d);
        let src = d.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.log"), "firmware 10.1.2.3\n").unwrap();
        fs::write(src.join("version 10.1.2.3.log"), "ok\n").unwrap();
        fs::write(src.join("z.log"), "user=version\n").unwrap();
        let strip = |rounds: usize| {
            let args = RunArgs {
                source: src.clone(),
                target: Some(d.join(format!("out{rounds}"))),
                common: Common {
                    no_progress: true,
                    ..Common::default()
                },
                pii_dir: Some(d.join(format!("zone{rounds}"))),
                emit_entities: false,
                jobs: 1,
            };
            let out = run_rounds(&args, rounds, None).unwrap();
            let a = fs::read_to_string(d.join(format!("out{rounds}/a.log"))).ok();
            (out.code, a)
        };
        assert_eq!(strip(1), (10, None));
        let want = Some("firmware <IP_1>\n".to_string());
        assert_eq!(strip(2), (0, want.clone()));
        assert_eq!(strip(CONVERGE_ROUNDS), (0, want));
    }

    #[test]
    fn a_copy_verifies_with_its_own_map_however_few_turns_a_run_gets() {
        // a chain that needs several turns: each name gives up what uncovers a value in
        // a content, which uncovers the next name; cut short, files are withheld
        let d = unit_tmp("few_turns");
        let _ = fs::remove_dir_all(&d);
        let src = d.join("src");
        fs::create_dir_all(&src).unwrap();
        for (n, text) in [
            ("0.log", "user=version\n"),
            ("version 10.9.0.1.log", "ok\n"),
            (
                "k1.log",
                "firmware 10.9.0.1user=firmware\nrelease 10.9.0.2\n",
            ),
            ("firmware 10.9.0.2.log", "release 10.9.0.2user=release\n"),
            ("release 10.9.0.3.log", "seen 10.9.0.1\n"),
            ("a.log", "build 10.9.0.1\nbuild 10.9.0.2\nbuild 10.9.0.3\n"),
        ] {
            fs::write(src.join(n), text).unwrap();
        }
        let mut codes = Vec::new();
        for rounds in [1, 2, 3, CONVERGE_ROUNDS] {
            let (out, zone) = (d.join(format!("o{rounds}")), d.join(format!("z{rounds}")));
            let common = Common {
                no_progress: true,
                ..Common::default()
            };
            let args = RunArgs {
                source: src.clone(),
                target: Some(out.clone()),
                common: common.clone(),
                pii_dir: Some(zone.clone()),
                emit_entities: false,
                jobs: 1,
            };
            codes.push(run_rounds(&args, rounds, None).unwrap().code);
            let map = zone.join("decode.json");
            let v = crate::commands::verify(&out, &common, Some(&map)).unwrap();
            assert_eq!(v.code, 0, "{rounds} rounds");
        }
        assert_eq!(codes[0], 10);
        assert_eq!(codes[3], 0);
    }

    #[test]
    fn a_round_uses_the_values_it_began_with_for_any_number_of_workers() {
        // `b.log` mints a value during the round, when its neighbour has become a token;
        // the files after it hold that value in a form only the map can see. Whether
        // such a file is corrected in that round or fails the last check is plain to see
        // only when the rounds run out: with more of them every file comes out the same.
        let d = unit_tmp("round_values");
        let _ = fs::remove_dir_all(&d);
        let src = d.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.log"), "seen aa02aabbcc01 here\n").unwrap();
        fs::write(src.join("b.log"), "x aa:02:aa:bb:cc:01:10.9.9.9 ok\n").unwrap();
        // more than are given out ahead, and fewer than the leaks a summary lists
        for i in 0..40 {
            fs::write(src.join(format!("c{i:03}.log")), "seen aa02aabbcc01 here\n").unwrap();
        }
        let left = |rounds: usize, jobs: usize| {
            for n in ["out", "zone"] {
                let _ = fs::remove_dir_all(d.join(n));
            }
            let args = RunArgs {
                source: src.clone(),
                target: Some(d.join("out")),
                common: Common {
                    no_progress: true,
                    ..Common::default()
                },
                pii_dir: Some(d.join("zone")),
                emit_entities: false,
                jobs,
            };
            let out = run_rounds(&args, rounds, None).unwrap();
            let map = fs::read_to_string(d.join("zone/decode.json")).unwrap();
            let files: Vec<_> = fs::read_dir(d.join("out")).unwrap().collect();
            let summary = json::to_stdout_string(&out.summary);
            (out.code, out.stderr, map, files.len(), summary)
        };
        let mut codes = Vec::new();
        for rounds in [1, 2, 3, CONVERGE_ROUNDS] {
            let one = left(rounds, 1);
            codes.push(one.0);
            for jobs in [2, 4] {
                assert_eq!(left(rounds, jobs), one, "{rounds} rounds, {jobs} workers");
            }
        }
        assert_eq!(codes, [10, 0, 0, 0]);
    }

    #[test]
    fn a_failed_check_names_a_capture_as_any_other_file() {
        // audit C9-1, issue 1: the DNS rule is for a capture's text, not for its path
        let prep = setup::prepare(&Common::default()).unwrap();
        let dns = host_detector(&prep);
        assert!(dns.is_some());
        let view = OutputView {
            parts: vec![b"dns query printer9.acme type=A".to_vec()],
            name: "c.pcap.txt".into(),
        };
        let engine = mk_engine(&prep, Vec::new());
        let gone = unit_tmp("never_staged");
        let line = |dns| {
            let mut scratch = scrub::Scratch::default();
            match check_output(&engine, dns, &gone, Enc::Utf8, &view, &mut scratch) {
                Err(e) => e.to_string(),
                Ok(_) => panic!("there is nothing to read"),
            }
        };
        assert!(line(None).contains("printer9"), "{}", line(None));
        assert_eq!(line(dns), line(None));
    }

    #[test]
    fn a_folder_that_could_not_be_made_private_is_in_the_summary_and_on_stderr() {
        // spec 12.3, I-125: on Windows this is the icacls failure
        let warnings = vec![
            "a file was renamed".to_string(),
            "could not make Z private to the current user (denied); protect it by hand".to_string(),
            "could not make Q private to the current user (denied); protect it by hand".to_string(),
        ];
        let mut s = Obj::new();
        let mut stderr = Vec::new();
        warn_private(&warnings, &mut s, &mut stderr);
        let doc = String::from_utf8(json::to_compact_line(&s.build())).unwrap();
        assert!(
            doc.contains(r#""warning": "could not make Z private"#),
            "{doc}"
        );
        assert_eq!(stderr.len(), 2);
        assert!(stderr[1].starts_with("warning: could not make Q private"));
        let (mut s, mut stderr) = (Obj::new(), Vec::new());
        warn_private(&warnings[..1], &mut s, &mut stderr);
        assert!(stderr.is_empty());
        assert!(
            !String::from_utf8(json::to_compact_line(&s.build()))
                .unwrap()
                .contains("warning")
        );
    }

    #[test]
    fn the_same_private_folder_warning_is_printed_once() {
        // audit C7-1, issue 6: a standalone strip makes the zone private twice
        let z = "could not make Z private to the current user (denied); protect it by hand";
        let warnings = vec![z.to_string(), "other".to_string(), z.to_string()];
        let (mut s, mut stderr) = (Obj::new(), Vec::new());
        warn_private(&warnings, &mut s, &mut stderr);
        assert_eq!(stderr, vec![format!("warning: {z}")]);
    }

    #[cfg(unix)]
    #[test]
    fn a_working_folder_that_cannot_be_removed_is_named_in_a_warning() {
        // audit C7-1, issue 3: before, the guard dropped the error without a word
        use std::os::unix::fs::PermissionsExt;
        let d = unit_tmp("stage_left");
        let _ = fs::set_permissions(d.join("stage/held"), fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&d);
        let stage = d.join("stage");
        fs::create_dir_all(stage.join("held")).unwrap();
        fs::write(stage.join("held/copy.log"), b"x").unwrap();
        // a folder whose file cannot be unlinked stands for a file another program holds
        fs::set_permissions(stage.join("held"), fs::Permissions::from_mode(0o500)).unwrap();
        let w = StageGuard(Some(stage.clone())).remove().expect("a warning");
        assert!(
            w.starts_with("warning: cannot remove the run's working folder"),
            "{w}"
        );
        assert!(w.contains(&stage.display().to_string()), "{w}");
        assert!(stage.join("held/copy.log").exists());
        fs::set_permissions(stage.join("held"), fs::Permissions::from_mode(0o700)).unwrap();
        // once it can go, it goes without a word, and a guard with no folder says nothing
        assert_eq!(StageGuard(Some(stage.clone())).remove(), None);
        assert!(!stage.exists());
        assert_eq!(StageGuard(Some(stage)).remove(), None);
        assert_eq!(StageGuard(None).remove(), None);
    }
}
