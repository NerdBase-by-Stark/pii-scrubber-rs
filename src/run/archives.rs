//! Archives in a run (spec 9.5): each archive is read once into a private scratch
//! folder in the sensitive zone (limits, encryption and corruption are found before any
//! token is handed out), then every text member becomes a record of its own, scrubbed
//! and corrected exactly like a file on disk, named `<archive>!<member>` in the map.
//! After convergence the members get their final names and the repack is written in
//! staging from the staged members, then checked by verify's own archive check before it
//! may be published.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{Checked, Rec, Run, Status, binary_ending, hex, mk_engine, owner_of};
use crate::archive::check::{Checker, Spill, hold};
use crate::archive::read::{self, Budget, Kind, Member, Res, Src, Stop, Times, Visitor};
use crate::archive::write::{self as awrite, Writer};
use crate::archive::{Format, Links, format_of, name_parts, unsafe_link, unsafe_name};
use crate::engine::{Engine, KnownSet, Uses};
use crate::error::{Error, Result};
use crate::extract::Allowance;
use crate::interrupt;
use crate::names;
use crate::outtree::Places;
use crate::pystr::PyStr;
use crate::to_check::ToCheck;
use crate::verify::{Findings, LeakLog};
use crate::walk::{self, Item};

/// One archive, as read and then as it will be written.
pub(super) struct Tree {
    format: Format,
    entries: Vec<Entry>,
    /// Bytes outside the members were found; a repack never carries them (spec 9.5).
    dropped: bool,
}

pub(super) struct Entry {
    /// The member name as stored.
    name: Vec<u8>,
    /// For a single compressed file replaced by the derivative of the file inside it
    /// (spec 9.5): that file's name, which the derivative is named after.
    inner: Option<Vec<u8>>,
    /// `<archive>!<member>`: how the map, the report and the manifest name it.
    label: Vec<u8>,
    times: Times,
    what: What,
    /// The tokenised name and link target (final names).
    out_name: Vec<u8>,
    out_target: Vec<u8>,
    name_uses: Uses,
}

impl Entry {
    /// The name of the file its content is.
    fn content_name(&self) -> &[u8] {
        self.inner.as_ref().unwrap_or(&self.name)
    }
}

pub(super) enum What {
    /// Read into the zone's scratch folder; becomes `Content` in pass one.
    Raw(PathBuf, u64),
    /// The record of a member that goes through the text rules.
    Content(usize),
    Nested(Box<Tree>),
    Dir,
    Link {
        target: Vec<u8>,
        hard: bool,
    },
    /// Left out of the repack, with the reason (spec 7.2).
    Left(&'static str),
}

/// What happens to a member, by its name (spec 9.5: the rules of 8.2).
pub(super) enum Decision {
    /// Text, or a field-aware CSV, JSON or JSONL file (spec 9.2).
    Text,
    /// A file with an extractor (a capture, an Office file, a database): its derivative
    /// is stored as `<name>.txt` or `<name>.csv` (spec 9.4), and takes the place of the
    /// single compressed file it is in, if it is in one (spec 9.5).
    Extract,
    Archive(Format),
    Left(&'static str),
}

/// `<parent>!<name>`, as text the way `PyStr` holds it (a name that is not UTF-8
/// keeps each such byte as Python does).
fn label_of(parent: &[u8], name: &[u8]) -> Vec<u8> {
    let mut l = parent.to_vec();
    l.push(b'!');
    // bytes from the archive, not an OS name: read the same way on every platform
    l.extend_from_slice(PyStr::from_os_bytes_as(name, false).as_wtf8());
    l
}

/// Does the path of a left-out member need writing as `(item <k>)` in the notice
/// (F8.4)? A member name can hold any byte: a control byte (a NUL, a line break, a
/// tab, an escape sequence) or bytes that are not UTF-8 would make the notice
/// something other than plain text on one line.
pub(super) fn needs_item(path: &[u8]) -> bool {
    path.iter().any(|&b| b < 0x20 || b == 0x7f) || std::str::from_utf8(path).is_err()
}

/// An output path and a member name joined, as raw bytes.
fn path_of_member(out: &[u8], name: &[u8]) -> Vec<u8> {
    let mut l = out.to_vec();
    l.push(b'!');
    l.extend_from_slice(name);
    l
}

/// Reads one archive into a `Tree`, writing each member that may be text into the
/// scratch folder.
/// The rules of 8.2 for members: the decision by name, and `max_bytes`, past which a
/// member is left out as `oversize`, as a file would be.
#[derive(Clone, Copy)]
struct Rules<'d> {
    decide: &'d dyn Fn(&[u8]) -> Decision,
    max_bytes: u64,
}

struct Planner<'p> {
    rules: Rules<'p>,
    budget: &'p Budget,
    raw: &'p mut Spill,
    depth: u64,
    label: Vec<u8>,
    single: bool,
    entries: Vec<Entry>,
    dropped: bool,
    links: Links,
}

impl Planner<'_> {
    fn entry(&mut self, m: &Member, what: What) {
        let label = if self.single {
            label_of(&self.label, b"inner")
        } else {
            label_of(&self.label, &m.name)
        };
        self.entries.push(Entry {
            name: m.name.clone(),
            inner: None,
            label,
            times: m.times,
            what,
            out_name: Vec::new(),
            out_target: Vec::new(),
            name_uses: Uses::default(),
        });
    }
}

/// Remove the scratch files a tree's members were read into.
fn remove_raw(entries: &[Entry]) {
    for e in entries {
        match &e.what {
            What::Raw(p, _) => {
                let _ = fs::remove_file(p);
            }
            What::Nested(t) => remove_raw(&t.entries),
            _ => {}
        }
    }
}

fn spill_file(raw: &mut Spill, data: &mut dyn Read) -> Res<(PathBuf, u64)> {
    let (p, mut f) = raw.file().map_err(|e| {
        Stop::Run(Error::Op(format!(
            "cannot write a scratch copy of an archive member: {e}"
        )))
    })?;
    let mut n = 0u64;
    let mut buf = vec![0u8; 1 << 16];
    let r = loop {
        let k = match data.read(&mut buf) {
            Ok(k) => k,
            Err(e) => break Err(read::stop_of(e)),
        };
        if k == 0 {
            break Ok(());
        }
        if let Err(e) = std::io::Write::write_all(&mut f, &buf[..k]) {
            break Err(Stop::Run(Error::Op(format!(
                "cannot write a scratch copy of an archive member: {e}"
            ))));
        }
        n += k as u64;
    };
    if let Err(e) = r {
        let _ = fs::remove_file(&p);
        return Err(e);
    }
    Ok((p, n))
}

impl Visitor for Planner<'_> {
    fn member(&mut self, m: &Member, data: &mut dyn Read) -> Res<()> {
        if !self.single && (unsafe_name(&m.name) || self.links.under(&m.name)) {
            self.entry(m, What::Left("unsafe-member"));
            return Ok(());
        }
        let what = match &m.kind {
            Kind::Dir => What::Dir,
            Kind::Symlink(t) if unsafe_link(t, &m.name, false) => What::Left("unsafe-member"),
            Kind::Hardlink(t) if unsafe_link(t, &m.name, true) => What::Left("unsafe-member"),
            Kind::Symlink(t) => What::Link {
                target: t.clone(),
                hard: false,
            },
            Kind::Hardlink(t) => What::Link {
                target: t.clone(),
                hard: true,
            },
            Kind::Special => What::Left("unsafe-member"),
            Kind::Other => What::Left("extract-failed"),
            Kind::File => match (self.rules.decide)(&m.name) {
                Decision::Left(r) => What::Left(r),
                Decision::Text | Decision::Extract => {
                    let (p, n) = spill_file(self.raw, data)?;
                    if n > self.rules.max_bytes {
                        let _ = fs::remove_file(&p);
                        What::Left("oversize")
                    } else {
                        What::Raw(p, n)
                    }
                }
                Decision::Archive(fmt) => {
                    if self.depth >= self.budget.limits.max_depth {
                        return Err(Stop::Limit(format!(
                            "archives nested more than {} deep (max_depth)",
                            self.budget.limits.max_depth
                        )));
                    }
                    let h = hold(data, self.raw)?;
                    if held_len(&h) > self.rules.max_bytes {
                        h.drop_file();
                        self.entry(m, What::Left("oversize"));
                        return Ok(());
                    }
                    let label = if self.single {
                        label_of(&self.label, b"inner")
                    } else {
                        label_of(&self.label, &m.name)
                    };
                    let r = plan(
                        h.src(),
                        fmt,
                        &m.name,
                        label,
                        self.depth + 1,
                        self.rules,
                        self.budget,
                        self.raw,
                    );
                    h.drop_file();
                    match r {
                        Ok(mut t) => match (single_left(&t), extracted(&mut t, self.rules)) {
                            (Some(why), _) => What::Left(why),
                            (None, Some((name, what))) => {
                                self.dropped |= t.dropped;
                                self.entry(m, what);
                                if let Some(e) = self.entries.last_mut() {
                                    e.inner = Some(name);
                                }
                                return Ok(());
                            }
                            (None, None) => What::Nested(Box::new(t)),
                        },
                        Err(Stop::Corrupt(_)) => What::Left("extract-failed"),
                        Err(e) => return Err(e),
                    }
                }
            },
        };
        if let What::Link { .. } = what {
            // only a link that is kept leads a later member under its name astray: with
            // a left-out link, that name is an ordinary folder in the repack
            self.links.add(&m.name);
        }
        self.entry(m, what);
        Ok(())
    }

    fn outside(&mut self, data: &mut dyn Read) -> Res<()> {
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = data.read(&mut buf).map_err(read::stop_of)?;
            if n == 0 {
                return Ok(());
            }
            self.dropped |= buf[..n].iter().any(|&b| b != 0);
        }
    }
}

fn held_len(h: &crate::archive::check::Held) -> u64 {
    match h {
        crate::archive::check::Held::Mem(b) => b.len() as u64,
        crate::archive::check::Held::File(p) => fs::metadata(p).map_or(u64::MAX, |m| m.len()),
    }
}

/// A single compressed file whose one member is left out is itself left out, for that
/// reason.
fn single_left(t: &Tree) -> Option<&'static str> {
    match (t.format, t.entries.first().map(|e| &e.what)) {
        (Format::Single(_), Some(What::Left(r))) => Some(r),
        _ => None,
    }
}

/// The one file of a single compressed file, when it has an extractor: its derivative,
/// uncompressed, is then written in the compressed file's place (spec 9.5).
fn extracted(t: &mut Tree, rules: Rules) -> Option<(Vec<u8>, What)> {
    let e = t.entries.first_mut()?;
    let extracts = matches!(t.format, Format::Single(_))
        && matches!(e.what, What::Raw(..))
        && matches!((rules.decide)(e.content_name()), Decision::Extract);
    extracts.then(|| {
        (
            e.content_name().to_vec(),
            std::mem::replace(&mut e.what, What::Dir),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn plan(
    src: Src,
    format: Format,
    name: &[u8],
    label: Vec<u8>,
    depth: u64,
    rules: Rules,
    budget: &Budget,
    raw: &mut Spill,
) -> Res<Tree> {
    let mut p = Planner {
        rules,
        budget,
        raw,
        depth,
        label,
        single: matches!(format, Format::Single(_)),
        entries: Vec::new(),
        dropped: false,
        links: Links::default(),
    };
    let r = read::visit(src, format, name, budget, &mut p);
    if let Err(e) = r {
        remove_raw(&p.entries);
        return Err(e);
    }
    Ok(Tree {
        format,
        entries: p.entries,
        dropped: p.dropped,
    })
}

/// Where `leave_out_failed` reports what it leaves out.
struct Out<'o, 'e> {
    engine: &'o Engine<'e>,
    leaks: &'o mut LeakLog,
    warnings: &'o mut Vec<String>,
    quar: &'o mut Vec<(Vec<u8>, PathBuf)>,
}

/// Counts and lists of one repacked archive, for the reports and the notice.
#[derive(Default)]
pub(super) struct MemberTotals {
    pub processed: u64,
    /// (label, path as written into the notice, reason)
    pub left: Vec<(PyStr, Vec<u8>, &'static str)>,
    pub replacements: u64,
}

impl Run<'_> {
    /// What happens to an archive member, by its name: the decision of 8.2 for a file
    /// with that name (spec 9.5).
    fn member_decision(&self, name: &[u8]) -> Decision {
        let cfg = &self.prep.cfg;
        let n = String::from_utf8_lossy(name);
        // named as the tool's own folder, in any letter case since the archive may be
        // unpacked anywhere: left out by its name, as a file is (ruling R35 f)
        if name_parts(name)
            .last()
            .is_some_and(|p| p.eq_ignore_ascii_case(walk::OWN_FOLDER.as_bytes()))
        {
            return Decision::Left("name");
        }
        let disabled = |x: &str| !cfg.extract_enabled || cfg.extract_disable.iter().any(|d| d == x);
        match owner_of(&n) {
            Some("archive") if !disabled("archive") => match format_of(name) {
                Some(f) => Decision::Archive(f),
                None => Decision::Left("no-extractor"),
            },
            // field-aware or not, it is text; its form is chosen in `member_first`
            Some("structured") => Decision::Text,
            Some(x @ ("pcap" | "office" | "sqlite")) if !disabled(x) => Decision::Extract,
            Some(_) => Decision::Left("no-extractor"),
            None if binary_ending(&n) => Decision::Left("no-extractor"),
            None => Decision::Text,
        }
    }

    /// Pass one for an archive (item `i`, its name already numbered): read it, then
    /// number and scrub its members in archive order. Returns the reason when the whole
    /// file is withheld.
    pub(super) fn first_pass_archive(
        &mut self,
        i: usize,
        format: Format,
    ) -> Result<Option<&'static str>> {
        let path = self.recs[i].item.path.clone();
        let name = self.recs[i]
            .item
            .parts
            .last()
            .map(|p| walk::os_bytes(p))
            .unwrap_or_default();
        let label = self.recs[i].item.rel.as_wtf8().to_vec();
        // one allowance for the archive and everything in it (spec 9.1)
        let allowance = Allowance::new(self.prep.cfg.extract_limits);
        // the scratch folder is lent to the reader, which must not see the run
        let mut raw = std::mem::replace(&mut self.raw, Spill::new(PathBuf::new()));
        let planned = {
            let decide = |n: &[u8]| self.member_decision(n);
            let rules = Rules {
                decide: &decide,
                max_bytes: self.prep.cfg.max_bytes,
            };
            plan(
                Src::File(&path),
                format,
                &name,
                label,
                1,
                rules,
                &allowance.budget,
                &mut raw,
            )
            .map(|mut t| {
                let one = extracted(&mut t, rules);
                (t, one)
            })
        };
        self.raw = raw;
        let (mut tree, one) = match planned {
            Ok(t) => t,
            Err(Stop::Run(e)) => return Err(e),
            Err(Stop::Source(e)) => return Err(self.read_err(i, e)),
            Err(Stop::Encrypted) => return Ok(Some("encrypted")),
            Err(Stop::Limit(_)) => return Ok(Some("limit")),
            Err(Stop::Corrupt(_)) => return Ok(Some("extract-failed")),
        };
        if let Some((name, What::Raw(path, _))) = one {
            let r = &mut self.recs[i];
            r.status = Status::Text;
            r.content_at = Some(path);
            r.extractor = owner_of(&String::from_utf8_lossy(&name));
            r.inner = Some(crate::osname::from_bytes(&name));
            self.extract_first(i, &allowance)?;
            return Ok(None);
        }
        if let Some(why) = single_left(&tree) {
            remove_raw(&tree.entries);
            return Ok(Some(why));
        }
        self.pass_tree(i, &mut tree, &allowance)?;
        if let Format::Single(_) = tree.format
            && let Some(What::Content(j)) = tree.entries.first().map(|e| &e.what)
            && let Status::Withheld(why) = self.recs[*j].status
        {
            // the one member is not text: the file is withheld for its reason
            return Ok(Some(why));
        }
        self.recs[i].arch = Some(Box::new(tree));
        Ok(None)
    }

    /// Number each member's name (and link target) before its content, then scrub
    /// each text member as a record of its own (spec 5.3).
    fn pass_tree(&mut self, top: usize, tree: &mut Tree, allowance: &Allowance) -> Result<()> {
        let single = matches!(tree.format, Format::Single(_));
        // the side files SQLite left beside a database in the archive (spec 9.7)
        let side_files: HashSet<Vec<u8>> = tree
            .entries
            .iter()
            .map(|e| &e.name)
            .filter(|n| n.ends_with(b"-wal") || n.ends_with(b"-journal"))
            .cloned()
            .collect();
        for e in &mut tree.entries {
            interrupt::check()?;
            if !single {
                let is_file = !matches!(e.what, What::Dir);
                self.number_name(&e.name, is_file);
            }
            if let What::Link { target, .. } = &e.what {
                let t = target.clone();
                self.number_name(&t, true);
            }
            e.what = match std::mem::replace(&mut e.what, What::Dir) {
                What::Raw(path, size) => {
                    let name = e.content_name();
                    let j = self.push_member(top, path, size, name, &e.label);
                    self.member_first(j, name, allowance)?;
                    self.side_file_notes(j, &|end| {
                        side_files.contains(&[name, end.as_bytes()].concat())
                    });
                    self.rebuild_run_known();
                    What::Content(j)
                }
                What::Nested(mut t) => {
                    self.pass_tree(top, &mut t, allowance)?;
                    What::Nested(t)
                }
                other => other,
            };
        }
        Ok(())
    }

    /// Pass one of a member that goes through the text rules: field by field for a
    /// CSV, JSON or JSONL name (spec 9.2), through its extractor for a capture, an Office
    /// file or a database (spec 9.3, 9.6, 9.7), else as plain text; exactly as
    /// `first_pass` decides for a file.
    fn member_first(&mut self, j: usize, name: &[u8], allowance: &Allowance) -> Result<()> {
        let last = name_parts(name).pop().unwrap_or_default();
        let n = String::from_utf8_lossy(&last).into_owned();
        let cfg = &self.prep.cfg;
        let disabled = |x: &str| !cfg.extract_enabled || cfg.extract_disable.iter().any(|d| d == x);
        match owner_of(&n) {
            Some("structured") if !disabled("structured") => {
                if let Some(k) = crate::structured::kind_of(&n) {
                    self.recs[j].form = super::Form::Fields(k);
                }
            }
            Some(x @ ("pcap" | "office" | "sqlite")) if !disabled(x) => {
                self.recs[j].extractor = Some(x);
            }
            _ => {}
        }
        if self.recs[j].extractor.is_some() {
            self.extract_first(j, allowance)
        } else {
            self.scrub_first(j, None)
        }
    }

    /// Tokenise a member name with the values known so far, so its values are numbered
    /// in archive order; the uses are counted with the final names.
    fn number_name(&mut self, name: &[u8], is_file: bool) {
        let known = std::mem::take(&mut self.base);
        let run = std::mem::take(&mut self.run);
        {
            let engine = mk_engine(self.prep, vec![&known, &run]);
            let mut uses = Uses::default();
            tokenise_member(
                &engine,
                &mut self.vault,
                &name_parts(name),
                is_file,
                &mut uses,
            );
        }
        self.base = known;
        self.run = run;
    }

    fn push_member(
        &mut self,
        top: usize,
        path: PathBuf,
        size: u64,
        name: &[u8],
        label: &[u8],
    ) -> usize {
        let parts: Vec<OsString> = name_parts(name)
            .iter()
            .map(|p| crate::osname::from_bytes(p))
            .collect();
        self.recs.push(Rec {
            parent: Some(top),
            ..Rec::new(Item {
                path,
                parts,
                rel: PyStr::from_wtf8(label),
                kind: walk::Kind::File(size),
            })
        });
        self.recs.len() - 1
    }

    /// Give every member name and link target of every archive the tokens of the values
    /// known now, minting any value only a name holds. Part of convergence: see
    /// `Run::converge`.
    pub(super) fn learn_member_names(&mut self, base: &KnownSet, full: &KnownSet) -> Result<()> {
        for i in 0..self.recs.len() {
            if self.recs[i].parent.is_some() || self.recs[i].status != Status::Archive {
                continue;
            }
            interrupt::check()?;
            let mut tree = self.recs[i].arch.take().expect("archive tree");
            self.learn_tree(&mut tree, base, full);
            self.recs[i].arch = Some(tree);
        }
        Ok(())
    }

    fn learn_tree(&mut self, tree: &mut Tree, base: &KnownSet, full: &KnownSet) {
        let single = matches!(tree.format, Format::Single(_));
        let engine = mk_engine(self.prep, vec![base, full]);
        for e in &mut tree.entries {
            let mut uses = Uses::default();
            if !single {
                let is_file = !matches!(e.what, What::Dir);
                // one left out is listed under its own name
                let named = if self.kept(&e.what) {
                    e.content_name()
                } else {
                    &e.name
                };
                let parts = name_parts(named);
                e.out_name = tokenise_member(&engine, &mut self.vault, &parts, is_file, &mut uses)
                    .join(&b'/');
                // a derivative adds its ending to the name (spec 9.4, 9.5)
                if let What::Content(j) = e.what
                    && self.recs[j].status == Status::Text
                {
                    e.out_name
                        .extend_from_slice(self.recs[j].ending().as_bytes());
                }
            }
            if let What::Link { target, .. } = &e.what {
                let parts = name_parts(target);
                e.out_target =
                    tokenise_member(&engine, &mut self.vault, &parts, true, &mut uses).join(&b'/');
            }
            uses.finish();
            e.name_uses = uses;
            if let What::Nested(t) = &mut e.what {
                self.learn_tree(t, base, full);
            }
        }
    }

    /// Places the member names of `learn_member_names` (spec 8.5, 9.5), for every
    /// archive; a name that clashes inside its archive, ignoring case, gets `.dupN` and
    /// a warning. Adds nothing to the map.
    pub(super) fn archive_names(&mut self, warnings: &mut Vec<String>) -> Result<()> {
        let full = self.full_known();
        let base = std::mem::take(&mut self.base);
        let mut r = Ok(());
        for i in 0..self.recs.len() {
            if self.recs[i].parent.is_some() || self.recs[i].status != Status::Archive {
                continue;
            }
            if let Err(e) = interrupt::check() {
                r = Err(e);
                break;
            }
            let mut tree = self.recs[i].arch.take().expect("archive tree");
            let shown = self.recs[i].out_rel.lossy();
            self.name_tree(&mut tree, &base, &full, &shown, warnings);
            self.recs[i].arch = Some(tree);
        }
        self.base = base;
        r
    }

    fn name_tree(
        &mut self,
        tree: &mut Tree,
        base: &KnownSet,
        full: &KnownSet,
        shown: &str,
        warnings: &mut Vec<String>,
    ) {
        let single = matches!(tree.format, Format::Single(_));
        let zip = matches!(tree.format, Format::Zip);
        // compared as Windows compares names on every platform, since the archive may be
        // unpacked anywhere and must come out the same everywhere (spec 15)
        let mut given = Places::in_archive();
        // folders given by an entry of their own
        let mut dirs: HashSet<Vec<u8>> = HashSet::new();
        // the kept links by their written names: a member written under one, however
        // the file system spells it, is left out, as `Planner::member` does for the
        // names as stored (tokenising can make two names meet)
        let mut links = Links::default();
        for e in &mut tree.entries {
            if let What::Nested(t) = &mut e.what {
                self.name_tree(t, base, full, shown, warnings);
            }
            if single || !self.kept(&e.what) {
                continue;
            }
            if links.under(&e.out_name) {
                self.leave_out(e, "unsafe-member");
                continue;
            }
            // a nested archive whose tokenised name no longer says what it is would be
            // read as something else
            if let What::Nested(t) = &e.what
                && format_of(&e.out_name) != Some(t.format)
            {
                self.leave_out(e, "name");
                continue;
            }
            // a zip name is measured as the zip writer will store it
            let is_dir = matches!(e.what, What::Dir);
            let zip64 = zip && self.zip64_sizes(&e.what);
            let fits = |n: &[u8]| {
                if zip {
                    awrite::zip_name_fits(n, is_dir, zip64)
                } else {
                    n.len() <= awrite::NAME_MAX
                }
            };
            if !fits(&e.out_name) {
                self.leave_out(e, "name");
                continue;
            }
            let mut parts = name_parts(&e.out_name);
            let also = |p: &[Vec<u8>]| is_dir && dirs.contains(&given.key(p));
            // a later candidate is never shorter, so once one does not fit, none does and
            // the member is left out
            let fit = |p: &[Vec<u8>]| fits(&p.join(&b'/'));
            if let Some(moved) = given.free(&parts, is_dir, &also, &fit) {
                if !fit(&moved) {
                    self.leave_out(e, "name");
                    continue;
                }
                let first = std::mem::replace(&mut e.out_name, moved.join(&b'/'));
                parts = moved;
                let engine = mk_engine(self.prep, vec![base, full]);
                let show = |n: &[u8]| names::shown_path(&engine, &name_parts(n), true).lossy();
                let line = format!(
                    "{shown}!{}: written as {} because another member has the same name",
                    show(&first),
                    show(&e.out_name)
                );
                self.stderr.push(format!("warning: {line}"));
                warnings.push(line);
            }
            if is_dir {
                dirs.insert(given.key(&parts));
                given.add_folder(&parts);
            } else {
                given.add_file(&parts);
            }
            if matches!(e.what, What::Link { .. }) {
                links.add(&e.out_name);
            }
        }
    }

    /// May this entry's zip record carry its sizes in a ZIP64 field? A nested
    /// archive's repack size is known only once it is written, so it may.
    fn zip64_sizes(&self, w: &What) -> bool {
        match w {
            What::Content(j) => self.recs[*j]
                .stage
                .as_ref()
                .is_none_or(|p| fs::metadata(p).map_or(true, |m| awrite::zip64_sizes(m.len()))),
            What::Nested(_) => true,
            _ => false,
        }
    }

    /// Is this entry written into the repack?
    fn kept(&self, w: &What) -> bool {
        match w {
            What::Content(j) => self.recs[*j].status == Status::Text,
            What::Nested(t) => self.tree_kept(t),
            What::Dir | What::Link { .. } => true,
            What::Raw(..) | What::Left(_) => false,
        }
    }

    /// A nested single compressed file whose member was withheld is left out.
    fn tree_kept(&self, t: &Tree) -> bool {
        match (t.format, t.entries.first().map(|e| &e.what)) {
            (Format::Single(_), Some(w)) => self.kept(w),
            _ => true,
        }
    }

    /// The reason an entry that is not written is left out.
    fn left_reason(&self, w: &What) -> Option<&'static str> {
        match w {
            What::Left(r) => Some(r),
            What::Content(j) => match self.recs[*j].status {
                Status::Withheld(r) => Some(r),
                _ => None,
            },
            What::Nested(t) if !self.tree_kept(t) => {
                t.entries.first().and_then(|e| self.left_reason(&e.what))
            }
            _ => None,
        }
    }

    fn leave_out(&mut self, e: &mut Entry, why: &'static str) {
        if let What::Content(j) = e.what {
            self.recs[j].status = Status::Withheld(why);
            if let Some(sp) = self.recs[j].stage.take() {
                let _ = fs::remove_file(sp);
            }
        } else {
            e.what = What::Left(why);
        }
    }

    /// Counts for the reports and the notice of archive `i` (its members, at every
    /// depth). `out` is the archive's output path as written.
    pub(super) fn member_totals(&self, i: usize, out: &[u8]) -> MemberTotals {
        let mut t = MemberTotals::default();
        if let Some(tree) = &self.recs[i].arch {
            self.totals_of(tree, out, &mut t);
        }
        t
    }

    fn totals_of(&self, tree: &Tree, out: &[u8], t: &mut MemberTotals) {
        let single = matches!(tree.format, Format::Single(_));
        for e in &tree.entries {
            let path = if single {
                out.to_vec()
            } else {
                path_of_member(out, &e.out_name)
            };
            if let Some(why) = self.left_reason(&e.what) {
                t.left.push((PyStr::from_wtf8(&e.label), path, why));
                continue;
            }
            match &e.what {
                What::Content(j) => {
                    t.processed += 1;
                    t.replacements += self.recs[*j].content.replacements;
                }
                What::Nested(n) => self.totals_of(n, &path, t),
                _ => {}
            }
        }
    }

    /// Every use of archive `i`'s member names and contents, in archive order, each
    /// under its member's label (the map's `files` lists).
    pub(super) fn apply_member_uses(&mut self, i: usize) {
        let Some(tree) = self.recs[i].arch.take() else {
            return;
        };
        self.apply_tree_uses(&tree);
        self.recs[i].arch = Some(tree);
    }

    fn apply_tree_uses(&mut self, tree: &Tree) {
        for e in &tree.entries {
            let fid = self.vault.file_id(&PyStr::from_wtf8(&e.label));
            for &(eid, n) in &e.name_uses.order {
                self.vault.add_use(eid, fid, i64::from(n));
            }
            match &e.what {
                What::Content(j) => {
                    let r = &self.recs[*j];
                    let order = r.content.order.clone();
                    let fid = self.vault.file_id(&r.content_label());
                    for (eid, n) in order {
                        self.vault.add_use(eid, fid, i64::from(n));
                    }
                }
                What::Nested(t) => self.apply_tree_uses(t),
                _ => {}
            }
        }
    }

    /// The name uses of archive `i`'s members (for the report's counts).
    pub(super) fn member_name_uses(&self, i: usize) -> Vec<&Uses> {
        let mut out = Vec::new();
        if let Some(t) = &self.recs[i].arch {
            name_uses_of(t, &mut out);
        }
        out
    }

    /// Do archive `i`'s bytes outside members get dropped (a warning, spec 9.5)?
    pub(super) fn dropped_outside(&self, i: usize) -> bool {
        fn any(t: &Tree) -> bool {
            t.dropped
                || t.entries
                    .iter()
                    .any(|e| matches!(&e.what, What::Nested(n) if any(n)))
        }
        self.recs[i].arch.as_deref().is_some_and(any)
    }

    /// Leave out of archive `i`'s repack, at any depth, every text member whose own
    /// output failed its last check (`Rec::findings`, read as `verify::check_as` reads a
    /// file of the member's name), as a file that fails is withheld (spec 7.3, 9.5:
    /// "a member that would be withheld is left out and listed"). A member that was
    /// not read field by field (`fell_back`) is left out with that reason and a
    /// warning, as a file is (rulings 4 and 6); any other is left out as
    /// `verify-failed`, its findings go to `leaks` under its shown path, its staged
    /// output is handed to `quar` for the quarantine (with a file name: the archive's
    /// output name and the member's path inside it, joined by `!`), and the run exits
    /// 10. Returns the reason when archive `i` is a single compressed file whose one
    /// member was left out: the file is then withheld whole for that reason.
    pub(super) fn leave_out_failed(
        &mut self,
        i: usize,
        engine: &Engine,
        leaks: &mut LeakLog,
        warnings: &mut Vec<String>,
        shown: &PyStr,
        quar: &mut Vec<(Vec<u8>, PathBuf)>,
    ) -> Result<Option<&'static str>> {
        let Some(mut tree) = self.recs[i].arch.take() else {
            return Ok(None);
        };
        let qname = self.recs[i].out_parts.last().cloned().unwrap_or_default();
        let mut out = Out {
            engine,
            leaks,
            warnings,
            quar,
        };
        let r = self.leave_out_failed_in(&mut tree, &mut out, shown, &qname);
        let single = match (tree.format, tree.entries.first()) {
            (Format::Single(_), Some(e)) => self.left_reason(&e.what),
            _ => None,
        };
        self.recs[i].arch = Some(tree);
        r.map(|()| single)
    }

    fn leave_out_failed_in(
        &mut self,
        tree: &mut Tree,
        out: &mut Out,
        shown: &PyStr,
        qname: &[u8],
    ) -> Result<()> {
        let single = matches!(tree.format, Format::Single(_));
        for e in &mut tree.entries {
            // how verify names the member: a single compressed file's one member is
            // shown as the file itself (its inner name is not tokenised)
            let (here, qhere) = if single {
                (shown.clone(), path_of_member(qname, b"inner"))
            } else {
                let parts = name_parts(&e.out_name);
                let name = names::shown_path(out.engine, &parts, true);
                let flat: Vec<u8> = parts.join(&b'!');
                (
                    PyStr::from(format!("{}!{}", shown.lossy(), name.lossy())),
                    path_of_member(qname, &flat),
                )
            };
            match &mut e.what {
                What::Content(j) => {
                    let j = *j;
                    let r = &self.recs[j];
                    if r.status != Status::Text || r.findings.is_empty() {
                        continue;
                    }
                    if let Some(why) = r.fell_back {
                        out.warnings.push(format!(
                            "{}: left out because it is not read field by field and its plain-text output still fails the check",
                            r.item.rel.lossy()
                        ));
                        self.leave_out(e, why);
                        continue;
                    }
                    if r.findings.complete() {
                        for (line, cat) in &r.findings.first {
                            out.leaks.push(&here, cat, *line)?;
                        }
                    } else {
                        // more than were kept: the output is read once more, its
                        // findings straight into the log
                        let leaks = &mut *out.leaks;
                        let readable = super::check_rec_with(
                            out.engine,
                            r,
                            &mut self.scratch,
                            &mut |l, c| leaks.push(&here, c, l),
                        )?;
                        if !readable {
                            out.leaks.push(&here, "unreadable", 0)?;
                        }
                    }
                    // its staged output goes to the quarantine, as a failed file's does
                    self.recs[j].status = Status::Withheld("verify-failed");
                    if let Some(sp) = self.recs[j].stage.take() {
                        out.quar.push((qhere, sp));
                    }
                }
                What::Nested(t) => {
                    self.leave_out_failed_in(t, out, &here, &qhere)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Write archive `i`'s repack into staging and check it with verify's archive
    /// check against the final map; every finding goes to `leaks` under the member's
    /// shown path, and every place to check by hand to `places`. Returns whether the repack
    /// passed.
    pub(super) fn assemble_and_check(
        &mut self,
        i: usize,
        engine: &Engine,
        leaks: &mut LeakLog,
        shown: &PyStr,
        places: &mut ToCheck,
    ) -> Result<bool> {
        let stage = self.stage.clone().expect("staging folder");
        let out = stage.join(i.to_string());
        let tree = self.recs[i].arch.take().expect("archive tree");
        let written = self.write_tree(&tree, &out);
        let mut ok = true;
        // a member whose known values came from a smaller map cannot be checked
        // through (see `converge_strip`): the repack holding it fails
        self.stale_members(&tree, shown, leaks, &mut ok)?;
        self.recs[i].arch = Some(tree);
        if let Err(e) = written {
            let _ = fs::remove_file(&out);
            return Err(Error::Op(format!(
                "cannot write the output of {}: {e}",
                shown.lossy()
            )));
        }
        let sha = sha_of(&out).map_err(|e| Error::io("cannot read a staged output", &out, e))?;
        self.recs[i].out_sha = sha;
        self.recs[i].stage = Some(out.clone());
        // read by the name it is published under, as verify reads it (ruling R35 c)
        let name = self.recs[i].out_parts.last().cloned().unwrap_or_default();
        let mut spill = Spill::new(self.raw.dir().join(format!("check-{i}")));
        let mut found = Findings::default();
        let mut checker = Checker {
            engine,
            limits: self.prep.cfg.extract_limits,
            spill: &mut spill,
            scratch: &mut self.scratch,
            places,
        };
        checker.check(Src::File(&out), &name, shown, &mut |f, l, c| {
            found.push(l, c);
            leaks.push(f, c, l)
        })?;
        self.recs[i].checked = Some(Checked {
            size: self.vault.len(),
            view: super::view_of(&String::from_utf8_lossy(&name)),
        });
        Ok(ok && found.is_empty())
    }

    fn stale_members(
        &self,
        tree: &Tree,
        shown: &PyStr,
        leaks: &mut LeakLog,
        ok: &mut bool,
    ) -> Result<()> {
        for e in &tree.entries {
            match &e.what {
                What::Content(j) if self.recs[*j].status == Status::Text && self.recs[*j].stale => {
                    *ok = false;
                    let s = PyStr::from(format!("{}!(member)", shown.lossy()));
                    leaks.push(&s, "known-value", 0)?;
                }
                What::Nested(t) => self.stale_members(t, shown, leaks, ok)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn write_tree(&self, tree: &Tree, out: &Path) -> std::io::Result<()> {
        let mut w = Writer::create(out, tree.format)?;
        for (k, e) in tree.entries.iter().enumerate() {
            match &e.what {
                What::Content(j) if self.recs[*j].status == Status::Text => {
                    let sp = self.recs[*j].stage.as_ref().expect("staged member");
                    let mut f = File::open(sp)?;
                    let size = f.metadata()?.len();
                    w.file(&e.out_name, &e.times, size, &mut f)?;
                }
                What::Nested(t) if self.tree_kept(t) => {
                    let tmp = PathBuf::from(format!("{}.n{k}", out.display()));
                    let r = self.write_tree(t, &tmp).and_then(|_| {
                        let mut f = File::open(&tmp)?;
                        let size = f.metadata()?.len();
                        w.file(&e.out_name, &e.times, size, &mut f)
                    });
                    let _ = fs::remove_file(&tmp);
                    r?;
                }
                What::Dir => w.dir(&e.out_name, &e.times)?,
                What::Link { hard, .. } => w.link(&e.out_name, &e.out_target, *hard, &e.times)?,
                _ => {}
            }
        }
        w.finish()
    }
}

fn sha_of(p: &Path) -> std::io::Result<String> {
    let mut f = File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(hex(h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

fn name_uses_of<'t>(t: &'t Tree, out: &mut Vec<&'t Uses>) {
    for e in &t.entries {
        out.push(&e.name_uses);
        if let What::Nested(n) = &e.what {
            name_uses_of(n, out);
        }
    }
}

/// Tokenise the parts of a member name, each with its parent folder's name (spec 8.5);
/// `is_file` says whether the last part names a file.
fn tokenise_member(
    engine: &Engine,
    vault: &mut crate::vault::Vault,
    parts: &[Vec<u8>],
    is_file: bool,
    uses: &mut Uses,
) -> Vec<Vec<u8>> {
    let last = parts.len().saturating_sub(1);
    parts
        .iter()
        .enumerate()
        .map(|(k, p)| {
            let parent = k.checked_sub(1).map(|j| parts[j].as_slice());
            names::tokenise_part(engine, vault, p, is_file && k == last, parent, uses)
        })
        .collect()
}

impl Run<'_> {
    /// The report warns, for each archive, that bytes outside its members were not
    /// carried over (spec 9.5); stderr says so with the path shown masked.
    pub(super) fn dropped_warnings(&mut self, warnings: &mut Vec<String>) {
        for i in 0..self.recs.len() {
            let r = &self.recs[i];
            if r.parent.is_some() || r.status != Status::Archive || !self.dropped_outside(i) {
                continue;
            }
            let what = "holds bytes outside its members, which were not carried into the copy";
            warnings.push(format!("{}: {what}", r.item.rel.lossy()));
            self.stderr
                .push(format!("warning: {}: {what}", self.shown_src(i)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::label_of;

    #[test]
    fn a_member_name_is_read_the_same_way_on_every_platform() {
        // ED A0 80 is how a Windows file name's lone surrogate D800 is held. In an
        // archive the three bytes are only bytes: each becomes its own escape
        // (DCED, DCA0, DC80), on Windows too
        assert_eq!(
            label_of(b"a.tar", b"x\xED\xA0\x80.log"),
            b"a.tar!x\xED\xB3\xAD\xED\xB2\xA0\xED\xB2\x80.log"
        );
    }
}
