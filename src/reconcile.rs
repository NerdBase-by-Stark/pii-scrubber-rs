//! `reconcile IN OUT (--map MAP | --project DIR)` (spec 10.2, chunk C2): a new copy of
//! an already delivered tree with every superseded token replaced by the token in use
//! now, in content and in names. `IN` is never changed and its `_pii` never copied.
//! Archives of the types of 9.5 are rewritten member by member (I-093). Files and
//! archive members it cannot read as text are left out and listed, and the run exits
//! 12 (D-Q3.6). An existing notice of what was left out is carried over with its name
//! tokens rewritten, and a section is added for what this run left out (F8.9).

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::engine::{Engine, KnownSet};
use crate::error::{Error, Result};
use crate::fsutil;
use crate::json::{self, J, Obj};
use crate::names;
use crate::outtree::{self, Content, Names, WriteFail};
use crate::pystr::PyStr;
use crate::report;
use crate::rewrite::{self, Lookup};
use crate::run::{Lock, NOTICE, Outcome};
use crate::setup::{self, Common};
use crate::vault::Vault;
use crate::walk::{self, Filter, os_bytes};

/// The three header lines of the notice file (feature F8.2; the same text `strip`
/// writes).
/// `NOTICE_HEADER` for a notice this run starts, with any line that reads as a value the
/// map holds written as a bare `#`, as `strip` writes it (R17): a password that is a
/// word of the header, such as `valid`, would otherwise make a later `verify` of this
/// copy fail on the notice's own text. `at` is where the notice will be written; the
/// header is checked there as the file `verify` will read.
fn fixed_header(engine: &Engine, at: &Path) -> Result<Vec<u8>> {
    let mut lines: Vec<&str> = NOTICE_HEADER.lines().collect();
    loop {
        let mut text = lines.join("\n").into_bytes();
        text.push(b'\n');
        fsutil::write_atomic(at, &text, false).map_err(|e| Error::io("cannot write", at, e))?;
        let found = crate::verify::findings_of(engine, at, &|| NOTICE.to_string())?;
        let mut changed = false;
        for (line, _) in &found.first {
            if let Some(l) = line
                .checked_sub(1)
                .and_then(|j| lines.get_mut(j))
                .filter(|l| **l != "#")
            {
                *l = "#";
                changed = true;
            }
        }
        if !changed {
            return Ok(text);
        }
    }
}

pub const NOTICE_HEADER: &str = "\
# PII Scrubber: items left out of this copy
# Each line is a path, a tab, and the reason. A value the tool recognised in a path is written as a token.
# What the reasons mean (the reader of this copy does not have the report):
#   no-extractor    a binary file, or a kind of file the tool cannot read
#   undecodable     not valid text
#   oversize        over the size limit that was set
#   extract-failed  damaged, or written in a form the tool cannot read
#   limit           too large, nested too deep, or too many files inside
#   name            its name could not be made safe
#   verify-failed   its output failed the final check
#   symlink         a link; links are never followed
#   encrypted       protected with a password
#   unsafe-member   a file in an archive that points outside it, or a device or pipe
# A file inside an archive is written as archive!file.
# The person who made this copy has a report with more detail.
";

pub struct Args {
    pub input: PathBuf,
    pub output: PathBuf,
    pub map: Option<PathBuf>,
    pub project: Option<PathBuf>,
}

/// Superseded token (inner text) to the token in use now, and the longest of the first.
struct Canon(HashMap<String, PyStr>, usize);

impl FromIterator<(String, PyStr)> for Canon {
    fn from_iter<I: IntoIterator<Item = (String, PyStr)>>(it: I) -> Self {
        let m: HashMap<_, _> = it.into_iter().collect();
        let longest = m.keys().map(String::len).max().unwrap_or(0);
        Canon(m, longest)
    }
}

impl Lookup for Canon {
    fn get(&self, inner: &str) -> Option<&PyStr> {
        self.0.get(inner)
    }

    fn longest(&self) -> usize {
        self.1
    }
}

/// What `canonical` makes of a map's supersession chains.
#[derive(Debug, Default, PartialEq)]
struct Chains {
    /// Superseded token to the token in use now.
    pairs: Vec<(String, String)>,
    /// Tokens whose chain runs into a loop; they are left as they are.
    loops: Vec<String>,
    /// Entries whose key is not one token: ignored.
    bad_keys: usize,
    /// Tokens whose `superseded_by` is not one token: their chain ends there.
    bad_targets: Vec<String>,
}

/// Follow every `superseded_by` chain to its end. Only an entry whose key is exactly
/// one token takes part, and a `superseded_by` that is not one token is not followed:
/// a map read from disk is not trusted, and the text put in place of a token ends up
/// in file names and content (spec 1.2, 10.2). A pointer to a token the map does not
/// hold ends the chain at the last token it does hold; a chain that runs into a loop
/// has no end, so its token is left as it is (and reported). Each entry's end is
/// worked out once, so the time is linear in the size of the map.
fn canonical(v: &Vault) -> Chains {
    #[derive(Clone, Copy)]
    enum End {
        Unknown,
        /// On the path being followed now.
        Open,
        /// The entry the chain ends at, or `None` for a loop.
        Known(Option<usize>),
    }
    let n = v.entries.len();
    let valid: Vec<bool> = v
        .entries
        .iter()
        .map(|e| rewrite::token_inner(&e.token).is_some())
        .collect();
    // keys that are not a token were left out when the map was read (`Vault::ignored`)
    let mut c = Chains {
        bad_keys: valid.iter().filter(|&&ok| !ok).count() + v.ignored,
        ..Chains::default()
    };
    // the next entry of each chain, if any
    let next: Vec<Option<usize>> = (0..n)
        .map(|k| {
            let t = v.entries[k].superseded_by.as_deref()?;
            if !valid[k] {
                return None;
            }
            if rewrite::token_inner(t).is_none() {
                c.bad_targets.push(v.entries[k].token.to_string());
                return None;
            }
            v.token_id(t).map(|id| id as usize).filter(|&id| valid[id])
        })
        .collect();
    let mut end = vec![End::Unknown; n];
    let mut path = Vec::new();
    for start in 0..n {
        let mut cur = start;
        let found = loop {
            match end[cur] {
                End::Known(e) => break e,
                End::Open => break None,
                End::Unknown => {}
            }
            end[cur] = End::Open;
            path.push(cur);
            match next[cur] {
                None => break Some(cur),
                Some(nx) => cur = nx,
            }
        };
        for k in path.drain(..) {
            end[k] = End::Known(found);
        }
    }
    for (k, e) in v.entries.iter().enumerate() {
        if next[k].is_none() {
            continue;
        }
        match end[k] {
            End::Known(Some(t)) if t != k => {
                c.pairs
                    .push((e.token.to_string(), v.entries[t].token.to_string()));
            }
            End::Known(None) => c.loops.push(e.token.to_string()),
            _ => {}
        }
    }
    c
}

/// Second guard behind the token check in `canonical`: a rewritten name part is used
/// only if it is still one usable name: no separator or NUL that the source name did
/// not have, not `.` or `..`, and not too long for the file system.
fn usable_rewrite(src: &[u8], new: &[u8], fits: fn(&[u8]) -> bool) -> bool {
    let seps = |p: &[u8]| p.iter().filter(|&&b| matches!(b, b'/' | b'\\' | 0)).count();
    !new.is_empty() && new != b"." && new != b".." && fits(new) && seps(new) == seps(src)
}

struct Rec {
    rel: PyStr,
    out_rel: PyStr,
    /// `rel` and `out_rel` as the files inside `OUT` may show them (`names::shown_path`).
    shown: PyStr,
    shown_out: PyStr,
    status: Status,
    replaced: usize,
    src_sha: String,
    out_sha: String,
    enc: &'static str,
}

#[derive(Clone, Copy, PartialEq)]
enum Status {
    Done,
    Left(&'static str),
}

/// A text written twice: as it is, for the private copies in the vault, and as the
/// files inside `OUT` may show it (spec 7.4: tokens, names and hashes only).
struct Both {
    real: String,
    shown: String,
}

fn name_rewrite(part: &[u8], canon: &Canon) -> Vec<u8> {
    let mut out = Vec::with_capacity(part.len());
    let mut pos = 0;
    let mut at = 0;
    while let Some((s, e, open, inner)) = rewrite::next_token(part, at, true) {
        at = s + 1;
        if let Some(bare) = canon
            .get(inner)
            .and_then(PyStr::as_str)
            .and_then(rewrite::token_inner)
        {
            out.extend_from_slice(&part[pos..s]);
            let (o, c) = if open == b'{' { ("{", "}") } else { ("<", ">") };
            out.extend_from_slice(format!("{o}{bare}{c}").as_bytes());
            pos = e;
            at = e;
        }
    }
    out.extend_from_slice(&part[pos..]);
    out
}

pub fn reconcile(a: &Args) -> Result<Outcome> {
    let (inp, out) = outtree::check_in_out(&a.input, &a.output)?;
    // --map wins over --project: with --map the vault is not used at all
    let vault_dir = match (&a.map, &a.project) {
        (None, Some(p)) => {
            let v = fsutil::resolve(p).map_err(|e| Error::io("cannot resolve the vault", p, e))?;
            if fsutil::is_within(&v, &inp) || fsutil::is_within(&v, &out) {
                return Err(Error::Op(format!(
                    "the vault must not be inside the input or the output ({})",
                    v.display()
                )));
            }
            Some(v)
        }
        _ => None,
    };
    let map_path = match (&a.map, &vault_dir) {
        (Some(m), _) => m.clone(),
        (None, Some(v)) => v.join("map.json"),
        (None, None) => return Err(Error::Usage("reconcile needs --map or --project".into())),
    };
    if !map_path.is_file() {
        return Err(Error::Op(format!("map not found ({})", map_path.display())));
    }
    let _lock = match &vault_dir {
        Some(v) => Some(Lock::take(v)?),
        None => None,
    };
    let vault = setup::read_map(&map_path, true)?;
    let chains = canonical(&vault);
    let pairs = chains.pairs;
    let canon: Canon = pairs
        .iter()
        .filter_map(|(old, new)| Some((rewrite::token_inner(old)?.to_string(), PyStr::new(new))))
        .collect();
    // each warning names only tokens the map check accepted, or a count
    let mut warns: Vec<String> = chains
        .loops
        .iter()
        .map(|t| format!("{t}: its supersession chain runs into a loop; left as it is"))
        .collect();
    if chains.bad_keys > 0 {
        warns.push(format!(
            "the map holds {} entr{} whose key is not a token; ignored",
            chains.bad_keys,
            if chains.bad_keys == 1 { "y" } else { "ies" }
        ));
    }
    warns.extend(
        chains
            .bad_targets
            .iter()
            .map(|t| format!("{t}: its superseded_by is not a token; left as it is")),
    );
    let mut stderr: Vec<String> = Vec::new();
    if chains.bad_keys > 0 || !chains.bad_targets.is_empty() {
        stderr.push(format!(
            "warning: the map is damaged ({} entr{} ignored or not followed); see the report",
            chains.bad_keys + chains.bad_targets.len(),
            if chains.bad_keys + chains.bad_targets.len() == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }
    let mut warnings: Vec<Both> = warns
        .into_iter()
        .map(|w| Both {
            real: w.clone(),
            shown: w,
        })
        .collect();
    // names written inside OUT hold no original value (spec 7.4, F8.5): a name part
    // that a detector or the map finds a value in is shown with its category instead
    let prep = setup::prepare(&Common::default())?;
    // an entity's entry is never skipped as well-known (spec 5.7, C1 fix pass 5 A1)
    let known = KnownSet::build(
        &vault,
        0..vault.len(),
        &|cat: &str, orig: &str, entity: bool| !entity && crate::canon::is_wellknown(cat, orig),
    );
    let engine = Engine {
        dets: &prep.dets,
        known: vec![&known],
        structured: false,
        dns: None,
    };
    let shown = |parts: &[Vec<u8>]| names::shown_path(&engine, parts, true);
    let show_os = |parts: &[std::ffi::OsString]| -> String {
        let raw: Vec<Vec<u8>> = parts.iter().map(|p| os_bytes(p)).collect();
        names::shown_path(&engine, &raw, false).lossy()
    };
    // the paths in error lines, below the folder each belongs to
    let show_in = |p: &Path, is_file| names::shown_below(&engine, &inp, p, is_file);
    let show_path = |p: &Path, is_file| {
        if fsutil::is_within(p, &out) {
            names::shown_below(&engine, &out, p, is_file)
        } else {
            show_in(p, is_file)
        }
    };
    let (items, _) = walk::walk(&inp, &Filter::new(&[], &[]), &show_os)?;
    let ts = report::now_iso();
    // the vault's record of this run is written last: its places are checked first (R34)
    if let Some(v) = &vault_dir {
        crate::run::own_places(&[v.join("manifest_log.jsonl")], &[v.join("runs")])?;
    }
    std::fs::create_dir_all(&out).map_err(|e| Error::io("cannot create the output", &out, e))?;

    // archive members are held here while an archive is rewritten; they hold tokens
    // only, as the input does
    let mut scratch = outtree::Scratch::new_in(&std::env::temp_dir());
    let mut names = Names::default();
    names.reserve(&[NOTICE.as_bytes().to_vec()]);
    let mut recs: Vec<Rec> = Vec::new();
    let mut links: Vec<(PyStr, PyStr)> = Vec::new();
    let mut left_lines: Vec<(Vec<Vec<u8>>, &'static str)> = Vec::new();
    let mut old_notice = None;
    for (done, item) in items.iter().enumerate() {
        crate::interrupt::check()?;
        crate::progress::report(done, items.len(), "");
        let parts: Vec<Vec<u8>> = item.parts.iter().map(|p| os_bytes(p)).collect();
        if parts.len() == 1
            && parts[0] == NOTICE.as_bytes()
            && matches!(item.kind, walk::Kind::File(_))
        {
            old_notice = Some(item);
            continue;
        }
        let rewritten: Vec<Vec<u8>> = parts
            .iter()
            .map(|p| {
                let q = name_rewrite(p, &canon);
                if usable_rewrite(p, &q, crate::osname::fits) {
                    q
                } else {
                    p.clone()
                }
            })
            .collect();
        let content = outtree::classify(item, &show_in)?;
        if let Content::Left(why) = content {
            left_lines.push((rewritten, why));
            if why == "symlink" {
                links.push((item.rel.clone(), shown(&parts)));
            } else {
                recs.push(left(item, shown(&parts), why));
            }
            continue;
        }
        let (enc, arch) = match content {
            Content::Text(enc) => (enc, None),
            Content::Archive(fmt) => (crate::encoding::Enc::Utf8, Some(fmt)),
            Content::Left(_) => continue,
        };
        // no free name that the file system takes: left out (spec 8.5, D-Q3.6)
        let Some((placed, moved)) = names.place(&parts, &rewritten) else {
            left_lines.push((rewritten, "name"));
            recs.push(left(item, shown(&parts), "name"));
            continue;
        };
        let out_rel = PyStr::from_os_bytes(&placed.join(&b'/'));
        let (shown_rel, shown_out) = (shown(&parts), shown(&placed));
        if moved {
            let w = |a: &PyStr, b: &PyStr| {
                format!(
                    "{}: written as {} because another output has the same name",
                    a.lossy(),
                    b.lossy()
                )
            };
            warnings.push(Both {
                real: w(&item.rel, &out_rel),
                shown: w(&shown_rel, &shown_out),
            });
        }
        let dst = outtree::path_of(&out, &placed);
        // content keeps `{TOKEN}`s too: a record file's `src` is its name in that form
        let written = match arch {
            None => {
                outtree::write_rewritten(&item.path, enc, &dst, false, &canon, true, &show_path)
            }
            // an archive: its member names and text members are rewritten the same way,
            // and members it cannot rewrite are left out and listed `archive!member`
            Some(_) => {
                let name = |p: &[u8]| {
                    let q = name_rewrite(p, &canon);
                    if usable_rewrite(p, &q, crate::osname::fits_member) {
                        q
                    } else {
                        p.to_vec()
                    }
                };
                let mut f = outtree::MemberRewrite {
                    name: &name,
                    look: &canon,
                    braces: true,
                    replaced: 0,
                    show: &show_path,
                };
                let file_name = parts.last().cloned().unwrap_or_default();
                outtree::write_archive(
                    &item.path,
                    &file_name,
                    &dst,
                    false,
                    prep.cfg.extract_limits,
                    &mut scratch,
                    &mut f,
                )
                .map(|a| {
                    for (member, new) in a.moved {
                        let w = |archive: &PyStr, a: String, b: String| {
                            format!(
                                "{}!{a}: written as {b} because another member has the same name",
                                archive.lossy()
                            )
                        };
                        let text = |n: &[u8]| String::from_utf8_lossy(n).into_owned();
                        let mask = |n: &[u8]| shown(&crate::archive::name_parts(n)).lossy();
                        warnings.push(Both {
                            real: w(&item.rel, text(&member), text(&new)),
                            shown: w(&shown_rel, mask(&member), mask(&new)),
                        });
                    }
                    for (member, why) in a.left_out {
                        let mut line = placed.clone();
                        if let Some(last) = line.last_mut() {
                            last.push(b'!');
                            last.extend_from_slice(&member);
                        }
                        left_lines.push((line, why));
                    }
                    a.written
                })
            }
        };
        let enc = if arch.is_some() { "" } else { enc.name() };
        match written {
            Ok(w) => recs.push(Rec {
                rel: item.rel.clone(),
                out_rel,
                shown: shown_rel,
                shown_out,
                status: Status::Done,
                replaced: w.replaced,
                src_sha: w.src_sha,
                out_sha: w.out_sha,
                enc,
            }),
            Err(WriteFail::Left(why)) => {
                left_lines.push((placed, why));
                recs.push(left(item, shown_rel, why));
            }
            Err(WriteFail::Stop(e)) => return Err(e),
        }
    }
    crate::progress::report(items.len(), items.len(), "");
    if let Some(w) = scratch.0.take_warning() {
        stderr.push(format!("warning: {w}"));
    }
    let left_n = left_lines.len();
    // the notice: the delivered one carried over with its tokens rewritten, then a
    // section for what this run left out
    let mut notice: Option<Vec<u8>> = None;
    if let Some(item) = old_notice {
        let data =
            std::fs::read(&item.path).map_err(|e| Error::io("cannot read", &item.path, e))?;
        let text = String::from_utf8_lossy(&data);
        let mut buf = Vec::new();
        rewrite::rewrite_str(&text, &canon, true, &mut buf, crate::encoding::Enc::Utf8)
            .map_err(|_| Error::Op(format!("cannot rewrite {}", item.path.display())))?;
        notice = Some(buf);
    }
    if left_n > 0 {
        let mut t = match notice {
            Some(t) => t,
            None => fixed_header(&engine, &out.join(NOTICE))?,
        };
        if !t.is_empty() && !t.ends_with(b"\n") {
            t.push(b'\n');
        }
        t.extend_from_slice(format!("# run {}\n", report::run_id(&ts)).as_bytes());
        // the notice holds no original value (F8.5): a left-out name that a detector or
        // the map finds a value in is written as `(item k)`, as F8.4 does for `name`
        let mut k = 0;
        for (parts, why) in &left_lines {
            let last = parts.len().saturating_sub(1);
            if parts.iter().enumerate().all(|(k, p)| {
                let parent = k.checked_sub(1).map(|j| parts[j].as_slice());
                names::check_part(&engine, parent, p, k == last).is_empty()
            }) {
                t.extend_from_slice(&parts.join(&b'/'));
            } else {
                k += 1;
                t.extend_from_slice(format!("(item {k})").as_bytes());
            }
            t.extend_from_slice(format!("\t{why}\n").as_bytes());
        }
        notice = Some(t);
    }
    let notice_sha = match &notice {
        Some(t) => {
            let p = out.join(NOTICE);
            fsutil::write_atomic(&p, t, false).map_err(|e| Error::io("cannot write", &p, e))?;
            Some(outtree::hex(Sha256::digest(t)))
        }
        None => None,
    };
    finish(
        &inp,
        &out,
        vault_dir.as_deref(),
        &ts,
        recs,
        links,
        &pairs,
        warnings,
        notice_sha,
        left_n,
        stderr,
    )
}

fn left(item: &walk::Item, shown: PyStr, why: &'static str) -> Rec {
    Rec {
        rel: item.rel.clone(),
        out_rel: PyStr::default(),
        shown,
        shown_out: PyStr::default(),
        status: Status::Left(why),
        replaced: 0,
        src_sha: String::new(),
        out_sha: String::new(),
        enc: "",
    }
}

/// The manifest and the report: with `public`, as written inside `OUT` (no absolute
/// path, names as shown); otherwise as kept in the vault's run folder.
struct Docs {
    man: J,
    rep: J,
}

#[allow(clippy::too_many_arguments)]
fn docs(
    public: bool,
    inp: &Path,
    out: &Path,
    ts: &str,
    recs: &[Rec],
    links: &[(PyStr, PyStr)],
    supersessions: &J,
    aliases: i64,
    warnings: &[Both],
    notice_sha: Option<&String>,
    left_n: usize,
) -> (Docs, String, i64) {
    let name = |real: &PyStr, shown: &PyStr| J::Str(if public { shown } else { real }.clone());
    // the files inside OUT do not say where it was made: that path holds the
    // operator's account and folder names (spec 7.4); stdout and the vault keep it
    let place = |p: &Path| {
        J::s(&if public {
            String::new()
        } else {
            p.to_string_lossy().into_owned()
        })
    };
    let mut digest = Sha256::new();
    let mut files = Vec::new();
    let mut processed = 0i64;
    let mut withheld = Vec::new();
    let mut total = 0i64;
    for r in recs {
        digest.update(r.rel.to_escaped_bytes());
        digest.update(b"\0");
        digest.update(r.src_sha.as_bytes());
        digest.update(b"\0");
        digest.update(r.out_sha.as_bytes());
        digest.update(b"\0");
        let mut o = Obj::new()
            .put("file", name(&r.rel, &r.shown))
            .put("output_file", name(&r.out_rel, &r.shown_out));
        match r.status {
            Status::Done => {
                processed += 1;
                total += r.replaced as i64;
                o.push("status", J::s("reconciled"));
            }
            Status::Left(why) => {
                withheld.push(
                    Obj::new()
                        .put("file", name(&r.rel, &r.shown))
                        .put("reason", J::s(why))
                        .build(),
                );
                o.push("status", J::s("withheld"));
                o.push("reason", J::s(why));
            }
        }
        o.push("encoding", J::s(r.enc));
        o.push("replacements", J::Int(r.replaced as i64));
        o.push("source_sha256", J::s(&r.src_sha));
        o.push("output_sha256", J::s(&r.out_sha));
        o.push("timestamp", J::s(ts));
        files.push(o.build());
    }
    let digest = outtree::hex(digest.finalize());
    let file_count = files.len() as i64;
    let mut man = Obj::new()
        .put("tool", J::s("piiscrub-rs"))
        .put("version", J::s(&report::version_line()))
        .put("timestamp", J::s(ts))
        .put("source", place(inp))
        .put("target", place(out))
        .put("file_count", J::Int(file_count))
        .put("run_digest_sha256", J::s(&digest))
        .put("files", J::Arr(files));
    if let Some(sha) = notice_sha {
        man.push(
            "notice",
            Obj::new()
                .put("file", J::s(NOTICE))
                .put("sha256", J::s(sha))
                .build(),
        );
    }
    let n_withheld = withheld.len() as i64;
    let rep = Obj::new()
        .put("mode", J::s("reconcile"))
        .put("tool", J::s("piiscrub-rs"))
        .put("version", J::s(&report::version_line()))
        .put("timestamp", J::s(ts))
        .put("source", place(inp))
        .put("target", place(out))
        .put("files_total", J::Int(file_count))
        .put("files_processed", J::Int(processed))
        .put("files_copied_unprocessed", J::Int(0))
        .put("files_withheld", J::Int(n_withheld))
        .put("links_skipped", J::Int(links.len() as i64))
        .put("left_out", J::Int(left_n as i64))
        .put("total_replacements", J::Int(total))
        .put("aliases_reconciled", J::Int(aliases))
        .put("supersessions", supersessions.clone())
        .put("run_digest_sha256", J::s(&digest))
        .put("withheld", J::Arr(withheld))
        .put(
            "skipped_links",
            J::Arr(links.iter().map(|(real, sh)| name(real, sh)).collect()),
        )
        .put("withheld_notice", J::opt_s(notice_sha.map(|_| NOTICE)))
        .put(
            "warnings",
            J::Arr(
                warnings
                    .iter()
                    .map(|w| J::s(if public { &w.shown } else { &w.real }))
                    .collect(),
            ),
        )
        .build();
    (
        Docs {
            man: man.build(),
            rep,
        },
        digest,
        file_count,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish(
    inp: &Path,
    out: &Path,
    vault_dir: Option<&Path>,
    ts: &str,
    mut recs: Vec<Rec>,
    links: Vec<(PyStr, PyStr)>,
    pairs: &[(String, String)],
    warnings: Vec<Both>,
    notice_sha: Option<String>,
    left_n: usize,
    mut stderr: Vec<String>,
) -> Result<Outcome> {
    recs.sort_by_cached_key(|r| r.rel.code_points().collect::<Vec<u32>>());
    let processed = recs.iter().filter(|r| r.status == Status::Done).count() as i64;
    let n_withheld = recs.len() as i64 - processed;
    let total: i64 = recs.iter().map(|r| r.replaced as i64).sum();
    let supersessions = J::Obj(
        pairs
            .iter()
            .map(|(o, n)| (PyStr::new(o), J::s(n)))
            .collect(),
    );
    let build = |public: bool| {
        docs(
            public,
            inp,
            out,
            ts,
            &recs,
            &links,
            &supersessions,
            pairs.len() as i64,
            &warnings,
            notice_sha.as_ref(),
            left_n,
        )
    };
    let (public, digest, file_count) = build(true);
    let zone = out.join("_pii");
    // a folder that could not be made private is reported, as strip reports it (12.3)
    let mut private_warnings: Vec<String> = Vec::new();
    private_warnings
        .extend(fsutil::private_dir(&zone).map_err(|e| Error::io("cannot create", &zone, e))?);
    let write = |p: PathBuf, v: &J| {
        fsutil::write_atomic(&p, &json::to_file_bytes(v), true)
            .map_err(|e| Error::io("cannot write", &p, e))
    };
    write(zone.join("manifest.json"), &public.man)?;
    write(zone.join("reconcile_report.json"), &public.rep)?;
    write(zone.join("reconcile_map.json"), &supersessions)?;
    if let Some(v) = vault_dir {
        let (private, _, _) = build(false);
        let rd = crate::run::unique_dir(&v.join("runs"), &report::run_id(ts));
        private_warnings
            .extend(fsutil::private_dir(&rd).map_err(|e| Error::io("cannot create", &rd, e))?);
        write(rd.join("manifest.json"), &private.man)?;
        write(rd.join("reconcile_report.json"), &private.rep)?;
        let line = Obj::new()
            .put("timestamp", J::s(ts))
            .put("version", J::s(&report::version_line()))
            .put("source", J::s(&inp.to_string_lossy()))
            .put("target", J::s(&out.to_string_lossy()))
            .put("file_count", J::Int(file_count))
            .put("run_digest_sha256", J::s(&digest))
            .build();
        let log = v.join("manifest_log.jsonl");
        let mut f = fsutil::append_private(&log).map_err(|e| Error::io("cannot write", &log, e))?;
        let mut l = json::to_compact_line(&line);
        l.push(b'\n');
        f.write_all(&l)
            .map_err(|e| Error::io("cannot write", &log, e))?;
    }
    let mut summary = Obj::new()
        .put("mode", J::s("reconcile"))
        .put("files_processed", J::Int(processed))
        .put("files_copied_unprocessed", J::Int(0))
        .put("files_withheld", J::Int(n_withheld))
        .put("members_withheld", J::Int(0))
        .put("links_skipped", J::Int(links.len() as i64))
        .put("left_out", J::Int(left_n as i64))
        .put("replacements", J::Int(total))
        .put("aliases_reconciled", J::Int(pairs.len() as i64))
        .put(
            "manifest",
            J::s(&zone.join("manifest.json").to_string_lossy()),
        )
        .put(
            "reconcile_map",
            J::s(&zone.join("reconcile_map.json").to_string_lossy()),
        )
        .put("run_digest", J::s(&digest));
    if let Some(w) = private_warnings.first() {
        summary = summary.put("warning", J::s(w));
    }
    stderr.extend(private_warnings.iter().map(|w| format!("warning: {w}")));
    if left_n > 0 {
        stderr.push(format!(
            "warning: {left_n} item(s) left out of the copy; see {NOTICE} in the output and the report"
        ));
    }
    Ok(Outcome {
        summary: summary.build(),
        code: if left_n > 0 { 12 } else { 0 },
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chains_loops_and_dangling_pointers() {
        let map = br#"{
  "<IP_1>": {"original": "10.9.9.1", "category": "ipv4", "count": 1, "files": [], "entity": null, "superseded_by": "<IP_2>"},
  "<IP_2>": {"original": "10.9.9.1", "category": "ipv4", "count": 0, "files": [], "entity": null, "superseded_by": "<IP_3>"},
  "<IP_3>": {"original": "10.9.9.1", "category": "ipv4", "count": 0, "files": [], "entity": null},
  "<IP_4>": {"original": "10.9.9.4", "category": "ipv4", "count": 1, "files": [], "entity": null, "superseded_by": "<IP_5>"},
  "<IP_5>": {"original": "10.9.9.4", "category": "ipv4", "count": 1, "files": [], "entity": null, "superseded_by": "<IP_4>"},
  "<IP_6>": {"original": "10.9.9.6", "category": "ipv4", "count": 1, "files": [], "entity": null, "superseded_by": "<IP_404>"}
}"#;
        let v = Vault::load(map, true).unwrap();
        let c = canonical(&v);
        assert_eq!(
            c.pairs,
            vec![
                ("<IP_1>".to_string(), "<IP_3>".to_string()),
                ("<IP_2>".to_string(), "<IP_3>".to_string())
            ]
        );
        assert_eq!(c.loops, vec!["<IP_4>".to_string(), "<IP_5>".to_string()]);
        assert_eq!((c.bad_keys, c.bad_targets.len()), (0, 0));
        let canon: Canon = c
            .pairs
            .iter()
            .map(|(o, n)| (rewrite::token_inner(o).unwrap().to_string(), PyStr::new(n)))
            .collect();
        assert_eq!(name_rewrite(b"{IP_1}-x.log", &canon), b"{IP_3}-x.log");
    }

    fn entry(tok: &str, ptr: Option<&str>) -> String {
        let q = |t: &str| String::from_utf8(json::to_compact_line(&J::s(t))).unwrap();
        let p = ptr.map_or(String::new(), |p| format!(r#", "superseded_by": {}"#, q(p)));
        format!(
            r#"{}: {{"original": "v", "category": "host", "count": 1, "files": [], "entity": null{p}}}"#,
            q(tok)
        )
    }

    #[test]
    fn a_map_entry_that_is_not_a_token_is_never_followed_or_sliced() {
        // audit C2-3 issues 1 and 2: keys and targets that are not one token
        let bad = [
            "<",
            "",
            "<>",
            "{",
            "<\u{e9}_1>",
            "<\u{e9}>",
            "<X/../../../../elsewhere/Y_1>",
            "<A_1> <B_1>",
            "<A_1}",
            "A_1",
        ];
        for b in bad {
            let map = format!(
                "{{{}, {}, {}}}",
                entry("<A_1>", Some(b)),
                entry(b, Some("<C_1>")),
                entry("<C_1>", None)
            );
            let v = Vault::load(map.as_bytes(), true).unwrap();
            let c = canonical(&v);
            assert!(c.pairs.is_empty(), "{b:?}: {c:?}");
            // a decode map's entries are its keys that start with `<`
            assert_eq!(c.bad_keys, usize::from(b.starts_with('<')), "{b:?}");
            assert_eq!(c.bad_targets, vec!["<A_1>".to_string()], "{b:?}");
        }
    }

    #[test]
    fn a_long_chain_resolves_in_linear_time() {
        // audit C2-3 issue 5: each entry's end is worked out once
        let n = 50_000;
        let mut parts = Vec::with_capacity(n);
        for k in 1..=n {
            let ptr = (k < n).then(|| format!("<H_{}>", k + 1));
            parts.push(entry(&format!("<H_{k}>"), ptr.as_deref()));
        }
        let map = format!("{{{}}}", parts.join(","));
        let v = Vault::load(map.as_bytes(), true).unwrap();
        let t = std::time::Instant::now();
        let c = canonical(&v);
        assert!(t.elapsed().as_secs() < 5);
        assert_eq!(c.pairs.len(), n - 1);
        assert!(c.pairs.iter().all(|(_, to)| to == &format!("<H_{n}>")));
    }

    #[test]
    fn a_rewritten_name_part_must_stay_one_name() {
        use crate::osname::fits;
        assert!(usable_rewrite(b"{A_1}.txt", b"{B_1}.txt", fits));
        assert!(usable_rewrite(b"a\\{A_1}", b"a\\{B_1}", fits));
        for bad in [&b"x/y"[..], b"..", b".", b"", b"a\\b", b"a\0b"] {
            assert!(!usable_rewrite(b"{A_1}", bad, fits), "{bad:?}");
        }
        assert!(!usable_rewrite(b"{A_1}", &[b'a'; 256], fits));
    }
}
