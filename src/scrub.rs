//! Scrubbing or checking one file as a stream of windows (spec 8.4).
//!
//! The file is read in blocks; a window is only committed up to a cut that sits
//! right after white space and outside every raw match of every detector and known
//! value, so a value is never split and the output does not depend on any threshold.
//! Text after the cut is carried into the next window. Text is held past the carry
//! only while a value is open (R12): a quoted value whose closing quote has not been
//! read on its line, a private-key block whose END line exists later in the file, or
//! a custom-rule match that may still grow.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use crate::detect::Cand;
use crate::encoding::{Decoder, Enc, encode};
use crate::engine::{Analysis, Engine, KnownHit, Uses};
use crate::error::Error;
use crate::interrupt;
use crate::jsontext::Json;
use crate::spelling;
use crate::vault::Vault;

/// Bytes read from the file per block.
pub const BLOCK_BYTES: usize = 8 * 1024 * 1024;
/// Text kept back from each window and carried into the next one.
pub const CARRY_BYTES: usize = 256 * 1024;
/// Text kept before the cut as context for the next window.
const LEFT_CONTEXT: usize = 64;
/// Candidates and known-value hits one window may hold before windows look at less
/// text (declared in `build-facts.json` as `stream_window_hits`).
pub const WINDOW_HITS: usize = 1 << 19;
/// A window that cannot be cut by this size (an open value longer than this) stops
/// the file with reason `limit` rather than risk splitting a value (spec 8.4).
pub const MAX_WINDOW: usize = 256 * 1024 * 1024;

/// Where a cut may fall.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CutRule {
    /// After a character that cannot sit inside an email address or a host name, the
    /// two built-in shapes recognised only at their end. Every other shape is seen from
    /// its start, and its raw match keeps the cut out (see `extents`).
    Any,
    /// After white space: known values matched through the hash table never hold it.
    Space,
    /// After a line break: a custom rule with no length bound that cannot match a line
    /// break never spans one (R13).
    Line,
}

impl CutRule {
    /// May a window be cut at `p`, right after `bytes[p - 1]`? Under `Any` a cut never
    /// falls directly after the opening bracket of token-shaped text, the one place
    /// inside a token that a cut character holds: the next window would see the token
    /// broken and could match inside it (spec 5.6, audit 3 B2). `Space` and `Line` never
    /// cut inside a token, which holds neither.
    fn allows_at(self, bytes: &[u8], p: usize) -> bool {
        let opens_token = || {
            matches!(bytes[p - 1], b'<' | b'{')
                && bytes
                    .get(p)
                    .is_some_and(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        };
        self.allows(bytes[p - 1]) && !(self == CutRule::Any && opens_token())
    }

    /// `allows_at`, and not inside an escape or a doubled quote, which only `Any` could
    /// split: each window then reads them as the whole text does (R36).
    fn cuts_at(self, text: &str, p: usize) -> bool {
        self.allows_at(text.as_bytes(), p)
            && !(self == CutRule::Any && spelling::splits_unit(text, 0, p))
    }

    fn allows(self, b: u8) -> bool {
        match self {
            CutRule::Any => {
                !(b.is_ascii_alphanumeric()
                    || matches!(b, b'.' | b'_' | b'%' | b'+' | b'@' | b'-')
                    || b >= 0x80)
            }
            CutRule::Space => b.is_ascii_whitespace(),
            CutRule::Line => b == b'\n',
        }
    }
}

pub enum End {
    Done,
    /// No safe cut within `MAX_WINDOW`: the file is withheld (`limit`).
    Limit,
    /// The content did not decode after all (cannot happen after classification).
    Undecodable,
}

pub enum Mode<'v> {
    /// Hand out tokens and write the output.
    Strip(&'v mut Vault),
    /// Report each verify finding with its line number and category, as it is met, so
    /// nothing grows with the number of findings (spec 7.4, audit 4 B2).
    Check(&'v mut dyn FnMut(usize, &str) -> crate::error::Result<()>),
    /// Hand on what each window holds and write nothing: the part of `Strip` that needs
    /// no map, for a worker of `--jobs` (F12). `replay` does the rest.
    Plan(&'v mut dyn FnMut(Step) -> Result<(), Fail>),
}

/// One step of a planned scrub, in the order `Strip` takes them.
pub enum Step {
    /// The text could be opened.
    Opened,
    /// A window's text up to its cut, and what it holds (positions in that text).
    Window(String, Analysis),
}

/// The I/O failure of a scrub, so the caller can name the file involved.
pub enum Fail {
    Read(std::io::Error),
    Write(std::io::Error),
    Stop(Error),
}

/// Where a scrub reads its text. A file is opened by its path, so that it can be read
/// a second time when the stream needs to look ahead (see `last_key_end`).
#[derive(Clone, Copy)]
pub enum Source<'a> {
    Bytes(&'a [u8]),
    File(&'a Path),
    /// Text an extractor makes (a capture derivative, spec 9.3): each call opens a new
    /// reader from the start.
    Open(&'a dyn Fn() -> std::io::Result<Box<dyn Read + 'a>>),
}

impl<'a> Source<'a> {
    pub fn open(self) -> std::io::Result<Box<dyn Read + 'a>> {
        Ok(match self {
            Source::Bytes(b) => Box::new(b),
            Source::File(p) => Box::new(File::open(p)?),
            Source::Open(f) => f()?,
        })
    }
}

fn cut_point(
    buf: &str,
    commit: usize,
    target: usize,
    extents: &mut [(usize, usize)],
    rule: CutRule,
) -> Option<usize> {
    extents.sort_unstable();
    let mut unions: Vec<(usize, usize)> = Vec::new();
    for &(s, e) in extents.iter() {
        match unions.last_mut() {
            Some(last) if s < last.1 => last.1 = last.1.max(e),
            _ => unions.push((s, e)),
        }
    }
    let mut p = target;
    loop {
        // the last position at or below p where the rule allows a cut
        p = (commit + 1..=p).rev().find(|&q| rule.cuts_at(buf, q))?;
        let i = unions.partition_point(|&(s, _)| s < p);
        match i.checked_sub(1).map(|j| unions[j]) {
            Some((s, e)) if s < p && p < e => p = s,
            _ => return Some(p),
        }
        if p <= commit {
            return None;
        }
    }
}

/// The two fixed parts of a private-key END marker, `-----END [A-Z0-9 ]*PRIVATE KEY-----`
/// (the detector's pattern in `detect.rs`; a unit test keeps the two in step).
const END_HEAD: &[u8] = b"-----END ";
const END_TAIL: &[u8] = b"PRIVATE KEY-----";

/// Finds where the last END marker of a text starts, fed one piece at a time. One
/// pass, and the text kept between pieces is bounded (audit 3 B4): a marker starts at
/// `END_HEAD` and is complete at the first `END_TAIL` reached through capitals, digits
/// and spaces only. Only the latest head can still complete, because the dashes of a
/// later head break the stretch after an earlier one.
#[derive(Default)]
struct EndMarkers {
    /// Offset of the first byte not yet looked at.
    pos: u64,
    /// Start of the latest head seen.
    head: Option<u64>,
    /// Offset just past the latest byte that is not a capital, digit or space.
    clean_from: u64,
    /// Start of the last complete marker.
    last: Option<u64>,
}

impl EndMarkers {
    /// The bytes after the last one looked at that may start a head or a tail.
    const LOOKAHEAD: usize = if END_HEAD.len() > END_TAIL.len() {
        END_HEAD.len()
    } else {
        END_TAIL.len()
    } - 1;

    /// Look at `text[..upto]`, which starts at offset `self.pos`; the bytes after `upto`
    /// are only read ahead, and are given again with the next piece.
    fn feed(&mut self, text: &[u8], upto: usize) {
        let body = END_HEAD.len() as u64;
        for (i, &b) in text[..upto].iter().enumerate() {
            let at = self.pos + i as u64;
            let rest = &text[i..];
            if rest.starts_with(END_TAIL)
                && self
                    .head
                    .is_some_and(|h| h + body <= at && self.clean_from <= h + body)
            {
                self.last = self.head;
            }
            if rest.starts_with(END_HEAD) {
                self.head = Some(at);
            }
            if !(b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ') {
                self.clean_from = at + 1;
            }
        }
        self.pos += upto as u64;
    }
}

/// Where the last private-key END marker of the file starts, as an offset in the
/// decoded text, or `None` when there is none. The answer agrees with a search for the
/// marker from any position.
fn last_key_end(src: Source, enc: Enc) -> Result<Option<u64>, Fail> {
    last_key_end_by(src, enc, READ_CHUNK)
}

/// As `last_key_end`, reading `chunk_len` bytes at a time (tests use small reads).
fn last_key_end_by(src: Source, enc: Enc, chunk_len: usize) -> Result<Option<u64>, Fail> {
    let mut r = src.open().map_err(Fail::Read)?;
    let mut dec = Decoder::new(enc);
    let mut chunk = vec![0u8; chunk_len];
    let mut buf = String::new();
    let mut ends = EndMarkers::default();
    loop {
        interrupt::check().map_err(Fail::Stop)?;
        let n = read_full(&mut r, &mut chunk).map_err(Fail::Read)?;
        let decoded = if n == 0 {
            dec.finish()
        } else {
            dec.decode(&chunk[..n], &mut buf)
        };
        if decoded.is_err() {
            // the main pass reports the file as undecodable
            return Ok(None);
        }
        if n == 0 {
            ends.feed(buf.as_bytes(), buf.len());
            return Ok(ends.last);
        }
        let upto =
            crate::text::floor_boundary(&buf, buf.len().saturating_sub(EndMarkers::LOOKAHEAD));
        ends.feed(buf.as_bytes(), upto);
        buf.drain(..upto);
    }
}

/// Window sizes: the defaults are the constants above; tests use small ones to
/// exercise cutting, growth and the limit on short texts.
#[derive(Clone, Copy, Debug)]
pub struct Window {
    pub block: usize,
    pub carry: usize,
    pub max: usize,
    /// Candidates and hits a window may meet before windows look at less text.
    pub hits: usize,
}

impl Default for Window {
    fn default() -> Self {
        Window {
            block: BLOCK_BYTES,
            carry: CARRY_BYTES,
            max: MAX_WINDOW,
            hits: WINDOW_HITS,
        }
    }
}

/// Buffers reused from file to file, so a run of many small files does not leave its
/// heap scattered with the remains of each file's buffers.
#[derive(Default)]
pub struct Scratch {
    pub window: Window,
    pub data: Vec<u8>,
    chunk: Vec<u8>,
    buf: String,
    out: String,
    bytes: Vec<u8>,
    cands: Vec<Cand>,
    hits: Vec<KnownHit>,
    extents: crate::detect::Extents,
}

/// Bytes read from a file per call.
const READ_CHUNK: usize = 1024 * 1024;

/// Scrub (or check) the text read from `src` in encoding `enc`. In strip mode the
/// output, with the same encoding and mark, goes to `sink`. `raw` copies the text
/// through without tokenising (the test-faults hook only).
#[allow(clippy::too_many_arguments)]
pub fn scrub(
    engine: &Engine,
    src: Source,
    enc: Enc,
    mut mode: Mode,
    sink: &mut dyn Write,
    uses: &mut Uses,
    raw: bool,
    scratch: &mut Scratch,
) -> Result<End, Fail> {
    let mut reader = src.open().map_err(Fail::Read)?;
    let mut dec = Decoder::new(enc);
    let Scratch {
        window,
        chunk,
        buf,
        out,
        bytes,
        cands,
        hits,
        extents,
        ..
    } = scratch;
    let win = *window;
    buf.clear();
    buf.push('\n');
    chunk.resize(READ_CHUNK.min(win.block), 0);
    let mut commit = 1usize;
    let mut sentinel = true;
    let mut line = 1usize;
    let mut eof = false;
    // the offset in the file's decoded text of `buf[1]`, less what was drained
    let mut origin = 0u64;
    // where the file's last key END marker starts, once it was needed (R4)
    let mut key_end: Option<Option<u64>> = None;
    // a window that found no cut waits for twice as much text, so a long stretch with
    // no place to cut costs linear time overall
    let mut want = win.block;
    // a custom rule's match must fit in the text kept back; one with no usable bound
    // that cannot match a line break is cut at line ends; one that can span lines sees
    // the file whole, which is withheld as `limit` past the largest window (spec 8.4)
    let needs = engine.dets.custom_needs(win.max);
    let carry = win
        .carry
        .max(2 * engine.longest_literal() + 64)
        .max(needs.carry + 64);
    let rule = if needs.line_cuts {
        CutRule::Line
    } else if engine.strict_cuts() {
        CutRule::Space
    } else {
        CutRule::Any
    };
    match &mut mode {
        Mode::Strip(_) => sink.write_all(enc.bom()).map_err(Fail::Write)?,
        Mode::Check(_) => {}
        Mode::Plan(step) => step(Step::Opened)?,
    }
    // A window looks at no more than `scan_len` characters of what is read. It is
    // unlimited until a window meets more than `win.hits` candidates and known-value
    // hits; then windows look at less text, never below `room`, so the per-window work
    // stays bounded at any density of hits (spec 8.4, final review S3). Where a window
    // ends never changes the output (see the module note).
    let min_room = 2 * carry;
    let mut room = min_room;
    let mut scan_len = usize::MAX;
    // where the text is in a JSON document at `commit` (R36)
    let mut json = Json::new();
    loop {
        interrupt::check().map_err(Fail::Stop)?;
        while !eof && (needs.whole || buf.len() - commit < want) {
            let n = read_full(&mut reader, chunk).map_err(Fail::Read)?;
            if n == 0 {
                eof = true;
                if dec.finish().is_err() {
                    return Ok(End::Undecodable);
                }
                buf.push('\n');
            } else if dec.decode(&chunk[..n], buf).is_err() {
                return Ok(End::Undecodable);
            } else if needs.whole && buf.len() > win.max {
                return Ok(End::Limit);
            }
        }
        let avail = if eof { buf.len() - 1 } else { buf.len() };
        let partial = !needs.whole && avail - commit > scan_len;
        let end = if partial {
            crate::text::floor_boundary(buf, commit + scan_len)
        } else {
            avail
        };
        let final_window = eof && !partial;
        // a window no larger than `room` is never cut short, so it always completes
        let cap = if needs.whole || end - commit <= room {
            usize::MAX
        } else {
            win.hits
        };
        cands.clear();
        hits.clear();
        extents.v.clear();
        extents.open_key = None;
        extents.tail = usize::MAX;
        extents.on = !final_window;
        let custom_start = usize::from(sentinel);
        let complete = engine.scan(
            buf,
            commit,
            end,
            custom_start,
            cands,
            hits,
            extents,
            &json,
            cap,
        ) && cands.len() + hits.len() <= cap;
        if !complete {
            scan_len = ((end - commit) / 4).max(room);
            continue;
        }
        if let Some((ks, ke)) = extents.open_key {
            // a BEGIN line is an open value only if an END line follows it (R4)
            let last_end = match key_end {
                Some(v) => v,
                None => {
                    let v = last_key_end(src, enc)?;
                    key_end = Some(v);
                    v
                }
            };
            if last_end.is_some_and(|e| e >= origin + ke as u64 - 1) {
                extents.v.push((ks, buf.len()));
            }
        }
        let cut = if final_window {
            end
        } else {
            let target =
                crate::text::floor_boundary(buf, end.saturating_sub(carry).min(extents.tail));
            match cut_point(buf, commit, target.max(commit), &mut extents.v, rule) {
                Some(c) => {
                    want = win.block;
                    room = min_room;
                    c
                }
                None if partial => {
                    // no place to cut in what this window looked at: look at more,
                    // and do not cut a window that small short again until a cut is found
                    room = (end - commit).saturating_mul(2);
                    scan_len = scan_len.max(room);
                    continue;
                }
                None if buf.len() > win.max => return Ok(End::Limit),
                None => {
                    want = (buf.len() - commit) * 2;
                    continue;
                }
            }
        };
        interrupt::check().map_err(Fail::Stop)?;
        uses.reread = uses.reread || spelling::has_unit(&buf[commit..cut]);
        let Some(mut a) = engine.analyse(buf, commit, cut, cands, hits, &extents.reads, &json, cap)
        else {
            scan_len = ((end - commit) / 4).max(room);
            continue;
        };
        let met = cands.len() + hits.len();
        if !final_window {
            // `Mode::Plan` takes the text out of `buf` below
            json.feed(&buf[commit..cut]);
        }
        // the next window starts here, with a little text before the cut
        let keep = crate::text::floor_boundary(buf, cut.saturating_sub(LEFT_CONTEXT));
        match &mut mode {
            Mode::Strip(vault) => {
                out.clear();
                if raw {
                    out.push_str(&buf[commit..cut]);
                } else {
                    engine.render(vault, buf, commit, cut, &a, false, out, uses);
                }
                write_window(enc, out, bytes, sink)?;
            }
            Mode::Plan(step) => {
                for c in &mut a.claims {
                    c.start -= commit;
                    c.end -= commit;
                }
                for r in &mut a.reads {
                    r.0 -= commit;
                }
                // the window's own buffer goes with it, so that a long one is not held
                // twice; only what the next window starts with is copied
                let rest = if final_window {
                    String::new()
                } else {
                    buf[keep..].to_string()
                };
                let mut text = std::mem::replace(buf, rest);
                text.truncate(cut);
                text.drain(..commit);
                step(Step::Window(text, a))?;
            }
            Mode::Check(found) => {
                let mut last = commit;
                let mut l = line;
                for c in &a.claims {
                    l += buf[last..c.start].bytes().filter(|&b| b == b'\n').count();
                    last = c.start;
                    found(l, engine.category(c)).map_err(Fail::Stop)?;
                }
                line += buf[commit..cut].bytes().filter(|&b| b == b'\n').count();
            }
        }
        if final_window {
            break;
        }
        // a window with few hits lets the next one look at more text again
        if met <= win.hits / 4 {
            scan_len = scan_len.saturating_mul(2);
        }
        if keep > 0 {
            if !matches!(mode, Mode::Plan(_)) {
                buf.drain(..keep);
            }
            origin += keep as u64;
            sentinel = false;
        }
        commit = cut - keep;
    }
    Ok(End::Done)
}

/// Write one window's output in the file's encoding, in one call.
fn write_window(
    enc: Enc,
    out: &str,
    bytes: &mut Vec<u8>,
    sink: &mut dyn Write,
) -> Result<(), Fail> {
    if matches!(enc, Enc::Utf8 | Enc::Utf8Sig) {
        return sink.write_all(out.as_bytes()).map_err(Fail::Write);
    }
    bytes.clear();
    encode(enc, out, bytes).map_err(|c| {
        Fail::Write(std::io::Error::other(format!(
            "character U+{:04X} cannot be written back",
            c as u32
        )))
    })?;
    sink.write_all(bytes).map_err(Fail::Write)
}

/// What the next step of a planned scrub is, or how the scrub ended.
pub enum Planned {
    Step(Step),
    End(Result<End, Fail>),
}

/// The rest of a scrub a worker planned (`Mode::Plan`): hand out the tokens of each
/// window and write it, exactly as `Mode::Strip` does. `engine` must be the engine the
/// plan was made with; `next` gives the plan's steps in order.
pub fn replay(
    engine: &Engine,
    enc: Enc,
    vault: &mut Vault,
    sink: &mut dyn Write,
    uses: &mut Uses,
    scratch: &mut Scratch,
    next: &mut dyn FnMut() -> Planned,
) -> Result<End, Fail> {
    let Scratch { out, bytes, .. } = scratch;
    loop {
        match next() {
            Planned::End(end) => return end,
            Planned::Step(Step::Opened) => sink.write_all(enc.bom()).map_err(Fail::Write)?,
            Planned::Step(Step::Window(text, a)) => {
                interrupt::check().map_err(Fail::Stop)?;
                uses.reread = uses.reread || spelling::has_unit(&text);
                out.clear();
                engine.render(vault, &text, 0, text.len(), &a, false, out, uses);
                write_window(enc, out, bytes, sink)?;
            }
        }
    }
}

fn read_full(src: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match src.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{BUILTINS, Detectors, Options};
    use crate::engine::KnownSet;
    use std::collections::HashSet;

    /// A private-key marker line, built at run time so no file holds a key-shaped
    /// literal (secret scanners flag them).
    fn marker(kind: &str) -> String {
        format!("-----{kind} RSA PRIVATE {}-----", "KEY")
    }

    fn key_block(body: &str) -> String {
        format!("{}\n{body}{}", marker("BEGIN"), marker("END"))
    }

    fn opts() -> Options {
        Options {
            enabled: BUILTINS
                .iter()
                .filter(|b| b.3)
                .map(|b| b.0.to_string())
                .collect(),
            keep_wellknown: true,
            keep_syslog_pairs: false,
            extra_tlds: vec![],
            allowlist: HashSet::new(),
        }
    }

    fn dets() -> Detectors {
        Detectors::new(&opts(), vec![], vec![], vec![])
    }

    fn run(text: &str, win: Window) -> (End, String, Vault) {
        run_with(&dets(), text, win)
    }

    /// Detectors with one custom regex rule named `blob`.
    fn dets_with_rule(pattern: &str) -> Detectors {
        let info = crate::detect::DetInfo {
            category: "blob".into(),
            prefix: "BLOB".into(),
            priority: 100,
            fold: false,
            entity: None,
            builtin: false,
        };
        let rule = crate::detect::CustomRegex {
            re: regex::Regex::new(pattern).unwrap(),
            pii: None,
            det: 0,
            max_len: crate::detect::max_match_bytes(pattern),
            spans_lines: crate::detect::can_match_newline(pattern),
        };
        Detectors::new(&opts(), vec![info], vec![rule], vec![])
    }

    fn run_with(d: &Detectors, text: &str, win: Window) -> (End, String, Vault) {
        let (end, out, vault) = run_bytes(d, text.as_bytes(), Enc::Utf8, win);
        (end, String::from_utf8(out).unwrap(), vault)
    }

    fn run_bytes(d: &Detectors, data: &[u8], enc: Enc, win: Window) -> (End, Vec<u8>, Vault) {
        let k = KnownSet::default();
        let engine = Engine {
            dets: d,
            known: vec![&k],
            structured: false,
            dns: None,
        };
        let mut vault = Vault::new();
        let mut out = Vec::new();
        let mut uses = Uses::default();
        let mut scratch = Scratch {
            window: win,
            ..Scratch::default()
        };
        let end = match scrub(
            &engine,
            Source::Bytes(data),
            enc,
            Mode::Strip(&mut vault),
            &mut out,
            &mut uses,
            false,
            &mut scratch,
        ) {
            Ok(e) => e,
            Err(_) => panic!("scrub failed"),
        };
        uses.finish();
        let left = (&end, &out, &vault, &uses);
        planned_is_the_same(&engine, data, enc, win, Vault::new(), &left);
        (end, out, vault)
    }

    /// The scrub of every test here, done again as `--jobs` does it (F12): planned
    /// without a map, then replayed with the map it began with. All it leaves must be the
    /// same.
    fn planned_is_the_same(
        engine: &Engine,
        data: &[u8],
        enc: Enc,
        window: Window,
        mut vault: Vault,
        want: &(&End, &Vec<u8>, &Vault, &Uses),
    ) {
        let mut scratch = Scratch {
            window,
            ..Scratch::default()
        };
        let mut steps = Vec::new();
        let end = scrub(
            engine,
            Source::Bytes(data),
            enc,
            Mode::Plan(&mut |s| {
                steps.push(Planned::Step(s));
                Ok(())
            }),
            &mut std::io::sink(),
            &mut Uses::default(),
            false,
            &mut scratch,
        );
        steps.push(Planned::End(end));
        let mut steps = steps.into_iter();
        let (mut out, mut uses) = (Vec::new(), Uses::default());
        let Ok(end) = replay(
            engine,
            enc,
            &mut vault,
            &mut out,
            &mut uses,
            &mut Scratch::default(),
            &mut || steps.next().unwrap(),
        ) else {
            panic!("replay failed");
        };
        uses.finish();
        let map = |v: &Vault| {
            let mut m = Vec::new();
            v.write_map(&mut m).unwrap();
            m
        };
        assert!(std::mem::discriminant(&end) == std::mem::discriminant(want.0));
        assert!(out == *want.1, "the output differs");
        assert!(map(&vault) == map(want.2), "the map differs");
        assert_eq!(format!("{uses:?}"), format!("{:?}", want.3));
    }

    #[test]
    fn small_windows_give_the_same_output() {
        let mut text = String::new();
        for i in 0..400 {
            text.push_str(&format!(
                "line {i} peer 10.{}.{}.7 mail u{i}.x@example.com mac 02:aa:bb:cc:{:02x}:01\n",
                i % 200,
                i % 7,
                i % 250
            ));
            if i % 50 == 0 {
                text.push_str(&key_block("AAAABBBBCCCC\n"));
                text.push('\n');
            }
        }
        let (e1, whole, v1) = run(&text, Window::default());
        assert!(matches!(e1, End::Done));
        // with a small hit budget, windows also shrink while candidates are dense
        // (final review S3); none of it may change a byte
        let sizes = [64, 100, 257, 1000].map(|b| (b, WINDOW_HITS));
        let budgets = [(4096, 1), (4096, 3), (100_000, 8), (100_000, 40)];
        for (block, hits) in sizes.into_iter().chain(budgets) {
            let (e, out, v) = run(
                &text,
                Window {
                    block,
                    carry: 96,
                    max: 1 << 20,
                    hits,
                },
            );
            assert!(matches!(e, End::Done), "block {block}, hits {hits}");
            assert_eq!(out, whole, "block {block}, hits {hits}");
            let (mut a, mut b) = (Vec::new(), Vec::new());
            v1.write_decode(&mut a).unwrap();
            v.write_decode(&mut b).unwrap();
            assert_eq!(a, b, "map with block {block}, hits {hits}");
        }
    }

    #[test]
    fn a_value_in_another_spelling_is_found_wherever_the_windows_fall() {
        // R36: every spelling, at every distance from the places a window may end, with
        // text that never offers a good place to cut, and values longer than the carry
        let values = [
            "CORP\\jdoe77",
            "J\u{fc}rgen \"Q\" x/y",
            "\u{1F600}n\u{e9}w",
            "ew",
        ];
        let long = "Quillon,\\".repeat(30) + "end";
        let map = || {
            let mut v = Vault::new();
            for x in values.iter().copied().chain([long.as_str()]) {
                v.resolve_plain("denylist", "D", x, false);
            }
            v
        };
        let d = map();
        let known = KnownSet::build(&d, 0..d.len(), &|_, _, _| false);
        let hex = |v: &str| -> String {
            let units = v.encode_utf16();
            units.map(|u| format!("\\u{u:04x}")).collect()
        };
        let esc = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"");
        let mut text = String::new();
        for (i, v) in values
            .iter()
            .copied()
            .chain([long.as_str()])
            .cycle()
            .take(60)
            .enumerate()
        {
            let pad = "k,".repeat(i % 7) + &"\\\\".repeat(i % 3) + "/";
            let s = match i % 6 {
                0 => esc(v),
                1 => hex(v),
                2 => esc(&hex(v)),
                3 => esc(&esc(v)),
                4 => v.replace('"', "\"\""),
                _ => esc(v).replace('/', "\\/"),
            };
            text.push_str(&format!(
                "{{\"a\":\"{pad}{s}\\n{s}\",\"b\":\"C:\\\\new{i}\"}}"
            ));
            if i % 5 == 0 {
                text.push_str(" see C:\\tmp\\new, ");
            }
        }
        let dets = dets();
        let engine = Engine {
            dets: &dets,
            known: vec![&known],
            structured: false,
            dns: None,
        };
        let go = |window: Window| {
            let (mut out, mut uses) = (Vec::new(), Uses::default());
            let mut scratch = Scratch {
                window,
                ..Scratch::default()
            };
            let (mut vault, src) = (map(), Source::Bytes(text.as_bytes()));
            let mode = Mode::Strip(&mut vault);
            let end = scrub(
                &engine,
                src,
                Enc::Utf8,
                mode,
                &mut out,
                &mut uses,
                false,
                &mut scratch,
            );
            let Ok(end @ End::Done) = end else {
                panic!("{window:?}");
            };
            uses.finish();
            let left = (&end, &out, &vault, &uses);
            planned_is_the_same(&engine, text.as_bytes(), Enc::Utf8, window, map(), &left);
            String::from_utf8(out).unwrap()
        };
        let whole = go(Window::default());
        // `ew` in `C:\tmp\new` may follow a line break, and `C:\\new0` holds another word
        assert_eq!(whole.matches("<D_").count(), 132, "{whole}");
        assert_eq!(whole.matches("C:\\tmp\\n<D_4>, ").count(), 12);
        for block in (64..400).step_by(7) {
            for hits in [WINDOW_HITS, 5] {
                let win = Window {
                    block,
                    carry: 96,
                    max: 1 << 20,
                    hits,
                };
                assert_eq!(go(win), whole, "block {block}, hits {hits}");
            }
        }
    }

    #[test]
    fn a_plan_finds_what_a_scrub_finds_in_text_with_escapes() {
        // R36 with F12: a value that ends or begins with a quote, detected values with
        // ordinary characters as escapes, and what follows an escaped delimiter; each
        // read by the JSON or the line around it, which began in an earlier window
        let map = || {
            let mut v = Vault::new();
            for x in ["Lobby 55\"", "\"Quill\" stores", "CORP\\jdoe77"] {
                v.resolve_plain("denylist", "D", x, false);
            }
            v
        };
        let d = map();
        let known = KnownSet::build(&d, 0..d.len(), &|_, _, _| false);
        let dets = dets();
        let engine = Engine {
            dets: &dets,
            known: vec![&known],
            structured: false,
            dns: None,
        };
        let mut text = String::new();
        for i in 0..12 {
            text.push_str(&format!(
                r#"{{"n":{i},"room":"Lobby 55\"","in":"{{\"r\":\"\\\"Quill\\\" stores\",\"u\":\"CORP\\\\jdoe77\"}}","m":"\u0061nna{i}.q@example.org","p":"password=Qab{i}\u0026Zcd9 y"}}"#
            ));
            text.push_str(&format!(
                "\n{i},\"Lobby 55\"\"\",\"\"\"Quill\"\" stores\",x see https://h{i}.example.org/a\\u0029/u?l=1 y\n"
            ));
        }
        for block in (64..400).step_by(3) {
            for hits in [WINDOW_HITS, 3] {
                let window = Window {
                    block,
                    carry: 96,
                    max: 1 << 20,
                    hits,
                };
                let mut scratch = Scratch {
                    window,
                    ..Scratch::default()
                };
                let (mut out, mut uses, mut vault) = (Vec::new(), Uses::default(), map());
                let Ok(end) = scrub(
                    &engine,
                    Source::Bytes(text.as_bytes()),
                    Enc::Utf8,
                    Mode::Strip(&mut vault),
                    &mut out,
                    &mut uses,
                    false,
                    &mut scratch,
                ) else {
                    panic!("{window:?}");
                };
                uses.finish();
                assert!(uses.reread);
                for i in 0..12 {
                    // the address by its plain spelling, not as it was written
                    let whole = format!("anna{i}.q@example.org");
                    let of = vault
                        .entries
                        .iter()
                        .filter(|e| e.original.as_str() == Some(&*whole));
                    assert_eq!(of.count(), 1, "{window:?}: {whole}");
                }
                let left = (&end, &out, &vault, &uses);
                planned_is_the_same(&engine, text.as_bytes(), Enc::Utf8, window, map(), &left);
            }
        }
    }

    #[test]
    fn a_value_in_escaped_quotes_is_found_wherever_the_windows_fall() {
        // R37: values under a key and after a key word, in arrays and doubled quotes, some
        // longer than the carry or never closed, with the text around them left alone; and
        // finds in a value that starts with a date, which is left alone itself. R38: logins
        // after escaped blanks, a key with no value, and headers as a JSON key and value
        let doc = |v: &str| {
            let v = v.replace('\\', "\\\\").replace('"', "\\\"");
            format!(r#"{{"password":"{v}","user" : ["{v}", 5],"b":"stay"}}"#)
        };
        let escaped = |t: &str| t.replace('\\', "\\\\").replace('"', "\\\"");
        let long = "Q z,\"".repeat(60);
        let mut text = String::new();
        let dated = |i: usize| {
            let fill = "x ".repeat(40 * (i % 3));
            format!("2026-12-22 {fill}login='Zc {i}' stay token=Zc{i}")
        };
        let header = |i: usize| {
            format!("{{\"Proxy-Authorization\" : \"Basic ZcAb{i}Zc==\", \"b\":\"stay\"}}")
        };
        for i in 0..40 {
            let short = [format!("Zc {i}q"), format!("Zc\\{i}\"q,")];
            let v = [&short[0], &short[1], &*long, "$ \""][i % 4];
            let one = format!("{{\"m\":\"{}\"}}", escaped(&doc(v)));
            let line = match i % 10 {
                0 => one,
                1 => format!("{{\"m\":\"{}\"}}", escaped(&one)),
                2 => format!("{i},\"{}\",stay", one.replace('"', "\"\"")),
                3 => format!("12:00 body=\"{}\" stay", escaped(&doc(v))),
                6 => format!("{{\"login\":\"{}\",\"token\":[\"{0}\"]}}", dated(i)),
                7 => format!("{{\"m\":\"{}\"}}", escaped(&doc(&dated(i)))),
                4 => format!("{{\"m\":\"x login=\\\"Zc {i}\\\" stay\"}}"),
                8 => {
                    format!("{{\"m\":\"hi\\nlogin=Zc{i} stay\\n\\tuser=\\n\\nuser: Zc{i}\\nend\"}}")
                }
                9 => format!("{{\"m\":\"{}\"}}", escaped(&header(i))),
                _ => format!("{{\"m\":\"x token=\\\"open{i} stay"),
            };
            text.push_str(&line);
            text.push_str(if i % 5 == 0 { " " } else { "\n" });
        }
        let (End::Done, whole, _) = run(&text, Window::default()) else {
            panic!("not done");
        };
        for gone in ["Zc", "Q z", "open"] {
            assert!(!whole.contains(gone), "{gone}: {whole}");
        }
        assert_eq!(whole.matches("stay").count(), text.matches("stay").count());
        for block in (64..400).step_by(3) {
            for hits in [WINDOW_HITS, 3] {
                let win = Window {
                    block,
                    carry: 96,
                    max: 1 << 20,
                    hits,
                };
                let (end, out, _) = run(&text, win);
                assert!(matches!(end, End::Done), "{win:?}");
                assert_eq!(out, whole, "{win:?}");
            }
        }
    }

    #[test]
    fn build_facts_declares_the_window_figures() {
        // the suite reads the declared edges from this file (spec 8.4)
        let facts = include_str!("../build-facts.json");
        for (key, v) in [
            ("stream_block_bytes", format!("[{BLOCK_BYTES}]")),
            ("stream_carry_chars", CARRY_BYTES.to_string()),
            ("stream_window_hits", WINDOW_HITS.to_string()),
        ] {
            assert!(facts.contains(&format!("\"{key}\": {v}")), "{key}: {facts}");
        }
    }

    #[test]
    fn a_window_that_cannot_be_cut_is_withheld() {
        let text = format!("{}@example.com\n", "x".repeat(5000));
        let (e, out, _) = run(
            &text,
            Window {
                block: 64,
                carry: 32,
                max: 1024,
                hits: WINDOW_HITS,
            },
        );
        assert!(matches!(e, End::Limit));
        // nothing of it was written in clear: the caller removes the partial output
        assert!(!out.contains("xxxx@"));
        let (e, out, _) = run(
            &text,
            Window {
                block: 64,
                carry: 32,
                max: 1 << 20,
                hits: WINDOW_HITS,
            },
        );
        assert!(matches!(e, End::Done));
        assert_eq!(out, "<EMAIL_1>\n");
    }

    const SMALL: Window = Window {
        block: 64,
        carry: 96,
        max: 1 << 20,
        hits: WINDOW_HITS,
    };

    /// Small windows whose largest size is far below the test texts, so any text held
    /// past the carry for longer than that shows as `End::Limit`.
    const TIGHT: Window = Window {
        block: 64,
        carry: 96,
        max: 1024,
        hits: WINDOW_HITS,
    };

    #[test]
    fn a_key_block_longer_than_the_carry_is_one_value() {
        let body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0MTIzNDU2Nzg5\n".repeat(200);
        let text = format!("before\n{}\nafter\n", key_block(&body));
        for win in [Window::default(), SMALL] {
            let (e, out, _) = run(&text, win);
            assert!(matches!(e, End::Done));
            assert_eq!(out, "before\n<PRIVATE_KEY_1>\nafter\n");
        }
    }

    #[test]
    fn a_begin_line_with_no_end_after_it_costs_nothing() {
        // R4: not a key, so it is never held, and nothing is lost
        let text = format!("{}\nAAAA\n", marker("BEGIN")).repeat(200);
        assert!(text.len() > 4 * TIGHT.max);
        let (e, out, _) = run(&text, TIGHT);
        assert!(matches!(e, End::Done));
        assert_eq!(out, text);
        // a BEGIN line after the file's last END line is not a key either
        let text = format!(
            "{}\n{}\n{}",
            key_block("QUJD\n"),
            marker("BEGIN"),
            "peer 10.1.2.3 here\n".repeat(200)
        );
        let (e, out, _) = run(&text, TIGHT);
        assert!(matches!(e, End::Done));
        assert!(out.starts_with("<PRIVATE_KEY_1>\n"), "{out}");
        assert!(out.contains(&marker("BEGIN")) && !out.contains("10.1.2.3"));
        // but a block whose END line comes later is held until it closes
        let text = format!(
            "x\n{}\n",
            key_block(&"QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\n".repeat(60))
        );
        let (e, _, _) = run(&text, TIGHT);
        assert!(matches!(e, End::Limit));
        let (e, out, _) = run(&text, SMALL);
        assert!(matches!(e, End::Done));
        assert_eq!(out, "x\n<PRIVATE_KEY_1>\n");
    }

    #[test]
    fn a_quoted_value_longer_than_the_carry_is_replaced_whole() {
        // audit 2 B2, R12: the quoted value is held to its closing quote
        let kw = format!("pass{}", "word");
        let filler = "plain words here\n".repeat(20);
        let value = "w0rd ".repeat(300);
        let text = format!("{filler}{kw}=\"{value}\" end\n{filler}");
        let (e, out, _) = run(&text, SMALL);
        assert!(matches!(e, End::Done));
        assert_eq!(out, format!("{filler}{kw}=\"<SECRET_1>\" end\n{filler}"));
        // longer than the largest window: withheld, never written in part
        let (e, _, _) = run(&text, TIGHT);
        assert!(matches!(e, End::Limit));
    }

    #[test]
    fn a_quote_with_no_closing_quote_on_its_line_costs_nothing() {
        let kw = format!("pass{}", "word");
        let text = format!("{kw}=\"abc def\n{}", "plain words here\n".repeat(200));
        let (e, out, _) = run(&text, TIGHT);
        assert!(matches!(e, End::Done));
        assert!(
            out.starts_with(&format!("{kw}=\"<SECRET_1> def\n")),
            "{out}"
        );
    }

    #[test]
    fn an_unbounded_rule_that_cannot_match_a_line_break_streams() {
        // audit 2 B3, R13: cut at line ends, never held whole
        let d = dets_with_rule("SN-[0-9]+");
        assert_eq!(
            d.custom_needs(TIGHT.max),
            crate::detect::CustomNeeds {
                carry: 0,
                line_cuts: true,
                whole: false
            }
        );
        let mut text = String::new();
        let mut want = String::new();
        for i in 0..300 {
            text.push_str(&format!("unit SN-{} ok line {i}\n", 4_455_000 + i));
            want.push_str(&format!("unit <BLOB_{}> ok line {i}\n", i + 1));
        }
        for win in [TIGHT, SMALL, Window::default()] {
            let (e, out, _) = run_with(&d, &text, win);
            assert!(matches!(e, End::Done));
            assert_eq!(out, want);
        }
    }

    #[test]
    fn an_unbounded_custom_match_is_never_split() {
        let d = dets_with_rule("BLOBSTART [a-z0-9 ]+BLOBEND");
        let text = format!(
            "{}BLOBSTART {}BLOBEND tail\n",
            "plain words here\n".repeat(30),
            "w0rd ".repeat(400)
        );
        let (e, out, _) = run_with(&d, &text, SMALL);
        assert!(matches!(e, End::Done));
        assert!(
            out.ends_with("<BLOB_1> tail\n") && !out.contains("w0rd"),
            "{out}"
        );
        // one line longer than the largest window: withheld, never written in part
        let (e, _, _) = run_with(&d, &text, TIGHT);
        assert!(matches!(e, End::Limit));
        // a rule that can match a line break may span lines: the file is seen whole
        let d = dets_with_rule("BLOBSTART [a-z0-9\\s]+BLOBEND");
        assert!(d.custom_needs(TIGHT.max).whole);
        let text = format!(
            "{}BLOBSTART {}BLOBEND tail\n",
            "plain words here\n".repeat(30),
            "w0rd\n".repeat(400)
        );
        let (e, out, _) = run_with(&d, &text, SMALL);
        assert!(matches!(e, End::Done));
        assert!(out.ends_with("<BLOB_1> tail\n"), "{out}");
        let (e, _, _) = run_with(&d, &text, TIGHT);
        assert!(matches!(e, End::Limit));
        // a bounded rule longer than the carry widens the carry instead
        let d = dets_with_rule("ID-[0-9]{300}");
        let text = format!("{}ID-{} end\n", "x y z\n".repeat(60), "7".repeat(300));
        let (e, out, _) = run_with(&d, &text, SMALL);
        assert!(matches!(e, End::Done));
        assert!(out.ends_with("<BLOB_1> end\n"), "{out}");
    }

    /// R25: values across the real block edges of files in UTF-16, UTF-32 and cp1252.
    /// The read block counts decoded text, so the first cut falls near 8 MiB less the
    /// carry of decoded text whatever the encoding, while the raw reads of 1 MiB end
    /// every 256 Ki or 512 Ki characters (UTF-32, UTF-16) and, in cp1252 with non-ASCII
    /// letters, ahead of the decoded count. Lines holding values are dense around every
    /// such edge; the expected output is known line by line.
    #[test]
    fn values_across_the_real_block_edges_of_other_encodings() {
        let d = dets();
        for enc in [
            Enc::Utf16Le,
            Enc::Utf16Be,
            Enc::Utf32Le,
            Enc::Utf32Be,
            Enc::Cp1252,
        ] {
            let wide = matches!(
                enc,
                Enc::Utf16Le | Enc::Utf16Be | Enc::Utf32Le | Enc::Utf32Be
            );
            // a non-ASCII letter (and for UTF-16 a surrogate pair) in every line
            let odd = if wide {
                "caf\u{e9} \u{1F600}"
            } else {
                "caf\u{e9}"
            };
            let filler = format!("{odd} filler words only here\n");
            let (mut text, mut want) = (String::new(), String::new());
            let mut k = 0usize;
            let mib = 1usize << 20;
            // bytes a piece of text takes in the file
            let raw_len = |t: &str| -> usize {
                match enc {
                    Enc::Utf16Le | Enc::Utf16Be => t.chars().map(|c| 2 * c.len_utf16()).sum(),
                    Enc::Utf32Le | Enc::Utf32Be => 4 * t.chars().count(),
                    _ => t.chars().count(),
                }
            };
            let mut raw = enc.bom().len();
            while text.len() < 8 * mib + 64 * 1024 {
                // dense near each 1 MiB raw read edge and around the first cut
                let near_read = raw % mib < 4096 || raw % mib > mib - 4096;
                let near_cut =
                    text.len() > 8 * mib - 300 * 1024 && text.len() < 8 * mib - 200 * 1024;
                let (line, out) = if near_read || near_cut {
                    k += 1;
                    let (a, b, c) = ((k >> 16) & 255, (k >> 8) & 255, k & 255);
                    (
                        format!("{odd} n{k} peer 10.{a}.{b}.{c} mail u{k}@example.com\n"),
                        format!("{odd} n{k} peer <IP_{k}> mail <EMAIL_{k}>\n"),
                    )
                } else {
                    (filler.clone(), filler.clone())
                };
                raw += raw_len(&line);
                text.push_str(&line);
                want.push_str(&out);
            }
            let mut data = enc.bom().to_vec();
            encode(enc, &text, &mut data).unwrap();
            let (e, out, _) = run_bytes(&d, &data, enc, Window::default());
            assert!(matches!(e, End::Done), "{enc:?}");
            let mut expect = enc.bom().to_vec();
            encode(enc, &want, &mut expect).unwrap();
            assert!(out == expect, "{enc:?}: output differs");
            assert!(k > 1000, "{enc:?}: only {k} value lines");
        }
    }

    /// Detectors with one custom literal `acme` (prefix `ACME`), whose text is also
    /// the letters of its own tokens.
    fn dets_with_literal() -> Detectors {
        let info = crate::detect::DetInfo {
            category: "acme".into(),
            prefix: "ACME".into(),
            priority: 100,
            fold: true,
            entity: None,
            builtin: false,
        };
        let lit = crate::detect::Literal {
            text: "acme".into(),
            det: 0,
            bounded: false,
        };
        Detectors::new(&opts(), vec![info], vec![], vec![lit])
    }

    fn check_with(d: &Detectors, text: &str, win: Window) -> Vec<(usize, String)> {
        let k = KnownSet::default();
        let engine = Engine {
            dets: d,
            known: vec![&k],
            structured: false,
            dns: None,
        };
        let mut found = Vec::new();
        let mut scratch = Scratch {
            window: win,
            ..Scratch::default()
        };
        let mut sink = |l: usize, c: &str| {
            found.push((l, c.to_string()));
            Ok(())
        };
        let end = scrub(
            &engine,
            Source::Bytes(text.as_bytes()),
            Enc::Utf8,
            Mode::Check(&mut sink),
            &mut std::io::sink(),
            &mut Uses::default(),
            false,
            &mut scratch,
        );
        assert!(matches!(end, Ok(End::Done)));
        found
    }

    #[test]
    fn a_window_is_never_cut_inside_a_token() {
        // audit 3 B2: a cut right after a token's `<` let the next window match the
        // literal inside the token's letters, in strip and in verify
        let d = dets_with_literal();
        let tokens = "<ACME_1>".repeat(400);
        let words = "acme<ACME_1>".repeat(300);
        let want = "<ACME_1>".repeat(600);
        for block in [64, 65, 67, 71, 100, 257] {
            let win = Window {
                block,
                carry: 96,
                max: 1 << 20,
                hits: WINDOW_HITS,
            };
            let found = check_with(&d, &tokens, win);
            assert!(found.is_empty(), "block {block}: {found:?}");
            let (e, out, _) = run_with(&d, &words, win);
            assert!(matches!(e, End::Done));
            assert_eq!(out, want, "block {block}");
            let found = check_with(&d, &out, win);
            assert!(found.is_empty(), "block {block}: {found:?}");
        }
        // the cut rule itself: never after an opening bracket followed by a token letter
        assert_eq!(
            cut_point("\nab <ACME_1> cd", 1, 6, &mut [], CutRule::Any),
            Some(4)
        );
        assert_eq!(cut_point("\n<<A", 1, 3, &mut [], CutRule::Any), Some(2));
        assert_eq!(cut_point("\nx{B_1}", 1, 3, &mut [], CutRule::Any), None);
        assert_eq!(cut_point("\nx<a", 1, 3, &mut [], CutRule::Any), Some(3));
    }

    /// Where the last END marker starts, by the detector's own pattern.
    fn last_end_by_regex(text: &str) -> Option<u64> {
        let d = dets();
        let re = d.key_end().expect("key detector on");
        let mut last = None;
        let mut pos = 0;
        while let Some(m) = re.find_at(text, pos) {
            last = Some(m.start() as u64);
            pos = m.start() + 1;
        }
        last
    }

    #[test]
    fn the_last_end_marker_is_found_in_one_pass_at_any_read_size() {
        // audit 3 B4: same answer as the pattern, whatever the reads, and the text kept
        // between reads is bounded
        let end = marker("END");
        let pieces = [
            end.as_str(),
            "-----END ",
            "RSA ",
            "PRIVATE KEY-----",
            "PRIVATE KEY",
            "-",
            "--",
            " ",
            "AB12 ",
            "\u{e9}",
            "\n",
            "x",
        ];
        let mut seed: u64 = 7;
        let mut next = |n: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % n
        };
        for _ in 0..300 {
            let len = 1 + next(12);
            let text: String = (0..len).map(|_| pieces[next(pieces.len())]).collect();
            let want = last_end_by_regex(&text);
            for read in [1, 2, 3, 5, 8, 17, 1 << 20] {
                let got = last_key_end_by(Source::Bytes(text.as_bytes()), Enc::Utf8, read);
                assert!(matches!(got, Ok(v) if v == want), "read {read}: {text:?}");
            }
        }
        // one long stretch of capitals, digits, spaces and dashes after a head: the
        // answer is still right, and only a few bytes are kept back between reads
        let long = format!("-----END {}", "AB CD-EF ".repeat(200_000));
        let mut ends = EndMarkers::default();
        let bytes = long.as_bytes();
        let mut kept = 0usize;
        let mut at = 0usize;
        while at < bytes.len() {
            let piece = &bytes[at..bytes.len().min(at + 4096)];
            let upto = piece.len().saturating_sub(EndMarkers::LOOKAHEAD);
            ends.feed(piece, upto);
            kept = kept.max(piece.len() - upto);
            at += upto.max(1);
        }
        assert_eq!(ends.last, None);
        assert!(kept <= EndMarkers::LOOKAHEAD);
        let with_tail = format!("{long}{}", "PRIVATE KEY-----");
        assert_eq!(
            last_key_end_by(Source::Bytes(with_tail.as_bytes()), Enc::Utf8, 4096).ok(),
            Some(None)
        );
    }

    #[test]
    fn cut_lands_after_space_outside_matches() {
        let buf = "\nabc def@x.com ghi jkl";
        let mut ext = vec![(5, 14)];
        assert_eq!(cut_point(buf, 1, 12, &mut ext, CutRule::Any), Some(5));
        assert_eq!(
            cut_point("\na1:a1:a1", 1, 9, &mut [], CutRule::Any),
            Some(7)
        );
        let mut none: Vec<(usize, usize)> = vec![];
        assert_eq!(cut_point(buf, 1, 20, &mut none, CutRule::Any), Some(19));
        assert_eq!(cut_point("\nabcdef", 1, 6, &mut none, CutRule::Any), None);
        assert_eq!(
            cut_point("\nab cd\nef gh", 1, 11, &mut none, CutRule::Line),
            Some(7)
        );
    }
}
