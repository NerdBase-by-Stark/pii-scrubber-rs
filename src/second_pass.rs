//! The second pass over already-scrubbed text (spec 11, chunk C6).
//!
//! The text is split into pieces of at most `max_chars` characters, cut at line ends
//! (a longer line is cut at the limit, never inside a token and never inside a value the
//! pass knows). Before each piece is sent it goes through the known-value rule once more
//! with every value the pass has added so far, so no request holds a known value. A cut
//! is chosen only once everything before it has been sent, so it sees every value the
//! model has flagged by then. A structured file (CSV, JSON, JSONL, a database's rows) is
//! reviewed as it reads, with its strings and quoted fields decoded, so a value is one
//! text however the file writes it; and in every piece, and where a long line is cut, a
//! known value is also looked for as JSON escapes or doubled quotes would write it, with
//! the matcher `strip` and `verify` use, but at any depth (rulings R35 b and R36).
//! The model only flags: each candidate in
//! its reply is checked against the piece, and the ones that pass become `<LLM_n>`
//! tokens in the shared map, which makes them known values for the rest of the run,
//! for later runs and for verify.
//!
//! This module holds no network code. The model is anything that implements
//! [`Model`]; only `piiscrub-rs-llm` (cargo feature `llm`) provides one that talks HTTP.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::decoded;
use crate::encoding::{Decoder, Enc};
use crate::engine::{self, KnownHit, KnownSet};
use crate::error::{Error, Result};
use crate::interrupt;
use crate::spelling::{self, Look};
use crate::structured::Kind;
use crate::text::floor_boundary;
use crate::vault::{Eid, Vault};

/// Category and token prefix of the values the pass adds (spec 11).
pub const CATEGORY: &str = "llm";
pub const PREFIX: &str = "LLM";
/// Most candidates kept from one reply (spec 11).
pub const MAX_KEPT: usize = 200;
/// Shortest candidate kept, in characters (spec 11).
const MIN_CHARS: usize = 3;
/// Characters of a reply read for candidates; anything after them is ignored.
pub const REPLY_CHARS: usize = 16_384;
/// Bytes past a cut searched for a token the cut would split. A longer one (a custom
/// rule's name can be of any length) is still never cut: a cut inside its text moves
/// back to its bracket (`long_cut`).
const TOKEN_WINDOW: usize = 1024;
/// Readings of one piece searched for a known value in another spelling. Ordinary text
/// has one or a few; a piece with more is not sent.
const READINGS: usize = 32;
/// Escapes of escapes are followed this deep in a request: past `READINGS` in any case.
const DEEP: usize = 64;
/// The most characters JSON takes for one, in a string of a string (`known_tail`).
const SPELLED: usize = 7;
/// Bytes of a line kept ahead of a cut, so that window is always there.
const LOOKAHEAD: usize = 4 * TOKEN_WINDOW;

/// A model that reviews one piece of scrubbed text.
pub trait Model {
    /// Send one piece. `Ok` holds the model's reply text (candidates, one per line,
    /// or `NONE`); `Err` says why the call failed. One call is one request: a failed
    /// call is never retried or redirected.
    fn ask(&mut self, piece: &str) -> std::result::Result<String, String>;
}

/// The pass over one run. It stops at the first failed model call.
pub struct SecondPass {
    /// Dropped when the pass ends, and with it anything the model held (a key).
    model: Option<Box<dyn Model>>,
    max_chars: usize,
    strict: bool,
    failed: Option<String>,
    /// The map's size when the pass began; entries from there on are the pass's own.
    start: usize,
    /// What the map held then: the text to review holds none of these as verify reads
    /// it, but a log can hold one inside a line of JSON, say.
    before: KnownSet,
    known: KnownSet,
    /// What flagged values with escapes read as (`learn_readings`), as values of a map of
    /// their own, and the entry each one stands for.
    read_values: Vault,
    reads_as: KnownSet,
    reads_as_eid: Vec<Eid>,
    requests: u64,
    kept: u64,
    /// The text read next goes on with a token-shaped run that an earlier cut skipped.
    in_run: bool,
}

/// Characters a piece counts for: each line its characters and one for its end
/// (spec 11 `max_chars`).
fn measure(s: &str) -> usize {
    s.chars().count() + usize::from(!s.is_empty() && !s.ends_with('\n'))
}

/// Tokens in `s` (complete ones only).
fn tokens_in(s: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    engine::token_regions(s, 0, s.len(), &mut out);
    out
}

/// A cut from the start of a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    /// Bytes to send.
    Send(usize),
    /// Bytes of a token-shaped run that starts the text; they are never sent. `open`
    /// when the run reaches the end of the text with no closing bracket, so it may go on
    /// in text not read yet.
    Skip { len: usize, open: bool },
}

/// Bytes a token holds between its brackets (the grammar in `engine`, loosened).
fn token_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'.'
}

/// Bytes at the start of `s` that go on with a token-shaped run begun before it: token
/// bytes, and the closing bracket after them.
fn run_rest(s: &str) -> usize {
    let n = s.bytes().take_while(|&b| token_byte(b)).count();
    n + usize::from(matches!(s.as_bytes().get(n), Some(b'>' | b'}')))
}

/// The cut of `line` (no line end before its end): at most `limit - 1` characters, so
/// the cut and its line end fit the limit; at the last white space in the second half of
/// that stretch when there is one; never inside a token or a run that could still be one.
/// A cut inside a run (token bytes after `<` or `{`, with no whole token in sight) moves
/// back to its bracket. A run that starts the line and is longer than the limit is
/// skipped to its end, or to the end of `line` when it goes on past it (such a run holds
/// nothing to review, and a part of it is never sent).
/// The work is bounded by the limit, [`TOKEN_WINDOW`] and the bytes a skipped run holds.
fn long_cut(line: &str, limit: usize) -> Cut {
    let max = limit.saturating_sub(1).max(1);
    let mut chars = line.char_indices();
    let half = chars.nth(max / 2).map_or(line.len(), |x| x.0);
    let mut at = match chars.nth(max - max / 2 - 1) {
        Some((i, _)) => i,
        None => return Cut::Send(line.len()),
    };
    if let Some(ws) = line[half..at].rfind(char::is_whitespace) {
        let ws = half + ws;
        at = ws + line[ws..].chars().next().map_or(1, char::len_utf8);
    }
    let mut w = (at + TOKEN_WINDOW).min(line.len());
    while !line.is_char_boundary(w) {
        w -= 1;
    }
    for (s, e) in tokens_in(&line[..w]) {
        if s < at && at < e {
            return if s > 0 {
                Cut::Send(s)
            } else {
                Cut::Skip {
                    len: e,
                    open: false,
                }
            };
        }
    }
    let bytes = line.as_bytes();
    let run = bytes[..at]
        .iter()
        .rev()
        .take_while(|&&b| token_byte(b))
        .count();
    match (at - run).checked_sub(1) {
        Some(0) if matches!(bytes[0], b'<' | b'{') => {
            let len = at + run_rest(&line[at..]);
            let closed = matches!(bytes[len - 1], b'>' | b'}');
            Cut::Skip {
                len,
                open: len == line.len() && !closed,
            }
        }
        Some(b) if matches!(bytes[b], b'<' | b'{') => Cut::Send(b),
        _ => Cut::Send(at),
    }
}

/// Bytes and characters of the first line of `s` (with its line end) when it fits in
/// `budget` by [`measure`]; reads no further than the budget.
fn line_within(s: &str, budget: usize) -> Option<(usize, usize)> {
    let mut n = 0;
    for (i, c) in s.char_indices() {
        n += 1;
        if n > budget {
            return None;
        }
        if c == '\n' {
            return Some((i + 1, n));
        }
    }
    (n < budget).then_some((s.len(), n))
}

/// The first part of `s` of at most `limit` (by [`measure`]): whole lines while they
/// fit, a longer line by [`long_cut`]. Only a skipped run can exceed it.
fn first_cut(s: &str, limit: usize) -> Cut {
    let mut cut = 0;
    let mut chars = 0;
    while cut < s.len() {
        match line_within(&s[cut..], limit - chars) {
            Some((len, n)) => {
                cut += len;
                chars += n;
            }
            None => break,
        }
    }
    if cut == 0 {
        return long_cut(s, limit);
    }
    Cut::Send(cut)
}

/// True when the piece holds a letter or digit outside tokens: otherwise there is
/// nothing for a model to flag and no request is made.
fn worth_sending(s: &str) -> bool {
    let regions = tokens_in(s);
    let mut pos = 0;
    for (a, b) in regions
        .iter()
        .copied()
        .chain(std::iter::once((s.len(), s.len())))
    {
        if s[pos..a].chars().any(char::is_alphanumeric) {
            return true;
        }
        pos = b;
    }
    false
}

/// Where `needle` first occurs in `s` without overlapping a token.
fn find_outside(s: &str, needle: &str, regions: &[(usize, usize)]) -> Option<usize> {
    let mut pos = 0;
    while let Some(k) = s[pos..].find(needle) {
        let (a, b) = (pos + k, pos + k + needle.len());
        if !regions.iter().any(|&(x, y)| a < y && x < b) {
            return Some(a);
        }
        pos = a + s[a..].chars().next().map_or(1, char::len_utf8);
    }
    None
}

/// The candidates of a reply that may be kept for `piece`, in reply order (spec 11):
/// at least three characters, a letter or digit, not a token, not allowlisted or well
/// known, and found in the piece outside tokens. At most [`MAX_KEPT`].
pub fn candidates(piece: &str, reply: &str, skip: &dyn Fn(&str, &str) -> bool) -> Vec<String> {
    let head: String = reply.chars().take(REPLY_CHARS).collect();
    let regions = tokens_in(piece);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in head.lines() {
        if out.len() >= MAX_KEPT {
            break;
        }
        let c = line.trim();
        if c.is_empty() || c.eq_ignore_ascii_case("none") || !seen.insert(c) {
            continue;
        }
        if c.chars().count() < MIN_CHARS
            || !c.chars().any(char::is_alphanumeric)
            || engine::is_token(c)
            || skip(CATEGORY, c)
            || find_outside(piece, c, &regions).is_none()
        {
            continue;
        }
        out.push(c.to_string());
    }
    out
}

impl SecondPass {
    pub fn new(model: Box<dyn Model>, max_chars: usize, strict: bool) -> Self {
        SecondPass {
            model: Some(model),
            max_chars: max_chars.max(1),
            strict,
            failed: None,
            start: 0,
            before: KnownSet::default(),
            known: KnownSet::default(),
            read_values: Vault::new(),
            reads_as: KnownSet::default(),
            reads_as_eid: Vec::new(),
            requests: 0,
            kept: 0,
            in_run: false,
        }
    }

    /// Mark where the pass begins in the map: what it adds from here on is applied to
    /// every later piece. `skip` says which entries are never known values, as for the
    /// run's own set.
    pub fn begin(&mut self, vault: &Vault, skip: &dyn Fn(&str, &str, bool) -> bool) {
        self.start = vault.len();
        self.before = KnownSet::build(vault, 0..self.start, skip);
        self.known = KnownSet::default();
        self.read_values = Vault::new();
        self.reads_as = KnownSet::default();
        self.reads_as_eid.clear();
    }

    /// The pass is over: drop the model and what it holds (spec 11, `--forget-key`).
    pub fn end(&mut self) {
        self.model = None;
    }

    /// Why the pass stopped early, when a model call failed.
    pub fn failure(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    /// `--llm-strict`: a failed call makes the run exit 11.
    pub fn strict(&self) -> bool {
        self.strict
    }

    /// Requests made and candidates kept so far.
    pub fn counts(&self) -> (u64, u64) {
        (self.requests, self.kept)
    }

    /// Review one staged output file, read as `enc`, piece by piece; with `view` it is a
    /// structured file, read decoded as verify reads it.
    pub fn review_file(
        &mut self,
        path: &Path,
        enc: Enc,
        view: Option<Kind>,
        vault: &mut Vault,
        skip: &dyn Fn(&str, &str) -> bool,
    ) -> Result<()> {
        if self.failed.is_some() {
            return Ok(());
        }
        self.in_run = false;
        let read_err = |e: std::io::Error| Error::io("cannot read", path, e);
        let mut f = File::open(path).map_err(read_err)?;
        let mut dec = Decoder::new(enc);
        let mut buf = vec![0u8; 1 << 20];
        let mut pending = String::new();
        let mut plain = view.map(decoded::Plain::new);
        let mut text = String::new();
        let mut piece = Piece::default();
        loop {
            interrupt::check()?;
            let n = f.read(&mut buf).map_err(read_err)?;
            if n == 0 {
                break;
            }
            text.clear();
            dec.decode(&buf[..n], &mut text)
                .map_err(|_| Error::Op(format!("cannot decode {}", path.display())))?;
            match &mut plain {
                Some(p) => p.feed(&text, &mut pending),
                None => pending.push_str(&text),
            }
            self.feed(&mut pending, &mut piece, false, vault, skip)?;
            if self.failed.is_some() {
                return Ok(());
            }
        }
        dec.finish()
            .map_err(|_| Error::Op(format!("cannot decode {}", path.display())))?;
        if let Some(p) = &mut plain {
            p.end(&mut pending);
        }
        self.feed(&mut pending, &mut piece, true, vault, skip)?;
        self.flush(&mut piece, vault, skip)
    }

    /// Review a text held in memory (an extractor's scrubbed text).
    pub fn review_text(
        &mut self,
        text: &str,
        vault: &mut Vault,
        skip: &dyn Fn(&str, &str) -> bool,
    ) -> Result<()> {
        self.in_run = false;
        let mut pending = text.to_string();
        let mut piece = Piece::default();
        self.feed(&mut pending, &mut piece, true, vault, skip)?;
        self.flush(&mut piece, vault, skip)
    }

    /// Move whole lines (or cuts of a long line) from `pending` into pieces, sending
    /// each piece once the next line would not fit. A line with no end yet stays in
    /// `pending` until more of it is read, apart from the cuts [`Self::cut_long`] sends.
    fn feed(
        &mut self,
        pending: &mut String,
        piece: &mut Piece,
        last: bool,
        vault: &mut Vault,
        skip: &dyn Fn(&str, &str) -> bool,
    ) -> Result<()> {
        let mut start = 0;
        while self.failed.is_none() && start < pending.len() {
            let rest = &pending[start..];
            let (line, complete) = match rest.find('\n') {
                Some(p) => (&rest[..=p], true),
                None => (rest, last),
            };
            let off = self.cut_long(line, piece, vault, skip)?;
            if !complete {
                start += off;
                break;
            }
            self.take(&line[off..], piece, vault, skip)?;
            start += line.len();
        }
        if self.failed.is_some() {
            pending.clear();
        } else {
            pending.drain(..start);
        }
        Ok(())
    }

    /// Bytes of a line held back from cutting: a cut and the window [`long_cut`] reads
    /// past it, the longest value the pass knows (so a value that crosses a cut is seen
    /// whole), and room for one the reply to that cut may add (a value occurs in the
    /// piece it is flagged in, so it is at most `max_chars` characters long).
    fn hold(&self) -> usize {
        self.max_chars
            .saturating_mul(8)
            .saturating_add(LOOKAHEAD)
            .saturating_add(self.reach())
    }

    /// Send cuts of `line` while more than [`Self::hold`] of it is left after them, and
    /// return how many bytes were sent or skipped. The piece so far is sent first, so
    /// each cut is chosen with every value the model has flagged by then. A run skipped
    /// up to the end of what was held is skipped on into the next read, to its end.
    fn cut_long(
        &mut self,
        line: &str,
        piece: &mut Piece,
        vault: &mut Vault,
        skip: &dyn Fn(&str, &str) -> bool,
    ) -> Result<usize> {
        let mut off = 0;
        if self.in_run {
            off = run_rest(line);
            self.in_run = off == line.len() && !line.ends_with(['>', '}']);
        }
        while self.failed.is_none() && line.len() - off > self.hold() {
            self.flush(piece, vault, skip)?;
            let Some(cut) = self.clear_cut(line, off) else {
                // a value across the cut may go on in text not read yet
                break;
            };
            match cut {
                Cut::Send(len) => {
                    self.send(&line[off..off + len], vault, skip)?;
                    off += len;
                    off += self.known_tail(&line[..off], &line[off..]);
                }
                Cut::Skip { len, open } => {
                    off += len;
                    self.in_run = open;
                }
            }
        }
        Ok(off)
    }

    /// [`long_cut`] of `line[off..]`, moved so it never falls inside an escape or a value
    /// the pass knows, in any spelling: back to the start of a value that crosses it, or
    /// past the value when the value begins the cut (the known-value rule then replaces it
    /// whole). `None` when the line as read so far does not show whether one crosses it.
    fn clear_cut(&self, line: &str, off: usize) -> Option<Cut> {
        let len = match long_cut(&line[off..], self.max_chars) {
            Cut::Send(len) => len,
            skip => return Some(skip),
        };
        let at = spelling::whole_units(line, off, off + len);
        // a few bytes before the cut give the search its context
        let base = floor_boundary(line, off.saturating_sub(8));
        let mut ahead = self.reach().max(1);
        let hits = loop {
            let to = floor_boundary(line, at.saturating_add(ahead));
            let (hits, tail) = self.spans(&line[base..to], off - base, to - base);
            if base.saturating_add(tail) >= at {
                break hits;
            }
            if to == line.len() {
                return None;
            }
            // values there are written with more characters than they have
            ahead = ahead.saturating_mul(2);
        };
        for h in hits {
            let (s, e) = (base + h.start, base + h.end);
            if s < at && at < e {
                return Some(Cut::Send(if s > off { s - off } else { e - off }));
            }
        }
        Some(Cut::Send(at - off))
    }

    /// Bytes at the start of `after` that end a value the pass knows which begins in
    /// `before`. Such a value was flagged by the reply to the piece that ended with its
    /// first part, and that piece held the value whole elsewhere; its rest is not sent
    /// again (the copy replaces the whole value). A value is looked for up to
    /// [`SPELLED`] times as long as it is, which holds one written all in `\uXXXX`.
    fn known_tail(&self, before: &str, after: &str) -> usize {
        if self.reach() == 0 || before.is_empty() || after.is_empty() {
            return 0;
        }
        let reach = self.reach().saturating_mul(SPELLED).saturating_add(8);
        let a = floor_boundary(before, before.len().saturating_sub(reach));
        let a = spelling::whole_units(before, 0, a);
        let z = floor_boundary(after, reach);
        let ctx = format!("{}{}", &before[a..], &after[..z]);
        let b = before.len() - a;
        // a character cut off from its neighbours only gives context
        let from = if a > 0 {
            ctx.chars().next().map_or(0, char::len_utf8)
        } else {
            0
        };
        let to = if z < after.len() {
            ctx.len() - ctx.chars().next_back().map_or(0, char::len_utf8)
        } else {
            ctx.len()
        };
        self.spans(&ctx, from, to)
            .0
            .into_iter()
            .find(|h| h.start < b && b < h.end)
            .map_or(0, |h| h.end - b)
    }

    /// Add one line (or cut of a line) to the piece, sending the piece first when the
    /// line would not fit; a line longer than the limit is sent by itself.
    fn take(
        &mut self,
        seg: &str,
        piece: &mut Piece,
        vault: &mut Vault,
        skip: &dyn Fn(&str, &str) -> bool,
    ) -> Result<()> {
        let n = seg.chars().count() + usize::from(!seg.ends_with('\n'));
        if n > self.max_chars {
            self.flush(piece, vault, skip)?;
            return self.send(seg, vault, skip);
        }
        if piece.chars + n > self.max_chars {
            self.flush(piece, vault, skip)?;
        }
        piece.text.push_str(seg);
        piece.chars += n - usize::from(!seg.ends_with('\n'));
        Ok(())
    }

    fn flush(
        &mut self,
        piece: &mut Piece,
        vault: &mut Vault,
        skip: &dyn Fn(&str, &str) -> bool,
    ) -> Result<()> {
        if !piece.text.is_empty() {
            let text = std::mem::take(&mut piece.text);
            piece.chars = 0;
            self.send(&text, vault, skip)?;
        }
        Ok(())
    }

    /// Apply the pass's values to `text`, cut it to the limit again if that made it
    /// longer, and ask the model about each piece in turn. The values are applied to
    /// what is left after every piece, so a value the last reply added is replaced
    /// before any later piece is cut or sent.
    fn send(
        &mut self,
        text: &str,
        vault: &mut Vault,
        skip: &dyn Fn(&str, &str) -> bool,
    ) -> Result<()> {
        let mut rest = text.to_string();
        while !rest.is_empty() && self.failed.is_none() {
            interrupt::check()?;
            let Some(mut t) = self.apply(vault, rest) else {
                self.failed = Some(
                    "a piece of text nests escapes too deeply to be made safe, so it was not sent"
                        .into(),
                );
                break;
            };
            let mut keep = true;
            rest = if measure(&t) > self.max_chars {
                let at = match first_cut(&t, self.max_chars) {
                    Cut::Send(len) => len,
                    // the text here ends at a line end, at the end of the input or at a
                    // cut that is never inside a run, so a run in it ends in it
                    Cut::Skip { len, .. } => {
                        keep = false;
                        len
                    }
                };
                t.split_off(at)
            } else {
                String::new()
            };
            if !keep || !worth_sending(&t) {
                continue;
            }
            let Some(model) = self.model.as_mut() else {
                break;
            };
            self.requests += 1;
            match model.ask(&t) {
                Err(why) => self.failed = Some(why),
                Ok(reply) => {
                    let before = vault.len();
                    let mut spelled = Vec::new();
                    for c in candidates(&t, &reply, skip) {
                        let eid = vault.resolve_plain(CATEGORY, PREFIX, &c, false);
                        self.kept += 1;
                        if spelling::has_unit(&c) {
                            spelled.push((c, eid));
                        }
                    }
                    if !spelled.is_empty() {
                        self.learn_readings(&spelled);
                    }
                    if vault.len() > before {
                        self.known =
                            KnownSet::build(vault, self.start..vault.len(), &|c, o, _| skip(c, o));
                        let tail = self.known_tail(&t, &rest);
                        rest.drain(..tail);
                    }
                }
            }
        }
        Ok(())
    }
}

impl SecondPass {
    /// `t` with every value of the map replaced by its token, in whatever spelling `t`
    /// holds it: a log can hold a line of JSON. A value too many costs the model a word and
    /// the copy nothing. Tokens are left as they are (spec 5.6) and nothing is minted.
    /// `None` when `t` has more than `READINGS` readings. Each turn puts a token in place of
    /// text that was none, so it ends.
    fn apply(&self, vault: &Vault, mut t: String) -> Option<String> {
        if self.reach() == 0 {
            return Some(t);
        }
        loop {
            let text = format!("\n{t}\n");
            let end = text.len() - 1;
            let mut n = 0;
            let mut tail = usize::MAX;
            let look = Look {
                reach: end,
                depth: DEEP,
                empty: [&self.known, &self.before, &self.reads_as]
                    .iter()
                    .any(|k| k.lone_quote),
            };
            if !spelling::readings_in(&text, (1, end), look, &mut tail, &mut |_| {
                n += 1;
                n <= READINGS
            }) {
                return None;
            }
            let (spans, _) = self.spans(&text, 1, end);
            if spans.is_empty() {
                return Some(t);
            }
            let mut out = String::with_capacity(t.len());
            let mut pos = 1;
            for h in spans {
                out.push_str(&text[pos..h.start]);
                out.push_str(&vault.entries[vault.current(h.eid) as usize].token);
                pos = h.end;
            }
            out.push_str(&text[pos..end]);
            t = out;
        }
    }

    /// Bytes of the longest value the pass looks for.
    fn reach(&self) -> usize {
        self.known
            .longest
            .max(self.before.longest)
            .max(self.reads_as.longest)
    }

    /// Whole-token occurrences of every value the pass knows within `text[from..to]`, in
    /// any spelling and in text order, as the known-value rule would replace them (spec
    /// 5.7, R36): tokens are left alone, and the text around the range decides where a
    /// value begins and ends. Also the place before which every value was seen whole when
    /// the text goes on after `to` (`spelling::readings_in`).
    fn spans(&self, text: &str, from: usize, to: usize) -> (Vec<KnownHit>, usize) {
        let mut tail = usize::MAX;
        if self.reach() == 0 {
            return (Vec::new(), tail);
        }
        let mut regions = Vec::new();
        engine::token_regions(text, from, to, &mut regions);
        let mut hits = Vec::new();
        // a piece is at most `max_chars` long, so its hits need no budget (spec 8.4 bounds
        // the stream's windows, not these pieces)
        let mut find = |sets: &[&KnownSet], hits: &mut Vec<KnownHit>| {
            for k in sets {
                k.raw_hits(text, from, to, hits, usize::MAX);
                k.hash_hits(text, from, to, &regions, None, hits, usize::MAX);
            }
            engine::spelled_hits(sets, text, (from, to), DEEP, hits, &mut tail, usize::MAX);
        };
        let mut others = Vec::new();
        find(&[&self.reads_as], &mut others);
        for h in &mut others {
            h.eid = self.reads_as_eid[h.eid as usize];
        }
        find(&[&self.known, &self.before], &mut hits);
        hits.extend(others);
        hits.retain(|h| h.start >= from && h.end <= to);
        if hits.is_empty() {
            return (hits, tail);
        }
        (engine::select_known(text, &mut hits, &regions), tail)
    }

    /// Values as they read where the model flagged them with their escapes, as a log writes
    /// them: a structured file shows the model the second form.
    fn learn_readings(&mut self, flagged: &[(String, Eid)]) {
        for (c, eid) in flagged {
            let mut tail = usize::MAX;
            let look = Look {
                reach: c.len(),
                depth: DEEP,
                empty: true,
            };
            spelling::readings_in(c, (0, c.len()), look, &mut tail, &mut |r| {
                let t = &r.text[r.start..r.end];
                if t.chars().count() >= MIN_CHARS {
                    let before = self.read_values.len();
                    self.read_values.resolve_plain(CATEGORY, PREFIX, t, false);
                    if self.read_values.len() > before {
                        self.reads_as_eid.push(*eid);
                    }
                }
                true
            });
        }
        let n = self.read_values.len();
        self.reads_as = KnownSet::build(&self.read_values, 0..n, &|_, _, _| false);
    }
}

#[derive(Default)]
struct Piece {
    text: String,
    chars: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_piece_with_too_many_readings_is_not_sent_and_counts_as_a_failed_call() {
        // each unit nests one kind of spelling in the other, so the ways to read it grow
        let mut s = String::from("\"");
        for k in 0..16 {
            s = if k % 2 == 0 {
                s.replace('\\', "\\\\").replace('"', "\\\"")
            } else {
                s.replace('"', "\"\"")
            };
        }
        let deep: String = (0..6).map(|k| s.repeat(k + 1) + "x").collect();
        let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let fake = Fake {
            words: vec!["ProjQuillon".into()],
            sent: sent.clone(),
            fail_at: None,
        };
        let mut p = SecondPass::new(Box::new(fake), 1 << 20, false);
        let mut v = Vault::new();
        p.begin(&v, &|_, _, _| false);
        let no_skip = |_: &str, _: &str| false;
        p.review_text("about ProjQuillon\n", &mut v, &no_skip)
            .unwrap();
        p.review_text(&deep, &mut v, &no_skip).unwrap();
        assert_eq!(sent.borrow().len(), 1);
        assert!(p.failure().is_some_and(|w| w.contains("not sent")));
    }

    /// A stand-in model: flags every listed word the piece holds, and records what it
    /// was sent; fails from call number `fail_at` on.
    struct Fake {
        words: Vec<String>,
        sent: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
        fail_at: Option<usize>,
    }

    impl Model for Fake {
        fn ask(&mut self, piece: &str) -> std::result::Result<String, String> {
            let mut sent = self.sent.borrow_mut();
            sent.push(piece.to_string());
            if self.fail_at.is_some_and(|k| sent.len() >= k) {
                return Err("connection refused".into());
            }
            let found: Vec<&str> = self
                .words
                .iter()
                .filter(|w| piece.contains(w.as_str()))
                .map(String::as_str)
                .collect();
            Ok(if found.is_empty() {
                "NONE".into()
            } else {
                found.join("\n")
            })
        }
    }

    fn no_skip(_: &str, _: &str) -> bool {
        false
    }

    fn pass(
        words: &[&str],
        max: usize,
        fail_at: Option<usize>,
    ) -> (SecondPass, std::rc::Rc<std::cell::RefCell<Vec<String>>>) {
        let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let fake = Fake {
            words: words.iter().map(|w| w.to_string()).collect(),
            sent: sent.clone(),
            fail_at,
        };
        (SecondPass::new(Box::new(fake), max, false), sent)
    }

    #[test]
    fn pieces_stay_within_the_limit_and_cover_the_text() {
        let text: String = (0..200)
            .map(|i| format!("line {i:03} about the thing <IP_{i}> here\n"))
            .collect();
        let (mut p, sent) = pass(&[], 300, None);
        let mut v = Vault::new();
        p.begin(&v, &|_, _, _| false);
        p.review_text(&text, &mut v, &no_skip).unwrap();
        let sent = sent.borrow();
        assert!(sent.len() > 10);
        assert!(
            sent.iter().all(|s| measure(s) <= 300),
            "a piece over the limit"
        );
        assert_eq!(sent.concat(), text, "pieces must cover the text in order");
    }

    #[test]
    fn a_long_line_is_cut_at_the_limit_never_inside_a_token() {
        let mut line = String::new();
        for i in 0..400 {
            line.push_str(&format!("word{i} <DEV0001.HOST_{i}> "));
        }
        line.push('\n');
        for max in [7usize, 40, 333, 1000] {
            let (mut p, sent) = pass(&[], max, None);
            let mut v = Vault::new();
            p.begin(&v, &|_, _, _| false);
            p.review_text(&line, &mut v, &no_skip).unwrap();
            let sent = sent.borrow();
            for s in sent.iter() {
                // a token is never split: every '<' in a piece starts a whole token
                assert_eq!(s.matches('<').count(), tokens_in(s).len(), "{max}: {s:?}");
                assert!(measure(s) <= max || !worth_sending(s), "{max}: {s:?}");
            }
        }
    }

    /// A token-shaped text far longer than [`TOKEN_WINDOW`]: `<A`, `n` times `B`, and
    /// `_1>` when `closed`.
    fn long_run(open: char, n: usize, closed: bool) -> String {
        let close = if open == '<' { '>' } else { '}' };
        let mut r = format!("{open}A{}", "B".repeat(n));
        if closed {
            r.push_str("_1");
            r.push(close);
        }
        r
    }

    /// No sent piece holds a part of a long run (its text is the only place with `BB`,
    /// `<A`, `{A` or `1>`), every `<` or `{` in a sent piece starts a whole token, and
    /// the sent pieces are the text without the runs, in order: so the skipped cuts are
    /// exactly the runs.
    fn assert_runs_withheld(sent: &[String], text: &str, runs: &[String], ctx: &str) {
        for (k, s) in sent.iter().enumerate() {
            let head: String = s.chars().take(60).collect();
            assert_eq!(
                s.matches(['<', '{']).count(),
                tokens_in(s).len(),
                "{ctx}: request {k} holds a bracket that starts no token: {head:?}"
            );
            for part in ["BB", "<A", "{A", "1>", "1}"] {
                assert!(
                    !s.contains(part),
                    "{ctx}: request {k} holds {part:?} of a long run: {head:?}"
                );
            }
        }
        let mut rest = text.to_string();
        for r in runs {
            rest = rest.replacen(r.as_str(), "", 1);
        }
        assert!(
            sent.concat() == rest,
            "{ctx}: sent and skipped cuts do not cover the text in order"
        );
    }

    #[test]
    fn a_long_token_shaped_text_in_a_line_is_never_sent_in_parts() {
        let words: String = (0..40).map(|i| format!("word{i} <IP_7> ")).collect();
        for (open, closed) in [('<', true), ('{', true), ('<', false)] {
            let run = long_run(open, 3000, closed);
            assert!(run.len() > TOKEN_WINDOW);
            let text = format!("{words}{run} tail words here\nnext line\n");
            for max in [40usize, 300, 1000] {
                let (mut p, sent) = pass(&[], max, None);
                let mut v = Vault::new();
                p.begin(&v, &|_, _, _| false);
                p.review_text(&text, &mut v, &no_skip).unwrap();
                let sent = sent.borrow();
                assert!(sent.iter().all(|s| measure(s) <= max), "{max}");
                let ctx = format!("{open} closed={closed} max={max}");
                assert_runs_withheld(&sent, &text, std::slice::from_ref(&run), &ctx);
            }
        }
    }

    #[test]
    fn a_long_token_shaped_text_that_starts_a_line_is_skipped_whole() {
        for (open, closed) in [('<', true), ('{', true), ('<', false)] {
            let run = long_run(open, 3000, closed);
            let text = format!("first line\n{run} tail words here and more\n{run}");
            for max in [40usize, 300, 1000] {
                let (mut p, sent) = pass(&[], max, None);
                let mut v = Vault::new();
                p.begin(&v, &|_, _, _| false);
                p.review_text(&text, &mut v, &no_skip).unwrap();
                let sent = sent.borrow();
                assert!(sent.iter().all(|s| measure(s) <= max), "{max}");
                let ctx = format!("{open} closed={closed} max={max}");
                assert_runs_withheld(&sent, &text, &[run.clone(), run.clone()], &ctx);
            }
        }
    }

    #[test]
    fn a_token_shaped_text_longer_than_what_is_held_is_never_sent_in_parts() {
        let dir = std::env::temp_dir().join(format!("piiscrub-second-run-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("runs.txt");
        // longer than one read (1 MiB), so the run goes on across reads
        let closed = long_run('<', 3 << 20, true);
        let open = long_run('{', 3 << 20, false);
        let words: String = (0..400).map(|i| format!("w{i} <IP_7> ")).collect();
        let text = format!("{words}{closed} after the run {words}\n{words}{open}");
        std::fs::write(&path, &text).unwrap();
        for max in [300usize, 8000] {
            let (mut p, sent) = pass(&[], max, None);
            assert!(closed.len() > p.hold());
            let mut v = Vault::new();
            p.begin(&v, &|_, _, _| false);
            p.review_file(&path, Enc::Utf8, None, &mut v, &no_skip)
                .unwrap();
            let sent = sent.borrow();
            assert!(sent.len() > 2, "{max}");
            assert!(sent.iter().all(|s| measure(s) <= max), "{max}");
            let ctx = format!("file max={max}");
            assert_runs_withheld(&sent, &text, &[closed.clone(), open.clone()], &ctx);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn long_cut_moves_back_to_the_bracket_of_a_run_with_no_end_in_sight() {
        let run = long_run('<', 3000, true);
        let line = format!("ab cd {run} ef");
        assert_eq!(long_cut(&line, 50), Cut::Send(6));
        assert_eq!(
            long_cut(&line[6..], 50),
            Cut::Skip {
                len: run.len(),
                open: false
            }
        );
        let cut = long_cut(&run[..2000], 50);
        assert_eq!(
            cut,
            Cut::Skip {
                len: 2000,
                open: true
            }
        );
        assert_eq!(run_rest(&run[2000..]), run.len() - 2000);
        assert_eq!(run_rest("B_1> tail"), 4);
        assert_eq!(run_rest(" tail"), 0);
    }

    #[test]
    fn flagged_values_become_tokens_and_are_never_sent_again() {
        let text = "alpha ProjQuill meets beta\nnothing here\nlater ProjQuill again\n\
                    and ProjQuill once more\n";
        let (mut p, sent) = pass(&["ProjQuill"], 30, None);
        let mut v = Vault::new();
        p.begin(&v, &|_, _, _| false);
        p.review_text(text, &mut v, &no_skip).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(&*v.entries[0].token, "<LLM_1>");
        assert_eq!(v.category(&v.entries[0]), "llm");
        let sent = sent.borrow();
        let first = sent.iter().position(|s| s.contains("ProjQuill")).unwrap();
        assert!(
            sent[first + 1..].iter().all(|s| !s.contains("ProjQuill")),
            "a known value was sent again: {sent:?}"
        );
        assert!(sent[first + 1..].iter().any(|s| s.contains("<LLM_1>")));
    }

    #[test]
    fn candidates_are_checked_against_the_piece() {
        let piece = "user Anna at <HOST_1> said hello\n";
        let reply = "Anna\n  Anna  \nNONE\nab\n<HOST_1>\nHOST_1\n---\nBob\nsaid hello\n";
        assert_eq!(
            candidates(piece, reply, &no_skip),
            vec!["Anna".to_string(), "said hello".to_string()]
        );
        let allow = |_: &str, v: &str| v == "Anna";
        assert_eq!(
            candidates(piece, reply, &allow),
            vec!["said hello".to_string()]
        );
        let many: String = (0..500).map(|i| format!("w{i:03}\n")).collect();
        let text: String = (0..500).map(|i| format!("w{i:03} ")).collect();
        assert_eq!(candidates(&text, &many, &no_skip).len(), MAX_KEPT);
    }

    #[test]
    fn the_pass_stops_at_the_first_failed_call() {
        let text: String = (0..50).map(|i| format!("line {i} text\n")).collect();
        let (mut p, sent) = pass(&[], 30, Some(2));
        let mut v = Vault::new();
        p.begin(&v, &|_, _, _| false);
        p.review_text(&text, &mut v, &no_skip).unwrap();
        p.review_text(&text, &mut v, &no_skip).unwrap();
        assert_eq!(sent.borrow().len(), 2);
        assert_eq!(p.failure(), Some("connection refused"));
    }

    #[test]
    fn pieces_of_only_tokens_are_not_sent() {
        let (mut p, sent) = pass(&[], 100, None);
        let mut v = Vault::new();
        p.begin(&v, &|_, _, _| false);
        p.review_text("<IP_1> <IP_2>\n  \n<EMAIL_3>\n", &mut v, &no_skip)
            .unwrap();
        assert!(sent.borrow().is_empty());
    }

    #[test]
    fn a_file_of_one_endless_line_is_cut_while_it_is_read() {
        let dir = std::env::temp_dir().join(format!("piiscrub-second-long-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("one-line.txt");
        let text: String = (0..60_000).map(|i| format!("w{i} <IP_{i}> ")).collect();
        std::fs::write(&path, &text).unwrap();
        let (mut p, sent) = pass(&[], 1000, None);
        let mut v = Vault::new();
        p.begin(&v, &|_, _, _| false);
        let t0 = std::time::Instant::now();
        p.review_file(&path, Enc::Utf8, None, &mut v, &no_skip)
            .unwrap();
        let took = t0.elapsed();
        let _ = std::fs::remove_dir_all(&dir);
        let sent = sent.borrow();
        assert!(sent.iter().all(|s| measure(s) <= 1000));
        assert_eq!(sent.concat(), text);
        assert!(took.as_secs() < 30, "{took:?} for {} bytes", text.len());
    }

    /// Every four-character stretch of `v`: a request holding one holds part of `v`.
    fn parts_of(v: &str) -> Vec<String> {
        let c: Vec<char> = v.chars().collect();
        c.windows(4).map(|w| w.iter().collect()).collect()
    }

    /// Once a request has shown the model a value, no later request may hold any part
    /// of it (spec 11: a piece is sent only after the known-value rule).
    fn assert_never_sent_again(sent: &[String], values: &[&str]) {
        for v in values {
            let first = sent
                .iter()
                .position(|s| s.contains(v))
                .unwrap_or_else(|| panic!("{v} was never sent"));
            for (k, s) in sent.iter().enumerate().skip(first + 1) {
                for part in parts_of(v) {
                    assert!(
                        !s.contains(&part),
                        "request {k} of {} holds {part:?} of {v:?}, flagged in request {first}",
                        sent.len()
                    );
                }
            }
        }
    }

    #[test]
    fn a_flagged_value_is_never_cut_in_two_on_a_line_longer_than_one_read() {
        let dir = std::env::temp_dir().join(format!("piiscrub-second-cut-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("long.txt");
        let (two, one) = ("Marta Quillfeather", "QQmartaquillfeatherQQ");
        let mut text = format!("intro {two} and {one}\n");
        // a line over 2 MiB, so it straddles reads: white space to cut at
        for i in 0..90_000 {
            text.push_str(&format!("w{i} {two} "));
        }
        text.push('\n');
        // a last line with no line end and no white space at all
        for i in 0..30_000 {
            text.push_str(&format!("a{i}-{one}-"));
        }
        assert!(text.len() > 3 << 20);
        std::fs::write(&path, &text).unwrap();
        for max in [300usize, 8000] {
            let (mut p, sent) = pass(&[two, one], max, None);
            let mut v = Vault::new();
            p.begin(&v, &|_, _, _| false);
            p.review_file(&path, Enc::Utf8, None, &mut v, &no_skip)
                .unwrap();
            let sent = sent.borrow();
            assert!(sent.len() > 100, "{max}: {} requests", sent.len());
            assert!(sent.iter().all(|s| measure(s) <= max), "{max}");
            assert_eq!(v.len(), 2, "{max}");
            assert_never_sent_again(&sent, &[two, one]);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_value_flagged_part_way_through_a_long_line_is_replaced_in_the_rest_of_it() {
        let two = "Marta Quillfeather";
        let mut line = String::from("start ");
        for i in 0..150 {
            line.push_str(&format!("w{i} {two} x "));
        }
        line.push('\n');
        for max in [64usize, 97, 300] {
            let (mut p, sent) = pass(&[two], max, None);
            let mut v = Vault::new();
            p.begin(&v, &|_, _, _| false);
            p.review_text(&line, &mut v, &no_skip).unwrap();
            let sent = sent.borrow();
            assert!(sent.iter().all(|s| measure(s) <= max), "{max}");
            assert_never_sent_again(&sent, &[two]);
        }
    }

    #[test]
    fn a_file_is_read_in_its_own_encoding() {
        let dir = std::env::temp_dir().join(format!("piiscrub-second-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("u16.txt");
        let mut bytes = vec![0xFF, 0xFE];
        for u in "caf\u{e9} ProjQuill\n".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(&path, &bytes).unwrap();
        let (mut p, sent) = pass(&["ProjQuill"], 100, None);
        let mut v = Vault::new();
        p.begin(&v, &|_, _, _| false);
        p.review_file(&path, Enc::Utf16Le, None, &mut v, &no_skip)
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(sent.borrow().as_slice(), ["caf\u{e9} ProjQuill\n"]);
        assert_eq!(v.len(), 1);
    }
}
