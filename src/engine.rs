//! Choosing spans and handing out tokens (spec 5.2, 5.6, 5.7, 5.8).
//!
//! Detection ("what does this text contain") is kept apart from minting ("which
//! token does each value get"), so a later chunk can run the first part on several
//! cores and keep the second in walk order (spec 20.2, design note for C1).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use regex::Regex;

use crate::canon;
use crate::detect::{self, BEARER_MIN, Cand, Detectors, Ends};
use crate::jsontext::{DEPTH, Json};
use crate::notation;
use crate::spelling::{self, Look, Reading};
use crate::tail;
use crate::text;
use crate::vault::{Eid, Vault};

fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[<{][A-Z0-9][A-Z0-9_]*(?:\.[A-Z0-9][A-Z0-9_]*)?_[0-9]+[>}]")
            .expect("token grammar")
    })
}

fn brackets_match(t: &str) -> bool {
    matches!(
        (t.as_bytes().first(), t.as_bytes().last()),
        (Some(b'<'), Some(b'>')) | (Some(b'{'), Some(b'}'))
    )
}

/// True when `s` is exactly one of the tool's tokens, in either form.
pub fn is_token(s: &str) -> bool {
    token_re()
        .find(s)
        .is_some_and(|m| m.start() == 0 && m.end() == s.len())
        && brackets_match(s)
}

/// Token-shaped text in `text[from..to]`, which no detector may touch (spec 5.6).
pub fn token_regions(text: &str, from: usize, to: usize, out: &mut Vec<(usize, usize)>) {
    for m in token_re().find_iter(&text[..to]) {
        if m.start() >= from && brackets_match(m.as_str()) {
            out.push((m.start(), m.end()));
        }
    }
}

/// A span that will be replaced.
#[derive(Clone, Copy, Debug)]
pub struct Claim {
    pub start: usize,
    pub end: usize,
    pub kind: ClaimKind,
}

#[derive(Clone, Copy, Debug)]
pub enum ClaimKind {
    Detector { det: u16, piece: bool },
    Known(Eid),
}

fn overlaps_any(sorted: &[(usize, usize)], s: usize, e: usize) -> bool {
    let i = sorted.partition_point(|&(_, end)| end <= s);
    sorted.get(i).is_some_and(|&(start, _)| start < e)
}

/// A leftover piece that is a separator, not part of an identity (spec 5.2 rule 5):
/// no letter and no digit, where every non-ASCII character counts as a letter. An
/// unquoted login, credential or basic_auth value like this is never claimed (R32b). An
/// escape counts as what it gives: `\t` is a separator too.
pub fn is_separator(piece: &str) -> bool {
    let mut read = Cow::Borrowed(piece);
    for _ in 0..DEPTH {
        if read.contains('\\') {
            read = spelling::decode_json(&read).into();
        }
    }
    read.bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_alphanumeric())
}

/// A map entry that is never a known value (R32, R32b): a login, credential or
/// basic_auth entry, not an entity's, whose original holds no letter and no digit. As a
/// known value it would replace every brace, bracket or pipe of every later file. Such
/// an entry is kept when a map is read and written back, so its token stays the same
/// from run to run and an earlier copy can still be put back (R32c). Entries of custom
/// rules, the denylist and entities are untouched by this.
pub fn is_valueless(category: &str, original: &str, entity: bool) -> bool {
    !entity && matches!(category, "login" | "credential" | "basic_auth") && is_separator(original)
}

/// Spec 5.2: by priority, then length, then start, each candidate claims every part
/// of its span not already claimed. Token-shaped text counts as claimed from the
/// start, so it is never touched (5.6) while the rest of a value around it is still
/// replaced (5.2 rule 3). A leftover piece that is a separator carries nothing and is
/// left, except for credentials, logins, operator rules, denylist words and entity
/// identifiers, where punctuation can be part of the value (rule 5, R5).
pub fn select(
    dets: &Detectors,
    cands: &mut [Cand],
    regions: &[(usize, usize)],
    text: &str,
) -> Vec<Claim> {
    cands.sort_by(|a, b| {
        let pa = dets.infos[a.det as usize].priority;
        let pb = dets.infos[b.det as usize].priority;
        pb.cmp(&pa)
            .then((b.end - b.start).cmp(&(a.end - a.start)))
            .then(a.start.cmp(&b.start))
            .then(a.det.cmp(&b.det))
    });
    let mut claimed: BTreeMap<usize, usize> = regions.iter().copied().collect();
    let mut out = Vec::new();
    for c in cands.iter() {
        let mut cover: Vec<(usize, usize)> = claimed
            .range(..c.end)
            .rev()
            .take_while(|&(_, &e)| e > c.start)
            .map(|(&s, &e)| (s, e))
            .collect();
        cover.reverse();
        let mut pos = c.start;
        let mut pieces = Vec::new();
        for (s, e) in cover {
            if s > pos {
                pieces.push((pos, s));
            }
            pos = pos.max(e);
        }
        if pos < c.end {
            pieces.push((pos, c.end));
        }
        let whole = pieces.len() == 1 && pieces[0] == (c.start, c.end);
        let info = &dets.infos[c.det as usize];
        let every_piece = !info.builtin
            || matches!(
                info.category.as_str(),
                "credential" | "login" | "basic_auth"
            );
        for (s, e) in pieces {
            if !whole && !every_piece && is_separator(&text[s..e]) {
                continue;
            }
            claimed.insert(s, e);
            out.push(Claim {
                start: s,
                end: e,
                kind: ClaimKind::Detector {
                    det: c.det,
                    piece: !whole,
                },
            });
        }
    }
    out.sort_by_key(|c| c.start);
    out
}

// ---------------------------------------------------------------- known values (spec 5.7)

/// One known value: its entry and category, whether it is an entity's, whether letter
/// case is ignored, and where its original sits in the arena.
#[derive(Clone, Copy)]
struct Variant {
    eid: Eid,
    cat: u16,
    entity: bool,
    fold: bool,
    off: u32,
    len: u32,
}

/// The notation families of spec 5.4 by category: MAC, IPv4, IPv6 (see `notation`).
fn family(cat: &str) -> Option<usize> {
    ["mac", "ipv4", "ipv6"].iter().position(|f| *f == cat)
}

/// The longest IPv6 notation without a zone (`0000:...:ffff:255.255.255.255`).
const V6_TEXT_MAX: usize = 45;

/// Above this many values a set is matched through a hash table instead of an
/// automaton, which keeps a large vault's memory and start-up time low.
const AUTOMATON_MAX: usize = 16 * 1024;

/// The hash path tries every length up to the longest hashed value at each place a
/// value may start, so only values up to this many bytes (folded) are hashed; longer
/// ones go to the automaton, and the cost per byte stays bounded (spec 4.1).
const HASH_MAX_LEN: usize = 256;

/// Characters that split text into segments for the hash path; a value holding one is
/// always matched by the automaton.
fn segment_break(c: u8) -> bool {
    c.is_ascii_whitespace()
        || matches!(
            c,
            b'"' | b'\'' | b'<' | b'>' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b',' | b';'
        )
}

/// FNV-1a over ASCII-lowercased bytes (a folded text is lower case already).
fn fold_hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

use crate::hashindex::HashIndex;

/// Every known value as a whole-token pattern: originals in any letter case for the
/// categories that fold case (compared by `text::match_fold`), plus other notations of
/// MAC and IP addresses.
#[derive(Default)]
pub struct KnownSet {
    arena: Vec<u8>,
    /// Values sharing one folded text, best first (entity, then map order).
    groups: Vec<Vec<Variant>>,
    /// Groups matched by the automaton (small sets, or values with a segment break).
    ac: Option<AhoCorasick>,
    ac_groups: Vec<u32>,
    /// Groups matched through the hash table (large sets).
    hashed: HashIndex,
    lengths: Vec<bool>,
    /// MAC, IPv4 and IPv6 values by the address they name (`notation::Addr::hash`),
    /// stored as group times four plus family.
    addrs: HashIndex,
    families: [bool; 3],
    /// The longest zone of a known IPv6 value.
    zone_max: usize,
    /// Bytes the longest known value can take in the text (see
    /// `Detectors::longest_literal`).
    pub longest: usize,
    /// A value holds a quote that needs `spelling::Look::empty`.
    pub lone_quote: bool,
}

fn folds(cat: &str, entity: bool) -> bool {
    entity
        || matches!(
            cat,
            "email"
                | "mac"
                | "ptp_clockid"
                | "ipv6"
                | "fqdn"
                | "denylist"
                | "uuid"
                | "host"
                | "login"
        )
}

/// A whole-token occurrence of a known value: `[start, end)` and its entry.
#[derive(Clone, Copy, Debug)]
pub struct KnownHit {
    pub start: usize,
    pub end: usize,
    pub eid: Eid,
    /// Found in another reading of the text (`spelled_hits`): with an escape or a doubled
    /// quote in it, or right beside it.
    pub spelled: bool,
    /// In that reading the value begins, and ends, where no letter or digit goes on. The
    /// text as written says so itself (`KnownSelection::attempt`): either will do.
    pub open_before: bool,
    pub open_after: bool,
    /// The length of the escape right before the value: 2 in `\nann`. 0 when there is none,
    /// or it gives a letter or digit that joins the value.
    pub escape: u32,
}

impl KnownHit {
    fn plain(start: usize, end: usize, eid: Eid) -> Self {
        KnownHit {
            start,
            end,
            eid,
            spelled: false,
            open_before: false,
            open_after: false,
            escape: 0,
        }
    }
}

fn is_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

/// Occurrences of the values of `sets` in the other readings of `text[from..to]`
/// (`spelling`): spelled with JSON escapes or doubled quotes, or beside one. They are
/// places in the text as written, so what follows treats them as it treats any other.
/// `depth` and `tail` are those of `spelling::readings_in`. Stops, and returns false, once
/// `out` would hold more than `cap`.
pub fn spelled_hits(
    sets: &[&KnownSet],
    text: &str,
    (from, to): (usize, usize),
    depth: usize,
    out: &mut Vec<KnownHit>,
    tail: &mut usize,
    cap: usize,
) -> bool {
    let look = Look {
        reach: sets.iter().map(|k| k.longest).max().unwrap_or(0),
        depth,
        empty: sets.iter().any(|k| k.lone_quote),
    };
    if look.reach == 0 {
        return true;
    }
    let first = out.len();
    let mut found = Vec::new();
    let mut regions = Vec::new();
    let whole = spelling::readings_in(text, (from, to), look, tail, &mut |r| {
        found.clear();
        regions.clear();
        token_regions(&r.text, r.start, r.end, &mut regions);
        for k in sets {
            if !k.raw_hits(&r.text, r.start, r.end, &mut found, cap)
                || !k.hash_hits(&r.text, r.start, r.end, &regions, Some(r), &mut found, cap)
            {
                return false;
            }
        }
        out.extend(found.iter().filter(|h| r.touched(h.start, h.end)).map(|h| {
            let open_before = spelling::begins_at(&r.text, h.start, is_alnum);
            let escape = if open_before {
                r.escape_before(h.start)
            } else {
                0
            };
            let (start, end) = r.place(text, h.start, h.end);
            KnownHit {
                start,
                end,
                eid: h.eid,
                spelled: true,
                open_before,
                open_after: !text::char_at(&r.text, h.end).is_some_and(is_alnum)
                    || r.ends_in_pair(h.end),
                escape: escape as u32,
            }
        }));
        out.len() < cap
    });
    // one place can be found in several readings that say the same of it
    let mut seen = std::collections::HashSet::new();
    let mut i = 0;
    out.retain(|h| {
        i += 1;
        i <= first || seen.insert((h.start, h.end, h.open_before, h.open_after, h.escape))
    });
    whole
}

impl KnownSet {
    /// Build from the entries `range` of the map. `skip(category, original, entity)`
    /// leaves out the entries that are never known values (`Prepared::known_skip`).
    pub fn build(
        vault: &Vault,
        range: std::ops::Range<usize>,
        skip: &dyn Fn(&str, &str, bool) -> bool,
    ) -> Self {
        let mut ks = KnownSet::default();
        let mut by_text = HashIndex::default();
        // entity entries win over plain ones (spec 5.7 rule 6), then map order
        let ents = range.clone().filter(|&i| vault.entries[i].entity.is_some());
        let plain = range.clone().filter(|&i| vault.entries[i].entity.is_none());
        for i in ents.chain(plain) {
            let e = &vault.entries[i];
            let Some(orig) = e.original.as_str() else {
                continue;
            };
            let cat = vault.category(e);
            // a login or credential with no letter and no digit is never a known value
            // (R32b): a quoted `{`, or the `$$$` piece of a password, is replaced where
            // it stood, not everywhere
            if is_valueless(cat, orig, e.entity.is_some()) || skip(cat, orig, e.entity.is_some()) {
                continue;
            }
            let v = Variant {
                eid: i as Eid,
                cat: e.cat,
                entity: e.entity.is_some(),
                fold: folds(cat, e.entity.is_some()),
                off: ks.arena.len() as u32,
                len: orig.len() as u32,
            };
            ks.arena.extend_from_slice(orig.as_bytes());
            let folded = text::match_fold(orig);
            let h = fold_hash(folded.as_bytes());
            let existing = by_text.candidates(h).find(|&g| {
                let f = ks.groups[g as usize][0];
                text::fold_eq(ks.text(f), orig)
            });
            let g = match existing {
                Some(g) => g,
                None => {
                    ks.groups.push(Vec::new());
                    let g = (ks.groups.len() - 1) as u32;
                    by_text.insert(h, g);
                    g
                }
            };
            ks.groups[g as usize].push(v);
            if let Some(f) = family(cat)
                && let Some(a) = notation::addr_of(f, orig)
            {
                ks.addrs.insert(a.hash(), g * 4 + f as u32);
                ks.families[f] = true;
                if let notation::Addr::V6(_, Some(z)) = a {
                    ks.zone_max = ks.zone_max.max(z.len());
                }
            }
            ks.longest = ks.longest.max(3 * folded.len());
            ks.lone_quote |= spelling::has_lone_quote(orig);
        }
        if ks.families[2] {
            // another notation of a known IPv6 value can be longer than the value
            ks.longest = ks.longest.max(V6_TEXT_MAX + 1 + ks.zone_max);
        }
        let large = ks.groups.len() > AUTOMATON_MAX;
        let mut pats: Vec<Vec<u8>> = Vec::new();
        for (g, vars) in ks.groups.iter().enumerate() {
            let folded = text::match_fold(ks.text(vars[0])).into_owned();
            let f = folded.as_bytes();
            if large && f.len() <= HASH_MAX_LEN && !f.iter().any(|&c| segment_break(c)) {
                ks.hashed.insert(fold_hash(f), g as u32);
                if ks.lengths.len() <= f.len() {
                    ks.lengths.resize(f.len() + 1, false);
                }
                ks.lengths[f.len()] = true;
            } else {
                pats.push(folded.into_bytes());
                ks.ac_groups.push(g as u32);
            }
        }
        if !pats.is_empty() {
            ks.ac = Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    // a DFA's build time grows with the square of a long repetitive value
                    .kind(Some(AhoCorasickKind::ContiguousNFA))
                    .build(&pats)
                    .expect("known-value automaton"),
            );
        }
        ks
    }

    /// True when part of the set is matched through the hash table; a stream window is
    /// then cut only at a segment break, which such a value never holds.
    pub fn hashed(&self) -> bool {
        !self.hashed.is_empty()
    }

    /// The original text of a value.
    fn text(&self, v: Variant) -> &str {
        std::str::from_utf8(&self.arena[v.off as usize..(v.off + v.len) as usize])
            .expect("originals are whole strings")
    }

    /// The entry of group `g` that `found` stands for: an entity's, else the first in map
    /// order (spec 5.7 rule 6). A map can hold several spellings of one value as entries
    /// of one category; a spelling it holds is that entry's (spec 5.4 rule 1), and any
    /// other spelling is the first one's.
    fn pick(&self, g: u32, found: &str) -> Option<Eid> {
        let vars = &self.groups[g as usize];
        let first = vars.iter().find(|v| {
            let orig = self.text(**v);
            if v.fold {
                text::fold_eq(orig, found)
            } else {
                orig == found
            }
        })?;
        if first.entity || vars.len() == 1 {
            return Some(first.eid);
        }
        let own = vars
            .iter()
            .find(|v| !v.entity && v.cat == first.cat && self.text(**v) == found);
        Some(own.unwrap_or(first).eid)
    }

    /// Occurrences found by the automaton and the notation scanners in `text[from..to]`,
    /// before any boundary test. Each also marks a stream window extent. Stops, and
    /// returns false, once `out` would hold more than `cap` hits (the caller then looks
    /// at less text, so a window's work stays bounded, spec 8.4).
    pub fn raw_hits(
        &self,
        text: &str,
        from: usize,
        to: usize,
        out: &mut Vec<KnownHit>,
        cap: usize,
    ) -> bool {
        if let Some(ac) = &self.ac {
            let view = text::FoldView::new(text, from, to);
            for m in ac.find_overlapping_iter(view.text.as_ref()) {
                if out.len() >= cap {
                    return false;
                }
                let (Some(s), Some(e)) = (view.source(m.start()), view.source(m.end())) else {
                    continue;
                };
                if let Some(eid) = self.pick(self.ac_groups[m.pattern().as_usize()], &text[s..e]) {
                    out.push(KnownHit::plain(s, e, eid));
                }
            }
        }
        let mut complete = true;
        if self.families.iter().any(|&f| f) {
            // every notation of a known address, from every start (audit 4 B1)
            notation::scan(
                text,
                from,
                to,
                self.families,
                self.zone_max,
                &mut |start, end, a| {
                    let fam = a.family() as u32;
                    let hit = self.addrs.candidates(a.hash()).find_map(|x| {
                        let v = self.groups[(x / 4) as usize][0];
                        (x % 4 == fam && notation::addr_of(fam as usize, self.text(v)) == Some(a))
                            .then_some(v.eid)
                    });
                    if let Some(eid) = hit {
                        if out.len() >= cap {
                            complete = false;
                        } else {
                            out.push(KnownHit::plain(start, end, eid));
                        }
                    }
                },
            );
        }
        complete
    }

    /// Occurrences from the hash table in `text[from..to]`: every span of a segment that
    /// starts and ends at a boundary (a non-alphanumeric neighbour or a claimed span).
    /// The search runs over the matching fold of the text; boundaries are read in the
    /// text itself. Of a `reading`, only the segments an escape has a part in are searched.
    /// Stops, and returns false, once `out` would hold more than `cap`.
    #[allow(clippy::too_many_arguments)]
    pub fn hash_hits(
        &self,
        text: &str,
        from: usize,
        to: usize,
        claimed: &[(usize, usize)],
        reading: Option<&Reading>,
        out: &mut Vec<KnownHit>,
        cap: usize,
    ) -> bool {
        if !self.hashed() {
            return true;
        }
        let view = text::FoldView::new(text, from, to);
        let b = view.text.as_bytes();
        let n = b.len();
        let alnum = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
        let is_claim_end = |p: usize| claimed.binary_search_by_key(&p, |&(_, e)| e).is_ok();
        let is_claim_start = |p: usize| claimed.binary_search_by_key(&p, |&(s, _)| s).is_ok();
        let max = self.lengths.len().saturating_sub(1);
        let mut seg = 0;
        while seg < n {
            while seg < n && segment_break(b[seg]) {
                seg += 1;
            }
            let mut end = seg;
            while end < n && !segment_break(b[end]) {
                end += 1;
            }
            let plain = reading.is_some_and(|r| match (view.source(seg), view.source(end)) {
                (Some(s), Some(e)) => !r.touched(s, e),
                _ => false,
            });
            if plain {
                seg = end;
                continue;
            }
            for s in seg..end {
                let Some(ss) = view.source(s) else {
                    continue;
                };
                let starts =
                    s == seg || spelling::begins_at(text, ss, is_alnum) || is_claim_end(ss);
                if !starts {
                    continue;
                }
                let lim = end.min(s + max);
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for e in s + 1..=lim {
                    h ^= u64::from(b[e - 1].to_ascii_lowercase());
                    h = h.wrapping_mul(0x0100_0000_01b3);
                    if !self.lengths[e - s] {
                        continue;
                    }
                    let Some(se) = view.source(e) else {
                        continue;
                    };
                    let ends = e == end || !alnum(text::char_at(text, se)) || is_claim_start(se);
                    if !ends {
                        continue;
                    }
                    let found = &text[ss..se];
                    if let Some(eid) = self.hashed.candidates(h).find_map(|g| self.pick(g, found)) {
                        if out.len() >= cap {
                            return false;
                        }
                        out.push(KnownHit::plain(ss, se, eid));
                    }
                }
            }
            seg = end;
        }
        true
    }
}

/// Whole-token occurrences fully outside `claimed` (sorted, disjoint), chosen longest
/// first then earliest, overlapping ones dropped. A neighbour that is part of a claimed
/// span or of another chosen occurrence counts as a boundary, as the token it becomes
/// starts and ends with a bracket: verify sees the output that way (decision D-Q2).
/// An occurrence waiting on such a neighbour is tried again when one is chosen, so
/// glued values are all replaced and the work stays linear in the number of hits.
pub fn select_known(
    text: &str,
    hits: &mut [KnownHit],
    claimed: &[(usize, usize)],
) -> Vec<KnownHit> {
    // of two values that end at one place, where the longer begins with letters of an escape
    // that the shorter stands after (`nann@example.org` and `ann@example.org` in
    // `\nann@example.org`), an earlier text most likely misread the longer: it comes last. Of one
    // place, what it reads as comes before a value held with its escapes
    let after_letters: HashSet<(usize, usize)> = hits
        .iter()
        .flat_map(|h| (1..=escape_letters(text, h)).map(|n| (h.start - n, h.end)))
        .collect();
    hits.sort_by_cached_key(|h| {
        let misread = !after_letters.is_empty() && after_letters.contains(&(h.start, h.end));
        (
            misread,
            std::cmp::Reverse(h.end - h.start),
            h.start,
            !h.spelled,
        )
    });
    let mut sel = KnownSelection {
        text,
        hits,
        claimed,
        taken: BTreeMap::new(),
        ends: HashMap::new(),
        wait_before: HashMap::new(),
        wait_after: HashMap::new(),
    };
    let mut woken = Vec::new();
    for i in 0..sel.hits.len() {
        woken.push(i);
        while let Some(k) = woken.pop() {
            sel.attempt(k, &mut woken);
        }
    }
    let mut out: Vec<KnownHit> = sel.taken.values().map(|&k| sel.hits[k]).collect();
    out.sort_by_key(|h| h.start);
    out
}

struct KnownSelection<'a> {
    text: &'a str,
    hits: &'a [KnownHit],
    claimed: &'a [(usize, usize)],
    /// Chosen occurrences by start, and their ends.
    taken: BTreeMap<usize, usize>,
    ends: HashMap<usize, usize>,
    /// Occurrences waiting for a chosen one to end where they start, or to start where
    /// they end.
    wait_before: HashMap<usize, Vec<usize>>,
    wait_after: HashMap<usize, Vec<usize>>,
}

impl KnownSelection<'_> {
    fn attempt(&mut self, k: usize, woken: &mut Vec<usize>) {
        let h = self.hits[k];
        if self.taken.get(&h.start).is_some_and(|&t| t == k) {
            return;
        }
        let clash = self
            .taken
            .range(..h.end)
            .next_back()
            .is_some_and(|(_, &t)| self.hits[t].end > h.start);
        if clash || overlaps_any(self.claimed, h.start, h.end) {
            return;
        }
        let claim_end = self
            .claimed
            .binary_search_by_key(&h.start, |&(_, e)| e)
            .is_ok();
        let claim_start = self
            .claimed
            .binary_search_by_key(&h.end, |&(s, _)| s)
            .is_ok();
        let ok_before = h.open_before
            || spelling::begins_at(self.text, h.start, is_alnum)
            || claim_end
            || self.ends.contains_key(&h.start);
        let ok_after = h.open_after
            || !text::char_at(self.text, h.end).is_some_and(is_alnum)
            || claim_start
            || self.taken.contains_key(&h.end);
        if !ok_before {
            self.wait_before.entry(h.start).or_default().push(k);
        }
        if !ok_after {
            self.wait_after.entry(h.end).or_default().push(k);
        }
        if !(ok_before && ok_after) {
            return;
        }
        self.taken.insert(h.start, k);
        self.ends.insert(h.end, k);
        if let Some(w) = self.wait_before.remove(&h.end) {
            woken.extend(w.into_iter().rev());
        }
        if let Some(w) = self.wait_after.remove(&h.start) {
            woken.extend(w.into_iter().rev());
        }
    }
}

/// The structured style's prefix for a newly met plain value (spec 5.8).
pub fn style_prefix(vault: &mut Vault, cat: &str, base: &str, value: &str) -> String {
    match cat {
        "ipv4" => match canon::parse_ipv4_strict(value) {
            Some(o) if (224..=239).contains(&o[0]) => "MCAST".into(),
            Some(o) if o[0] == 169 && o[1] == 254 => "IP_LL".into(),
            Some(o) => format!(
                "IP_{}",
                vault.net_label(&format!("v4:{}.{}.{}.0", o[0], o[1], o[2]))
            ),
            None => base.into(),
        },
        "ipv6" => match canon::parse_ipv6(value) {
            Some((g, None)) if g[0] >> 8 == 0xff => "MCAST6".into(),
            Some((g, None)) => {
                let mut net = g;
                net[4..].fill(0);
                format!(
                    "IPV6_{}",
                    vault.net_label(&format!("v6:{}", canon::format_ipv6(&net)))
                )
            }
            _ => base.into(),
        },
        "mac" => {
            let hex: String = value
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .take(2)
                .collect();
            match u8::from_str_radix(&hex, 16) {
                Ok(o) if o & 1 == 1 => "MACMC".into(),
                _ => base.into(),
            }
        }
        _ => base.into(),
    }
}

/// What one item (a file and its name) used: entries and how often, which were
/// known-value replacements, and counts for the report. `finish` turns the working
/// maps into compact sorted lists, kept for every file until the run ends.
#[derive(Default, Clone, Debug)]
pub struct Uses {
    counts: HashMap<Eid, u32>,
    known_counts: HashMap<Eid, u32>,
    pub order: Vec<(Eid, u32)>,
    pub known: Vec<(Eid, u32)>,
    pub replacements: u64,
    pub partial: u64,
    pub preexisting_tokens: u64,
    /// The text has to be read from its source with the known values too: it holds escapes or
    /// doubled quotes, so one can stand in it in another spelling (R36), or a find that goes
    /// after them (R38).
    pub reread: bool,
}

impl Uses {
    pub fn add(&mut self, eid: Eid, known: bool, partial: bool) {
        *self.counts.entry(eid).or_default() += 1;
        self.replacements += 1;
        if partial {
            self.partial += 1;
        }
        if known {
            *self.known_counts.entry(eid).or_default() += 1;
        }
    }

    /// Add a finished correction pass over this item's own output: its replacements
    /// count, but the token-shaped text it met is this run's own tokens.
    pub fn add_touch_up(&mut self, later: &Uses) {
        self.order = merge_counts(&self.order, &later.order);
        self.known = merge_counts(&self.known, &later.known);
        self.replacements += later.replacements;
        self.partial += later.partial;
    }

    pub fn finish(&mut self) {
        let mut order: Vec<(Eid, u32)> = self.counts.drain().collect();
        order.sort_unstable();
        self.order = order;
        let mut known: Vec<(Eid, u32)> = self.known_counts.drain().collect();
        known.sort_unstable();
        self.known = known;
        self.counts = HashMap::new();
        self.known_counts = HashMap::new();
    }
}

/// Two sorted lists of (entry, count) as one, counts added.
fn merge_counts(a: &[(Eid, u32)], b: &[(Eid, u32)]) -> Vec<(Eid, u32)> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        match (a.get(i), b.get(j)) {
            (Some(x), Some(y)) if x.0 == y.0 => {
                out.push((x.0, x.1 + y.1));
                i += 1;
                j += 1;
            }
            (Some(x), Some(y)) if x.0 < y.0 => {
                out.push(*x);
                i += 1;
            }
            (Some(x), None) => {
                out.push(*x);
                i += 1;
            }
            (_, Some(y)) => {
                out.push(*y);
                j += 1;
            }
            (None, None) => break,
        }
    }
    out
}

/// A part of every key word of the login and credential shapes (`detect.rs`), in lower
/// case: a key holding none of them cannot start either shape.
const KEY_VALUE_WORDS: &[&str] = &[
    "user",
    "login",
    "passw",
    "pwd",
    "secret",
    "token",
    "api",
    "community",
];

/// Can a key holding this text read as a login or credential with its value? The two
/// shapes' key words (detect.rs) always sit before the value, so a key with none of
/// them never can, and the detectors need not run.
pub fn key_may_claim(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    KEY_VALUE_WORDS.iter().any(|w| key.contains(w))
}

/// One verify finding: where it starts and its category.
#[derive(Clone, Debug)]
pub struct Finding {
    pub start: usize,
    pub end: usize,
    pub category: String,
    /// A value given by name (known, or the operator's own), not found by its shape.
    pub named: bool,
}

/// The engine over one stretch of text: detectors, the known values and the style.
pub struct Engine<'a> {
    pub dets: &'a Detectors,
    pub known: Vec<&'a KnownSet>,
    pub structured: bool,
    /// A capture derivative (spec 9.3): every name on its `dns` lines is a hostname,
    /// claimed with this detector whatever its ending (I-105). `None` for other text.
    pub dns: Option<u16>,
}

/// The known values that go before the detectors' (`spelled_first`).
#[derive(Default)]
struct SpelledFirst {
    spans: Vec<(usize, usize)>,
    claims: Vec<Claim>,
}

/// A detector reads the text as written, so of a value written with escapes it may see
/// only a part: the host name in `https:\/\/srv.example.org\/x`. Where a known value in
/// another spelling holds every candidate it meets, it is the value, and they are not. A
/// candidate that begins with the letter of the escape before the value (the `n` of
/// `\nann@example.org`) is held too.
fn spelled_first(
    text: &str,
    cands: &[Cand],
    hits: &[KnownHit],
    whole: &HashSet<(usize, usize)>,
    tokens: &[(usize, usize)],
) -> SpelledFirst {
    let mut out = SpelledFirst::default();
    if cands.is_empty() || !hits.iter().any(|h| h.spelled) {
        return out;
    }
    let mut spans: Vec<(usize, usize)> = cands.iter().map(|c| (c.start, c.end)).collect();
    spans.sort_unstable();
    let mut joined: Vec<(usize, usize)> = Vec::new();
    for (s, e) in spans {
        match joined.last_mut() {
            Some(l) if s < l.1 => l.1 = l.1.max(e),
            _ => joined.push((s, e)),
        }
    }
    let mut own: Vec<KnownHit> = hits
        .iter()
        .filter(|h| {
            let i = joined.partition_point(|&(_, e)| e <= h.start);
            let met = joined[i..].iter().take_while(|j| j.0 < h.end);
            h.spelled
                && !whole.contains(&(h.start, h.end))
                && met.clone().next().is_some()
                && met
                    .clone()
                    .all(|j| h.start <= j.0 + escape_letters(text, h) && j.1 <= h.end)
        })
        .copied()
        .collect();
    for h in select_known(text, &mut own, tokens) {
        out.spans.push((h.start, h.end));
        out.claims.push(Claim {
            start: h.start,
            end: h.end,
            kind: ClaimKind::Known(h.eid),
        });
    }
    out
}

/// How much right before a value is the inside of an escape: what follows its backslash.
fn escape_letters(text: &str, h: &KnownHit) -> usize {
    let own = spelling::escape_before(text, h.start).filter(|(c, _)| !is_alnum(*c));
    let written = own.map_or(0, |(_, n)| n);
    (h.escape as usize).max(written).saturating_sub(1)
}

/// Results of analysing `text[from..cut)` before any token is handed out.
pub struct Analysis {
    pub claims: Vec<Claim>,
    pub regions: usize,
    /// What a claim's text reads as, by where the claim starts, for the claims of a
    /// detector whose value is written with escapes (R36). In the order of `claims`.
    pub reads: Vec<(usize, String)>,
    /// A detector found something in a form of R38 (`Cand::late`).
    pub late: bool,
}

/// Escapes that a detector, which reads the text as written, took for part of a value.
/// `run` backslashes stand before the character `c` inside `depth` JSON strings: the length
/// of the escape's own backslashes when that character belongs to it, else `None`.
fn escape_before(run: usize, c: u8, depth: usize) -> Option<usize> {
    if c == b'"' {
        // each string round it writes a quote and its backslashes anew: `\"`, then `\\\"`
        let level = (run + 1).trailing_zeros().min(depth as u32);
        return (level > 0).then(|| (1 << level) - 1);
    }
    let level = run.trailing_zeros() as usize;
    (run > 0 && level < depth).then(|| 1 << level)
}

/// The length of `url` without what does not end one: punctuation, backslashes and white
/// space, written as themselves or as escapes.
fn url_len(url: &str) -> usize {
    let mut end = url.len();
    loop {
        let s = &url[..end];
        let escape = (end.saturating_sub(6)..end)
            .filter(|&k| s.is_char_boundary(k))
            .find_map(|k| spelling::json_unit(&s[k..]).filter(|&(_, n)| k + n == end));
        let last = escape.or_else(|| s.chars().next_back().map(|c| (c, c.len_utf8())));
        match last {
            Some((c, n)) if ".,;:!?\\".contains(c) || text::is_space(c) => end -= n,
            _ => return end,
        }
    }
}

/// Does the claim stand between quotes, written plainly or as escapes?
fn in_quotes(text: &str, c: &Claim) -> bool {
    let quote = |c: char| c == '"' || c == '\'';
    let opened = spelling::escape_before(text, c.start).map(|(q, _)| q);
    let rest = text[c.end..].trim_start_matches('\\');
    opened
        .filter(|q| quote(*q))
        .or(text::char_before(text, c.start))
        .is_some_and(quote)
        && (rest.starts_with(quote) || rest.starts_with("u0022") || rest.starts_with("u0027"))
}

/// How many backslashes stand right before `p`.
fn backslashes(text: &str, p: usize) -> usize {
    text.as_bytes()[..p]
        .iter()
        .rev()
        .take_while(|&&c| c == b'\\')
        .count()
}

impl Engine<'_> {
    /// Detector claims and known-value claims for `[from, cut)`, given candidates and
    /// raw known hits already found for the window; `shown` is `Extents::reads` and `json` is
    /// as it stands at `from`.
    /// The candidates and hits beyond `cut` are dropped from the vectors. `None` when
    /// the known-value hits would pass `cap`: the caller then analyses less text.
    #[allow(clippy::too_many_arguments)]
    pub fn analyse(
        &self,
        text: &str,
        from: usize,
        cut: usize,
        cands: &mut Vec<Cand>,
        hits: &mut Vec<KnownHit>,
        shown: &[(Cand, String)],
        json: &Json,
        cap: usize,
    ) -> Option<Analysis> {
        let mut regions = Vec::new();
        token_regions(text, from, cut, &mut regions);
        let tokens = regions.len();
        cands.retain(|c| c.start >= from && c.end <= cut);
        self.trim_escapes(text, from, json, cands);
        self.cut_at_escapes(text, from, json, cands);
        hits.retain(|h| h.start >= from && h.end <= cut);
        let late = cands.iter().any(|c| c.late);
        let first = if late {
            self.past_late(text, (from, cut), cands, hits, &regions, cap)?
        } else {
            Vec::new()
        };
        regions.extend(first.iter().map(|c| (c.start, c.end)));
        regions.sort_unstable();
        let mut claims = self.claims(text, (from, cut), cands, hits, regions, &|_| true, cap)?;
        claims.extend(first);
        claims.sort_by_key(|c| c.start);
        let reads = self.reads(text, from, shown, json, &claims);
        Some(Analysis {
            claims,
            regions: tokens,
            reads,
            late,
        })
    }

    /// The known values that reach past a late candidate (`Cand::late`), where they are
    /// replaced when there is none: they go before it, so that it leaves no part of one.
    fn past_late(
        &self,
        text: &str,
        range: (usize, usize),
        cands: &[Cand],
        hits: &[KnownHit],
        regions: &[(usize, usize)],
        cap: usize,
    ) -> Option<Vec<Claim>> {
        let of_late = |c: &&Cand| c.late;
        let mut late: Vec<(usize, usize)> = cands
            .iter()
            .filter(of_late)
            .map(|c| (c.start, c.end))
            .collect();
        late.sort_unstable();
        // some may lie in others: the furthest end up to each place
        let mut last = 0;
        for l in &mut late {
            last = last.max(l.1);
            l.1 = last;
        }
        let held = |start: usize, end: usize| {
            let k = late.partition_point(|l| l.0 <= start);
            k > 0 && late[k - 1].1 >= end
        };
        let past = |start: usize, end: usize| {
            let k = late.partition_point(|l| l.0 < end);
            k > 0 && late[k - 1].1 > start && !held(start, end)
        };
        let hashed = self.known.iter().any(|k| k.hashed());
        if !hashed && !hits.iter().any(|h| past(h.start, h.end)) {
            return Some(Vec::new());
        }
        let mut cands: Vec<Cand> = cands.iter().filter(|c| !c.late).copied().collect();
        let mut hits = hits.to_vec();
        // an earlier pass may have made a late candidate known: that does not count here
        let counts = |h: &KnownHit| !held(h.start, h.end);
        let regions = regions.to_vec();
        let mut claims = self.claims(text, range, &mut cands, &mut hits, regions, &counts, cap)?;
        claims.retain(|c| matches!(c.kind, ClaimKind::Known(_)) && past(c.start, c.end));
        Some(claims)
    }

    /// Of the candidates and known hits of `[from, cut)`, what is replaced; `regions`, in
    /// order, is what stays as it is or is settled, and only hits that `counts` says count do.
    #[allow(clippy::too_many_arguments)]
    fn claims(
        &self,
        text: &str,
        (from, cut): (usize, usize),
        cands: &mut Vec<Cand>,
        hits: &mut Vec<KnownHit>,
        mut regions: Vec<(usize, usize)>,
        counts: &dyn Fn(&KnownHit) -> bool,
        cap: usize,
    ) -> Option<Vec<Claim>> {
        hits.retain(counts);
        // a login or credential found in its quotes is whole: as in a plain text its token is
        // the detector's, whatever else the value is known as (R37)
        let whole: HashSet<(usize, usize)> = cands
            .iter()
            .filter(|c| c.read && self.dets.is_key_value(c.det))
            .map(|c| (c.start, c.end))
            .collect();
        let spelled = spelled_first(text, cands, hits, &whole, &regions);
        cands.retain(|c| !overlaps_any(&spelled.spans, c.start, c.end));
        regions.extend(&spelled.spans);
        let mut claims = select(self.dets, cands, &regions, text);
        let mut blocked: Vec<(usize, usize)> = claims
            .iter()
            .map(|c| (c.start, c.end))
            .chain(regions.iter().copied())
            .collect();
        blocked.sort_unstable();
        claims.extend(spelled.claims);
        for k in &self.known {
            if !k.hash_hits(text, from, cut, &blocked, None, hits, cap) {
                return None;
            }
        }
        hits.retain(counts);
        for h in select_known(text, hits, &blocked) {
            claims.push(Claim {
                start: h.start,
                end: h.end,
                kind: ClaimKind::Known(h.eid),
            });
        }
        Some(claims)
    }

    /// Take off the ends of each candidate what is part of an escape of the JSON string it
    /// is in: the `n` of `\nann@example.org`, the backslash of a closing `\"`. A word or
    /// identifier the operator listed is found as listed and stays as it is.
    fn trim_escapes(&self, text: &str, from: usize, json: &Json, cands: &mut Vec<Cand>) {
        let b = text.as_bytes();
        let mut ends: Vec<(usize, usize, bool)> = Vec::new();
        for (k, c) in cands.iter().enumerate() {
            if c.read || self.dets.is_listed(c.det) {
                continue;
            }
            if c.start > from && b[c.start - 1] == b'\\' {
                ends.push((c.start, k, true));
            }
            if b[c.end - 1] == b'\\' {
                ends.push((c.end, k, false));
            }
        }
        if ends.is_empty() {
            return;
        }
        ends.sort_unstable();
        let places: Vec<usize> = ends.iter().map(|e| e.0).collect();
        let depths = spelling::depths(text, from, json, &places);
        for ((p, k, at_start), depth) in ends.into_iter().zip(depths) {
            let next = b.get(p).copied().unwrap_or(0);
            let Some(own) = escape_before(backslashes(text, p), next, depth) else {
                continue;
            };
            let c = &mut cands[k];
            match (at_start, spelling::json_unit(&text[p - 1..])) {
                (true, Some((_, n))) if n == 2 && b[p].is_ascii_alphabetic() => c.start = p + 1,
                (true, Some((_, n))) if n > 2 => c.start = p + 5,
                (false, Some(_)) => c.end = p - own.min(p - from),
                _ => {}
            }
        }
        cands.retain(|c| c.start < c.end && self.dets.keep(c.det, &text[c.start..c.end]));
    }

    fn is_url(&self, det: u16) -> bool {
        let info = &self.dets.infos[det as usize];
        info.builtin && info.category == "url"
    }

    /// A detector that reads `\n` and `\u0026` as written goes on past them. Each candidate
    /// that holds such an escape of its JSON string is cut at white space and control
    /// characters. A delimiter written so may be part of the value (`detect::Ends`): what
    /// follows it is hidden with the value, and only one at either end is left out. Where
    /// nothing shows JSON the text after any escape may be part of the value
    /// (`https://srv\new`), so it is hidden with it.
    fn cut_at_escapes(&self, text: &str, from: usize, json: &Json, cands: &mut Vec<Cand>) {
        let b = text.as_bytes();
        let quote = |c: Option<&u8>| matches!(c, Some(b'"' | b'\''));
        let mut ask: Vec<usize> = (0..cands.len())
            .filter(|&k| {
                let c = &cands[k];
                let info = &self.dets.infos[c.det as usize];
                info.builtin
                    && !c.read
                    && info.category != "private_key"
                    && b[c.start..c.end].contains(&b'\\')
                    && (self.is_url(c.det)
                        || !(quote(b.get(c.start.wrapping_sub(1))) && quote(b.get(c.end))))
            })
            .collect();
        if ask.is_empty() {
            return;
        }
        ask.sort_by_key(|&k| cands[k].start);
        let places: Vec<usize> = ask.iter().map(|&k| cands[k].start).collect();
        let depths = spelling::depths(text, from, json, &places);
        // the delimiters written as escapes in one candidate
        let mut inside: Vec<(usize, usize)> = Vec::new();
        for (k, depth) in ask.into_iter().zip(depths) {
            let Cand {
                mut start, mut end, ..
            } = cands[k];
            let url = self.is_url(cands[k].det);
            let ends = if url { &Ends::URL } else { &Ends::KEY_VALUE };
            inside.clear();
            for p in start + 1..end {
                if b[p - 1] != b'\\' {
                    continue;
                }
                let Some((d, len)) = spelling::json_unit(&text[p - 1..end]) else {
                    continue;
                };
                let hard = ends.always(d);
                if !hard && !ends.unescaped.contains(d) {
                    continue;
                }
                // `\u0029` in a URL is an escape wherever it stands; `\n` may be a path's
                let depth = if url && len > 2 { DEPTH } else { depth };
                let Some(own) = escape_before(backslashes(&text[start..], p - start), b[p], depth)
                else {
                    continue;
                };
                if hard {
                    end = p - own;
                    break;
                }
                if p - own == start {
                    start = p - 1 + len;
                } else {
                    inside.push((p - own, p - 1 + len));
                }
            }
            loop {
                if url {
                    end = start + url_len(&text[start..end]);
                }
                match inside.pop_if(|d| d.1 == end) {
                    Some(d) => end = d.0,
                    None => break,
                }
            }
            (cands[k].start, cands[k].end) = (start, end);
        }
        cands.retain(|c| c.start < c.end && self.dets.keep(c.det, &text[c.start..c.end]));
    }

    /// What the text of each detector's claim reads as, where that is not what it shows: a
    /// listed word as listed, one of `read` as it says, and any other as the JSON string it
    /// is in gives it. So a value has one token however a text writes it.
    fn reads(
        &self,
        text: &str,
        from: usize,
        read: &[(Cand, String)],
        json: &Json,
        claims: &[Claim],
    ) -> Vec<(usize, String)> {
        let read: HashMap<(usize, usize, u16), &String> = read
            .iter()
            .rev()
            .map(|(c, v)| ((c.start, c.end, c.det), v))
            .collect();
        let mut out = Vec::new();
        let mut ask = Vec::new();
        for c in claims {
            let ClaimKind::Detector { det, .. } = c.kind else {
                continue;
            };
            let shown = &text[c.start..c.end];
            if !shown.contains(['\\', '"']) {
                continue;
            }
            if let Some(v) = read.get(&(c.start, c.end, det)) {
                out.push((c.start, v.to_string()));
                continue;
            }
            match self.dets.listed_reading(det, shown) {
                Some(v) => out.push((c.start, v)),
                None if shown.contains('\\') => ask.push(c),
                None => {}
            }
        }
        let places: Vec<usize> = ask.iter().map(|c| c.start).collect();
        for (c, depth) in ask.iter().zip(spelling::depths(text, from, json, &places)) {
            let shown = &text[c.start..c.end];
            let decoded =
                |times: usize| (0..times).fold(shown.to_string(), |v, _| spelling::decode_json(&v));
            let mut v = decoded(depth);
            // a URL holds no backslash, so each one in it is an escape, wherever it stands,
            // unless it was hidden together with what comes after it
            if matches!(c.kind, ClaimKind::Detector { det, .. } if self.is_url(det)) {
                let whole = decoded(DEPTH);
                if !whole.contains(crate::text::is_space) {
                    v = whole;
                }
            }
            if v != shown && !v.is_empty() {
                out.push((c.start, v));
            }
        }
        out.sort_by_key(|r| r.0);
        out
    }

    /// Replace the claims in `text[from..cut)`, handing out tokens in left-to-right
    /// order, appending the result to `out`. `braces` writes `{TOKEN}` (names).
    #[allow(clippy::too_many_arguments)]
    pub fn render(
        &self,
        vault: &mut Vault,
        text: &str,
        from: usize,
        cut: usize,
        a: &Analysis,
        braces: bool,
        out: &mut String,
        uses: &mut Uses,
    ) {
        let mut pos = from;
        uses.preexisting_tokens += a.regions as u64;
        uses.reread |= a.late;
        let mut reads = a.reads.iter().peekable();
        for c in &a.claims {
            out.push_str(&text[pos..c.start]);
            let value = match reads.next_if(|r| r.0 == c.start) {
                Some((_, v)) => v,
                None => &text[c.start..c.end],
            };
            let (eid, known, piece) = match c.kind {
                ClaimKind::Known(eid) => (vault.current(eid), true, false),
                ClaimKind::Detector { det, piece } => {
                    let eid = self.detector_eid(vault, det, value);
                    // a piece that follows another claim or a token is not the value's start
                    let before = &text[..c.start];
                    let after_key = before.trim_end_matches([' ', '\t']).ends_with(['=', ':']);
                    let first = !piece || after_key || pos < c.start && !before.ends_with('>');
                    if first && (self.dets.is_key_value(det) || self.dets.is_bearer(det)) {
                        // a worker's text ends at `cut`
                        self.learn_parts(vault, det, &text[..cut], c, value);
                    }
                    (eid, false, piece)
                }
            };
            let tok = &vault.entries[eid as usize].token;
            if braces {
                out.push('{');
                out.push_str(&tok[1..tok.len() - 1]);
                out.push('}');
            } else {
                out.push_str(tok);
            }
            uses.add(eid, known, piece);
            pos = c.end;
        }
        out.push_str(&text[pos..cut]);
    }

    /// Learn what a login or credential, which reads as `value`, is without what it is hidden
    /// with, for the places where it stands alone (`tail`): escaped text after it (R39) and
    /// the signs that end a sentence (R40). The whole has its token already.
    fn learn_parts(&self, vault: &mut Vault, det: u16, text: &str, c: &Claim, value: &str) {
        let shown = &text[c.start..c.end];
        let escapes = shown.contains('\\');
        // a Bearer token has a least length
        let bare = tail::without_signs(value)
            .filter(|v| v.len() >= BEARER_MIN || !self.dets.is_bearer(det));
        if !escapes && bare.is_none() {
            return;
        }
        if in_quotes(text, c) {
            return self.learn_quoted(vault, det, value);
        }
        let rest = &text[c.end..];
        if escapes {
            let after = match rest.trim_start_matches('\\') {
                _ if value == shown => rest,
                // in a JSON string only an escaped quote is one of its text
                inner if inner.len() < rest.len() => inner,
                _ => rest.trim_start_matches('"'),
            };
            let login = self.dets.infos[det as usize].category == "login";
            for head in tail::heads(value, after, login) {
                self.learn(vault, det, &head, "");
            }
        }
        if let Some(bare) = bare {
            self.learn(vault, det, bare, rest);
        }
    }

    /// The same for a value that stands in quotes, or is a whole field.
    fn learn_quoted(&self, vault: &mut Vault, det: u16, value: &str) {
        if let Some(head) = tail::without_blanks(value) {
            self.learn(vault, det, head, "");
        }
    }

    /// `rest` is the text after it, which can show that it is a month.
    fn learn(&self, vault: &mut Vault, det: u16, head: &str, rest: &str) {
        if !detect::left_alone(head, rest, 0) && !is_separator(head) && self.dets.keep(det, head) {
            self.detector_eid(vault, det, head);
        }
    }

    /// Verify's category of a claim: the detector's, or `known-value`.
    pub fn category(&self, c: &Claim) -> &str {
        match c.kind {
            ClaimKind::Known(_) => "known-value",
            ClaimKind::Detector { det, .. } => &self.dets.infos[det as usize].category,
        }
    }

    /// The map entry for `value` as found by detector `det`.
    fn detector_eid(&self, vault: &mut Vault, det: u16, value: &str) -> Eid {
        let info = &self.dets.infos[det as usize];
        match &info.entity {
            Some(ent) => vault.resolve_entity(ent, &info.prefix, &info.category, value),
            None => {
                let prefix = if self.structured {
                    style_prefix(vault, &info.category, &info.prefix, value)
                } else {
                    info.prefix.clone()
                };
                vault.resolve_plain(&info.category, &prefix, value, info.fold)
            }
        }
    }

    /// The token for the whole of `value` as detector `det` would hand it out.
    pub fn mint(&self, vault: &mut Vault, det: u16, value: &str, uses: &mut Uses) -> String {
        let eid = self.detector_eid(vault, det, value);
        if self.dets.is_key_value(det) {
            self.learn_quoted(vault, det, value);
        }
        uses.add(eid, false, false);
        vault.entries[eid as usize].token.to_string()
    }

    /// The login or credential detector (F2.3) whose claim verify would make in
    /// `shown[at..]`, the value part of a key and value written together, if any.
    pub fn key_value_claim(&self, shown: &str, at: usize) -> Option<u16> {
        if !key_may_claim(&shown[..at]) {
            return None;
        }
        let text = format!("\n{shown}\n");
        let end = text.len() - 1;
        let json = Json::new();
        let (mut cands, mut hits, mut ext) =
            (Vec::new(), Vec::new(), crate::detect::Extents::default());
        // a find inside a value that is left alone is not that value
        ext.values_only = true;
        self.scan(
            &text,
            1,
            end,
            1,
            &mut cands,
            &mut hits,
            &mut ext,
            &json,
            usize::MAX,
        );
        let a = self
            .analyse(
                &text,
                1,
                end,
                &mut cands,
                &mut hits,
                &ext.reads,
                &json,
                usize::MAX,
            )
            .expect("no cap");
        a.claims.iter().find_map(|c| match c.kind {
            ClaimKind::Detector { det, .. }
                if c.start > at
                    && matches!(
                        self.dets.infos[det as usize].category.as_str(),
                        "login" | "credential"
                    ) =>
            {
                Some(det)
            }
            _ => None,
        })
    }

    /// Verify's view: every claim is a finding (detector category or `known-value`).
    pub fn findings(&self, a: &Analysis, out: &mut Vec<Finding>) {
        for c in &a.claims {
            out.push(Finding {
                start: c.start,
                end: c.end,
                category: self.category(c).to_string(),
                named: match c.kind {
                    ClaimKind::Known(_) => true,
                    ClaimKind::Detector { det, .. } => !self.dets.infos[det as usize].builtin,
                },
            });
        }
    }

    /// Candidates and raw known hits for `[from, end)` of a window; false when the
    /// known-value hits would pass `cap` (they are then incomplete). `json` is as it
    /// stands at `from`.
    #[allow(clippy::too_many_arguments)]
    pub fn scan(
        &self,
        text: &str,
        from: usize,
        end: usize,
        custom_start: usize,
        cands: &mut Vec<Cand>,
        hits: &mut Vec<KnownHit>,
        extents: &mut crate::detect::Extents,
        json: &Json,
        cap: usize,
    ) -> bool {
        if !self
            .dets
            .find(text, from, end, custom_start, cands, extents, json, cap)
        {
            return false;
        }
        if let Some(det) = self.dns {
            crate::pcap::dns_names(text, from, end, |s, e, line| {
                // a window is never cut between a line's start and its last name
                extents.push((line, e));
                if self.dets.keep(det, &text[s..e]) {
                    cands.push(Cand {
                        start: s,
                        end: e,
                        det,
                        mapped_tail: false,
                        read: false,
                        late: false,
                    });
                }
            });
            // the DNS names count against the same hit budget as the detectors (S3)
            if crate::detect::over(cands, extents, cap) {
                return false;
            }
        }
        for k in &self.known {
            if !k.raw_hits(text, from, end, hits, cap) {
                return false;
            }
        }
        let tail = &mut extents.tail;
        if !spelled_hits(&self.known, text, (from, end), DEPTH, hits, tail, cap) {
            return false;
        }
        if extents.on {
            extents.v.extend(hits.iter().map(|h| (h.start, h.end)));
        }
        true
    }

    /// A stream window may only be cut at a segment break (see `KnownSet::hashed`).
    pub fn strict_cuts(&self) -> bool {
        self.known.iter().any(|k| k.hashed())
    }

    /// Length of the longest literal or known value the engine matches.
    pub fn longest_literal(&self) -> usize {
        self.known
            .iter()
            .map(|k| k.longest)
            .max()
            .unwrap_or(0)
            .max(self.dets.longest_literal())
    }

    /// Tokenise a short standalone text such as a name part, in one window. `extra`
    /// adds candidates found with outside context (positions in `s`).
    pub fn whole(
        &self,
        vault: Option<&mut Vault>,
        s: &str,
        braces: bool,
        extra: &[Cand],
        uses: &mut Uses,
    ) -> (String, Vec<Finding>) {
        let text = format!("\n{s}\n");
        let end = text.len() - 1;
        let json = Json::new();
        let (mut cands, mut hits, mut ext) =
            (Vec::new(), Vec::new(), crate::detect::Extents::default());
        self.scan(
            &text,
            1,
            end,
            1,
            &mut cands,
            &mut hits,
            &mut ext,
            &json,
            usize::MAX,
        );
        cands.extend(extra.iter().map(|c| Cand {
            start: c.start + 1,
            end: c.end + 1,
            ..*c
        }));
        let a = self
            .analyse(
                &text,
                1,
                end,
                &mut cands,
                &mut hits,
                &ext.reads,
                &json,
                usize::MAX,
            )
            .expect("no cap");
        let mut out = String::new();
        let mut findings = Vec::new();
        uses.reread = uses.reread || spelling::has_unit(s);
        match vault {
            Some(v) => self.render(v, &text, 1, end, &a, braces, &mut out, uses),
            None => {
                self.findings(&a, &mut findings);
                out.push_str(s);
            }
        }
        (out, findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{BUILTINS, Options};
    use std::collections::HashSet;

    fn dets() -> Detectors {
        let opts = Options {
            enabled: BUILTINS
                .iter()
                .filter(|b| b.3)
                .map(|b| b.0.to_string())
                .collect(),
            keep_wellknown: true,
            keep_syslog_pairs: false,
            extra_tlds: vec![],
            allowlist: HashSet::new(),
        };
        Detectors::new(&opts, vec![], vec![], vec![])
    }

    fn strip(vault: &mut Vault, known: &KnownSet, text: &str) -> String {
        let d = dets();
        let e = Engine {
            dets: &d,
            known: vec![known],
            structured: false,
            dns: None,
        };
        let mut uses = Uses::default();
        e.whole(Some(vault), text, false, &[], &mut uses).0
    }

    #[test]
    fn every_key_word_of_the_two_shapes_passes_the_filter() {
        let d = dets();
        let known = KnownSet::default();
        let e = Engine {
            dets: &d,
            known: vec![&known],
            structured: false,
            dns: None,
        };
        for kw in [
            "username",
            "user",
            "login",
            "password",
            "passwd",
            "pwd",
            "secret",
            "token",
            "api_key",
            "api-key",
            "apikey",
            "community",
            "PassWord",
            "my user",
        ] {
            let shown = format!("\"{kw}\": 1234567");
            let at = kw.len() + 4;
            let det = e.key_value_claim(&shown, at);
            assert!(det.is_some(), "{kw}");
            let cat = &d.infos[det.unwrap() as usize].category;
            assert!(cat == "login" || cat == "credential", "{kw}: {cat}");
        }
        assert_eq!(e.key_value_claim("\"name\": 1234567", 8), None);
        assert_eq!(e.key_value_claim("\"user\": \"<LOGIN_1>\"", 8), None);
        // nor is one that a list holds besides its strings: a CSV cell taken whole for it would
        // leave the rest of the find, in the next cell, without its key word
        assert_eq!(e.key_value_claim("'pwd':[none,token='h4", 11), None);
        // a find inside a value that is left alone is not that value
        assert_eq!(
            e.key_value_claim("\"user\": \"2026-12-22 user=ann1\"", 8),
            None
        );
        assert!(
            e.key_value_claim("\"user\": \"<LOGIN_1> ann1\"", 8)
                .is_some()
        );
    }

    #[test]
    fn overlap_remainder_is_claimed_and_separators_are_not() {
        let mut v = Vault::new();
        let out = strip(
            &mut v,
            &KnownSet::default(),
            "open /home/bob12-10.1.2.3/file",
        );
        assert!(!out.contains("bob12") && !out.contains("10.1.2.3"), "{out}");
        let out = strip(
            &mut v,
            &KnownSet::default(),
            "MAC=02:aa:bb:cc:dd:01:02:aa:bb:cc:dd:02:08:00 SRC=x",
        );
        assert_eq!(out, "MAC=<MAC_1>:<MAC_2>:08:00 SRC=x");
    }

    #[test]
    fn known_values_stand_alone_and_tokens_count_as_boundaries() {
        let mut v = Vault::new();
        strip(&mut v, &KnownSet::default(), "path /home/bob12/x");
        let k = KnownSet::build(&v, 0..v.len(), &|_, _, _| false);
        assert_eq!(
            strip(&mut v, &k, "user bob12 here, xbob12 not"),
            "user <WINUSER_1> here, xbob12 not"
        );
        // a neighbour that becomes a token is a boundary, as verify will see it
        assert_eq!(
            strip(&mut v, &k, "at 10.1.1.1bob12"),
            "at <IP_1><WINUSER_1>"
        );
        // token-shaped text is never touched
        assert_eq!(strip(&mut v, &k, "<IP_7> {HOST_2}"), "<IP_7> {HOST_2}");
    }

    #[test]
    fn glued_known_values_are_all_replaced() {
        let mut v = Vault::new();
        strip(
            &mut v,
            &KnownSet::default(),
            "open /home/acct146/x password=!Zed9Pass ok",
        );
        let k = KnownSet::build(&v, 0..v.len(), &|_, _, _| false);
        // the longer value follows a letter in the source, but that letter becomes a
        // token, so verify will see a bracket there
        assert_eq!(
            strip(&mut v, &k, "later acct146!Zed9Pass seen"),
            "later <WINUSER_1><SECRET_1> seen"
        );
        assert_eq!(
            strip(&mut v, &k, "x acct146!Zed9Pass#acct146 y"),
            "x <WINUSER_1><SECRET_1>#<WINUSER_1> y"
        );
        // two values that each stand alone only if the other is replaced: neither
        // stands alone, and verify sees the output the same way
        assert_eq!(
            strip(&mut v, &k, "x acct146!Zed9Passacct146 y"),
            "x <WINUSER_1>!Zed9Passacct146 y"
        );
        // still whole-token only: a letter that stays text blocks it
        assert_eq!(strip(&mut v, &k, "zacct146 y"), "zacct146 y");
    }

    #[test]
    fn valueless_entries_are_kept_on_load_and_never_known() {
        // R32c: a map holding `{`, `[` and `|` minted by an older build, and a quoted
        // `-` minted by this one, loads whole with nothing counted as damaged; the
        // entries are written back and keep their tokens, and none is a known value
        let map = r#"{"_schema": "piiscrub-vault/1",
            "entries": {
              "<LOGIN_1>": {"original": "{", "category": "login"},
              "<SECRET_1>": {"original": "[", "category": "credential"},
              "<LOGIN_2>": {"original": "|", "category": "login"},
              "<LOGIN_3>": {"original": "-", "category": "login"}
            },
            "key_index": {"C\u0000login\u0000{": "<LOGIN_1>",
                          "C\u0000credential\u0000[": "<SECRET_1>",
                          "C\u0000login\u0000|": "<LOGIN_2>",
                          "C\u0000login\u0000-": "<LOGIN_3>"},
            "counters": {"LOGIN": 3, "SECRET": 1}}"#;
        let mut v = Vault::load(map.as_bytes(), false).unwrap();
        assert_eq!((v.len(), v.ignored), (4, 0));
        // the same value seen again gets the same token
        let e = v.resolve_plain("login", "LOGIN", "-", false);
        assert_eq!(&*v.entries[e as usize].token, "<LOGIN_3>");
        let mut out = Vec::new();
        v.write_map(&mut out).unwrap();
        let back = Vault::load(&out, false).unwrap();
        assert_eq!((back.len(), back.ignored), (4, 0));
        let k = KnownSet::build(&v, 0..v.len(), &|_, _, _| false);
        let text = "obj {\"id\": 5} list [1] a | b - c";
        assert_eq!(strip(&mut v, &k, text), text);
        assert_eq!(v.len(), 4);
    }

    #[test]
    fn known_values_match_in_any_case_of_a_non_ascii_letter() {
        let mut v = Vault::new();
        v.resolve_plain("denylist", "DENY", "M\u{fc}ller-Werk", true);
        let k = KnownSet::build(&v, 0..v.len(), &|_, _, _| false);
        assert_eq!(
            strip(&mut v, &k, "a M\u{dc}LLER-WERK b m\u{fc}ller-werk c"),
            "a <DENY_1> b <DENY_1> c"
        );
    }

    #[test]
    fn a_spelling_the_map_holds_is_its_own_entry_and_any_other_is_the_first() {
        // R33 with spec 5.4 and 5.7 rule 6, matched by the automaton and by the hash table
        for filler in [0, AUTOMATON_MAX + 200] {
            let mut entries = vec![
                ("<SECRET_1>".to_string(), "Quillon58", "credential"),
                ("<LOGIN_1>".to_string(), "QUILLON58", "login"),
                ("<LOGIN_2>".to_string(), "quillon58", "login"),
                ("<SECRET_2>".to_string(), "Marlow61", "credential"),
            ];
            let names: Vec<String> = (0..filler).map(|i| format!("filler{i:05}")).collect();
            for (i, n) in names.iter().enumerate() {
                entries.push((format!("<LOGIN_{}>", i + 3), n, "login"));
            }
            let body: Vec<String> = entries
                .iter()
                .map(|(t, o, c)| format!(r#""{t}": {{"original": "{o}", "category": "{c}"}}"#))
                .collect();
            let map = format!("{{{}}}", body.join(","));
            let mut v = Vault::load(map.as_bytes(), true).unwrap();
            let k = KnownSet::build(&v, 0..v.len(), &|_, _, _| false);
            assert_eq!(k.hashed(), filler > 0);
            assert_eq!(
                strip(&mut v, &k, "QUILLON58 quillon58 qUiLLon58 Quillon58"),
                "<LOGIN_1> <LOGIN_2> <LOGIN_1> <SECRET_1>"
            );
            // a credential is known only as written
            assert_eq!(
                strip(&mut v, &k, "Marlow61 marlow61"),
                "<SECRET_2> marlow61"
            );
        }
    }

    #[test]
    fn token_shaped_text_inside_a_value_stays_and_the_rest_is_replaced() {
        let mut v = Vault::new();
        // the markers are built at run time so no file holds a key-shaped literal
        let marker = |kind: &str| format!("-----{kind} RSA PRIVATE {}-----", "KEY");
        let block = format!(
            "{}\nMIIEsynAAAA<A_1>BBBBsyn\n{}",
            marker("BEGIN"),
            marker("END")
        );
        let out = strip(&mut v, &KnownSet::default(), &block);
        assert_eq!(out, "<PRIVATE_KEY_1><A_1><PRIVATE_KEY_2>");
        let out = strip(&mut v, &KnownSet::default(), "password=\"ab<A_1>cd\" x");
        assert_eq!(out, "password=\"<SECRET_1><A_1><SECRET_2>\" x");
        // stripping the output again changes nothing (spec 5.6)
        assert_eq!(strip(&mut v, &KnownSet::default(), &out), out);
    }

    #[test]
    fn leftover_separators_are_replaced_where_punctuation_can_be_part_of_a_value() {
        // R5: a credential's leftover piece is replaced even with no letter or digit
        let kw = format!("pass{}", "word");
        let mut v = Vault::new();
        let out = strip(
            &mut v,
            &KnownSet::default(),
            &format!("{kw}=\"ab<A_1>$$$\" x"),
        );
        assert_eq!(out, format!("{kw}=\"<SECRET_1><A_1><SECRET_2>\" x"));
        // a custom rule and a denylist word, each with a higher claim inside
        let opts = Options {
            enabled: BUILTINS
                .iter()
                .filter(|b| b.3)
                .map(|b| b.0.to_string())
                .collect(),
            keep_wellknown: true,
            keep_syslog_pairs: false,
            extra_tlds: vec![],
            allowlist: HashSet::new(),
        };
        let info = |cat: &str, prefix: &str, priority| crate::detect::DetInfo {
            category: cat.into(),
            prefix: prefix.into(),
            priority,
            fold: false,
            entity: None,
            builtin: false,
        };
        let rule = crate::detect::CustomRegex {
            re: Regex::new(r"ID-[0-9]+\S*").unwrap(),
            pii: None,
            det: 0,
            max_len: None,
            spans_lines: false,
        };
        let word = crate::detect::Literal {
            text: "--10.1.2.3--".into(),
            det: 1,
            bounded: false,
        };
        let d = Detectors::new(
            &opts,
            vec![info("serial", "SERIAL", 100), info("denylist", "DENY", 10)],
            vec![rule],
            vec![word],
        );
        let k = KnownSet::default();
        let e = Engine {
            dets: &d,
            known: vec![&k],
            structured: false,
            dns: None,
        };
        let mut uses = Uses::default();
        let mut v = Vault::new();
        let out = e
            .whole(Some(&mut v), "a ID-12<A_1>## b", false, &[], &mut uses)
            .0;
        assert_eq!(out, "a <SERIAL_1><A_1><SERIAL_2> b");
        let out = e
            .whole(Some(&mut v), "a --10.1.2.3-- b", false, &[], &mut uses)
            .0;
        assert_eq!(out, "a <DENY_1><IP_1><DENY_1> b");
        // a built-in detector still leaves a lone ASCII separator, and any non-ASCII
        // character counts as a letter
        let mut v = Vault::new();
        assert_eq!(
            strip(
                &mut v,
                &KnownSet::default(),
                "MAC=02:aa:bb:cc:dd:01:02:aa:bb:cc:dd:02:08:00 SRC=x"
            ),
            "MAC=<MAC_1>:<MAC_2>:08:00 SRC=x"
        );
        let out = strip(&mut v, &KnownSet::default(), "open /home/\u{b7}10.1.2.3/f");
        assert!(!out.contains('\u{b7}'), "{out}");
    }

    /// Audit 4 B1, the whole family: every kind of value the map can hold, in every
    /// notation of spec 5.4 and in other letter cases, next to every ASCII printable
    /// character and some non-ASCII ones, on both sides and on one side at a time. With
    /// no detector on, the known-value rule alone must replace it (strip) and report it
    /// (verify's view) exactly when no ASCII letter or digit stands beside it, with a
    /// small set (automaton) and a large one (hash table).
    #[test]
    fn every_notation_of_a_known_value_is_found_next_to_any_neighbour() {
        let none = Detectors::new(
            &Options {
                enabled: HashSet::new(),
                keep_wellknown: true,
                keep_syslog_pairs: false,
                extra_tlds: vec![],
                allowlist: HashSet::new(),
            },
            vec![],
            vec![],
            vec![],
        );
        // (category, prefix, folds, value as stored, notations that must match)
        let values: &[(&str, &str, bool, &str, &[&str])] = &[
            (
                "mac",
                "MAC",
                true,
                "00-1B-44-11-3A-B7",
                &[
                    "00:1b:44:11:3a:b7",
                    "00:1B:44:11:3A:B7",
                    "00-1b-44-11-3a-b7",
                    "00-1B-44-11-3A-B7",
                    "001b.4411.3ab7",
                    "001B.4411.3AB7",
                    "001b44113ab7",
                    "001B44113AB7",
                ],
            ),
            (
                "ipv6",
                "IPV6",
                true,
                "fe80:0:0:0:1ff:fe23:4567:890a",
                &[
                    "fe80::1ff:fe23:4567:890a",
                    "FE80::1FF:FE23:4567:890A",
                    "fe80:0000:0000:0000:01ff:fe23:4567:890a",
                    "fe80:0:0::1ff:fe23:4567:890a",
                    "fe80::1ff:fe23:69.103.137.10",
                ],
            ),
            (
                "ipv6",
                "IPV6",
                true,
                "2001:db8::1",
                &[
                    "2001:db8::1",
                    "2001:DB8:0:0:0:0:0:1",
                    "2001:0db8:0000:0000:0000:0000:0000:0001",
                    "2001:db8:0::1",
                    "2001:db8::0:1",
                ],
            ),
            (
                "ipv6",
                "IPV6",
                true,
                "::ffff:a09:807",
                &[
                    "::ffff:10.9.8.7",
                    "::FFFF:a09:807",
                    "0:0:0:0:0:ffff:10.9.8.7",
                ],
            ),
            (
                "ipv4",
                "IP",
                false,
                "10.20.30.40",
                &["10.20.30.40", "010.020.030.040", "10.020.30.040"],
            ),
            (
                "email",
                "EMAIL",
                true,
                "Jo.Doe@Example.org",
                &[
                    "Jo.Doe@Example.org",
                    "jo.doe@example.org",
                    "JO.DOE@EXAMPLE.ORG",
                ],
            ),
            (
                "fqdn",
                "HOST",
                true,
                "db01.corp.example.org",
                &["db01.corp.example.org", "DB01.Corp.Example.ORG"],
            ),
            (
                "uuid",
                "UUID",
                true,
                "123e4567-e89b-12d3-a456-426614174000",
                &[
                    "123e4567-e89b-12d3-a456-426614174000",
                    "123E4567-E89B-12D3-A456-426614174000",
                ],
            ),
            (
                "ptp_clockid",
                "CLOCKID",
                true,
                "00:1b:44:ff:fe:11:3a:b7",
                &["00:1B:44:FF:FE:11:3A:B7"],
            ),
            (
                "login",
                "LOGIN",
                false,
                "acct042",
                &["acct042", "ACCT042", "Acct042"],
            ),
            ("credential", "SECRET", false, "S3cr-t_x", &["S3cr-t_x"]),
        ];
        let mut neighbours: Vec<char> = (0x20u8..0x7f).map(char::from).collect();
        neighbours.extend([
            '\t',
            '\u{e9}',
            '\u{df}',
            '\u{a0}',
            '\u{2028}',
            '\u{3a9}',
            '\u{4e2d}',
            '\u{1f600}',
            '\u{378}',
        ]);
        for large in [false, true] {
            let mut v = Vault::new();
            let mut eids = Vec::new();
            for &(cat, prefix, fold, value, _) in values {
                eids.push(v.resolve_plain(cat, prefix, value, fold));
            }
            if large {
                for i in 0..AUTOMATON_MAX + 200 {
                    v.resolve_plain("login", "LOGIN", &format!("filler{i:05}"), false);
                }
            }
            let k = KnownSet::build(&v, 0..v.len(), &|_, _, _| false);
            assert_eq!(k.hashed(), large);
            let e = Engine {
                dets: &none,
                known: vec![&k],
                structured: false,
                dns: None,
            };
            for (&(cat, _, _, stored, notations), &eid) in values.iter().zip(&eids) {
                let tok = v.entries[eid as usize].token.to_string();
                // a neighbour that makes another notation of the same address with the
                // notation (a leading `0`) is part of the value
                let same = |t: &str| {
                    family(cat).is_some_and(|f| {
                        notation::addr_of(f, t).is_some()
                            && notation::addr_of(f, t) == notation::addr_of(f, stored)
                    })
                };
                for n in notations {
                    for &c in &neighbours {
                        for (l, r) in [(c, c), (c, ' '), (' ', c)] {
                            let text = format!("x {l}{n}{r} y");
                            let lv = l.is_ascii_alphanumeric() && same(&format!("{l}{n}"));
                            let rv = r.is_ascii_alphanumeric() && same(&format!("{n}{r}"));
                            // what stands beside the value: the neighbour, or the space
                            // before or after a neighbour that is part of it
                            let alone = !(l.is_ascii_alphanumeric() && !lv)
                                && !(r.is_ascii_alphanumeric() && !rv);
                            let (_, found) = e.whole(None, &text, false, &[], &mut Uses::default());
                            let known =
                                found.iter().filter(|f| f.category == "known-value").count();
                            assert_eq!(
                                known,
                                usize::from(alone),
                                "verify, large {large}: {text:?}"
                            );
                            let mut uses = Uses::default();
                            let (out, _) = e.whole(Some(&mut v), &text, false, &[], &mut uses);
                            let want = if alone {
                                let side = |c: char, part: bool| {
                                    if part { String::new() } else { c.to_string() }
                                };
                                format!("x {}{tok}{} y", side(l, lv), side(r, rv))
                            } else {
                                text.clone()
                            };
                            assert_eq!(out, want, "strip, large {large}: {text:?}");
                        }
                    }
                }
            }
            // a value the map holds as IPv4, inside an IPv4-mapped IPv6 form (F6)
            let (out, _) = e.whole(
                Some(&mut v),
                "a:::ffff:010.020.030.040 b",
                false,
                &[],
                &mut Uses::default(),
            );
            assert_eq!(out, "a:::ffff:<IP_1> b", "large {large}");
        }
    }
}

#[cfg(test)]
mod grammar_tests {
    use super::*;

    #[test]
    fn token_shapes() {
        assert!(is_token("<IP_1>"));
        assert!(is_token("<DEV0001.HOST_2>"));
        assert!(is_token("{IP_NET1_3}"));
        assert!(!is_token("<IP_1}"));
        assert!(!is_token("<ip_1>"));
    }
}
