//! Other spellings of a text (ruling R36). JSON writes `CORP\ann` as `CORP\\ann` and may
//! write any letter as `\u00e9`; CSV writes a quote as two. A log, a cell or a name can hold
//! such text whatever its kind, and JSON can hold JSON, so escapes of escapes occur too.
//!
//! [`readings_in`] gives a stretch of text in every way it can be read, with the way back
//! from a place in a reading to the place in the text. Whoever looks for a value it was
//! given by name (the known values, the denylist and entity table, the model pass) looks
//! in the readings as it looks in the text, so all of them read the same spellings.
//!
//! Nobody can tell for sure whether `C:\new` is a path or a drive letter before a line
//! break, so nothing here guesses: a value is there when any reading shows it whole.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};

use crate::jsontext::{DEPTH, Json, simple_escape};
use crate::text;

/// Text kept around a stretch that is read again, as context.
const CONTEXT: usize = 64;

/// The end of a `\uXXXX` escape after its backslash.
const HEX_LEN: usize = 5;

/// The JSON escape at the start of `s`: what it stands for and its length.
pub fn json_unit(s: &str) -> Option<(char, usize)> {
    let b = s.as_bytes();
    if b.first() != Some(&b'\\') {
        return None;
    }
    let next = *b.get(1)?;
    if next != b'u' {
        return simple_escape(next).map(|c| (c as char, 2));
    }
    let hex = |s: &str| {
        let h = s.strip_prefix("\\u")?.get(..4)?;
        let all = h.bytes().all(|b| b.is_ascii_hexdigit());
        all.then(|| u32::from_str_radix(h, 16).ok())?
    };
    let first = hex(s)?;
    if let Some(c) = char::from_u32(first) {
        return Some((c, 6));
    }
    let pair = hex(&s[6..]).filter(|l| (0xD800..0xDC00).contains(&first) && l >> 10 == 0x37);
    Some(match pair {
        Some(low) => {
            let c = 0x10000 + ((first - 0xD800) << 10) + (low - 0xDC00);
            (char::from_u32(c).unwrap_or('\u{FFFD}'), 12)
        }
        None => ('\u{FFFD}', 6),
    })
}

/// The doubled quote of a quoted CSV field at the start of `s`.
pub fn csv_unit(s: &str) -> Option<(char, usize)> {
    s.starts_with("\"\"").then_some(('"', 2))
}

/// The escape that ends at `i`, in the text as it stands: what it gives and its length.
/// Its backslash may be written `\u005c`.
pub fn escape_before(s: &str, i: usize) -> Option<(char, usize)> {
    let b = &s.as_bytes()[..i];
    let simple = simple_escape(*b.last()?).map(char::from);
    if let Some(c) = simple.filter(|_| b[..i - 1].ends_with(b"\\")) {
        return Some((c, 2));
    }
    let k = i.checked_sub(6)?;
    if let Some(u) = b[k..].starts_with(b"\\u").then(|| json_unit(&s[k..i])) {
        return u.filter(|u| u.1 == 6);
    }
    let coded = b[k.checked_sub(1)?..i - 1].eq_ignore_ascii_case(b"\\u005c");
    simple.filter(|_| coded).map(|c| (c, 7))
}

/// Can a value begin at `i`, where a character that `joins` may not stand right before it?
/// It can when the text there is that of an escape giving another: the `n` of `\n`.
pub fn begins_at(s: &str, i: usize, joins: fn(char) -> bool) -> bool {
    !text::char_before(s, i).is_some_and(joins)
        || escape_before(s, i).is_some_and(|(c, _)| !joins(c))
}

/// Does `rest`, right after an escaped quote, show that the quote closes no string, but is
/// part of the text it stands in? An empty one says nothing, so it may.
pub fn after_inner_quote(rest: &str) -> bool {
    let plain = rest.trim_start_matches('\\');
    let Some(c) = plain.chars().next() else {
        return true;
    };
    if plain.len() < rest.len() {
        let k = rest.len() - plain.len() - 1;
        let cut_off = plain.len() < HEX_LEN && !plain.contains(|c: char| !c.is_alphanumeric());
        return cut_off
            || json_unit(&rest[k..]).is_some_and(|(c, n)| n > 2 && !text::is_space(c) && c >= ' ');
    }
    !(text::is_space(c) || c < ' ' || ",;:.!?&|()[]{}<>'\"".contains(c))
}

/// May `c` stand on either side of a quote of its own, or of an empty string?
pub fn around(c: Option<&u8>) -> bool {
    c.is_none_or(|c| b" \t\r\n,;:|()[]{}".contains(c))
}

/// How a quote is written: the backslashes before it, and how many quotes stand for it.
#[derive(Clone, Copy)]
struct Level {
    slashes: usize,
    quotes: usize,
}

impl Level {
    fn of(quote: &str) -> Level {
        Level {
            slashes: quote.bytes().take_while(|c| *c == b'\\').count(),
            quotes: quote.matches('"').count().max(1),
        }
    }
}

/// Quotes that follow each other, written alike: `"""`, or `\"\"`.
struct Quotes {
    start: usize,
    end: usize,
    /// The backslashes before each, or before each two of `\""\""`.
    slashes: usize,
    count: usize,
}

impl Quotes {
    /// All of `quotes`, unless something else is among them.
    fn all(quotes: &str) -> Option<Quotes> {
        Quotes::after(quotes, 0).filter(|q| q.start == 0 && q.end == quotes.len())
    }

    /// The first in the line that goes on at `from`.
    fn after(text: &str, from: usize) -> Option<Quotes> {
        let b = &text.as_bytes()[from..];
        let q = b.iter().position(|c| matches!(c, b'"' | b'\n'))?;
        if b[q] == b'\n' {
            return None;
        }
        let slashes = b[..q].iter().rev().take_while(|c| **c == b'\\').count();
        let quotes = b[q..].iter().take_while(|c| **c == b'"').count();
        let unit = &b[q - slashes..q + quotes];
        let units = b[q - slashes..].chunks_exact(unit.len());
        let n = units.take_while(|c| *c == unit).count();
        let start = from + q - slashes;
        Some(Quotes {
            start,
            end: start + n * unit.len(),
            slashes,
            count: n * quotes,
        })
    }

    /// The last in the line up to `to`, looked for in `text[from..to]`.
    fn before(text: &str, from: usize, to: usize) -> Option<Quotes> {
        let b = &text.as_bytes()[from..to];
        let q = b.iter().rposition(|c| matches!(c, b'"' | b'\n'))?;
        if b[q] == b'\n' {
            return None;
        }
        let run = |to: usize, c: u8| b[..to].iter().rev().take_while(|x| **x == c).count();
        let quotes = run(q + 1, b'"');
        let slashes = run(q + 1 - quotes, b'\\');
        let unit = &b[q + 1 - quotes - slashes..=q];
        let units = b[..=q].rchunks_exact(unit.len());
        let mut n = units.take_while(|c| *c == unit).count();
        // the first of them may have more backslashes: `\\\"\"` is not two of `\"`
        if n > 1 && slashes > 0 && run(q + 1 - n * unit.len(), b'\\') > 0 {
            n -= 1;
        }
        Some(Quotes {
            start: from + q + 1 - n * unit.len(),
            end: from + q + 1,
            slashes,
            count: n * quotes,
        })
    }

    /// Is it an empty string at `level`?
    fn is_empty(&self, b: &[u8], level: Level) -> bool {
        self.count == 2 * level.quotes
            && opens_after(b[..self.start].last())
            && around(b.get(self.end))
    }
}

/// May a string open right after `c`?
fn opens_after(c: Option<&u8>) -> bool {
    around(c) || c == Some(&b'=')
}

/// Of the quotes that start at `p`, is the first the opening quote of a string that begins
/// with a doubled one (`"""North"" gate"`)?
fn opens_doubled(b: &[u8], p: usize) -> bool {
    // asked first, so that a long run of quotes is gone over once
    if !opens_after(b[..p].last()) {
        return false;
    }
    let n = b[p..].iter().take_while(|c| **c == b'"').count();
    n > 1 && n % 2 == 1 && !around(b.get(p + n))
}

/// Of the quote that ends the value `text[start..end]`, written from `last` on and read from
/// `pair`: where the value ends.
fn quote_end(text: &str, start: usize, last: usize, pair: Pair, end: usize) -> usize {
    let half = last + pair.half as usize;
    let level = Level::of(&text[half..end]);
    let one = &text[last..half];
    let own = match Quotes::all(one) {
        Some(q) => Level {
            slashes: q.slashes,
            quotes: q.count,
        },
        // a backslash written `\u005c`
        None if pair.first == pair.half && one.ends_with('"') => Level {
            slashes: one.matches('\\').count(),
            quotes: 1,
        },
        // written in more than one way, such as `\u0022"`: only the first is the value's
        None => return last + pair.first as usize,
    };
    let on = || goes_on(text, end, level);
    let doubled = match own.slashes.cmp(&level.slashes) {
        Ordering::Less => false,
        Ordering::Equal => own.quotes == level.quotes && on(),
        Ordering::Greater => in_doubled(text, start, level).unwrap_or_else(on),
    };
    if doubled { end } else { half }
}

/// The same for the quote that begins the value at `start`, written up to `end`: where the
/// value starts.
fn quote_start(text: &str, start: usize, pair: Pair, end: usize) -> usize {
    let half = start + pair.half as usize;
    let own = Level::of(&text[start..half]);
    let Some(level) = Quotes::all(&text[half..end]) else {
        return start + pair.last as usize;
    };
    let doubled = match own.slashes.cmp(&level.slashes) {
        Ordering::Less => false,
        Ordering::Equal => own.quotes == level.count && came_in(text, start, own),
        Ordering::Greater => true,
    };
    if doubled { start } else { half }
}

/// How far back to look for the quote that opens a string.
const OPENING: usize = 1024;

/// Are quotes doubled where the string that holds `at` opens? A string of JSON always shows
/// its opening quote, so an escaped quote tells by it. `None` when it is too far away.
fn in_doubled(text: &str, at: usize, level: Level) -> Option<bool> {
    let from = text::floor_boundary(text, at.saturating_sub(OPENING));
    let mut to = at;
    loop {
        let q = Quotes::before(text, from, to)?;
        match q.slashes.cmp(&level.slashes) {
            Ordering::Less => return Some(false),
            Ordering::Equal => return Some(q.count >= 2 * level.quotes),
            Ordering::Greater => to = q.start,
        }
    }
}

/// Is there a closing quote of this `level` yet to come after `at`? If so the quotes that
/// end at `at` did not close their string.
fn goes_on(text: &str, at: usize, level: Level) -> bool {
    let b = text.as_bytes();
    let mut from = at;
    while let Some(q) = Quotes::after(text, from) {
        if q.slashes != level.slashes {
            return q.slashes > level.slashes;
        }
        if q.count < level.quotes {
            return false;
        }
        if q.start == at {
            return true;
        }
        if !q.is_empty(b, level) {
            let ends = b.get(q.end).is_none_or(|c| b"\r\n\t,;|)]}".contains(c));
            let doubled = (q.count / level.quotes).is_multiple_of(2);
            return doubled || ends || !opens_after(b[..q.start].last());
        }
        from = q.end;
    }
    false
}

/// Is a string of this `level` open before `at`? If so the quotes that start at `at` did not
/// open it.
fn came_in(text: &str, at: usize, level: Level) -> bool {
    let b = text.as_bytes();
    let mut to = at;
    while let Some(q) = Quotes::before(text, 0, to) {
        if q.slashes != level.slashes {
            return q.slashes > level.slashes;
        }
        if q.count < level.quotes {
            return false;
        }
        if q.end == at {
            return true;
        }
        if !q.is_empty(b, level) {
            let c = b[..q.start].last();
            let begins = c.is_none_or(|c| b"\r\n\t,;:|=([{".contains(c));
            let doubled = (q.count / level.quotes).is_multiple_of(2);
            return doubled || begins || !around(b.get(q.end));
        }
        to = q.start;
    }
    false
}

/// Does `value` hold a quote with nothing beside it that shows its doubled form is not an
/// empty string (`5 " pipe`)? Whoever looks for one asks for `empty` in [`Look`].
pub fn has_lone_quote(value: &str) -> bool {
    let b = value.as_bytes();
    let at = |i: usize| b[i] == b'"' && around(b[..i].last()) && around(b.get(i + 1));
    (0..b.len()).any(at)
}

/// Does an escape or a doubled quote start at `i`? Two quotes with nothing beside them
/// but what goes round a value (`"note": "",`) are an empty string, unless `empty` says
/// that they count too.
fn unit_at(b: &[u8], i: usize, empty: bool) -> bool {
    match &b[i..] {
        [b'"', b'"', rest @ ..] => empty || !(around(b[..i].last()) && around(rest.first())),
        [b'\\', b'u', h @ ..] => h.len() >= 4 && h[..4].iter().all(u8::is_ascii_hexdigit),
        [b'\\', c, ..] => simple_escape(*c).is_some(),
        _ => false,
    }
}

/// Does `s` hold an escape or a doubled quote at all?
pub fn has_unit(s: &str) -> bool {
    next_unit(s.as_bytes(), 0, s.len(), false).is_some()
}

/// The first escape or doubled quote that starts in `text[from..to]`.
pub fn next_escape(text: &str, from: usize, to: usize) -> Option<usize> {
    next_unit(text.as_bytes(), from, to, false)
}

/// The first escape or doubled quote that starts in `b[from..to]`.
fn next_unit(b: &[u8], from: usize, to: usize, empty: bool) -> Option<usize> {
    let begins = |(p, q): (&u8, &u8)| (*p == b'\\') | (*p == b'"') & (*q == b'"');
    let mut i = from;
    while i + 1 < to {
        let pairs = |n: usize| b[i..i + n].iter().zip(&b[i + 1..=i + n]);
        // most text holds neither: go over it in blocks
        if i + 64 < to && !pairs(64).fold(false, |any, x| any | begins(x)) {
            i += 64;
            continue;
        }
        let n = (to - 1 - i).min(64);
        let Some(k) = pairs(n).position(begins) else {
            i += n;
            continue;
        };
        i += k;
        if unit_at(&b[..to], i, empty) {
            return Some(i);
        }
        // the second quote of an empty string starts nothing
        i += if b[i] == b'"' { 2 } else { 1 };
    }
    None
}

/// The first escaped or doubled quote that starts in `text[from..to]`, or `\uXXXX`, which may
/// be one or a letter.
pub fn next_quote(text: &str, from: usize, to: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut at = from;
    while let Some(i) = next_unit(b, at, to, false) {
        if b[i] == b'"' || matches!(b[i + 1], b'"' | b'u') {
            return Some(i);
        }
        at = i + 1;
    }
    None
}

/// `s` with each escape decoded once.
pub fn decode_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some(k) = s[i..].find('\\') {
        out.push_str(&s[i..i + k]);
        i += k;
        let (c, n) = json_unit(&s[i..]).unwrap_or(('\\', 1));
        out.push(c);
        i += n;
    }
    out.push_str(&s[i..]);
    out
}

/// One character of a reading that the text spells with several.
#[derive(Clone, Copy, Debug)]
struct Mark {
    at: u32,
    raw: u32,
    raw_len: u16,
    len: u8,
    /// It is a `\uXXXX` or a `\/`: what a detector reads as text of the value it is in or
    /// beside, or takes for the value's end. Also an escape written with one.
    wide: bool,
    /// Which decoding gave it: 1 for the first.
    step: u8,
    /// It is a quote read from two.
    pair: Option<Pair>,
}

/// Two quotes read as one. The second may be the closing quote of the string that the first
/// ends, or the first the opening quote of the one the second begins. Places are counted from
/// where the mark starts in the whole text; each of the two may itself be read from more.
#[derive(Clone, Copy, Debug)]
struct Pair {
    /// Where the second starts.
    half: u16,
    /// Where the very first quote ends, and where the very last starts.
    first: u16,
    last: u16,
}

impl Pair {
    /// The same places, counted from `by` earlier.
    fn moved(self, by: usize) -> Pair {
        let by = by.min(u16::MAX as usize) as u16;
        Pair {
            half: self.half.saturating_add(by),
            first: self.first.saturating_add(by),
            last: self.last.saturating_add(by),
        }
    }
}

/// One way to read a stretch of text.
pub struct Reading {
    /// The stretch as it reads, with a little of the text around it: values are looked
    /// for in `text[start..end]`.
    pub text: String,
    pub start: usize,
    pub end: usize,
    /// Where `text` starts in the whole text.
    raw: usize,
    marks: Vec<Mark>,
    /// How many times the text was decoded for this reading.
    pub steps: usize,
    /// Every time, JSON escapes were: a string that deep in JSON strings reads so.
    pub json: bool,
    /// The last time, doubled quotes were.
    pub doubled: bool,
    /// One binary digit for each time, 0 for doubled quotes. Of as many steps, the least takes
    /// off first what was put round the text last: `\""` is an escape in a quoted CSV field.
    pub order: usize,
}

impl Reading {
    /// Where the character at `i` starts in the whole text; `end` gives the stretch's end.
    pub fn raw(&self, i: usize) -> usize {
        let k = self.marks.partition_point(|m| m.at as usize <= i);
        match k.checked_sub(1).map(|j| self.marks[j]) {
            None => self.raw + i,
            Some(m) if m.at as usize == i => m.raw as usize,
            Some(m) => m.raw as usize + m.raw_len as usize + (i - m.at as usize - m.len as usize),
        }
    }

    /// Where the value found at `[s, e)` of this reading stands in `text`, the whole text. A
    /// quote that opens or closes the string around it is not part of it, though it may read
    /// as half of a doubled quote: `"5\""` is `5"` in quotes. The value is hidden either way,
    /// so where nothing tells, the quote stays.
    pub fn place(&self, text: &str, s: usize, e: usize) -> (usize, usize) {
        let (start, end) = (self.raw(s), self.raw(e));
        let value = &self.text[s..e];
        let (mut a, mut b) = (start, end);
        // `\u005C` is `\u005c`
        let same = str::eq_ignore_ascii_case;
        if value.len() > 1 && value.ends_with(['"', '\\']) {
            let last = self.raw(e - 1);
            let as_inner = |i: &str| text[last..end].get(..i.len()).is_some_and(|x| same(x, i));
            b = match (self.inner(text, s, e, e - 1), self.pair(e - 1)) {
                (Some(i), _) if as_inner(i) => last + i.len(),
                (_, Some(pair)) => quote_end(text, start, last, pair, end),
                _ => end,
            };
        }
        if value.starts_with(['"', '\\']) {
            let first = self.raw(s + 1);
            let as_inner = |i: &str| {
                let k = (first - start).checked_sub(i.len());
                k.and_then(|k| text[start..first].get(k..))
                    .is_some_and(|x| same(x, i))
            };
            a = match (self.inner(text, s, e, s), self.pair(s)) {
                (Some(i), _) if as_inner(i) => first - i.len(),
                (_, Some(pair)) => quote_start(text, start, pair, first),
                _ => start,
            };
        }
        if a < b { (a, b) } else { (start, end) }
    }

    /// How the text writes the quote or backslash at `i` where it stands again inside the
    /// value at `[s, e)`: one spelling writes every one of them alike.
    fn inner<'t>(&self, text: &'t str, s: usize, e: usize, i: usize) -> Option<&'t str> {
        let quote = self.text.as_bytes()[i];
        let k = (s + 1..e - 1).find(|&k| self.text.as_bytes()[k] == quote)?;
        Some(&text[self.raw(k)..self.raw(k + 1)])
    }

    /// The two quotes that the one at `i` is read from.
    fn pair(&self, i: usize) -> Option<Pair> {
        let k = self
            .marks
            .binary_search_by_key(&(i as u32), |m| m.at)
            .ok()?;
        self.marks[k].pair
    }

    /// Which decoding gave the character at `i`: 0 when the text writes it as itself.
    pub fn step(&self, i: usize) -> usize {
        let k = self.marks.binary_search_by_key(&(i as u32), |m| m.at);
        k.map_or(0, |k| self.marks[k].step as usize)
    }

    /// Does the doubled quote at `i` stand in a quoted CSV field, whose quotes are doubled?
    /// If not, two quotes are more likely an empty string (`pwd="" x=""`).
    pub fn in_field(&self, text: &str, i: usize) -> bool {
        self.pair(i).is_some_and(|pair| {
            let (at, end) = (self.raw(i), self.raw(i + 1));
            let (first, second) = text[at..end].split_at(pair.half as usize);
            // `\""` is one escaped quote, doubled: an empty string would be `\""\""`
            if first != second {
                return true;
            }
            let level = Level::of(first);
            let from = text::floor_boundary(text, at.saturating_sub(OPENING));
            came_in(&text[from..], at - from, level)
        })
    }

    /// Does an escape or doubled quote stand in `[s, e)` of this reading, or right beside
    /// it? What is found elsewhere is found in the text as written too.
    pub fn touched(&self, s: usize, e: usize) -> bool {
        let k = self.marks.partition_point(|m| m.at as usize <= e);
        k.checked_sub(1)
            .is_some_and(|j| self.marks[j].at as usize + self.marks[j].len as usize >= s)
    }

    /// The escape or doubled quote that ends at `i`.
    fn mark_before(&self, i: usize) -> Option<Mark> {
        let k = self.marks.partition_point(|m| (m.at as usize) < i);
        let m = self.marks[k.checked_sub(1)?];
        (m.at as usize + m.len as usize == i).then_some(m)
    }

    /// Does a `\uXXXX` or a `\/` stand in `[s, e)` of this reading, or right beside it?
    pub fn wide_in(&self, s: usize, e: usize) -> bool {
        let k = self.marks.partition_point(|m| m.at as usize <= e);
        self.marks[..k]
            .iter()
            .rev()
            .take_while(|m| m.at as usize + m.len as usize >= s)
            .any(|m| m.wide)
    }

    /// Does the text write the character at `i` as `\uXXXX`, or is it an escaped quote that
    /// does not close a string?
    pub fn escaped(&self, i: usize) -> bool {
        let mark = |i: usize| {
            let k = self.marks.binary_search_by_key(&(i as u32), |m| m.at);
            k.ok().map(|k| self.marks[k])
        };
        let inner = |rest: &str| match mark(i + 1).filter(|m| m.wide) {
            Some(_) => !rest.starts_with(|c: char| text::is_space(c) || c < ' '),
            None => after_inner_quote(rest),
        };
        let quote = self.text[i..].strip_prefix('"');
        mark(i).is_some_and(|m| m.wide || quote.is_some_and(inner))
    }

    /// The length in the text of the escape that ends at `i`, read here already or still to
    /// be read; 0 when there is none.
    pub fn escape_before(&self, i: usize) -> usize {
        let read = self.mark_before(i).map_or(0, |m| m.raw_len as usize);
        let written =
            escape_before(&self.text, i).map_or(0, |(_, n)| self.raw(i) - self.raw(i - n));
        read.max(written)
    }

    /// Is the character before `i` a backslash or a quote that the text writes as two? The
    /// text shows a value ending there whole whatever follows, as its first half does.
    pub fn ends_in_pair(&self, i: usize) -> bool {
        self.mark_before(i).is_some() && self.text[..i].ends_with(['\\', '"'])
    }

    /// This reading with `unit` applied from left to right, or `None` when nothing
    /// changes. `empty` is that of `unit_at`.
    fn read(
        &self,
        unit: fn(&str) -> Option<(char, usize)>,
        lead: char,
        empty: bool,
    ) -> Option<Reading> {
        let s = &self.text;
        let mut out = Reading {
            text: String::with_capacity(s.len()),
            start: self.start,
            end: 0,
            raw: self.raw,
            marks: Vec::new(),
            steps: self.steps + 1,
            json: self.json && lead == '\\',
            doubled: lead == '"',
            order: self.order << 1 | usize::from(lead == '\\'),
        };
        let mut old = self.marks.iter().peekable();
        let (mut i, mut changed) = (0, false);
        // the text around the stretch is context, as it is written
        let mut from = self.start;
        loop {
            let hit = s[from..self.end].find(lead).map(|k| from + k);
            let upto = hit.unwrap_or(s.len());
            let shift = out.text.len();
            while let Some(m) = old.next_if(|m| (m.at as usize) < upto) {
                out.marks.push(Mark {
                    at: (m.at as usize - i + shift) as u32,
                    ..*m
                });
            }
            if hit.is_none() {
                out.end = shift + (self.end - i);
            }
            out.text.push_str(&s[i..upto]);
            let Some(p) = hit else { break };
            i = p;
            let found = unit_at(&s.as_bytes()[..self.end], p, empty).then(|| unit(&s[p..self.end]));
            let Some((c, n)) = found.flatten() else {
                // an empty string is passed over whole
                from = p + 1 + usize::from(s[p..self.end].starts_with("\"\""));
                continue;
            };
            if lead == '"' && opens_doubled(&s.as_bytes()[..self.end], p) {
                from = p + 1;
                continue;
            }
            changed = true;
            let raw = self.raw(p);
            let mut wide = n > 2 || c == '/';
            // of the characters read, the pair each quote is itself read from
            let mut pairs = [None; 2];
            while let Some(m) = old.next_if(|m| (m.at as usize) < p + n) {
                wide |= m.wide;
                if let Some(pair) = pairs.get_mut(m.at as usize - p) {
                    *pair = m.pair.map(|p| p.moved(m.raw as usize - raw));
                }
            }
            let half = (self.raw(p + 1) - raw).min(u16::MAX as usize) as u16;
            let pair = match (lead, c) {
                ('"', _) => Some(Pair {
                    half,
                    first: pairs[0].map_or(half, |p| p.first),
                    last: pairs[1].map_or(half, |p| p.last),
                }),
                (_, '"') => pairs[1],
                _ => None,
            };
            out.marks.push(Mark {
                at: out.text.len() as u32,
                raw: raw as u32,
                raw_len: (self.raw(p + n) - raw).min(u16::MAX as usize) as u16,
                len: c.len_utf8() as u8,
                wide,
                step: out.steps as u8,
                pair,
            });
            out.text.push(c);
            i = p + n;
            from = i;
        }
        changed.then_some(out)
    }
}

/// How deep in JSON strings each of the `places` (ascending) of `text` is, for the
/// reader `json` as it stands at `from`.
pub fn depths(text: &str, from: usize, json: &Json, places: &[usize]) -> Vec<usize> {
    let mut json = json.clone();
    let mut at = from;
    places
        .iter()
        .map(|&p| {
            json.feed(&text[at..p]);
            at = p;
            json.depth()
        })
        .collect()
}

/// What to look for in the readings of a text.
#[derive(Clone, Copy)]
pub struct Look {
    /// The longest value looked for, in bytes. A value that holds or touches an escape lies
    /// within `reach` of it, so only that much text around each is read again, and text
    /// with none costs one look.
    pub reach: usize,
    /// How many times to decode (`jsontext::DEPTH` for a file).
    pub depth: usize,
    /// Read `""` as a doubled quote where it looks like an empty string too, since a value
    /// looked for needs it ([`has_lone_quote`]).
    pub empty: bool,
}

/// Every other way to read `text[from..to]` near an escape or a doubled quote: with JSON
/// escapes decoded, with doubled quotes read as one, and each of those again. `f` gets
/// each reading and says whether to go on; the result says whether every one was given.
///
/// `from` must not fall inside an escape. When the text goes on after `to`, a value may be
/// cut off there: every value that starts before the `tail` returned is seen whole (`tail`
/// only ever gets smaller).
pub fn readings_in(
    text: &str,
    (from, to): (usize, usize),
    look: Look,
    tail: &mut usize,
    f: &mut dyn FnMut(&Reading) -> bool,
) -> bool {
    let b = text.as_bytes();
    let reach = look.reach + 8;
    let mut next = next_unit(b, from, to, look.empty);
    while let Some(first) = next {
        let lo = text::floor_boundary(text, first.saturating_sub(reach).max(from));
        let mut last = first;
        loop {
            // a run of backslashes is one place, whatever pairs it makes
            next = next_unit(b, last + 1, to, look.empty);
            match next {
                Some(n) if n <= last + HEX_LEN + 2 * reach => last = n,
                _ => break,
            }
        }
        let hi = text::floor_boundary(text, (last + HEX_LEN + 1 + reach).min(to));
        let cut_off = hi == to;
        let ok = every_reading(text, (lo, hi), look.depth, look.empty, &mut |r| {
            if cut_off {
                let at = text::floor_boundary(&r.text, r.end.saturating_sub(reach).max(r.start));
                *tail = (*tail).min(r.raw(at));
            }
            f(r)
        });
        if !ok {
            return false;
        }
    }
    true
}

/// Where the first `\uXXXX` or `\/` in `s` starts.
pub fn next_wide(s: &str) -> Option<usize> {
    let mut all = s.match_indices('\\').map(|(k, _)| k);
    all.find(|&k| s[k..].starts_with("\\/") || json_unit(&s[k..]).is_some_and(|u| u.1 > 2))
}

/// Every other way to read the lines of `text[from..to]` that hold a `\uXXXX` or a `\/`,
/// for the built-in detectors, whose values have no greatest length. Lines that follow each
/// other are read together.
pub fn line_readings(
    text: &str,
    (from, to): (usize, usize),
    f: &mut dyn FnMut(&Reading) -> bool,
) -> bool {
    let next = |from: usize| next_wide(&text[from..to]).map(|k| from + k);
    let line_end = |i: usize| text[i..to].find('\n').map_or(to, |k| i + k + 1);
    let mut hit = next(from);
    while let Some(i) = hit {
        let lo = text[from..i].rfind('\n').map_or(from, |k| from + k + 1);
        let mut hi = line_end(i);
        loop {
            hit = next(hi);
            match hit {
                Some(n) if !text[hi..n].contains('\n') => hi = line_end(n),
                _ => break,
            }
        }
        if !every_reading(text, (lo, hi), DEPTH, false, f) {
            return false;
        }
    }
    true
}

/// Every way to read each line of `text[from..to]` in which `next` finds a place, at or after
/// the one it is given; first as it is written. Only escaped and doubled quotes are of
/// interest: a reading that shows them all is not read again.
pub fn readings_of_lines(
    text: &str,
    (from, to): (usize, usize),
    next: &dyn Fn(usize) -> Option<usize>,
    f: &mut dyn FnMut(&Reading) -> bool,
) -> bool {
    let mut at = from;
    while let Some(i) = next(at) {
        let lo = text[from..i].rfind('\n').map_or(from, |k| from + k + 1);
        at = text[i..to].find('\n').map_or(to, |k| i + k + 1);
        let base = as_written(text, (lo, at));
        if !f(&base) || !deeper(&base, DEPTH, false, true, &mut HashSet::new(), f) {
            return false;
        }
    }
    true
}

/// Give `f` every other reading of `text[lo..hi]`, each once.
fn every_reading(
    text: &str,
    range: (usize, usize),
    depth: usize,
    empty: bool,
    f: &mut dyn FnMut(&Reading) -> bool,
) -> bool {
    let base = as_written(text, range);
    deeper(&base, depth, empty, false, &mut HashSet::new(), f)
}

/// `text[lo..hi]` as it stands, with a little of the text around it.
fn as_written(text: &str, (lo, hi): (usize, usize)) -> Reading {
    let before = text::floor_boundary(text, lo.saturating_sub(CONTEXT));
    let after = text::char_at(text, hi).map_or(hi, |c| hi + c.len_utf8());
    Reading {
        text: text[before..after].to_string(),
        start: lo - before,
        end: hi - before,
        raw: before,
        marks: Vec::new(),
        steps: 0,
        json: true,
        doubled: false,
        order: 0,
    }
}

/// Give `f` every reading made from `r` that is not in `seen`. For `quotes`, one that shows
/// every quote is not read again, and two that say the same after another number of steps
/// both count; of as many, the one that takes doubled quotes off first is given.
fn deeper(
    r: &Reading,
    depth: usize,
    empty: bool,
    quotes: bool,
    seen: &mut HashSet<u64>,
    f: &mut dyn FnMut(&Reading) -> bool,
) -> bool {
    if depth == 0 || quotes && next_quote(&r.text, r.start, r.end).is_none() {
        return true;
    }
    type Unit = fn(&str) -> Option<(char, usize)>;
    let mut units: [(Unit, char); 2] = [(json_unit, '\\'), (csv_unit, '"')];
    if quotes {
        units.reverse();
    }
    for (unit, lead) in units {
        let Some(next) = r.read(unit, lead, empty) else {
            continue;
        };
        let mut h = DefaultHasher::new();
        next.text.hash(&mut h);
        if quotes {
            next.steps.hash(&mut h);
        }
        if seen.insert(h.finish())
            && !(f(&next) && deeper(&next, depth - 1, empty, quotes, seen, f))
        {
            return false;
        }
    }
    true
}

/// Is `p` inside an escape or a doubled quote of `text[from..]`, at any depth, or between
/// two that may read as one? A place that is not can end a piece of text without changing
/// how either side reads.
pub fn splits_unit(text: &str, from: usize, p: usize) -> bool {
    let b = text.as_bytes();
    if p <= from || p >= b.len() {
        return false;
    }
    match b[p - 1] {
        b'\\' => return true,
        b'"' => return matches!(b[p], b'"' | b'\\'),
        c if !c.is_ascii_alphanumeric() => return false,
        _ => {}
    }
    // the letters and digits before `p`, and the backslash they follow
    let lo = p.saturating_sub(HEX_LEN).max(from);
    let k = b[lo..p]
        .iter()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric())
        .count();
    let Some(q) = (p - k)
        .checked_sub(1)
        .filter(|&q| q >= from && b[q] == b'\\')
    else {
        return false;
    };
    let escape = &b[q + 1..p];
    if escape[0] != b'u' {
        return false;
    }
    let digits = escape[1..].iter().all(u8::is_ascii_hexdigit);
    if escape.len() < HEX_LEN {
        return digits && b[p].is_ascii_hexdigit();
    }
    // a whole escape: one that gives a backslash, a quote, the letter of an escape or half
    // a pair can be part of what is beside it
    let goes_on = matches!(b[p], b'\\' | b'"');
    let hex = escape[1..].to_ascii_lowercase();
    digits
        && (matches!(
            &hex[..],
            b"005c" | b"0062" | b"0066" | b"006e" | b"0072" | b"0074" | b"0075"
        ) || goes_on && (hex == b"0022" || matches!(&hex[..2], b"d8" | b"d9" | b"da" | b"db")))
}

/// The nearest place at or before `p`, not before `from`, that [`splits_unit`] allows;
/// `p` itself when there is none.
pub fn whole_units(text: &str, from: usize, p: usize) -> usize {
    (from + 1..=p)
        .rev()
        .find(|&q| text.is_char_boundary(q) && !splits_unit(text, from, q))
        .unwrap_or(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsontext::DEPTH;

    fn look(reach: usize) -> Look {
        Look {
            reach,
            depth: DEPTH,
            empty: false,
        }
    }

    fn told(r: &Reading) -> (String, Vec<usize>) {
        let at = (r.start..=r.end)
            .filter(|&i| r.text.is_char_boundary(i))
            .map(|i| r.raw(i))
            .collect();
        (r.text[r.start..r.end].to_string(), at)
    }

    fn all(text: &str, reach: usize) -> Vec<(String, Vec<usize>)> {
        let mut out = Vec::new();
        let mut tail = usize::MAX;
        let whole = readings_in(text, (0, text.len()), look(reach), &mut tail, &mut |r| {
            out.push(told(r));
            true
        });
        assert!(whole);
        out
    }

    #[test]
    fn a_text_is_read_every_way_and_mapped_back() {
        assert_eq!(all(r"x\\y", 9), [(r"x\y".into(), vec![0, 1, 3, 4])]);
        let got = all(r#"\\\"\u00e9"#, 9);
        assert_eq!(got[0], ("\\\"\u{e9}".into(), vec![0, 2, 4, 10]));
        assert_eq!(got[1], ("\"\u{e9}".into(), vec![0, 4, 10]));
        assert_eq!(
            all(r"\ud83d\ude00!", 9),
            [("\u{1F600}!".into(), vec![0, 12, 13])]
        );
        assert_eq!(all(r"\ud83d.", 9), [("\u{FFFD}.".into(), vec![0, 6, 7])]);
        assert_eq!(all(r#"a""""b"#, 9)[1], ("a\"b".into(), vec![0, 1, 5, 6]));
        // JSON inside JSON, and JSON inside a CSV cell
        let holds = |t: &str, want: &str| all(t, 9).iter().any(|g| g.0 == want);
        assert!(holds(r#"A\\\"B"#, r#"A"B"#));
        assert!(holds(r#"{""n"":""A\""B""}"#, r#"{"n":"A"B"}"#));
        assert!(all(r#"C:\Users\ann "a" \x \u12 "#, 9).is_empty());
        // only the text near an escape is read again
        let far = format!(r"{0}\n{0}\t{0}", "z".repeat(1000));
        let got = all(&far, 4);
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|g| g.0.len() < 200), "{got:?}");
        // as deep as `DEPTH`, and no deeper
        let n = |k: usize| format!("a{}b", "\\".repeat(k));
        let got = all(&n(32), 9);
        assert_eq!(got.len(), DEPTH);
        assert_eq!(got[DEPTH - 1].0, n(2));
    }

    #[test]
    fn a_value_can_begin_after_any_reading_of_the_text_before_it() {
        let begins = |t: &str| begins_at(t, t.len(), |c| c.is_ascii_alphanumeric());
        for t in [
            "",
            "a ",
            r"C:\n",
            r"C:\\t",
            r"\u005cr",
            r"\u005Cb",
            r"\u0020",
            r"a\u000A",
            r"\ud83d\ude00",
        ] {
            assert!(begins(t), "{t}");
        }
        for t in ["a", r"\a", r"\u0041", r"C:\Users", r"\u004", "n", r"u005cn"] {
            assert!(!begins(t), "{t}");
        }
        assert_eq!(escape_before(r"x\n", 3), Some(('\n', 2)));
        assert_eq!(escape_before(r"x\u005cn", 8), Some(('\n', 7)));
        assert_eq!(escape_before("x\\\u{e9}", 4), None);
    }

    #[test]
    fn a_quote_of_the_string_around_a_value_is_left_out_of_it() {
        // where `value` is said to stand in `text`, by the widest of its places
        let placed = |text: &str, value: &str| {
            let mut best = (0, 0);
            readings_in(
                text,
                (0, text.len()),
                look(20),
                &mut usize::MAX.clone(),
                &mut |r| {
                    for (k, _) in r.text.match_indices(value) {
                        let (a, b) = r.place(text, k, k + value.len());
                        if b - a > best.1 - best.0 {
                            best = (a, b);
                        }
                    }
                    true
                },
            );
            text[best.0..best.1].to_string()
        };
        for (text, want) in [
            // the string ends with the value
            (r#"{"a": "5\"", "b": "c"}"#, r#"5\""#),
            (r#"["5\""]"#, r#"5\""#),
            (r#"{"o": "{\"a\": \"5\\\"\"}"}"#, r#"5\\\""#),
            (r#"{"a": "5\u0022"}"#, r"5\u0022"),
            (r#"1,"5""",x"#, r#"5"""#),
            (r#"1,"{""a"": ""5\""""}""#, r#"5\"""#),
            (r#"1,"{""a"": ""5\u0022""}""#, r"5\u0022"),
            // it goes on, so the quote is doubled
            (r#"1,"5"" wide",x"#, r#"5"""#),
            (r#"1,"[""5\"" (\""x\"") wide""]""#, r#"5\"""#),
        ] {
            assert_eq!(placed(text, "5\""), want, "{text}");
        }
        // unless something shows that a quote is doubled, it stays in the text
        assert_eq!(placed(r#"a="5"" b="c""#, "5\""), r#"5""#);
        for (text, want) in [
            (r#"{"a": "\"Q"}"#, r#"\"Q"#),
            (r#"1,"""Q",x"#, r#"""Q"#),
            (r#"1,"x ""Q",x"#, r#"""Q"#),
            (r#"1,"{""a"": ""\""Q""}""#, r#"\""Q"#),
            (r#"a="b" c=""Q""#, r#""Q"#),
        ] {
            assert_eq!(placed(text, "\"Q"), want, "{text}");
        }
        // the quotes before the string are of two levels, not two of one
        let list = r#"{"o": "[\"5\\\"\",\"\\\"Q\\\"\",1]"}"#;
        assert_eq!(placed(list, "\"Q\""), r#"\\\"Q\\\""#);
        // one spelling writes every quote of a value alike
        assert_eq!(placed(r#"C:\"Q" x"#, r#""Q" x"#), r#""Q" x"#);
        assert_eq!(placed(r#"C:\\\"Q\" x"#, r#""Q" x"#), r#"\"Q\" x"#);
        assert_eq!(placed(r"D:\m\\t", r"D:\m\"), r"D:\m\");
        assert_eq!(
            placed("\u{e9} \\\"Q\\\"\"", "\u{e9} \"Q\""),
            "\u{e9} \\\"Q\\\""
        );
    }

    #[test]
    fn an_empty_string_is_read_as_a_quote_only_when_asked() {
        let t = r#"5 "" pipe, "e":"","#;
        assert!(all(t, 20).is_empty());
        assert!(has_lone_quote("5 \" pipe") && has_lone_quote("\""));
        assert!(!has_lone_quote("Depot \"North\"") && !has_lone_quote("5\""));
        let mut got = Vec::new();
        let ask = Look {
            empty: true,
            ..look(20)
        };
        readings_in(t, (0, t.len()), ask, &mut usize::MAX.clone(), &mut |r| {
            got.push(told(r).0);
            true
        });
        assert_eq!(got, [r#"5 " pipe, "e":","#]);
    }

    #[test]
    fn lines_with_an_escaped_character_are_read_whole() {
        let lines = |t: &str| {
            let mut got = Vec::new();
            line_readings(t, (0, t.len()), &mut |r| {
                got.push(told(r).0);
                true
            });
            got
        };
        assert!(lines("a\\nb\nc \"\" d\n").is_empty());
        assert_eq!(
            lines("a\nb\\u0063\nd\\/e\nf\\n\ng\\u0068"),
            ["bc\nd/e\n", "gh"]
        );
        let far = "z".repeat(3000);
        assert_eq!(
            lines(&format!("{far}\\u0041{far}")),
            [format!("{far}A{far}")]
        );
    }

    #[test]
    fn a_place_inside_an_escape_is_known_at_any_depth() {
        let bad =
            |t: &str| -> Vec<usize> { (1..t.len()).filter(|&p| splits_unit(t, 0, p)).collect() };
        assert_eq!(bad(r"a\nb"), [2]);
        assert_eq!(bad(r"a\\\/b"), [2, 3, 4]);
        assert_eq!(bad(r"\u00e9b"), [1, 2, 3, 4, 5]);
        assert_eq!(bad(r"\ud83d\ude00b"), (1..12).collect::<Vec<_>>());
        assert_eq!(bad(r"a\u006eb"), [2, 3, 4, 5, 6, 7]);
        assert_eq!(bad(r#"a""b"c"#), [2]);
        assert_eq!(bad(r"\user new"), [1]);
        assert_eq!(whole_units(r"ab\u00e9", 0, 5), 2);
        assert_eq!(whole_units(r"\\\\", 0, 3), 3);
    }

    #[test]
    fn a_value_that_starts_before_the_tail_is_seen_whole() {
        // twenty letters, each written with twelve characters
        let text = format!("start {}", r"\\u0041".repeat(200));
        let mut tail = usize::MAX;
        readings_in(&text, (0, text.len()), look(100), &mut tail, &mut |_| true);
        assert!(tail < text.len() - 7 * 100 && tail > 0, "{tail}");
    }
}
