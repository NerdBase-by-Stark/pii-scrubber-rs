//! Logins and credentials whose key or value stands in escaped or doubled quotes (ruling
//! R37): `{"log":"{\"password\":\"x\"}"}` in a log. The key words are found by the detectors'
//! own patterns in a [`Reading`] of the line, and this says where the value after one ends.
//!
//! A string ends at the quote that is written like the one that opened it. Each decoding
//! shows the quotes of one more level: those inside a value are still escaped in the reading
//! that first shows the quotes around it, so a value is only taken from that one. A text as it
//! is written is the first of them: `{"password":"a\"b"}` holds one value, as it does where the
//! whole of it is a string.

use std::ops::Range;

use crate::detect::{Ahead, key_value_span};
use crate::spelling::{Reading, after_inner_quote, around};
use crate::text;

/// A value in a reading.
#[derive(Debug, PartialEq)]
pub struct Value {
    pub start: usize,
    pub end: usize,
    pub quoted: bool,
}

/// What stands after a key.
#[derive(Default)]
pub struct Values {
    pub all: Vec<Value>,
    /// The key is a string itself, so its value is written as JSON writes one.
    pub json: bool,
    /// Where the last value ends, with its closing quote.
    pub end: usize,
    /// A string was still open where the text read so far ends, or may have been.
    pub open: bool,
}

/// The values after `key`, a match of a detector's key word and separator in `r`, the reading
/// of `text`, up to `lim`. `None` unless the last decoding gave a quote of the key or of a value.
pub fn after_key(r: &Reading, text: &str, key: Range<usize>, lim: usize) -> Option<Values> {
    let own = |i: usize| r.step(i) == r.steps;
    let b = r.text.as_bytes();
    let p = key.end;
    let quote = closing_quote(&r.text[key.clone()]).map(|k| key.start + k);
    let own_key = quote.is_some_and(own);
    let mut out = Values {
        json: quote.is_some(),
        end: p,
        ..Values::default()
    };
    match *b[..lim].get(p)? {
        q @ (b'"' | b'\'') => {
            let half = own_key && blank_quote(r, p, lim);
            // after a key in escaped quotes, a quote of a string further out is its end
            if !(own(p) || half || own_key && q == b'\'') {
                return None;
            }
            let sure = !r.doubled || q != b'"' || half || r.in_field(text, p);
            let next = r.text[p + 1..lim].chars().next();
            if !sure && !next.is_some_and(|c| c.is_ascii_alphanumeric() || !c.is_ascii()) {
                return None;
            }
            let open = p + usize::from(half);
            match string_end(r, open, out.json, lim) {
                End::Closed(end, next) => {
                    out.end = next;
                    out.all.push(Value {
                        start: open + 1,
                        end,
                        quoted: true,
                    });
                }
                End::Cut(_) if !sure => return None,
                End::Cut(end) => {
                    out.open = end + 1 >= lim;
                    out.push_unquoted(r, open + 1, end);
                }
            }
        }
        b'[' => {
            if own_key {
                out.push_unquoted(r, p, lim);
            }
            out.push_strings(r, p + 1, own_key, lim);
        }
        _ if own_key => out.push_unquoted(r, p, lim),
        _ => return None,
    }
    // where the text read so far ends in a quote, what comes next says what that one is
    out.open |= out.end + 2 >= lim;
    (!out.all.is_empty() || out.open).then_some(out)
}

/// Is the quote at `i` the first of two that are one doubled quote with a blank or a bracket on
/// either side? They read as an empty string, but where quotes are doubled one is four.
fn blank_quote(r: &Reading, i: usize, lim: usize) -> bool {
    r.doubled && r.step(i) < r.steps && r.text[i..lim].starts_with("\"\"")
}

/// Where the quote after the key word stands in `key`, if there is one.
fn closing_quote(key: &str) -> Option<usize> {
    let blank = [' ', '\t'];
    let word = key.trim_end_matches(blank);
    let word = word[..word.len() - 1].trim_end_matches(blank);
    word.ends_with(['"', '\'']).then(|| word.len() - 1)
}

enum End {
    /// At its closing quote, and where the text goes on after that.
    Closed(usize, usize),
    /// At the end of the line, or of the string it stands in, with no quote of its own.
    Cut(usize),
}

/// The end of the string that the quote at `open` begins. `json`: a quote after a backslash
/// is part of it for sure. Otherwise it may close it (`dir="C:\a\" x="b"`): it does when no
/// other follows that could.
fn string_end(r: &Reading, open: usize, json: bool, lim: usize) -> End {
    let b = &r.text.as_bytes()[..lim];
    let quote = b[open];
    let level = if quote == b'"' { r.steps } else { r.step(open) };
    let mut inner = None;
    let cut = |inner: Option<usize>, at: usize| match inner {
        Some(i) if !json => End::Closed(i, i + 1),
        _ => End::Cut(at),
    };
    let mut from = open + 1;
    let stops = |c: &u8| *c == quote || matches!(c, b'"' | b'\n' | b'\r');
    while let Some(n) = b[from..].iter().position(stops) {
        let at = from + n;
        from = at + 1;
        let step = r.step(at);
        if matches!(b[at], b'\n' | b'\r') {
            // a line break written as an escape is part of the string
            if step == 0 {
                return cut(inner, at);
            }
            continue;
        }
        if b[at] == b'"' && step < r.steps {
            if quote == b'"' && blank_quote(r, at, lim) {
                return End::Closed(at, at + 2);
            }
            return cut(inner, at);
        }
        if b[at] != quote || step != level {
            continue;
        }
        let slashes = b[open + 1..at].iter().rev().take_while(|c| **c == b'\\');
        if slashes.count() % 2 == 1 {
            // in a text as it is written, `dir="C:\a\" x` is as likely
            if r.steps == 0 && !json && !after_inner_quote(&r.text[at + 1..lim]) {
                return End::Closed(at, at + 1);
            }
            inner.get_or_insert(at);
            continue;
        }
        // a quote that opens the next value: the one before closed this value
        let before = r.text[..at].trim_end_matches([' ', '\t']);
        if let (false, Some(i), true) = (json, inner, before.ends_with(['=', ':'])) {
            return End::Closed(i, i + 1);
        }
        // a doubled quote inside the value: `"a""b"`
        let twice = at > open + 1 && b.get(at + 1) == Some(&quote) && r.step(at + 1) == level;
        if twice && !around(b.get(at + 2)) {
            from = at + 2;
            continue;
        }
        return End::Closed(at, at + 1);
    }
    cut(inner, b.len())
}

impl Values {
    /// The value from `p` on, read as one without quotes that ends before `end`.
    fn push_unquoted(&mut self, r: &Reading, p: usize, end: usize) {
        let (start, end, ..) = key_value_span(&r.text, p, end, &mut Ahead::default());
        if !crate::engine::is_separator(&r.text[start..end]) {
            self.end = self.end.max(end);
            self.all.push(Value {
                start,
                end,
                quoted: false,
            });
        }
    }

    /// The strings directly in the array whose text starts at `i`, as `detect::array_strings`
    /// reads one that is written plainly.
    fn push_strings(&mut self, r: &Reading, mut i: usize, own_key: bool, lim: usize) {
        let b = &r.text.as_bytes()[..lim];
        let blanks = |i: usize| {
            i + b[i..]
                .iter()
                .take_while(|c| c.is_ascii_whitespace())
                .count()
        };
        loop {
            i = blanks(i);
            let half = own_key && blank_quote(r, i, lim);
            i += usize::from(half);
            match b.get(i) {
                Some(b'"' | b'\'') if half || r.step(i) == r.steps => {
                    match string_end(r, i, true, lim) {
                        End::Closed(end, next) => {
                            self.all.push(Value {
                                start: i + 1,
                                end,
                                quoted: true,
                            });
                            i = next;
                        }
                        End::Cut(end) => {
                            self.open |= end + 1 >= r.end;
                            break;
                        }
                    }
                }
                None => {
                    self.open = true;
                    break;
                }
                Some(b'"' | b'\'' | b'[' | b']' | b'{' | b',') => break,
                Some(_) => {
                    let ends = |c: &u8| b"],[{\"' \t\r\n".contains(c);
                    i += b[i..].iter().position(ends).unwrap_or(b.len() - i);
                }
            }
            i = blanks(i);
            if b.get(i) != Some(&b',') {
                self.open |= i == b.len();
                break;
            }
            i += 1;
        }
        self.end = self.end.max(text::floor_boundary(&r.text, i));
    }
}
