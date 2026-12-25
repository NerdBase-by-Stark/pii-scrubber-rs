//! Rewriting tokens in a text stream: `reconcile` puts current tokens in place of
//! superseded ones and folder `reverse` puts originals back (spec 10, feature F9).
//!
//! The text is decoded in the file's own encoding, every `<TOKEN>` (and, for names and
//! the notice file, every `{TOKEN}`) that the lookup knows is replaced, and the result
//! is written back in the same encoding with the same mark and line endings. Memory
//! stays flat: only a tail that might hold the start of a token is carried, never longer
//! than the longest token of the map.
//!
//! An original goes back so that it reads as the same value where it stands (R36): inside
//! a JSON string it is written with JSON's escapes, whatever kind of text the JSON is in
//! (`jsontext`), and in a CSV file a field that holds a quote, a delimiter or a line break
//! is quoted, with its quotes doubled. A text with no such original is not looked at.

use std::io::{Read, Write};

use crate::encoding::{self, Decoder, Enc};
use crate::error::Error;
use crate::jsontext::{self, Json};
use crate::pystr::PyStr;
use crate::structured::{self, Kind};

/// What a token is replaced with.
pub trait Lookup {
    /// The replacement for the token written `<inner>`, if any.
    fn get(&self, inner: &str) -> Option<&PyStr>;
    /// The longest text between brackets that `get` knows, in bytes: a token's length
    /// follows the name of the rule that made it, so only the map can bound it. Asked
    /// once per file, so it is worked out when the lookup is made.
    fn longest(&self) -> usize;
    /// Can a replacement be a value that is written another way inside quotes? Asked once
    /// per file, like `longest`; never so for one that gives tokens.
    fn quotes(&self) -> bool {
        false
    }
}

/// Is `v` written another way inside a JSON string or a CSV field?
pub fn is_quoted(v: &PyStr) -> bool {
    v.as_wtf8()
        .iter()
        .any(|&c| c < 0x20 || matches!(c, b'"' | b'\\' | b',' | b';' | b'|'))
}

/// Follows a text to say how a value is written where a token of it stands.
pub enum Place {
    /// As it is: no value needs anything else.
    Plain,
    /// Text that may hold JSON.
    Json(Json),
    /// CSV with this delimiter, if one was given or found.
    Csv(Option<u8>),
}

/// The most text of one CSV field held to restore it whole; a longer one is restored as
/// text.
const FIELD_MAX: usize = 64 * 1024 * 1024;

impl Place {
    /// For a file read as `view`, with `quotes` as `Lookup::quotes` says. The rows of a
    /// database (`rows`) are written with commas; another CSV file's delimiter is found.
    pub fn new(view: Option<Kind>, rows: bool, quotes: bool) -> Place {
        match view {
            _ if !quotes => Place::Plain,
            Some(Kind::Csv) => Place::Csv(rows.then_some(b',')),
            Some(Kind::Json | Kind::Jsonl) => Place::Json(Json::document()),
            None => Place::Json(Json::new()),
        }
    }

    /// As `new`, for a file of this name.
    pub fn of_file(name: &str, quotes: bool) -> Place {
        let view = crate::decoded::view_kind(name);
        Place::new(view, structured::kind_of(name).is_none(), quotes)
    }
}

/// A part of a rewritten text.
pub enum Part<'a> {
    Text(&'a str),
    /// A replacement as the lookup gives it; `true` when the token stood in braces.
    Value(&'a PyStr, bool),
}

/// Gives the replacement for the token written `<inner>`, if any.
type Get<'f, 'v> = &'f dyn Fn(&str) -> Option<&'v PyStr>;

/// Give `emit` the parts of `text` with its tokens replaced, and return how much of
/// `text` was used and how many tokens were replaced: all of it, or in CSV up to the end
/// of its last whole field unless `last`.
fn weave<E>(
    place: &mut Place,
    text: &str,
    last: bool,
    get: Get,
    braces: bool,
    emit: &mut dyn FnMut(Part) -> Result<(), E>,
) -> Result<(usize, usize), E> {
    match place {
        Place::Plain => weave_text(None, text, get, braces, emit).map(|n| (text.len(), n)),
        Place::Json(j) => weave_text(Some(j), text, get, braces, emit).map(|n| (text.len(), n)),
        Place::Csv(delim) => {
            let delim = *delim.get_or_insert_with(|| structured::choose_delimiter(text));
            let mut n = 0;
            let mut at = 0;
            while at < text.len() {
                let Some(end) = field_end(text.as_bytes(), at, delim, last) else {
                    if text.len() - at <= FIELD_MAX {
                        break;
                    }
                    let mut json = Json::new();
                    n += weave_text(Some(&mut json), &text[at..], get, braces, emit)?;
                    return Ok((text.len(), n));
                };
                n += weave_field(&text[at..end], delim, get, braces, emit)?;
                // the delimiter or line break after it
                let next = (end + 1).min(text.len());
                emit(Part::Text(&text[end..next]))?;
                at = next;
            }
            Ok((at, n))
        }
    }
}

fn weave_text<E>(
    mut json: Option<&mut Json>,
    text: &str,
    get: Get,
    braces: bool,
    emit: &mut dyn FnMut(Part) -> Result<(), E>,
) -> Result<usize, E> {
    let b = text.as_bytes();
    let (mut n, mut pos, mut at) = (0, 0, 0);
    while let Some((s, e, open, inner)) = next_token(b, at, braces) {
        at = s + 1;
        let Some(rep) = get(inner) else { continue };
        emit(Part::Text(&text[pos..s]))?;
        let depth = json.as_mut().map_or(0, |j| {
            j.feed(&text[pos..s]);
            let d = j.depth();
            // the document goes on as `strip` left it, with the token in it
            j.feed(&text[s..e]);
            d
        });
        match rep.as_str() {
            Some(v) if depth > 0 => {
                emit(Part::Value(
                    &PyStr::new(&jsontext::escaped(v, depth)),
                    open == b'{',
                ))?;
            }
            _ => emit(Part::Value(rep, open == b'{'))?,
        }
        n += 1;
        pos = e;
        at = e;
    }
    emit(Part::Text(&text[pos..]))?;
    if let Some(j) = json {
        j.feed(&text[pos..]);
    }
    Ok(n)
}

/// Where the CSV field that starts at `at` ends: at its delimiter or line break, or with
/// `last` at the end of the text. `None` when that is not in `b`.
fn field_end(b: &[u8], at: usize, delim: u8, last: bool) -> Option<usize> {
    let mut i = at;
    if b[at] == b'"' {
        i += 1;
        loop {
            match b[i..].iter().position(|&c| c == b'"') {
                None => return last.then_some(b.len()),
                Some(k) if b.get(i + k + 1) == Some(&b'"') => i += k + 2,
                Some(k) if i + k + 1 == b.len() && !last => return None,
                Some(k) => {
                    i += k + 1;
                    break;
                }
            }
        }
    }
    let k = b[i..]
        .iter()
        .position(|&c| c == delim || c == b'\n' || c == b'\r');
    match k {
        Some(k) => Some(i + k),
        None => last.then_some(b.len()),
    }
}

/// One CSV field, without what ends it. Its text, read without its quotes, is restored as
/// any text is, and written as `strip` writes a field.
fn weave_field<E>(
    field: &str,
    delim: u8,
    get: Get,
    braces: bool,
    emit: &mut dyn FnMut(Part) -> Result<(), E>,
) -> Result<usize, E> {
    let special = std::cell::Cell::new(false);
    let mut whole = String::new();
    let quoted = field
        .strip_prefix('"')
        .and_then(|f| f.strip_suffix('"'))
        .filter(|f| !f.replace("\"\"", "").contains('"'));
    let read = quoted.map_or_else(|| field.to_string(), |f| f.replace("\"\"", "\""));
    let seen = |inner: &str| {
        let v = get(inner)?;
        special.set(special.get() || is_quoted(v));
        Some(v)
    };
    let done: Result<usize, ()> =
        weave_text(Some(&mut Json::new()), &read, &seen, braces, &mut |p| {
            whole.push_str(match p {
                Part::Text(t) => t,
                Part::Value(v, true) if v.as_str().and_then(token_inner).is_some() => {
                    return Err(());
                }
                Part::Value(v, _) => v.as_str().ok_or(())?,
            });
            Ok(())
        });
    let (Ok(n), true) = (done, special.get()) else {
        // nothing in it needs a quote, or a value is not text: only the tokens change
        return weave_text(None, field, get, braces, emit);
    };
    let needs = |c: char| c == delim as char || matches!(c, '"' | '\r' | '\n');
    if quoted.is_some() || whole.contains(needs) {
        whole = format!("\"{}\"", whole.replace('"', "\"\""));
    }
    emit(Part::Text(&whole))?;
    Ok(n)
}

/// `text` with its `<TOKEN>`s replaced by what `get` gives, for a text held whole; `place`
/// as for a stream. Returns how many were replaced.
pub fn restore<'v>(
    place: &mut Place,
    text: &str,
    get: &dyn Fn(&str) -> Option<&'v PyStr>,
    out: &mut Vec<u8>,
) -> usize {
    let done: Result<_, std::convert::Infallible> =
        weave(place, text, true, get, false, &mut |p| {
            match p {
                Part::Text(t) => out.extend_from_slice(t.as_bytes()),
                Part::Value(v, _) => out.extend_from_slice(v.as_wtf8()),
            }
            Ok(())
        });
    match done {
        Ok((_, n)) => n,
        Err(e) => match e {},
    }
}

/// Why a rewrite stopped.
pub enum Fail {
    Read(std::io::Error),
    Write(std::io::Error),
    /// The text did not decode after all.
    Undecodable,
    /// A replacement cannot be written in the file's encoding.
    Unencodable,
    Stop(Error),
}

/// The text between the brackets of `t` when `t` is exactly one token, else `None`.
/// A map read from disk is not trusted: its keys and `superseded_by` targets can hold
/// any text, so nothing taken from them is sliced or used in a name unchecked.
pub fn token_inner(t: &str) -> Option<&str> {
    if crate::engine::is_token(t) {
        t.get(1..t.len() - 1)
    } else {
        None
    }
}

fn inner_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'.'
}

/// The next token-shaped text at or after `from`: (start, end, open bracket, inner).
/// `braces` also finds `{TOKEN}`.
pub fn next_token(b: &[u8], mut from: usize, braces: bool) -> Option<(usize, usize, u8, &str)> {
    while from < b.len() {
        let open = b[from];
        if open == b'<' || (braces && open == b'{') {
            let close = if open == b'<' { b'>' } else { b'}' };
            // the run holds no bracket, so no byte is looked at twice
            let len = b[from + 1..].iter().take_while(|&&c| inner_char(c)).count();
            if len > 0 && b.get(from + 1 + len) == Some(&close) {
                let inner = std::str::from_utf8(&b[from + 1..from + 1 + len]).unwrap_or("");
                return Some((from, from + len + 2, open, inner));
            }
            from += len;
        }
        from += 1;
    }
    None
}

/// Rewrite the tokens in `text`, appending to `out` in `enc`. Returns how many were
/// replaced. `braces` also rewrites `{TOKEN}`, which keeps its braces.
pub fn rewrite_str(
    text: &str,
    look: &dyn Lookup,
    braces: bool,
    out: &mut Vec<u8>,
    enc: Enc,
) -> Result<usize, Fail> {
    write_part(&mut Place::Plain, text, true, look, braces, out, enc).map(|(_, n)| n)
}

/// `weave` with the tokens of `look`, written to `out` in `enc`.
fn write_part(
    place: &mut Place,
    text: &str,
    last: bool,
    look: &dyn Lookup,
    braces: bool,
    out: &mut Vec<u8>,
    enc: Enc,
) -> Result<(usize, usize), Fail> {
    let get = |inner: &str| look.get(inner);
    weave(place, text, last, &get, braces, &mut |p| match p {
        Part::Text(t) => push_text(enc, t, out),
        Part::Value(v, in_braces) => push_value(enc, v, in_braces, out),
    })
}

fn push_text(enc: Enc, s: &str, out: &mut Vec<u8>) -> Result<(), Fail> {
    encoding::encode(enc, s, out).map_err(|_| Fail::Unencodable)
}

/// A replacement: a token (inside braces it keeps the brace form, `{TOKEN}`) or an
/// original value (which takes the place of the whole token, brackets included).
fn push_value(enc: Enc, v: &PyStr, in_braces: bool, out: &mut Vec<u8>) -> Result<(), Fail> {
    if in_braces && let Some(inner) = v.as_str().and_then(token_inner) {
        return push_text(enc, &format!("{{{inner}}}"), out);
    }
    match enc {
        Enc::Utf8 | Enc::Utf8Sig => {
            out.extend(v.to_escaped_bytes());
            Ok(())
        }
        _ => push_text(enc, v.as_str().ok_or(Fail::Unencodable)?, out),
    }
}

/// Where the text decoded so far may be cut: before a bracket that opens a token
/// running past the end. A run longer than the `longest` known is no token.
fn safe_end(buf: &str, longest: usize) -> usize {
    let b = buf.as_bytes();
    let run = b.iter().rev().take(longest + 1);
    let run = run.take_while(|&&c| inner_char(c)).count();
    match (b.len() - run).checked_sub(1) {
        Some(at) if run <= longest && matches!(b[at], b'<' | b'{') => at,
        _ => b.len(),
    }
}

/// Rewrite a whole stream, writing the mark and the text in `enc`. `name` is the name of
/// the file it is, which says how values are written in it.
pub fn rewrite_stream(
    src: &mut dyn Read,
    enc: Enc,
    look: &dyn Lookup,
    braces: bool,
    name: &str,
    sink: &mut dyn Write,
) -> Result<usize, Fail> {
    let mut place = Place::of_file(name, look.quotes());
    let mut dec = Decoder::new(enc);
    let mut chunk = vec![0u8; 1 << 20];
    let mut buf = String::new();
    let mut out = Vec::new();
    let mut n = 0;
    let longest = look.longest();
    sink.write_all(enc.bom()).map_err(Fail::Write)?;
    loop {
        crate::interrupt::check().map_err(Fail::Stop)?;
        let got = match src.read(&mut chunk) {
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Fail::Read(e)),
        };
        let end = if got == 0 {
            dec.finish().map_err(|_| Fail::Undecodable)?;
            buf.len()
        } else {
            dec.decode(&chunk[..got], &mut buf)
                .map_err(|_| Fail::Undecodable)?;
            safe_end(&buf, longest)
        };
        out.clear();
        let (used, k) = write_part(
            &mut place,
            &buf[..end],
            got == 0,
            look,
            braces,
            &mut out,
            enc,
        )?;
        n += k;
        sink.write_all(&out).map_err(Fail::Write)?;
        buf.drain(..used);
        if got == 0 {
            return Ok(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct M(HashMap<String, PyStr>);
    impl Lookup for M {
        fn get(&self, inner: &str) -> Option<&PyStr> {
            self.0.get(inner)
        }
        fn longest(&self) -> usize {
            self.0.keys().map(String::len).max().unwrap_or(0)
        }
    }

    #[test]
    fn a_token_of_any_length_is_found_wherever_the_reads_fall() {
        // A stream longer than one read, with a long token across its end, and text that
        // only looks like the start of one.
        for len in [300, 5000, 1 << 20] {
            let inner = format!("{}_1", "A".repeat(len));
            let look = M(HashMap::from([(inner.clone(), PyStr::new("quillon58"))]));
            for lead in [0, (1 << 20) - 3, (1 << 20) - len.min(1 << 19)] {
                let junk = format!("<{}", "B".repeat(len + 9));
                let text = format!("{}<{inner}>,{junk}<{inner}>{junk}", "x".repeat(lead));
                let mut out = Vec::new();
                let n = rewrite_stream(
                    &mut text.as_bytes(),
                    Enc::Utf8,
                    &look,
                    false,
                    "x.log",
                    &mut out,
                )
                .ok()
                .unwrap();
                assert_eq!(n, 2);
                let want = text.replace(&format!("<{inner}>"), "quillon58");
                assert!(out == want.as_bytes(), "length {len}, lead {lead}");
            }
        }
    }

    #[test]
    fn what_is_carried_between_reads_is_bounded_by_the_map() {
        assert_eq!(safe_end("ab <IP_1", 4), 3);
        assert_eq!(safe_end("ab <IP_12", 4), 9);
        assert_eq!(safe_end("ab {IP", 4), 3);
        assert_eq!(safe_end("ab <", 4), 3);
        assert_eq!(safe_end("ab <IP_1> x", 4), 11);
        assert_eq!(safe_end("IP_1", 9), 4);
        assert_eq!(safe_end("", 4), 0);
        assert_eq!(safe_end(&format!("<{}", "A".repeat(500)), 4), 501);
    }

    fn m() -> M {
        M(HashMap::from([
            ("IP_1".to_string(), PyStr::new("<DEV0001.IP_1>")),
            ("HOST_2".to_string(), PyStr::new("srv-ab12.example.org")),
        ]))
    }

    #[test]
    fn tokens_are_rewritten_in_both_forms() {
        let mut out = Vec::new();
        let n = rewrite_str(
            "a <IP_1> {IP_1} <IP_10> <HOST_2>.",
            &m(),
            true,
            &mut out,
            Enc::Utf8,
        )
        .ok()
        .unwrap();
        assert_eq!(n, 3);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "a <DEV0001.IP_1> {DEV0001.IP_1} <IP_10> srv-ab12.example.org."
        );
        let mut out = Vec::new();
        rewrite_str("{IP_1}", &m(), false, &mut out, Enc::Utf8)
            .ok()
            .unwrap();
        assert_eq!(out, b"{IP_1}");
    }

    #[test]
    fn a_token_across_read_boundaries_is_found_and_encoding_kept() {
        let text = format!("{}<IP_1>\r\n", "x".repeat((1 << 20) - 3));
        let mut bytes = Vec::new();
        encoding::encode(Enc::Utf16Le, &text, &mut bytes).unwrap();
        let mut src = Enc::Utf16Le.bom().to_vec();
        src.extend(bytes);
        let mut sink = Vec::new();
        let n = rewrite_stream(
            &mut src.as_slice(),
            Enc::Utf16Le,
            &m(),
            false,
            "x.log",
            &mut sink,
        )
        .ok()
        .unwrap();
        assert_eq!(n, 1);
        let mut want = Enc::Utf16Le.bom().to_vec();
        encoding::encode(
            Enc::Utf16Le,
            &text.replace("<IP_1>", "<DEV0001.IP_1>"),
            &mut want,
        )
        .unwrap();
        assert!(sink == want);
    }
}
