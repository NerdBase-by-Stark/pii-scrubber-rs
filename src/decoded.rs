//! Verify's decoded view of structured files (spec 7.1, 7.4, 9.2; chunk C2).
//!
//! A JSON string is written with escapes (`\\`, `\"`, `\n`, `\u00e9`, ...) and a quoted
//! CSV field with its quotes doubled, so a value can sit in a `.json`, `.jsonl` or `.csv`
//! file in a spelling the plain-text check does not read: `zz\qq77x` is written
//! `zz\\qq77x`. Verify therefore also reads every JSON string, and every quoted CSV
//! field, that holds such an escape, decoded, and checks it by itself, as the
//! field-aware pass tokenised it. A JSON string directly in an array under a login or
//! credential key is also checked as a value of that key, as the field-aware pass
//! reads it (R32c), whatever its layout. The text of a database is CSV rows in a file
//! named `x.db.txt` (spec 9.7), so a file of such a name is read as CSV too, and in
//! records made of those rows (spec 8.6) the quotes are doubled once more. The view is chosen by the file's name, so
//! `strip`'s own check and the `verify` command read a file alike.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::encoding::{Decoder, Enc};
use crate::engine::{Engine, Uses};
use crate::error::{Error, Result};
use crate::interrupt;
use crate::names::kind_name;
use crate::structured::{self, Kind};

/// The longest decoded string checked by itself. A longer one that holds an escape
/// cannot be checked, so the file is unreadable to verify (it fails closed).
pub const STRING_MAX: usize = 64 * 1024 * 1024;

/// The structured syntax a file's name gives it, as verify reads it. A trailing
/// `.dupN` (an output name that clashed with another, spec 8.5) is not the ending.
pub fn view_kind(name: &str) -> Option<Kind> {
    let base = kind_name(name);
    structured::kind_of(&base).or_else(|| of_database(&base, ".txt").then_some(Kind::Csv))
}

/// Is a file of this name records (spec 8.6) made of a database's rows?
pub fn holds_row_records(name: &str) -> bool {
    let base = kind_name(name);
    of_database(&base, ".jsonl") || of_database(&base, ".csv")
}

/// Is `base` the name of a database with `ending` added?
fn of_database(base: &str, ending: &str) -> bool {
    base.strip_suffix(ending)
        .is_some_and(|n| crate::run::owner_of(n) == Some("sqlite"))
}

/// Check the decoded view of the file at `path` (text in `enc`) as `kind`: every JSON
/// string, or quoted CSV field, that holds an escape, decoded and checked by itself.
/// With `row_records` a decoded string may be a row of CSV, and known values and the
/// operator's own are also looked for with its doubled quotes read as one.
/// Findings carry the line its string starts on. `None` when such a string is longer
/// than `STRING_MAX` or the text does not decode.
pub fn check(
    engine: &Engine,
    path: &Path,
    rel: &dyn Fn() -> String,
    enc: Enc,
    kind: Kind,
    row_records: bool,
) -> Result<Option<Vec<(usize, String)>>> {
    let read_err = |e: std::io::Error| Error::Op(format!("cannot read {}: {e}", rel()));
    let mut f = File::open(path).map_err(read_err)?;
    let mut lexer = Lexer::new(Some(engine), kind == Kind::Csv);
    lexer.row_records = row_records;
    let mut dec = Decoder::new(enc);
    let mut raw = vec![0u8; 1 << 20];
    let mut text = String::new();
    loop {
        interrupt::check()?;
        let n = match f.read(&mut raw) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(read_err(e)),
        };
        if n == 0 {
            break;
        }
        text.clear();
        if dec.decode(&raw[..n], &mut text).is_err() {
            return Ok(None);
        }
        for c in text.chars() {
            lexer.feed(c);
        }
        if lexer.failed {
            return Ok(None);
        }
    }
    if dec.finish().is_err() {
        return Ok(None);
    }
    lexer.end_of_text();
    Ok((!lexer.failed).then_some(lexer.found))
}

/// The text of a structured file with its strings, or quoted fields, decoded where they
/// stand: what verify's decoded view reads, for a reader that is not verify (the model
/// of spec 11). What is around them stays as written.
pub struct Plain(Lexer<'static, 'static>);

impl Plain {
    pub fn new(kind: Kind) -> Self {
        let mut l = Lexer::new(None, kind == Kind::Csv);
        l.shown = Some(String::new());
        Plain(l)
    }

    /// Read on through `text`, adding what it says to `out`.
    pub fn feed(&mut self, text: &str, out: &mut String) {
        for c in text.chars() {
            self.0.feed(c);
        }
        self.take(out);
    }

    /// The text has ended.
    pub fn end(&mut self, out: &mut String) {
        self.0.end_of_text();
        self.take(out);
    }

    fn take(&mut self, out: &mut String) {
        if let Some(s) = &mut self.0.shown {
            out.push_str(s);
            s.clear();
        }
    }
}

/// Does the text read from `src` (in `enc`) hold a JSON escape: a backslash followed by
/// a character that starts one? Detectors do not decode them in plain text (spec 9.2
/// fallback).
pub fn holds_json_escape(src: &mut dyn Read, enc: Enc) -> std::io::Result<bool> {
    let mut dec = Decoder::new(enc);
    let mut raw = vec![0u8; 1 << 20];
    let mut text = String::new();
    let mut after_backslash = false;
    loop {
        let n = match src.read(&mut raw) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Ok(false);
        }
        text.clear();
        // the file decoded when it was classified; text that no longer does counts
        // as holding escapes, so the file is left out rather than weakened
        if dec.decode(&raw[..n], &mut text).is_err() {
            return Ok(true);
        }
        for c in text.chars() {
            if after_backslash && matches!(c, '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' | 'u')
            {
                return Ok(true);
            }
            after_backslash = c == '\\';
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum St {
    /// Outside any string or quoted field.
    Out,
    /// Inside a JSON string.
    Str,
    /// After a backslash in a JSON string.
    Esc,
    /// Reading the four hex digits of a `\u` escape.
    Hex,
    /// Inside a quoted CSV field.
    Quoted,
    /// After a quote inside a quoted CSV field: a second quote is an escaped one.
    QuoteSeen,
}

/// A lenient lexer: it never fails on malformed input, it only finds the strings (or
/// quoted fields) that hold an escape and checks each one decoded. A line break ends a
/// JSON string (JSON allows none inside one).
struct Lexer<'a, 'e> {
    /// Checks each string; `None` when only `shown` is wanted.
    engine: Option<&'a Engine<'e>>,
    /// The text as it reads, decoded where it stands (`Plain`).
    shown: Option<String>,
    csv: bool,
    /// The strings are records made of CSV rows (`holds_row_records`).
    row_records: bool,
    st: St,
    line: usize,
    /// The line the current string started on.
    start: usize,
    buf: String,
    /// The current string held an escape.
    escaped: bool,
    /// The current string ran past `STRING_MAX` before it closed: its text was dropped.
    over: bool,
    /// CSV: at the start of a field, where a quote opens a quoted field.
    field_start: bool,
    hex: u32,
    hex_n: u8,
    /// A `\u` high surrogate waiting for its low half.
    high: Option<u32>,
    found: Vec<(usize, String)>,
    /// A string that holds an escape was too long to check.
    failed: bool,
    /// JSON: how many arrays and objects are open (leniently: a stray closer at the
    /// top is ignored).
    depth: usize,
    /// JSON: the open arrays under a key that may read as a login or credential, with
    /// the depth each one opened at and its key (R32c).
    key_arrays: Vec<(usize, String)>,
    /// JSON: `buf` still holds the last string, and nothing but blanks followed it (a
    /// key before `:`).
    prev: bool,
    /// JSON: the key a `:` has just closed.
    pending: Option<String>,
    /// JSON: the key the current string is directly in an array under.
    member_of: Option<String>,
}

/// The longest key remembered for `Lexer::key_arrays`; the words a login or credential
/// key holds are far shorter.
const KEY_MAX: usize = 1024;

impl<'a, 'e> Lexer<'a, 'e> {
    fn new(engine: Option<&'a Engine<'e>>, csv: bool) -> Self {
        Lexer {
            engine,
            shown: None,
            csv,
            row_records: false,
            st: St::Out,
            line: 1,
            start: 1,
            buf: String::new(),
            escaped: false,
            over: false,
            field_start: true,
            hex: 0,
            hex_n: 0,
            high: None,
            found: Vec::new(),
            failed: false,
            depth: 0,
            key_arrays: Vec::new(),
            prev: false,
            pending: None,
            member_of: None,
        }
    }

    fn open(&mut self, st: St) {
        self.st = st;
        self.start = self.line;
        self.buf.clear();
        self.escaped = false;
        self.over = false;
        self.high = None;
    }

    fn push(&mut self, c: char) {
        if self.high.take().is_some() {
            self.push_raw('\u{FFFD}');
        }
        self.push_raw(c);
    }

    fn show(&mut self, c: char) {
        if let Some(s) = &mut self.shown {
            s.push(c);
        }
    }

    fn push_raw(&mut self, c: char) {
        self.show(c);
        if self.over {
            return;
        }
        if self.buf.len() + c.len_utf8() > STRING_MAX {
            // too long to hold: kept only as "over", which fails the file if the
            // string holds an escape
            self.over = true;
            self.buf = String::new();
            return;
        }
        self.buf.push(c);
    }

    /// The string closed: check it if it held an escape, and as a value of its key if
    /// it stands directly in an array under a login or credential key.
    fn close(&mut self) {
        if self.high.take().is_some() {
            self.push_raw('\u{FFFD}');
        }
        if let Some(key) = self.member_of.take() {
            if self.over {
                self.failed = true;
            } else if let Some(engine) = self.engine {
                let (shown, at) = structured::member_shown(&key, &self.buf, true);
                if let Some(det) = engine.key_value_claim(&shown, at) {
                    let cat = engine.dets.infos[det as usize].category.clone();
                    self.found.push((self.start, cat));
                }
            }
        }
        // the text stays in `buf` until the next string opens, for a `:` to take
        self.prev = !self.csv && !self.over;
        if self.escaped {
            if self.over {
                self.failed = true;
            } else {
                let text = std::mem::take(&mut self.buf);
                self.check(&text, false);
                if self.row_records && text.contains("\"\"") {
                    // Not split into cells: the row may be one line of a longer cell.
                    // The built-in detectors, which read values by the text around
                    // them, would claim from one cell into the next.
                    self.check(&text.replace("\"\"", "\""), true);
                }
                self.buf = text;
            }
        }
        self.st = St::Out;
    }

    /// Check `text`, decoded from the current string, by itself; with `named` only for
    /// values given by name (`Finding::named`).
    fn check(&mut self, text: &str, named: bool) {
        let Some(engine) = self.engine else {
            return;
        };
        let (_, found) = engine.whole(None, text, false, &[], &mut Uses::default());
        let found = found.into_iter().filter(|f| f.named || !named);
        self.found.extend(found.map(|f| (self.start, f.category)));
    }

    fn code(&mut self, cp: u32) {
        self.escaped = true;
        if (0xD800..0xDC00).contains(&cp) {
            if self.high.replace(cp).is_some() {
                self.push_raw('\u{FFFD}');
            }
        } else if (0xDC00..0xE000).contains(&cp) {
            match self.high.take() {
                Some(h) => {
                    let c = 0x10000 + ((h - 0xD800) << 10) + (cp - 0xDC00);
                    self.push_raw(char::from_u32(c).unwrap_or('\u{FFFD}'));
                }
                None => self.push_raw('\u{FFFD}'),
            }
        } else {
            self.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
        }
    }

    fn feed(&mut self, c: char) {
        match self.st {
            St::Out if self.csv => {
                self.show(c);
                if self.field_start && c == '"' {
                    self.open(St::Quoted);
                    return;
                }
                self.field_start = matches!(c, ',' | ';' | '\t' | '|' | '\n' | '\r');
            }
            St::Out => {
                self.show(c);
                if c == '"' {
                    self.member_of = match self.key_arrays.last() {
                        Some((d, k)) if *d == self.depth => Some(k.clone()),
                        _ => None,
                    };
                    self.prev = false;
                    self.pending = None;
                    self.open(St::Str);
                    return;
                }
                self.structure(c);
            }
            St::Str => match c {
                '\\' => self.st = St::Esc,
                '"' | '\n' => {
                    self.close();
                    self.show(c);
                }
                c => self.push(c),
            },
            St::Esc => {
                self.st = St::Str;
                let d = match c {
                    '"' => '"',
                    '\\' => '\\',
                    '/' => '/',
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'u' => {
                        self.st = St::Hex;
                        self.hex = 0;
                        self.hex_n = 0;
                        return;
                    }
                    other => {
                        // not an escape: the backslash is text
                        self.push('\\');
                        return self.feed(other);
                    }
                };
                self.escaped = true;
                self.push(d);
            }
            St::Hex => match c.to_digit(16) {
                Some(d) => {
                    self.hex = self.hex * 16 + d;
                    self.hex_n += 1;
                    if self.hex_n == 4 {
                        self.st = St::Str;
                        self.code(self.hex);
                    }
                }
                None => {
                    // not an escape after all: what was read is text
                    self.st = St::Str;
                    let digits = format!("\\u{:0w$x}", self.hex, w = self.hex_n as usize);
                    let digits = if self.hex_n == 0 {
                        "\\u".into()
                    } else {
                        digits
                    };
                    for d in digits.chars() {
                        self.push(d);
                    }
                    return self.feed(c);
                }
            },
            St::Quoted => match c {
                '"' => self.st = St::QuoteSeen,
                c => self.push(c),
            },
            St::QuoteSeen => {
                if c == '"' {
                    self.escaped = true;
                    self.push('"');
                    self.st = St::Quoted;
                    return;
                }
                self.close();
                self.show('"');
                self.field_start = false;
                return self.feed(c);
            }
        }
        if c == '\n' {
            self.line += 1;
        }
    }

    /// JSON, outside a string: follow keys, arrays and objects, leniently.
    fn structure(&mut self, c: char) {
        match c {
            ' ' | '\t' | '\n' | '\r' => {}
            ':' => {
                self.pending = (std::mem::take(&mut self.prev)
                    && self.buf.len() <= KEY_MAX
                    && crate::engine::key_may_claim(&self.buf))
                .then(|| self.buf.clone());
            }
            '[' | '{' => {
                self.depth += 1;
                if let Some(k) = self.pending.take()
                    && c == '['
                {
                    self.key_arrays.push((self.depth, k));
                }
                self.prev = false;
            }
            ']' | '}' => {
                if self
                    .key_arrays
                    .last()
                    .is_some_and(|(d, _)| *d == self.depth)
                {
                    self.key_arrays.pop();
                }
                self.depth = self.depth.saturating_sub(1);
                self.prev = false;
                self.pending = None;
            }
            _ => {
                self.prev = false;
                self.pending = None;
            }
        }
    }

    fn end_of_text(&mut self) {
        match self.st {
            St::Out => {}
            St::Esc => {
                self.push('\\');
                self.close();
            }
            St::Hex => {
                self.feed(' ');
                self.close();
            }
            St::QuoteSeen => {
                self.close();
                self.show('"');
            }
            _ => self.close(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{BUILTINS, Detectors, Options};
    use crate::engine::KnownSet;
    use crate::vault::Vault;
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

    /// Lex `text` as `csv` or JSON with `known` as the map, and return the findings.
    fn lex(text: &str, csv: bool, known: &[&str]) -> (Vec<(usize, String)>, bool) {
        let d = dets();
        let mut v = Vault::new();
        for k in known {
            v.resolve_plain("login", "LOGIN", k, false);
        }
        let ks = KnownSet::build(&v, 0..v.len(), &|_: &str, _: &str, _: bool| false);
        let e = Engine {
            dets: &d,
            known: vec![&ks],
            structured: false,
            dns: None,
        };
        let mut l = Lexer::new(Some(&e), csv);
        for c in text.chars() {
            l.feed(c);
        }
        l.end_of_text();
        (l.found, l.failed)
    }

    #[test]
    fn a_structured_text_is_shown_with_its_strings_decoded_where_they_stand() {
        let cases = [
            (
                Kind::Json,
                r#"{"n\u006f": "A\"B\\C\/D", "k": [1, "x"]}"#,
                r#"{"no": "A"B\C/D", "k": [1, "x"]}"#,
            ),
            (
                Kind::Json,
                "\"a\\nb\"\n\"\\ud83d\\ude00\\ud800!\"",
                "\"a\nb\"\n\"\u{1F600}\u{FFFD}!\"",
            ),
            (
                Kind::Jsonl,
                "\"open\nx \"\\x \\u12 \\",
                "\"open\nx \"\\x \\u12 \\",
            ),
            (
                Kind::Csv,
                "a,\"b\"\"c\nd\",\"\"\n\"e\"\"\"",
                "a,\"b\"c\nd\",\"\"\n\"e\"\"",
            ),
            (Kind::Csv, r#"C:\new,b"c"#, r#"C:\new,b"c"#),
        ];
        for (kind, text, want) in cases {
            // the same wherever the pieces fall
            for step in [1, 3, text.len()] {
                let (mut p, mut out) = (Plain::new(kind), String::new());
                let chars: Vec<char> = text.chars().collect();
                for c in chars.chunks(step) {
                    p.feed(&c.iter().collect::<String>(), &mut out);
                }
                p.end(&mut out);
                assert_eq!(out, want, "{kind:?} {text}");
            }
        }
    }

    #[test]
    fn json_strings_with_escapes_are_read_decoded() {
        // a backslash, a \u escape, a pair and an escaped quote: each value is found
        let text = "{\"a\": \"by zz\\\\qq77x ok\",\n \"b\": \"j\\u00fcrgen77x\",\n \"c\": \"plain zz\\\\qq77x\"}";
        let (f, failed) = lex(text, false, &["zz\\qq77x", "jürgen77x"]);
        assert!(!failed);
        assert_eq!(
            f,
            vec![
                (1, "known-value".to_string()),
                (2, "known-value".to_string()),
                (3, "known-value".to_string())
            ]
        );
        // an address written with escapes, in a string and in a key
        let (f, _) = lex("{\"\\u0031\\u0030.44.5.9\": \"x\\t10.44.5.9\"}", false, &[]);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().all(|x| x.1 == "ipv4"));
        // a surrogate pair decodes to one character; lone halves are not errors
        let (f, failed) = lex("\"\\ud83d\\ude00 \\ud800 \\udc00\"", false, &[]);
        assert!(!failed && f.is_empty());
        // strings with no escape are left to the plain-text check
        let (f, _) = lex("{\"ip\": \"10.44.5.9\"}", false, &[]);
        assert!(f.is_empty());
        // not escapes: kept as text, and malformed input never fails
        for t in ["\"\\x \\u12 \\", "\"open\n10.1", "\\\"\"", "\"\\u00"] {
            let (_, failed) = lex(t, false, &[]);
            assert!(!failed, "{t:?}");
        }
    }

    #[test]
    fn a_string_in_an_array_under_a_login_or_credential_key_is_read_whatever_the_layout() {
        // R32c: indented, compact, with a trailing comma or one object per line, each
        // string directly in the array is checked as a value of its key
        let tk = format!("tok{}", "en");
        let cat = |c: &str, lines: &[usize]| {
            lines
                .iter()
                .map(|l| (*l, c.to_string()))
                .collect::<Vec<_>>()
        };
        let (f, failed) = lex(
            "{\n  \"user\": [\n    \"arrkid81\",\n    5\n  ]\n}\n",
            false,
            &[],
        );
        assert!(!failed);
        assert_eq!(f, cat("login", &[3]));
        let text = format!("{{\"{tk}\": [\"ab7\", 5, \"-\"],}}\n{{\"{tk}\": [\"cd8\"]}}\n");
        let (f, _) = lex(&text, false, &[]);
        assert_eq!(f, cat("credential", &[1, 1, 2]));
        // nested arrays and objects: strings in an object are judged by their own keys
        let (f, _) = lex(
            "{\"user\": [[\"ab7\"], {\"id\": \"cd8\", \"login\": \"ef9\"}, \"gh1\"]}",
            false,
            &[],
        );
        assert_eq!(f, cat("login", &[1]));
        // a key that is not a login or credential, a value that is not an array, a
        // token and an empty string: nothing
        for t in [
            "{\"users\": 1, \"tags\": [\"ab7\"]}",
            "{\"user\": \"ab7\"}",
            "{\"user\": [\"<LOGIN_1>\", \"\"]}",
            "[\"user\", [\"ab7\"]]",
            "]]}} \"user\": [\"<LOGIN_2>\"",
        ] {
            let (f, failed) = lex(t, false, &[]);
            assert!(f.is_empty() && !failed, "{t}: {f:?}");
        }
        // CSV is not read this way
        let (f, _) = lex("\"user\": [\"ab7\"]\n", true, &[]);
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn csv_fields_with_doubled_quotes_are_read_decoded() {
        let text = "a,\"say \"\"ab\"\"cd77\"\" now\"\r\nx;\"multi\nline \"\"10.44.5.9\"\"\"\n\"no escape 10.44.5.9\"\nmid\"dle\"\"x\n";
        let (f, failed) = lex(text, true, &["ab\"cd77"]);
        assert!(!failed);
        assert_eq!(
            f,
            vec![(1, "known-value".to_string()), (2, "ipv4".to_string())]
        );
    }

    #[test]
    fn the_view_is_chosen_by_name_without_a_dup_ending() {
        assert_eq!(view_kind("a.log.jsonl.dup1"), Some(Kind::Jsonl));
        assert_eq!(view_kind("A.JSON.DUP12"), Some(Kind::Json));
        assert_eq!(view_kind("x.csv"), Some(Kind::Csv));
        assert_eq!(view_kind("x.dup1"), None);
        assert_eq!(view_kind("x.json.dup"), None);
        assert_eq!(view_kind("x.json.dupa"), None);
        assert_eq!(view_kind("x.log"), None);
        // the text of a database is rows, in any letter case
        for n in ["x.db.txt", "x.sqlite.txt", "X.SQLite3.TXT", "x.Db.txt.dup2"] {
            assert_eq!(view_kind(n), Some(Kind::Csv), "{n}");
        }
        for n in ["x.docx.txt", "x.pcap.txt", "xdb.txt", "x.db", "x.txt"] {
            assert_eq!(view_kind(n), None, "{n}");
        }
        assert!(holds_row_records("x.db.jsonl") && holds_row_records("X.sqlite.CSV.dup1"));
        assert!(!holds_row_records("x.db.txt") && !holds_row_records("x.xlsx.csv"));
    }

    #[test]
    fn json_escapes_are_noticed_across_reads() {
        let has = |s: &str| holds_json_escape(&mut s.as_bytes(), Enc::Utf8).unwrap();
        assert!(has("{\"ip\": \"\\u0031\", broken"));
        assert!(has("a\\\\b"));
        assert!(has("a\\nb"));
        assert!(!has("C:\\Users plain \\x"));
        assert!(!has("no backslash"));
        // a backslash at the end of one read and its character at the start of the next
        let mut long = "x".repeat((1 << 20) - 1);
        long.push_str("\\n");
        assert!(has(&long));
    }
}
