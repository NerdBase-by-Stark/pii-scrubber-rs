//! JSON inside plain text (ruling R36): where a text of any kind holds a JSON document, a
//! value between its quotes is written with escapes, and outside them it is not. `Json`
//! follows a text from its start and says, at any place, how many JSON strings that place
//! is inside: 0 for plain text, 1 in a string of a JSON document, 2 in a string of a
//! document that is itself the text of a string, and so on to [`DEPTH`].
//!
//! `strip` asks it what a detector's value reads as, and `reverse` how to write that value
//! back, so the two agree. It is a lenient reader with a fixed amount of state: it never
//! fails, it only leaves a document at the first character that cannot be JSON.

use std::borrow::Cow;

/// JSON strings inside JSON strings are followed, and values looked for in escapes of
/// escapes, this deep.
pub const DEPTH: usize = 4;

/// Arrays and objects inside each other before a text is no longer taken for JSON.
const NEST_MAX: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum St {
    /// Not in a JSON document.
    Out,
    /// After a quote and brackets in ordinary text, `"{` or `"[{`: the start of a string that
    /// holds a document if an escaped quote follows, else ordinary text. `inner` has read the
    /// brackets; `esc` is after a backslash.
    Maybe { object: bool, esc: bool },
    /// Before a key; `}` may stand there too when `end`.
    Key { end: bool },
    /// Before the `:` after a key.
    Colon,
    /// Before a value; `]` may stand there too when `end`.
    Value { end: bool },
    /// After a value.
    Next,
    /// In a number, a word or a token that stands where a value does.
    Scalar,
    /// In a string.
    Str { key: bool },
    /// After a backslash in a string.
    Esc { key: bool },
    /// In the four digits of a `\u` escape.
    Hex { key: bool, code: u16, n: u8 },
}

/// See the module note.
#[derive(Clone, Debug)]
pub struct Json {
    st: St,
    /// The open arrays (false) and objects (true).
    open: Vec<bool>,
    /// Outside a document: only blanks since the line began.
    line_start: bool,
    /// The whole text is JSON, so a string may stand by itself.
    document: bool,
    /// Outside a document: the character before was a quote.
    after_quote: bool,
    /// How many strings this text is inside already.
    level: usize,
    /// Reads the text of the string this one is in; kept from string to string.
    inner: Option<Box<Json>>,
}

impl Default for Json {
    fn default() -> Self {
        Json::new()
    }
}

impl Json {
    /// At the start of a text. A `{` begins a document anywhere, a `[` only as the first
    /// thing on a line (`[12:30] ...` and `list ["a\b"]` are ordinary text). A string in
    /// ordinary text counts when it holds a document (`body="{\"id\":1}"`).
    pub fn new() -> Self {
        Json::at_level(0)
    }

    /// At the start of a file that is JSON by its name.
    pub fn document() -> Self {
        Json {
            document: true,
            ..Json::new()
        }
    }

    fn at_level(level: usize) -> Self {
        Json {
            st: St::Out,
            open: Vec::new(),
            line_start: true,
            document: false,
            after_quote: false,
            level,
            inner: None,
        }
    }

    /// How many JSON strings the place reached is inside.
    pub fn depth(&self) -> usize {
        match self.st {
            St::Str { .. } | St::Esc { .. } | St::Hex { .. } => {
                1 + self.inner.as_ref().map_or(0, |i| i.depth())
            }
            _ => 0,
        }
    }

    /// Read on through `text`.
    pub fn feed(&mut self, text: &str) {
        let b = text.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if self.st != St::Out {
                self.byte(b[i]);
                i += 1;
                continue;
            }
            // most text is not JSON: go straight to the next bracket
            let end = b[i..]
                .iter()
                .position(|&c| matches!(c, b'{' | b'[') || c == b'"' && self.document)
                .map_or(b.len(), |n| i + n);
            let tail = b[i..end]
                .iter()
                .rposition(|&c| c == b'\n' || !blank(c))
                .map(|n| b[i + n]);
            if let Some(c) = tail {
                self.line_start = c == b'\n';
            }
            if end > i {
                self.after_quote = b[end - 1] == b'"';
            }
            if let Some(&c) = b.get(end) {
                self.byte(c);
            }
            i = end + 1;
        }
    }

    fn enter(&mut self, object: bool) {
        self.line_start = false;
        if self.open.len() >= NEST_MAX {
            self.open.clear();
            self.st = St::Out;
            return;
        }
        self.open.push(object);
        self.st = if object {
            St::Key { end: true }
        } else {
            St::Value { end: true }
        };
    }

    fn leave(&mut self) {
        self.open.pop();
        self.st = if self.open.is_empty() {
            St::Out
        } else {
            St::Next
        };
    }

    fn string(&mut self, key: bool) {
        self.st = St::Str { key };
        self.fresh_inner();
    }

    /// Set `inner` to the start of a text.
    fn fresh_inner(&mut self) {
        if self.level >= DEPTH {
            return;
        }
        match &mut self.inner {
            Some(i) => {
                i.st = St::Out;
                i.open.clear();
                i.line_start = true;
                i.after_quote = false;
            }
            None => self.inner = Some(Box::new(Json::at_level(self.level + 1))),
        }
    }

    /// `c` after a quote and brackets in ordinary text (`St::Maybe`).
    fn maybe(&mut self, object: bool, esc: bool, c: u8) {
        self.st = St::Maybe { object, esc: false };
        match c {
            b'"' if esc => {
                self.st = St::Str { key: false };
                self.within(c);
            }
            b'n' | b'r' | b't' if esc => {}
            _ if esc => {
                self.st = St::Out;
                self.byte(c);
            }
            b'\\' => self.st = St::Maybe { object, esc: true },
            c if blank(c) => {}
            b'{' | b'[' => {
                self.within(c);
                self.st = St::Maybe {
                    object: c == b'{',
                    esc: false,
                };
            }
            c => {
                // ordinary text after all: a `{` begins a document anywhere
                self.st = St::Out;
                if object {
                    self.enter(true);
                }
                self.byte(c);
            }
        }
    }

    /// `c` cannot be JSON here: the document ends, and `c` is read as ordinary text.
    fn fail(&mut self, c: u8) {
        self.open.clear();
        self.st = St::Out;
        self.line_start = false;
        self.byte(c);
    }

    /// A character of the current string, decoded; one outside ASCII as any byte.
    fn within(&mut self, c: u8) {
        if let Some(i) = &mut self.inner {
            i.byte(c);
        }
    }

    fn byte(&mut self, c: u8) {
        match self.st {
            St::Out if self.after_quote && matches!(c, b'{' | b'[') && !self.document => {
                self.after_quote = false;
                self.line_start = false;
                self.fresh_inner();
                self.within(c);
                self.st = St::Maybe {
                    object: c == b'{',
                    esc: false,
                };
            }
            St::Out => {
                self.after_quote = c == b'"';
                match c {
                    b'{' => self.enter(true),
                    b'[' if self.line_start || self.document => self.enter(false),
                    b'"' if self.document => self.string(false),
                    b'\n' => self.line_start = true,
                    c if blank(c) => {}
                    _ => self.line_start = false,
                }
            }
            St::Maybe { object, esc } => self.maybe(object, esc, c),
            St::Str { key } => match c {
                b'\\' => self.st = St::Esc { key },
                b'"' if key => self.st = St::Colon,
                b'"' if self.open.is_empty() => self.st = St::Out,
                b'"' => self.st = St::Next,
                // a string never runs on to the next line
                b'\n' => self.fail(c),
                c => self.within(c),
            },
            St::Esc { key } => {
                self.st = St::Str { key };
                match c {
                    b'u' => self.st = St::Hex { key, code: 0, n: 0 },
                    c => match simple_escape(c) {
                        Some(d) => self.within(d),
                        None => {
                            self.within(b'\\');
                            self.byte(c);
                        }
                    },
                }
            }
            St::Hex { key, code, n } => match (c as char).to_digit(16) {
                Some(d) => {
                    let code = code << 4 | d as u16;
                    if n < 3 {
                        self.st = St::Hex {
                            key,
                            code,
                            n: n + 1,
                        };
                    } else {
                        self.st = St::Str { key };
                        self.within(u8::try_from(code).ok().filter(u8::is_ascii).unwrap_or(0x80));
                    }
                }
                None => {
                    self.st = St::Str { key };
                    self.byte(c);
                }
            },
            St::Scalar if !(blank(c) || b"\n,]}\"{[:".contains(&c)) => {}
            St::Scalar => {
                self.st = St::Next;
                self.byte(c);
            }
            _ if blank(c) || c == b'\n' => {}
            St::Key { end } => match c {
                b'"' => self.string(true),
                b'}' if end => self.leave(),
                c => self.fail(c),
            },
            St::Colon if c == b':' => self.st = St::Value { end: false },
            St::Colon => self.fail(c),
            St::Value { end } => match c {
                b'"' => self.string(false),
                b'{' => self.enter(true),
                b'[' => self.enter(false),
                b']' if end => self.leave(),
                b',' | b']' | b'}' | b':' => self.fail(c),
                _ => self.st = St::Scalar,
            },
            St::Next => match (c, self.open.last()) {
                (b',', Some(true)) => self.st = St::Key { end: false },
                (b',', Some(false)) => self.st = St::Value { end: false },
                (b'}', Some(true)) | (b']', Some(false)) => self.leave(),
                _ => self.fail(c),
            },
        }
    }
}

fn blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r')
}

/// What `\` and `c` stand for in JSON, for every escape but `\u`.
pub fn simple_escape(c: u8) -> Option<u8> {
    Some(match c {
        b'"' | b'\\' | b'/' => c,
        b'b' => 0x08,
        b'f' => 0x0C,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        _ => return None,
    })
}

/// Must `v` be written in another way between the quotes of a JSON string?
fn needs_escape(v: &str) -> bool {
    v.bytes().any(|c| c < 0x20 || matches!(c, b'"' | b'\\'))
}

/// `v` as it is written inside `depth` JSON strings.
///
/// A map can hold a value as a text wrote it, with its escapes: an older build, or a text
/// that is not a JSON document, reads `CORP\\ann` so. Such a value is not escaped a second
/// time. It is told by its backslashes: each one starts `\\` or `\"`, and it does not begin
/// with two, as a network path does. One that starts `\/` or `\u0041` is taken for the
/// value's own (`CORP\u1234567`), since a value written so is learned in its plain form.
pub fn escaped(v: &str, depth: usize) -> Cow<'_, str> {
    let mut out = Cow::Borrowed(v);
    for _ in usize::from(written_escaped(v))..depth {
        if !needs_escape(&out) {
            break;
        }
        let mut s = String::with_capacity(out.len() + 8);
        for c in out.chars() {
            match c {
                '"' => s.push_str("\\\""),
                '\\' => s.push_str("\\\\"),
                '\n' => s.push_str("\\n"),
                '\r' => s.push_str("\\r"),
                '\t' => s.push_str("\\t"),
                '\u{8}' => s.push_str("\\b"),
                '\u{c}' => s.push_str("\\f"),
                c if (c as u32) < 0x20 => s.push_str(&format!("\\u{:04x}", c as u32)),
                c => s.push(c),
            }
        }
        out = Cow::Owned(s);
    }
    out
}

fn written_escaped(v: &str) -> bool {
    let b = v.as_bytes();
    if !b.contains(&b'\\') || v.starts_with("\\\\") {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' | 0..0x20 => return false,
            b'\\' => match b.get(i + 1) {
                Some(b'\\' | b'"') => i += 2,
                _ => return false,
            },
            _ => i += 1,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The depth at each `@` of `text`.
    fn depths(text: &str) -> Vec<usize> {
        let mut out = Vec::new();
        for step in [1, 7, text.len()] {
            let mut j = Json::new();
            let mut seen = Vec::new();
            for part in text.split_inclusive('@') {
                let b: Vec<char> = part.trim_end_matches('@').chars().collect();
                for c in b.chunks(step) {
                    j.feed(&c.iter().collect::<String>());
                }
                if part.ends_with('@') {
                    seen.push(j.depth());
                    j.feed("@");
                }
            }
            if step > 1 {
                assert_eq!(seen, out, "{text}");
            }
            out = seen;
        }
        out
    }

    #[test]
    fn a_place_in_a_text_is_inside_as_many_json_strings_as_it_reads() {
        for (text, want) in [
            (r#"u="@" x"#, vec![0]),
            (
                r#"12:00 INFO {"u":"a\\@","n":@, "@": ["@", {"k":"@"}]} "@""#,
                vec![1, 0, 1, 1, 1, 0],
            ),
            (r#"[12:30] {"u": "@"}"#, vec![1]),
            (r#"[INFO] user "@""#, vec![0]),
            (r#"acl ["@"]"#, vec![0]),
            ("  [\"@\"]\n[\"@\", 1]", vec![1, 1]),
            // laid out over lines, and cut off
            (
                "{\n  \"a\": \"@\",\n  \"b\": {\"c\": \"@\nuser=\"@\"",
                vec![1, 1, 0],
            ),
            // JSON in a JSON string, twice
            (r#"{"m":"{\"u\":\"@\"} @"} @"#, vec![2, 1, 0]),
            (r#"{"m":"{\"u\":\"{\\\"v\\\":\\\"@\\\"}@\"}"}"#, vec![3, 2]),
            (r#"{"m":"{\u0022u\u0022:\u0022@\u0022}"}"#, vec![2]),
            // a token where a number stood
            (r#"{"id": <PHONE_1>, "u": "@"}"#, vec![1]),
            // not JSON
            (r#"{name: "@"}"#, vec![0]),
            (r#"{'u': '@'}"#, vec![0]),
            ("}{ @ {\"@", vec![0, 1]),
            // a string in ordinary text that holds a document, also in a string
            (r#"body="{\"u\":\"@\",\"n\":@} @" @"#, vec![2, 1, 1, 0]),
            (r#"body="[ {\"u\":\"@\"}]" @"#, vec![2, 0]),
            (r#"body="{\n \"u\":\"@\"}" @"#, vec![2, 0]),
            (r#"{"m":"body=\"{\\\"u\\\":\\\"@\\\"}\" @"}"#, vec![3, 1]),
            // and one that does not
            (r#"re="[\d"@"] {"u":"@"}"#, vec![0, 1]),
            (r#"x="{"u":"@"}" @"#, vec![1, 0]),
            (r#"x="{\u @" {"u":"@"}"#, vec![0, 1]),
            (r#"x="[12:30] \"@\"" "{ @"#, vec![0, 0]),
        ] {
            assert_eq!(depths(text), want, "{text}");
        }
        // one more string than values are looked for in: `reverse` writes what was found there
        let nested = (0..6).fold("@".to_string(), |t, _| {
            let t = t.replace('\\', "\\\\").replace('"', "\\\"");
            format!("{{\"m\":\"{t}\"}}")
        });
        assert_eq!(depths(&nested), [DEPTH + 1]);
        let deep = format!("{}\"@", "[".repeat(NEST_MAX));
        assert_eq!(depths(&deep), [1]);
        assert_eq!(depths(&format!("[{deep}")), [0]);
    }

    #[test]
    fn a_value_is_escaped_once_for_each_string_it_is_in() {
        let v = "CORP\\ann \"q\"\u{1}\n";
        assert_eq!(escaped(v, 0), v);
        assert_eq!(escaped(v, 1), r#"CORP\\ann \"q\"\u0001\n"#);
        assert_eq!(escaped("a\\b\"", 2), r#"a\\\\b\\\""#);
        assert_eq!(escaped("J\u{fc}rgen/x", 3), "J\u{fc}rgen/x");
        // held with its escapes already
        assert_eq!(escaped(r"CORP\\ann", 1), r"CORP\\ann");
        assert_eq!(escaped(r"CORP\\ann", 2), r"CORP\\\\ann");
        // a network path, a path whose letters look like escapes
        assert_eq!(escaped(r"\\nas", 1), r"\\\\nas");
        assert_eq!(escaped(r"C:\new", 1), r"C:\\new");
        // and what looks like a needless escape
        assert_eq!(escaped(r"Q\/x", 1), r"Q\\/x");
        assert_eq!(escaped(r"CORP\u1234567", 1), r"CORP\\u1234567");
    }
}
