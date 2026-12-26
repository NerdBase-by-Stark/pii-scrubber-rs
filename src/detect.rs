//! The detectors (spec 4.3, 4.4 and features F2 to F6). Every shape runs on the
//! linear-time `regex` engine; Python's look-around becomes a consumed context
//! character or a check in code. No library word, digit, space or boundary class
//! is used on input text: ASCII classes and the pinned table of `text.rs` only,
//! and a non-ASCII neighbour never blocks a match (spec 4.2).

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use regex::Regex;

use crate::canon;
use crate::jsontext::{self, DEPTH, Json};
use crate::quoted;
use crate::spelling::{self, Look};
use crate::text::{self, CI_EXTRA, ci_literal};

/// The built-in categories, their token prefix, priority and default state (spec 4.3).
pub const BUILTINS: &[(&str, &str, u16, bool)] = &[
    ("private_key", "PRIVATE_KEY", 95, true),
    ("url", "URL", 90, true),
    ("jwt", "JWT", 85, true),
    ("email", "EMAIL", 80, true),
    ("basic_auth", "BASIC", 75, true),
    ("aws_key", "AWSKEY", 75, true),
    ("google_api_key", "GAPIKEY", 75, true),
    ("bearer_token", "BEARER", 75, true),
    ("credential", "SECRET", 72, true),
    ("windows_sid", "SID", 70, true),
    ("uuid", "UUID", 65, true),
    ("mac", "MAC", 60, true),
    ("ptp_clockid", "CLOCKID", 58, true),
    ("mac_bare", "MAC", 57, false),
    ("ipv6", "IPV6", 55, true),
    ("ipv4", "IP", 50, true),
    ("credit_card", "CC", 45, true),
    ("windows_user_path", "WINUSER", 40, true),
    ("phone", "PHONE", 35, false),
    ("fqdn", "HOST", 30, true),
    ("login", "LOGIN", 28, true),
];

/// What each built-in category finds, in plain words, in the order of `BUILTINS`. The
/// window lists these lines and README.md holds the same ones; unit tests keep them equal.
pub const DESCRIPTIONS: &[(&str, &str)] = &[
    (
        "private_key",
        "A private-key block, from its BEGIN line to its END line",
    ),
    (
        "url",
        "Web and FTP addresses: `http://`, `https://` and `ftp://`",
    ),
    ("jwt", "JSON web tokens"),
    ("email", "Email addresses"),
    (
        "basic_auth",
        "What follows `Basic` in an authorization header",
    ),
    ("aws_key", "AWS access keys"),
    ("google_api_key", "Google API keys"),
    ("bearer_token", "What follows `Bearer`"),
    (
        "credential",
        "A password, token or other secret after a key word and `=` or `:`",
    ),
    ("windows_sid", "Windows security identifiers"),
    ("uuid", "UUIDs"),
    ("mac", "MAC addresses written with separators"),
    ("ptp_clockid", "PTP clock identities"),
    (
        "mac_bare",
        "MAC addresses written as twelve hex digits with no separators",
    ),
    ("ipv6", "IPv6 addresses"),
    ("ipv4", "IPv4 addresses"),
    (
        "credit_card",
        "Card numbers that pass the card-number check",
    ),
    (
        "windows_user_path",
        "The user name in a path such as `C:\\Users\\name`",
    ),
    ("phone", "Phone numbers"),
    (
        "fqdn",
        "Host names that end in a known ending, such as `core.example.com`",
    ),
    (
        "login",
        "A user name after a key word and `=` or `:`, such as `user=`",
    ),
];

/// Hostname endings of the `fqdn` detector, in Python's order.
pub const TLDS: &[&str] = &[
    "com", "net", "org", "io", "co", "edu", "gov", "mil", "info", "biz", "local", "internal",
    "corp", "lan", "intranet", "invalid", "uk", "de", "ch", "fr", "nl", "us", "jp", "cn", "in",
    "ru", "ca", "au", "eu", "es", "it", "se", "no", "fi", "pl", "br", "za",
];

const SYSLOG_FACILITIES: &[&str] = &[
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp", "ntp", "security", "console", "audit", "alert", "clock", "local0", "local1", "local2",
    "local3", "local4", "local5", "local6", "local7",
];
const SYSLOG_LEVELS: &[&str] = &[
    "emerg", "panic", "alert", "crit", "err", "error", "warning", "warn", "notice", "info", "debug",
];

const PLACEHOLDERS: &[&str] = &[
    "none", "null", "nil", "true", "false", "yes", "no", "on", "off",
];

pub fn builtin_names() -> Vec<&'static str> {
    BUILTINS.iter().map(|b| b.0).collect()
}

fn builtin(cat: &str) -> (&'static str, &'static str, u16, bool) {
    *BUILTINS
        .iter()
        .find(|b| b.0 == cat)
        .expect("known built-in")
}

/// What a detector stands for: the category, token prefix and priority of its values.
#[derive(Clone, Debug)]
pub struct DetInfo {
    pub category: String,
    pub prefix: String,
    pub priority: u16,
    /// The Python edition folds this category's key (`casefold_key`).
    pub fold: bool,
    pub entity: Option<String>,
    /// A built-in detector: only these keep well-known values (spec 4.3).
    pub builtin: bool,
}

/// The least length of a token after `Bearer`.
pub(crate) const BEARER_MIN: usize = 8;

/// A proposed span: the value is `text[start..end]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cand {
    pub start: usize,
    pub end: usize,
    pub det: u16,
    /// F6: an IPv4 tail inside an IPv4-mapped IPv6 form (no version filter).
    pub mapped_tail: bool,
    /// Found in another reading of the text (`Extents::reads` has its value), so its ends
    /// are those of the value.
    pub read: bool,
    /// Only the forms of R38 show it. A known value that reaches past such a one goes before
    /// it, so that nothing hidden before that ruling is readable after it
    /// (`Engine::past_late`); any other candidate goes before known values (spec 5.7 rule 8).
    pub late: bool,
}

/// What ends a value that stands without quotes.
pub(crate) struct Ends {
    /// Besides white space and control characters, these end it however they are written.
    always: &'static str,
    /// These end it when they are written as themselves. Written as an escape (`\u0026`) one
    /// may be part of the value as well as its end: nobody can tell, so what follows it is
    /// hidden too.
    pub(crate) unescaped: &'static str,
    /// These are not the last character of it.
    not_last: &'static str,
}

impl Ends {
    pub(crate) const URL: Ends = Ends {
        always: "<>\"",
        unescaped: "')]}",
        not_last: ".,;:!?\\",
    };
    /// Of a login or a credential.
    pub(crate) const KEY_VALUE: Ends = Ends {
        always: "",
        unescaped: ",;&\"'<>)]}{[|",
        not_last: "",
    };

    pub(crate) fn always(&self, c: char) -> bool {
        text::is_space(c) || c < ' ' || self.always.contains(c)
    }

    /// Where the value that a detector finds at `[start, end)` of the reading `r` ends when a
    /// control character ends it and the delimiters written as escapes do not.
    fn past_escapes(&self, r: &spelling::Reading, start: usize, end: usize) -> usize {
        let shown = &r.text.as_bytes()[start..end];
        if let Some(k) = shown.iter().position(|b| *b < b' ') {
            return start + k;
        }
        let (mut value_end, mut at) = (end, end);
        for c in r.text[end..r.end].chars() {
            let next = at + c.len_utf8();
            if c.is_ascii_alphanumeric() {
                value_end = next;
            } else {
                let delimiter = self.unescaped.contains(c);
                if self.always(c) || delimiter && !r.escaped(at) {
                    break;
                }
                if !delimiter && !self.not_last.contains(c) {
                    value_end = next;
                }
            }
            at = next;
        }
        value_end
    }
}

/// Raw match extents of a window; only collected when the window may be cut.
pub struct Extents {
    pub on: bool,
    pub v: Vec<(usize, usize)>,
    /// The first private-key BEGIN marker (start, end) with no END after it in the
    /// text read so far. It is an open value only if an END line follows later in the
    /// file, which the stream decides (spec 8.4, R4).
    pub open_key: Option<(usize, usize)>,
    /// A listed or known value that starts at or after this place may go on past the text
    /// read so far in another spelling (R36), so the window is cut before it.
    pub tail: usize,
    /// What a candidate found in another reading reads as (R36).
    pub reads: Vec<(Cand, String)>,
    /// Asked by the caller: only the values of the keys, and nothing that stands inside one
    /// that is left alone.
    pub values_only: bool,
}

/// What a built-in detector found in one reading of the text, at its place in the text as
/// written.
struct Found {
    cand: Cand,
    /// How much right before the value is the inside of an escape: the `n` of `\n`.
    letters: usize,
    /// The reading, by number.
    by: u32,
    steps: usize,
    json: bool,
    quoted: bool,
    /// It is a login or a credential that goes on past a delimiter written as an escape.
    longer: bool,
    /// The value, when a detector that reads the text as written may see only a part of it.
    value: Option<String>,
}

/// A login or credential whose key or value stands in escaped or doubled quotes (R37), at
/// its place in the text as written.
struct Quoted {
    cand: Cand,
    quoted: bool,
    /// Its key is a string, so the value is written as JSON writes one.
    json_string: bool,
    /// The reading it was found in: how often it was decoded, and whether always as JSON.
    steps: usize,
    json: bool,
    order: usize,
    /// What it says there.
    shown: String,
}

impl Quoted {
    /// The value, given how many JSON strings the place is inside.
    fn value(self, text: &str, depth: usize) -> String {
        let times = if self.json && depth > 0 {
            depth.saturating_sub(self.steps)
        } else {
            usize::from(self.json_string)
        };
        let mut v = self.shown;
        for _ in 0..times {
            v = spelling::decode_json(&v);
        }
        if times == 0 && self.quoted && v.contains("\\\"") {
            // the plain spelling of such a value is not JSON either (`pwd="a\"b"`)
            v = spelling::decode_json(&v);
        }
        if !self.json && self.quoted {
            v = v.replace("\"\"", "\"");
        }
        if depth == 0 && v.contains(|c| c < ' ') {
            // nothing says how `reverse` could write a line break here, so the value is what
            // is written
            return text[self.cand.start..self.cand.end].to_string();
        }
        v
    }
}

/// Places in a text, each with the reading that shows it, in the order they start; the end
/// kept with each is the last of all up to it.
#[derive(Default)]
struct Held(Vec<(usize, usize, u32)>);

impl Held {
    fn new(mut places: Vec<(usize, usize, u32)>) -> Self {
        places.sort_unstable();
        let mut held = Held::default();
        for p in places {
            held.push(p);
        }
        held
    }

    /// Add a place that starts no earlier than the others.
    fn push(&mut self, (start, end, by): (usize, usize, u32)) {
        let (end, by) = match self.0.last() {
            Some(&(_, e, b)) if e >= end => (e, b),
            _ => (end, by),
        };
        self.0.push((start, end, by));
    }

    /// The end and the reading of a place that holds the whole of `c`.
    fn over(&self, c: &Cand) -> Option<(usize, u32)> {
        let k = self.0.partition_point(|p| p.0 <= c.start);
        let &(_, end, by) = self.0[..k].last()?;
        (end >= c.end).then_some((end, by))
    }
}

impl Default for Extents {
    fn default() -> Self {
        Extents {
            on: false,
            v: Vec::new(),
            open_key: None,
            tail: usize::MAX,
            reads: Vec::new(),
            values_only: false,
        }
    }
}

impl Extents {
    pub fn push(&mut self, s: (usize, usize)) {
        if self.on {
            self.v.push(s);
        }
    }
}

/// An operator literal: a denylist word, a custom literal or an entity identifier.
pub struct Literal {
    pub text: String,
    pub det: u16,
    /// Entity identifiers may not touch an ASCII letter, digit, `.` or `-` (spec 4.4).
    pub bounded: bool,
}

pub struct CustomRegex {
    pub re: Regex,
    pub pii: Option<usize>,
    pub det: u16,
    /// An upper bound on a match's length in bytes; `None` when it has none.
    pub max_len: Option<usize>,
    /// The pattern can match a line break, so a match may span lines.
    pub spans_lines: bool,
}

/// What the custom rules ask of a stream (see `Detectors::custom_needs`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CustomNeeds {
    pub carry: usize,
    pub line_cuts: bool,
    pub whole: bool,
}

/// Can a match of this custom pattern (in the `regex` crate's syntax, after the rewrite
/// of `\w` and the like) hold a line break? Read from the pattern's automaton, built by
/// the same parser the `regex` crate uses: true when any byte transition reachable from
/// the anchored start accepts `\n`. A pattern that cannot be built counts as true.
/// A rule for which this is false never spans lines, so a stream may cut at line ends
/// while the rule has no length bound (spec 8.4, R13).
pub fn can_match_newline(pattern: &str) -> bool {
    use regex_automata::nfa::thompson::{NFA, State};
    use regex_automata::util::primitives::StateID;
    let Ok(nfa) = NFA::new(pattern) else {
        return true;
    };
    let mut seen = vec![false; nfa.states().len()];
    let mut todo = vec![nfa.start_anchored()];
    while let Some(id) = todo.pop() {
        if std::mem::replace(&mut seen[id.as_usize()], true) {
            continue;
        }
        match nfa.state(id) {
            State::ByteRange { trans } => {
                if trans.start <= b'\n' && b'\n' <= trans.end {
                    return true;
                }
                todo.push(trans.next);
            }
            State::Sparse(sp) => {
                for t in sp.transitions.iter() {
                    if t.start <= b'\n' && b'\n' <= t.end {
                        return true;
                    }
                    todo.push(t.next);
                }
            }
            State::Dense(d) => {
                if d.transitions[usize::from(b'\n')] != StateID::ZERO {
                    return true;
                }
                todo.extend(d.transitions.iter().filter(|&&n| n != StateID::ZERO));
            }
            State::Look { next, .. } | State::Capture { next, .. } => todo.push(*next),
            State::Union { alternates } => todo.extend(alternates.iter().copied()),
            State::BinaryUnion { alt1, alt2 } => todo.extend([*alt1, *alt2]),
            State::Fail | State::Match { .. } => {}
        }
    }
    false
}

/// An upper bound on the length in bytes of any match of a custom pattern (in the
/// `regex` crate's syntax, after the rewrite of `\w` and the like), or `None` when a
/// match can be of any length (`*`, `+`, `{n,}`, verbose mode) or the pattern is not
/// understood. Each character a pattern can match counts as four bytes. A stream window
/// keeps at least this much text back, so a match is never split (spec 8.4).
pub fn max_match_bytes(pattern: &str) -> Option<usize> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut p = BoundParser { c: &chars, i: 0 };
    let n = p.alternation()?;
    (p.i == chars.len()).then_some(n)
}

struct BoundParser<'a> {
    c: &'a [char],
    i: usize,
}

impl BoundParser<'_> {
    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }

    fn alternation(&mut self) -> Option<usize> {
        let mut best = self.sequence()?;
        while self.peek() == Some('|') {
            self.i += 1;
            best = best.max(self.sequence()?);
        }
        Some(best)
    }

    fn sequence(&mut self) -> Option<usize> {
        let mut total = 0usize;
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.atom()?;
            let times = self.quantifier()?;
            total = total.checked_add(atom.checked_mul(times)?)?;
        }
        Some(total)
    }

    /// How many times the atom before may repeat, at most.
    fn quantifier(&mut self) -> Option<usize> {
        let times = match self.peek() {
            Some('*' | '+') => return None,
            Some('?') => {
                self.i += 1;
                1
            }
            Some('{') => {
                let close = self.c[self.i..].iter().position(|&c| c == '}')? + self.i;
                let body: String = self.c[self.i + 1..close].iter().collect();
                self.i = close + 1;
                let hi = match body.split_once(',') {
                    None => body.trim(),
                    Some((_, hi)) => hi.trim(),
                };
                if hi.is_empty() {
                    return None;
                }
                hi.parse().ok()?
            }
            _ => return Some(1),
        };
        if self.peek() == Some('?') {
            self.i += 1;
        }
        // a second quantifier in a row is not valid syntax
        if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
            return None;
        }
        Some(times)
    }

    fn atom(&mut self) -> Option<usize> {
        let c = self.peek()?;
        self.i += 1;
        match c {
            '(' => {
                if self.peek() == Some('?') {
                    self.i += 1;
                    // flags, a name, or both, up to ':' or ')'
                    if matches!(self.peek(), Some('P' | '<')) {
                        let close = self.c[self.i..].iter().position(|&c| c == '>')? + self.i;
                        self.i = close + 1;
                    } else {
                        let start = self.i;
                        while matches!(self.peek(), Some(c) if c != ':' && c != ')') {
                            self.i += 1;
                        }
                        if self.c[start..self.i].contains(&'x') {
                            return None;
                        }
                        if self.peek() == Some(')') {
                            self.i += 1;
                            return Some(0);
                        }
                        self.i += 1;
                    }
                }
                let n = self.alternation()?;
                (self.peek() == Some(')')).then_some(())?;
                self.i += 1;
                Some(n)
            }
            '[' => {
                self.class()?;
                Some(4)
            }
            '\\' => {
                let e = self.peek()?;
                self.i += 1;
                match e {
                    'b' | 'B' | 'A' | 'z' => Some(0),
                    'x' | 'u' | 'U' | 'p' | 'P' if self.peek() == Some('{') => {
                        let close = self.c[self.i..].iter().position(|&c| c == '}')? + self.i;
                        self.i = close + 1;
                        Some(4)
                    }
                    'x' => {
                        self.i += 2;
                        Some(4)
                    }
                    'p' | 'P' => {
                        self.i += 1;
                        Some(4)
                    }
                    _ => Some(4),
                }
            }
            '^' | '$' => Some(0),
            ')' | '*' | '+' | '?' | '{' | '|' => None,
            _ => Some(4),
        }
    }

    /// Skip a character class (the opening `[` is read), nested classes included.
    fn class(&mut self) -> Option<()> {
        if self.peek() == Some('^') {
            self.i += 1;
        }
        if self.peek() == Some(']') {
            self.i += 1;
        }
        let mut depth = 1;
        while depth > 0 {
            match self.peek()? {
                '\\' => self.i += 2,
                '[' => {
                    self.i += 1;
                    if self.peek() == Some('^') {
                        self.i += 1;
                    }
                    if self.peek() == Some(':') {
                        // a named class such as [:alpha:]
                        let close = self.c[self.i..].iter().position(|&c| c == ']')? + self.i;
                        self.i = close + 1;
                    } else {
                        depth += 1;
                    }
                }
                ']' => {
                    self.i += 1;
                    depth -= 1;
                }
                _ => self.i += 1,
            }
        }
        Some(())
    }
}

pub struct Options {
    pub enabled: HashSet<String>,
    pub keep_wellknown: bool,
    pub keep_syslog_pairs: bool,
    pub extra_tlds: Vec<String>,
    pub allowlist: HashSet<String>,
}

enum Shape {
    /// A regex with a group named `v` for the value, and a check in code.
    Re {
        re: Pat,
        check: Check,
    },
    PrivateKey {
        begin: Pat,
        end: Pat,
    },
    FirewallMac {
        re: Pat,
    },
    Ipv6Compressed {
        re: Pat,
        ipv4: Option<u16>,
    },
    Ipv4 {
        re: Pat,
        guard: Pat,
    },
    KeyValue {
        re: Pat,
        login: bool,
    },
    Basic {
        re: Pat,
    },
}

#[derive(Clone, Copy)]
enum Check {
    None,
    HexLetter,
    Ipv6Full,
    CreditCard,
    Phone,
    Fqdn,
}

struct Builtin {
    det: u16,
    shape: Shape,
    /// Literals (any ASCII case) one of which every match holds; `None` runs always.
    triggers: Option<&'static [&'static str]>,
}

/// The literal every match of a category must hold, so a window without any of them
/// skips that detector's scan. Only exact necessities are listed.
fn triggers_of(cat: &str) -> Option<&'static [&'static str]> {
    Some(match cat {
        "private_key" => &["PRIVATE KEY"],
        "url" => &["://"],
        "jwt" => &["eyJ"],
        "email" => &["@"],
        "basic_auth" => &["authorization"],
        "aws_key" => &["AKIA", "ASIA"],
        "google_api_key" => &["AIza"],
        "bearer_token" => &["bearer"],
        "credential" => &[
            "password",
            "passwd",
            "pwd",
            "secret",
            "token",
            "apikey",
            "api_key",
            "api-key",
            "community",
        ],
        "windows_sid" => &["S-1-"],
        "windows_user_path" => &["/", "\\"],
        "login" => &["user", "login"],
        _ => return None,
    })
}

pub struct Detectors {
    pub infos: Vec<DetInfo>,
    builtins: Vec<Builtin>,
    /// All trigger literals, and for each the built-ins (by position) it may wake.
    trigger_ac: AhoCorasick,
    trigger_owner: Vec<usize>,
    customs: Vec<CustomRegex>,
    literals: Vec<Literal>,
    /// The detectors that stand for literals.
    listed_dets: Vec<bool>,
    literal_ac: Option<AhoCorasick>,
    /// A literal holds a quote that needs `spelling::Look::empty`.
    lone_quote: bool,
    keep_wellknown: bool,
    keep_syslog_pairs: bool,
    allowlist: HashSet<String>,
}

fn re(p: &str) -> Regex {
    Regex::new(p).unwrap_or_else(|e| panic!("built-in pattern does not compile: {e}\n{p}"))
}

/// Marks in a pattern where the digit class and the white-space class go.
const D_MARK: &str = "\u{F8F0}";
const SP_MARK: &str = "\u{F8F1}";
/// Python's `\s` restricted to ASCII (it includes U+001C to U+001F).
const ASCII_SPACE: &str = "\\t\\n\\x0B\\x0C\\r\\x1C-\\x1F ";

/// A built-in pattern in two forms that match the same on ASCII text: one with ASCII
/// classes, small and fast, and one with the pinned Unicode digit and space classes,
/// used when the text holds any non-ASCII character. Each is compiled on first use.
struct Pat {
    ascii: String,
    unicode: Option<String>,
    ra: OnceLock<Regex>,
    ru: OnceLock<Regex>,
    /// The pattern as given, when it has forms of R38 in it, and without them.
    source: Option<String>,
    earlier: OnceLock<Box<Pat>>,
}

impl Pat {
    fn new(p: &str) -> Pat {
        let ascii = p.replace(D_MARK, "[0-9]").replace(SP_MARK, ASCII_SPACE);
        let uni = p
            .replace(D_MARK, &text::digit_class())
            .replace(SP_MARK, &text::space_class_body());
        let unicode = (uni != ascii).then_some(uni);
        Pat {
            ascii,
            unicode,
            ra: OnceLock::new(),
            ru: OnceLock::new(),
            source: (p.contains(OR_ESCAPED_BLANK) || p.contains(IN_QUOTES)).then(|| p.to_string()),
            earlier: OnceLock::new(),
        }
    }

    /// This pattern compiled, with the forms of R38 or without.
    fn form(&self, all: bool, ascii: bool) -> &Regex {
        if all { self } else { self.earlier() }.get(ascii)
    }

    /// This pattern without the forms of R38.
    fn earlier(&self) -> &Pat {
        match &self.source {
            None => self,
            Some(p) => self.earlier.get_or_init(|| {
                let p = p.replace(OR_ESCAPED_BLANK, "");
                Box::new(Pat::new(&p.replace(IN_QUOTES, BLANKS)))
            }),
        }
    }

    fn get(&self, ascii: bool) -> &Regex {
        match (&self.unicode, ascii) {
            (Some(u), false) => self.ru.get_or_init(|| re(u)),
            _ => self.ra.get_or_init(|| re(&self.ascii)),
        }
    }
}

const W: &str = "0-9A-Za-z_";
const H: &str = "[0-9A-Fa-f]";

/// What decides which form of each pattern serves a text.
#[derive(Clone, Copy)]
struct Kind {
    ascii: bool,
    /// It holds a backslash. Without one nothing in it is written as an escape, and the
    /// patterns without the forms of R38 find the same in less time.
    escapes: bool,
}

impl Kind {
    fn of(text: &str) -> Kind {
        Kind {
            ascii: text.is_ascii(),
            escapes: text.contains('\\'),
        }
    }
}

/// In a pattern, as one more way to begin: a white space or control character written as an
/// escape, at any depth (R38). One written `\u000a` is seen in the readings
/// (`Detectors::spelled_values`).
const OR_ESCAPED_BLANK: &str = r"|\\[bfnrt]";
/// Is a match that begins with `m` one of that way?
fn after_escape(m: &str) -> bool {
    matches!(m.as_bytes(), [b'\\', b'b' | b'f' | b'n' | b'r' | b't', ..])
}

/// Blanks, and the same with the quotes of a string, written at any depth (R38).
const BLANKS: &str = r"[ \t]*";
const IN_QUOTES: &str = r#"[\\"' \t]*"#;

/// What may stand right before a value or a key word: a character outside the class `not`, or
/// an escape whose letter is not part of the word after it. In `C:\new\nlogin=x` nobody can
/// tell, so it counts there too.
fn after(not: &str) -> String {
    format!("(?:[^{not}]{OR_ESCAPED_BLANK})")
}

/// What may stand right before a MAC address of hex pairs (spec 4.3, R31): a
/// character that is not a word character, `:` or `-`; or a `:` or `-` that ends a
/// label, not part of an address. It is part of an address, and refused, when it
/// closes a seventh pair (the two characters before it are hex digits with no word
/// character before them); and a `:` also when it is the second colon of `::` or
/// closes an IPv6 group of one to four hex digits that follows a colon, so an IPv6
/// address ending in six two-digit groups stays one IPv6 value. The context is
/// consumed (no look-behind) and is part of the raw match, so a stream window is
/// never cut inside it.
fn mac_before() -> String {
    let nh = "[^0-9A-Fa-f]";
    let group = format!("(?:{H}|{H}{{3,4}})");
    let alts = [
        format!("[^{W}:\\-]"),
        format!("(?:{nh}|{nh}{H}|[{W}]{H}{H})-"),
        "[^0-9A-Fa-f:]:".to_string(),
        format!("[G-Zg-z_]{H}+:"),
        format!("[^{W}:]{group}:"),
        format!("[^{W}]{H}{{5,}}:"),
    ]
    .map(|alt| format!("(?:{alt})"))
    .join("|");
    format!("(?:{alts}{OR_ESCAPED_BLANK})")
}

/// What may stand right after a MAC address of hex pairs: the mirror of `mac_before`.
fn mac_after() -> String {
    let nh = "[^0-9A-Fa-f]";
    let group = format!("(?:{H}|{H}{{3,4}})");
    let alts = [
        format!("[^{W}:\\-]"),
        format!("-(?:{nh}|{H}{nh}|{H}{H}[{W}])"),
        ":[^0-9A-Fa-f:]".to_string(),
        format!(":{H}+[G-Zg-z_]"),
        format!(":{group}[^{W}:]"),
        format!(":{H}{{5,}}[^{W}]"),
    ]
    .map(|alt| format!("(?:{alt})"))
    .join("|");
    format!("(?:{alts})")
}

fn octet(d: &str) -> String {
    format!("(?:25[0-5]|2[0-4]{d}|1{d}{d}|0{d}{{1,2}}|[1-9]?{d})")
}

/// The alternation of hostname endings, case-insensitive as Python's `re.I`.
fn tld_alternation(extra: &[String]) -> String {
    let mut parts: Vec<String> = TLDS.iter().map(|t| ci_literal(t)).collect();
    for e in extra {
        parts.push(e.split('.').map(ci_literal).collect::<Vec<_>>().join("\\."));
    }
    format!("(?:{})", parts.join("|"))
}

impl Detectors {
    /// Build the active set. `literals` and `customs` come from the config and the
    /// entity table; their `det` indexes point into `infos`, which this extends.
    pub fn new(
        opts: &Options,
        mut infos: Vec<DetInfo>,
        customs: Vec<CustomRegex>,
        literals: Vec<Literal>,
    ) -> Self {
        let d = D_MARK;
        let sp = SP_MARK;
        let oct = octet(d);
        let tlds = tld_alternation(&opts.extra_tlds);
        let label = format!("[a-zA-Z0-9{CI_EXTRA}][a-zA-Z0-9{CI_EXTRA}\\-]{{0,62}}");
        let before = after(W);
        let on = |c: &str| opts.enabled.contains(c);
        let mut builtins = Vec::new();
        let mut add = |infos: &mut Vec<DetInfo>, cat: &str, shape: Shape| -> u16 {
            let (c, p, prio, _) = builtin(cat);
            let fold = matches!(
                c,
                "email" | "mac" | "mac_bare" | "ptp_clockid" | "ipv6" | "fqdn"
            );
            let category = if c == "mac_bare" { "mac" } else { c };
            infos.push(DetInfo {
                category: category.to_string(),
                prefix: p.to_string(),
                priority: prio,
                fold,
                entity: None,
                builtin: true,
            });
            let det = (infos.len() - 1) as u16;
            builtins.push(Builtin {
                det,
                shape,
                triggers: triggers_of(c),
            });
            det
        };
        if on("private_key") {
            let shape = Shape::PrivateKey {
                begin: Pat::new("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
                end: Pat::new("-----END [A-Z0-9 ]*PRIVATE KEY-----"),
            };
            add(&mut infos, "private_key", shape);
        }
        if on("url") {
            let p = format!(
                "{before}(?P<v>(?:[hH][tT][tT][pP][sS\\x{{17F}}]?|[fF][tT][pP])://[^{sp}<>\"')\\]}}]*[^{sp}<>\"')\\]}}.,;:!?])"
            );
            add(
                &mut infos,
                "url",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::None,
                },
            );
        }
        if on("jwt") {
            let p = format!(
                "{before}(?P<v>eyJ[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+)[^{W}]"
            );
            add(
                &mut infos,
                "jwt",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::None,
                },
            );
        }
        if on("email") {
            let p = format!(
                "[^{W}.+\\-](?P<v>[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{{2,}})[^{W}]"
            );
            add(
                &mut infos,
                "email",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::None,
                },
            );
        }
        if on("basic_auth") {
            // the name and the value may be strings, in quotes written at any depth (R38)
            let p = format!(
                "(?i-u:(?:proxy-)?authorization){IN_QUOTES}:{IN_QUOTES}(?i-u:basic)[ \\t]+(?P<v>[A-Za-z0-9+/]{{4,}}={{0,2}})"
            );
            add(&mut infos, "basic_auth", Shape::Basic { re: Pat::new(&p) });
        }
        if on("aws_key") {
            let p = format!("{before}(?P<v>(?:AKIA|ASIA)[0-9A-Z]{{16}})[^{W}]");
            add(
                &mut infos,
                "aws_key",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::None,
                },
            );
        }
        if on("google_api_key") {
            let p = format!("{before}(?P<v>AIza[0-9A-Za-z_\\-]{{35}})[^{W}]");
            add(
                &mut infos,
                "google_api_key",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::None,
                },
            );
        }
        if on("bearer_token") {
            let p = format!(
                "{before}[bB][eE][aA][rR][eE][rR][{sp}]+(?P<v>[A-Za-z0-9._~+/=\\-]{{{BEARER_MIN},}})"
            );
            add(
                &mut infos,
                "bearer_token",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::None,
                },
            );
        }
        if on("credential") {
            let p = "(?i-u:password|passwd|pwd|secret|token|api[_\\-]?key|community)[\"']?[ \\t]*[=:][ \\t]*";
            add(
                &mut infos,
                "credential",
                Shape::KeyValue {
                    re: Pat::new(p),
                    login: false,
                },
            );
        }
        if on("windows_sid") {
            let p = format!("{before}(?P<v>S-1-{d}+(?:-{d}+){{1,15}})[^{W}]");
            add(
                &mut infos,
                "windows_sid",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::None,
                },
            );
        }
        if on("uuid") {
            let p = format!("{before}(?P<v>{H}{{8}}-{H}{{4}}-{H}{{4}}-{H}{{4}}-{H}{{12}})[^{W}]");
            add(
                &mut infos,
                "uuid",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::None,
                },
            );
        }
        if on("mac") {
            let dotted = format!(
                "{}(?P<v>(?:{H}{{4}}\\.){{2}}{H}{{4}})[^{W}.]",
                after(&format!("{W}."))
            );
            add(
                &mut infos,
                "mac",
                Shape::Re {
                    re: Pat::new(&dotted),
                    check: Check::HexLetter,
                },
            );
            // a `:` or `-` next to the address is allowed unless it joins a seventh hex
            // pair: two hex digits with no word character beyond them (R31), so
            // `mac:` and `src-mac:` are labels and `ab:` before six pairs is not
            let (pre, post) = (mac_before(), mac_after());
            let colon = format!("{pre}(?P<v>(?:{H}{{2}}[:\\-]){{5}}{H}{{2}}){post}");
            add(
                &mut infos,
                "mac",
                Shape::Re {
                    re: Pat::new(&colon),
                    check: Check::None,
                },
            );
            let fw = format!(
                "{pre}(?P<a>(?:{H}{{2}}:){{5}}{H}{{2}}):(?P<b>(?:{H}{{2}}:){{5}}{H}{{2}}):{H}{{2}}:{H}{{2}}{post}"
            );
            add(&mut infos, "mac", Shape::FirewallMac { re: Pat::new(&fw) });
        }
        if on("ptp_clockid") {
            let p = format!(
                "{}(?P<v>(?:{H}{{2}}:){{7}}{H}{{2}})[^{W}:\\-]",
                after(&format!("{W}:\\-"))
            );
            add(
                &mut infos,
                "ptp_clockid",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::None,
                },
            );
        }
        if on("mac_bare") {
            let p = format!("{}(?P<v>{H}{{12}})[^{W}.:\\-]", after(&format!("{W}.:\\-")));
            add(
                &mut infos,
                "mac_bare",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::HexLetter,
                },
            );
        }
        // The IPv4 detector's index is needed by the IPv6 one (F6), so make it first.
        let ipv4_det = if on("ipv4") {
            let p = format!("[^0-9.](?P<v>{oct}\\.{oct}\\.{oct}\\.{oct})(?:[^0-9.]|\\.[^0-9])");
            let guard = format!("\\A\\.(?:{label}\\.)*{tlds}(?:[^{W}\\-]|\\z)");
            Some(add(
                &mut infos,
                "ipv4",
                Shape::Ipv4 {
                    re: Pat::new(&p),
                    guard: Pat::new(&guard),
                },
            ))
        } else {
            None
        };
        if on("ipv6") {
            let comp = format!(
                "{}(?P<v>(?:{H}{{1,4}}(?::{H}{{1,4}})*)?::(?:(?:{H}{{1,4}}:)*(?:{oct}\\.{oct}\\.{oct}\\.{oct}|{H}{{1,4}}))?(?:%[A-Za-z0-9_]+)?)[^{W}:]",
                after(&format!("{W}:"))
            );
            add(
                &mut infos,
                "ipv6",
                Shape::Ipv6Compressed {
                    re: Pat::new(&comp),
                    ipv4: ipv4_det,
                },
            );
            let full =
                format!("{before}(?P<v>(?:{H}{{1,4}}:){{7}}{H}{{1,4}}(?:%[A-Za-z0-9_]+)?)[^{W}]");
            add(
                &mut infos,
                "ipv6",
                Shape::Re {
                    re: Pat::new(&full),
                    check: Check::Ipv6Full,
                },
            );
        }
        if on("credit_card") {
            let p = format!("[^0-9\\-](?P<v>{d}(?:[ \\-]?{d}){{12,18}})[^0-9\\-]");
            add(
                &mut infos,
                "credit_card",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::CreditCard,
                },
            );
        }
        if on("windows_user_path") {
            let users = format!(
                "{}{}{}{}{}",
                ci_literal("u"),
                ci_literal("s"),
                ci_literal("e"),
                ci_literal("r"),
                ci_literal("s")
            );
            let home = ci_literal("home");
            let p = format!(
                "(?:[A-Za-z{CI_EXTRA}]:\\\\{users}\\\\|\\\\{users}\\\\|/{users}/|/{home}/)(?P<v>[^\\\\/{sp}\"'<>]+)"
            );
            add(
                &mut infos,
                "windows_user_path",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::None,
                },
            );
        }
        if on("phone") {
            let p = format!(
                "[^0-9.](?P<v>(?:\\+?{d}{{1,3}}[ .\\-]?)?\\(?{d}{{3}}\\)?[ .\\-]?{d}{{3}}[ .\\-]?{d}{{4}})[^0-9]"
            );
            add(
                &mut infos,
                "phone",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::Phone,
                },
            );
        }
        if on("fqdn") {
            let p = format!("[^{W}](?P<v>(?:{label}\\.)+{tlds})[^{W}]");
            add(
                &mut infos,
                "fqdn",
                Shape::Re {
                    re: Pat::new(&p),
                    check: Check::Fqdn,
                },
            );
        }
        if on("login") {
            let p = format!(
                "{}(?i-u:username|user|login)[\"']?[ \\t]*[=:][ \\t]*",
                after(&format!("{W}.\\-"))
            );
            add(
                &mut infos,
                "login",
                Shape::KeyValue {
                    re: Pat::new(&p),
                    login: true,
                },
            );
        }
        let mut listed_dets = vec![false; infos.len()];
        for l in &literals {
            listed_dets[l.det as usize] = true;
        }
        let literal_ac = if literals.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .kind(Some(AhoCorasickKind::ContiguousNFA))
                    // folded, so a text folded the same way matches in any letter case
                    .build(
                        literals
                            .iter()
                            .map(|l| text::match_fold(&l.text).into_owned()),
                    )
                    .expect("literal automaton"),
            )
        };
        let mut trig_pats: Vec<&str> = Vec::new();
        let mut trigger_owner = Vec::new();
        for (k, b) in builtins.iter().enumerate() {
            for t in b.triggers.into_iter().flatten() {
                trig_pats.push(t);
                trigger_owner.push(k);
            }
        }
        let trigger_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&trig_pats)
            .expect("trigger automaton");
        Detectors {
            infos,
            builtins,
            trigger_ac,
            trigger_owner,
            customs,
            listed_dets,
            lone_quote: literals.iter().any(|l| spelling::has_lone_quote(&l.text)),
            literals,
            literal_ac,
            keep_wellknown: opts.keep_wellknown,
            keep_syslog_pairs: opts.keep_syslog_pairs,
            allowlist: opts.allowlist.clone(),
        }
    }

    /// How a stream must treat the custom rules (spec 8.4, R13), given the largest
    /// window: the text to keep back for bounded rules, whether a rule with no bound
    /// that cannot match a line break needs cuts at line ends, and whether one with no
    /// usable bound can span lines, so the file must be seen whole.
    pub fn custom_needs(&self, max_window: usize) -> CustomNeeds {
        let mut n = CustomNeeds::default();
        for c in &self.customs {
            match c.max_len {
                Some(m) if m <= max_window / 4 => n.carry = n.carry.max(m),
                _ if !c.spans_lines => n.line_cuts = true,
                _ => n.whole = true,
            }
        }
        n
    }

    /// The END marker of a private-key block, when that detector is on.
    pub fn key_end(&self) -> Option<&Regex> {
        self.builtins.iter().find_map(|b| match &b.shape {
            Shape::PrivateKey { end, .. } => Some(end.get(true)),
            _ => None,
        })
    }

    /// The home-path detector's candidates in a name part whose parent folder is
    /// `parent`: the part is scanned as that detector scans the text `/<parent>/<part>`,
    /// and only values inside the part are kept, with positions in `part` (spec 8.5, R18).
    pub fn home_cands(&self, parent: &str, part: &str) -> Vec<Cand> {
        let Some(b) = self
            .builtins
            .iter()
            .find(|b| self.infos[b.det as usize].category == "windows_user_path")
        else {
            return Vec::new();
        };
        let Shape::Re { re, .. } = &b.shape else {
            return Vec::new();
        };
        let text = format!("/{parent}/{part}");
        let off = parent.len() + 2;
        let mut out = Vec::new();
        let mut pos = 0;
        while let Some(c) = re.get(text.is_ascii()).captures_at(&text, pos) {
            let v = c.name("v").expect("value group");
            // the value follows its `/home/` or `\\Users\\` prefix, so this moves on
            pos = next_from(&text, v.end());
            if v.start() >= off && self.keep(b.det, v.as_str()) {
                out.push(Cand {
                    start: v.start() - off,
                    end: v.end() - off,
                    det: b.det,
                    mapped_tail: false,
                    read: false,
                    late: false,
                });
            }
        }
        out
    }

    /// The `basic_auth` candidate in `value`, the string that stands under the JSON key `key`
    /// in a file read field by field, with its positions in `value` (R38).
    pub fn header_cands(&self, key: &str, value: &str) -> Vec<Cand> {
        const NAME: &[u8] = b"authorization";
        let name = key.trim_end_matches([' ', '\t']).as_bytes();
        let start = name.len().checked_sub(NAME.len());
        if !start.is_some_and(|k| name[k..].eq_ignore_ascii_case(NAME)) {
            return Vec::new();
        }
        let shape = self.builtins.iter().find_map(|b| match &b.shape {
            Shape::Basic { re } => Some((b.det, re)),
            _ => None,
        });
        let Some((det, re)) = shape else {
            return Vec::new();
        };
        let off = key.len() + 1;
        let text = format!("{key}:{value}");
        re.get(text.is_ascii())
            .captures(&text)
            .and_then(|c| c.name("v"))
            .filter(|v| v.start() >= off && !crate::engine::is_separator(v.as_str()))
            .filter(|v| self.keep(det, v.as_str()))
            .map(|v| Cand {
                start: v.start() - off,
                end: v.end() - off,
                det,
                mapped_tail: false,
                read: false,
                late: true,
            })
            .into_iter()
            .collect()
    }

    /// Bytes the longest literal can take in the text: a folded character stands for
    /// a source character of up to three times its length (`k` for U+212A).
    pub fn longest_literal(&self) -> usize {
        self.literals
            .iter()
            .map(|l| 3 * text::match_fold(&l.text).len())
            .max()
            .unwrap_or(0)
    }

    /// Is the built-in detector of `category` on?
    pub fn is_on(&self, category: &str) -> bool {
        self.infos
            .iter()
            .any(|i| i.builtin && i.category == category)
    }

    pub fn on_allowlist(&self, value: &str) -> bool {
        !self.allowlist.is_empty() && self.allowlist.contains(text::casefold(value).as_ref())
    }

    pub(crate) fn keep(&self, det: u16, value: &str) -> bool {
        if self.on_allowlist(value) {
            return false;
        }
        let info = &self.infos[det as usize];
        let cat = info.category.as_str();
        // only the built-in address detectors keep well-known values (spec 4.3)
        !(self.keep_wellknown
            && info.builtin
            && matches!(cat, "ipv4" | "ipv6" | "mac")
            && canon::is_wellknown(cat, value))
    }

    /// Is what stands in `value` before an escape on the allowlist? Where the text turns out to
    /// be JSON the value may end there (`Engine::cut_at_escapes`) and is then left alone, so
    /// what follows has to be found by itself.
    fn cut_to_allowed(&self, det: u16, value: &str) -> bool {
        let head = value.split_once('\\').map_or("", |(head, _)| head);
        !head.is_empty() && !self.keep(det, head)
    }

    /// Find candidates whose value lies in `[from, end)` of `text`. `text` holds at
    /// least one character before `from` (a sentinel at the start of a file) and, when
    /// `end` is the end of the file, a sentinel newline after it. `custom_start` is
    /// where custom rules see the start of the text. Every raw match, kept or not,
    /// is added to `extents` so a streaming window is only cut outside them. Stops,
    /// and returns false, once `out` or `extents` would hold more than `cap` entries
    /// (the stream then looks at less text, spec 8.4). `json` is as it stands at `from`.
    #[allow(clippy::too_many_arguments)]
    pub fn find(
        &self,
        text: &str,
        from: usize,
        end: usize,
        custom_start: usize,
        out: &mut Vec<Cand>,
        extents: &mut Extents,
        json: &Json,
        cap: usize,
    ) -> bool {
        if !self.builtins_in(text, from, end, out, extents, cap)
            || !self.customs_in(text, custom_start, from, end, out, extents, cap)
            || !self.spelled_values(text, from, end, out, extents, json, cap)
            || !self.quoted_values(text, from, end, out, extents, json, cap)
        {
            return false;
        }
        let on = extents.on;
        let mut add = |(s, e): (usize, usize), det: Option<u16>| {
            if out.len() >= cap || (on && extents.v.len() >= cap) {
                return false;
            }
            if on {
                extents.v.push((s, e));
            }
            out.extend(det.map(|det| Cand {
                start: s,
                end: e,
                det,
                mapped_tail: false,
                read: false,
                late: false,
            }));
            true
        };
        if !self.listed(text, from, end, None, &mut add) {
            return false;
        }
        // the listed words and identifiers in every other spelling (R36)
        let look = Look {
            reach: self.longest_literal(),
            depth: DEPTH,
            empty: self.lone_quote,
        };
        look.reach == 0
            || spelling::readings_in(text, (from, end), look, &mut extents.tail, &mut |r| {
                let mut placed = |(s, e), det| add(r.place(text, s, e), det);
                self.listed(&r.text, r.start, r.end, Some(r), &mut placed)
            })
    }

    /// The built-in detectors' candidates in `[from, end)`; see `find`.
    fn builtins_in(
        &self,
        text: &str,
        from: usize,
        end: usize,
        out: &mut Vec<Cand>,
        extents: &mut Extents,
        cap: usize,
    ) -> bool {
        let back = text::floor_boundary(text, from.saturating_sub(1));
        let mut woken = vec![false; self.builtins.len()];
        let mut left = self
            .builtins
            .iter()
            .filter(|b| b.triggers.is_some())
            .count();
        for m in self
            .trigger_ac
            .find_overlapping_iter(aho_corasick::Input::new(&text[..end]).range(back..end))
        {
            let k = self.trigger_owner[m.pattern().as_usize()];
            if !woken[k] {
                woken[k] = true;
                left -= 1;
                if left == 0 {
                    break;
                }
            }
        }
        // the ASCII forms of the patterns serve any window without a non-ASCII character
        let kind = Kind::of(&text[back..]);
        for (k, b) in self.builtins.iter().enumerate() {
            if (b.triggers.is_none() || woken[k])
                && !self.find_both(b, kind, text, (from, back, end), out, extents, cap)
            {
                return false;
            }
        }
        true
    }

    /// The candidates of one built-in detector. Where the forms of R38 show something, the
    /// text is read again without them: a value they show may hide the beginning of another
    /// (`\nlogin=a/user="b c"`), and what was found before R38 is still found.
    #[allow(clippy::too_many_arguments)]
    fn find_both(
        &self,
        b: &Builtin,
        kind: Kind,
        text: &str,
        range: (usize, usize, usize),
        out: &mut Vec<Cand>,
        extents: &mut Extents,
        cap: usize,
    ) -> bool {
        let first = out.len();
        let mut late = false;
        if !self.find_builtin(b, kind, text, range, out, extents, cap, Some(&mut late)) {
            return false;
        }
        if !late {
            return true;
        }
        let mut now = out.split_off(first);
        if !self.find_builtin(b, kind, text, range, out, extents, cap, None) {
            return false;
        }
        let place = |c: &Cand| (c.start, c.end, c.det);
        let earlier: HashSet<_> = out[first..].iter().map(place).collect();
        now.retain(|c| !earlier.contains(&place(c)));
        for c in &mut now {
            c.late = true;
            if text[c.end..].starts_with('"') {
                // the backslashes are the quote's, which may close the string around the value
                let value = text[c.start..c.end].trim_end_matches('\\');
                c.end = c.start + value.len();
            }
        }
        out.extend(now.into_iter().filter(|c| c.start < c.end));
        out.len() < cap
    }

    /// The custom rules' candidates in `[from, end)`; see `find`.
    #[allow(clippy::too_many_arguments)]
    fn customs_in(
        &self,
        text: &str,
        custom_start: usize,
        from: usize,
        end: usize,
        out: &mut Vec<Cand>,
        extents: &mut Extents,
        cap: usize,
    ) -> bool {
        let hay = &text[custom_start..end];
        for c in &self.customs {
            let mut pos = from - custom_start;
            while pos <= hay.len() {
                if over(out, extents, cap) {
                    return false;
                }
                let Some(caps) = c.re.captures_at(hay, pos) else {
                    break;
                };
                let m = caps.get(0).expect("group 0");
                extents.push((m.start() + custom_start, m.end() + custom_start));
                let span = match c.pii {
                    Some(g) => caps.get(g).map(|g| (g.start(), g.end())),
                    None => Some((m.start(), m.end())),
                };
                if let Some((s, e)) = span
                    && s < e
                    && self.keep(c.det, &hay[s..e])
                {
                    out.push(Cand {
                        start: s + custom_start,
                        end: e + custom_start,
                        det: c.det,
                        mapped_tail: false,
                        read: false,
                        late: false,
                    });
                }
                pos = if m.end() > m.start() {
                    m.end()
                } else {
                    match hay[m.end()..].chars().next() {
                        Some(ch) => m.end() + ch.len_utf8(),
                        None => break,
                    }
                };
            }
        }
        true
    }

    /// A detector reads the text as written, so of a value that holds `\u0062` or `\/` it
    /// sees a part, or takes the escape for text. Such lines are searched again as they read
    /// (R36). What is found there by a match that holds such an escape, or has one right
    /// before it, is a candidate, and what else was found within it is not, unless that
    /// reading shows it too.
    #[allow(clippy::too_many_arguments)]
    fn spelled_values(
        &self,
        text: &str,
        from: usize,
        end: usize,
        out: &mut Vec<Cand>,
        extents: &mut Extents,
        json: &Json,
        cap: usize,
    ) -> bool {
        extents.reads.clear();
        let mut found: Vec<Found> = Vec::new();
        let (mut by, mut cands) = (0, Vec::new());
        let mut ext = Extents {
            on: true,
            values_only: extents.values_only,
            ..Extents::default()
        };
        let whole = spelling::line_readings(text, (from, end), &mut |r| {
            cands.clear();
            ext.v.clear();
            by += 1;
            let (t, s, e) = (&r.text, r.start, r.end);
            let ok = self.builtins_in(t, s, e, &mut cands, &mut ext, cap)
                && self.customs_in(t, 0, s, e, &mut cands, &mut ext, cap);
            // the matches with an escape: where each starts, and of all up to it the end
            // that comes last
            ext.v.retain(|x| r.wide_in(x.0, x.1));
            ext.v.sort_unstable();
            let mut last = 0;
            for x in &mut ext.v {
                extents.push((r.raw(x.0), r.raw(x.1)));
                last = last.max(x.1);
                x.1 = last;
            }
            let wide = |c: &Cand| {
                let k = ext.v.partition_point(|x| x.0 <= c.start);
                k > 0 && ext.v[k - 1].1 >= c.end
            };
            // the last value that goes on past an escape, by detector and end: others that
            // begin inside it are hidden with it
            let mut held = (u16::MAX, 0);
            found.extend(cands.iter().filter_map(|c| {
                if held.0 == c.det && c.start < held.1 {
                    return None;
                }
                let shown_end = c.end;
                let info = &self.infos[c.det as usize];
                let quoted = in_quotes(&r.text, c);
                let ends = match info.category.as_str() {
                    "url" if info.builtin => Some(&Ends::URL),
                    "login" | "credential" if info.builtin && !quoted => Some(&Ends::KEY_VALUE),
                    _ => None,
                };
                let c = Cand {
                    end: ends.map_or(c.end, |e| e.past_escapes(r, c.start, c.end)),
                    ..*c
                };
                let longer = c.end > shown_end;
                if longer {
                    held = (c.det, c.end);
                    extents.push((r.raw(c.start), r.raw(c.end)));
                }
                let value = &r.text[c.start..c.end];
                // a deeper reading shows where a URL ends, which holds no backslash, and
                // where a value without quotes does; and `u0009ann` right after a backslash
                // begins inside an escape
                let inside = r.text[..c.start].ends_with('\\')
                    && spelling::next_wide(&r.text[c.start - 1..c.end]) == Some(0);
                let unread =
                    ends.is_some() && r.steps < DEPTH && spelling::next_wide(value).is_some();
                let more = unread
                    || info.category == "url" && spelling::has_unit(&r.text[c.start..shown_end]);
                if c.start == c.end
                    || info.category == "private_key"
                    || more
                    || inside && r.steps < DEPTH
                {
                    return None;
                }
                let (start, end) = r.place(text, c.start, c.end);
                Some(Found {
                    cand: Cand {
                        start,
                        end,
                        read: true,
                        ..c
                    },
                    letters: r.escape_before(c.start).saturating_sub(1),
                    by,
                    steps: r.steps,
                    json: r.json,
                    quoted,
                    longer: longer && info.category != "url",
                    value: (longer || wide(&c)).then(|| value.to_string()),
                })
            }));
            ok && found.len() < cap && !over(out, extents, cap)
        });
        if !whole {
            return false;
        }
        self.settle(text, from, json, found, out, &mut extents.reads);
        true
    }

    /// A login or credential whose key or value stands in escaped or doubled quotes is found
    /// in the reading that first shows those quotes, by the patterns that find it in a text
    /// written plainly (R37). A pattern that reads the text as written sees nothing there, or
    /// a part, which then does not count. Only lines that hold such a key are read again.
    #[allow(clippy::too_many_arguments)]
    fn quoted_values(
        &self,
        text: &str,
        from: usize,
        end: usize,
        out: &mut Vec<Cand>,
        extents: &mut Extents,
        json: &Json,
        cap: usize,
    ) -> bool {
        let shapes: Vec<(u16, &Pat)> = self
            .builtins
            .iter()
            .filter_map(|b| match &b.shape {
                Shape::KeyValue { re, .. } => Some((b.det, re)),
                _ => None,
            })
            .collect();
        if shapes.is_empty() {
            return true;
        }
        let mut found: Vec<Quoted> = Vec::new();
        let next = |at: usize| next_quoted_key(text, at, end);
        let whole = spelling::readings_of_lines(text, (from, end), &next, &mut |r| {
            let ascii = r.text.is_ascii();
            // as in `find_both`: with the forms of R38, and where they show a key without them
            let passes = shapes
                .iter()
                .flat_map(|&(det, pat)| [(det, pat, true), (det, pat, false)]);
            let mut again = false;
            for (det, pat, all) in passes {
                if !all && !std::mem::take(&mut again) {
                    continue;
                }
                let re = pat.form(all, ascii);
                let mut quote = None;
                // a login's pattern starts with the character before the key word
                let back = text::floor_boundary(&r.text, r.start.saturating_sub(1));
                let mut parts = Parts::new(back, r.end, !extents.values_only);
                while let Some((key, lim)) = parts.next_key(re, &r.text) {
                    let p = key.end;
                    let late =
                        all && (after_escape(&r.text[key.start..]) || quote == Some(key.start));
                    again |= late;
                    let Some(values) = quoted::after_key(r, text, key.clone(), lim) else {
                        parts.go_on(p);
                        continue;
                    };
                    quote = closing_quote(&r.text, values.end).filter(|q| all && *q >= p);
                    parts.go_on(quote.unwrap_or(p.max(values.end)));
                    let mut read_to = p;
                    for v in &values.all {
                        parts.passed_over(&r.text, read_to, v.start);
                        read_to = v.end;
                        let shown = &r.text[v.start..v.end];
                        if self.may_stay(det, shown, text, r.raw(v.end)) {
                            parts.reread(&r.text, v.start, v.end, v.quoted);
                        }
                    }
                    parts.passed_over(&r.text, read_to, values.end);
                    let start = r.raw(key.start);
                    extents.push((start, r.raw(values.end)));
                    if values.open && lim == r.end && r.raw(r.end) == end {
                        // as for a value written plainly (spec 8.4, R12)
                        extents.push((start, end));
                    }
                    // as written, the patterns find all but a string with an escaped quote in
                    // it, and what follows an escape in an array
                    let array = r.text[p..r.end].starts_with('[');
                    let mut escape = false;
                    let missed = |v: &quoted::Value| {
                        let shown = &r.text[v.start..v.end];
                        escape |= array && shown.contains('\\') || shown.contains("\\\"");
                        r.steps > 0 || escape && r.text[..v.start].ends_with('"')
                    };
                    found.extend(values.all.into_iter().filter(missed).map(|v| Quoted {
                        cand: Cand {
                            start: r.raw(v.start),
                            end: r.raw(v.end),
                            det,
                            mapped_tail: false,
                            read: true,
                            late,
                        },
                        quoted: v.quoted,
                        json_string: values.json,
                        steps: r.steps,
                        json: r.json,
                        order: r.order,
                        shown: r.text[v.start..v.end].to_string(),
                    }));
                    if out.len() + found.len() >= cap || over(out, extents, cap) {
                        return false;
                    }
                }
            }
            true
        });
        if !whole {
            return false;
        }
        // of one place, the reading decoded least: the others take a quote inside the value
        // for its end; one that only a form of R38 shows comes last
        found.sort_by_key(|f| {
            let Cand {
                start, det, late, ..
            } = f.cand;
            (start, det, late, f.steps, f.order, Reverse(f.cand.end))
        });
        found.dedup_by_key(|f| (f.cand.start, f.cand.det));
        if found.is_empty() {
            return true;
        }
        // how deep in JSON a value stands only matters to one that it writes with an escape
        let escaped = |f: &&Quoted| f.shown.contains(|c| c == '\\' || c < ' ');
        let starts: Vec<usize> = found.iter().filter(escaped).map(|f| f.cand.start).collect();
        let mut depths = if starts.is_empty() {
            Vec::new()
        } else {
            spelling::depths(text, from, json, &starts)
        }
        .into_iter();
        // only a value that is taken itself takes the place of what stands inside it; of one
        // on the allowlist, a pattern may have read the first part as the whole
        let mut taken: HashMap<u16, Held> = HashMap::new();
        let mut allowed: HashMap<(usize, u16), usize> = HashMap::new();
        let mut kept: Vec<(Cand, bool, String)> = Vec::new();
        for f in found {
            let (cand, quoted) = (f.cand, f.quoted);
            let depth = Some(&f).filter(escaped).and_then(|_| depths.next());
            let value = f.value(text, depth.unwrap_or(0));
            if left_alone(&value, text, cand.end) {
                continue;
            }
            if self.keep(cand.det, &value) {
                if quoted {
                    let held = taken.entry(cand.det).or_default();
                    held.push((cand.start, cand.end, 0));
                }
                kept.push((cand, quoted, value));
            } else if quoted {
                allowed.insert((cand.start, cand.det), cand.end);
            }
        }
        let part = |c: &Cand| {
            let first = allowed.get(&(c.start, c.det));
            first.is_some_and(|&end| c.end <= end)
                || taken.get(&c.det).is_some_and(|h| h.over(c).is_some())
        };
        out.retain(|c| !part(c));
        extents.reads.retain(|r| !part(&r.0));
        // a value without quotes may go on past an escape, which `settle` has looked at
        let seen: HashSet<(usize, u16)> = out.iter().map(|c| (c.start, c.det)).collect();
        for (cand, quoted, value) in kept {
            if quoted || !seen.contains(&(cand.start, cand.det)) {
                out.push(cand);
                extents.reads.push((cand, value));
            }
        }
        true
    }

    /// May the value that a reading shows as `shown`, which ends at `end` of `text`, be left
    /// alone (F2.4, the allowlist)? How often it is to be decoded is known only later.
    fn may_stay(&self, det: u16, shown: &str, text: &str, end: usize) -> bool {
        let alone = |v: &str| left_alone(v, text, end) || !self.keep(det, v);
        let mut v = shown.to_string();
        for _ in 0..=DEPTH {
            if alone(&v) || v.contains("\"\"") && alone(&v.replace("\"\"", "\"")) {
                return true;
            }
            if !v.contains('\\') {
                break;
            }
            v = spelling::decode_json(&v);
        }
        false
    }

    /// Of what the readings of a text show, put the values that count in `out`, and what
    /// each reads as in `reads`. Where two readings, or one and the text as written, show
    /// different things in one place, one is kept and it hides the others' within it.
    fn settle(
        &self,
        text: &str,
        from: usize,
        json: &Json,
        mut found: Vec<Found>,
        out: &mut Vec<Cand>,
        reads: &mut Vec<(Cand, String)>,
    ) {
        let shown: HashSet<(u32, usize, usize, u16)> = found
            .iter()
            .map(|f| (f.by, f.cand.start, f.cand.end, f.cand.det))
            .collect();
        let has = |by: u32, c: &Cand| shown.contains(&(by, c.start, c.end, c.det));
        found.retain(|f| f.value.is_some());
        if found.is_empty() {
            return;
        }
        // where JSON shows how the text reads, that reading counts and no other beside it,
        // and it says whether a letter before the value is its own
        found.sort_by_key(|f| f.cand.start);
        let starts: Vec<usize> = found.iter().map(|f| f.cand.start).collect();
        let depths = spelling::depths(text, from, json, &starts);
        let (own, other): (Vec<_>, Vec<_>) = found
            .into_iter()
            .zip(depths)
            .partition(|(f, depth)| f.json && f.steps == *depth);
        let mut last = 0;
        let ends: Vec<(usize, usize)> = own
            .iter()
            .map(|(f, _)| {
                last = last.max(f.cand.end);
                (f.cand.start, last)
            })
            .collect();
        let beside_own = |c: &Cand| {
            let k = ends.partition_point(|x| x.0 < c.end);
            k > 0 && ends[k - 1].1 > c.start
        };
        // nothing says that such an escape is one, and a quote put back plain would break the
        // text around it: the value is what is written, less the escapes of the JSON strings
        // around it, or as many of them as `reverse` writes again
        let written = |(mut f, depth): (Found, usize)| {
            if f.longer {
                let shown = &text[f.cand.start..f.cand.end];
                let read = |times: usize| {
                    (0..times).fold(shown.to_string(), |v, _| spelling::decode_json(&v))
                };
                let goes_back = |v: &String| jsontext::escaped(v, depth) == shown;
                f.value = (0..=depth).rev().map(read).find(goes_back);
                f.value.get_or_insert_with(|| read(depth));
            }
            f
        };
        let mut found: Vec<Found> = other.into_iter().map(written).collect();
        // a value in quotes goes on past a line break written in it, where the detector stops
        found.retain(|f| f.quoted || !beside_own(&f.cand));
        // a reading that sees less of the value may begin with a letter of the escape before
        let with_letters = |f: &Found| (f.cand.start - f.letters, f.cand.end, f.by);
        let all = Held::new(found.iter().map(with_letters).collect());
        found.retain(|f| {
            let c = &f.cand;
            !all.over(c)
                .is_some_and(|(end, by)| end > c.end && !has(by, c))
        });
        // only JSON tells that a letter is not the value's own: elsewhere it is hidden with it
        let own = own
            .into_iter()
            .map(|(f, _)| (f.cand.start - f.letters, false, f));
        let other = found.into_iter().map(|f| (f.cand.start, true, f));
        let mut found: Vec<(usize, bool, Found)> = own.chain(other).collect();
        // the widest first; of one place, the reading JSON shows, then one that gives no
        // control character, then the one decoded most often
        let control = |f: &Found| f.value.as_ref().is_some_and(|v| v.contains(|c| c < ' '));
        found.sort_by_key(|(cover, other, f)| {
            let (end, steps) = (Reverse(f.cand.end), Reverse(f.steps));
            (*cover, end, *other, control(f), steps)
        });
        let mut taken = Held::default();
        let mut kept = Vec::new();
        for (cover, _, f) in found {
            if !taken.over(&f.cand).is_some_and(|(_, by)| !has(by, &f.cand)) {
                taken.push((cover, f.cand.end, f.by));
                kept.push(f);
            }
        }
        let taken = Held::new(kept.iter().map(with_letters).collect());
        out.retain(|c| !taken.over(c).is_some_and(|(_, by)| !has(by, c)));
        out.extend(kept.iter().map(|f| f.cand));
        reads.extend(kept.into_iter().filter_map(|f| Some((f.cand, f.value?))));
    }

    /// The operator's literals in `text[from..end]`, given to `add` as places in it, with
    /// the detector when the place counts; `reading` is the reading `text` is, if it is one,
    /// and then only what an escape has a part in is given. False once `add` says to stop.
    fn listed(
        &self,
        text: &str,
        from: usize,
        end: usize,
        reading: Option<&spelling::Reading>,
        add: &mut dyn FnMut((usize, usize), Option<u16>) -> bool,
    ) -> bool {
        let Some(ac) = &self.literal_ac else {
            return true;
        };
        let mut last_end = vec![0usize; self.literals.len()];
        let view = text::FoldView::new(text, from, end);
        for m in ac.find_overlapping_iter(view.text.as_ref()) {
            let lit = &self.literals[m.pattern().as_usize()];
            let (Some(s), Some(e)) = (view.source(m.start()), view.source(m.end())) else {
                continue;
            };
            if reading.is_some_and(|r| !r.touched(s, e)) {
                continue;
            }
            let joins = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
            let whole = || {
                spelling::begins_at(text, s, joins) && !text::char_at(text, e).is_some_and(joins)
            };
            let slot = &mut last_end[m.pattern().as_usize()];
            let counts = (!lit.bounded || whole()) && s >= *slot;
            if counts {
                *slot = e;
            }
            let det = (counts && self.keep(lit.det, &text[s..e])).then_some(lit.det);
            if !add((s, e), det) {
                return false;
            }
        }
        true
    }

    /// Is this the built-in login or credential detector?
    pub fn is_key_value(&self, det: u16) -> bool {
        let info = &self.infos[det as usize];
        info.builtin && matches!(info.category.as_str(), "login" | "credential")
    }

    /// Is this the built-in detector of what follows `Bearer`?
    pub fn is_bearer(&self, det: u16) -> bool {
        let info = &self.infos[det as usize];
        info.builtin && info.category == "bearer_token"
    }

    /// Does this detector stand for words or identifiers the operator listed?
    pub fn is_listed(&self, det: u16) -> bool {
        self.listed_dets.get(det as usize).is_some_and(|&l| l)
    }

    /// The word or identifier of detector `det` that `shown`, a whole claim of its, spells
    /// with escapes or doubled quotes.
    pub fn listed_reading(&self, det: u16, shown: &str) -> Option<String> {
        if !self.is_listed(det) {
            return None;
        }
        let is = |t: &str| {
            let same = |l: &&Literal| l.det == det && text::fold_eq(&l.text, t);
            self.literals.iter().find(same).is_some()
        };
        if is(shown) {
            return None;
        }
        let mut found = None;
        let look = Look {
            reach: shown.len(),
            depth: DEPTH,
            empty: self.lone_quote,
        };
        spelling::readings_in(
            shown,
            (0, shown.len()),
            look,
            &mut usize::MAX.clone(),
            &mut |r| {
                let t = &r.text[r.start..r.end];
                if is(t) {
                    found = Some(t.to_string());
                }
                found.is_none()
            },
        );
        found
    }

    /// What the detector `b` finds with the forms of R38, and in `late` whether they had a
    /// part in it; without them when `late` is not given.
    #[allow(clippy::too_many_arguments)]
    fn find_builtin(
        &self,
        b: &Builtin,
        kind: Kind,
        text: &str,
        (from, back, end): (usize, usize, usize),
        out: &mut Vec<Cand>,
        extents: &mut Extents,
        cap: usize,
        mut late: Option<&mut bool>,
    ) -> bool {
        let det = b.det;
        let Kind { ascii, escapes } = kind;
        let all = late.is_some();
        let mut met = |form: bool| {
            if let Some(l) = &mut late {
                **l |= form;
            }
        };
        let push = |out: &mut Vec<Cand>, s: usize, e: usize, mapped_tail: bool, d: u16| {
            if s >= from && e <= end && s < e {
                out.push(Cand {
                    start: s,
                    end: e,
                    det: d,
                    mapped_tail,
                    read: false,
                    late: false,
                });
            }
        };
        match &b.shape {
            Shape::Re { re, check } => {
                let re = re.form(all && escapes, ascii);
                let mut pos = back;
                while let Some(c) = re.captures_at(text, pos) {
                    if over(out, extents, cap) {
                        return false;
                    }
                    let m = c.get(0).expect("group 0");
                    let v = c.name("v").expect("value group");
                    extents.push((m.start(), m.end()));
                    met(after_escape(m.as_str()));
                    pos = next_from(text, v.end());
                    if v.start() < from {
                        continue;
                    }
                    let val = v.as_str();
                    if self.check(*check, val) {
                        if self.keep(det, val) {
                            push(out, v.start(), v.end(), false, det);
                        }
                        if self.infos[det as usize].category == "url"
                            && (!self.keep(det, val) || self.cut_to_allowed(det, val))
                        {
                            // one that is left alone may hold another (`?next=http://...`)
                            pos = v.start();
                        }
                    } else if matches!(check, Check::CreditCard) {
                        // a non-ASCII digit beside a card number must not hide it (spec 4.2)
                        let lead = val.len()
                            - val
                                .trim_start_matches(|c: char| !c.is_ascii() && text::is_digit(c))
                                .len();
                        let core = val[lead..]
                            .trim_end_matches(|c: char| !c.is_ascii() && text::is_digit(c));
                        if core.len() < val.len()
                            && self.check(*check, core)
                            && self.keep(det, core)
                        {
                            push(
                                out,
                                v.start() + lead,
                                v.start() + lead + core.len(),
                                false,
                                det,
                            );
                        }
                    }
                }
            }
            Shape::FirewallMac { re } => {
                let re = re.form(all && escapes, ascii);
                let mut pos = back;
                while let Some(c) = re.captures_at(text, pos) {
                    if over(out, extents, cap) {
                        return false;
                    }
                    let m = c.get(0).expect("group 0");
                    extents.push((m.start(), m.end()));
                    pos = next_from(text, m.end());
                    met(after_escape(m.as_str()));
                    for g in ["a", "b"] {
                        let v = c.name(g).expect("group");
                        if v.start() >= from && self.keep(det, v.as_str()) {
                            push(out, v.start(), v.end(), false, det);
                        }
                    }
                }
            }
            Shape::PrivateKey { begin, end: endre } => {
                // a block runs from its BEGIN line to the first END line, however far
                // (spec 4.3, 8.4); each stretch of text is searched once
                let mut pos = from;
                while let Some(bm) = begin.get(ascii).find_at(&text[..end], pos) {
                    if over(out, extents, cap) {
                        return false;
                    }
                    match endre.get(ascii).find_at(&text[..end], bm.end()) {
                        Some(em) => {
                            extents.push((bm.start(), em.end()));
                            push(out, bm.start(), em.end(), false, det);
                            pos = em.end();
                        }
                        None => {
                            if end == text.len() && extents.on {
                                // the block is open only if an END line follows in text
                                // not read yet; the stream finds out (R4)
                                extents.open_key = Some((bm.start(), bm.end()));
                            }
                            // no later BEGIN can close either
                            break;
                        }
                    }
                }
            }
            Shape::Ipv4 { re, guard } => {
                let re = re.form(all && escapes, ascii);
                let mut pos = back;
                while let Some(c) = re.captures_at(text, pos) {
                    if over(out, extents, cap) {
                        return false;
                    }
                    let m = c.get(0).expect("group 0");
                    let v = c.name("v").expect("value");
                    extents.push((m.start(), m.end()));
                    pos = next_from(text, v.end());
                    if v.start() < from {
                        continue;
                    }
                    if guard.get(ascii).is_match(&text[v.end()..]) {
                        continue;
                    }
                    if is_version_number(text, v.start()) {
                        continue;
                    }
                    if self.keep(det, v.as_str()) {
                        push(out, v.start(), v.end(), false, det);
                    }
                }
            }
            Shape::Ipv6Compressed { re, ipv4 } => {
                let re = re.form(all && escapes, ascii);
                let mut pos = back;
                while let Some(c) = re.captures_at(text, pos) {
                    if over(out, extents, cap) {
                        return false;
                    }
                    let m = c.get(0).expect("group 0");
                    let v = c.name("v").expect("value");
                    extents.push((m.start(), m.end()));
                    met(after_escape(m.as_str()));
                    pos = next_from(text, v.end());
                    if v.start() < from {
                        continue;
                    }
                    let val = v.as_str();
                    // F6: an IPv4-mapped form with a dotted tail is an IPv4 value
                    if let (Some(v4det), Some(dot)) = (ipv4, val.rfind(':'))
                        && val[dot + 1..].contains('.')
                        && !val.contains('%')
                        && canon::parse_ipv6(val).is_some_and(|(g, _)| canon::is_ipv4_mapped(&g))
                    {
                        let ts = v.start() + dot + 1;
                        if self.keep(*v4det, &text[ts..v.end()]) {
                            push(out, ts, v.end(), true, *v4det);
                        }
                        continue;
                    }
                    if self.keep(det, val) {
                        push(out, v.start(), v.end(), false, det);
                    }
                }
            }
            Shape::KeyValue { re, login } => {
                let re = re.form(all && escapes, ascii);
                let mut new = Vec::new();
                let mut quote = None;
                let mut ahead = Ahead::default();
                let mut parts =
                    Parts::new(if *login { back } else { from }, end, !extents.values_only);
                while let Some((key, lim)) = parts.next_key(re, text) {
                    if out.len() + new.len() >= cap || over(out, extents, cap) {
                        return false;
                    }
                    let p = key.end;
                    met(after_escape(&text[key.start..]) || quote == Some(key.start));
                    if let Some(next) = key_after_blanks(re, text, p, lim) {
                        // the key has no value, and the search goes on with the next one; a
                        // line of such keys is not read to its end for each
                        extents.push((key.start, next));
                        quote = None;
                        parts.go_on(p);
                        continue;
                    }
                    let (vs, ve, stop, open) = key_value_span(text, p, lim, &mut ahead);
                    extents.push((key.start, stop));
                    if open && lim == text.len() {
                        // a quoted value whose closing quote has not been read on its
                        // line: keep it out of any committed part of a window, which
                        // grows until the line ends (spec 8.4, R12)
                        extents.push((key.start, text.len()));
                    }
                    quote = closing_quote(text, stop).filter(|q| all && *q >= p);
                    parts.go_on(quote.unwrap_or(p.max(stop)));
                    if vs < from {
                        continue;
                    }
                    let val = &text[vs..ve];
                    // an unquoted value with no letter and no digit identifies nothing
                    // (R32b); a quoted one is a value as written (its closing quote is
                    // part of the raw match)
                    let quoted = stop > ve;
                    if left_alone(val, text, ve) || !self.keep(det, val) {
                        parts.reread(text, vs, ve, quoted);
                    } else if quoted || !crate::engine::is_separator(val) {
                        push(&mut new, vs, ve, false, det);
                        if !quoted && self.cut_to_allowed(det, val) {
                            parts.reread(text, vs, ve, false);
                        } else if !quoted && val.contains('\\') {
                            // a key after an escape may end it, and have its value after it
                            // (`login=ann\nuser: bob`)
                            let last =
                                text::floor_boundary(text, vs.max(ve.saturating_sub(LONGEST_KEY)));
                            parts.reread(text, last, ve, false);
                        }
                    }
                    // a quoted string directly in an array after the key is a value of
                    // that key (R32c), as the field-aware pass reads it
                    if text[p..lim].starts_with('[') {
                        let walk = array_strings(text, p, lim);
                        extents.push((key.start, walk.end));
                        if walk.open && lim == text.len() {
                            extents.push((key.start, text.len()));
                        }
                        parts.go_on(stop.max(p).max(walk.end));
                        let mut read_to = p;
                        for (s, e) in walk.strings {
                            parts.passed_over(text, read_to, s);
                            read_to = e;
                            let val = &text[s..e];
                            if left_alone(val, text, e) || !self.keep(det, val) {
                                parts.reread(text, s, e, true);
                            } else if s >= from {
                                push(&mut new, s, e, false, det);
                            }
                        }
                        parts.passed_over(text, read_to, walk.end);
                    }
                }
                if parts.again {
                    new.sort_by_key(|c| (c.start, c.end));
                    new.dedup();
                }
                out.append(&mut new);
            }
            Shape::Basic { re } => {
                let re = re.form(all, ascii);
                let mut pos = from;
                while let Some(c) = re.captures_at(&text[..end], pos) {
                    if over(out, extents, cap) {
                        return false;
                    }
                    let m = c.get(0).expect("group 0");
                    let v = c.name("v").expect("value");
                    extents.push((m.start(), m.end()));
                    pos = m.end();
                    met(text[m.start()..v.start()].contains(['"', '\'', '\\']));
                    // a run of only `+` and `/` identifies nothing (R32b)
                    if !crate::engine::is_separator(v.as_str()) && self.keep(det, v.as_str()) {
                        push(out, v.start(), v.end(), false, det);
                    }
                }
            }
        }
        true
    }

    fn check(&self, check: Check, val: &str) -> bool {
        match check {
            Check::None => true,
            Check::HexLetter => val.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F')),
            Check::Ipv6Full => {
                let addr = val.split('%').next().unwrap_or(val);
                addr.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'))
                    || addr.split(':').any(|g| g.len() >= 3)
            }
            Check::CreditCard => {
                let digits: Vec<char> = val.chars().filter(|&c| text::is_digit(c)).collect();
                (13..=19).contains(&digits.len()) && (luhn_python(&digits) || luhn_value(&digits))
            }
            Check::Phone => {
                let n = val.chars().filter(|&c| text::is_digit(c)).count();
                (10..=15).contains(&n)
            }
            Check::Fqdn => !(self.keep_syslog_pairs && is_syslog_pair(val)),
        }
    }
}

/// A stretch of text to look for keys in.
struct Part {
    at: usize,
    end: usize,
    /// Their values end here at the latest.
    lim: usize,
}

/// The parts of a text to look for keys in, the next last. First the text as a whole. A value
/// that is left alone (F2.4, the allowlist) is no reason to lose what stands inside it, nor is
/// what an array holds besides its strings, so such a stretch is looked through by itself, and
/// the search goes on after it as if it were not.
struct Parts {
    parts: Vec<Part>,
    /// The end of each key seen in such a stretch, and of its values' part: where to go on.
    seen: HashMap<(usize, usize), usize>,
    key: (usize, usize),
    /// The place in `parts` of the part this key is in.
    part: usize,
    /// Is such a stretch to be looked through at all?
    inside: bool,
    /// One was.
    again: bool,
}

impl Parts {
    fn new(at: usize, end: usize, inside: bool) -> Self {
        let whole = Part { at, end, lim: end };
        Parts {
            parts: vec![whole],
            seen: HashMap::new(),
            key: (0, 0),
            part: 0,
            inside,
            again: false,
        }
    }

    /// The next key, with the place its value starts at as its end, and where the value ends
    /// at the latest. `go_on` has to follow, before anything is added.
    fn next_key(&mut self, re: &Regex, text: &str) -> Option<(std::ops::Range<usize>, usize)> {
        // what `reread` and `passed_over` added comes before the rest of the part
        while let Some(part) = self.parts.last_mut() {
            let found = (part.at <= part.end)
                .then(|| re.find_at(&text[..part.end], part.at))
                .flatten();
            let Some(m) = found else {
                self.parts.pop();
                continue;
            };
            let mut p = m.end();
            if p == part.end {
                let blank = |c: &&u8| matches!(c, b' ' | b'\t');
                p += text.as_bytes()[p..part.lim]
                    .iter()
                    .take_while(blank)
                    .count();
            }
            self.key = (p, part.lim);
            if let Some(&next) = self.seen.get(&self.key) {
                part.at = next;
                continue;
            }
            let lim = part.lim;
            self.part = self.parts.len() - 1;
            return Some((m.start()..p, lim));
        }
        None
    }

    /// Look for the next key from `at` on. A second call for one key replaces the first.
    fn go_on(&mut self, at: usize) {
        self.parts[self.part].at = at;
        if self.again {
            self.seen.insert(self.key, at);
        }
    }

    /// Look through the value at `[start, end)` of `text`, which is left alone.
    fn reread(&mut self, text: &str, start: usize, end: usize, quoted: bool) {
        if start == end {
            return;
        }
        // a login's pattern starts with the character before the key word
        let at = text::floor_boundary(text, start - 1);
        let lim = self.key.1;
        if quoted {
            // the quote may be one written with an escape inside the value, and a key come
            // right after it
            let after = text::floor_boundary(text, lim.min(end + LONGEST_KEY));
            self.add(end, after, lim);
            self.add(at, end, end);
        } else {
            // the separator of a key word at its end may stand off: `2026-12-22/user = x`
            let blank = [' ', '\t'];
            let rest = &text[end..lim];
            let rest = rest.strip_prefix(['"', '\'']).unwrap_or(rest);
            let rest = rest.trim_start_matches(blank).strip_prefix(['=', ':']);
            self.add(at, rest.map_or(end, |r| lim - r.len()), lim);
        }
    }

    fn add(&mut self, at: usize, end: usize, lim: usize) {
        if self.inside {
            self.again = true;
            self.parts.push(Part { at, end, lim });
        }
    }

    /// Look through `[start, end)` of `text`, which holds no value of the key before it.
    fn passed_over(&mut self, text: &str, start: usize, end: usize) {
        if start < end && text[start..end].contains(['=', ':']) {
            self.add(start, end, self.key.1);
        }
    }
}

/// The longest of: a quote or an escape, a key word (`username`), a quote and a separator.
const LONGEST_KEY: usize = 12;

/// Where `text[at..lim]` begins with white space or control characters written as escapes, and
/// a key that `re` finds right after them: the end of that key.
fn key_after_blanks(re: &Regex, text: &str, at: usize, lim: usize) -> Option<usize> {
    let mut next = at;
    let mut last = None;
    loop {
        let rest = text[next..lim].trim_start_matches('\\');
        let letter = lim - rest.len();
        if letter == next || !after_escape(&text[letter - 1..lim]) {
            break;
        }
        last = Some(letter - 1);
        next = letter + 1;
    }
    let k = last?;
    let end = text::floor_boundary(text, lim.min(k + 2 * LONGEST_KEY));
    let key = re.find(&text[k..end]).filter(|m| m.start() <= 2)?;
    Some(k + key.end())
}

/// The next line of `text[at..end]`, by a place in it, worth reading again for
/// [`Detectors::quoted_values`]: it holds an escape or a doubled quote, and a login or
/// credential key word with one beside or in its value, or a letter written as an escape.
fn next_quoted_key(text: &str, mut at: usize, end: usize) -> Option<usize> {
    static RE: OnceLock<Regex> = OnceLock::new();
    // compiled at the first line that needs it: that takes as long as a small file does
    let key = || {
        RE.get_or_init(|| {
            re(concat!(
                r"(?i-u:password|passwd|pwd|secret|token|api[_\-]?key|community|username|user|login)",
                r#"(?:\\+(?:[nrt]|u[0-9a-fA-F]{4})|[\\"' \t])*(?:[=:]|\\+u003[aAdD])"#,
                r#"(?:\\+(?:[nrt]|u[0-9a-fA-F]{4})|[\\"' \t\[])*"#,
                // a letter, `_` or `-`
                r"|\\u00(?:[46][1-9a-fA-F]|[57][0-9aA]|5[fF]|2[dD])",
            ))
        })
    };
    // a key with one before its value, a list, or a value with an escaped quote in it
    let counts = |line: &str, m: &str, end: usize| {
        let inner = |rest: &str| rest.find('"').is_some_and(|q| rest[..q].ends_with('\\'));
        m.contains(['\\', '['])
            || m.contains("\"\"")
            || m.trim_end().ends_with('"') && inner(&line[end..])
    };
    while let Some(i) = spelling::next_escape(text, at, end) {
        let line = text[at..i].rfind('\n').map_or(at, |k| at + k + 1);
        at = text[i..end].find('\n').map_or(end, |k| i + k + 1);
        let line = &text[line..at];
        if key()
            .find_iter(line)
            .any(|m| counts(line, m.as_str(), m.end()))
        {
            return Some(i);
        }
    }
    None
}

/// Has a window's scan met more than `cap` candidates or raw matches?
pub(crate) fn over(out: &[Cand], extents: &Extents, cap: usize) -> bool {
    out.len() >= cap || extents.v.len() >= cap
}

/// The closing quote of a value that ends at `end` with it. It may be what stands before the
/// next key (`user="a"login="b"`); that such a key is found was left to the next round before
/// R38, by when the value is a token.
fn closing_quote(text: &str, end: usize) -> Option<usize> {
    let last = *text.as_bytes()[..end].last()?;
    matches!(last, b'"' | b'\'').then_some(end - 1)
}

/// Does `c` stand between two quotes of one kind in `text`?
fn in_quotes(text: &str, c: &Cand) -> bool {
    let between = |q: char| text[..c.start].ends_with(q) && text[c.end..].starts_with(q);
    between('"') || between('\'')
}

/// Where the next search starts after a value ending at `end`: one character back,
/// so a detector whose shape consumes the character before a value can see it.
fn next_from(text: &str, end: usize) -> usize {
    text::floor_boundary(text, end.saturating_sub(1))
}

/// Python's Luhn arithmetic, digit value taken as `ord(ch) - 48` (so a non-ASCII
/// digit counts as the Python edition counts it).
fn luhn_python(digits: &[char]) -> bool {
    let mut total: i64 = 0;
    for (i, &c) in digits.iter().rev().enumerate() {
        let mut d = c as i64 - 48;
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        total += d;
    }
    total.rem_euclid(10) == 0
}

/// Luhn on each digit's decimal value, so a card number in any script is found.
fn luhn_value(digits: &[char]) -> bool {
    let mut total = 0u32;
    for (i, &c) in digits.iter().rev().enumerate() {
        let Some(mut d) = digit_value(c) else {
            return false;
        };
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        total += d;
    }
    total.is_multiple_of(10)
}

/// The value of a decimal digit of any script: decimal digits come in runs of ten
/// starting at a code point ending in 0 (true for every `Nd` range in Unicode 15.0).
fn digit_value(c: char) -> Option<u32> {
    if !text::is_digit(c) {
        return None;
    }
    let cp = c as u32;
    let mut zero = cp;
    while zero > 0 && text::is_digit(char::from_u32(zero - 1)?) && cp - (zero - 1) < 10 {
        zero -= 1;
    }
    Some(cp - zero)
}

fn is_syslog_pair(val: &str) -> bool {
    let low = val.to_ascii_lowercase();
    match low.split_once('.') {
        Some((f, l)) => SYSLOG_FACILITIES.contains(&f) && SYSLOG_LEVELS.contains(&l),
        None => false,
    }
}

/// The version-number filter of the IPv4 detector (I-037): the 24 characters before
/// the value on its line end with `version` or `firmware` and non-word characters, or
/// the value directly follows `v`/`V` that does not follow a letter or digit.
/// Only the 24 characters before the value are read, so the cost per value is fixed
/// however long the line is (spec 4.1).
fn is_version_number(text: &str, start: usize) -> bool {
    let mut before: Vec<char> = text[..start]
        .chars()
        .rev()
        .take_while(|&c| c != '\n')
        .take(24)
        .collect();
    before.reverse();
    let line_start = start - before.iter().map(|c| c.len_utf8()).sum::<usize>();
    let tail = &before[..];
    let mut k = tail.len();
    while k > 0 && !text::is_word(tail[k - 1]) {
        k -= 1;
    }
    for kw in ["version", "firmware"] {
        let n = kw.len();
        if k >= n {
            let word: String = tail[k - n..k].iter().collect();
            let boundary = k == n || !text::is_word(tail[k - n - 1]);
            if word.eq_ignore_ascii_case(kw) && boundary {
                return true;
            }
        }
    }
    let n = before.len();
    if n >= 1 && (before[n - 1] == 'v' || before[n - 1] == 'V') {
        let prior = if n >= 2 {
            Some(before[n - 2])
        } else {
            // the `v` starts the line: what comes before it is a line break or nothing
            text::char_before(text, line_start)
        };
        return !prior.is_some_and(text::is_alnum);
    }
    false
}

/// What [`key_value_span`] has read ahead in one text, so a line that holds many keys is read
/// once, not once per key (spec 4.1).
pub(crate) struct Ahead {
    /// For `"` and `'`, a stretch in which that quote does not occur.
    no_close: [(usize, usize); 2],
    /// The last value without quotes: a key inside it has a value that ends where it does.
    run: (usize, usize),
}

impl Default for Ahead {
    fn default() -> Self {
        Ahead {
            no_close: [(usize::MAX, 0); 2],
            run: (usize::MAX, 0),
        }
    }
}

/// The value after a `key=` or `key:` (F2.3): returns (value start, value end, end of
/// the raw match including a closing quote, whether a quote is still open at `end`
/// with no line end before it). One `ahead` serves every key of a text.
pub(crate) fn key_value_span(
    text: &str,
    p: usize,
    end: usize,
    ahead: &mut Ahead,
) -> (usize, usize, usize, bool) {
    // an unquoted value also ends before `{`, `[` and `|` (R32): an object, an array or
    // the next pipe-separated cell is not part of a login or credential
    let delim =
        |c: char| text::is_space(c) || ",;&\"'<>)]}{[|".contains(c) || c == '\n' || c == '\r';
    // `\"` may stand inside the value (`password=Qab7\"Zcd9`); in a CSV cell its quote is doubled
    let inside = |from: usize, p: usize| {
        let b = text.as_bytes();
        let slashes = b[from..p].iter().rev().take_while(|c| **c == b'\\').count();
        let quotes = b[p..].iter().take_while(|c| **c == b'"').count();
        let go_on = slashes % 2 == 1
            && slashes < p - from
            && matches!(quotes, 1 | 2)
            && spelling::after_inner_quote(&text[p + quotes..]);
        go_on.then_some(p + quotes)
    };
    let Ahead { no_close, run } = ahead;
    let mut run_end = |from: usize| {
        if run.0 <= from && from <= run.1 && !text[from..].starts_with('\\') {
            return run.1.min(end);
        }
        let mut at = from;
        let mut stop = end;
        while let Some(i) = text[at..end].find(delim) {
            match inside(from, at + i) {
                Some(next) if next <= end => at = next,
                _ => {
                    stop = at + i;
                    break;
                }
            }
        }
        *run = (from, stop);
        stop
    };
    // the first run at or after `from` that holds no delimiter; when that run is empty
    // because one `{`, `[` or `|` stands at `from`, the run after that one opener
    // (R32b: `password=[hunter2]`, `token=|abc|0`; `"user": {"id": 5}` gives nothing,
    // as a quote follows the brace)
    let mut unquoted = |from: usize| {
        let ve = run_end(from);
        if ve == from && text[from..end].starts_with(['{', '[', '|']) {
            let s = from + 1;
            let e = run_end(s);
            if e > s {
                return (s, e);
            }
        }
        (from, ve)
    };
    if let Some(q) = text[p..end]
        .chars()
        .next()
        .filter(|c| *c == '"' || *c == '\'')
    {
        let vs = p + 1;
        let slot = usize::from(q == '\'');
        let (known_from, known_end) = no_close[slot];
        let unclosed = known_from <= vs && vs <= known_end;
        let mut open = false;
        if !unclosed {
            match text[vs..end].find([q, '\n', '\r']).map(|i| vs + i) {
                Some(close) if text[close..].starts_with(q) => {
                    return (vs, close, close + 1, false);
                }
                found => {
                    open = found.is_none();
                    no_close[slot] = (vs, found.unwrap_or(end));
                }
            }
        }
        let (vs, ve) = unquoted(vs);
        return (vs, ve, ve, open);
    }
    let (vs, ve) = unquoted(p);
    (vs, ve, ve, false)
}

/// The quoted strings directly inside the array that opens at `p` (a `[`), read on
/// its line only (R32c): `"token": ["abc", 5, "def"]` gives `abc` and `def`. The walk
/// stops, claiming nothing more, at a nested `[` or `{` (the strings in an object are
/// judged by their own keys), at a string that holds a backslash (an escape is read by
/// verify's decoded view), at a line end, and at anything that is not an element
/// followed by `,` or `]`. An unquoted first element is the key's value already
/// (`key_value_span`); unquoted elements are passed over.
struct ArrayWalk {
    /// (start, end) of each string's text, without its quotes.
    strings: Vec<(usize, usize)>,
    /// Where the walk stopped.
    end: usize,
    /// The walk reached `end` with no line end or closing bracket before it.
    open: bool,
}

fn array_strings(text: &str, p: usize, end: usize) -> ArrayWalk {
    let b = text.as_bytes();
    let mut w = ArrayWalk {
        strings: Vec::new(),
        end: p + 1,
        open: false,
    };
    let mut i = p + 1;
    let skip_blank = |mut i: usize| {
        while i < end && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        i
    };
    loop {
        i = skip_blank(i);
        if i >= end {
            w.open = true;
            break;
        }
        match b[i] {
            q @ (b'"' | b'\'') => {
                let s = i + 1;
                let Some(k) = text[s..end].find([q as char, '\\', '\n', '\r']) else {
                    w.open = true;
                    break;
                };
                if b[s + k] != q {
                    break;
                }
                w.strings.push((s, s + k));
                i = s + k + 1;
            }
            b']' => {
                w.end = i + 1;
                return w;
            }
            b'[' | b'{' | b',' | b'\n' | b'\r' => break,
            _ => {
                while i < end && !b"],[{\"' \t\n\r".contains(&b[i]) {
                    i += 1;
                }
            }
        }
        w.end = i;
        i = skip_blank(i);
        if i >= end {
            w.open = true;
            break;
        }
        match b[i] {
            b',' => i += 1,
            b']' => {
                w.end = i + 1;
                return w;
            }
            _ => break,
        }
    }
    w.end = w.end.max(i.min(end));
    w
}

/// Values a credential or login detector leaves alone (F2.4).
pub(crate) fn left_alone(val: &str, text: &str, ve: usize) -> bool {
    if val.is_empty() || val.chars().all(|c| c == '*') {
        return true;
    }
    if PLACEHOLDERS.iter().any(|p| p.eq_ignore_ascii_case(val)) {
        return true;
    }
    let b = val.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| r.clone().all(|i| b.get(i).is_some_and(u8::is_ascii_digit));
    if b.len() >= 10
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
    {
        return true;
    }
    // after the date, which needs only the start of a long value
    if crate::engine::is_token(val) {
        return true;
    }
    let clock = |s: &str| {
        let main = s.split('.').next().unwrap_or(s);
        let parts: Vec<&str> = main.split(':').collect();
        (parts.len() == 2 || parts.len() == 3)
            && parts
                .iter()
                .all(|p| p.len() == 2 && p.bytes().all(|c| c.is_ascii_digit()))
            && (s == main || s[main.len() + 1..].bytes().all(|c| c.is_ascii_digit()))
    };
    if clock(val) {
        return true;
    }
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    if val.len() == 3 && MONTHS.iter().any(|m| m.eq_ignore_ascii_case(val)) {
        let after = &text[ve..];
        let trimmed = after.trim_start_matches([' ', '\t']);
        if trimmed.len() < after.len() {
            let n = trimmed.bytes().take_while(u8::is_ascii_digit).count();
            if (1..=2).contains(&n) {
                return true;
            }
        }
    }
    false
}

/// Python's custom-rule token prefix: runs of other characters become `_`.
pub fn prefix_from_name(name: &str) -> String {
    let mut out = String::new();
    let mut in_run = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_uppercase());
            in_run = false;
        } else if !in_run {
            out.push('_');
            in_run = true;
        }
    }
    let p = out.trim_matches('_').to_string();
    if p.is_empty() {
        "CUSTOM".to_string()
    } else {
        p
    }
}

/// Classifies entity identifiers (spec 5.5): IPv4, IPv6, MAC (any notation), email,
/// UUID, URL or hostname shape on the whole identifier, else a host name.
pub struct IdentClassifier {
    extra_tlds: Vec<String>,
    /// Compiled on first use: a run without an entity table never needs them.
    shapes: OnceLock<[Regex; 4]>,
}

impl IdentClassifier {
    pub fn new(extra_tlds: &[String]) -> Self {
        IdentClassifier {
            extra_tlds: extra_tlds.to_vec(),
            shapes: OnceLock::new(),
        }
    }

    fn shapes(&self) -> &[Regex; 4] {
        self.shapes.get_or_init(|| {
            let label = format!("[a-zA-Z0-9{CI_EXTRA}][a-zA-Z0-9{CI_EXTRA}\\-]{{0,62}}");
            [
                re(r"\A[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\z"),
                re(r"\A[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\z"),
                re(r"\A(?i:https?|ftp)://[^\s<>]+\z"),
                re(&format!("\\A(?:{label}\\.)+{}\\z", tld_alternation(&self.extra_tlds))),
            ]
        })
    }

    pub fn classify(&self, ident: &str) -> (&'static str, &'static str) {
        if canon::parse_ipv4(ident).is_some() {
            return ("ipv4", "IP");
        }
        if ident.contains(':') && canon::parse_ipv6(ident).is_some() {
            return ("ipv6", "IPV6");
        }
        let has_sep = ident.contains([':', '-', '.']);
        let has_letter = ident
            .bytes()
            .any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'));
        if canon::mac_canonical(ident).is_some() && (has_sep || has_letter) {
            return ("mac", "MAC");
        }
        let [email, uuid, url, fqdn] = self.shapes();
        if email.is_match(ident) {
            return ("email", "EMAIL");
        }
        if uuid.is_match(ident) {
            return ("uuid", "UUID");
        }
        if url.is_match(ident) {
            return ("url", "URL");
        }
        if fqdn.is_match(ident) {
            return ("fqdn", "HOST");
        }
        ("host", "HOST")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_detector_is_described_and_the_readme_has_the_same_line() {
        let readme = include_str!("../README.md");
        assert_eq!(DESCRIPTIONS.len(), BUILTINS.len());
        for (&(name, prefix, _, on), &(described, finds)) in BUILTINS.iter().zip(DESCRIPTIONS) {
            assert_eq!(
                name, described,
                "DESCRIPTIONS follows the order of BUILTINS"
            );
            let state = if on { "on" } else { "**off**" };
            let row = format!("| `{name}` | {finds} | `<{prefix}_n>` | {state} |");
            assert!(readme.contains(&row), "README lacks the row: {row}");
        }
    }

    fn dets(enabled: &[&str]) -> Detectors {
        let mut set: HashSet<String> = BUILTINS
            .iter()
            .filter(|b| b.3)
            .map(|b| b.0.to_string())
            .collect();
        set.extend(enabled.iter().map(|s| s.to_string()));
        let opts = Options {
            enabled: set,
            keep_wellknown: true,
            keep_syslog_pairs: false,
            extra_tlds: vec![],
            allowlist: HashSet::new(),
        };
        Detectors::new(&opts, vec![], vec![], vec![])
    }

    fn found(d: &Detectors, s: &str) -> Vec<(String, String)> {
        let text = format!("\n{s}\n");
        let mut out = Vec::new();
        let mut ext = Extents::default();
        d.find(
            &text,
            1,
            text.len() - 1,
            1,
            &mut out,
            &mut ext,
            &Json::new(),
            usize::MAX,
        );
        out.sort_by_key(|c| c.start);
        out.iter()
            .map(|c| {
                (
                    d.infos[c.det as usize].category.clone(),
                    text[c.start..c.end].to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn shapes() {
        let d = dets(&[]);
        assert!(found(&d, "mail a.b@c.com.").contains(&("email".into(), "a.b@c.com".into())));
        assert_eq!(found(&d, "version 3.2.1.40"), vec![]);
        assert_eq!(
            found(&d, "release 10.1.2.3"),
            vec![("ipv4".into(), "10.1.2.3".into())]
        );
        assert_eq!(found(&d, "lo 127.0.0.1"), vec![]);
        let fw = found(&d, "MAC=02:aa:bb:cc:dd:01:02:aa:bb:cc:dd:02:08:00 SRC=x");
        assert_eq!(fw.iter().filter(|(c, _)| c == "mac").count(), 2);
        let mut m = found(&d, "m ::ffff:10.1.2.3");
        m.dedup();
        assert_eq!(m, vec![("ipv4".into(), "10.1.2.3".into())]);
    }

    #[test]
    fn a_mac_after_a_label_and_a_colon_is_found_but_never_part_of_a_longer_run() {
        // R31: a `:` or `-` next to six pairs is a label's, unless it joins a seventh pair
        let d = dets(&[]);
        let mac = |t: &str| -> Vec<String> {
            found(&d, t)
                .into_iter()
                .filter(|(c, _)| c == "mac")
                .map(|(_, v)| v)
                .collect()
        };
        let v = "00:1b:44:11:3a:b7";
        for label in [
            "mac:", "smac:", "hw:", "src-mac:", "id-", "in:", "1a2b:", "x-:",
        ] {
            assert_eq!(mac(&format!("dev {label}{v} up")), vec![v], "{label}");
            assert_eq!(mac(&format!("{label}{v}")), vec![v], "{label} at the start");
        }
        for tail in [":", ":up", "-x", ":a", ":abc1", "-0g"] {
            assert_eq!(mac(&format!("dev {v}{tail} z")), vec![v], "{tail}");
        }
        assert_eq!(mac("dev 00-1B-44-11-3A-B7 up"), vec!["00-1B-44-11-3A-B7"]);
        // seven pairs, eight pairs (a clock identity), and pairs on both sides
        for t in [
            "ab:00:1b:44:11:3a:b7",
            "x ab:00:1b:44:11:3a:b7 y",
            "x 00:1b:44:11:3a:b7:cd y",
            "x 00:1b:44:11:3a:b7-cd y",
            "x ab-00:1b:44:11:3a:b7 y",
            "x =ab:00:1b:44:11:3a:b7 y",
            "x 00:1b:44:11:3a:b7:c9:d0 y",
            "x 00:1b:44:11:3a:b7:00:1b:44:11:3a:b8 y",
            // the tail of an IPv6 address stays part of it
            "x 2001:db8::aa:bb:cc:dd:ee:ff y",
            "x fe80::1:aa:bb:cc:dd:ee:ff y",
            "x fe80:0:aa:bb:cc:dd:ee:ff y",
            "x aa:bb:cc:dd:ee:ff::1 y",
            "x aa:bb:cc:dd:ee:ff:1:2 y",
            "x aa:bb:cc:dd:ee:ff:db8::1 y",
        ] {
            assert_eq!(mac(t), Vec::<String>::new(), "{t}");
        }
        // the firewall form follows the same rule
        let fw = mac("in:02:aa:bb:cc:dd:01:02:aa:bb:cc:dd:02:08:00 x");
        assert_eq!(fw.len(), 2, "{fw:?}");
        assert!(mac("x ab:02:aa:bb:cc:dd:01:02:aa:bb:cc:dd:02:08:00 y").is_empty());
    }

    #[test]
    fn non_ascii_never_blocks() {
        let d = dets(&[]);
        for nb in ["\u{e9}", "\u{0301}", "\u{0661}", "\u{4e2d}"] {
            let got = found(&d, &format!("a {nb}10.1.2.3{nb} z"));
            assert!(
                got.iter().any(|(_, v)| v.contains("10.1.2.3")),
                "neighbour {nb:?}: {got:?}"
            );
        }
    }

    #[test]
    fn credentials() {
        let d = dets(&[]);
        assert_eq!(
            found(&d, "password=abc123 x"),
            vec![("credential".into(), "abc123".into())]
        );
        assert_eq!(found(&d, "password=none"), vec![]);
        assert_eq!(found(&d, "last_login=bob12"), vec![]);
        assert_eq!(found(&d, "login: Dec 20 10:15:01"), vec![]);
    }

    #[test]
    fn what_stands_in_a_value_that_is_left_alone_is_found() {
        let mut d = dets(&[]);
        let say = |d: &Detectors, t: &str| -> Vec<String> {
            found(d, t).into_iter().map(|(_, v)| v).collect()
        };
        for (text, want) in [
            ("user=2026-12-22/user=ann1 x", vec!["ann1"]),
            ("user=2026-12-22/user = \"ann 1\" x", vec!["ann 1"]),
            (
                "user=\"2026-12-22 user=ann1\" user=bo2",
                vec!["ann1", "bo2"],
            ),
            // its own quotes bound what is found in it
            ("user=\"2026-12-22 user='\" user='b c' d", vec!["b c"]),
            ("user=[5, user=ann1, \"bo2\"]", vec!["5", "ann1", "bo2"]),
            (
                "user=[\"2026-12-22 user=ann1\", \"bo2\"]",
                vec!["ann1", "bo2"],
            ),
            ("user=[\"bo2\", user=\"ann 1\"]", vec!["bo2", "ann 1"]),
        ] {
            assert_eq!(say(&d, text), want, "{text}");
        }
        let url = "http://a.example/?u=http://b.example/x";
        assert_eq!(say(&d, url), vec![url]);
        d.allowlist.insert(url.to_string());
        d.allowlist.insert("site user=ann1".to_string());
        assert_eq!(say(&d, url), vec!["http://b.example/x"]);
        assert_eq!(say(&d, "user=\"site user=ann1\" x"), vec!["ann1"]);
    }

    #[test]
    fn a_line_of_keys_that_are_left_alone_is_read_once() {
        let d = dets(&[]);
        for unit in [
            "user=2026-12-22/",
            "user=2026-12-22/user=\"",
            "user=[user=2026-12-22,",
            "\"user\":\"2026-12-22 user='2026-12-22 user=\"",
            // R38: keys after escaped blanks, with and without a value
            r"\nuser=2026-12-22",
            r"\nuser=",
            r"\nuser=\n\t",
            r"\nuser=a\",
            "user=\"2026-12-22\"user=''",
            r"\nauthorization\\\",
        ] {
            let count = |n: usize| {
                let text = format!("\n{}\n", unit.repeat(n));
                let (mut out, mut ext) = (Vec::new(), Extents::default());
                ext.on = true;
                let end = text.len() - 1;
                let json = Json::new();
                assert!(d.find(&text, 1, end, 1, &mut out, &mut ext, &json, usize::MAX));
                ext.v.len()
            };
            // as many matches for each key however many there are
            assert!(count(4000) <= 4 * count(1000) + 16, "{unit}");
        }
    }

    #[test]
    fn a_line_of_keys_without_values_is_not_read_to_its_end_for_each() {
        // each key shows what it looked at in its extent
        let d = dets(&[]);
        for unit in [r"\nuser=", r"\nuser=\n\t\r", r"\npassword="] {
            let text = format!("\n{}\n", unit.repeat(2000));
            let (mut out, mut ext) = (Vec::new(), Extents::default());
            ext.on = true;
            let end = text.len() - 1;
            assert!(d.find(
                &text,
                1,
                end,
                1,
                &mut out,
                &mut ext,
                &Json::new(),
                usize::MAX
            ));
            let looked: usize = ext.v.iter().map(|e| e.1 - e.0).sum();
            assert!(
                looked <= 8 * text.len(),
                "{unit}: {looked} of {}",
                text.len()
            );
        }
    }

    #[test]
    fn the_forms_of_r38_add_to_what_was_found_and_take_nothing_away() {
        let d = dets(&[]);
        let finds = |s: &str| -> Vec<(String, bool)> {
            let text = format!("\n{s}\n");
            let (mut out, mut ext) = (Vec::new(), Extents::default());
            let end = text.len() - 1;
            assert!(d.find(
                &text,
                1,
                end,
                1,
                &mut out,
                &mut ext,
                &Json::new(),
                usize::MAX
            ));
            out.sort_by_key(|c| (c.start, c.end));
            out.iter()
                .map(|c| (text[c.start..c.end].to_string(), c.late))
                .collect()
        };
        let want = |v: &[(&str, bool)]| -> Vec<(String, bool)> {
            v.iter().map(|(s, late)| (s.to_string(), *late)).collect()
        };
        for (text, all) in [
            (" login=ann", &[("ann", false)][..]),
            (r"\nlogin=ann", &[("ann", true)]),
            // the value of the first key hides the second, which was found before
            (
                r#"\nlogin=a7q/user="bob smith9q" x"#,
                &[("a7q/user=", true), ("bob smith9q", false)],
            ),
            // a key without a value does not take the next key for one
            (r"\nuser=\n\tlogin: ann", &[("ann", true)]),
            // a key at the end of a value that runs on
            (
                r"\nlogin=ann\nuser: bob",
                &[(r"ann\nuser:", true), ("bob", true)],
            ),
            // the backslash belongs to the quote
            (r#"\nlogin=ann\" x"#, &[("ann", true)]),
            (
                "user=\"ann\"login=\"bob\"",
                &[("ann", false), ("bob", true)],
            ),
            (r"C:\new\nlogin\x C:\tuser\bin blogin=ann", &[]),
        ] {
            let got = finds(text);
            for w in want(all) {
                assert!(got.contains(&w), "{text}: {w:?} not in {got:?}");
            }
            assert_eq!(got.is_empty(), all.is_empty(), "{text}: {got:?}");
        }
    }

    #[test]
    fn a_header_under_its_key_is_found_as_in_the_plain_header() {
        let d = dets(&[]);
        let value = "Basic YW5uOng5cQ==";
        for (key, value, shown) in [
            ("Authorization", value, true),
            ("proxy-authorization ", value, true),
            ("X-AUTHORIZATION", "  bASIC \tYW5uOng5cQ== x", true),
            ("authorizations", value, false),
            ("Authorization", "Digest YW5uOng5cQ==", false),
            ("Authorization", "YW5uOng5cQ==", false),
            ("Authorization", "Basic ++//", false),
            ("Authorization", "", false),
            ("\u{e9}uthorization", value, false),
            ("", value, false),
        ] {
            let got = d.header_cands(key, value);
            let got: Vec<_> = got.iter().map(|c| &value[c.start..c.end]).collect();
            let want: &[&str] = if shown { &["YW5uOng5cQ=="] } else { &[] };
            assert_eq!(got, want, "{key}: {value}");
        }
    }

    #[test]
    fn a_value_ends_before_a_brace_bracket_or_pipe_and_needs_a_letter_or_digit() {
        // R32, refined by R32b: an object, an array or the next pipe-separated cell is
        // not part of a login or credential; an unquoted value with no letter and no
        // digit is never one; a value left empty by one leading `{`, `[` or `|` is read
        // from after it
        let d = dets(&[]);
        let login = |v: &str| vec![("login".to_string(), v.to_string())];
        let secret = |v: &str| vec![("credential".to_string(), v.to_string())];
        for t in [
            "\"user\": {\"id\": 5}",
            "\"user\": {}",
            "\"login\": []",
            "\"user\": [[5]]",
            "\"user\": [[\"a\"], 1]",
            "\"user\": [{\"id\": 5}, \"x\"]",
            "user=|| x",
            "user=-- x",
            "user=[--] x",
            "user=\"\" x",
        ] {
            assert_eq!(found(&d, t), vec![], "{t}");
        }
        // one opener is passed over, then the value is read up to the usual delimiters
        assert_eq!(found(&d, "password=[hunter2]"), secret("hunter2"));
        assert_eq!(found(&d, "token=|abc|0"), secret("abc"));
        assert_eq!(found(&d, "user={bob77} x"), login("bob77"));
        assert_eq!(found(&d, "user=|bob77|0"), login("bob77"));
        assert_eq!(found(&d, "\"token\": [12, 3]"), secret("12"));
        // the value is read up to the character, and still whole when quoted
        assert_eq!(found(&d, "user=bob77|0"), login("bob77"));
        assert_eq!(found(&d, "user=bob{77} x"), login("bob"));
        assert_eq!(found(&d, "user=\"bob|77\" x"), login("bob|77"));
        // a quoted value is a value as written, punctuation alone included
        assert_eq!(found(&d, "user=\"{\" x"), login("{"));
        assert_eq!(found(&d, "password='!@#$' x"), secret("!@#$"));
        // punctuation inside a value with a letter or digit stays part of it
        assert_eq!(found(&d, "user=ab$$ x"), login("ab$$"));
        // any non-ASCII character counts as a letter (as in R5)
        assert_eq!(found(&d, "user=\u{b7}\u{b7} x"), login("\u{b7}\u{b7}"));
        // basic_auth: a run of only `+` and `/` is not a value
        assert_eq!(found(&d, "Authorization: Basic ++++////"), vec![]);
    }

    #[test]
    fn strings_directly_in_an_array_after_a_login_or_credential_key_are_values() {
        // R32c: each quoted string directly in the array, on its line, as the
        // field-aware pass reads it; a quoted value is a value whatever it holds
        let d = dets(&[]);
        let login = |vs: &[&str]| {
            vs.iter()
                .map(|v| ("login".to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        let secret = |vs: &[&str]| {
            vs.iter()
                .map(|v| ("credential".to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        assert_eq!(found(&d, "\"user\": [\"a\"]"), login(&["a"]));
        assert_eq!(
            found(&d, "\"token\": [\"abc123\", 5, \"de9\", true]"),
            secret(&["abc123", "de9"])
        );
        assert_eq!(found(&d, "{\"user\": [\"-\", 5]}"), login(&["-"]));
        assert_eq!(found(&d, "user=[ 'ab7' ,'cd8' ] x"), login(&["ab7", "cd8"]));
        // the number at the head is the key's value already (chunk C2's rule)
        assert_eq!(
            found(&d, "\"token\": [12, \"ab7\"]"),
            secret(&["12", "ab7"])
        );
        // the walk stops at a nested array or object, a line end, and
        // anything that is not an element followed by a comma or the closer
        assert_eq!(
            found(&d, "\"user\": [\"ab7\", [\"cd8\"], \"ef9\"]"),
            login(&["ab7"])
        );
        // (at an escape too, until ruling R37)
        assert_eq!(
            found(&d, "\"user\": [\"a\\\"b\", \"cd8\"]"),
            login(&["a\\\"b", "cd8"])
        );
        assert_eq!(found(&d, "\"user\": [\"ab7\",\n\"cd8\"]"), login(&["ab7"]));
        assert_eq!(found(&d, "\"user\": [\"ab7\" \"cd8\"]"), login(&["ab7"]));
        assert_eq!(found(&d, "user=[ab7 \"cd8\"]"), login(&["ab7"]));
        // placeholders and tokens are left alone, as for any login or credential
        assert_eq!(
            found(&d, "\"user\": [\"\", \"<LOGIN_1>\", \"****\"]"),
            vec![]
        );
        // an object under the key: its strings are judged by their own keys
        assert_eq!(
            found(&d, "\"user\": [{\"token\": \"ab7\"}]"),
            secret(&["ab7"])
        );
    }

    #[test]
    fn prefixes() {
        assert_eq!(prefix_from_name("lit rule"), "LIT_RULE");
        assert_eq!(prefix_from_name("--"), "CUSTOM");
    }

    #[test]
    fn custom_rules_that_can_match_a_line_break() {
        for p in [
            r"SN-[0-9]+",
            r"BLOBSTART [a-z0-9 ]+BLOBEND",
            r"(?m)^id=[A-Z]+$",
            r"[[:alpha:]]+\S*",
            r"(?P<pii>\x{41}+)\b",
        ] {
            assert!(!can_match_newline(p), "{p}");
        }
        for p in [
            r"key=[^#]+",
            r"a\sb",
            r"a(?s:.)+b",
            r"(?s)a.+b",
            r"\W+",
            r"x\x0Ay",
            r"[\x00-\x1f]+",
            r"\p{Cc}",
            r"(",
        ] {
            assert!(can_match_newline(p), "{p}");
        }
    }

    #[test]
    fn home_folder_names_are_scanned_with_their_parent() {
        let d = dets(&["windows_user_path", "ipv4"]);
        let c = d.home_cands("home", "zoltan77");
        assert_eq!((c.len(), c[0].start, c[0].end), (1, 0, 8));
        assert_eq!(d.home_cands("Users", "ann").len(), 1);
        assert_eq!(d.home_cands("USERS", "ann").len(), 1);
        assert!(d.home_cands("version", "10.1.2.3").is_empty());
        assert!(d.home_cands("homes", "bob").is_empty());
        let opts = Options {
            enabled: ["ipv4".to_string()].into_iter().collect(),
            keep_wellknown: true,
            keep_syslog_pairs: false,
            extra_tlds: vec![],
            allowlist: HashSet::new(),
        };
        let off = Detectors::new(&opts, vec![], vec![], vec![]);
        assert!(off.home_cands("home", "bob").is_empty());
    }

    #[test]
    fn custom_match_bounds() {
        assert_eq!(max_match_bytes("SN-[0-9]{8}"), Some(4 * 11));
        assert_eq!(max_match_bytes("(?i:ab|cde)?x"), Some(4 * 4));
        assert_eq!(max_match_bytes(r"(?P<pii>\x{41}{2,5})\b"), Some(4 * 5));
        assert_eq!(max_match_bytes("a[]x-z]{3}"), Some(4 * 4));
        assert_eq!(max_match_bytes("[0-9]+"), None);
        assert_eq!(max_match_bytes("a{2,}"), None);
        assert_eq!(max_match_bytes("x*"), None);
        assert_eq!(max_match_bytes("(?x) a b"), None);
        assert_eq!(max_match_bytes("(ab"), None);
    }

    #[test]
    fn key_values_on_one_long_line() {
        let mut nc = Ahead::default();
        let t = "\npassword=\"a b\" password='x;y password=\"z\n";
        let p = t.find('=').unwrap() + 1;
        assert_eq!(
            key_value_span(t, p, t.len(), &mut nc),
            (p + 1, p + 4, p + 5, false)
        );
        // an unclosed quote: the value runs to the first delimiter
        let p = t.find("='x").unwrap() + 1;
        let (vs, ve, _, open) = key_value_span(t, p, t.len(), &mut nc);
        assert_eq!((&t[vs..ve], open), ("x", false));
        let p = t.find("=\"z").unwrap() + 1;
        let (vs, ve, _, open) = key_value_span(t, p, t.len(), &mut nc);
        assert_eq!((&t[vs..ve], open), ("z", false));
        // a quote still open where the text read so far ends, with no line end
        let t = "\npassword=\"a b c";
        let p = t.find('=').unwrap() + 1;
        let (vs, ve, _, open) = key_value_span(t, p, t.len(), &mut Ahead::default());
        assert_eq!((&t[vs..ve], open), ("a", true));
        // only 24 characters before an address are read
        let line = format!("version {} 10.1.2.3", "x".repeat(30));
        assert!(!is_version_number(&line, line.len() - 8));
        assert!(is_version_number("firmware: 10.1.2.3", 10));
        assert!(is_version_number("\nv10.1.2.3", 2));
    }
}
