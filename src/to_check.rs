//! The places a person should check by hand (ruling R41 c): a password, token or login key
//! word in the copy that is still followed by something the tool did not replace, or
//! replaced only in part. A flag and no more: it reads the text as delivered, changes
//! nothing, and names a file, a line and the key word, never any other text. Where the key word
//! was itself replaced (`password=password` somewhere in the tree), the map tells, and its token
//! is named. What the operator chose to leave is passed over: a value on the allowlist, the key
//! words of a detector that is off.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Read;
use std::iter::successors;
use std::ops::Range;
use std::sync::{Arc, LazyLock};

use memchr::{memchr_iter, memchr2_iter};
use regex::Regex;

use crate::detect::{Detectors, left_alone};
use crate::encoding::{Decoder, bom_of};
use crate::engine::token_regions;
use crate::error::{Error, Result};
use crate::scrub::Source;
use crate::spelling::decode_json;
use crate::text::{floor_boundary, is_alnum, is_word};
use crate::vault::Vault;
use crate::{interrupt, report};

/// How many lines the list has, and how many places it names of one file; the rest are counted.
const SHOWN: usize = 200;
const IN_FILE: usize = 10;
/// A blank of any script, as it is or written as an escape or in HTML.
const BLANK: &str = concat!(
    r"[\s\x{200b}-\x{200f}\x{2060}\x{feff}]",
    r"|\\+(?:[nrtbf]|u00[0-9a-fA-F]{2}|u20[0-25][0-9a-fA-F]|u3000)",
    r"|&(?i:nbsp|ensp|emsp|thinsp|#160|#xa0|#8239|#x202f);",
);
/// Text read at a time, and how much of it on both sides of an `=` or `:` is at hand.
const BLOCK: u64 = 1 << 20;
const AROUND: usize = 1024;
/// The key words of the credential and login detectors, a longer one before one it ends in.
const KEYS: &str =
    "password passwd pwd secret token apikey api_key api-key community username user login";

/// A file with places: its name, the first of them (line and key word) and how many it has.
type File = (String, Vec<(usize, Cow<'static, str>)>, u64);

/// The places found so far, with flat memory: how many, in how many files, and the first
/// files by name.
#[derive(Default)]
pub struct ToCheck {
    pub count: u64,
    files: usize,
    first: Vec<File>,
    replaced: Arc<Replaced>,
}

/// The tokens that stand for a key word, or for a half of `api-key`, each with that word.
#[derive(Default)]
struct Replaced {
    words: HashMap<Box<str>, Box<str>>,
    /// Those that took the sign with it (`Password:`).
    signed: Vec<Box<str>>,
}

impl ToCheck {
    /// A list for a copy whose tokens are those of `vault`.
    pub fn new(vault: &Vault) -> Self {
        let mut replaced = Replaced::default();
        for e in &vault.entries {
            let word = trim_blanks(e.original.as_str().unwrap_or(""));
            let bare = trim_blanks(word.trim_end_matches(['=', ':']));
            let half = ["api", "key"].iter().any(|h| h.eq_ignore_ascii_case(bare));
            // an address or a path that ends in one (`https://host/login`) is no key word
            if bare.contains(['/', '\\']) || !(half || key_before(bare).is_some()) {
                continue;
            }
            replaced.words.insert(e.token.clone(), bare.into());
            if word.ends_with(['=', ':']) {
                replaced.signed.push(e.token.clone());
            }
        }
        ToCheck {
            replaced: Arc::new(replaced),
            ..Default::default()
        }
    }

    /// An empty list for the same copy.
    pub fn another(&self) -> Self {
        ToCheck {
            replaced: self.replaced.clone(),
            ..Default::default()
        }
    }

    /// Look through one text as it is delivered; `shown` gives its name in the copy. The number
    /// of a place counts the lines that begin with `head`: all of them, or the packets of a
    /// capture that is written as one record a packet.
    pub fn scan(
        &mut self,
        dets: &Detectors,
        src: Source,
        head: &str,
        shown: &dyn Fn() -> String,
    ) -> Result<()> {
        let (logins, secrets) = (dets.is_on("login"), dets.is_on("credential"));
        let err = |e| Error::Op(format!("cannot read {}: {e}", shown()));
        let mut src = src.open().map_err(err)?;
        let (mut count, mut first, mut line) = (0, Vec::new(), 0);
        // `text[from..]` is still to be judged; what stands before it can hold a key word. A
        // line begins after a line break, so the first gets one too
        let (mut data, mut text, mut from) = (Vec::with_capacity(1 << 16), "\n".to_string(), 0);
        let mut decoder = None;
        loop {
            interrupt::check()?;
            data.clear();
            (&mut *src)
                .take(BLOCK)
                .read_to_end(&mut data)
                .map_err(err)?;
            // a byte that is not UTF-8 is a letter of an older encoding, none of a key word
            match decoder.get_or_insert_with(|| bom_of(&data).map(Decoder::new)) {
                None => text.push_str(&String::from_utf8_lossy(&data)),
                Some(d) => drop(d.decode(&data, &mut text)),
            }
            // what comes after a sign near the end of the block is in the next one
            let last = (data.len() as u64) < BLOCK;
            let ahead = if last { 0 } else { AROUND };
            let to = floor_boundary(&text, text.len().saturating_sub(ahead)).max(from);
            let mut judged = from;
            let signs = memchr2_iter(b'=', b':', &text.as_bytes()[from..to]);
            let mut signs: Vec<usize> = signs.map(|i| from + i).collect();
            self.replaced.signs(&text[..to], from, &mut signs);
            for i in signs {
                let sign = matches!(text.as_bytes()[i], b'=' | b':');
                if i >= judged
                    && let Some((key, named)) =
                        self.replaced.key_at(&text[..i + usize::from(!sign)])
                    && (if of_login(key) { logins } else { secrets })
                    && let Some(end) =
                        left_after(dets, &text[i + 1..floor_boundary(&text, i + 1 + AROUND)])
                {
                    // a key word inside the value is no place of its own
                    judged = i + 1 + end;
                    count += 1;
                    if first.len() < IN_FILE {
                        first.push((line + begun(&text, from..i, head), named));
                    }
                }
            }
            if last {
                break;
            }
            line += begun(&text, from..to, head);
            let gone = floor_boundary(&text, to.saturating_sub(AROUND));
            text.drain(..gone);
            from = to - gone;
        }
        if count > 0 {
            self.add(count, 1, vec![(shown(), first, count)]);
        }
        Ok(())
    }

    pub fn merge(&mut self, other: ToCheck) {
        self.add(other.count, other.files, other.first);
    }

    fn add(&mut self, count: u64, files: usize, first: Vec<File>) {
        self.count += count;
        self.files += files;
        self.first.extend(first);
        self.first.sort();
        // each file takes a line at least
        self.first.truncate(SHOWN);
    }

    /// The first places of each file, a line each, and a line that counts its others; past
    /// `SHOWN` lines, one that counts the places and files not shown.
    pub fn lines(&self) -> Vec<String> {
        let (mut lines, mut count, mut files) = (Vec::new(), self.count, self.files);
        for (file, places, all) in &self.first {
            let more = all - places.len() as u64;
            if lines.len() + places.len() + usize::from(more > 0) > SHOWN {
                break;
            }
            let place = |(line, key): &_| format!("{file} line {line}: check after \"{key}\"");
            lines.extend(places.iter().map(place));
            if more > 0 {
                let s = if more == 1 { "" } else { "s" };
                lines.push(format!("{file}: {more} more place{s}"));
            }
            (count, files) = (count - all, files - 1);
        }
        if files > 0 {
            lines.push(format!(
                "{count} more place(s) to check in {files} more file(s), not listed here"
            ));
        }
        lines
    }

    /// What a run prints on stderr: how many places there are, if any, and where they are
    /// listed, and the disclaimer.
    pub fn notes(&self, listed: &str) -> Vec<String> {
        let n = self.count;
        let mut notes = vec![format!("note: {}", report::disclaimer(n > 0))];
        if n > 0 {
            let of = "place(s) to check for a password, token or login";
            notes.insert(0, format!("warning: {n} {of}; {listed}"));
        }
        notes
    }
}

impl Replaced {
    /// Add to `signs` where a token that took its sign with it ends, from `from` on.
    fn signs(&self, text: &str, from: usize, signs: &mut Vec<usize>) {
        for token in &self.signed {
            // one can begin before `from`
            let start = floor_boundary(text, from.saturating_sub(token.len()));
            let ends = text[start..].match_indices(&**token);
            let ends = ends.map(|(i, _)| start + i + token.len() - 1);
            signs.extend(ends.filter(|&end| end >= from));
        }
        signs.sort_unstable();
    }

    /// The key word that `text` ends in, and what to call it: that word, or the token that stands
    /// for it in the copy.
    fn key_at(&self, text: &str) -> Option<(&'static str, Cow<'static, str>)> {
        if let Some(key) = key_before(text) {
            return Some((key, key.into()));
        }
        if self.words.is_empty() {
            return None;
        }
        let text = trim_blanks(text);
        // no token is longer, and a line without one costs no more than this
        let text = &text[floor_boundary(text, text.len().saturating_sub(256))..];
        // the first half of `api-key` can be the one that was replaced
        let half = text.len().saturating_sub(4);
        let second = text.get(half..).filter(|t| t.eq_ignore_ascii_case("-key"));
        let end = second.map_or(text.len(), |_| half);
        let start = text[..end].rfind(['<', '{'])?;
        let word = self.words.get(&text[start..end])?;
        let read = format!("{}{word}{}", &text[..start], &text[end..]);
        Some((key_before(&read)?, text[start..].to_string().into()))
    }
}

/// How many lines that begin with `head` begin after a line break in `text[part]`.
fn begun(text: &str, part: Range<usize>, head: &str) -> usize {
    memchr_iter(b'\n', &text.as_bytes()[part.clone()])
        .filter(|i| text[part.start + i + 1..].starts_with(head))
        .count()
}

/// Is this a key word of the login detector? The others are the credential detector's.
fn of_login(key: &str) -> bool {
    matches!(key, "username" | "user" | "login")
}

/// `text` without the quotes and blanks at its end, line breaks aside: what can stand between
/// a key word and its sign.
fn trim_blanks(mut text: &str) -> &str {
    static WRITTEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!(r"(?:{BLANK})\z")).expect("a blank at the end"));
    loop {
        // U+FFFD: a no-break space of an older encoding is no UTF-8
        text = text.trim_end_matches(|c: char| match c {
            '\n' | '\r' => false,
            '"' | '\'' | '\\' | '\u{200b}'..='\u{200f}' | '\u{2060}' | '\u{feff}' => true,
            _ => c.is_whitespace() || c == char::REPLACEMENT_CHARACTER,
        });
        let b = text.as_bytes();
        let escape = b.len() > 5 && b[b.len() - 6..].starts_with(b"\\u");
        if !(escape || b.ends_with(b";") || b.ends_with(b"\\t")) {
            return text;
        }
        // the longest is `&thinsp;`
        let end = floor_boundary(text, text.len().saturating_sub(8));
        match WRITTEN.find(&text[end..]) {
            Some(m) => text = &text[..end + m.start()],
            None => return text,
        }
    }
}

/// The key word that `text` ends in, quotes and blanks after it aside. One of a login is
/// not taken from the end of another word (`last_login`), unless that is an escape (`\nlogin`).
fn key_before(text: &str) -> Option<&'static str> {
    let text = trim_blanks(text);
    // most signs do not follow a last letter of a key word: a quick look first
    if !text.ends_with(['d', 't', 'n', 'y', 'e', 'r', 'D', 'T', 'N', 'Y', 'E', 'R']) {
        return None;
    }
    let (at, key) = KEYS.split(' ').find_map(|k| {
        let at = text.len().checked_sub(k.len())?;
        text.get(at..)?.eq_ignore_ascii_case(k).then_some((at, k))
    })?;
    let before = &text[..at];
    let word = of_login(key)
        && before.ends_with(|c: char| is_word(c) || c == '.' || c == '-')
        && ![r"\n", r"\r", r"\t"].iter().any(|e| before.ends_with(e));
    (!word).then_some(key)
}

/// Does `text`, which follows a key word and its `=` or `:`, start with something that was
/// not replaced? Quotes, blanks, one line break, escapes of these, `+`, `-` and `#` are passed
/// over, but one of the signs with a blank after it, or alone in quotes, is an empty value
/// (`user=- method=GET`, `user="-" 200`), unless it begins the next line. What comes then, up
/// to a sign that ends a value, is a place to check unless it is all tokens, holds no letter or
/// digit, or is a value the detectors leave alone (F2.4, the allowlist); then this gives where
/// it ends.
fn left_after(dets: &Detectors, text: &str) -> Option<usize> {
    static START: LazyLock<Regex> = LazyLock::new(|| {
        let value = r#"((?:[<{][A-Z0-9_.]+_[0-9]+[>}]|[^\s,;&"'<>)\]}{\[|\\])*)"#;
        Regex::new(&format!(r#"\A((?:{BLANK}|["'+#\-\\])*){value}"#)).expect("the start of a value")
    });
    static EMPTY: LazyLock<Regex> = LazyLock::new(|| {
        let quoted = format!(r#"\\*["'][-+#]+\\*["'](?:{BLANK})(?:{BLANK}|\\*["'])*\z"#);
        Regex::new(&format!(r"\A((?:{BLANK})*)(?:[-+#]+(?:{BLANK})|{quoted})")).expect("a dash")
    });
    let c = START.captures(text).expect("matches the empty text");
    let (gap, value) = (&c[1], &c[2]);
    let after = &text[c[0].len()..];
    let lines = |gap: &str| gap.matches('\n').count() + gap.matches(r"\n").count();
    if EMPTY.captures(gap).is_some_and(|e| lines(&e[1]) == 0) {
        return None;
    }
    let lines = lines(gap);
    // the next key of a list, after a key with nothing behind it (`password=\nport=22`)
    let next = value.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && (value.contains(['=', ':'])
            || after
                .trim_start_matches(['"', '\'', '\\', ' ', '\t'])
                .starts_with(['=', ':']));
    if lines > 1 || (next && (lines == 1 || gap.contains(['"', '\'']))) {
        return None;
    }
    let mut tokens = Vec::new();
    token_regions(value, 0, value.len(), &mut tokens);
    let plain = value.char_indices().any(|(i, c)| {
        (is_alnum(c) || c == char::REPLACEMENT_CHARACTER)
            && !tokens.iter().any(|t| (t.0..t.1).contains(&i))
    });
    let left = plain
        && (!tokens.is_empty()
            || !(left_alone(value, text, c[0].len())
                || on_allowlist(dets, gap, &text[gap.len()..])));
    left.then_some(c[0].len())
}

/// Is the value at the start of `text`, after the `gap` that `left_after` passes over, on the
/// allowlist? In quotes it goes up to the closing one. Without, it can hold a backslash
/// (`CORP\ann`) or end at an escaped blank (`ann\nretry`). Its escapes are read, and a sign
/// right before it, which the gap took (`+44...`), belongs to it.
fn on_allowlist(dets: &Detectors, gap: &str, text: &str) -> bool {
    static WRITTEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\\+[nrt]").expect("an escaped blank"));
    let before = gap.trim_end_matches(['+', '-', '#']);
    let line = text.lines().next().unwrap_or("");
    let quoted = before
        .chars()
        .next_back()
        .filter(|c| matches!(c, '"' | '\''))
        .and_then(|q| line.find(q));
    let ends_value = |c: char| c.is_whitespace() || ",;&\"'<>)]}{[|".contains(c);
    let end = quoted.unwrap_or_else(|| line.find(ends_value).unwrap_or(line.len()));
    let value = line[..end].trim_end_matches('\\');
    // where a value can end early: the first few, so a line of escapes costs little
    let early = WRITTEN
        .find_iter(value)
        .take(if quoted.is_some() { 0 } else { 3 });
    early.map(|m| m.start()).chain([value.len()]).any(|end| {
        let written = format!("{}{}", &gap[before.len()..], &value[..end]);
        // as it stands, and read up to four deep
        successors(Some(written), |v| v.contains('\\').then(|| decode_json(v)))
            .take(5)
            .any(|v| dets.on_allowlist(v.trim_end()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Enc;

    fn dets(layer: crate::config::Layer) -> Detectors {
        let common = crate::setup::Common {
            layer,
            ..Default::default()
        };
        crate::setup::prepare(&common).unwrap().dets
    }

    fn places_with(dets: &Detectors, text: &[u8]) -> Vec<String> {
        let mut c = ToCheck::default();
        c.scan(dets, Source::Bytes(text), "", &|| "f".into())
            .unwrap();
        c.lines()
    }

    fn places(text: &[u8]) -> Vec<String> {
        places_with(&dets(Default::default()), text)
    }

    #[test]
    fn a_value_on_the_allowlist_is_passed_over() {
        let allowlist = ["admin", "Ann Lee", r"CORP\nick", "jos\u{e9}", "+4412345"];
        let dets = dets(crate::config::Layer {
            allowlist: allowlist.map(String::from).to_vec(),
            ..Default::default()
        });
        for text in [
            "user=admin x",
            "Login: 'ADMIN', password=\nadmin",
            r#"{"log":"user=admin\nretry"}"#,
            r#"{"log":"{\"log\":\"login:\\tadmin\\nretry\"}"}"#,
            r#"{"user":"admin\n"}"#,
            r#"{\"user\":\"admin\"}"#,
            "user=\"Ann Lee\"",
            r"user=CORP\nick x",
            r#"{"user":"corp\\nick"}"#,
            r#"{"user":"jos\u00e9","login":"jos\u00e9"}"#,
            "user=+4412345",
        ] {
            assert_eq!(
                places_with(&dets, text.as_bytes()),
                [] as [&str; 0],
                "{text}"
            );
        }
        for text in [
            "user=admin2",
            "user=admin.x",
            "user=\"admin abc7x\"",
            r#"{"log":"password:\tadmin!abc7x"}"#,
            r"user=CORP\abc7x",
            r"user=admin\abc7x",
            "user=-admin",
            "user=admin<LOGIN_1>x",
            "user=Ann",
        ] {
            let want = ["user", "password"][usize::from(text.contains("password"))];
            let want = format!("f line 1: check after \"{want}\"");
            assert_eq!(places_with(&dets, text.as_bytes()), [want], "{text}");
        }
    }

    #[test]
    fn the_key_words_of_a_detector_that_is_off_are_passed_over() {
        let text = KEYS.split(' ').map(|k| format!("{k}=abc7x\n"));
        let text = text.collect::<String>();
        for (off, lines) in [("login", 1..=9), ("credential", 10..=12)] {
            let dets = dets(crate::config::Layer {
                disable: vec![off.into()],
                ..Default::default()
            });
            let found = places_with(&dets, text.as_bytes());
            assert_eq!(found.len(), lines.clone().count(), "{found:?}");
            for (place, line) in found.iter().zip(lines) {
                assert!(place.starts_with(&format!("f line {line}:")), "{found:?}");
            }
        }
    }

    #[test]
    fn what_was_not_replaced_after_a_key_word_is_flagged() {
        for (text, line, key) in [
            (r#"{"log":"password:\tabc7x"}"#, 1, "password"),
            (r#"{"log":"password:\nabc7x"}"#, 1, "password"),
            (r#"{"log":"{\"m\":\"PWD:\\r\\nabc7x\"}"}"#, 1, "pwd"),
            (r#"{"log":"hello\nlogin:\tabc7x"}"#, 1, "login"),
            ("a\nPassword:\nabc7x\n", 2, "password"),
            ("a\r\n\r\nApi-Key =\r\n  abc7x\r\n", 3, "api-key"),
            ("password=\"\"abc7x", 1, "password"),
            ("password=\"\" + abc7x", 1, "password"),
            ("password=\"\" + \"abc7x\"", 1, "password"),
            // replaced only in part
            (r"password:\t<LOGIN_1>!kobz2024q", 1, "password"),
            ("db_secret=<DEV0001.HOST_1>x7", 1, "secret"),
            ("user=ab<LOGIN_1> x", 1, "user"),
        ] {
            let want = format!("f line {line}: check after \"{key}\"");
            assert_eq!(places(text.as_bytes()), [want], "{text}");
        }
    }

    #[test]
    fn a_key_word_that_was_itself_replaced_is_still_one() {
        let mut vault = Vault::new();
        let mut token = |original: &str| {
            let id = vault.resolve_plain("credential", "SECRET", original, true);
            vault.entries[id as usize].token.to_string()
        };
        let [password, login, signed, address, key, api] = [
            "password",
            "Login",
            "Token:",
            "https://x/login",
            "KEY",
            "api",
        ]
        .map(&mut token);
        let of = |text: &str| {
            let mut c = ToCheck::new(&vault);
            let src = Source::Bytes(text.as_bytes());
            c.scan(&dets(Default::default()), src, "", &|| "f".into())
                .unwrap();
            c.lines()
        };
        for (text, named) in [
            (format!(r#"{{"log":"{password}:\tabc7x"}}"#), &password),
            (format!("{password}:\nabc7x"), &password),
            (format!("{password}=\"\" + \"abc7x\""), &password),
            (format!("{{\"{login}\" : \"\" + abc7x"), &login),
            (format!(r"\n{login}:\tabc7x"), &login),
            // the sign went with the word
            (format!(r"{signed}\tabc7x"), &signed),
            (format!("{signed}\nabc7x"), &signed),
            (format!("X-api-{key}:\nabc7x"), &key),
            (format!("X-{api}-Key:\nabc7x"), &format!("{api}-Key")),
        ] {
            let want = format!("f line 1: check after \"{named}\"");
            assert_eq!(of(&text), [want], "{text}");
        }
        for text in [
            format!("password={password}, token={signed} {password}={login}"),
            format!("{password}: none {login}=- ok"),
            format!("{address}: 404 abc7x, {key}: abc7x, {api}=abc7x"),
            format!("last_{login}:\nabc7x"),
            signed.clone(),
        ] {
            assert_eq!(of(&text), [] as [&str; 0], "{text}");
        }
        // a token that took its sign, wherever a block ends
        for at in BLOCK as usize - AROUND - 15..BLOCK as usize - AROUND + 5 {
            let text = format!("{}{signed}\nabc7x", ".".repeat(at));
            assert_eq!(of(&text).len(), 1, "{at}");
        }
    }

    #[test]
    fn a_dash_for_an_empty_value_is_no_place() {
        for text in [
            "user=- method=GET path=/x",
            "user: - action: view",
            "token=-\tua=curl",
            "password=+ user=<LOGIN_1>",
            "password: # set by the installer",
            "user=-- GET /x",
            "user=-\nGET /x",
            "user=\"-\" GET /x",
            "user='-' \"GET /x\"",
            r#"{"log":"user=-\tmethod GET"}"#,
            r#"{"log":"user=\"-\" GET /x"}"#,
            "Login:\u{a0}- closed",
        ] {
            assert_eq!(places(text.as_bytes()), [] as [&str; 0], "{text}");
        }
        for text in [
            "user=-abc7x",
            "user=+4412345",
            "user:\n- abc7x",
            r#"{"log":"user:\n- abc7x"}"#,
            "user=\"\" + \"abc7x\"",
            "user=\"-\" + \"abc7x\"",
            "user=\"- abc7x\"",
        ] {
            let want = ["f line 1: check after \"user\""];
            assert_eq!(places(text.as_bytes()), want, "{text}");
        }
    }

    #[test]
    fn a_blank_of_any_script_at_the_sign_is_passed_over() {
        let blanks = "\u{a0} \u{202f} \u{2009} \u{3000} \u{b} \u{c} \u{2028} \u{85} \u{200b} \u{feff} \
            &nbsp; &#160; &#xA0; &thinsp; \\u00a0 \\u202f \\u3000 \\t";
        for b in blanks.split(' ') {
            for text in [
                format!("Password:{b}abc7x"),
                format!("Password{b}: abc7x"),
                format!("\"Password{b}{b}\"{b}={b}\"{b}abc7x"),
            ] {
                let want = ["f line 1: check after \"password\""];
                assert_eq!(places(text.as_bytes()), want, "{text:?}");
            }
            for text in [
                format!("Password{b}:{b}<SECRET_1>"),
                format!("Password:{b}none"),
                format!("Password:{b}\n\nThe next paragraph."),
                format!("<b>Password:{b}</b>"),
            ] {
                assert_eq!(places(text.as_bytes()), [] as [&str; 0], "{text:?}");
            }
        }
        // in an older encoding, a file that is not UTF-8
        let want = ["f line 1: check after \"password\""];
        for text in [&b"Password\xa0: abc7x"[..], b"Password:\xa0abc7x"] {
            assert_eq!(places(text), want);
        }
    }

    #[test]
    fn what_is_replaced_empty_or_a_placeholder_is_not() {
        for text in [
            "password=<SECRET_1>, user: \"<LOGIN_1>\"; login='<LOGIN_2>'.",
            "login failed for user=<LOGIN_1>. Password:\\t<SECRET_1>\\nretry",
            "token=<IP_1>:<PORT_2>",
            "password: none token=NULL secret: **** login: 2026-12-24 10:00 user: 10:15:01",
            "{\"password\": \"\", \"user\": {\"id\": 5}, \"token\": []}",
            "password=\nport=8080\nuser:\n  name: x\nPASSWORD=\"\"\n#PORT = 21",
            "Password:\n\nThe next paragraph.\nUser:",
            "<label>Password:</label><input value=\"Token:\" class=\"x\">",
            // no key word, no sign, or the end of another word
            "password abc7x, last_login=\nabc7x, pass:\nabc7x",
        ] {
            assert_eq!(places(text.as_bytes()), [] as [&str; 0], "{text}");
        }
    }

    #[test]
    fn a_place_is_found_wherever_a_block_ends_and_in_every_encoding() {
        let block = BLOCK as usize;
        for at in (block - 30..block + 5).chain([block - AROUND - 5, block - AROUND, 3 * block]) {
            let mut t = b"line\n".repeat(at / 5);
            t.resize(at, b'.');
            t.extend_from_slice(b" password:\nabc7x\n");
            let want = format!("f line {}: check after \"password\"", at / 5 + 1);
            assert_eq!(places(&t), [want], "{at}");
        }
        let text = "\u{e9}\npassword:\n\u{e9}t\u{e9}7";
        for enc in [Enc::Cp1252, Enc::Utf8Sig, Enc::Utf16Le, Enc::Utf16Be] {
            let mut b = enc.bom().to_vec();
            crate::encoding::encode(enc, text, &mut b).unwrap();
            assert_eq!(
                places(&b),
                ["f line 2: check after \"password\""],
                "{enc:?}"
            );
        }
    }

    #[test]
    fn ten_places_of_a_file_are_listed_and_the_rest_counted_by_file() {
        let dets = dets(Default::default());
        let mut c = ToCheck::default();
        let mut scan = |file: &str, n: usize| {
            let text = "pwd:\nabc7x\n".repeat(n);
            c.scan(&dets, Source::Bytes(text.as_bytes()), "", &|| file.into())
                .unwrap();
            (c.count, c.lines())
        };
        let (_, lines) = scan("d.log", 1);
        assert_eq!(lines, ["d.log line 1: check after \"pwd\""]);
        scan("c.log", 11);
        scan("b.log", 10);
        scan("none.log", 0);
        // one line many times hides no other file
        let (count, lines) = scan("a.log", 544);
        assert_eq!((count, lines.len()), (566, 11 + 10 + 11 + 1));
        assert_eq!(lines[9], "a.log line 19: check after \"pwd\"");
        assert_eq!(lines[10], "a.log: 534 more places");
        assert_eq!(lines[20], "b.log line 19: check after \"pwd\"");
        assert_eq!(lines[31], "c.log: 1 more place");
        assert_eq!(lines[32], "d.log line 1: check after \"pwd\"");
        // 200 lines in all, whole files, whatever order they come in
        for i in (0..300).rev() {
            scan(&format!("e{i:03}.log"), 1);
        }
        let (count, lines) = scan("dd.log", 20);
        assert_eq!((count, lines.len()), (886, SHOWN + 1));
        assert_eq!(lines[43], "dd.log: 10 more places");
        assert_eq!(lines[SHOWN - 1], "e155.log line 1: check after \"pwd\"");
        let rest = "144 more place(s) to check in 144 more file(s), not listed here";
        assert_eq!(lines[SHOWN], rest);
        // a file whose lines do not all fit is counted with those not shown
        let mut c = ToCheck::default();
        for i in 0..201 {
            let text = "pwd:\nabc7x\n".repeat(1 + usize::from(i == 199));
            c.scan(&dets, Source::Bytes(text.as_bytes()), "", &|| {
                format!("{i:03}")
            })
            .unwrap();
        }
        let lines = c.lines();
        assert_eq!(lines.len(), 200);
        let rest = "3 more place(s) to check in 2 more file(s), not listed here";
        assert_eq!(lines[199], rest);
    }

    #[test]
    fn a_place_can_be_numbered_by_packet() {
        let filler = "ip a > b\n".repeat(BLOCK as usize / 9 + 200);
        let text = format!(
            "# WARNING: x\n# packet 1 ts=1\n{filler}password:\nabc7x\n# packet 2 ts=2\npwd:\nabc7x\n"
        );
        let mut c = ToCheck::default();
        let src = Source::Bytes(text.as_bytes());
        c.scan(&dets(Default::default()), src, "# packet ", &|| "f".into())
            .unwrap();
        let want = [
            "f line 1: check after \"password\"",
            "f line 2: check after \"pwd\"",
        ];
        assert_eq!(c.lines(), want);
    }

    /// The key words here are those of the two detectors: each is found by one of them.
    #[test]
    fn the_key_words_are_those_of_the_detectors() {
        let prep = crate::setup::prepare(&crate::setup::Common::default()).unwrap();
        let engine = crate::engine::Engine {
            dets: &prep.dets,
            known: vec![],
            structured: false,
            dns: None,
        };
        for key in KEYS.split(' ') {
            let mut uses = crate::engine::Uses::default();
            let (_, found) = engine.whole(None, &format!("{key}=abc7x"), false, &[], &mut uses);
            assert_eq!(found.len(), 1, "{key}");
        }
    }
}
