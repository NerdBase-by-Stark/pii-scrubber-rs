//! Ruling R39: a login or credential that is hidden together with escaped text after it
//! (`user=ann\nreason=x`, `login=ann\u0026next=/home`) is learned without that text too, so
//! that it is hidden wherever it stands alone.
//!
//! Where nothing shows JSON, a backslash and a letter can belong to the value, as in
//! `CORP\nick` or `src\new`. The part before one is learned when what follows shows that it
//! is an escape, and otherwise only when that part does not look like the name of a domain
//! or a folder, or a plain word: such a word would be replaced all over the tree.
//!
//! Ruling R40 (a): a value with a sign after it that ends a sentence (`user=ann.`) is learned
//! without the sign too, by the same rules.

use std::borrow::Cow;

use crate::detect::Ends;
use crate::jsontext::DEPTH;
use crate::spelling;
use crate::text;

/// Key words that show an escape before them although a colon ends them, which a login may
/// have after it as well (`CORP\nick: denied`). `user` is left out: `CORP\tuser: denied`.
const KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "api-key",
    "apikey",
    "community",
    "username",
    "login",
];

/// What may stand right after a value and end the sentence it is in, alone or several together.
const SIGNS: &[char] = &['.', ':', '!', '?', '\u{2026}', '。', '！', '？', '：'];

/// The longest name a Windows domain has.
const DOMAIN_MAX: usize = 15;

/// Where a value may end.
#[derive(Clone, Copy)]
struct Break {
    at: usize,
    /// Where the text after it starts.
    next: usize,
    /// What may be letters of the value: the `n` of `\n`, the `u0026` of `\u0026`.
    letters: usize,
}

/// Does `c` end a value without quotes?
fn ends(c: char) -> bool {
    Ends::KEY_VALUE.always(c) || Ends::KEY_VALUE.unescaped.contains(c)
}

/// The first white space, control character or delimiter in `value[from..]`, as itself or
/// written as an escape behind any number of backslashes. The backslash of a quote that stands
/// right after the value (`\"user=ann\"`) is one, though the quote is not in it.
fn next_break(value: &str, from: usize, after: &str) -> Option<Break> {
    let mut i = from;
    while let Some(c) = value[i..].chars().next() {
        if c != '\\' {
            let next = i + c.len_utf8();
            if ends(c) {
                return Some(Break {
                    at: i,
                    next,
                    letters: 0,
                });
            }
            i = next;
            continue;
        }
        let run = value.len() - i - value[i..].trim_start_matches('\\').len();
        let last = i + run - 1;
        if last + 1 == value.len() && after.starts_with(['"', '\'']) {
            return Some(Break {
                at: i,
                next: value.len(),
                letters: 0,
            });
        }
        let Some((d, len)) = spelling::json_unit(&value[last..]) else {
            i = last + 1;
            continue;
        };
        if ends(d) {
            let letter = value.as_bytes()[last + 1].is_ascii_alphabetic();
            return Some(Break {
                at: i,
                next: last + len,
                letters: if letter { len - 1 } else { 0 },
            });
        }
        i = last + len;
    }
    None
}

/// Does the text show that `b` is an escape, and no backslash of the value with the letters
/// after it? `rest` is what follows up to the next one, and `after` what follows the value
/// when `rest` is the last of it.
fn is_escape(value: &str, b: &Break, rest: &str, after: &str) -> bool {
    let digits = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
    match b.letters {
        0 => true,
        // the account `u` and a number (`CORP\u0026431`); one of four digits only after a name
        // written as most domains are
        5 => {
            !digits(&value[b.next - 4..b.next])
                || !digits(rest)
                || rest.is_empty() && has_lower(&value[..b.at])
        }
        1 => {
            crate::engine::is_separator(rest)
                || rest.contains('=')
                || after.trim_start_matches([' ', '\t']).starts_with('=')
                || rest.strip_suffix(':').is_some_and(is_key)
        }
        _ => true,
    }
}

fn is_key(word: &str) -> bool {
    KEYS.iter().any(|w| w.eq_ignore_ascii_case(word))
}

fn has_lower(s: &str) -> bool {
    s.contains(|c: char| c.is_ascii_lowercase())
}

/// Could `part` be the name of a domain or a folder, or a word? A login with a digit is not
/// one unless it has no lower-case letter (`AD01`).
fn is_word(part: &str, login: bool) -> bool {
    let name = |c: char| !c.is_ascii() || c.is_ascii_alphanumeric() || "._-".contains(c);
    let digit = part.contains(|c: char| c.is_ascii_digit());
    part.chars().all(name)
        && part.split('.').all(|l| l.chars().count() <= DOMAIN_MAX)
        && (!digit || login && !has_lower(part))
}

fn is_drive(part: &str) -> bool {
    matches!(part.as_bytes(), [d, b':'] if d.is_ascii_alphabetic())
}

/// Can `head` be learned although what follows it may be part of the value?
fn stands_alone(head: &str, login: bool) -> bool {
    if head.starts_with(['\\', '.', '~', '%', '/']) {
        return false;
    }
    let parts: Vec<&str> = head.split('\\').filter(|p| !p.is_empty()).collect();
    !is_drive(parts[0]) && (login && parts.len() == 2 || parts.iter().any(|p| !is_word(p, login)))
}

/// `value` as a text without escapes says it, but for those of white space, control characters
/// and delimiters: its characters that are written as escapes (`\u0062`, `\/`) as themselves,
/// and one backslash for each run of them, which a text inside other strings doubles again
/// and again. Those that `value` begins with stay (`\\srv`).
fn plain(value: &str) -> Cow<'_, str> {
    if !value.contains("\\\\") && spelling::next_wide(value).is_none() {
        return value.into();
    }
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(k) = rest.find('\\') {
        let run = rest.len() - k - rest[k..].trim_start_matches('\\').len();
        let last = k + run - 1;
        out.push_str(&rest[..k]);
        match spelling::json_unit(&rest[last..]) {
            Some((c, n)) if (n > 2 || c == '/') && !ends(c) => {
                if run > 1 && run % 2 == 1 {
                    // the last one is the escape's, and those before it are doubled
                    out.push('\\');
                }
                out.push(c);
                rest = &rest[last + n..];
            }
            _ => {
                out.push_str(if out.is_empty() {
                    &rest[k..=last]
                } else {
                    "\\"
                });
                rest = &rest[last + 1..];
            }
        }
    }
    out.push_str(rest);
    out.into()
}

/// `value`, which stands without quotes, without the signs at its end that end a sentence, when
/// it has any and a name is left. One character names nobody, and a key word (`user: password: x`)
/// would be replaced all over the tree.
pub fn without_signs(value: &str) -> Option<&str> {
    let v = value.trim_end_matches(SIGNS);
    let key = is_key(v) || v.eq_ignore_ascii_case("user");
    (v.len() < value.len() && v.chars().nth(1).is_some() && !key).then_some(v)
}

/// The parts of `value`, which stands without quotes, that are learned beside the whole of it:
/// what stands before the first escape in it, and before the second where the first may be
/// the value's own; each also without the signs that end a sentence. `after` is the text after
/// the value. A part of one character names
/// nobody, and a drive letter is none.
pub fn heads(value: &str, after: &str, login: bool) -> Vec<String> {
    let mut value = Cow::Borrowed(value);
    // an escape may be written with escapes itself (`\u005cu0026`)
    for _ in 0..DEPTH {
        let read = plain(&value);
        if read == value {
            break;
        }
        value = read.into_owned().into();
    }
    let value = value.as_ref();
    let mut out = Vec::new();
    let mut next = next_break(value, 0, after);
    for _ in 0..2 {
        let Some(b) = next.filter(|b| b.at > 0) else {
            break;
        };
        let head = &value[..b.at];
        next = next_break(value, b.next, after);
        let rest = &value[b.next..next.map_or(value.len(), |n| n.at)];
        let sure = is_escape(value, &b, rest, if next.is_none() { after } else { "" });
        if head.chars().nth(1).is_some() && !is_drive(head) && (sure || stands_alone(head, login)) {
            out.push(head.to_string());
            let bare = without_signs(head).filter(|h| sure || stands_alone(h, login));
            out.extend(bare.map(str::to_string));
        }
        if sure {
            break;
        }
    }
    out
}

/// `value`, which stands in quotes, without the line breaks and other blanks at its end, when
/// one of them is not a plain space: `ann` for `"ann\n"`.
pub fn without_blanks(value: &str) -> Option<&str> {
    let blank = |c: char| text::is_space(c) || c < ' ';
    let mut end = value.len();
    let mut any = false;
    loop {
        let v = value[..end].trim_end_matches(' ');
        let escape = spelling::escape_before(v, v.len()).filter(|e| blank(e.0) && e.1 != 7);
        let cut = match escape {
            Some((_, n)) => v[..v.len() - n].trim_end_matches('\\'),
            None => v.trim_end_matches(blank),
        };
        if cut.len() == v.len() {
            return (any && !v.is_empty()).then_some(v);
        }
        any = true;
        end = cut.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_part_before_an_escape_is_learned_unless_it_may_be_a_domain_or_a_word() {
        let of = |v, login| heads(v, " ok", login);
        // (value, as a login, as a password)
        let table: &[(&str, &[&str], &[&str])] = &[
            ("ann", &[], &[]),
            (r"CORP\jdoe77", &[], &[]),
            // what follows shows the escape
            (r"ann\nreason=x", &["ann"], &["ann"]),
            (r"ann\\\\nreason=x", &["ann"], &["ann"]),
            (r"ann\r\nretry", &["ann"], &["ann"]),
            (r"ann\n", &["ann"], &["ann"]),
            (r"ann\npassword:", &["ann"], &["ann"]),
            (r"ann\u0026page=2", &["ann"], &["ann"]),
            (r"ann\u000aretry", &["ann"], &["ann"]),
            (r"ann\u0026", &["ann"], &["ann"]),
            ("ann&page=2", &["ann"], &["ann"]),
            (r#"ann\"x"#, &["ann"], &["ann"]),
            (
                r"CORP\jdoe77\nreason=x",
                &[r"CORP\jdoe77"],
                &[r"CORP\jdoe77"],
            ),
            (
                r"CORP\nickt77\nreason=x",
                &[r"CORP\nickt77"],
                &[r"CORP\nickt77"],
            ),
            // nothing tells which it is, and the part may be a word
            (r"CORP\nickt77", &[], &[]),
            (r"corp\tomt77:", &[], &[]),
            (r"corp.example.org\nick", &[], &[]),
            (r"CORP\u0026431", &[], &[]),
            (r"CORP\u0026", &[], &[]),
            (r"ann\nretry", &[], &[]),
            (r"src\new", &[], &[]),
            (r"C:\new", &[], &[]),
            (r"C:\nkey=1", &[], &[]),
            (r"C:\Users\ann7\new", &[], &[]),
            (r"AD01\tomt77", &[], &["AD01"]),
            // or not
            (r"quillon58\nretry", &["quillon58"], &["quillon58"]),
            (r"o.k@x\nretry", &["o.k@x"], &["o.k@x"]),
            (
                r"Zcd9\nqLm4x\nretry",
                &["Zcd9", r"Zcd9\nqLm4x"],
                &["Zcd9", r"Zcd9\nqLm4x"],
            ),
            (r"CORP\nick\tomorrow", &[r"CORP\nick"], &[]),
            // written with escapes itself
            (
                r"J\\u00fcrgen5\nretry",
                &["J\u{fc}rgen5"],
                &["J\u{fc}rgen5"],
            ),
            (
                r"CORP\\\\nickt77\\\\nreason=x",
                &[r"CORP\nickt77"],
                &[r"CORP\nickt77"],
            ),
            (r"\\srv\\x\\nreason=x", &[r"\\srv\x"], &[r"\\srv\x"]),
            (r"\u0061nn7\u005cu0026x=1", &["ann7"], &["ann7"]),
            (r"ann7\\u0\u003026x=1\u0026y", &["ann7"], &["ann7"]),
            (r"ann7\\\u00750026x=1", &["ann7"], &["ann7"]),
            // a sign that ends a sentence, before the escape
            (r"ann.\nreason=x", &["ann.", "ann"], &["ann.", "ann"]),
            (r"ann?!\n", &["ann?!", "ann"], &["ann?!", "ann"]),
            (
                r"quillon58:\nretry",
                &["quillon58:", "quillon58"],
                &["quillon58:", "quillon58"],
            ),
            // the part without it may be a word or a domain
            (r"hello!\nretry", &["hello!"], &["hello!"]),
            (r"CORP:\nick", &["CORP:"], &["CORP:"]),
            (r"ann.\nretry", &[], &[]),
            // no part at all
            (r"a\u0026b", &[], &[]),
            (r"\nreason=x\ny=z", &[], &[]),
            ("&x=1", &[], &[]),
        ];
        for (v, login, secret) in table {
            assert_eq!(of(v, true), *login, "login {v}");
            assert_eq!(of(v, false), *secret, "password {v}");
        }
        assert_eq!(heads(r"ann\nreason", " = x", true), ["ann"]);
        assert_eq!(heads(r"ann\", "\" ok", true), ["ann"]);
        assert!(heads(r"CORP\", " ok", true).is_empty());
    }

    #[test]
    fn a_value_is_learned_without_the_signs_that_end_a_sentence() {
        for (v, want) in [
            ("ann.", Some("ann")),
            ("ann:", Some("ann")),
            ("ann?!...", Some("ann")),
            ("ann\u{2026}", Some("ann")),
            ("田中。", Some("田中")),
            ("J.Doe.", Some("J.Doe")),
            (r"CORP\ann.", Some(r"CORP\ann")),
            ("ann", None),
            ("...", None),
            // a drive, a single character, and a key word
            ("C:", None),
            ("x.", None),
            ("password:", None),
            ("User.", None),
        ] {
            assert_eq!(without_signs(v), want, "{v}");
        }
    }

    #[test]
    fn a_long_value_gives_two_parts_at_most() {
        let v = r"a1\nb".repeat(50_000);
        assert_eq!(heads(&v, "", true), ["a1", r"a1\nba1"]);
    }

    #[test]
    fn a_value_in_quotes_is_learned_without_the_line_break_at_its_end() {
        for (v, want) in [
            ("ann", None),
            ("ann ", None),
            ("ann\n", Some("ann")),
            (r"ann\n", Some("ann")),
            (r"ann \\r\\n \t", Some("ann")),
            (r"ann\u000a", Some("ann")),
            (r"ann\u0026", None),
            (r"CORP\nick", None),
            (r"\n", None),
        ] {
            assert_eq!(without_blanks(v), want, "{v}");
        }
    }
}
