//! Character rules the tool owns (spec 4.2): the pinned Unicode 15.0 sets from
//! `chartab.rs`, Python-compatible case folding, and ASCII helpers.

use std::borrow::Cow;

use crate::chartab;

fn in_ranges(ranges: &[(u32, u32)], c: char) -> bool {
    let cp = c as u32;
    ranges
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Python 3.12's `\w` for text: letters, numbers and underscore.
pub fn is_word(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '_';
    }
    in_ranges(chartab::WORD, c)
}

/// Python 3.12's `\d` for text: decimal digits of any script.
pub fn is_digit(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    in_ranges(chartab::DIGIT, c)
}

/// Python 3.12's `\s` for text (includes U+001C to U+001F).
pub fn is_space(c: char) -> bool {
    in_ranges(chartab::SPACE, c)
}

/// Python's `str.isalnum()`, which is `\w` without the underscore.
pub fn is_alnum(c: char) -> bool {
    c != '_' && is_word(c)
}

/// The body of a regex character class (no brackets) listing the given ranges.
pub fn class_body(ranges: &[(u32, u32)]) -> String {
    let mut s = String::new();
    for &(lo, hi) in ranges {
        if lo == hi {
            s.push_str(&format!("\\x{{{lo:X}}}"));
        } else {
            s.push_str(&format!("\\x{{{lo:X}}}-\\x{{{hi:X}}}"));
        }
    }
    s
}

pub fn digit_class() -> String {
    format!("[{}]", class_body(chartab::DIGIT))
}

pub fn space_class_body() -> String {
    class_body(chartab::SPACE)
}

/// Python's `str.casefold()`, from the pinned table.
pub fn casefold(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        if s.bytes().any(|b| b.is_ascii_uppercase()) {
            return Cow::Owned(s.to_ascii_lowercase());
        }
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
            continue;
        }
        match chartab::CASEFOLD.binary_search_by_key(&(c as u32), |&(cp, _)| cp) {
            Ok(i) => out.push_str(chartab::CASEFOLD[i].1),
            Err(_) => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// Append the matching fold of `c`: Python's `casefold` from the pinned table, except
/// that U+0130 and U+0131 fold to `i`, as Python's `re.IGNORECASE` matches them with
/// `i`. Two texts with equal folds match each other (spec 4.4, 5.7).
fn push_match_fold(c: char, out: &mut String) {
    if c.is_ascii() {
        out.push(c.to_ascii_lowercase());
        return;
    }
    if c == '\u{130}' || c == '\u{131}' {
        out.push('i');
        return;
    }
    match chartab::CASEFOLD.binary_search_by_key(&(c as u32), |&(cp, _)| cp) {
        Ok(i) => out.push_str(chartab::CASEFOLD[i].1),
        Err(_) => out.push(c),
    }
}

/// The matching fold of `s` (see `push_match_fold`). Literals and known values that
/// ignore case are compared by this fold, so a non-ASCII letter matches in any case.
pub fn match_fold(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        return casefold(s);
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        push_match_fold(c, &mut out);
    }
    Cow::Owned(out)
}

/// True when `a` and `b` have the same matching fold.
pub fn fold_eq(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(b);
    }
    match_fold(a) == match_fold(b)
}

/// The matching fold of `s[from..to]`, with a way back from a position in the fold to
/// the position in `s`. Searching the fold with an automaton built from folded
/// literals (ASCII case ignored) finds every case of every literal, linear in the text.
pub struct FoldView<'a> {
    pub text: Cow<'a, str>,
    from: usize,
    /// One mark per source character whose fold has another byte length or more than
    /// one character:
    /// (start in the fold, fold length, start in the source, source length).
    marks: Vec<(u32, u32, u32, u32)>,
}

impl<'a> FoldView<'a> {
    /// An ASCII range is used as it is (an automaton that ignores ASCII case needs no
    /// fold); any other range is folded.
    pub fn new(s: &'a str, from: usize, to: usize) -> Self {
        let part = &s[from..to];
        if part.is_ascii() {
            return FoldView {
                text: Cow::Borrowed(part),
                from,
                marks: Vec::new(),
            };
        }
        let mut text = String::with_capacity(part.len());
        let mut marks = Vec::new();
        for (i, c) in part.char_indices() {
            let f = text.len();
            push_match_fold(c, &mut text);
            let flen = text.len() - f;
            // a fold of another length, or of several characters, breaks the 1:1 map
            if flen != c.len_utf8() || text[f..].chars().nth(1).is_some() {
                marks.push((f as u32, flen as u32, i as u32, c.len_utf8() as u32));
            }
        }
        FoldView {
            text: Cow::Owned(text),
            from,
            marks,
        }
    }

    /// The source position of fold position `f`, when `f` is the start of a source
    /// character's fold or the end of the fold; `None` inside one character's fold.
    pub fn source(&self, f: usize) -> Option<usize> {
        if !self.text.is_char_boundary(f) {
            return None;
        }
        let f32 = f as u32;
        let k = self.marks.partition_point(|m| m.0 <= f32);
        let rel = match k.checked_sub(1).map(|j| self.marks[j]) {
            None => f32,
            Some((fs, _, ss, _)) if fs == f32 => ss,
            Some((fs, fl, _, _)) if f32 < fs + fl => return None,
            Some((fs, fl, ss, sl)) => ss + sl + (f32 - fs - fl),
        };
        Some(self.from + rel as usize)
    }
}

/// A regex fragment matching one ASCII letter in any case, as Python's `re.IGNORECASE`
/// does: it also accepts U+0130 and U+0131 for i, U+017F for s and U+212A for k.
pub fn ci_letter(c: char) -> String {
    let l = c.to_ascii_lowercase();
    let u = c.to_ascii_uppercase();
    match l {
        'i' => "[iI\\x{130}\\x{131}]".to_string(),
        's' => "[sS\\x{17F}]".to_string(),
        'k' => "[kK\\x{212A}]".to_string(),
        _ if l.is_ascii_alphabetic() => format!("[{l}{u}]"),
        _ => regex::escape(&c.to_string()),
    }
}

/// A case-insensitive regex for an ASCII literal, widened as `ci_letter` explains.
pub fn ci_literal(lit: &str) -> String {
    lit.chars().map(ci_letter).collect()
}

/// The extra characters Python's `re.IGNORECASE` lets an ASCII letter class match.
pub const CI_EXTRA: &str = "\\x{130}\\x{131}\\x{17F}\\x{212A}";

/// The previous char before byte offset `i`, if any.
pub fn char_before(s: &str, i: usize) -> Option<char> {
    s[..i].chars().next_back()
}

/// The char at byte offset `i`, if any.
pub fn char_at(s: &str, i: usize) -> Option<char> {
    s[i..].chars().next()
}

/// Largest char boundary at or below `i`.
pub fn floor_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_follow_python_312() {
        assert!(is_word('\u{00e9}'));
        assert!(!is_word('\u{0301}'));
        assert!(!is_word('\u{200d}'));
        assert!(is_digit('\u{0661}'));
        assert!(!is_digit('\u{00b2}'));
        assert!(is_space('\u{001c}'));
        assert!(is_space('\u{3000}'));
        // added after Unicode 15.0: belongs to no set
        assert!(!is_word('\u{2ebf0}'));
    }

    #[test]
    fn casefold_matches_python() {
        assert_eq!(casefold("Stra\u{00df}e"), "strasse");
        assert_eq!(casefold("\u{017f}rv.EXAMPLE.com"), "srv.example.com");
        assert_eq!(casefold("\u{212a}"), "k");
        assert_eq!(casefold("abc"), "abc");
    }

    #[test]
    fn fold_view_maps_back_to_the_source() {
        let s = "x M\u{dc}LLER \u{212a}ern Stra\u{df}e";
        let v = FoldView::new(s, 1, s.len());
        assert_eq!(v.text, " m\u{fc}ller kern strasse");
        let at = v.text.find("kern").unwrap();
        assert_eq!(
            &s[v.source(at).unwrap()..v.source(at + 4).unwrap()],
            "\u{212a}ern"
        );
        let ss = v.text.find("ss").unwrap();
        assert_eq!(v.source(ss + 1), None);
        assert_eq!(
            &s[v.source(ss).unwrap()..v.source(ss + 3).unwrap()],
            "\u{df}e"
        );
        assert_eq!(v.source(v.text.len()), Some(s.len()));
        assert!(fold_eq("M\u{dc}ller-Werk", "m\u{fc}LLER-werk"));
        assert!(fold_eq("\u{130}d", "id"));
        assert!(!fold_eq("m\u{fc}ller", "muller"));
    }
}
