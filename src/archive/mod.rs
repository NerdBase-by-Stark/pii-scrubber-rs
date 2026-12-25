//! Archives (spec 9.5, chunk C4): zip, tar and its compressed forms, and single-file
//! gz, bz2 and xz. This module knows the formats: reading members (`read`), writing
//! repacks (`write`) and checking an archive found in a target (`check`). How a run
//! scrubs the members of an archive is in `run::archives`.

pub mod check;
pub mod codec;
#[cfg(test)]
mod hidden_tests;
pub mod read;
pub mod rewrite;
mod tarblock;
pub mod write;

pub use codec::Comp;

use crate::names::without_dup;

/// The limits of one extraction (spec 9.1).
pub type Limits = crate::config::ExtractLimits<u64>;

/// Member data up to this size is held in memory; larger members are written to a
/// private scratch file first, so memory stays flat (spec 7.4, 8.4).
pub const HOLD_BYTES: usize = crate::scrub::BLOCK_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Zip,
    Tar(Comp),
    /// One compressed file: `.gz`, `.bz2` or `.xz` that is not a tar.
    Single(Comp),
}

/// The archive format a file name stands for, by its ending in any letter case
/// (spec 9.4): `.tar.gz` is a tar and `.gz` alone a single compressed file. A `.dupN`
/// after it is not the ending (`names::without_dup`).
pub fn format_of(name: &[u8]) -> Option<Format> {
    let low = without_dup(name).to_ascii_lowercase();
    let ends = |e: &str| low.ends_with(e.as_bytes());
    Some(if ends(".zip") {
        Format::Zip
    } else if ends(".tar.gz") || ends(".tgz") {
        Format::Tar(Comp::Gz)
    } else if ends(".tar.bz2") || ends(".tbz2") || ends(".tbz") {
        Format::Tar(Comp::Bz2)
    } else if ends(".tar.xz") || ends(".txz") {
        Format::Tar(Comp::Xz)
    } else if ends(".tar") {
        Format::Tar(Comp::None)
    } else if ends(".gz") {
        Format::Single(Comp::Gz)
    } else if ends(".bz2") {
        Format::Single(Comp::Bz2)
    } else if ends(".xz") {
        Format::Single(Comp::Xz)
    } else {
        return None;
    })
}

/// The name of the file inside a single compressed file: its name without the last
/// `.gz`, `.bz2` or `.xz`, and without a `.dupN` after it.
pub fn inner_name(name: &[u8]) -> Vec<u8> {
    let name = without_dup(name);
    let low = name.to_ascii_lowercase();
    for e in [&b".gz"[..], b".bz2", b".xz"] {
        if low.ends_with(e) {
            return name[..name.len() - e.len()].to_vec();
        }
    }
    name.to_vec()
}

/// A path written with `\` read as `/`, so Windows names are judged too.
fn slashed(p: &[u8]) -> Vec<u8> {
    p.iter()
        .map(|&b| if b == b'\\' { b'/' } else { b })
        .collect()
}

/// Absolute, a network path, or starting with a drive letter (`C:`, `C:/...`, and
/// the drive-relative `C:name`).
fn rooted(n: &[u8]) -> bool {
    n.first() == Some(&b'/') || (n.len() >= 2 && n[0].is_ascii_alphabetic() && n[1] == b':')
}

/// A member name that must not be written into a repack (spec 9.5): empty, holding a
/// NUL, absolute, a network path, a drive letter, or with a `..` part or another part
/// made only of dots and spaces (`dots_only`).
pub fn unsafe_name(name: &[u8]) -> bool {
    let n = slashed(name);
    n.is_empty()
        || n.contains(&0)
        || rooted(&n)
        || n.split(|&b| b == b'/').any(|p| p == b".." || dots_only(p))
}

/// Is this name part, other than `.` and `..`, made only of dots and spaces (`...`,
/// `. .`, a single space)? Windows drops trailing dots and spaces from a name, so such a
/// part is an empty name, `.` or `..` there, and no rule that reads the name as text can
/// say where it leads (routed finding 16).
fn dots_only(part: &[u8]) -> bool {
    !part.is_empty()
        && part != b"."
        && part != b".."
        && part.iter().all(|b| matches!(b, b'.' | b' '))
}

/// A link target that is empty, absolute or leads outside the archive root (spec 9.5).
/// A symbolic link's target is resolved from the folder of the member that holds it. A
/// hard link's target is a member name, which tar programs read from the archive root,
/// so any `..` part in it is refused (audit C4-1 N1). In a symbolic link's target a
/// `..` may only come before every other part: after a part that is itself a link
/// (`s1 -> .`, then `s2 -> s1/..`), it would climb out of where that link leads, which
/// reading the target as text cannot see. A part made only of dots and spaces, other
/// than `.` and `..`, is refused in either kind (`dots_only`).
pub fn unsafe_link(target: &[u8], member: &[u8], hard: bool) -> bool {
    let t = slashed(target);
    if t.is_empty() || t.contains(&0) || rooted(&t) {
        return true;
    }
    let parts = || {
        t.split(|&b| b == b'/')
            .filter(|p| !p.is_empty() && *p != b".")
    };
    if parts().any(dots_only) {
        return true;
    }
    if hard {
        return parts().any(|p| p == b"..");
    }
    if parts().skip_while(|p| *p == b"..").any(|p| p == b"..") {
        return true;
    }
    let m = slashed(member);
    let mut folder: Vec<&[u8]> = m.split(|&b| b == b'/').collect();
    folder.pop();
    let mut depth = 0i64;
    for part in folder.into_iter().chain(t.split(|&b| b == b'/')) {
        match part {
            b"" | b"." => {}
            b".." => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => depth += 1,
        }
    }
    false
}

/// The link members met so far in one archive. A member stored under one of them
/// (`chain -> .` and then `chain/esc -> ..`) is refused: extracting it would go
/// through the link, so the per-member rule for link targets would not hold (audit
/// C4-1 N2). Names are compared the way a file system that ignores case or
/// normalises names would see them (`fold`), so `Chain/esc` or `chain./esc` is under
/// `chain` too (automated review, item 10).
#[derive(Default)]
pub struct Links(Vec<Vec<String>>);

impl Links {
    pub fn add(&mut self, name: &[u8]) {
        self.0.push(folded_parts(name));
    }

    /// Is `name` inside a link member met before?
    pub fn under(&self, name: &[u8]) -> bool {
        let p = folded_parts(name);
        self.0.iter().any(|l| p.len() > l.len() && p.starts_with(l))
    }
}

/// Combining marks in the ranges that hold those of the Latin, Greek and Cyrillic
/// scripts and the general ones.
fn combining(c: char) -> bool {
    matches!(c as u32, 0x0300..=0x036f | 0x1ab0..=0x1aff | 0x1dc0..=0x1dff | 0x20d0..=0x20ff | 0xfe20..=0xfe2f)
}

/// One name part as a file system that ignores case and normalises names could see
/// it, made coarser on purpose, since the check only refuses: trailing dots and
/// spaces dropped (Windows), letters case-folded through lower, upper and lower
/// case again (so `ß`, `ẞ` and `SS` meet), and, with no Unicode tables to normalise by, every run of
/// characters outside ASCII, together with a letter a combining mark follows, read as
/// one wildcard: `café` written precomposed (NFC) or as `e` and a combining accent
/// (NFD) both fold to `caf*`.
pub fn fold(part: &[u8]) -> String {
    let s = String::from_utf8_lossy(part);
    let s = s.trim_end_matches(['.', ' ']);
    let s = s.to_lowercase().to_uppercase().to_lowercase();
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(chars.len());
    for (k, &c) in chars.iter().enumerate() {
        if combining(c) {
            continue;
        }
        let wild = !c.is_ascii() || chars.get(k + 1).is_some_and(|&n| combining(n));
        if wild {
            if !out.ends_with('*') {
                out.push('*');
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The folded parts of a name read with `\` as `/`, without empty and `.` parts.
fn folded_parts(name: &[u8]) -> Vec<String> {
    clean_parts(name).iter().map(|p| fold(p)).collect()
}

/// The parts of a name read with `\` as `/`, without empty and `.` parts.
fn clean_parts(name: &[u8]) -> Vec<Vec<u8>> {
    slashed(name)
        .split(|&b| b == b'/')
        .filter(|p| !p.is_empty() && *p != b".")
        .map(<[u8]>::to_vec)
        .collect()
}

/// The parts of a member name, split at `/`, without empty parts.
pub fn name_parts(name: &[u8]) -> Vec<Vec<u8>> {
    name.split(|&b| b == b'/')
        .filter(|p| !p.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_by_ending() {
        assert_eq!(format_of(b"a.ZIP"), Some(Format::Zip));
        assert_eq!(format_of(b"a.tar.gz"), Some(Format::Tar(Comp::Gz)));
        assert_eq!(format_of(b"a.TGZ"), Some(Format::Tar(Comp::Gz)));
        assert_eq!(format_of(b"a.tbz"), Some(Format::Tar(Comp::Bz2)));
        assert_eq!(format_of(b"a.txz"), Some(Format::Tar(Comp::Xz)));
        assert_eq!(format_of(b"a.tar"), Some(Format::Tar(Comp::None)));
        assert_eq!(format_of(b"a.log.gz"), Some(Format::Single(Comp::Gz)));
        assert_eq!(format_of(b"a.log.bz2"), Some(Format::Single(Comp::Bz2)));
        assert_eq!(format_of(b"a.log.xz"), Some(Format::Single(Comp::Xz)));
        assert_eq!(format_of(b"a.log"), None);
        assert_eq!(inner_name(b"dir/s.log.GZ"), b"dir/s.log");
    }

    #[test]
    fn unsafe_names_and_links() {
        for n in [
            &b"../evil.log"[..],
            b"/abs.log",
            b"C:/drive.log",
            b"C:\\drive2.log",
            b"\\\\server\\share\\unc.log",
            b"a/../../up.log",
            b"",
            b"a\0b",
            b"C:",
            b"C:secret.log",
            b"a:notes.txt",
        ] {
            assert!(unsafe_name(n), "{n:?}");
        }
        for n in [&b"good/ok.log"[..], b"notes:a.txt", b"..x/y", b"./a.log"] {
            assert!(!unsafe_name(n), "{n:?}");
        }
        for hard in [false, true] {
            assert!(unsafe_link(b"/etc/passwd", b"abs-link", hard));
            assert!(unsafe_link(b"../outside.log", b"up-link", hard));
            assert!(unsafe_link(b"../../outside.log", b"sub/deep-up", hard));
            assert!(unsafe_link(b"../x.log", b"hard-up", hard));
            assert!(unsafe_link(b"", b"x", hard));
            assert!(unsafe_link(b"D:x.log", b"x", hard));
            assert!(!unsafe_link(b"a.log", b"sub/ok-link", hard));
        }
        assert!(!unsafe_link(b"../sub/a.log", b"sub/ok-up", false));
        assert!(!unsafe_link(b"./../sub/./a.log", b"sub/ok-up", false));
        // `..` after another part could climb out of a link: `s1 -> .`, `s2 -> s1/..`
        assert!(unsafe_link(b"s1/..", b"s2", false));
        assert!(unsafe_link(b"./x/../y", b"a", false));
        // a hard link's target is read from the archive root: `a/b/hard-up` with
        // target `../../outside` stays inside by its folder, but not by the root
        assert!(!unsafe_link(b"../../outside.log", b"a/b/hard-up", false));
        assert!(unsafe_link(b"../../outside.log", b"a/b/hard-up", true));
        assert!(unsafe_link(b"./x/../y", b"a", true));
    }

    #[test]
    fn a_part_made_only_of_dots_and_spaces_is_refused() {
        // routed finding 16: such a part folds to an empty string, so the link check
        // compared something other than what Windows opens
        for part in ["...", "....", ". .", " ", "  ", ".. ", ". ", " .", " .."] {
            for name in [
                part.to_string(),
                format!("{part}/a.log"),
                format!("d/{part}/a.log"),
                format!("d/{part}"),
                format!("d\\{part}\\a.log"),
            ] {
                assert!(unsafe_name(name.as_bytes()), "{name:?}");
                for hard in [false, true] {
                    assert!(unsafe_link(name.as_bytes(), b"d/l", hard), "{name:?}");
                }
            }
            assert!(unsafe_link(
                format!("../{part}/a").as_bytes(),
                b"d/l",
                false
            ));
        }
        // ordinary names still pass, dots and spaces and `.` parts included
        for name in [
            "a.log",
            ".hidden",
            "..x",
            "...x/y",
            "a. b",
            "trailing.",
            "trailing ",
            " lead",
            "d/",
            "./d/./a.log",
            "d//a.log",
            "- . -",
        ] {
            assert!(!unsafe_name(name.as_bytes()), "{name:?}");
            for hard in [false, true] {
                assert!(!unsafe_link(name.as_bytes(), b"d/l", hard), "{name:?}");
            }
        }
        assert!(!unsafe_link(b"../a.log", b"d/l", false));
    }

    #[test]
    fn the_link_check_joins_every_pair_of_names_windows_takes_for_one() {
        // `fold` must be at least as coarse as the key Windows output names are compared
        // by: checked for every character against the characters that share its key
        let mut by_key = std::collections::HashMap::new();
        for c in (0..=0x10_ffffu32).filter_map(char::from_u32) {
            let name = format!("x{c}y");
            let folded = fold(name.as_bytes());
            let first = by_key
                .entry(crate::fsutil::name_key_bytes_as(name.as_bytes(), true))
                .or_insert_with(|| folded.clone());
            assert_eq!(*first, folded, "{:04X}", c as u32);
        }
    }

    #[test]
    fn a_member_under_a_link_member_is_found() {
        let mut l = Links::default();
        l.add(b"./chain/");
        assert!(l.under(b"chain/esc"));
        assert!(l.under(b"chain\\esc/x"));
        assert!(!l.under(b"chain"));
        assert!(!l.under(b"chained/x"));
        assert!(!l.under(b"other/chain/x"));
    }

    #[test]
    fn a_member_under_a_link_is_found_however_the_file_system_spells_it() {
        let mut l = Links::default();
        l.add(b"chain");
        // letter case, trailing dots and spaces
        for n in [
            &b"CHAIN/esc"[..],
            b"Chain/x",
            b"chain./esc",
            b"chain ./esc",
            b"chain\\esc",
        ] {
            assert!(l.under(n), "{n:?}");
        }
        // precomposed and decomposed forms of one name, and case folding beyond ASCII
        let mut l = Links::default();
        l.add("caf\u{e9}".as_bytes());
        l.add("stra\u{df}e".as_bytes());
        for n in [
            "cafe\u{301}/esc",
            "CAF\u{c9}/esc",
            "caf\u{e9}/esc",
            "STRASSE/x",
        ] {
            assert!(l.under(n.as_bytes()), "{n}");
        }
        assert!(!l.under(b"cafe/x"), "a plain e is not an accented one");
        assert!(!l.under(b"chain/x"));
        assert_eq!(fold("Hangul \u{d55c}".as_bytes()), "hangul *");
        assert_eq!(
            fold("Hangul \u{1112}\u{1161}\u{11ab}".as_bytes()),
            "hangul *"
        );
    }
}
