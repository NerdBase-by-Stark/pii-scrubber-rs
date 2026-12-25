//! Tokenised names (spec 8.5): each part of an output path goes through the same
//! engine and map as content, with tokens written `{PREFIX_n}`. A part whose parent
//! folder is a home folder is also scanned as the home-path detector would scan it in
//! content (R18).

use std::path::{Path, PathBuf};

use crate::detect::Cand;
use crate::engine::{Engine, Finding, Uses};
use crate::vault::Vault;

/// Longest name part the target may hold (bytes); longer is withheld as `name`.
pub const NAME_MAX: usize = 255;

/// A name without the `.dupN` the tool adds to one that clashes (spec 8.5): the ending
/// before it says what the file is, for every command (ruling R35 c). A copy stripped
/// again can hold more than one; a user's own file that ends so is read the same way.
pub fn without_dup(name: &[u8]) -> &[u8] {
    let mut n = name;
    loop {
        let digits = n.iter().rev().take_while(|b| b.is_ascii_digit()).count();
        let rest = &n[..n.len() - digits];
        let Some(at) = rest.len().checked_sub(4) else {
            return n;
        };
        if digits == 0 || at == 0 || !rest[at..].eq_ignore_ascii_case(b".dup") {
            return n;
        }
        n = &n[..at];
    }
}

/// `without_dup` for a name held as text, in lower case.
pub fn kind_name(name: &str) -> String {
    name[..without_dup(name.as_bytes()).len()].to_lowercase()
}

/// The final extension, when it is a plain one of up to 10 ASCII letters or digits.
fn split_ext(s: &str) -> Option<(&str, &str)> {
    let i = s.rfind('.')?;
    let ext = &s[i + 1..];
    (i > 0 && !ext.is_empty() && ext.len() <= 10 && ext.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| (&s[..i], &s[i..]))
}

/// The home-path detector's candidates in `text` (a whole part, or a file's stem) when
/// the parent folder's name is known as text.
fn home_cands(engine: &Engine, parent: Option<&[u8]>, text: &str) -> Vec<Cand> {
    match parent.map(std::str::from_utf8) {
        Some(Ok(p)) => engine.dets.home_cands(p, text),
        _ => Vec::new(),
    }
}

fn tok_str(
    engine: &Engine,
    vault: &mut Vault,
    s: &str,
    is_file: bool,
    parent: Option<&[u8]>,
    uses: &mut Uses,
) -> String {
    if is_file && let Some((stem, ext)) = split_ext(s) {
        let home = home_cands(engine, parent, stem);
        let (a, _) = engine.whole(Some(vault), stem, true, &home, uses);
        // a value that runs across the dot (a host-name ending used as the extension)
        return settle(engine, vault, format!("{a}{ext}"), uses);
    }
    let home = home_cands(engine, parent, s);
    let before = uses.replacements;
    let (a, _) = engine.whole(Some(vault), s, true, &home, uses);
    if uses.replacements == before {
        return a;
    }
    settle(engine, vault, a, uses)
}

/// Scan a name again until a scan replaces nothing: a value that became a token can
/// uncover another beside it (`version` before an address), which verify would find.
/// Each scan that goes on turned some of the text outside tokens into a token, so there
/// are never more scans than the name has characters.
fn settle(engine: &Engine, vault: &mut Vault, mut s: String, uses: &mut Uses) -> String {
    loop {
        let (before, tokens) = (uses.replacements, uses.preexisting_tokens);
        s = engine.whole(Some(vault), &s, true, &[], uses).0;
        // the tokens met here are this name's own
        uses.preexisting_tokens = tokens;
        if uses.replacements == before {
            return s;
        }
    }
}

/// Tokenise one name part given as raw bytes; `parent` is the raw name of the folder
/// holding it inside the source, if any. Bytes that are not valid UTF-8 are kept as
/// they are and split the text around them (such a part is not scanned with its
/// parent).
pub fn tokenise_part(
    engine: &Engine,
    vault: &mut Vault,
    raw: &[u8],
    is_file: bool,
    parent: Option<&[u8]>,
    uses: &mut Uses,
) -> Vec<u8> {
    if let Ok(s) = std::str::from_utf8(raw) {
        return tok_str(engine, vault, s, is_file, parent, uses).into_bytes();
    }
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.extend(tok_str(engine, vault, s, false, None, uses).into_bytes());
                break;
            }
            Err(e) => {
                let ok = e.valid_up_to();
                let good = std::str::from_utf8(&rest[..ok]).unwrap_or_default();
                out.extend(tok_str(engine, vault, good, false, None, uses).into_bytes());
                let bad = e.error_len().unwrap_or(rest.len() - ok);
                out.extend_from_slice(&rest[ok..ok + bad]);
                rest = &rest[ok + bad..];
            }
        }
    }
    out
}

/// Verify's check of a name part: detector or known-value findings outside tokens,
/// with the home-path scan of `tokenise_part` (7.4 check 3).
pub fn check_part(
    engine: &Engine,
    parent: Option<&[u8]>,
    raw: &[u8],
    is_file: bool,
) -> Vec<Finding> {
    let text = String::from_utf8_lossy(raw);
    let home = match std::str::from_utf8(raw) {
        Ok(t) => {
            let t = if is_file {
                split_ext(t).map_or(t, |x| x.0)
            } else {
                t
            };
            home_cands(engine, parent, t)
        }
        Err(_) => Vec::new(),
    };
    let mut uses = Uses::default();
    engine.whole(None, &text, true, &home, &mut uses).1
}

/// A name part as it may be shown on screen: anything a check finds is replaced by
/// its category in brackets, so a file name never prints a value (spec 2.4).
pub fn shown_part(engine: &Engine, parent: Option<&[u8]>, raw: &[u8], is_file: bool) -> String {
    let text = String::from_utf8_lossy(raw).into_owned();
    let mut found = check_part(engine, parent, raw, is_file);
    if found.is_empty() {
        return text;
    }
    found.sort_by_key(|f| f.start);
    let mut out = String::new();
    let mut pos = 0;
    for f in found {
        // positions count the leading newline `whole` adds
        let (s, e) = (f.start - 1, f.end - 1);
        if s < pos {
            continue;
        }
        out.push_str(&text[pos..s]);
        out.push('[');
        out.push_str(&f.category);
        out.push(']');
        pos = e;
    }
    out.push_str(&text[pos..]);
    out
}

/// A whole relative path as it may be shown, part by part; `last_is_file` says
/// whether the last part names a file.
pub fn shown_path(engine: &Engine, parts: &[Vec<u8>], last_is_file: bool) -> crate::pystr::PyStr {
    let s: Vec<String> = parts
        .iter()
        .enumerate()
        .map(|(k, p)| {
            let parent = k.checked_sub(1).map(|j| parts[j].as_slice());
            shown_part(engine, parent, p, last_is_file && k + 1 == parts.len())
        })
        .collect();
    crate::pystr::PyStr::from(s.join("/"))
}

/// A path as an error or warning line may print it: `root`, the folder the operator
/// typed, as it is, and the part of `path` below it with every value a check finds shown
/// as its category (spec 2.4). `last_is_file` as in `shown_path`. A path that is not
/// below `root` is one the operator typed or the tool made, and is returned unchanged.
pub fn shown_below(engine: &Engine, root: &Path, path: &Path, last_is_file: bool) -> PathBuf {
    match path.strip_prefix(root) {
        Ok(rel) => {
            let parts: Vec<Vec<u8>> = rel.iter().map(crate::walk::os_bytes).collect();
            shown_at(engine, root, &parts, last_is_file)
        }
        Err(_) => path.to_path_buf(),
    }
}

/// `shown_below` for a path given as the parts below `root`.
pub fn shown_at(engine: &Engine, root: &Path, parts: &[Vec<u8>], last_is_file: bool) -> PathBuf {
    if parts.is_empty() {
        return root.to_path_buf();
    }
    root.join(shown_path(engine, parts, last_is_file).lossy())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{BUILTINS, Detectors, Options};
    use crate::engine::KnownSet;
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

    #[test]
    fn names_keep_their_extension() {
        let d = dets();
        let k = KnownSet::default();
        let e = Engine {
            dets: &d,
            known: vec![&k],
            structured: false,
            dns: None,
        };
        let mut v = Vault::new();
        let mut u = Uses::default();
        let name = |v: &mut Vault, u: &mut Uses, s: &str| {
            String::from_utf8(tokenise_part(&e, v, s.as_bytes(), true, None, u)).unwrap()
        };
        assert_eq!(name(&mut v, &mut u, "a.b@example.com.txt"), "{EMAIL_1}.txt");
        assert_eq!(
            name(&mut v, &mut u, "srv-ab12.example.org.log"),
            "{HOST_1}.log"
        );
        assert_eq!(name(&mut v, &mut u, "plain.log"), "plain.log");
        assert_eq!(
            tokenise_part(&e, &mut v, b"caf\xe9-10.1.2.3.log", true, None, &mut u),
            b"caf\xe9-{IP_1}.log"
        );
    }

    #[test]
    fn a_name_under_a_home_folder_is_tokenised_and_checked_the_same_way() {
        // R18
        let d = dets();
        let k = KnownSet::default();
        let e = Engine {
            dets: &d,
            known: vec![&k],
            structured: false,
            dns: None,
        };
        let mut v = Vault::new();
        let mut u = Uses::default();
        let mut tok = |raw: &str, parent: &str, is_file: bool| {
            let out = tokenise_part(
                &e,
                &mut v,
                raw.as_bytes(),
                is_file,
                Some(parent.as_bytes()),
                &mut u,
            );
            String::from_utf8(out).unwrap()
        };
        assert_eq!(tok("zoltan77", "home", false), "{WINUSER_1}");
        assert_eq!(tok("marguerite9", "Users", false), "{WINUSER_2}");
        assert_eq!(tok("photo-zoltan77.png", "home", true), "{WINUSER_3}.png");
        // no other detector sees the parent's name
        assert_eq!(tok("10.1.2.3", "version", false), "{IP_1}");
        assert_eq!(tok("notes", "docs", false), "notes");
        // verify agrees: the real name is a finding there, the token is not
        let check = |raw: &str, parent: &str, is_file: bool| {
            check_part(&e, Some(parent.as_bytes()), raw.as_bytes(), is_file).len()
        };
        assert_eq!(check("zoltan77", "home", false), 1);
        assert_eq!(check("zoltan77", "docs", false), 0);
        assert_eq!(check("{WINUSER_1}", "home", false), 0);
        assert_eq!(check("{WINUSER_3}.png", "home", true), 0);
        assert_eq!(
            shown_path(&e, &[b"home".to_vec(), b"zoltan77".to_vec()], false).lossy(),
            "home/[windows_user_path]"
        );
        // the one function every error line prints a path with: the root as typed, even
        // when a value is in it, and only what is below it masked
        let root = Path::new("/data/10.9.9.9");
        let below = |p: &str, is_file| shown_below(&e, root, Path::new(p), is_file);
        assert_eq!(
            below("/data/10.9.9.9/d/10.1.2.3.log", true),
            Path::new("/data/10.9.9.9/d/[ipv4].log")
        );
        assert_eq!(below("/data/10.9.9.9", false), root);
        assert_eq!(below("/tmp/10.1.2.3", true), Path::new("/tmp/10.1.2.3"));
    }
}
