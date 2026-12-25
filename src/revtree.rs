//! `reverse IN OUT --map MAP` with a folder as `IN` (feature F9, chunk C2): every
//! regular file is reversed as one file is (spec 10.1), keeping its encoding and line
//! endings, and every `{TOKEN}` in a file or folder name is put back. `OUT` holds real
//! values, so it is private. An archive of the types of 9.5 is restored member by
//! member (F9.6). Files and archive members that cannot be read as text are left out
//! and listed, and the run exits 12 (F9.5, D-Q3.6).

use std::cell::LazyCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::engine::{Engine, KnownSet};
use crate::error::{Error, Result};
use crate::fsutil;
use crate::json::{J, Obj};
use crate::names;
use crate::osname;
use crate::outtree::{self, Content, Names, WriteFail};
use crate::pystr::PyStr;
use crate::rewrite::{self, Lookup};
use crate::run::{NOTICE, Outcome};
use crate::setup;
use crate::walk::{self, Filter, os_bytes};

/// Token (inner text) to its original, the longest token, and whether an original is
/// written another way inside quotes.
struct Originals<'v>(HashMap<&'v str, &'v PyStr>, usize, bool);

impl<'v> FromIterator<(&'v str, &'v PyStr)> for Originals<'v> {
    fn from_iter<I: IntoIterator<Item = (&'v str, &'v PyStr)>>(it: I) -> Self {
        let m: HashMap<_, _> = it.into_iter().collect();
        let longest = m.keys().map(|k| k.len()).max().unwrap_or(0);
        let quotes = m.values().any(|v| rewrite::is_quoted(v));
        Originals(m, longest, quotes)
    }
}

impl Lookup for Originals<'_> {
    fn get(&self, inner: &str) -> Option<&PyStr> {
        self.0.get(inner).copied()
    }

    fn longest(&self) -> usize {
        self.1
    }

    fn quotes(&self) -> bool {
        self.2
    }
}

/// F9.2: an original that cannot be a name part stays a token.
fn fits_a_name(o: &[u8]) -> bool {
    !o.is_empty() && o != b"." && o != b".." && !o.iter().any(|b| matches!(b, b'/' | b'\\' | 0))
}

/// Put back the originals of the `{TOKEN}`s in one name part. Returns the part, how
/// many tokens were restored and how many were kept.
/// `fits` says which names can be kept: the platform's rule for a file, the length alone
/// for an archive member.
fn restore_part(part: &[u8], look: &Originals, fits: fn(&[u8]) -> bool) -> (Vec<u8>, usize, usize) {
    let mut out = Vec::with_capacity(part.len());
    let (mut restored, mut kept) = (0, 0);
    let mut pos = 0;
    let mut at = 0;
    while let Some((s, e, open, inner)) = rewrite::next_token(part, at, true) {
        at = s + 1;
        if open != b'{' {
            continue;
        }
        let Some(orig) = look.get(inner) else {
            continue;
        };
        let bytes = orig.to_escaped_bytes();
        if fits_a_name(&bytes) {
            out.extend_from_slice(&part[pos..s]);
            out.extend_from_slice(&bytes);
            restored += 1;
        } else {
            out.extend_from_slice(&part[pos..e]);
            kept += 1;
        }
        pos = e;
        at = e;
    }
    out.extend_from_slice(&part[pos..]);
    if !fits(&out) {
        // the restored name is too long for the file system, or one this platform
        // cannot hold: keep it tokenised
        return (part.to_vec(), 0, restored + kept);
    }
    (out, restored, kept)
}

pub fn reverse_tree(input: &Path, output: &Path, map: &Path) -> Result<Outcome> {
    let (inp, out) = outtree::check_in_out(input, output)?;
    if !map.is_file() {
        return Err(Error::Op(format!("map not found ({})", map.display())));
    }
    let vault = setup::read_map(map, true)?;
    // a map read from disk is not trusted: an entry whose key is not one token can
    // never stand in a file, so it is ignored (spec 1.2)
    let look: Originals = vault
        .entries
        .iter()
        .filter_map(|e| Some((rewrite::token_inner(&e.token)?, &e.original)))
        .collect();
    let bad_keys = vault
        .entries
        .iter()
        .filter(|e| rewrite::token_inner(&e.token).is_none())
        .count()
        + vault.ignored;
    // a name in a message is shown with every value in it as its category (spec 2.4):
    // the input should be a delivered copy, whose names hold tokens, but nothing makes
    // it one, and a restored name holds real values by design. The map's values are
    // indexed only when a line names something
    let prep = setup::prepare(&setup::Common::default())?;
    let known = LazyCell::new(|| {
        KnownSet::build(
            &vault,
            0..vault.len(),
            &|cat: &str, orig: &str, entity: bool| !entity && crate::canon::is_wellknown(cat, orig),
        )
    });
    let engine = || Engine {
        dets: &prep.dets,
        known: vec![&*known],
        structured: false,
        dns: None,
    };
    let shown = |parts: &[Vec<u8>]| names::shown_path(&engine(), parts, true).lossy();
    let show_os = |parts: &[std::ffi::OsString]| -> String {
        let raw: Vec<Vec<u8>> = parts.iter().map(|p| os_bytes(p)).collect();
        names::shown_path(&engine(), &raw, false).lossy()
    };
    let show_path = |p: &Path, is_file| {
        let root = if fsutil::is_within(p, &out) {
            &out
        } else {
            &inp
        };
        names::shown_below(&engine(), root, p, is_file)
    };
    let (items, _) = walk::walk(&inp, &Filter::new(&[], &[]), &show_os)?;
    if let Some(w) = fsutil::private_dir(&out).map_err(|e| Error::io("cannot create", &out, e))? {
        return Err(not_private(&w));
    }
    let mut names = Names::default();
    let (mut restored_tokens, mut files, mut names_restored, mut names_kept) = (0, 0, 0, 0);
    let mut stderr = Vec::new();
    if bad_keys > 0 {
        stderr.push(format!(
            "warning: the map is damaged: {bad_keys} entr{} whose key is not a token ignored",
            if bad_keys == 1 { "y" } else { "ies" }
        ));
    }
    let mut left = 0usize;
    // archive members are held here while an archive is restored: inside `OUT`, which
    // is private, since they hold real values; removed on every exit path
    let mut scratch: Option<outtree::Scratch> = None;
    // a folder's name is counted once, not once per file inside it
    let mut counted: HashSet<Vec<Vec<u8>>> = HashSet::new();
    for (done, item) in items.iter().enumerate() {
        crate::interrupt::check()?;
        crate::progress::report(done, items.len(), "");
        let parts: Vec<Vec<u8>> = item.parts.iter().map(|p| os_bytes(p)).collect();
        let notice = parts.len() == 1 && parts[0] == NOTICE.as_bytes();
        // a file that cannot be read is left out like one that is not text (F9.5)
        let content = match outtree::classify(item, &show_path) {
            Err(Error::Interrupted) => return Err(Error::Interrupted),
            Err(_) => Content::Left("unreadable"),
            Ok(c) => c,
        };
        let (enc, arch) = match content {
            Content::Text(enc) => (enc, false),
            Content::Archive(_) => (crate::encoding::Enc::Utf8, true),
            Content::Left(why) => {
                left += 1;
                stderr.push(format!(
                    "warning: left out of the reversed copy: {} ({why})",
                    shown(&parts)
                ));
                continue;
            }
        };
        let mut restored_parts = Vec::with_capacity(parts.len());
        let (mut r, mut k) = (0, 0);
        for (n, p) in parts.iter().enumerate() {
            let (q, a, b) = restore_part(p, &look, osname::fits);
            restored_parts.push(q);
            if n + 1 == parts.len() || !counted.contains(&parts[..=n]) {
                r += a;
                k += b;
            }
        }
        // no free name that the file system takes: left out (spec 8.5, D-Q3.6)
        let Some((placed, moved)) = names.place(&parts, &restored_parts) else {
            left += 1;
            stderr.push(format!(
                "warning: left out of the reversed copy: {} (name)",
                shown(&parts)
            ));
            continue;
        };
        if moved {
            stderr.push(format!(
                "warning: {} was written with a .dup suffix because another restored name is the same",
                shown(&parts)
            ));
        }
        let dst = outtree::path_of(&out, &placed);
        // the notice holds names, so its `{TOKEN}`s are restored too (F8.9)
        let written = if arch {
            // member names and link targets restored part by part, text members as
            // files are; members that cannot be restored are left out and listed
            let name = |p: &[u8]| restore_part(p, &look, osname::fits_member).0;
            let mut f = outtree::MemberRewrite {
                name: &name,
                look: &look,
                braces: false,
                replaced: 0,
                show: &show_path,
            };
            let scratch = scratch.get_or_insert_with(|| outtree::Scratch::new_in(&out));
            let file_name = parts.last().cloned().unwrap_or_default();
            outtree::write_archive(
                &item.path,
                &file_name,
                &dst,
                true,
                crate::config::ExtractLimits::DEFAULT,
                scratch,
                &mut f,
            )
            .map(|a| {
                for (member, _) in a.moved {
                    stderr.push(format!(
                        "warning: {}!{} was written with a .dup suffix because another restored name is the same",
                        shown(&parts),
                        shown(&crate::archive::name_parts(&member))
                    ));
                }
                for (member, why) in a.left_out {
                    left += 1;
                    stderr.push(format!(
                        "warning: left out of the reversed copy: {}!{} ({why})",
                        shown(&parts),
                        shown(&crate::archive::name_parts(&member))
                    ));
                }
                a.written
            })
        } else {
            outtree::write_rewritten(&item.path, enc, &dst, true, &look, notice, &show_path)
        };
        match written {
            Ok(w) => {
                restored_tokens += w.replaced;
                files += 1;
                names_restored += r;
                names_kept += k;
                for n in 1..parts.len() {
                    counted.insert(parts[..n].to_vec());
                }
            }
            Err(WriteFail::Left(why)) => {
                left += 1;
                stderr.push(format!(
                    "warning: left out of the reversed copy: {} ({why})",
                    shown(&parts)
                ));
            }
            Err(WriteFail::Stop(e)) => return Err(e),
        }
    }
    crate::progress::report(items.len(), items.len(), "");
    if let Some(w) = scratch.as_mut().and_then(|s| s.0.take_warning()) {
        stderr.push(format!("warning: {w}"));
    }
    if left > 0 {
        stderr.push(format!(
            "warning: {left} item(s) left out of the reversed copy"
        ));
    }
    let summary = Obj::new()
        .put("restored_tokens", J::Int(restored_tokens as i64))
        .put("files", J::Int(files))
        .put("names_restored", J::Int(names_restored as i64))
        .put("names_kept", J::Int(names_kept as i64))
        .put("left_out", J::Int(left as i64))
        .put("output", J::s(&out.to_string_lossy()))
        .build();
    Ok(Outcome {
        summary,
        code: if left > 0 { 12 } else { 0 },
        stderr,
    })
}

/// Why a folder `reverse` stops when its output folder cannot be made private, where a
/// `strip` only warns: the output would hold real values (audit C7-1, issue 6). On
/// Windows this is a drive without access lists.
fn not_private(warning: &str) -> Error {
    Error::Op(format!(
        "nothing was restored: a reversed folder holds real values, so its folder must be \
         private to you, and {warning} (on Windows a FAT or exFAT drive and some network \
         shares cannot be made private; give a folder on an NTFS drive)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reverse_into_a_folder_that_cannot_be_made_private_says_why_it_stopped() {
        let w =
            "could not make OUT private to the current user (icacls failed); protect it by hand";
        let msg = not_private(w).to_string();
        assert!(msg.contains("nothing was restored"), "{msg}");
        assert!(msg.contains(w) && msg.contains("NTFS"), "{msg}");
    }

    #[test]
    fn names_restore_unless_the_original_cannot_be_a_name() {
        let a = PyStr::new("srv-ab12.example.org");
        let b = PyStr::new("https://x.example.org/p");
        let c = PyStr::new("..");
        let look = Originals::from_iter([("HOST_1", &a), ("URL_1", &b), ("X_1", &c)]);
        assert_eq!(
            restore_part(b"{HOST_1}.log", &look, osname::fits),
            (b"srv-ab12.example.org.log".to_vec(), 1, 0)
        );
        assert_eq!(
            restore_part(b"{URL_1}.txt", &look, osname::fits),
            (b"{URL_1}.txt".to_vec(), 0, 1)
        );
        assert_eq!(
            restore_part(b"{X_1}", &look, osname::fits),
            (b"{X_1}".to_vec(), 0, 1)
        );
        assert_eq!(
            restore_part(b"<HOST_1>", &look, osname::fits),
            (b"<HOST_1>".to_vec(), 0, 0)
        );
        let long = PyStr::new(&"a".repeat(300));
        let look = Originals::from_iter([("L_1", &long)]);
        assert_eq!(
            restore_part(b"{L_1}", &look, osname::fits),
            (b"{L_1}".to_vec(), 0, 1)
        );
    }
}
