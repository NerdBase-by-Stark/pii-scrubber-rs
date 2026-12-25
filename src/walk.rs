//! Walking the source (spec 8.1): every regular file, hidden ones included, in a fixed
//! order (paths compared part by part, each part by code point); `_pii` folders
//! skipped, and anything else of that name listed as left out; symlinks listed and never followed.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use regex::Regex;

use crate::error::{Error, Result};
use crate::pystr::PyStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File(u64),
    Link,
    /// A device, pipe or socket: never opened.
    Special,
    /// Not a folder, but named `_pii` as the tool's own folder is: never opened, and
    /// left out by its name (ruling R35 f).
    OwnName,
}

/// The name of the tool's own folder (spec 6, 8.1).
pub const OWN_FOLDER: &str = "_pii";

#[derive(Clone, Debug)]
pub struct Item {
    pub path: PathBuf,
    /// Path parts relative to the source, as raw names.
    pub parts: Vec<OsString>,
    /// The relative path with `/` separators, as the Python edition records it.
    pub rel: PyStr,
    pub kind: Kind,
}

#[cfg(unix)]
pub fn os_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().to_vec()
}

#[cfg(not(unix))]
pub fn os_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    crate::osname::to_bytes(s)
}

fn sort_key(name: &OsString) -> Vec<u32> {
    PyStr::from_os_bytes(&os_bytes(name))
        .code_points()
        .collect()
}

/// A glob as Python's `fnmatch` reads it: `*` (which also matches `/`), `?`, `[...]`.
pub struct Glob(Regex);

impl Glob {
    pub fn new(g: &str) -> Self {
        let chars: Vec<char> = g.chars().collect();
        let mut p = String::from("(?s)\\A");
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '*' => p.push_str(".*"),
                '?' => p.push('.'),
                '[' => {
                    let mut j = i + 1;
                    if chars.get(j) == Some(&'!') {
                        j += 1;
                    }
                    if chars.get(j) == Some(&']') {
                        j += 1;
                    }
                    while j < chars.len() && chars[j] != ']' {
                        j += 1;
                    }
                    if j >= chars.len() {
                        p.push_str("\\[");
                    } else {
                        let body: String = chars[i + 1..j].iter().collect();
                        let body = body.replace('\\', "\\\\");
                        let body = match body.strip_prefix('!') {
                            Some(rest) => format!("^{rest}"),
                            None if body.starts_with('^') => format!("\\{body}"),
                            None => body,
                        };
                        p.push('[');
                        p.push_str(&body.replace('[', "\\["));
                        p.push(']');
                        i = j;
                    }
                }
                c => p.push_str(&regex::escape(&c.to_string())),
            }
            i += 1;
        }
        p.push_str("\\z");
        Glob(Regex::new(&p).unwrap_or_else(|_| {
            Regex::new(&format!("\\A{}\\z", regex::escape(g))).expect("literal glob")
        }))
    }

    pub fn matches(&self, s: &str) -> bool {
        self.0.is_match(s)
    }
}

pub struct Filter {
    include: Vec<Glob>,
    exclude: Vec<Glob>,
}

impl Filter {
    pub fn new(include: &[String], exclude: &[String]) -> Self {
        Filter {
            include: include.iter().map(|g| Glob::new(g)).collect(),
            exclude: exclude.iter().map(|g| Glob::new(g)).collect(),
        }
    }

    /// Spec 8.1: include globs (when any) must match; exclude wins.
    pub fn keeps(&self, rel: &str) -> bool {
        if !self.include.is_empty() && !self.include.iter().any(|g| g.matches(rel)) {
            return false;
        }
        !self.exclude.iter().any(|g| g.matches(rel))
    }
}

/// Every item under `root` in walk order, with the number of files the filter dropped.
/// `show` gives the text naming a path below the root in an error message, so no
/// value in a name is printed (spec 2.4).
pub fn walk(
    root: &Path,
    filter: &Filter,
    show: &dyn Fn(&[OsString]) -> String,
) -> Result<(Vec<Item>, u64)> {
    let mut out = Vec::new();
    let mut excluded = 0u64;
    // depth-first with children in sorted order gives the part-by-part order;
    // a child is (path, parts, kind) with no kind for a folder
    type Child = (PathBuf, Vec<OsString>, Option<Kind>);
    let mut pending: Vec<Vec<Child>> = Vec::new();
    let at = |parts: &[OsString]| -> PathBuf {
        if parts.is_empty() {
            root.to_path_buf()
        } else {
            root.join(show(parts))
        }
    };
    let read = |dir: &Path, parts: &[OsString]| -> Result<Vec<Child>> {
        let rd = std::fs::read_dir(dir)
            .map_err(|e| Error::io("cannot read the folder", &at(parts), e))?;
        let mut kids = Vec::new();
        for ent in rd {
            let ent = ent.map_err(|e| Error::io("cannot read the folder", &at(parts), e))?;
            let name = ent.file_name();
            let own = crate::fsutil::name_is(&name, OWN_FOLDER);
            // the operator may have put the sensitive folder elsewhere and linked to it
            if own && std::fs::metadata(ent.path()).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let mut p = parts.to_vec();
            p.push(name);
            let ft = ent
                .file_type()
                .map_err(|e| Error::io("cannot read", &at(&p), e))?;
            let kind = if ft.is_symlink() {
                Some(Kind::Link)
            } else if own {
                Some(Kind::OwnName)
            } else if ft.is_dir() {
                None
            } else if ft.is_file() {
                let len = ent
                    .metadata()
                    .map_err(|e| Error::io("cannot read", &at(&p), e))?
                    .len();
                Some(Kind::File(len))
            } else {
                Some(Kind::Special)
            };
            kids.push((ent.path(), p, kind));
        }
        kids.sort_by_cached_key(|k| sort_key(k.1.last().expect("name")));
        kids.reverse();
        Ok(kids)
    };
    pending.push(read(root, &[])?);
    while let Some(level) = pending.last_mut() {
        let Some((path, parts, kind)) = level.pop() else {
            pending.pop();
            continue;
        };
        match kind {
            None => pending.push(read(&path, &parts)?),
            Some(kind) => {
                let rel_bytes: Vec<u8> = parts
                    .iter()
                    .map(|p| os_bytes(p))
                    .collect::<Vec<_>>()
                    .join(&b'/');
                let rel = PyStr::from_os_bytes(&rel_bytes);
                if !filter.keeps(&rel.lossy()) {
                    excluded += 1;
                    continue;
                }
                out.push(Item {
                    path,
                    parts,
                    rel,
                    kind,
                });
            }
        }
    }
    Ok((out, excluded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_follow_fnmatch() {
        assert!(Glob::new("*.log").matches("a/b.log"));
        assert!(!Glob::new("*.log").matches("a.txt"));
        assert!(Glob::new("f?.[ch]").matches("f1.c"));
        assert!(Glob::new("[!a]x").matches("bx"));
        assert!(!Glob::new("[!a]x").matches("ax"));
    }
}
