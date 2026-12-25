//! What a run leaves, for the tests that compare a run with several workers (`--jobs`,
//! feature F12) with one worker's.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Output;

use regex::bytes::Regex;
use sha2::{Digest, Sha256};

/// All a run leaves: exit code, stdout, stderr and every file, with the run's own time
/// taken out.
#[derive(PartialEq, Debug)]
pub struct Left {
    pub code: Option<i32>,
    pub stderr: String,
    /// By the root's name and the path in it; what is not a file is said in words.
    pub files: BTreeMap<String, Vec<u8>>,
}

impl Left {
    /// What the run that ended with `r` left in the folders `roots`.
    pub fn of(r: Output, roots: &[&Path]) -> Left {
        let mut files = BTreeMap::new();
        for root in roots {
            gather(root.parent().unwrap(), root, &mut files);
        }
        files.insert("stdout".into(), r.stdout);
        // a second run with one vault within a second has `-2` after its time
        let time = Regex::new(r"20\d\d-\d\d-\d\dT\d\d:?\d\d:?\d\d(\+00:00|Z0000)(-\d+)?").unwrap();
        // a folder named by a run (`runs`, `quarantine`) is known by its place in time
        let ids: BTreeSet<String> = files.keys().filter_map(|k| run_id(k)).collect();
        // the notice names the run, so its hash in the manifest is this run's own
        let notice = files.iter().find(|(k, _)| k.ends_with("/_WITHHELD.txt"));
        let notice = notice.map(|(_, b)| {
            let h = Sha256::digest(b);
            let h = h.iter().map(|b| format!("{b:02x}")).collect::<String>();
            Regex::new(&regex::escape(&h)).unwrap()
        });
        let files = files
            .into_iter()
            .map(|(k, v)| {
                let v = time.replace_all(&v, &b"TIME"[..]).into_owned();
                let v = notice
                    .iter()
                    .fold(v, |v, h| h.replace_all(&v, &b"NOTICE"[..]).into_owned());
                let k = match run_id(&k) {
                    Some(id) => {
                        k.replace(&id, &ids.iter().filter(|x| **x < id).count().to_string())
                    }
                    None => k,
                };
                (k, v)
            })
            .collect();
        Left {
            code: r.status.code(),
            stderr: String::from_utf8(r.stderr).unwrap(),
            files,
        }
    }
}

/// The name of a run in a path, if it goes through a folder with one.
fn run_id(path: &str) -> Option<String> {
    let (_, rest) = path
        .split_once("/runs/")
        .or_else(|| path.split_once("/quarantine/"))?;
    let id = rest.split('/').next()?;
    (!id.is_empty()).then(|| id.to_string())
}

fn gather(base: &Path, dir: &Path, into: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd {
        let p = e.unwrap().path();
        let rel = p.strip_prefix(base).unwrap().to_str().unwrap().to_string();
        if p.is_symlink() {
            into.insert(rel, format!("link {:?}", fs::read_link(&p)).into_bytes());
        } else if p.is_dir() {
            into.insert(format!("{rel}/"), b"folder".to_vec());
            gather(base, &p, into);
        } else {
            into.insert(rel, fs::read(&p).unwrap());
        }
    }
}

/// Fail with the first thing that differs, not with two whole trees.
pub fn same(one: &Left, many: &Left, what: &str) {
    assert_eq!(many.code, one.code, "{what}: exit code; {}", many.stderr);
    assert_eq!(many.stderr, one.stderr, "{what}: stderr");
    let names = |l: &Left| l.files.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(many), names(one), "{what}: files");
    for (k, v) in &one.files {
        assert!(many.files[k] == *v, "{what}: {k} differs");
    }
}
