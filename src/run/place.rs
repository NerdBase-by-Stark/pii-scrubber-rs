//! Ruling R34: a run that could not put every output into the target, or could not
//! save its own files afterwards, is refused before the first output is moved. Without
//! this, `strip` stopped half way: files published, and no map that explains them.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::{path_of, stage_id};
use crate::error::{Error, Result};
use crate::interrupt;

/// What stands at a path, a link never followed. The file system is asked by path, so
/// its own rule for letter case decides (on Windows `X.LOG` is found as `x.log`).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Held {
    Nothing,
    /// A folder; on Windows also a link to one, which a file cannot replace there.
    Folder,
    Link,
    File,
}

fn held(p: &Path) -> io::Result<Held> {
    let t = match fs::symlink_metadata(p) {
        Ok(m) => m.file_type(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Held::Nothing),
        Err(e) => return Err(e),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        if t.is_symlink_dir() {
            return Ok(Held::Folder);
        }
    }
    Ok(if t.is_dir() {
        Held::Folder
    } else if t.is_symlink() {
        Held::Link
    } else {
        Held::File
    })
}

/// The outputs that cannot be placed.
#[derive(Debug)]
pub(super) struct Refused {
    count: usize,
    /// The first one's path in the target, as far as the part that is in the way.
    pub(super) at: Vec<Vec<u8>>,
    /// Is `at` the output itself, not a folder on its way?
    pub(super) is_file: bool,
    why: String,
}

impl Refused {
    /// Count `count` more outputs; the first place in the way is the one kept.
    fn add(all: &mut Option<Refused>, count: usize, at: &[Vec<u8>], is_file: bool, why: String) {
        match all {
            Some(r) => r.count += count,
            None => {
                *all = Some(Refused {
                    count,
                    at: at.to_vec(),
                    is_file,
                    why,
                })
            }
        }
    }

    /// The error line; `shown` is `at` as it may be printed.
    pub(super) fn error(&self, shown: &Path) -> Error {
        let (s, first) = if self.count == 1 {
            ("", "")
        } else {
            ("s", " the first")
        };
        Error::Op(format!(
            "nothing was published: {} output{s} cannot be placed in the target,{first} because {} ({})",
            self.count,
            self.why,
            shown.display()
        ))
    }
}

/// A folder of the output tree, worked out once for all the outputs in it.
enum Folder {
    /// The nearest folder that is there already (an index into the list to try), or
    /// `None` when the target itself is not there yet.
    Free(Option<usize>),
    /// Something else has the name of the folder at this depth.
    Blocked(usize, String),
}

/// Can every output be placed in `dst`? Names are looked at first, so a target with a
/// name in the way is not touched at all; then an empty file from `stage` is moved into
/// each existing folder that would get an output and removed again, which finds a folder
/// that cannot be written to or is on another drive.
pub(super) fn check(dst: &Path, stage: &Path, outputs: &[&[Vec<u8>]]) -> Result<Option<Refused>> {
    check_with(dst, outputs, &held, &mut |folder| try_move(stage, folder))
}

fn check_with(
    dst: &Path,
    outputs: &[&[Vec<u8>]],
    look: &dyn Fn(&Path) -> io::Result<Held>,
    takes: &mut dyn FnMut(&Path) -> io::Result<()>,
) -> Result<Option<Refused>> {
    let mut refused: Option<Refused> = None;
    let there = matches!(look(dst), Ok(Held::Folder));
    let mut folders: HashMap<PathBuf, Folder> = HashMap::new();
    // the existing folders that would get an output: its parts and how many outputs
    let mut existing: Vec<(&[Vec<u8>], usize)> = Vec::new();
    let mut existing_at: HashMap<PathBuf, usize> = HashMap::new();
    for &parts in outputs {
        interrupt::check()?;
        let above = &parts[..parts.len() - 1];
        let folder = folders.entry(path_of(dst, above)).or_insert_with(|| {
            let mut depth = there.then_some(0);
            for n in 1..=above.len() {
                if depth.is_none() {
                    break;
                }
                let why = match look(&path_of(dst, &above[..n])) {
                    Ok(Held::Folder) => {
                        depth = Some(n);
                        continue;
                    }
                    Ok(Held::Nothing) => break,
                    Ok(Held::File) => "a file has the name of its folder".to_string(),
                    Ok(Held::Link) => "a link has the name of its folder".to_string(),
                    Err(e) => e.to_string(),
                };
                return Folder::Blocked(n, why);
            }
            Folder::Free(depth.map(|n| {
                *existing_at
                    .entry(path_of(dst, &above[..n]))
                    .or_insert_with(|| {
                        existing.push((&above[..n], 0));
                        existing.len() - 1
                    })
            }))
        });
        match folder {
            Folder::Blocked(n, why) => {
                Refused::add(&mut refused, 1, &above[..*n], false, why.clone());
                continue;
            }
            Folder::Free(Some(k)) => existing[*k].1 += 1,
            Folder::Free(None) => {}
        }
        // a file or a link there is replaced (a link is never followed); an error is,
        // for one, a path too long for the platform below this target
        match look(&path_of(dst, parts)) {
            Ok(Held::Folder) => {
                let why = "a folder has its name".to_string();
                Refused::add(&mut refused, 1, parts, true, why)
            }
            Ok(_) => {}
            Err(e) => Refused::add(&mut refused, 1, parts, true, e.to_string()),
        }
    }
    if refused.is_none() {
        for (parts, count) in existing {
            interrupt::check()?;
            if let Err(e) = takes(&path_of(dst, parts)) {
                let why = format!("its folder cannot take a file: {e}");
                Refused::add(&mut refused, count, parts, false, why);
            }
        }
    }
    Ok(refused)
}

/// Move an empty file from the staging folder into `folder`, as an output is, and
/// remove it. Its name is a staging name, so one left by a killed run is a verify
/// finding.
fn try_move(stage: &Path, folder: &Path) -> io::Result<()> {
    let from = stage.join("place-check");
    fs::File::create(&from)?;
    let to = folder.join(format!(".piiscrub-stage-{}", stage_id()));
    fs::rename(&from, &to)?;
    // on Windows a virus scanner may hold a new file for a moment
    let mut last = Ok(());
    for wait_ms in [0, 50, 200, 500] {
        std::thread::sleep(std::time::Duration::from_millis(wait_ms));
        last = fs::remove_file(&to);
        if last.is_ok() {
            break;
        }
    }
    last
}

/// Refuse the run when something stands where it will save its own files once the
/// outputs are written: a folder in the place of one of `files` (the map, the reports),
/// or something else in the place of one of `folders`.
pub(crate) fn own_places(files: &[PathBuf], folders: &[PathBuf]) -> Result<()> {
    let refuse = |what: &str, p: &Path| {
        Err(Error::Op(format!(
            "nothing was written: {what} ({})",
            p.display()
        )))
    };
    for p in files {
        if matches!(held(p), Ok(Held::Folder)) {
            return refuse("a folder has the name of a file this run must save", p);
        }
    }
    for p in folders {
        if !p.is_dir() && !matches!(held(p), Ok(Held::Nothing)) {
            return refuse("a file has the name of a folder this run must write to", p);
        }
    }
    Ok(())
}

/// Can nothing be moved into an existing `dst` from the folder `beside` it, because
/// `dst` is a mounted drive or folder (spec 7.3)? Asked without changing anything: the
/// system compares the drives before it looks for the file to move, which is not there.
pub(super) fn on_another_drive(beside: &Path, dst: &Path) -> bool {
    let none = "no-such-file";
    let crosses = fs::rename(beside.join(none), dst.join(none))
        .is_err_and(|e| e.kind() == io::ErrorKind::CrossesDevices);
    #[cfg(unix)]
    {
        // some file systems hold parts that a file cannot be moved between, and say so
        // only once the file is found; each part has a device number of its own
        use std::os::unix::fs::MetadataExt;
        let device = |p: &Path| fs::metadata(p).map(|m| m.dev()).ok();
        crosses || device(dst).is_some_and(|d| Some(d) != device(beside))
    }
    #[cfg(not(unix))]
    crosses
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(p: &str) -> Vec<Vec<u8>> {
        p.split('/').map(|s| s.as_bytes().to_vec()).collect()
    }

    /// Check `outputs` against a target that holds `there` (a name ending in `/` is a
    /// folder), found by the letter-case rule of Windows or by the exact name.
    fn checked(windows: bool, there: &[&str], outputs: &[&str]) -> Option<Refused> {
        let dst = Path::new("target");
        let key = |p: &str| crate::fsutil::name_key_bytes_as(p.as_bytes(), windows);
        let look = |p: &Path| {
            let rel = p.strip_prefix(dst).unwrap().to_string_lossy().into_owned();
            let rel = rel.replace('\\', "/");
            Ok(if rel.is_empty() {
                Held::Folder
            } else if let Some(n) = there.iter().find(|n| {
                let n = n.trim_end_matches(['/', '@']);
                if windows {
                    key(n) == key(&rel)
                } else {
                    n == rel
                }
            }) {
                match n.as_bytes().last() {
                    Some(b'/') => Held::Folder,
                    Some(b'@') => Held::Link,
                    _ => Held::File,
                }
            } else {
                Held::Nothing
            })
        };
        let outputs: Vec<_> = outputs.iter().map(|o| parts(o)).collect();
        let outputs: Vec<&[Vec<u8>]> = outputs.iter().map(Vec::as_slice).collect();
        check_with(dst, &outputs, &look, &mut |_| Ok(())).unwrap()
    }

    #[test]
    fn a_name_in_the_way_in_another_letter_case_counts_where_the_file_system_joins_the_two() {
        let there = ["Logs/", "Logs/X.LOG/", "NOTES", "old.txt"];
        let outputs = ["logs/x.log", "logs/y.log", "notes/a.txt", "OLD.TXT"];
        let r = checked(true, &there, &outputs).expect("refused");
        assert_eq!(
            (r.count, r.at.as_slice(), r.is_file),
            (2, &parts("logs/x.log")[..], true)
        );
        // where the two names can stand side by side nothing is in the way
        assert!(checked(false, &there, &outputs).is_none());
    }

    #[test]
    fn the_first_place_in_the_way_is_named_and_every_output_behind_it_counted() {
        let r = checked(false, &["a", "c.log/"], &["a/b/1", "a/b/2", "a/3", "c.log"]).unwrap();
        assert_eq!(
            (r.count, r.at.as_slice(), r.is_file),
            (4, &parts("a")[..], false)
        );
        assert_eq!(
            r.error(Path::new("shown")).to_string(),
            "error: nothing was published: 4 outputs cannot be placed in the target, \
             the first because a file has the name of its folder (shown)"
        );
        // a link in the place of a file is replaced; one on the way is never followed
        assert!(checked(false, &["x.log@"], &["x.log"]).is_none());
        let r = checked(false, &["d@"], &["d/x.log"]).unwrap();
        assert_eq!(r.why, "a link has the name of its folder");
    }

    #[test]
    fn a_folder_in_another_letter_case_on_disk_is_in_the_way_only_where_the_platform_says_so() {
        let d = std::env::temp_dir().join(format!("piiscrub-place-{}", std::process::id()));
        let (target, stage) = (d.join("target"), d.join("stage"));
        fs::create_dir_all(target.join("X.LOG")).unwrap();
        fs::create_dir_all(&stage).unwrap();
        let r = check(&target, &stage, &[&parts("x.log")]);
        let left = [&target, &stage].map(|p| fs::read_dir(p).unwrap().count());
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(
            r.unwrap().is_some(),
            cfg!(any(windows, target_os = "macos"))
        );
        assert_eq!(left, [1, 0]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_mounted_target_is_told_from_an_ordinary_folder() {
        let here = std::env::temp_dir();
        assert!(on_another_drive(&here, Path::new("/proc")));
        assert!(!on_another_drive(&here, &here));
        assert!(!on_another_drive(&here, &here.join("no/such/folder")));
    }

    #[test]
    fn each_existing_folder_is_tried_once_and_only_when_no_name_is_in_the_way() {
        let dst = Path::new("target");
        let look = |p: &Path| {
            Ok(match p.to_str() {
                Some("target" | "target/a" | "target/z") => Held::Folder,
                _ => Held::Nothing,
            })
        };
        let list = ["a/new/1", "a/new/2", "a/3", "4"].map(parts);
        let outputs: Vec<&[Vec<u8>]> = list.iter().map(Vec::as_slice).collect();
        let mut tried = Vec::new();
        let r = check_with(dst, &outputs, &look, &mut |p| {
            tried.push(p.to_path_buf());
            match p.ends_with("a") {
                true => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
                false => Ok(()),
            }
        })
        .unwrap()
        .expect("refused");
        assert_eq!(tried, [Path::new("target/a"), Path::new("target")]);
        assert_eq!((r.count, r.at.as_slice()), (3, &parts("a")[..]));
        let list = [parts("a/new/1"), parts("z")];
        let outputs: Vec<&[Vec<u8>]> = list.iter().map(Vec::as_slice).collect();
        let r = check_with(dst, &outputs, &look, &mut |_| {
            panic!("the target is touched")
        });
        assert_eq!(r.unwrap().expect("refused").count, 1);
    }
}
