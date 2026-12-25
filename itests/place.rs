//! Ruling R34: a target that cannot take an output, or a place where the run cannot
//! save its own files, ends the run before anything is published.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Each path under a folder with what is there: a file's bytes, a link's target.
type Listing = BTreeMap<PathBuf, String>;

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&dyn AsRef<std::ffi::OsStr>]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_piiscrub-rs"));
    for a in args {
        c.arg(a);
    }
    c.output().unwrap()
}

fn write(p: &Path, data: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn stderr(r: &Output) -> String {
    String::from_utf8_lossy(&r.stderr).into_owned()
}

fn listing(root: &Path) -> Listing {
    let mut out = Listing::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            let t = fs::symlink_metadata(&p).unwrap().file_type();
            let what = if t.is_symlink() {
                format!("link {}", fs::read_link(&p).unwrap().display())
            } else if t.is_dir() {
                stack.push(p.clone());
                "folder".to_string()
            } else {
                format!("file {:?}", fs::read(&p).unwrap())
            };
            out.insert(p.strip_prefix(root).unwrap().to_path_buf(), what);
        }
    }
    out
}

/// One source, target and vault. The source has a file named by an address, one in a
/// folder, and one with a value the vault has not met.
struct Case {
    dir: PathBuf,
    src: PathBuf,
    out: PathBuf,
    vault: PathBuf,
    project: bool,
}

impl Case {
    fn new(name: &str, project: bool) -> Case {
        let dir = scratch(&format!("place_{name}_{project}"));
        let c = Case {
            src: dir.join("src"),
            out: dir.join("out"),
            vault: dir.join("vault"),
            dir,
            project,
        };
        write(&c.src.join("a.log"), b"peer 10.9.8.7 up\n");
        write(&c.src.join("m/x.log"), b"peer 10.9.8.6 up\n");
        write(&c.src.join("z-10.9.8.5.log"), b"peer 10.9.8.5 up\n");
        write(&c.out.join("old.txt"), b"kept\n");
        if project {
            // a vault with a map from an earlier run
            let first = c.dir.join("first");
            write(&first.join("q.log"), b"peer 10.7.7.7 up\n");
            let to = c.dir.join("first-out");
            let r = run(&[&"strip", &first, &to, &"--project", &c.vault]);
            assert_eq!(r.status.code(), Some(0), "{}", stderr(&r));
        }
        c
    }

    fn strip(&self) -> Output {
        if self.project {
            run(&[&"strip", &self.src, &self.out, &"--project", &self.vault])
        } else {
            run(&[&"strip", &self.src, &self.out])
        }
    }

    /// Strip must be refused: exit 1, one error line that ends in the path `at` and
    /// shows no value, and everything as it was before.
    fn refused(&self, words: &str, at: &str) {
        let before = listing(&self.dir);
        let r = self.strip();
        let err = stderr(&r);
        assert_eq!(r.status.code(), Some(1), "{err}");
        let errors: Vec<&str> = err.lines().filter(|l| l.starts_with("error:")).collect();
        assert_eq!(errors.len(), 1, "{err}");
        assert!(errors[0].contains("nothing was "), "{err}");
        assert!(errors[0].contains(words), "{words}: {err}");
        assert!(errors[0].ends_with(&format!("/{at})")), "{at}: {err}");
        assert!(!err.contains("10.9.8."), "{err}");
        assert!(r.stdout.is_empty());
        // the target, the vault and its map, the source with no `_pii`, and no lock or
        // staging folder anywhere
        assert_eq!(listing(&self.dir), before);
    }
}

#[test]
fn a_target_with_a_name_in_the_way_is_refused_before_anything_is_published() {
    const FOLDER: &str = "1 output cannot be placed in the target, because a folder has its name";
    for project in [false, true] {
        let c = Case::new("folder", project);
        write(&c.out.join("m/x.log/inside.txt"), b"kept\n");
        c.refused(FOLDER, "out/m/x.log");

        let c = Case::new("file", project);
        write(&c.out.join("m"), b"kept\n");
        c.refused("because a file has the name of its folder", "out/m");

        let c = Case::new("notice", project);
        write(&c.src.join("p.png"), b"\x89PNG\r\n\x1a\n\0\0");
        fs::create_dir_all(c.out.join("_WITHHELD.txt")).unwrap();
        c.refused(FOLDER, "out/_WITHHELD.txt");

        let c = Case::new("derivative", project);
        let db = rusqlite::Connection::open(c.src.join("c.db")).unwrap();
        db.execute_batch("create table t(a); insert into t values('peer 10.9.8.4');")
            .unwrap();
        drop(db);
        fs::create_dir_all(c.out.join("c.db.txt")).unwrap();
        c.refused(FOLDER, "out/c.db.txt");

        let c = Case::new("archive", project);
        let mut z = zip::ZipWriter::new(fs::File::create(c.src.join("y.zip")).unwrap());
        z.start_file("k.log", zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"peer 10.9.8.3 up\n").unwrap();
        z.finish().unwrap();
        fs::create_dir_all(c.out.join("y.zip")).unwrap();
        c.refused(FOLDER, "out/y.zip");
    }
}

#[test]
fn the_error_counts_every_output_and_shows_the_first_path_masked() {
    let c = Case::new("many", false);
    // the token names of a first run into another target, taken over by hand
    let named = c.dir.join("named");
    let r = run(&[&"strip", &c.src, &named, &"--pii-dir", &c.dir.join("zone")]);
    assert_eq!(r.status.code(), Some(0), "{}", stderr(&r));
    let name = listing(&named)
        .into_keys()
        .find(|p| p.to_string_lossy().starts_with("z-"))
        .unwrap();
    fs::create_dir_all(c.out.join(&name)).unwrap();
    c.refused("1 output cannot", &format!("out/{}", name.display()));
    write(&c.out.join("m"), b"kept\n");
    write(&c.src.join("m/y.log"), b"quiet\n");
    c.refused(
        "3 outputs cannot be placed in the target, the first because a file",
        "out/m",
    );
}

#[test]
fn what_an_output_may_replace_is_still_replaced_and_a_link_is_never_followed() {
    let c = Case::new("replace", true);
    let first = c.strip();
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    let copy = listing(&c.out);
    // a second run into the same target works as before and gives the same copy
    let second = c.strip();
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    assert_eq!(listing(&c.out), copy);
    // a link in the place of an output is replaced, and what it leads to left alone
    let outside = c.dir.join("outside");
    write(&outside.join("note.txt"), b"kept\n");
    for to in [outside.join("note.txt"), outside.clone(), c.dir.join("no")] {
        fs::remove_file(c.out.join("a.log")).unwrap();
        symlink(&to, c.out.join("a.log")).unwrap();
        let r = c.strip();
        assert_eq!(r.status.code(), Some(0), "{}", stderr(&r));
        assert_eq!(listing(&c.out), copy);
        assert_eq!(listing(&outside).len(), 1);
        assert_eq!(fs::read(outside.join("note.txt")).unwrap(), b"kept\n");
    }
    // a name in another letter case is another name here (the rule of a file system
    // that joins the two is in the unit tests of `run::place`)
    if !c.out.join("A.LOG").exists() {
        fs::create_dir_all(c.out.join("A.LOG")).unwrap();
        fs::create_dir_all(c.out.join("M")).unwrap();
        let r = c.strip();
        assert_eq!(r.status.code(), Some(0), "{}", stderr(&r));
    }
}

#[test]
fn a_target_folder_that_cannot_be_written_is_found_before_anything_is_published() {
    let mode = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    // a failed run of this test may have left its target closed
    let old = Path::new(env!("CARGO_TARGET_TMPDIR")).join("place_locked_true/out");
    if old.exists() {
        mode(&old, 0o755);
    }
    let c = Case::new("locked", true);
    let locked = c.out.join("m");
    fs::create_dir_all(&locked).unwrap();
    mode(&locked, 0o555);
    if fs::write(locked.join("probe"), b"").is_ok() {
        // run as root: no folder is closed to it
        return;
    }
    c.refused("1 output cannot be placed in the target, because", "out/m");
    mode(&locked, 0o755);
    mode(&c.out, 0o555);
    c.refused("2 outputs cannot be placed in the target, the first", "out");
    mode(&c.out, 0o755);
    // the same target takes the copy once it can be written
    let r = c.strip();
    assert_eq!(r.status.code(), Some(0), "{}", stderr(&r));
}

#[test]
fn an_output_path_too_long_below_this_target_is_found_before_anything_is_published() {
    let mut c = Case::new("long", false);
    let part = "d".repeat(200);
    let mut deep = c.src.clone();
    while deep.as_os_str().len() < 3700 {
        deep.push(&part);
    }
    write(&deep.join("deep.log"), b"quiet\n");
    c.out = c.dir.join("t".repeat(200)).join("u".repeat(200));
    write(&c.out.join("old.txt"), b"kept\n");
    c.refused(
        "1 output cannot be placed in the target, because",
        "deep.log",
    );
}

#[test]
fn a_place_the_run_cannot_save_its_own_files_to_is_found_before_anything_is_published() {
    for name in ["map.json", "legend.json", "manifest_log.jsonl"] {
        let c = Case::new("vault", true);
        fs::remove_file(c.vault.join(name)).unwrap();
        fs::create_dir(c.vault.join(name)).unwrap();
        c.refused(
            "a folder has the name of a file this run must save",
            &format!("vault/{name}"),
        );
    }
    for name in ["decode.json", "report.json", "report.html", "manifest.json"] {
        let c = Case::new("zone", false);
        fs::create_dir_all(c.src.join("_pii").join(name)).unwrap();
        c.refused(
            "a folder has the name of a file this run must save",
            &format!("_pii/{name}"),
        );
    }
}

#[test]
fn reverse_and_reconcile_into_a_tree_with_a_name_in_the_way_change_nothing() {
    let c = Case::new("back", true);
    let r = c.strip();
    assert_eq!(r.status.code(), Some(0), "{}", stderr(&r));
    let map = c.vault.join("map.json");
    let refused = |args: &[&dyn AsRef<std::ffi::OsStr>], words: &str| {
        let before = listing(&c.dir);
        let r = run(args);
        let err = stderr(&r);
        assert_eq!(r.status.code(), Some(1), "{err}");
        assert_eq!(err.lines().count(), 1, "{err}");
        assert!(err.contains(words), "{words}: {err}");
        assert_eq!(listing(&c.dir), before);
    };
    let folder = c.dir.join("back-folder");
    fs::create_dir_all(folder.join("a.log")).unwrap();
    let file = c.dir.join("back-file");
    write(&file.join("m"), b"kept\n");
    for to in [&folder, &file] {
        let full = "output folder is not empty";
        refused(&[&"reverse", &c.out, to, &"--map", &map], full);
        refused(&[&"reconcile", &c.out, to, &"--map", &map], full);
        refused(&[&"reconcile", &c.out, to, &"--project", &c.vault], full);
    }
    // one file, onto a folder
    let to = folder.join("a.log");
    refused(
        &[&"reverse", &c.out.join("a.log"), &to, &"--map", &map],
        "cannot write",
    );
    // the vault's record of the run is written after the copy
    let log = c.vault.join("manifest_log.jsonl");
    fs::remove_file(&log).unwrap();
    fs::create_dir(&log).unwrap();
    let to = c.dir.join("new");
    refused(
        &[&"reconcile", &c.out, &to, &"--project", &c.vault],
        "a folder has the name of a file this run must save",
    );
}

/// A file that fails the check goes to quarantine after the others are published.
#[cfg(feature = "test-faults")]
#[test]
fn a_quarantine_place_that_is_a_file_is_found_before_anything_is_published() {
    let c = Case::new("quarantine", true);
    write(&c.vault.join("quarantine"), b"kept\n");
    let before = listing(&c.dir);
    let r = Command::new(env!("CARGO_BIN_EXE_piiscrub-rs"))
        .arg("strip")
        .args([&c.src, &c.out])
        .arg("--project")
        .arg(&c.vault)
        .env("PIISCRUB_TEST_FAULT", "raw-stage:a.log")
        .output()
        .unwrap();
    let err = stderr(&r);
    assert_eq!(r.status.code(), Some(1), "{err}");
    assert!(
        err.contains("a file has the name of a folder this run must write to"),
        "{err}"
    );
    assert_eq!(listing(&c.dir), before);
}
