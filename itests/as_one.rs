//! `run` for tests that start the program: every `strip` is first done with several
//! workers (`--jobs`, feature F12) at the same paths, and must leave to the byte what the
//! run with one worker leaves, which is the run the test then goes on with.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[path = "workers.rs"]
mod workers;

use workers::{Left, same};

/// Workers, and the order a test-faults build makes them end in.
const MANY: [(&str, &str); 3] = [("2", "tail-first"), ("4", "ahead"), ("8", "seed:7")];

/// Run the program. A strip names its sensitive folder with `--pii-dir`.
#[track_caller]
pub fn run(args: &[&str]) -> Output {
    let program = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_piiscrub-rs"));
        c.args(args);
        c
    };
    if args[0] != "strip" {
        return program().output().unwrap();
    }
    let after = |name: &str| {
        let at = args.iter().position(|a| *a == name)?;
        Some(Path::new(args[at + 1]))
    };
    let zone = after("--pii-dir").expect("a strip with --pii-dir");
    let roots: Vec<&Path> = [Some(Path::new(args[2])), Some(zone), after("--project")]
        .into_iter()
        .flatten()
        .collect();
    let kept = |p: &Path| PathBuf::from(format!("{}.before", p.display()));
    for p in roots.iter().filter(|p| p.exists()) {
        copy(p, &kept(p));
    }
    let mut left = Vec::new();
    for (jobs, order) in MANY {
        let r = program()
            .args(["--jobs", jobs])
            .env("PIISCRUB_TEST_SCHED", order)
            .output()
            .unwrap();
        left.push((format!("--jobs {jobs}, {order}"), Left::of(r, &roots)));
        for p in &roots {
            let _ = fs::remove_dir_all(p);
            if kept(p).exists() {
                copy(&kept(p), p);
            }
        }
    }
    for p in &roots {
        let _ = fs::remove_dir_all(kept(p));
    }
    let one = program().output().unwrap();
    let want = Left::of(one.clone(), &roots);
    for (what, many) in &left {
        same(&want, many, &format!("{what}: {args:?}"));
    }
    one
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let p = e.unwrap().path();
        let q = to.join(p.file_name().unwrap());
        if p.is_dir() {
            copy(&p, &q);
        } else {
            fs::copy(&p, &q).unwrap();
        }
    }
}
