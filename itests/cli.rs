//! End-to-end checks of the `piiscrub-rs` program on small synthetic trees. The
//! acceptance suite (not published) is the yardstick; these cover the program's
//! own wiring and are quick enough for every `cargo test`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_piiscrub-rs")
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn write(p: &Path, data: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

#[test]
fn strip_verify_reverse_round_trip() {
    let d = scratch("round_trip");
    let src = d.join("src");
    write(
        &src.join("a.log"),
        b"2026-01-02T03:04:05Z peer 10.9.8.7 mail a.b@example.com\n",
    );
    write(
        &src.join("sub/b.log"),
        "caf\u{e9} host srv-ab12.example.org from 10.9.8.7\r\n".as_bytes(),
    );
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let a = fs::read_to_string(out.join("a.log")).unwrap();
    assert_eq!(a, "2026-01-02T03:04:05Z peer <IP_1> mail <EMAIL_1>\n");
    let v = run(&[
        "verify",
        s(&out),
        "--no-progress",
        "--map",
        s(&src.join("_pii/decode.json")),
    ]);
    assert_eq!(v.status.code(), Some(0));
    for rel in ["a.log", "sub/b.log"] {
        let back = d.join("rev.txt");
        let r = run(&[
            "reverse",
            s(&out.join(rel)),
            s(&back),
            "--map",
            s(&src.join("_pii/decode.json")),
        ]);
        assert_eq!(r.status.code(), Some(0));
        assert_eq!(
            fs::read(&back).unwrap(),
            fs::read(src.join(rel)).unwrap(),
            "{rel}"
        );
    }
}

#[test]
fn later_parts_are_refused() {
    let d = scratch("refused");
    let src = d.join("src");
    write(&src.join("a.log"), b"x\n");
    let out = d.join("o");
    for args in [
        vec!["strip", s(&src), s(&out), "--llm"],
        // any value, valid or not: the option itself is refused (D-Q6.2)
        vec!["strip", s(&src), s(&out), "--llm-provider", "bogus"],
        vec!["strip", s(&src), s(&out), "--llm-provider", "openai"],
    ] {
        let r = run(&args);
        assert_eq!(r.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&r.stderr);
        assert!(err.contains("is not in this build"), "{args:?}: {err}");
        if args.iter().any(|a| a.starts_with("--llm")) {
            assert!(err.contains("piiscrub-rs-llm"), "{args:?}: {err}");
        }
        assert!(
            !out.exists() && !src.join("_pii").exists(),
            "{args:?} created something"
        );
    }
}

#[test]
fn a_locked_vault_is_left_alone() {
    let d = scratch("locked");
    let src = d.join("src");
    write(&src.join("a.log"), b"peer 10.1.1.1\n");
    let vault = d.join("vault");
    write(&vault.join(".lock"), b"4242");
    let r = run(&[
        "strip",
        s(&src),
        s(&d.join("o")),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    assert_eq!(r.status.code(), Some(3));
    assert_eq!(fs::read(vault.join(".lock")).unwrap(), b"4242");
    assert!(!d.join("o").exists());
}

#[test]
fn a_left_out_file_gives_exit_12_and_a_notice() {
    let d = scratch("left_out");
    let src = d.join("src");
    write(&src.join("a.log"), b"peer 10.1.1.2\n");
    write(&src.join("p.png"), b"\x89PNG\r\n\x1a\n\x00\x00");
    let out = d.join("o");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(r.status.code(), Some(12));
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.ends_with("p.png\tno-extractor\n"), "{notice}");
    assert!(!out.join("p.png").exists());
}

#[test]
fn a_python_layout_map_with_a_lone_surrogate_round_trips() {
    let d = scratch("surrogate");
    let vault = d.join("vault");
    let map = "{\n  \"_schema\": \"piiscrub-vault/1\",\n  \"key_index\": {\n    \"C\\u0000windows_user_path\\u0000ab\\udce9c\": \"<WINUSER_1>\"\n  },\n  \"entries\": {\n    \"<WINUSER_1>\": {\n      \"original\": \"ab\\udce9c\",\n      \"category\": \"windows_user_path\",\n      \"count\": 1,\n      \"files\": [\n        \"x\\udcff.log\"\n      ],\n      \"entity\": null\n    }\n  },\n  \"counters\": {\n    \"WINUSER\": 1\n  },\n  \"entities\": {},\n  \"entity_counters\": {},\n  \"nets\": {}\n}\n";
    write(&vault.join("map.json"), map.as_bytes());
    let src = d.join("src");
    write(&src.join("a.log"), b"nothing here\n");
    let r = run(&[
        "strip",
        s(&src),
        s(&d.join("o")),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(fs::read_to_string(vault.join("map.json")).unwrap(), map);
    write(&d.join("in.txt"), b"user <WINUSER_1>\n");
    let r = run(&[
        "reverse",
        s(&d.join("in.txt")),
        s(&d.join("out.txt")),
        "--map",
        s(&vault.join("map.json")),
    ]);
    assert_eq!(r.status.code(), Some(0));
    assert_eq!(fs::read(d.join("out.txt")).unwrap(), b"user ab\xe9c\n");
}

fn code(r: &Output) -> Option<i32> {
    r.status.code()
}

fn verify_with_map(out: &Path, map: &Path) -> Option<i32> {
    code(&run(&["verify", s(out), "--no-progress", "--map", s(map)]))
}

#[test]
fn listed_names_with_non_ascii_letters_are_caught_in_every_case() {
    let d = scratch("non_ascii_case");
    let src = d.join("src");
    write(
        &d.join("cfg.toml"),
        "denylist = [\"M\u{fc}ller-Werk\"]\n".as_bytes(),
    );
    write(
        &d.join("ent.csv"),
        "id,type,pretty_name,identifiers,notes\nsw1,device,Core,Z\u{fc}rich-Kern,\n".as_bytes(),
    );
    write(
        &src.join("a.log"),
        "a M\u{dc}LLER-WERK b m\u{fc}ller-werk c M\u{fc}ller-Werk\nx Z\u{dc}RICH-KERN y z\u{fc}rich-kern\n"
            .as_bytes(),
    );
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--config",
        s(&d.join("cfg.toml")),
        "--entities",
        s(&d.join("ent.csv")),
    ]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    let a = fs::read_to_string(out.join("a.log")).unwrap();
    assert_eq!(
        a,
        "a <DENY_1> b <DENY_1> c <DENY_1>\nx <DEV0001.HOST_1> y <DEV0001.HOST_1>\n"
    );
    assert_eq!(
        verify_with_map(&out, &src.join("_pii/decode.json")),
        Some(0)
    );
}

#[test]
fn glued_known_values_converge_in_one_run() {
    let d = scratch("glued");
    let src = d.join("src");
    let (kw, val) = (format!("pass{}", "word"), format!("!Zed9{}", "Pass"));
    write(
        &src.join("a.log"),
        format!("open /home/acct146/x {kw}={val} ok\nlater acct146{val} seen\n").as_bytes(),
    );
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    let a = fs::read_to_string(out.join("a.log")).unwrap();
    assert!(!a.contains("acct146") && !a.contains(&val), "{a}");
    assert_eq!(
        verify_with_map(&out, &src.join("_pii/decode.json")),
        Some(0)
    );
}

#[test]
fn source_files_named_like_the_tools_own_get_a_dup_name() {
    // R19: a reserved name is delivered under `.dupN` with a warning; a name that still
    // matches a staging pattern is withheld with reason `name`
    let d = scratch("sensitive_names");
    let src = d.join("src");
    for rel in [".lock", "report.html", "x.piiscrub-stage-1/a.log", "ok.log"] {
        write(&src.join(rel), b"peer 10.9.8.7 ok\n");
    }
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    let err = String::from_utf8_lossy(&r.stderr).into_owned();
    assert_eq!(code(&r), Some(12), "{err}");
    assert!(out.join("ok.log").is_file());
    for rel in [".lock.dup1", "report.html.dup1"] {
        assert_eq!(
            fs::read_to_string(out.join(rel)).unwrap(),
            "peer <IP_1> ok\n",
            "{rel}"
        );
    }
    for rel in [".lock", "report.html", "x.piiscrub-stage-1"] {
        assert!(!out.join(rel).exists(), "{rel} was published");
    }
    assert!(err.contains("written as .lock.dup1"), "{err}");
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.ends_with("(item 1)\tname\n"), "{notice}");
    // what strip left in the target passes its own verify
    assert_eq!(code(&run(&["verify", s(&out), "--no-progress"])), Some(0));
}

#[test]
fn an_unbounded_custom_match_across_the_first_window_is_replaced() {
    let d = scratch("long_custom");
    let src = d.join("src");
    let mut text = "filler line of plain words only\n".repeat((8 << 20) / 32 - 12_000);
    text.push_str("BLOBSTART ");
    text.push_str(&"w0rd ".repeat(120_000));
    text.push_str("BLOBEND\ntail line\n");
    write(&src.join("a.log"), text.as_bytes());
    write(
        &d.join("cfg.toml"),
        b"[[custom]]\nname = \"blob\"\ntype = \"regex\"\nvalue = \"BLOBSTART [a-z0-9 ]+BLOBEND\"\n",
    );
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--config",
        s(&d.join("cfg.toml")),
    ]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    let a = fs::read_to_string(out.join("a.log")).unwrap();
    assert!(!a.contains("w0rd") && a.ends_with("<BLOB_1>\ntail line\n"));
}

#[cfg(unix)]
#[test]
fn a_named_pipe_in_the_source_is_left_out_without_blocking() {
    let d = scratch("named_pipe");
    let src = d.join("src");
    write(&src.join("a.log"), b"peer 10.4.5.6\n");
    let made = Command::new("mkfifo")
        .arg(src.join("pipe.log"))
        .status()
        .unwrap();
    assert!(made.success());
    let out = d.join("out");
    let mut child = Command::new(bin())
        .args(["strip", s(&src), s(&out), "--no-progress"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if started.elapsed() > std::time::Duration::from_secs(20) {
            let _ = child.kill();
            panic!("strip blocked on the named pipe");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(12));
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("pipe.log\tno-extractor"), "{notice}");
}

/// Every path under `root`, relative, with `/` separators.
fn tree(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            out.push(p.strip_prefix(root).unwrap().to_string_lossy().into_owned());
            if p.is_dir() && !p.is_symlink() {
                stack.push(p);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn a_left_out_file_under_a_home_folder_keeps_the_notice() {
    // audit 2 B1, R17, R18: a user name that is only a folder name under `home` or
    // `Users` (any letter case) is tokenised, and the notice is published
    let d = scratch("home_names");
    let src = d.join("src");
    write(
        &src.join("backup/home/zoltan77/notes.txt"),
        b"hello world\n",
    );
    write(
        &src.join("backup/home/zoltan77/photo.png"),
        b"\x00\x01\x02bin",
    );
    write(
        &src.join("backup/Users/marguerite9/todo.txt"),
        b"plain text\n",
    );
    write(&src.join("backup/USERS/quentin5/a.txt"), b"more text\n");
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(12), "{}", String::from_utf8_lossy(&r.stdout));
    let names = tree(&out).join("\n");
    for user in ["zoltan77", "marguerite9", "quentin5"] {
        assert!(!names.contains(user), "{names}");
    }
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    let line = notice.lines().last().unwrap();
    assert!(
        line.starts_with("backup/home/{WINUSER_") && line.ends_with("}/photo.png\tno-extractor"),
        "{notice}"
    );
    assert!(names.contains("backup/home/{WINUSER_") && names.contains("}/notes.txt"));
    assert_eq!(code(&run(&["verify", s(&out), "--no-progress"])), Some(0));
    assert_eq!(
        verify_with_map(&out, &src.join("_pii/decode.json")),
        Some(0)
    );
}

#[test]
fn a_notice_line_that_still_reads_as_a_value_is_written_as_an_item() {
    // R17, F8.10: a path whose parts read as a value once joined with `/`
    let d = scratch("notice_item");
    let src = d.join("src");
    write(&src.join("ab/cd.png"), b"\x00\x01bin");
    write(&src.join("ok.txt"), b"fine\n");
    let cfg = d.join("cfg.toml");
    write(&cfg, b"[[custom]]\nname = \"pair\"\nvalue = \"ab/cd\"\n");
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--config",
        s(&cfg),
    ]);
    assert_eq!(code(&r), Some(12), "{}", String::from_utf8_lossy(&r.stdout));
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.ends_with("(item 1)\tno-extractor\n"), "{notice}");
    assert!(!notice.contains("ab/cd"), "{notice}");
    assert_eq!(
        code(&run(&[
            "verify",
            s(&out),
            "--no-progress",
            "--config",
            s(&cfg)
        ])),
        Some(0)
    );
}

#[cfg(unix)]
#[test]
fn strip_never_writes_through_a_folder_link_in_the_target() {
    // R22: a symlinked folder in the target is never written through
    let d = scratch("target_link");
    let src = d.join("src");
    write(&src.join("sub/a.log"), b"peer 10.9.8.7 here\n");
    write(&src.join("top.log"), b"peer 10.9.8.6 here\n");
    let out = d.join("out");
    fs::create_dir_all(&out).unwrap();
    fs::create_dir_all(d.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("../elsewhere", out.join("sub")).unwrap();
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    // verify still reports the link itself
    assert_eq!(code(&r), Some(10), "{}", String::from_utf8_lossy(&r.stdout));
    assert_eq!(fs::read_dir(d.join("elsewhere")).unwrap().count(), 0);
    assert!(out.join("top.log").is_file());
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("(item 1)\tname"), "{notice}");
}

#[cfg(unix)]
#[test]
fn a_notice_of_an_earlier_run_that_cannot_be_read_is_kept_and_reported() {
    use std::os::unix::fs::PermissionsExt;
    let long = "a long line of text\n".repeat(100);
    for readable in [true, false] {
        let d = scratch("notice_unread");
        write(&d.join("src1/big-first.txt"), long.as_bytes());
        write(&d.join("src2/big-second.txt"), long.as_bytes());
        let out = d.join("out");
        let notice = out.join("_WITHHELD.txt");
        let strip = |from: &str| {
            let src = d.join(from);
            run(&[
                "strip",
                s(&src),
                s(&out),
                "--max-bytes",
                "1000",
                "--no-progress",
            ])
        };
        assert_eq!(code(&strip("src1")), Some(12));
        let first = fs::read(&notice).unwrap();
        assert!(first.ends_with(b"big-first.txt\toversize\n"));
        let mode = |m| fs::set_permissions(&notice, fs::Permissions::from_mode(m)).unwrap();
        if !readable {
            mode(0);
            if fs::read(&notice).is_ok() {
                // root reads it all the same
                return;
            }
        }
        let r = strip("src2");
        let said = String::from_utf8_lossy(&r.stdout).into_owned();
        if readable {
            assert_eq!(code(&r), Some(12), "{said}");
            let both = fs::read_to_string(&notice).unwrap();
            assert!(both.contains("big-first.txt\toversize\n"), "{both}");
            assert!(both.contains("big-second.txt\toversize\n"), "{both}");
            continue;
        }
        assert_eq!(code(&r), Some(10), "{said}");
        let sum: serde_json::Value = serde_json::from_str(&said).unwrap();
        let leaks = sum["leaks"].as_array().unwrap();
        assert_eq!(leaks.len(), 1, "{said}");
        assert!(leaks[0].to_string().contains("_WITHHELD.txt"), "{said}");
        assert!(leaks[0].to_string().contains("unreadable"), "{said}");
        assert_eq!(notice.metadata().unwrap().permissions().mode() & 0o777, 0);
        mode(0o600);
        assert_eq!(fs::read(&notice).unwrap(), first);
    }
}

#[cfg(unix)]
#[test]
fn reverse_writes_its_output_private() {
    // R27: the restored file holds real values
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("reverse_mode");
    let src = d.join("src");
    write(&src.join("a.log"), b"peer 10.9.8.7\n");
    let out = d.join("out");
    assert_eq!(
        code(&run(&["strip", s(&src), s(&out), "--no-progress"])),
        Some(0)
    );
    let back = d.join("back.log");
    let r = run(&[
        "reverse",
        s(&out.join("a.log")),
        s(&back),
        "--map",
        s(&src.join("_pii/decode.json")),
    ]);
    assert_eq!(code(&r), Some(0));
    assert_eq!(fs::read(&back).unwrap(), b"peer 10.9.8.7\n");
    let mode = fs::metadata(&back).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "mode {mode:o}");
}

#[test]
fn warning_lines_show_a_value_in_a_path_as_its_category() {
    // R2: the `.dupN` warning names the source file without its value
    let d = scratch("masked_warning");
    let src = d.join("src");
    write(&src.join("A-10.1.2.3.log"), b"one\n");
    write(&src.join("a-10.1.2.3.log"), b"two\n");
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    let err = String::from_utf8_lossy(&r.stderr).into_owned();
    assert_eq!(code(&r), Some(0), "{err}");
    assert!(err.contains("a-[ipv4].log: written as"), "{err}");
    assert!(!err.contains("10.1.2.3"), "{err}");
}

#[cfg(unix)]
#[test]
fn error_lines_show_a_value_in_a_path_as_its_category() {
    // R2 for an `error:` line, and R15: a vault folder the failed run created is removed
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("masked_error");
    let src = d.join("src");
    write(&src.join("secret-10.9.9.9/a.log"), b"x\n");
    let locked = src.join("secret-10.9.9.9");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let vault = d.join("newvault");
    let r = run(&[
        "strip",
        s(&src),
        s(&d.join("out")),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    let err = String::from_utf8_lossy(&r.stderr).into_owned();
    assert_eq!(code(&r), Some(1), "{err}");
    assert!(err.contains("secret-[ipv4]"), "{err}");
    assert!(!err.contains("10.9.9.9"), "{err}");
    assert!(!vault.exists(), "the empty vault folder was left behind");
}

#[test]
fn scan_counts_equal_strip_counts_when_a_neighbour_completes_a_match() {
    // R21, audit 2 N2
    let d = scratch("scan_counts");
    let src = d.join("src");
    write(
        &src.join("a.log"),
        b"open /home/acct146/x ok\nlater 2001:db8::acct146 seen\n",
    );
    let field = |out: &Output, key: &str| -> String {
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let at = text.find(key).unwrap_or_else(|| panic!("{key} in {text}"));
        text[at + key.len()..]
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect()
    };
    let scan = run(&[
        "scan",
        s(&src),
        "--no-progress",
        "--pii-dir",
        s(&d.join("z1")),
    ]);
    let strip = run(&[
        "strip",
        s(&src),
        s(&d.join("out")),
        "--no-progress",
        "--pii-dir",
        s(&d.join("z2")),
    ]);
    assert_eq!(code(&scan), Some(0));
    assert_eq!(code(&strip), Some(0));
    assert_eq!(
        field(&scan, "\"would_replace\""),
        field(&strip, "\"replacements\"")
    );
    // the scratch copy scan kept in the sensitive folder is gone
    let left: Vec<String> = tree(&d.join("z1"))
        .into_iter()
        .filter(|p| !p.starts_with("scan_report"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[cfg(feature = "test-faults")]
#[test]
fn a_panic_prints_one_error_line_and_exits_101() {
    // R24: one `error:` line, no source location or backtrace, the lock released. While
    // files are still being read the file is counted, not named, since a later file can
    // make a value in its name known (itests/meeting.rs has the named case)
    let d = scratch("panic");
    let src = d.join("src");
    write(&src.join("a.log"), b"peer 10.1.1.1\n");
    write(&src.join("10.2.2.2.log"), b"peer 10.1.1.3\n");
    let vault = d.join("vault");
    let r = Command::new(bin())
        .args([
            "strip",
            s(&src),
            s(&d.join("out")),
            "--no-progress",
            "--project",
            s(&vault),
        ])
        .env("PIISCRUB_TEST_FAULT", "panic:10.2.2.2.log")
        .env("RUST_BACKTRACE", "1")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&r.stderr).into_owned();
    assert_eq!(code(&r), Some(101), "{err}");
    assert_eq!(
        err, "error: internal error, please report it (file 1 of 2)\n",
        "{err}"
    );
    assert!(!vault.join(".lock").exists());
}

/// Audit 3 B1: three files where a longer value (a login) is learned after a shorter
/// one inside it (an account from a home path), and a copy of the second file that the
/// walk meets after the third.
fn nested_tree(src: &Path) {
    let (user, login) = (format!("us{}=", "er"), format!("log{}: ", "in"));
    let mut a0 = String::from("open /home/jdoe/notes\n");
    for i in 0..80 {
        a0.push_str(&format!("peer 10.50.{}.{} up\n", 100 + i, 100 + i));
    }
    write(&src.join("a0.log"), a0.as_bytes());
    let a1 = "ticket raised by jdoe.kowalczyk yesterday\nmail from jdoe-admin today\n";
    write(&src.join("a1.log"), a1.as_bytes());
    write(&src.join("z1.log"), a1.as_bytes());
    write(
        &src.join("a2.log"),
        format!(
            "session {user}jdoe.kowalczyk ok\nsession {login}jdoe-admin ok\nticket raised by jdoe.kowalczyk yesterday\n"
        )
        .as_bytes(),
    );
}

#[test]
fn a_value_learned_after_a_shorter_one_inside_it_is_replaced_whole_in_one_run() {
    let d = scratch("nested_values");
    let src = d.join("src");
    nested_tree(&src);
    let vault = d.join("vault");
    let strip = |out: &Path, zone: &str| {
        let r = run(&[
            "strip",
            s(&src),
            s(out),
            "--no-progress",
            "--project",
            s(&vault),
            "--pii-dir",
            s(&d.join(zone)),
        ]);
        assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    };
    let (o1, o2) = (d.join("o1"), d.join("o2"));
    strip(&o1, "z1");
    let want = "ticket raised by <LOGIN_1> yesterday\nmail from <LOGIN_2> today\n";
    let a1 = fs::read_to_string(o1.join("a1.log")).unwrap();
    assert_eq!(a1, want);
    assert_eq!(fs::read_to_string(o1.join("z1.log")).unwrap(), want);
    let a2 = fs::read_to_string(o1.join("a2.log")).unwrap();
    assert!(
        a2.ends_with("ticket raised by <LOGIN_1> yesterday\n"),
        "{a2}"
    );
    // a second run on the same input and vault writes the same copy: the first run
    // converged by itself (spec 5.7 rule 3)
    strip(&o2, "z2");
    assert_eq!(tree(&o1), tree(&o2));
    for f in tree(&o1) {
        assert_eq!(
            fs::read(o1.join(&f)).unwrap(),
            fs::read(o2.join(&f)).unwrap(),
            "{f}"
        );
    }
}

#[test]
fn a_known_value_never_takes_part_of_an_address_a_neighbour_completes() {
    // audit 3 B1, second form: `2001` is a value from an earlier file; the address is
    // recognised once the mail address beside it is a token, and is replaced whole
    let d = scratch("glued_address");
    let src = d.join("src");
    let mut a0 = format!("Author{}: Basic 2001\n", "ization");
    for i in 0..80 {
        a0.push_str(&format!("peer 10.50.{}.{} up\n", 100 + i, 100 + i));
    }
    write(&src.join("a0.log"), a0.as_bytes());
    let line = "word&2001:db8:e90c:c521::740_u9743.q57@mail77.example.org ok\n";
    write(&src.join("a1.log"), line.as_bytes());
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(
        fs::read_to_string(out.join("a1.log")).unwrap(),
        "word&<IPV6_1><EMAIL_1> ok\n"
    );
    assert_eq!(
        verify_with_map(&out, &src.join("_pii/decode.json")),
        Some(0)
    );
}

#[cfg(unix)]
#[test]
fn a_sensitive_folder_that_cannot_be_made_stops_strip_before_the_copy() {
    // audit 3 B3, spec 2.6 step 1
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("zone_first");
    let src = d.join("src");
    write(&src.join("a.log"), b"peer 10.1.2.3 up\n");
    // a --pii-dir that is an existing file
    let not_dir = d.join("zone-file");
    write(&not_dir, b"x");
    let out = d.join("out1");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--pii-dir",
        s(&not_dir),
    ]);
    assert_eq!(code(&r), Some(1), "{}", String::from_utf8_lossy(&r.stderr));
    assert!(!out.exists(), "the target was created: {:?}", tree(&out));
    // a source that cannot be written to, with the default sensitive folder in it
    fs::set_permissions(&src, fs::Permissions::from_mode(0o555)).unwrap();
    let out = d.join("out2");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(code(&r), Some(1), "{}", String::from_utf8_lossy(&r.stderr));
    assert!(
        String::from_utf8_lossy(&r.stderr).contains("cannot create the sensitive folder"),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(!out.exists(), "the target was created: {:?}", tree(&out));
    assert!(!src.join("_pii").exists());
    // a run that fails after making the sensitive folder (here the staging folder
    // cannot be made) removes the folder again when it left it empty
    let ro = d.join("ro");
    fs::create_dir_all(&ro).unwrap();
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
    let zone = d.join("zone3");
    let r = run(&[
        "strip",
        s(&src),
        s(&ro.join("out")),
        "--no-progress",
        "--pii-dir",
        s(&zone),
    ]);
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(code(&r), Some(1), "{}", String::from_utf8_lossy(&r.stderr));
    assert!(!zone.exists());
}

#[test]
fn an_entity_table_on_a_new_vault_writes_the_map_the_python_edition_writes() {
    // audit 4 B3, spec 6.1: registering an entity adds no plain key. The expected bytes
    // are what the Python baseline wrote for this input (synthetic).
    let d = scratch("entity_map_parity");
    let src = d.join("src");
    write(
        &src.join("a.log"),
        b"host 10.9.8.7 srv db01.corp.example.org again 10.9.8.7\n",
    );
    let ent = d.join("ent.csv");
    write(
        &ent,
        b"id,type,pretty_name,identifiers,notes\nsw1,device,Core,10.9.8.7;db01.corp.example.org,\n",
    );
    let vault = d.join("vault");
    let r = run(&[
        "strip",
        s(&src),
        s(&d.join("out")),
        "--project",
        s(&vault),
        "--entities",
        s(&ent),
        "--no-progress",
    ]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    let want = r#"{
  "_schema": "piiscrub-vault/1",
  "key_index": {
    "E\u0000sw1\u0000IP\u000010.9.8.7": "<DEV0001.IP_1>",
    "E\u0000sw1\u0000HOST\u0000db01.corp.example.org": "<DEV0001.HOST_1>"
  },
  "entries": {
    "<DEV0001.IP_1>": {
      "original": "10.9.8.7",
      "category": "ipv4",
      "count": 2,
      "files": [
        "a.log"
      ],
      "entity": "sw1"
    },
    "<DEV0001.HOST_1>": {
      "original": "db01.corp.example.org",
      "category": "fqdn",
      "count": 1,
      "files": [
        "a.log"
      ],
      "entity": "sw1"
    }
  },
  "counters": {
    "DEV0001.IP": 1,
    "DEV0001.HOST": 1
  },
  "entities": {
    "sw1": {
      "label": "DEV0001",
      "type": "device",
      "pretty": "Core",
      "notes": ""
    }
  },
  "entity_counters": {
    "DEV": 1
  },
  "nets": {}
}
"#;
    assert_eq!(fs::read_to_string(vault.join("map.json")).unwrap(), want);
}

#[test]
fn a_known_address_in_another_notation_after_a_colon_is_replaced_and_verified() {
    // audit 4 B1, end to end, with a small known set and with a large one (more than
    // 16,384 values, matched through the hash table)
    for large in [false, true] {
        let d = scratch(if large {
            "notation_large"
        } else {
            "notation_small"
        });
        let src = d.join("src");
        let mut a = String::from(
            "Physical Address 00-1B-44-11-3A-B7 and fe80:0:0:0:1ff:fe23:4567:890a\nnext 2001:db8::1 and 10.9.8.7\n",
        );
        if large {
            for i in 0..17_000u32 {
                a.push_str(&format!(
                    "peer 10.{}.{}.{} up\n",
                    100 + i / 65_536,
                    (i / 256) % 256,
                    i % 256
                ));
            }
        }
        write(&src.join("a.log"), a.as_bytes());
        let b = "link/ether mac:00:1b:44:11:3a:b7 up\nsmac:00:1B:44:11:3A:B7\nab:001b.4411.3ab7\n\
                 id:001B44113AB7\nfrom:fe80::1ff:fe23:4567:890a\naddr:2001:DB8:0:0::1\nx::2001:db8::1\n\
                 port 5.010.009.008.007\n";
        write(&src.join("b.log"), b.as_bytes());
        let out = d.join("out");
        let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
        assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
        let got = fs::read_to_string(out.join("b.log")).unwrap();
        assert_eq!(
            got,
            "link/ether mac:<MAC_1> up\nsmac:<MAC_1>\nab:<MAC_1>\nid:<MAC_1>\nfrom:<IPV6_1>\n\
             addr:<IPV6_2>\nx::<IPV6_2>\nport 5.<IP_1>\n",
            "large {large}"
        );
        assert_eq!(
            verify_with_map(&out, &src.join("_pii/decode.json")),
            Some(0)
        );
        // verify with the map reports each of them in a copy that still holds them
        let raw = d.join("raw");
        write(&raw.join("b.log"), b.as_bytes());
        let v = run(&[
            "verify",
            s(&raw),
            "--map",
            s(&src.join("_pii/decode.json")),
            "--no-progress",
        ]);
        assert_eq!(code(&v), Some(10));
        let j = String::from_utf8_lossy(&v.stdout);
        assert!(j.contains("\"leak_count\": 8"), "large {large}: {j}");
    }
}

/// Run the program with its data segment capped at `kb` kilobytes (`ulimit -d`).
#[cfg(unix)]
fn run_capped(kb: u32, args: &[&str]) -> Output {
    Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit -d {kb} && exec \"$0\" \"$@\""))
        .arg(bin())
        .args(args)
        .output()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn memory_stays_flat_when_a_known_value_recurs_on_every_line() {
    // audit 4 B2, spec 8.4 and 7.4: findings are counted, not collected. Under this
    // data-segment limit the build before the fix aborted on this 32 MB file, in strip
    // and in verify; this build passes both under 64 MB
    let d = scratch("flat_known");
    let src = d.join("src");
    let mut text = b"login user=acct042\n".to_vec();
    let line = b"2026-12-21T10:15:00Z sshd[4711]: session closed for acct042 on tty3\n";
    for _ in 0..480_000 {
        text.extend_from_slice(line);
    }
    write(&src.join("a.log"), &text);
    drop(text);
    let (out, zone) = (d.join("out"), d.join("zone"));
    let r = run_capped(
        81_920,
        &[
            "strip",
            s(&src),
            s(&out),
            "--pii-dir",
            s(&zone),
            "--no-progress",
        ],
    );
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    let got = fs::read_to_string(out.join("a.log")).unwrap();
    assert!(!got.contains("acct042"));
    assert_eq!(got.matches("<LOGIN_1>").count(), 480_001);
    let map = zone.join("decode.json");
    let v = run_capped(
        81_920,
        &["verify", s(&src), "--map", s(&map), "--no-progress"],
    );
    assert_eq!(code(&v), Some(10), "{}", String::from_utf8_lossy(&v.stderr));
    let j = String::from_utf8_lossy(&v.stdout);
    assert!(
        j.contains("\"leak_count\": 480001"),
        "{}",
        &j[..j.len().min(400)]
    );
    assert_eq!(j.matches("\"category\"").count(), 50);
}

#[test]
fn the_report_lists_every_leak_past_the_first_fifty() {
    // audit 4 B2: the summary carries the first 50 and the report all of them, the
    // rest streamed from a spool in the private staging folder (spec 2.4, 7.4)
    let d = scratch("report_all_leaks");
    let src = d.join("src");
    write(&src.join("a.log"), b"peer 10.1.2.3 up\n");
    let out = d.join("out");
    let mut old = String::new();
    for i in 0..120 {
        old.push_str(&format!("old 10.7.{}.{} line\n", i / 200, i % 200 + 1));
    }
    write(&out.join("old.log"), old.as_bytes());
    let zone = d.join("zone");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--pii-dir",
        s(&zone),
        "--no-progress",
    ]);
    assert_eq!(code(&r), Some(10), "{}", String::from_utf8_lossy(&r.stderr));
    let summary = String::from_utf8_lossy(&r.stdout);
    assert_eq!(summary.matches("\"category\"").count(), 50);
    let report = fs::read_to_string(zone.join("report.json")).unwrap();
    let start = report.find("\"leaks\": [").expect("leaks in the report");
    let list = &report[start..];
    assert_eq!(list.matches("\"category\": \"ipv4\"").count(), 120);
    for i in 1..=120 {
        assert!(
            list.contains(&format!("\"line\": {i}\n")),
            "line {i} missing"
        );
    }
    // the document is still the Python layout: the list is the last key
    assert!(report.ends_with("\n    }\n  ]\n}\n"));
    // and nothing of the spool is left behind
    assert!(fs::read_dir(&d).unwrap().all(|e| {
        let n = e.unwrap().file_name();
        !n.to_string_lossy().contains("piiscrub-stage")
    }));
}

#[cfg(unix)]
#[test]
fn a_notice_path_that_is_a_link_is_never_read_or_replaced() {
    // final review S1: a `_WITHHELD.txt` in the target that links outside is not read
    // through, not replaced, and reported, so the run exits 10
    let d = scratch("notice_link");
    let src = d.join("src");
    write(&src.join("a.log"), b"peer 10.1.1.2\n");
    write(&src.join("p.png"), b"\x89PNG\r\n\x1a\n\x00\x00");
    let outside = d.join("outside.txt");
    write(&outside, b"OutsideText4417 kept elsewhere\n");
    let out = d.join("out");
    fs::create_dir_all(&out).unwrap();
    std::os::unix::fs::symlink(&outside, out.join("_WITHHELD.txt")).unwrap();
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(10), "{}", String::from_utf8_lossy(&r.stderr));
    let summary = String::from_utf8_lossy(&r.stdout);
    assert!(
        summary.contains("\"file\": \"_WITHHELD.txt\"") && summary.contains("\"unreadable\""),
        "{summary}"
    );
    let link = fs::symlink_metadata(out.join("_WITHHELD.txt")).unwrap();
    assert!(link.file_type().is_symlink());
    assert_eq!(fs::read_link(out.join("_WITHHELD.txt")).unwrap(), outside);
    assert_eq!(
        fs::read(&outside).unwrap(),
        b"OutsideText4417 kept elsewhere\n"
    );
    for name in tree(&out) {
        let p = out.join(&name);
        if fs::symlink_metadata(&p).unwrap().is_file() {
            let body = fs::read_to_string(&p).unwrap();
            assert!(!body.contains("OutsideText4417"), "{name}: {body}");
        }
    }
    assert!(out.join("a.log").is_file());
}

#[test]
fn a_mac_after_a_label_and_a_colon_is_replaced_and_verified() {
    // final review S4, ruling R31: `mac:`, `smac:`, `hw:` and `src-mac:` are labels; a
    // seventh pair is not
    let d = scratch("mac_label");
    let src = d.join("src");
    let text = "dev mac:00:1b:44:11:3a:b7 up\nsmac:00:1b:44:11:3a:b8\nhw:00-1B-44-11-3A-B9 x\n\
                src-mac:00:1b:44:11:3a:ba;\nab:00:1b:44:11:3a:bb\n";
    write(&src.join("a.log"), text.as_bytes());
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(
        fs::read_to_string(out.join("a.log")).unwrap(),
        "dev mac:<MAC_1> up\nsmac:<MAC_2>\nhw:<MAC_3> x\nsrc-mac:<MAC_4>;\nab:00:1b:44:11:3a:bb\n"
    );
    // verify uses the same shape: the four labelled addresses in a raw copy, not the run
    // of seven pairs
    let raw = d.join("raw");
    write(&raw.join("a.log"), text.as_bytes());
    let v = run(&["verify", s(&raw), "--no-progress"]);
    assert_eq!(code(&v), Some(10));
    let j = String::from_utf8_lossy(&v.stdout);
    assert!(j.contains("\"leak_count\": 4"), "{j}");
    assert_eq!(
        verify_with_map(&out, &src.join("_pii/decode.json")),
        Some(0)
    );
}

#[test]
fn an_entity_identifier_that_is_a_well_known_address_is_replaced_in_any_notation() {
    // final review A1: entity identifiers override the well-known exemption (spec 4.3)
    let d = scratch("entity_wellknown");
    let src = d.join("src");
    let text = "a 127.000.000.002 b\nc ff02:0:0:0:0:0:0:1 d\ne FFFF.FFFF.FFFF f\n\
                g 127.0.0.2 h\nlo 127.0.0.1 kept\n";
    write(&src.join("a.log"), text.as_bytes());
    let ent = d.join("ent.csv");
    write(
        &ent,
        b"id,type,pretty_name,identifiers,notes\nsw1,device,Core,127.0.0.2;ff02::1;ff:ff:ff:ff:ff:ff,\n",
    );
    let cfg = d.join("cfg.toml");
    write(&cfg, b"keep_wellknown = true\n");
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--entities",
        s(&ent),
        "--config",
        s(&cfg),
        "--no-progress",
    ]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    let got = fs::read_to_string(out.join("a.log")).unwrap();
    for gone in ["127.000.000.002", "ff02:0:0", "FFFF.FFFF", "127.0.0.2"] {
        assert!(!got.contains(gone), "{gone} left in {got}");
    }
    assert_eq!(got.matches("<DEV0001.").count(), 4, "{got}");
    assert!(got.ends_with("lo 127.0.0.1 kept\n"), "{got}");
    // verify of an untouched copy reports each of them
    let raw = d.join("raw");
    write(&raw.join("a.log"), text.as_bytes());
    let v = run(&[
        "verify",
        s(&raw),
        "--entities",
        s(&ent),
        "--config",
        s(&cfg),
        "--no-progress",
    ]);
    assert_eq!(code(&v), Some(10));
    let j = String::from_utf8_lossy(&v.stdout);
    assert!(j.contains("\"leak_count\": 4"), "{j}");
}

#[cfg(unix)]
#[test]
fn an_error_line_never_shows_a_value_learned_earlier_in_the_run() {
    // final review A2: a path printed during a run is checked against the whole map
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("masked_new_value");
    let src = d.join("src");
    write(&src.join("a.log"), b"open /home/zoltan77/x ok\n");
    let locked = src.join("zoltan77");
    write(&locked, b"x\n");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&locked).is_ok() {
        return; // running as root: permissions do not block reads
    }
    let r = run(&["strip", s(&src), s(&d.join("out")), "--no-progress"]);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();
    let err = String::from_utf8_lossy(&r.stderr).into_owned();
    assert_eq!(code(&r), Some(1), "{err}");
    assert!(err.contains("error: cannot read"), "{err}");
    assert!(!err.contains("zoltan77"), "{err}");
}

#[test]
fn config_errors_never_print_config_text() {
    // final review A3: neither the TOML parser's message nor the regex compiler's is
    // passed through, and no config value is quoted
    let d = scratch("config_errors");
    let src = d.join("src");
    write(&src.join("a.log"), b"x\n");
    let cases: [(&str, &str, &str); 5] = [
        (
            "toml",
            "keep_wellknown = true\ndenylist = [\"PlantedWord77\" \"oops\"]\n",
            "line 2",
        ),
        (
            "regex",
            "[[custom]]\nname = \"serial\"\nvalue = \"PlantedRegex42([a-z\"\n",
            "custom rule 1 ('serial')",
        ),
        (
            "tlds",
            "extra_tlds = [\"PlantedTld55!\"]\n",
            "extra_tlds entry 1",
        ),
        (
            "type",
            "[[custom]]\nname = \"serial\"\ntype = \"PlantedType66\"\nvalue = \"x\"\n",
            "type must be regex or literal",
        ),
        (
            "style",
            "alias_style = \"PlantedStyle88\"\n",
            "alias_style must be",
        ),
    ];
    for (tag, body, want) in cases {
        let cfg = d.join(format!("{tag}.toml"));
        write(&cfg, body.as_bytes());
        let out = d.join(format!("out-{tag}"));
        let r = run(&[
            "strip",
            s(&src),
            s(&out),
            "--config",
            s(&cfg),
            "--no-progress",
        ]);
        let err = String::from_utf8_lossy(&r.stderr).into_owned();
        assert_eq!(code(&r), Some(1), "{tag}: {err}");
        assert!(err.contains(&format!("{tag}.toml")), "{tag}: {err}");
        assert!(err.contains(want), "{tag}: {err}");
        assert!(!err.contains("Planted"), "{tag}: {err}");
        assert!(!out.exists(), "{tag}: target created");
    }
}

#[test]
fn a_name_made_too_long_by_its_dup_suffix_is_withheld() {
    // final review A4: the run goes on, writes the map and exits 12
    let d = scratch("dup_too_long");
    let src = d.join("src");
    let lower = "b".repeat(251);
    let upper = format!("B{}", "b".repeat(250));
    write(&src.join(&lower), b"one\n");
    write(&src.join(&upper), b"two\n");
    write(&src.join("plain.log"), b"peer 10.4.4.4\n");
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    let err = String::from_utf8_lossy(&r.stderr).into_owned();
    assert_eq!(code(&r), Some(12), "{err}");
    assert!(src.join("_pii/decode.json").is_file());
    assert_eq!(
        fs::read_to_string(out.join("plain.log")).unwrap(),
        "peer <IP_1>\n"
    );
    let published = [&lower, &upper]
        .iter()
        .filter(|n| out.join(n.as_str()).is_file())
        .count();
    assert_eq!(published, 1);
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    let entries: Vec<&str> = notice.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(entries, vec!["(item 1)\tname"], "{notice}");
}

#[test]
fn reverse_restores_a_token_longer_than_255_characters() {
    // final review A5
    let d = scratch("long_token");
    let src = d.join("src");
    let text = "unit SN-77812 here and SN-77812\n";
    write(&src.join("a.log"), text.as_bytes());
    let cfg = d.join("cfg.toml");
    write(
        &cfg,
        format!(
            "[[custom]]\nname = \"{}\"\ntype = \"literal\"\nvalue = \"SN-77812\"\n",
            "a".repeat(256)
        )
        .as_bytes(),
    );
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--config",
        s(&cfg),
        "--no-progress",
    ]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    let stripped = fs::read_to_string(out.join("a.log")).unwrap();
    assert!(!stripped.contains("SN-77812"), "{stripped}");
    let token = format!("<{}_1>", "A".repeat(256));
    assert_eq!(token.len(), 260);
    assert_eq!(stripped.matches(&token).count(), 2, "{stripped}");
    let back = d.join("back.log");
    let r = run(&[
        "reverse",
        s(&out.join("a.log")),
        s(&back),
        "--map",
        s(&src.join("_pii/decode.json")),
    ]);
    assert_eq!(code(&r), Some(0));
    assert_eq!(fs::read_to_string(&back).unwrap(), text);
}

#[cfg(unix)]
#[test]
fn only_staging_folders_this_program_could_have_made_are_removed() {
    // final review S2: a real folder, not a link or a file, whose id is digits and
    // hyphens (or hex digits, as the frozen suite plants) and nothing else
    let d = scratch("stale_staging");
    let src = d.join("src");
    write(&src.join("a.log"), b"peer 10.3.3.3\n");
    let out = d.join("out");
    let stale = d.join("out.piiscrub-stage-4242-17");
    let stale_hex = d.join("out.piiscrub-stage-deadbeef");
    let other = d.join("out.piiscrub-stage-keep-me");
    let other2 = d.join("out.piiscrub-stage-12-34x");
    let file = d.join("out.piiscrub-stage-5-6");
    let elsewhere = d.join("elsewhere");
    for dir in [&stale, &stale_hex, &other, &other2, &elsewhere] {
        write(&dir.join("x"), b"y\n");
    }
    write(&file, b"a file, not a folder\n");
    let link = d.join("out.piiscrub-stage-7-8");
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    assert!(!stale.exists(), "the leftover staging folder was kept");
    assert!(!stale_hex.exists(), "the leftover staging folder was kept");
    assert!(other.join("x").is_file());
    assert!(other2.join("x").is_file());
    assert!(file.is_file());
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(elsewhere.join("x").is_file());
    // one that cannot be removed is named in a warning, not passed over in silence
    use std::os::unix::fs::PermissionsExt;
    let stuck = d.join("out.piiscrub-stage-99-1");
    write(&stuck.join("sub/x"), b"y\n");
    fs::set_permissions(stuck.join("sub"), fs::Permissions::from_mode(0o500)).unwrap();
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    fs::set_permissions(stuck.join("sub"), fs::Permissions::from_mode(0o700)).unwrap();
    let err = String::from_utf8_lossy(&r.stderr).into_owned();
    if stuck.join("sub/x").is_file() {
        // not running as root: the folder could not be removed
        assert!(
            err.contains("warning: cannot remove the leftover staging folder")
                && err.contains("out.piiscrub-stage-99-1"),
            "{err}"
        );
    }
}

#[cfg(unix)]
#[test]
fn memory_stays_bounded_at_any_density_of_known_value_hits() {
    // final review S3: a one-character entity identifier standing alone on every
    // second byte, 32 MB. Before the fix strip peaked at 503 MB on 64 MB of this shape
    // (release build); windows now look at less text while hits are dense. The
    // limit here is the data segment of the test (debug) build.
    let d = scratch("dense_known");
    let src = d.join("src");
    write(&src.join("a.log"), &b"q ".repeat(16 * 1024 * 1024));
    let ent = d.join("ent.csv");
    write(
        &ent,
        b"id,type,pretty_name,identifiers,notes\nk1,device,K,q,\n",
    );
    let (out, zone) = (d.join("out"), d.join("zone"));
    let r = run_capped(
        163_840,
        &[
            "strip",
            s(&src),
            s(&out),
            "--entities",
            s(&ent),
            "--pii-dir",
            s(&zone),
            "--no-progress",
        ],
    );
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stderr));
    let got = fs::read(out.join("a.log")).unwrap();
    let token = b"<DEV0001.HOST_1> ";
    assert_eq!(got.len(), token.len() * 16 * 1024 * 1024);
    assert!(got.chunks(token.len()).all(|c| c == token));
    drop(got);
    let v = run_capped(
        163_840,
        &[
            "verify",
            s(&src),
            "--map",
            s(&zone.join("decode.json")),
            "--no-progress",
        ],
    );
    assert_eq!(code(&v), Some(10), "{}", String::from_utf8_lossy(&v.stderr));
    let j = String::from_utf8_lossy(&v.stdout);
    assert!(
        j.contains("\"leak_count\": 16777216"),
        "{}",
        &j[..j.len().min(400)]
    );
}

/// A vault map whose entry key is not a token (here `<`): strip used to panic when the
/// entry's value appeared in a file name. Such entries are left out with a warning that
/// gives only their count, as reconcile and reverse treat them; nothing else changes.
#[test]
fn a_map_entry_whose_key_is_not_a_token_is_ignored_with_a_warning() {
    let d = scratch("map_key_not_a_token");
    let src = d.join("src");
    write(&src.join("zebra-host-77.txt"), b"peer 10.9.8.7\n");
    write(&src.join("b.log"), b"zebra-host-77 and 10.9.8.7\n");
    let vault = d.join("v");
    let map = r#"{
  "_schema": "piiscrub-vault/1",
  "entries": {
    "<": {"original": "zebra-host-77", "category": "hostname", "count": 1, "files": []},
    "<IP_1>": {"original": "10.9.8.7", "category": "ipv4", "count": 1, "files": []}
  },
  "key_index": {"C\u0000hostname\u0000zebra-host-77": "<", "C\u0000ipv4\u000010.9.8.7": "<IP_1>"}
}
"#;
    write(&vault.join("map.json"), map.as_bytes());
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--project",
        s(&vault),
        "--no-progress",
    ]);
    let err = String::from_utf8_lossy(&r.stderr);
    assert_eq!(code(&r), Some(0), "{err}");
    assert!(
        err.contains("warning: the map is damaged: 2 entries or key_index lines whose key is not a token ignored, and left out of the map this run saves"),
        "{err}"
    );
    assert!(!err.contains("zebra"), "{err}");
    // the good entry still works; the ignored value is left as it is (no detector sees it)
    assert_eq!(
        fs::read_to_string(out.join("b.log")).unwrap(),
        "zebra-host-77 and <IP_1>\n"
    );
    assert_eq!(
        fs::read_to_string(out.join("zebra-host-77.txt")).unwrap(),
        "peer <IP_1>\n"
    );
    let saved = fs::read_to_string(vault.join("map.json")).unwrap();
    assert!(!saved.contains("\"<\":"), "{saved}");
    assert!(saved.contains("\"<IP_1>\""), "{saved}");
    // verify --map and reverse read the damaged map the same way, and warn
    let bad = d.join("bad.json");
    write(&bad, map.as_bytes());
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&bad)]);
    let verr = String::from_utf8_lossy(&v.stderr);
    assert_eq!(code(&v), Some(0), "{verr}");
    assert!(
        verr.contains("warning: the map is damaged: 2 entries"),
        "{verr}"
    );
    let back = d.join("back.txt");
    let rv = run(&["reverse", s(&out.join("b.log")), s(&back), "--map", s(&bad)]);
    let rerr = String::from_utf8_lossy(&rv.stderr);
    assert_eq!(code(&rv), Some(0), "{rerr}");
    assert!(rerr.contains("warning: the map is damaged"), "{rerr}");
    assert_eq!(
        fs::read_to_string(&back).unwrap(),
        "zebra-host-77 and 10.9.8.7\n"
    );
}

/// `piiscrub-rs-llm` (cargo feature `llm`, spec 11): the gate refuses before anything
/// is created, LLM options need `--llm`, and without `--llm` the output equals
/// `piiscrub-rs`'s byte for byte (D-Q6.3).
#[cfg(feature = "llm")]
#[test]
fn the_llm_build_gates_before_writing_and_otherwise_matches_the_standard_build() {
    let llm = env!("CARGO_BIN_EXE_piiscrub-rs-llm");
    let d = scratch("llm_build");
    let src = d.join("src");
    write(&src.join("a.log"), b"peer 10.4.4.4 mail x.y@example.net\n");
    let out = d.join("o");
    for args in [
        vec![
            "--llm-endpoint",
            "http://203.0.113.10:9",
            "--llm-model",
            "m",
        ],
        vec![
            "--llm-endpoint",
            "http://[::ffff:127.0.0.1]:9",
            "--llm-model",
            "m",
        ],
        vec!["--llm-endpoint", "http://127.0.0.1:9"],
        vec![
            "--llm-endpoint",
            "http://127.0.0.1:9",
            "--llm-model",
            "m",
            "--llm-provider",
            "anthropic",
            "--llm-key-env",
            "PIISCRUB_TEST_NEVER_SET",
        ],
        vec![
            "--llm-endpoint",
            "http://127.0.0.1:9",
            "--llm-model",
            "m",
            "--llm-provider",
            "bogus",
        ],
    ] {
        let mut full = vec!["strip", s(&src), s(&out), "--no-progress", "--llm"];
        full.extend(args.iter().copied());
        let r = Command::new(llm).args(&full).output().unwrap();
        assert_eq!(r.status.code(), Some(1), "{args:?}");
        assert!(!out.exists() && !src.join("_pii").exists(), "{args:?}");
    }
    let r = Command::new(llm)
        .args(["strip", s(&src), s(&out), "--llm-model", "m"])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2));
    let v = Command::new(llm).arg("--version").output().unwrap();
    // a test-faults build says so in its version line (spec 7.3)
    let want = if cfg!(feature = "test-faults") {
        "piiscrub-rs-llm 0.1.0+test-faults"
    } else {
        "piiscrub-rs-llm 0.1.0"
    };
    assert_eq!(String::from_utf8_lossy(&v.stdout).trim(), want);

    let (s1, s2) = (d.join("s1"), d.join("s2"));
    for s_ in [&s1, &s2] {
        write(&s_.join("a.log"), &fs::read(src.join("a.log")).unwrap());
    }
    let r1 = run(&["strip", s(&s1), s(&d.join("o1")), "--no-progress"]);
    let r2 = Command::new(llm)
        .args(["strip", s(&s2), s(&d.join("o2")), "--no-progress"])
        .output()
        .unwrap();
    assert_eq!((r1.status.code(), r2.status.code()), (Some(0), Some(0)));
    assert_eq!(
        fs::read(d.join("o1/a.log")).unwrap(),
        fs::read(d.join("o2/a.log")).unwrap()
    );
    assert_eq!(
        fs::read(s1.join("_pii/decode.json")).unwrap(),
        fs::read(s2.join("_pii/decode.json")).unwrap()
    );
}

#[cfg(unix)]
#[test]
fn names_that_differ_only_in_an_undecodable_byte_never_clash() {
    // Sol review of C7, finding 3: the clash key went through a lossy conversion, so
    // `a\xff.log` and `a\xfe.log` shared a key and one was written as `.dup1`
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let names: [&[u8]; 2] = [b"a\xff.log", b"a\xfe.log"];
    let listed = |dir: &Path| -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().as_bytes().to_vec())
            .filter(|n| !n.starts_with(b"_"))
            .collect();
        v.sort();
        v
    };
    let mut want: Vec<Vec<u8>> = names.iter().map(|n| n.to_vec()).collect();
    want.sort();
    let d = scratch("undecodable_names");
    let src = d.join("src");
    for (k, n) in names.iter().enumerate() {
        write(
            &src.join(OsStr::from_bytes(n)),
            format!("host 192.0.2.{} up\n", k + 5).as_bytes(),
        );
    }
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    let e = String::from_utf8_lossy(&r.stderr);
    assert_eq!(r.status.code(), Some(0), "{e}");
    assert!(!e.contains("written as"), "{e}");
    assert_eq!(listed(&out), want, "strip");
    let dm = src.join("_pii/decode.json");
    let rec = d.join("rec");
    let r = run(&["reconcile", s(&out), s(&rec), "--map", s(&dm)]);
    let e = String::from_utf8_lossy(&r.stderr);
    assert_eq!(r.status.code(), Some(0), "{e}");
    assert_eq!(listed(&rec), want, "reconcile");
    let back = d.join("back");
    let r = run(&["reverse", s(&out), s(&back), "--map", s(&dm)]);
    let e = String::from_utf8_lossy(&r.stderr);
    assert_eq!(r.status.code(), Some(0), "{e}");
    assert_eq!(listed(&back), want, "reverse");
    for n in names {
        assert_eq!(
            fs::read(back.join(OsStr::from_bytes(n))).unwrap(),
            fs::read(src.join(OsStr::from_bytes(n))).unwrap()
        );
    }
}
