//! End-to-end checks of the window's headless entry (spec 14.3) against the command
//! line, for behaviour the black-box suite does not reach: a cancelled run's state,
//! progress counts, refused options, a pasted Reverse that writes nothing, and the
//! privacy of a result that holds real values. The window's runs go through the same
//! library functions the `piiscrub-rs-gui` program calls; the core keeps one run per
//! process, so these tests take turns.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;

use piiscrub_rs::gui::headless;
use serde_json::Value;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_piiscrub-rs")
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("gui-{name}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn write(p: &Path, data: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn cli(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

/// Run one request through the headless entry; returns the exit code and RESULT.json.
fn window(dir: &Path, tag: &str, request: Value) -> (i32, Value) {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
    let req = dir.join(format!("{tag}-request.json"));
    let res = dir.join(format!("{tag}-result.json"));
    write(&req, request.to_string().as_bytes());
    let code = headless::run(&req, &res);
    let doc: Value = serde_json::from_slice(&fs::read(&res).unwrap()).unwrap();
    assert_eq!(doc["exit_code"], code, "RESULT.json exit_code");
    (code, doc)
}

/// Every file under `root` (relative path, bytes), sorted.
fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    if !root.exists() {
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                out.push((rel, fs::read(&p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// The summary without the keys that hold this run's own paths or time.
fn steady(mut v: Value) -> Value {
    if let Value::Object(m) = &mut v {
        for k in ["decode_map", "report", "manifest", "run_digest", "output"] {
            m.remove(k);
        }
    }
    v
}

fn plant(src: &Path, files: usize) {
    for i in 0..files {
        let mut text = String::new();
        for j in 0..200 {
            text.push_str(&format!(
                "2026-01-02T03:04:05Z peer 10.9.{}.{} mail user{j}@example.com\n",
                i % 250,
                j % 250
            ));
        }
        write(
            &src.join(format!("d{}/f{i:02}.log", i % 3)),
            text.as_bytes(),
        );
    }
}

#[test]
fn strip_through_the_window_equals_the_command_line() {
    let d = scratch("parity");
    plant(&d.join("g/src"), 5);
    plant(&d.join("c/src"), 5);
    write(&d.join("g/src/skip.tmp"), b"temporary\n");
    write(&d.join("c/src/skip.tmp"), b"temporary\n");
    let (code, doc) = window(
        &d,
        "strip",
        serde_json::json!({"action": "strip", "source": s(&d.join("g/src")),
            "target": s(&d.join("g/out")), "profile": "network-gear",
            "options": {"exclude": ["*.tmp"], "max-bytes": 1000000, "alias-style": "structured"}}),
    );
    let c = cli(&[
        "strip",
        s(&d.join("c/src")),
        s(&d.join("c/out")),
        "--no-progress",
        "--profile",
        "network-gear",
        "--exclude",
        "*.tmp",
        "--max-bytes",
        "1000000",
        "--alias-style",
        "structured",
    ]);
    assert_eq!(code, c.status.code().unwrap());
    assert_eq!(code, 0, "{doc}");
    assert_eq!(tree(&d.join("g/out")), tree(&d.join("c/out")));
    assert_eq!(
        fs::read(d.join("g/src/_pii/decode.json")).unwrap(),
        fs::read(d.join("c/src/_pii/decode.json")).unwrap()
    );
    let cs: Value = serde_json::from_slice(&c.stdout).unwrap();
    assert_eq!(steady(doc["summary"].clone()), steady(cs));
    // one progress report per file, ending at total of total (spec 14.1 item 5)
    assert_eq!(doc["last_progress"], serde_json::json!([5, 5]));
    assert!(doc["progress_updates"].as_u64().unwrap() >= 5);
    assert_eq!(doc["cancelled"], false);
    assert_eq!(doc["validation"], serde_json::json!([]));
}

#[test]
fn office_files_and_databases_through_the_window_equal_the_command_line() {
    let d = scratch("office");
    let rel = |kind: &str, target: &str| {
        format!(
            "<Relationships><Relationship Id=\"r1\" Type=\"/{kind}\" Target=\"{target}\"/></Relationships>"
        )
    };
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in [
        ("_rels/.rels", rel("officeDocument", "d.xml").as_str()),
        ("d.xml", "<document><p><t>at 10.20.30.40</t></p></document>"),
    ] {
        z.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        std::io::Write::write_all(&mut z, data.as_bytes()).unwrap();
    }
    let docx = z.finish().unwrap().into_inner();
    for side in ["g", "c"] {
        for run in ["all", "office", "sqlite"] {
            let src = d.join(side).join(run);
            write(&src.join("a.docx"), &docx);
            write(&src.join("bad.xlsx"), b"not a package");
            rusqlite::Connection::open(src.join("b.db"))
                .unwrap()
                .execute_batch("CREATE TABLE t (a); INSERT INTO t VALUES ('10.20.30.41');")
                .unwrap();
        }
    }
    for off in ["all", "office", "sqlite"] {
        let (g, c) = (d.join("g"), d.join("c"));
        let more: &[&str] = if off == "all" { &[] } else { &[off] };
        let out = format!("out-{off}");
        let (code, doc) = window(
            &d,
            off,
            serde_json::json!({"action": "strip", "source": s(&g.join(off)),
                "target": s(&g.join(&out)), "options": {"extract-disable": more}}),
        );
        let (src, dst) = (c.join(off), c.join(&out));
        let mut line = vec!["strip", s(&src), s(&dst), "--no-progress"];
        for x in more {
            line.extend(["--extract-disable", x]);
        }
        let r = cli(&line);
        assert_eq!((code, r.status.code()), (12, Some(12)), "{doc}");
        // the notice names the run by its time; every other file is the same
        let files = |root: &Path| -> Vec<(String, Vec<u8>)> {
            let mut t = tree(root);
            t.retain(|f| f.0 != "_WITHHELD.txt");
            t
        };
        let got = files(&g.join(&out));
        assert_eq!(got, files(&dst));
        let names: Vec<&str> = got.iter().map(|f| f.0.as_str()).collect();
        let want: &[&str] = match off {
            "office" => &["b.db.txt"],
            "sqlite" => &["a.docx.txt"],
            _ => &["a.docx.txt", "b.db.txt"],
        };
        assert_eq!(names, want);
        let cs: Value = serde_json::from_slice(&r.stdout).unwrap();
        assert_eq!(steady(doc["summary"].clone()), steady(cs));
    }
}

#[test]
fn a_cancelled_run_leaves_things_as_an_interrupt_does() {
    let d = scratch("cancel");
    plant(&d.join("seed"), 1);
    let vault = d.join("vault");
    let r = cli(&[
        "strip",
        s(&d.join("seed")),
        s(&d.join("seedout")),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    assert_eq!(r.status.code(), Some(0));
    let before = fs::read(vault.join("map.json")).unwrap();
    plant(&d.join("src"), 12);
    let (code, doc) = window(
        &d,
        "cancel",
        serde_json::json!({"action": "strip", "source": s(&d.join("src")),
            "target": s(&d.join("out")), "project": s(&vault), "cancel_after_files": 2}),
    );
    assert_eq!(code, 130, "{doc}");
    assert_eq!(doc["cancelled"], true);
    assert_eq!(doc["summary"], Value::Null);
    assert!(!vault.join(".lock").exists(), "lock left behind");
    assert_eq!(fs::read(vault.join("map.json")).unwrap(), before);
    assert!(
        tree(&d.join("out")).is_empty(),
        "nothing is published after a cancel"
    );
    let stages: Vec<_> = fs::read_dir(&d)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".piiscrub-stage-"))
        .collect();
    assert!(stages.is_empty(), "staging left behind");
    // the next run in the same process is not cancelled by the last one's Cancel
    let (code, doc) = window(
        &d,
        "after",
        serde_json::json!({"action": "strip", "source": s(&d.join("src")),
            "target": s(&d.join("out2")), "project": s(&vault)}),
    );
    assert_eq!(code, 0, "{doc}");
    assert_eq!(doc["cancelled"], false);
}

#[test]
fn options_this_build_refuses_are_refused_as_on_the_command_line() {
    let d = scratch("refused");
    plant(&d.join("src"), 1);
    let (code, doc) = window(
        &d,
        "llm",
        serde_json::json!({"action": "strip", "source": s(&d.join("src")),
            "target": s(&d.join("out")), "options": {"llm": true}}),
    );
    assert_eq!(code, 2, "{doc}");
    let msgs = doc["messages"].to_string();
    assert!(msgs.contains("use piiscrub-rs-llm"), "{msgs}");
    assert!(!d.join("out").exists() && !d.join("src/_pii").exists());
    let (code, doc) = window(
        &d,
        "unknown",
        serde_json::json!({"action": "scan", "source": s(&d.join("src")),
            "options": {"copy-unscrubbed": true}}),
    );
    assert_eq!(code, 2);
    // a name the form does not know is not echoed back (spec 14.3)
    assert_eq!(doc["validation"][0]["field"], "options");
    assert!(!doc.to_string().contains("copy-unscrubbed"));
    assert!(!d.join("src/_pii").exists());
}

#[test]
fn pasted_reverse_shows_the_text_and_writes_nothing_else() {
    let d = scratch("paste");
    write(&d.join("src/a.log"), b"peer 10.1.2.3 and 10.1.2.4\n");
    let r = cli(&[
        "strip",
        s(&d.join("src")),
        s(&d.join("out")),
        "--no-progress",
    ]);
    assert_eq!(r.status.code(), Some(0));
    let line = fs::read_to_string(d.join("out/a.log")).unwrap();
    let before = tree(&d);
    let (code, doc) = window(
        &d,
        "paste",
        serde_json::json!({"action": "reverse", "paste": line.trim_end(),
            "map": s(&d.join("src/_pii/decode.json"))}),
    );
    assert_eq!(code, 0, "{doc}");
    assert_eq!(doc["text"], "peer 10.1.2.3 and 10.1.2.4");
    assert_eq!(doc["summary"]["restored_tokens"], 2);
    // only the request and the result were added
    let after: Vec<String> = tree(&d).into_iter().map(|(p, _)| p).collect();
    let mut expected: Vec<String> = before.into_iter().map(|(p, _)| p).collect();
    expected.extend(["paste-request.json".into(), "paste-result.json".into()]);
    expected.sort();
    assert_eq!(after, expected);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(d.join("paste-result.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "a result with real values is private");
    }
    // a missing map is the command line's error, exit 1
    let (code, doc) = window(
        &d,
        "nomap",
        serde_json::json!({"action": "reverse", "paste": "x", "map": s(&d.join("none.json"))}),
    );
    assert_eq!(code, 1);
    assert!(
        doc["messages"][0]
            .as_str()
            .unwrap()
            .starts_with("error: map not found")
    );
}

#[test]
fn a_stopped_reverse_writes_and_shows_nothing() {
    let d = scratch("stopped-reverse");
    write(&d.join("src/a.log"), b"peer 10.1.2.3\n");
    let r = cli(&[
        "strip",
        s(&d.join("src")),
        s(&d.join("out")),
        "--no-progress",
    ]);
    assert_eq!(r.status.code(), Some(0));
    let map = d.join("src/_pii/decode.json");
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
    // a stop that arrives while the file is restored (Cancel, or Ctrl+C)
    piiscrub_rs::interrupt::request();
    let file = piiscrub_rs::commands::reverse(&d.join("out/a.log"), &d.join("back.log"), &map);
    let pasted = piiscrub_rs::commands::reverse_text("x", &map);
    piiscrub_rs::interrupt::clear();
    assert!(matches!(file, Err(piiscrub_rs::error::Error::Interrupted)));
    assert!(matches!(
        pasted,
        Err(piiscrub_rs::error::Error::Interrupted)
    ));
    assert!(
        !d.join("back.log").exists(),
        "a stopped reverse wrote its output"
    );
}

#[test]
fn validation_stops_before_anything_is_created() {
    let d = scratch("validation");
    plant(&d.join("src"), 1);
    let (code, doc) = window(&d, "empty", serde_json::json!({"action": "strip"}));
    assert_eq!(code, 2);
    let fields: Vec<&str> = doc["validation"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["field"].as_str().unwrap())
        .collect();
    assert_eq!(fields, ["source", "target"]);
    let (code, doc) = window(
        &d,
        "bad-number",
        serde_json::json!({"action": "strip", "source": s(&d.join("src")),
            "target": s(&d.join("out")), "options": {"max-bytes": "lots"}}),
    );
    assert_eq!(code, 2);
    assert_eq!(doc["validation"][0]["field"], "max-bytes");
    assert!(!d.join("out").exists() && !d.join("src/_pii").exists());
    let req = d.join("broken-request.json");
    write(&req, b"{\"action\": ");
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
    let res = d.join("broken-result.json");
    assert_eq!(headless::run(&req, &res), 2);
    assert_eq!(headless::run(&d.join("no-such-request.json"), &res), 1);
}

#[test]
fn text_actions_give_the_command_lines_text() {
    let d = scratch("text");
    let (code, doc) = window(&d, "selftest", serde_json::json!({"action": "selftest"}));
    assert_eq!(code, 0);
    assert_eq!(doc["text"], "selftest: OK");
    let (code, doc) = window(&d, "guide", serde_json::json!({"action": "token-guide"}));
    assert_eq!(code, 0);
    let c = cli(&["--token-guide"]);
    assert_eq!(
        doc["text"].as_str().unwrap().trim_end(),
        String::from_utf8_lossy(&c.stdout).trim_end()
    );
}

/// Audit C8-2 item 6: with no display the window program says so in one plain line,
/// with no source location from the build machine.
#[cfg(all(feature = "gui", unix, not(target_os = "macos")))]
#[test]
fn with_no_display_the_window_says_so_in_one_plain_line() {
    let out = Command::new(env!("CARGO_BIN_EXE_piiscrub-rs-gui"))
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert_eq!(
        err,
        "error: cannot open the window: no display was found (DISPLAY and WAYLAND_DISPLAY \
         are not set)\n"
    );
}

/// The family of audit C8-1 item 1: during the first pass a file's name is not final,
/// and a name a later file makes known (here a login) is still in clear. A panic there
/// must not print it: the window program's panic line names no file, and RESULT.json
/// holds no name either. Needs the fault hook: `--features gui,test-faults`.
#[cfg(all(feature = "gui", feature = "test-faults"))]
#[test]
fn a_panic_in_the_window_program_never_prints_a_name_that_is_not_final() {
    let d = scratch("panic-name");
    let login = "qwertyuio77";
    write(&d.join(format!("src/aaa_{login}.log")), b"nothing to see\n");
    write(
        &d.join("src/zzz/auth.log"),
        format!("login attempt user={login} from 10.1.1.1\n").as_bytes(),
    );
    let req = d.join("request.json");
    let res = d.join("result.json");
    let request = serde_json::json!({
        "action": "strip", "source": s(&d.join("src")), "target": s(&d.join("out")),
    });
    write(&req, request.to_string().as_bytes());
    let out = Command::new(env!("CARGO_BIN_EXE_piiscrub-rs-gui"))
        .args(["--headless", s(&req), "--result", s(&res)])
        .env("PIISCRUB_TEST_FAULT", format!("panic:aaa_{login}.log"))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(101), "{err}");
    assert_eq!(err, "error: internal error, please report it\n");
    let result = fs::read_to_string(&res).unwrap();
    assert!(!result.contains(login), "{result}");
    assert!(!d.join("out").exists(), "nothing unverified is published");
}

/// Sol's review of fix pass 2: folder Reverse lists each file it leaves out by its name
/// in IN (F9.5), and the window passed that line to RESULT.json and the screen. IN need
/// not be a delivered copy, so a value in such a name is shown by its category; a
/// token in a name stays readable.
#[test]
fn a_folder_reverse_never_repeats_a_value_in_a_left_out_name() {
    let d = scratch("reverse-names");
    write(
        &d.join("src/a.log"),
        b"peer 10.1.2.3 mail alice.smith@example.com\n",
    );
    let o = cli(&[
        "strip",
        "--no-progress",
        "--",
        s(&d.join("src")),
        s(&d.join("tok")),
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let png = b"\x89PNG\r\n\x1a\nxx";
    // a name holding the map's known value, one holding a value no map knows, and one
    // holding only a token
    write(&d.join("tok/alice.smith@example.com.png"), png);
    write(&d.join("tok/sub/bob.jones@example.org.png"), png);
    write(&d.join("tok/{IP_1}.png"), png);
    let (code, doc) = window(
        &d,
        "rev",
        serde_json::json!({"action": "reverse", "in": s(&d.join("tok")),
            "out": s(&d.join("out")), "map": s(&d.join("src/_pii/decode.json"))}),
    );
    assert_eq!(code, 12, "{doc}");
    let result = doc.to_string();
    for v in ["alice.smith@example.com", "bob.jones@example.org"] {
        assert!(!result.contains(v), "{v} in {result}");
    }
    let msgs: Vec<&str> = doc["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for want in [
        // the core's name check reads `example.com.png` as one address
        "warning: left out of the reversed copy: [email] (no-extractor)",
        "warning: left out of the reversed copy: sub/[email] (no-extractor)",
        "warning: left out of the reversed copy: {IP_1}.png (no-extractor)",
    ] {
        assert!(msgs.contains(&want), "{want} not in {msgs:?}");
    }
    // the restored copy itself is unchanged: real values are its point
    assert_eq!(
        fs::read(d.join("out/a.log")).unwrap(),
        b"peer 10.1.2.3 mail alice.smith@example.com\n"
    );
}

/// Sol's review of chunk C8, finding 1: folder Reverse names a file it wrote with a
/// `.dup` suffix by its name in IN (spec 8.5), and the window passed that line on as it
/// was. Two names in IN that differ only in letter case restore to the same name, so
/// one gets the suffix; neither spelling of the known address may reach RESULT.json.
#[test]
fn a_folder_reverse_never_repeats_a_value_in_a_dup_name() {
    let d = scratch("reverse-dup-names");
    write(
        &d.join("src/a.log"),
        b"peer 10.1.2.3 mail alice.smith@example.com\n",
    );
    let o = cli(&[
        "strip",
        "--no-progress",
        "--",
        s(&d.join("src")),
        s(&d.join("tok")),
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    write(&d.join("tok/alice.smith@example.com.txt"), b"one\n");
    write(&d.join("tok/Alice.Smith@Example.com.txt"), b"two\n");
    let (code, doc) = window(
        &d,
        "rev",
        serde_json::json!({"action": "reverse", "in": s(&d.join("tok")),
            "out": s(&d.join("out")), "map": s(&d.join("src/_pii/decode.json"))}),
    );
    assert_eq!(code, 0, "{doc}");
    let result = doc.to_string().to_lowercase();
    assert!(
        !result.contains("alice.smith@example.com"),
        "a spelling of the address in {result}"
    );
    let msgs: Vec<&str> = doc["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let want =
        "warning: [email] was written with a .dup suffix because another restored name is the same";
    assert!(msgs.contains(&want), "{want} not in {msgs:?}");
    // both files are in the restored copy, under their real names
    assert_eq!(tree(&d.join("out")).len(), 3, "{:?}", tree(&d.join("out")));
}
