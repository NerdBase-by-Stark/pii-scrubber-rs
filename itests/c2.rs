//! End-to-end checks of what chunk C2 adds, for behaviour the black-box suite does not
//! reach yet: folder reverse (F9), the token guide (F10), the notice in reconcile and
//! folder reverse (F8.9), convergence of field-aware files, and scan counts.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_piiscrub-rs")
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("c2-{name}"));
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

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn summary(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Every file under `root` (relative path, bytes), sorted.
fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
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

#[cfg(unix)]
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn token_guide_is_fixed_value_free_text() {
    let a = run(&["--token-guide"]);
    let b = run(&["--token-guide"]);
    assert_eq!(code(&a), 0);
    assert!(a.stderr.is_empty(), "{}", err(&a));
    assert_eq!(a.stdout, b.stdout, "F10.4: two runs differ");
    let text = String::from_utf8(a.stdout.clone()).unwrap();
    assert!(text.is_ascii() && text.lines().count() <= 40);
    assert!(text.lines().all(|l| l.len() <= 100));
    // F10.3: a strip of the text returns it unchanged and verify passes
    let d = scratch("guide");
    write(&d.join("src/guide.txt"), &a.stdout);
    let r = run(&[
        "strip",
        s(&d.join("src")),
        s(&d.join("out")),
        "--no-progress",
    ]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert!(
        summary(&r).contains("\"replacements\": 0"),
        "{}",
        summary(&r)
    );
    assert_eq!(fs::read(d.join("out/guide.txt")).unwrap(), a.stdout);
    let v = run(&["verify", s(&d.join("out")), "--no-progress"]);
    assert_eq!(code(&v), 0);
    // F10.1: no other option
    assert_eq!(code(&run(&["--token-guide", "--selftest"])), 2);
}

/// A tree of plain-text files with values in content and names.
fn plant(src: &Path) {
    write(
        &src.join("a.log"),
        b"2026-01-02T03:04:05Z peer 10.9.8.7 mail a.b@example.com\n",
    );
    write(
        &src.join("srv-ab12.example.org/10.9.8.7.log"),
        "caf\u{e9} from 10.9.8.7 to 10.1.1.2\r\n".as_bytes(),
    );
    let mut u16 = vec![0xFF, 0xFE];
    for c in "host srv-ab12.example.org\n".encode_utf16() {
        u16.extend_from_slice(&c.to_le_bytes());
    }
    write(&src.join("w.txt"), &u16);
    write(&src.join("srv-ab12.example.org/b.log"), b"plain\n");
}

#[test]
fn folder_reverse_round_trip_with_names_and_private_output() {
    let d = scratch("rev-round");
    let src = d.join("src");
    plant(&src);
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert!(
        out.join("{HOST_1}/{IP_1}.log").is_file(),
        "names not tokenised"
    );
    let back = d.join("back");
    let dm = src.join("_pii/decode.json");
    let r = run(&["reverse", s(&out), s(&back), "--map", s(&dm)]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    let sum = summary(&r);
    // the folder name is counted once although two files sit in it
    assert!(
        sum.contains("\"files\": 4") && sum.contains("\"names_restored\": 2"),
        "{sum}"
    );
    assert!(
        sum.contains("\"names_kept\": 0") && sum.contains("\"left_out\": 0"),
        "{sum}"
    );
    let mut want = tree(&src);
    want.retain(|(p, _)| !p.starts_with("_pii"));
    assert_eq!(tree(&back), want, "F9.7: the tree did not come back");
    #[cfg(unix)]
    {
        assert_eq!(mode(&back), 0o700);
        assert_eq!(mode(&back.join("srv-ab12.example.org")), 0o700);
        assert_eq!(mode(&back.join("a.log")), 0o600);
    }
    // F9.3: a non-empty output is refused and left alone; nesting is refused
    let r = run(&["reverse", s(&out), s(&back), "--map", s(&dm)]);
    assert_eq!(code(&r), 1);
    let r = run(&["reverse", s(&out), s(&out.join("x")), "--map", s(&dm)]);
    assert_eq!(code(&r), 1);
    assert!(!out.join("x").exists());
    // F9.8: a single file still behaves as in C1
    let one = d.join("one.log");
    let r = run(&["reverse", s(&out.join("a.log")), s(&one), "--map", s(&dm)]);
    assert_eq!(code(&r), 0);
    assert_eq!(
        fs::read(&one).unwrap(),
        fs::read(src.join("a.log")).unwrap()
    );
}

#[test]
fn folder_reverse_keeps_unnameable_originals_and_leaves_out_unreadable_files() {
    let d = scratch("rev-edge");
    let dm = d.join("decode.json");
    write(
        &dm,
        br#"{
  "<URL_1>": {"original": "https://x.example.org/p", "category": "url", "count": 1, "files": [], "entity": null},
  "<HOST_1>": {"original": "SRV-AB12.example.org", "category": "fqdn", "count": 1, "files": [], "entity": null},
  "<HOST_2>": {"original": "srv-ab12.example.org", "category": "fqdn", "count": 1, "files": [], "entity": null}
}
"#,
    );
    let inp = d.join("in");
    write(&inp.join("{URL_1}.txt"), b"see <URL_1>\n");
    write(&inp.join("{HOST_1}.log"), b"a\n");
    write(&inp.join("{HOST_2}.log"), b"b\n");
    write(&inp.join("blob.bin"), b"\x00\x01\x02");
    write(
        &inp.join("_WITHHELD.txt"),
        b"# PII Scrubber: items left out of this copy\n# run x\n{HOST_2}.png\tno-extractor\n",
    );
    let back = d.join("back");
    let r = run(&["reverse", s(&inp), s(&back), "--map", s(&dm)]);
    assert_eq!(code(&r), 12, "{}", err(&r));
    let e = err(&r);
    assert!(e.contains("blob.bin"), "left-out file not listed: {e}");
    let sum = summary(&r);
    assert!(
        sum.contains("\"names_kept\": 1") && sum.contains("\"left_out\": 1"),
        "{sum}"
    );
    let files: Vec<String> = tree(&back).into_iter().map(|x| x.0).collect();
    assert_eq!(
        files,
        vec![
            "SRV-AB12.example.org.log",
            "_WITHHELD.txt",
            "srv-ab12.example.org.log.dup1",
            "{URL_1}.txt"
        ]
    );
    assert_eq!(
        fs::read_to_string(back.join("{URL_1}.txt")).unwrap(),
        "see https://x.example.org/p\n"
    );
    // F8.9: the notice comes back with its names restored
    assert!(
        fs::read_to_string(back.join("_WITHHELD.txt"))
            .unwrap()
            .contains("srv-ab12.example.org.png\tno-extractor")
    );
}

/// Two runs into one vault: the second groups an address into an entity.
fn superseded(d: &Path) -> (PathBuf, PathBuf) {
    let vault = d.join("vault");
    let s1 = d.join("s1");
    write(
        &s1.join("10.20.30.40.log"),
        b"from 10.20.30.40 to 10.20.30.41\n",
    );
    write(&s1.join("img.png"), b"\x89PNG\r\n\x1a\n\x00\x00");
    let out1 = d.join("out1");
    let r = run(&[
        "strip",
        s(&s1),
        s(&out1),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    assert_eq!(code(&r), 12, "{}", err(&r));
    let s2 = d.join("s2");
    write(&s2.join("c.log"), b"again 10.20.30.40\n");
    let ent = d.join("ent.csv");
    write(
        &ent,
        b"id,type,pretty_name,identifiers,notes\nsw1,device,Core,10.20.30.40,\n",
    );
    let r = run(&[
        "strip",
        s(&s2),
        s(&d.join("out2")),
        "--no-progress",
        "--project",
        s(&vault),
        "--entities",
        s(&ent),
    ]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    (vault, out1)
}

#[test]
fn reconcile_rewrites_the_notice_and_adds_a_section() {
    let d = scratch("rec-notice");
    let (vault, out1) = superseded(&d);
    let notice = fs::read_to_string(out1.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("img.png\tno-extractor"), "{notice}");
    // a file reconcile cannot read as text, added to the delivered tree
    let deliv = d.join("deliv");
    for (rel, data) in tree(&out1) {
        write(&deliv.join(rel), &data);
    }
    write(&deliv.join("{IP_1}.bin"), b"\x00\x00");
    let rec = d.join("rec");
    let r = run(&["reconcile", s(&deliv), s(&rec), "--project", s(&vault)]);
    assert_eq!(code(&r), 12, "{}", err(&r));
    assert!(rec.join("{DEV0001.IP_1}.log").is_file());
    let log = fs::read_to_string(rec.join("{DEV0001.IP_1}.log")).unwrap();
    assert_eq!(log, "from <DEV0001.IP_1> to <IP_2>\n");
    let n = fs::read_to_string(rec.join("_WITHHELD.txt")).unwrap();
    assert!(n.starts_with(&notice), "old notice not carried over:\n{n}");
    assert!(n.contains("{DEV0001.IP_1}.bin\tno-extractor"), "{n}");
    assert_eq!(n.matches("# run ").count(), 2);
    assert!(!rec.join("{IP_1}.bin").exists() && !rec.join("{DEV0001.IP_1}.bin").exists());
    // the vault holds the run folder and a log line; the lock is gone
    assert!(fs::read_dir(vault.join("runs")).unwrap().count() >= 3);
    assert!(!vault.join(".lock").exists());
    let m = fs::read_to_string(rec.join("_pii/reconcile_map.json")).unwrap();
    assert!(
        m.contains("\"<IP_1>\": \"<DEV0001.IP_1>\"") && !m.contains("10.20.30"),
        "{m}"
    );
    // a locked vault is refused
    write(&vault.join(".lock"), b"1");
    let r = run(&[
        "reconcile",
        s(&deliv),
        s(&d.join("rec2")),
        "--project",
        s(&vault),
    ]);
    assert_eq!(code(&r), 3);
    // neither --map nor --project is a usage error
    assert_eq!(code(&run(&["reconcile", s(&deliv), s(&d.join("rec3"))])), 2);
}

#[test]
fn field_aware_files_converge_and_scan_counts_match_strip() {
    let d = scratch("converge");
    let src = d.join("src");
    // the key and its value only read as a password together, and the value comes back
    // later in a plain file and in a JSONL file read before it
    write(
        &src.join("a.json"),
        b"{\"password\": \"hunter2xyz\", \"n\": 10}\n",
    );
    write(&src.join("b.jsonl"), b"{\"x\": \"hunter2xyz\"}\n");
    write(&src.join("c.csv"), b"h,v\r\nuser=dave,10.20.30.41\r\n");
    write(&src.join("z.log"), b"later hunter2xyz and dave\n");
    let sc = run(&["scan", s(&src), "--no-progress"]);
    assert_eq!(code(&sc), 0);
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    let a = fs::read_to_string(out.join("a.json")).unwrap();
    assert_eq!(a, "{\n  \"password\": \"<SECRET_1>\",\n  \"n\": 10\n}\n");
    assert_eq!(
        fs::read_to_string(out.join("b.jsonl")).unwrap(),
        "{\"x\": \"<SECRET_1>\"}\n"
    );
    assert_eq!(
        fs::read_to_string(out.join("z.log")).unwrap(),
        "later <SECRET_1> and <LOGIN_1>\n"
    );
    let want = summary(&r)
        .lines()
        .find(|l| l.contains("\"replacements\""))
        .unwrap()
        .split(':')
        .nth(1)
        .unwrap()
        .trim()
        .trim_end_matches(',')
        .to_string();
    assert!(
        summary(&sc).contains(&format!("\"would_replace\": {want},")),
        "scan {} vs strip {want}",
        summary(&sc)
    );
    let rep = fs::read_to_string(src.join("_pii/report.json")).unwrap();
    assert!(rep.contains("\"files_extracted\": 3"), "{rep}");
}

#[test]
fn structured_files_keep_their_encoding_and_fall_back_with_a_warning() {
    let d = scratch("enc");
    let src = d.join("src");
    write(&src.join("w.csv"), "caf\u{e9};10.20.30.40\r\n".as_bytes());
    let mut cp = b"name,ip\r\nJos\xe9,10.20.30.41\r\n".to_vec();
    cp.extend_from_slice(b"x,\"y\"\r\n");
    write(&src.join("cp.csv"), &cp);
    write(&src.join("bad.json"), b"{\"ip\": \"10.20.30.42\", broken\n");
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert_eq!(
        fs::read(out.join("cp.csv")).unwrap(),
        b"name,ip\r\nJos\xe9,<IP_2>\r\nx,y\r\n"
    );
    // walk order: bad.json, cp.csv, w.csv
    assert_eq!(
        fs::read_to_string(out.join("bad.json")).unwrap(),
        "{\"ip\": \"<IP_1>\", broken\n"
    );
    assert_eq!(
        fs::read(out.join("w.csv")).unwrap(),
        "caf\u{e9};<IP_3>\r\n".as_bytes()
    );
    let rep = fs::read_to_string(src.join("_pii/report.json")).unwrap();
    assert!(rep.contains("bad.json: not read field by field"), "{rep}");
}

#[test]
fn records_collide_by_name_and_the_starter_table_skips_entities() {
    let d = scratch("records");
    let src = d.join("src");
    write(&src.join("d.log"), b"Dec 20 10:15:00 x 10.20.30.40\n");
    write(&src.join("d.log.jsonl"), b"{\"a\": \"10.20.30.41\"}\n");
    let ent = d.join("ent.csv");
    write(
        &ent,
        b"id,type,pretty_name,identifiers,notes\nsw1,device,Core,10.20.30.40,\n",
    );
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--out-format",
        "jsonl",
        "--entities",
        s(&ent),
        "--emit-entities",
    ]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    let files: Vec<String> = tree(&out).into_iter().map(|x| x.0).collect();
    assert_eq!(files, vec!["d.log.jsonl", "d.log.jsonl.dup1"]);
    assert_eq!(
        fs::read_to_string(out.join("d.log.jsonl")).unwrap(),
        "{\"src\": \"d.log\", \"n\": 1, \"ts\": \"Dec 20 10:15:00\", \"text\": \"Dec 20 10:15:00 x <DEV0001.IP_1>\"}\n"
    );
    let starter = fs::read_to_string(src.join("_pii/entities_starter.csv")).unwrap();
    assert!(starter.contains(",device,,10.20.30.41,\r\n"), "{starter}");
    assert!(
        !starter.contains("10.20.30.40"),
        "an entity's value is in the starter table"
    );
    assert!(summary(&r).contains("\"entities_rows\": 1"));
}

#[test]
fn restored_folders_that_clash_are_not_merged_and_unreadable_files_are_left_out() {
    let d = scratch("rev-folders");
    let dm = d.join("decode.json");
    write(
        &dm,
        br#"{
  "<HOST_1>": {"original": "srv-ab12.example.org", "category": "fqdn", "count": 1, "files": [], "entity": null}
}
"#,
    );
    let inp = d.join("in");
    write(&inp.join("srv-ab12.example.org/b.txt"), b"b\n");
    write(&inp.join("{HOST_1}/a.txt"), b"a\n");
    write(&inp.join("{HOST_1}/c.txt"), b"c\n");
    write(&inp.join("locked.txt"), b"x\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(inp.join("locked.txt"), fs::Permissions::from_mode(0o000)).unwrap();
    }
    let back = d.join("back");
    let r = run(&["reverse", s(&inp), s(&back), "--map", s(&dm)]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(inp.join("locked.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let files: Vec<String> = tree(&back).into_iter().map(|x| x.0).collect();
    // walk order: srv-ab12.example.org/ comes before {HOST_1}/ ('s' < '{'), so the
    // restored folder is the later one and gets .dup1; its two files stay together
    assert_eq!(
        files,
        vec![
            "srv-ab12.example.org.dup1/a.txt",
            "srv-ab12.example.org.dup1/c.txt",
            "srv-ab12.example.org/b.txt"
        ],
        "{}",
        err(&r)
    );
    assert_eq!(code(&r), 12, "{}", err(&r));
    assert!(err(&r).contains("locked.txt"));
}

#[test]
fn a_raw_name_left_out_by_reconcile_is_not_written_into_the_notice() {
    let d = scratch("rec-raw-name");
    let dm = d.join("decode.json");
    write(
        &dm,
        br#"{
  "<IP_1>": {"original": "10.20.30.40", "category": "ipv4", "count": 1, "files": [], "entity": null, "superseded_by": "<IP_2>"},
  "<IP_2>": {"original": "10.20.30.40", "category": "ipv4", "count": 0, "files": [], "entity": null}
}
"#,
    );
    let inp = d.join("in");
    write(&inp.join("a.log"), b"x <IP_1>\n");
    write(&inp.join("10.20.30.40.bin"), b"\x00\x01");
    let rec = d.join("rec");
    let r = run(&["reconcile", s(&inp), s(&rec), "--map", s(&dm)]);
    assert_eq!(code(&r), 12, "{}", err(&r));
    assert_eq!(fs::read_to_string(rec.join("a.log")).unwrap(), "x <IP_2>\n");
    let n = fs::read_to_string(rec.join("_WITHHELD.txt")).unwrap();
    assert!(
        n.contains("(item 1)\tno-extractor") && !n.contains("10.20.30"),
        "{n}"
    );
}

#[test]
fn record_src_is_the_name_before_the_records_ending_even_after_dup() {
    let d = scratch("records-dup");
    let src = d.join("src");
    write(&src.join("D.log"), b"one\n");
    write(&src.join("d.log"), b"two\n");
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--out-format",
        "csv",
    ]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert_eq!(
        fs::read_to_string(out.join("d.log.csv.dup1")).unwrap(),
        "src,n,ts,text\r\nd.log,1,,two\r\n"
    );
}

/// The `"replacements"` or `"would_replace"` number of a summary.
fn count(o: &Output, key: &str) -> String {
    summary(o)
        .lines()
        .find(|l| l.contains(&format!("\"{key}\"")))
        .unwrap_or_else(|| panic!("no {key} in {}", summary(o)))
        .split(':')
        .nth(1)
        .unwrap()
        .trim()
        .trim_end_matches(',')
        .to_string()
}

#[test]
fn login_and_credential_members_are_tokenised_in_the_field_pass() {
    // fix pass 1, issue 1: a number or an escaped quote under a login or credential key
    // used to send the whole file to plain text, where escaped values stayed in clear
    let d = scratch("members");
    let src = d.join("src");
    write(
        &src.join("a.json"),
        b"{\"user\": 1234567, \"ip\": \"\\u0031\\u0030.44.5.9\"}\n",
    );
    write(
        &src.join("b.jsonl"),
        b"{\"user\": 42}\n{\"ip\": \"\\u0031\\u0030.44.5.9\"}\n{\"token\": [12, 3]}\n",
    );
    write(
        &src.join("c.json"),
        b"{\"user\": \"ab\\\"cd77tail\", \"password\": 1.5, \"pwd\": true}\n",
    );
    let pii = d.join("pii");
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--pii-dir",
        s(&pii),
    ]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert!(
        summary(&r).contains("\"verify\": \"PASS\""),
        "{}",
        summary(&r)
    );
    assert_eq!(
        fs::read_to_string(out.join("a.json")).unwrap(),
        "{\n  \"user\": \"<LOGIN_1>\",\n  \"ip\": \"<IP_1>\"\n}\n"
    );
    assert_eq!(
        fs::read_to_string(out.join("b.jsonl")).unwrap(),
        "{\"user\": \"<LOGIN_2>\"}\n{\"ip\": \"<IP_1>\"}\n{\"token\": [\"<SECRET_1>\", 3]}\n"
    );
    // the whole login, quote included, is one value; true is left as a placeholder
    assert_eq!(
        fs::read_to_string(out.join("c.json")).unwrap(),
        "{\n  \"user\": \"<LOGIN_3>\",\n  \"password\": \"<SECRET_2>\",\n  \"pwd\": true\n}\n"
    );
    let dm = fs::read_to_string(pii.join("decode.json")).unwrap();
    for v in ["\"1234567\"", "\"10.44.5.9\"", "ab\\\"cd77tail", "\"1.5\""] {
        assert!(dm.contains(v), "{v} not in the map: {dm}");
    }
    let rep = fs::read_to_string(pii.join("report.json")).unwrap();
    assert!(!rep.contains("not read field by field"), "{rep}");
    assert!(rep.contains("\"files_extracted\": 3"), "{rep}");
    // scan counts what strip replaces
    let sc = run(&[
        "scan",
        s(&src),
        "--no-progress",
        "--pii-dir",
        s(&d.join("pii-scan")),
    ]);
    assert_eq!(code(&sc), 0, "{}", err(&sc));
    assert_eq!(count(&sc, "would_replace"), count(&r, "replacements"));
    assert_eq!(count(&r, "replacements"), "7");
    // reversed, the number comes back as a string and the file is still JSON
    let back = d.join("back");
    let r = run(&[
        "reverse",
        s(&out),
        s(&back),
        "--map",
        s(&pii.join("decode.json")),
    ]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert_eq!(
        fs::read_to_string(back.join("a.json")).unwrap(),
        "{\n  \"user\": \"1234567\",\n  \"ip\": \"10.44.5.9\"\n}\n"
    );
}

#[test]
fn a_correction_that_breaks_the_format_withholds_the_file() {
    // a custom rule that spans a key and its value can only be met by a correction of
    // the written text, which breaks the JSON: the file is withheld, never re-done as
    // plain text (where the escaped address would stay in clear)
    let d = scratch("broken");
    let src = d.join("src");
    write(
        &src.join("a.json"),
        b"{\"k\": 123, \"ip\": \"\\u0031\\u0030.44.5.9\"}\n",
    );
    write(&src.join("ok.json"), b"{\"ip\": \"10.44.5.10\"}\n");
    let cfg = d.join("rules.toml");
    write(
        &cfg,
        b"[[custom]]\nname = \"pair\"\ntype = \"regex\"\nvalue = \"k\\\": [0-9]+\"\n",
    );
    let pii = d.join("pii");
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--pii-dir",
        s(&pii),
        "--config",
        s(&cfg),
    ]);
    assert_eq!(code(&r), 10, "{}", err(&r));
    assert!(!out.join("a.json").exists());
    assert_eq!(
        fs::read_to_string(out.join("ok.json")).unwrap(),
        "{\n  \"ip\": \"<IP_2>\"\n}\n"
    );
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("a.json\tverify-failed"), "{notice}");
    let rep = fs::read_to_string(pii.join("report.json")).unwrap();
    assert!(!rep.contains("not read field by field"), "{rep}");
}

#[test]
fn record_output_with_a_tab_after_each_keyword_passes_verify() {
    // fix pass 1, issue 2: in a JSONL record the tab is written `\t`, which verify read
    // as part of the value after the keyword
    let d = scratch("tabs");
    let src = d.join("src");
    write(
        &src.join("a.log"),
        b"User:\tjroe77\npassword:\tHunter2x\nusername=\tbsmith9\npassword=\tWq9zz7\nplain 10.20.30.40\n",
    );
    for (fmt, file, first) in [
        (
            "jsonl",
            "a.log.jsonl",
            "{\"src\": \"a.log\", \"n\": 1, \"ts\": null, \"text\": \"User:\\t<LOGIN_1>\"}",
        ),
        (
            "csv",
            "a.log.csv",
            "src,n,ts,text\r\na.log,1,,User:\t<LOGIN_1>",
        ),
    ] {
        let pii = d.join(format!("pii-{fmt}"));
        let out = d.join(format!("out-{fmt}"));
        let r = run(&[
            "strip",
            s(&src),
            s(&out),
            "--no-progress",
            "--out-format",
            fmt,
            "--pii-dir",
            s(&pii),
        ]);
        assert_eq!(code(&r), 0, "{fmt}: {}", err(&r));
        let text = fs::read_to_string(out.join(file)).unwrap();
        assert!(text.starts_with(first), "{fmt}: {text}");
        for v in ["jroe77", "Hunter2x", "bsmith9", "Wq9zz7", "10.20.30.40"] {
            assert!(!text.contains(v), "{fmt}: {v} in {text}");
        }
        // the verify command agrees with strip's own check
        let v = run(&["verify", s(&out), "--map", s(&pii.join("decode.json"))]);
        assert_eq!(code(&v), 0, "{fmt}: {}", summary(&v));
    }
    // verify still reads what a record line holds, escaped or not, src and ts included
    let t = d.join("target");
    write(
        &t.join("x.jsonl"),
        b"{\"src\": \"a\", \"n\": 1, \"ts\": null, \"text\": \"ip \\u0031\\u0030.1.2.3\"}\n\
          {\"src\": \"h-10.9.8.7\", \"n\": 2, \"ts\": \"10.1.1.1\", \"text\": \"ok\"}\n\
          plain User:\\tbob\n",
    );
    let v = run(&["verify", s(&t)]);
    assert_eq!(code(&v), 10);
    assert!(summary(&v).contains("\"leak_count\": 4"), "{}", summary(&v));
}

#[test]
fn hostile_structured_files_stay_in_bounded_memory() {
    // fix pass 1, issue 3: a 24 MiB CSV of commas or JSON array of empty arrays used to
    // need over a gigabyte; under a 300 MB address-space limit the old build aborted
    let d = scratch("memory");
    let n = 24 * 1024 * 1024;
    let cases: [(&str, Vec<u8>); 3] = [
        ("commas.csv", vec![b','; n]),
        ("lines.csv", vec![b'\n'; n]),
        ("arr.json", {
            let mut v = b"[".to_vec();
            for _ in 0..n / 3 {
                v.extend_from_slice(b"[],");
            }
            v.extend_from_slice(b"[]]");
            v
        }),
    ];
    for (name, data) in cases {
        let src = d.join(format!("src-{name}"));
        write(&src.join(name), &data);
        let size = data.len() as u64;
        drop(data);
        let out = d.join(format!("out-{name}"));
        let pii = d.join(format!("pii-{name}"));
        let o = Command::new("sh")
            .arg("-c")
            .arg("ulimit -v 300000 && exec \"$@\"")
            .arg("sh")
            .args([
                bin(),
                "strip",
                s(&src),
                s(&out),
                "--no-progress",
                "--pii-dir",
                s(&pii),
            ])
            .output()
            .unwrap();
        assert_eq!(code(&o), 0, "{name}: {}", err(&o));
        // nothing to replace: the output is the input
        assert_eq!(fs::metadata(out.join(name)).unwrap().len(), size, "{name}");
    }
}

// ------------------------------------------------------------------ fix pass 2

/// `strip SRC OUT` with a sensitive zone of its own; returns the run and the map path.
fn strip_to(src: &Path, out: &Path, pii: &Path, more: &[&str]) -> (Output, PathBuf) {
    let mut args = vec![
        "strip",
        s(src),
        s(out),
        "--no-progress",
        "--pii-dir",
        s(pii),
    ];
    args.extend_from_slice(more);
    (run(&args), pii.join("decode.json"))
}

/// A map holding one login whose original is `value` (JSON-escaped already).
fn one_login_map(path: &Path, value_json: &str) {
    write(
        path,
        format!(
            "{{\"<LOGIN_1>\": {{\"original\": \"{value_json}\", \"category\": \"login\", \"count\": 1, \"files\": [], \"entity\": null}}}}\n"
        )
        .as_bytes(),
    );
}

#[test]
fn a_value_learned_later_is_found_in_its_escaped_spelling_in_either_order() {
    // fix pass 2, audit C2-2 issue 1: a login learned from a log stayed in clear in a
    // JSON or JSONL file, where JSON writes its backslash doubled (1a), or in a cp1252
    // JSON file written with every non-ASCII character as \uXXXX (1b)
    let d = scratch("escaped-later");
    let login = b"auth user=zz\\qq77x ok\n";
    let note = b"{\"note\": \"ticket raised by zz\\\\qq77x yesterday\"}\n";
    // cp1252 JSON: \u4e2d has no cp1252 byte, so the whole output is written escaped
    let mut cp = b"{\"note\": \"seen by j".to_vec();
    cp.push(0xFC); // u with diaeresis in cp1252
    cp.extend_from_slice(b"rgen77x\", \"sym\": \"\\u4e2d\"}\n");
    let login2 = "auth user=j\u{fc}rgen77x ok\n".as_bytes();
    for (order, log_name, json_name) in [("log-first", "a", "z"), ("json-first", "z", "a")] {
        let src = d.join(format!("src-{order}"));
        write(&src.join(format!("{log_name}.log")), login);
        write(&src.join(format!("{log_name}2.log")), login2);
        write(&src.join(format!("{json_name}.json")), note);
        write(&src.join(format!("{json_name}.jsonl")), note);
        write(&src.join(format!("{json_name}-cp.json")), &cp);
        let out = d.join(format!("out-{order}"));
        let (r, map) = strip_to(&src, &out, &d.join(format!("pii-{order}")), &[]);
        assert_eq!(code(&r), 0, "{order}: {}", err(&r));
        for (rel, data) in tree(&out) {
            let text = String::from_utf8_lossy(&data);
            for v in ["qq77x", "rgen77x"] {
                assert!(!text.contains(v), "{order}: {v} in {rel}: {text}");
            }
        }
        let json = fs::read_to_string(out.join(format!("{json_name}.json"))).unwrap();
        assert!(json.contains("ticket raised by <LOGIN_"), "{order}: {json}");
        let cp_out = fs::read(out.join(format!("{json_name}-cp.json"))).unwrap();
        assert!(
            String::from_utf8_lossy(&cp_out).contains("\"seen by <LOGIN_"),
            "{order}: {}",
            String::from_utf8_lossy(&cp_out)
        );
        // the verify command agrees, and scan counts what strip replaced (spec 2.6)
        let v = run(&["verify", s(&out), "--map", s(&map)]);
        assert_eq!(code(&v), 0, "{order}: {}", summary(&v));
        let sc = run(&[
            "scan",
            s(&src),
            "--no-progress",
            "--pii-dir",
            s(&d.join(format!("pii-scan-{order}"))),
        ]);
        assert_eq!(code(&sc), 0, "{order}: {}", err(&sc));
        assert_eq!(
            count(&sc, "would_replace"),
            count(&r, "replacements"),
            "{order}"
        );
        assert_eq!(count(&r, "replacements"), "5", "{order}");
    }
}

#[test]
fn verify_reads_escaped_values_in_structured_files_by_name() {
    // fix pass 2: the verify command saw no known value written with escapes in a
    // `.json`, `.jsonl` or `.csv` file (a trailing `.dupN` aside)
    let d = scratch("verify-escaped");
    let map = d.join("map.json");
    one_login_map(&map, "ab\\\"cd\\\\77");
    let cases: [(&str, &[u8]); 6] = [
        ("t.json", b"{\"a\": \"x ab\\\"cd\\\\77 y\"}\n"),
        ("t.jsonl", b"{\"a\": \"x ab\\u0022cd\\u005c77 y\"}\n"),
        ("t.json.dup1", b"{\"a\": \"x ab\\\"cd\\\\77 y\"}\n"),
        ("t.csv", b"n,v\n1,\"x ab\"\"cd\\77 y\"\n"),
        // a record line: its text is read decoded
        (
            "r.jsonl",
            b"{\"src\": \"a.log\", \"n\": 1, \"ts\": null, \"text\": \"x ab\\\"cd\\\\77 y\"}\n",
        ),
        // so does a line of JSON in a plain-text file (R36)
        ("t.txt", b"{\"a\": \"x ab\\\"cd\\\\77 y\"}\n"),
    ];
    for (name, data) in cases {
        let t = d.join(format!("t-{name}"));
        write(&t.join(name), data);
        let v = run(&["verify", s(&t), "--map", s(&map)]);
        assert_eq!(code(&v), 10, "{name}: {}", summary(&v));
        assert!(
            summary(&v).contains("known-value"),
            "{name}: {}",
            summary(&v)
        );
    }
    // an address written with \u escapes in a JSON key is a detector finding
    let t = d.join("t-key");
    write(&t.join("k.json"), b"{\"\\u0031\\u0030.44.5.9\": 1}\n");
    let v = run(&["verify", s(&t)]);
    assert_eq!(code(&v), 10, "{}", summary(&v));
    assert!(summary(&v).contains("ipv4"), "{}", summary(&v));
}

#[test]
fn reconcile_writes_no_path_or_value_into_its_output() {
    // fix pass 2, audit C2-2 issue 2: reconcile wrote the absolute paths of IN and OUT
    // into OUT/_pii, so the operator's folder names went out with the copy and verify of
    // a reconciled copy failed; a name holding a value went in too
    let d = scratch("rec-paths");
    let site = d.join("site-10.44.5.9");
    let vault = d.join("vault");
    write(&site.join("src/a.log"), b"host 10.44.5.9 up\n");
    let deliv = site.join("delivered");
    let r = run(&[
        "strip",
        s(&site.join("src")),
        s(&deliv),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    // a delivered tree that wrongly holds a file named with the value, which reconcile
    // cannot read as text and leaves out
    write(&deliv.join("10.44.5.9.bin"), b"\x00\x01");
    let rec = site.join("recon");
    let r = run(&["reconcile", s(&deliv), s(&rec), "--project", s(&vault)]);
    assert_eq!(code(&r), 12, "{}", err(&r));
    let home = d.to_string_lossy().into_owned();
    for (rel, data) in tree(&rec) {
        let text = String::from_utf8_lossy(&data);
        assert!(!text.contains("10.44.5.9"), "value in {rel}: {text}");
        assert!(!text.contains(&home), "path in {rel}: {text}");
    }
    let m = fs::read_to_string(rec.join("_pii/manifest.json")).unwrap();
    assert!(
        m.contains("\"source\": \"\"") && m.contains("\"target\": \"\""),
        "{m}"
    );
    assert!(m.contains("[ipv4].bin"), "{m}");
    // the stray value-named file aside, verify of the reconciled copy passes
    let v = run(&["verify", s(&rec), "--project", s(&vault)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    // the private copies in the vault keep the full paths and names
    let runs: Vec<PathBuf> = fs::read_dir(vault.join("runs"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("reconcile_report.json").is_file())
        .collect();
    assert_eq!(runs.len(), 1);
    let private = fs::read_to_string(runs[0].join("manifest.json")).unwrap();
    assert!(
        private.contains(&home) && private.contains("10.44.5.9.bin"),
        "{private}"
    );
    // and stdout still names where the output went
    assert!(summary(&r).contains("recon"), "{}", summary(&r));
}

#[test]
fn verify_reads_every_field_of_a_record_line() {
    // fix pass 2, audit C2-2 issue 3: `n` was never read, and a `ts` that occurs inside
    // the text was skipped, so these two lines passed in a `.jsonl` file
    let d = scratch("record-fields");
    let t = d.join("t");
    let lines = b"{\"src\": \"a.log\", \"n\": 4111111111111111, \"ts\": null, \"text\": \"x\"}\n\
{\"src\": \"a.log\", \"n\": 2, \"ts\": \"10.44.5.9\", \"text\": \"v10.44.5.9x\"}\n";
    write(&t.join("a.jsonl"), lines);
    write(&t.join("same-bytes.txt"), lines);
    let v = run(&["verify", s(&t)]);
    assert_eq!(code(&v), 10);
    let out = summary(&v);
    assert!(out.contains("\"leak_count\": 4"), "{out}");
    let in_jsonl = out.matches("\"file\": \"a.jsonl\"").count();
    assert_eq!(in_jsonl, 2, "{out}");
    // strip's own record files still pass: `n` is the line number, `ts` from the text
    let src = d.join("src");
    write(
        &src.join("a.log"),
        b"2026-01-02T03:04:05Z boot ok\nJan  2 03:04:05 host ok\nts=1700000000 ok\nplain\n",
    );
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &["--out-format", "jsonl"]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    let v = run(&["verify", s(&out), "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
}

#[test]
fn verify_agrees_with_strip_on_a_record_file_named_dup() {
    // fix pass 2, audit C2-2 issue 4: strip passed `a.log.jsonl.dup1`, which the verify
    // command read as plain text and failed (a tab after a login keyword)
    let d = scratch("record-dup");
    let src = d.join("src");
    write(&src.join("a.log"), b"User:\tjroe77\n");
    write(&src.join("A.LOG"), b"User:\tjroe77\n");
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &["--out-format", "jsonl"]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert!(out.join("a.log.jsonl.dup1").is_file());
    let v = run(&["verify", s(&out), "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
}

#[test]
fn json_that_falls_back_with_escapes_is_left_out() {
    // fix pass 2, ruling (decision Q1): a JSON or JSONL file that is not read
    // field by field and holds escapes is left out and listed (exit 12), never
    // scrubbed as plain text, which would leave `\u0031\u0030.44.5.11` in clear. A
    // repeated key no longer makes a file fall back: both keys are kept.
    let d = scratch("fallback-escapes");
    let src = d.join("src");
    write(
        &src.join("bad.json"),
        b"{\"ip\": \"\\u0031\\u0030.44.5.11\", broken\n",
    );
    write(&src.join("bad.jsonl"), b"{\"a\": \"x\\ty\"\nnot json\n");
    write(
        &src.join("plain.json"),
        b"{\"ip\": \"10.44.5.12\", broken\n",
    );
    write(
        &src.join("dup.json"),
        b"{\"ip\": \"\\u0031\\u0030.44.5.13\", \"ip\": \"10.44.5.14\"}\n",
    );
    let out = d.join("out");
    let pii = d.join("pii");
    let (r, _) = strip_to(&src, &out, &pii, &[]);
    assert_eq!(code(&r), 12, "{}", err(&r));
    assert!(!out.join("bad.json").exists() && !out.join("bad.jsonl").exists());
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("bad.json\textract-failed"), "{notice}");
    assert!(notice.contains("bad.jsonl\textract-failed"), "{notice}");
    let plain = fs::read_to_string(out.join("plain.json")).unwrap();
    assert!(
        plain.contains("<IP_") && !plain.contains("10.44"),
        "{plain}"
    );
    let dup = fs::read_to_string(out.join("dup.json")).unwrap();
    assert_eq!(dup.matches("\"ip\": \"<IP_").count(), 2, "{dup}");
    let report = fs::read_to_string(pii.join("report.json")).unwrap();
    assert!(!report.contains("dup.json: not read"), "{report}");
    assert!(report.contains("holds JSON escapes"), "{report}");
    // scan leaves the same files out
    let sc = run(&[
        "scan",
        s(&src),
        "--no-progress",
        "--pii-dir",
        s(&d.join("pii-scan")),
    ]);
    assert!(
        err(&sc).contains("2 item(s) would be left out"),
        "{}",
        err(&sc)
    );
}

#[test]
fn wide_or_deep_json_stays_in_bounded_memory() {
    // fix pass 2: a 51 MB object of 3.9 million keys needed 1.1 GB (audit C2-2 issue 5),
    // and a 1.2 MB array nested 500 deep was rendered whole, 600 MB of indent, before
    // the size limit was checked (security review). Under a 450 MB address-space limit
    // the pre-fix build aborts on both.
    let d = scratch("wide");
    let mut wide = b"{".to_vec();
    for i in 0..3_900_000u32 {
        if i > 0 {
            wide.push(b',');
        }
        wide.extend_from_slice(format!("\"k{i:07}\":1").as_bytes());
    }
    wide.push(b'}');
    let mut deep = b"[".repeat(500);
    deep.extend_from_slice(&b"1,".repeat(600_000));
    deep.push(b'1');
    deep.extend_from_slice(&b"]".repeat(500));
    for (name, data) in [("wide.json", wide), ("deep.json", deep)] {
        let src = d.join(format!("src-{name}"));
        write(&src.join(name), &data);
        drop(data);
        let o = Command::new("sh")
            .arg("-c")
            .arg("ulimit -v 450000 && exec \"$@\"")
            .arg("sh")
            .args([
                bin(),
                "strip",
                s(&src),
                s(&d.join(format!("out-{name}"))),
                "--no-progress",
                "--pii-dir",
                s(&d.join(format!("pii-{name}"))),
            ])
            .output()
            .unwrap();
        assert_eq!(code(&o), 0, "{name}: {}", err(&o));
        assert!(d.join(format!("out-{name}")).join(name).is_file(), "{name}");
    }
}

#[test]
fn json_scrubbed_as_plain_text_by_choice_fails_closed_on_an_escaped_value() {
    // fix pass 2: with the structured extractor turned off a `.json` file goes the
    // plain-text path (spec 9.1), where a home folder with its backslashes doubled is not
    // found. Strip checks the file as the verify command reads a `.json` file, so it is
    // withheld (verify-failed, exit 10). An address written with escapes is found (R36).
    let d = scratch("no-extract");
    let src = d.join("src");
    write(
        &src.join("a.json"),
        b"{\"at\": \"C:\\\\Users\\\\tessa9\", \"b\": \"10.44.5.12\"}\n",
    );
    write(
        &src.join("c.json"),
        b"{\"ip\": \"\\u0031\\u0030.44.5.11\"}\n",
    );
    write(&src.join("b.log"), b"host 10.44.5.13\n");
    let out = d.join("out");
    let (r, _) = strip_to(&src, &out, &d.join("pii"), &["--no-extract"]);
    assert_eq!(code(&r), 10, "{}", err(&r));
    assert!(!out.join("a.json").exists() && out.join("b.log").is_file());
    let c = fs::read_to_string(out.join("c.json")).unwrap();
    assert!(c.starts_with("{\"ip\": \"<IP_"), "{c}");
}

// ------------------------------------------------------------------ fix pass 3

/// Every path under `root`, files and folders, relative and sorted.
fn paths_under(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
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

/// A decode map: each (token, superseded_by) pair, the token as the key.
fn decode_map(path: &Path, entries: &[(&str, Option<&str>)]) {
    let q = |t: &str| {
        let mut o = String::from("\"");
        for c in t.chars() {
            match c {
                '"' => o.push_str("\\\""),
                '\\' => o.push_str("\\\\"),
                c => o.push(c),
            }
        }
        o.push('"');
        o
    };
    let body: Vec<String> = entries
        .iter()
        .map(|(t, ptr)| {
            let p = ptr.map_or(String::new(), |p| format!(", \"superseded_by\": {}", q(p)));
            format!(
                "{}: {{\"original\": \"a\", \"category\": \"host\", \"count\": 1, \"files\": [], \"entity\": null{p}}}",
                q(t)
            )
        })
        .collect();
    write(path, format!("{{{}}}\n", body.join(", ")).as_bytes());
}

#[test]
fn reconcile_never_writes_outside_out_whatever_the_map_says() {
    // audit C2-3 issue 1: a map whose `superseded_by` held a path made reconcile write
    // `elsewhere/Y_1}/note.txt` four levels above OUT
    let d = scratch("rec-escape");
    let inp = d.join("deliv/in");
    write(&inp.join("{A_1}/note.txt"), b"content <A_1>\n");
    let bad = "<X/../../../../elsewhere/Y_1>";
    let map = d.join("m.json");
    decode_map(&map, &[("<A_1>", Some(bad)), (bad, None)]);
    let before = paths_under(&d);
    let out = d.join("deliv/out/rec");
    let r = run(&["reconcile", s(&inp), s(&out), "--map", s(&map)]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert!(err(&r).contains("the map is damaged"), "{}", err(&r));
    // nothing new exists anywhere but under OUT
    let after: Vec<String> = paths_under(&d)
        .into_iter()
        .filter(|p| !p.starts_with("deliv/out"))
        .collect();
    assert_eq!(after, before);
    assert!(!d.join("elsewhere").exists());
    // the token is left as it is, in the name and in the content
    assert_eq!(
        fs::read(out.join("{A_1}/note.txt")).unwrap(),
        b"content <A_1>\n"
    );
    let rep = fs::read_to_string(out.join("_pii/reconcile_report.json")).unwrap();
    assert!(
        rep.contains("<A_1>: its superseded_by is not a token; left as it is")
            && rep.contains("1 entry whose key is not a token; ignored")
            && rep.contains("\"aliases_reconciled\": 0"),
        "{rep}"
    );
    assert!(!rep.contains("elsewhere"), "{rep}");
}

#[test]
fn a_malformed_map_token_never_makes_reconcile_or_folder_reverse_panic() {
    // audit C2-3 issue 2: a one-character token panicked at an unchecked slice; an
    // empty token and a token with a multi-byte character are the same family. Both
    // map layouts are tried: a decode map (entries are keys starting with `<`) and a
    // vault map (every key of `entries` is an entry)
    let d = scratch("rec-malformed");
    let inp = d.join("in");
    write(&inp.join("{A_1}.txt"), b"x <A_1> <B_1>\n");
    let bad_tokens = ["<", "", "<>", "<\u{e9}_1>", "<\u{e9}", "<A\u{e9}>", "<B_1"];
    for (k, bad) in bad_tokens.iter().enumerate() {
        for vault_layout in [false, true] {
            let map = d.join(format!("m{k}-{vault_layout}.json"));
            let entries = [
                ("<A_1>", Some(*bad)),
                (*bad, Some("<B_1>")),
                ("<B_1>", None),
            ];
            decode_map(&map, &entries);
            if vault_layout {
                let body = fs::read_to_string(&map).unwrap();
                write(
                    &map,
                    format!("{{\"_schema\": \"piiscrub-vault/1\", \"entries\": {body}}}")
                        .as_bytes(),
                );
            }
            let tag = format!("{bad:?} vault={vault_layout}");
            let rec = d.join(format!("rec{k}-{vault_layout}"));
            let r = run(&["reconcile", s(&inp), s(&rec), "--map", s(&map)]);
            assert_eq!(code(&r), 0, "reconcile {tag}: {}", err(&r));
            assert!(!err(&r).contains("panicked"), "{tag}: {}", err(&r));
            assert_eq!(
                fs::read(rec.join("{A_1}.txt")).unwrap(),
                b"x <A_1> <B_1>\n",
                "{tag}"
            );
            let back = d.join(format!("back{k}-{vault_layout}"));
            let r = run(&["reverse", s(&inp), s(&back), "--map", s(&map)]);
            assert_eq!(code(&r), 0, "reverse {tag}: {}", err(&r));
            assert!(!err(&r).contains("panicked"), "{tag}: {}", err(&r));
            // the good tokens still reverse
            assert_eq!(fs::read(back.join("a.txt")).unwrap(), b"x a a\n", "{tag}");
        }
    }
}

#[test]
fn a_csv_over_the_json_size_limit_is_still_read_field_by_field() {
    // audit C2-3 issue 3: past 64 MiB a CSV went the plain-text path, where JSON in a
    // quoted cell (`""user"": ""bob77""`) cannot be corrected, so the file was withheld
    // as verify-failed with exit 10. CSV is now streamed and only `max_out_bytes`
    // limits it (spec 9.1, 9.2). Blank lines make the file large and cheap to read.
    let d = scratch("big-csv");
    let src = d.join("src");
    let row = |k: u32| {
        format!("{k},\"{{\"\"user\"\": \"\"bob77\"\", \"\"ip\"\": \"\"10.44.5.9\"\"}}\"\n")
    };
    let mut data = b"id,detail\n".to_vec();
    for k in 0..3 {
        data.extend_from_slice(row(k).as_bytes());
    }
    data.resize(data.len() + 65 * 1024 * 1024, b'\n');
    data.extend_from_slice(row(9).as_bytes());
    write(&src.join("audit.csv"), &data);
    drop(data);
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &[]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert!(
        summary(&r).contains("\"verify\": \"PASS\""),
        "{}",
        summary(&r)
    );
    assert!(!err(&r).contains("read field by field"), "{}", err(&r));
    let text = fs::read_to_string(out.join("audit.csv")).unwrap();
    let want = |k: u32| {
        format!("{k},\"{{\"\"user\"\": \"\"<LOGIN_1>\"\", \"\"ip\"\": \"\"<IP_1>\"\"}}\"\n")
    };
    assert!(text.starts_with(&format!("id,detail\n{}{}{}\n", want(0), want(1), want(2))));
    assert!(text.ends_with(&format!("\n{}", want(9))));
    assert!(!text.contains("bob77") && !text.contains("10.44.5.9"));
    let v = run(&["verify", s(&out), "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    // scan reads it the same way and counts the same
    let sc = run(&[
        "scan",
        s(&src),
        "--no-progress",
        "--pii-dir",
        s(&d.join("scan")),
    ]);
    assert_eq!(code(&sc), 0, "{}", err(&sc));
    assert_eq!(count(&sc, "would_replace"), count(&r, "replacements"));
    assert_eq!(count(&r, "replacements"), "8");
}

// ------------------------------------------------------------------ fix pass 4

/// The last line of the notice in `out` whose path is `name`.
fn notice_reason(out: &Path, name: &str) -> Option<String> {
    let text = fs::read_to_string(out.join("_WITHHELD.txt")).ok()?;
    text.lines()
        .rev()
        .filter_map(|l| l.split_once('\t'))
        .find(|(p, _)| *p == name)
        .map(|(_, why)| why.to_string())
}

#[test]
fn a_later_field_pass_over_the_size_limit_withholds_the_file_as_limit() {
    // audit C2-4 issues 1 and 2: `a.*` is read once under `max_out_bytes`; `z.log`
    // then makes `bob77` a known login, so the second field pass writes 60 tokens and
    // goes over the limit. CSV made strip panic (exit 101); JSON and JSONL were
    // withheld as verify-failed with exit 10. Spec 9.1: a limit withholds the file
    // with reason `limit`, exit 12 (decision Q3), and nothing panics (spec 1.2).
    for kind in ["csv", "json", "jsonl"] {
        let d = scratch(&format!("later-limit-{kind}"));
        let src = d.join("src");
        // each file is written in the layout the tool writes it, so the first pass
        // fits under the limit
        let rows: Vec<String> = (0..60)
            .map(|k| match kind {
                "csv" => format!("{k},bob77,plain row {k}\n"),
                "json" => format!(
                    "  {{\n    \"id\": {k},\n    \"who\": \"bob77\",\n    \"note\": \"plain row {k}\"\n  }}"
                ),
                _ => format!("{{\"id\": {k}, \"who\": \"bob77\", \"note\": \"plain row {k}\"}}\n"),
            })
            .collect();
        let body = match kind {
            "csv" => format!("id,who,note\n{}", rows.concat()),
            "json" => format!("[\n{}\n]\n", rows.join(",\n")),
            _ => rows.concat(),
        };
        let name = format!("a.{kind}");
        write(&src.join(&name), body.as_bytes());
        write(
            &src.join("z.log"),
            b"2026-01-02T03:04:05Z login user=bob77 ok\n",
        );
        let cfg = d.join("cfg.toml");
        write(
            &cfg,
            format!("[extract]\nmax_out_bytes = {}\n", body.len() + 40).as_bytes(),
        );
        let out = d.join("out");
        let (r, _) = strip_to(&src, &out, &d.join("pii"), &["--config", s(&cfg)]);
        assert!(!err(&r).contains("panicked"), "{kind}: {}", err(&r));
        assert_eq!(code(&r), 12, "{kind}: {}{}", summary(&r), err(&r));
        assert!(
            summary(&r).contains("\"verify\": \"PASS\""),
            "{kind}: {}",
            summary(&r)
        );
        assert!(!out.join(&name).exists(), "{kind}");
        assert_eq!(
            notice_reason(&out, &name).as_deref(),
            Some("limit"),
            "{kind}"
        );
        let log = fs::read_to_string(out.join("z.log")).unwrap();
        assert!(log.contains("<LOGIN_1>") && !log.contains("bob77"), "{log}");
        // scan agrees: the file is left out there too, and counts match
        let sc = run(&[
            "scan",
            s(&src),
            "--no-progress",
            "--config",
            s(&cfg),
            "--pii-dir",
            s(&d.join("scan")),
        ]);
        assert!(!err(&sc).contains("panicked"), "{kind}: {}", err(&sc));
        assert_eq!(
            count(&sc, "would_replace"),
            count(&r, "replacements"),
            "{kind}"
        );
    }
}

#[test]
fn a_quoted_value_in_the_cell_after_a_credential_keyword_is_replaced_whole() {
    // audit C2-4 issue 3: `password:<TAB>"Zx9 Qw7Lm"` in a tab-delimited CSV became
    // `password:<TAB><SECRET_2> Qw7Lm`: the cell was written without its quotes and the
    // correction pass then read only `Zx9` as the value. As in the JSON member rule, a
    // cell that ends with a login or credential keyword makes the whole next cell that
    // value, so the result does not depend on which file is read first.
    for (first, second) in [("c.csv", "d.log"), ("d.csv", "c.log")] {
        let d = scratch(&format!("cell-after-keyword-{first}"));
        let src = d.join("src");
        write(
            &src.join(first),
            b"k\tv\npassword:\t\"Zx9 Qw7Lm\"\nuser=\tbob 77\n",
        );
        write(&src.join(second), b"password:\t\"Zx9 Qw7Lm\"\n");
        let out = d.join("out");
        let (r, map) = strip_to(&src, &out, &d.join("pii"), &[]);
        assert_eq!(code(&r), 0, "{}", err(&r));
        let csv = fs::read_to_string(out.join(first)).unwrap();
        let log = fs::read_to_string(out.join(second)).unwrap();
        assert!(!csv.contains("Qw7Lm") && !csv.contains("Zx9"), "{csv}");
        assert!(!csv.contains("bob") && !csv.contains("77"), "{csv}");
        let tok = csv.lines().nth(1).unwrap().split('\t').nth(1).unwrap();
        assert!(tok.starts_with("<SECRET_") && tok.ends_with('>'), "{csv}");
        assert_eq!(
            log,
            format!("password:\t\"{tok}\"\n"),
            "one token for one value"
        );
        let v = run(&["verify", s(&out), "--map", s(&map)]);
        assert_eq!(code(&v), 0, "{}", summary(&v));
    }
}

#[test]
fn a_csv_that_falls_back_and_still_fails_the_check_is_left_out_with_exit_12() {
    // ruling 6 (as ruling 4 for JSON): a CSV that cannot be read cell by
    // cell (here a quote that never closes) and hides a value of a custom rule behind
    // doubled quotes, in a shape plain text does not read,
    // was withheld as verify-failed with exit 10. Nothing reached the copy, so it is
    // left out with the reason shown and exit 12, and nothing leaks either way.
    let d = scratch("csv-fallback-fails");
    let src = d.join("src");
    write(
        &src.join("a.csv"),
        b"id,detail\n1,\"zone \"\"bob77\"\"\"\n2,\"x zone \"\"Zz9q\"\"\n",
    );
    write(
        &src.join("z.log"),
        b"2026-01-02T03:04:05Z host 10.44.5.9 up\n",
    );
    let cfg = d.join("c.toml");
    write(
        &cfg,
        b"[[custom]]\nname = \"zone\"\ntype = \"regex\"\nvalue = 'zone \"[A-Za-z0-9]+\"'\n",
    );
    let out = d.join("out");
    let (r, _) = strip_to(
        &src,
        &out,
        &d.join("pii"),
        &["--config", cfg.to_str().unwrap()],
    );
    assert_eq!(code(&r), 12, "{}{}", summary(&r), err(&r));
    assert!(
        summary(&r).contains("\"verify\": \"PASS\""),
        "{}",
        summary(&r)
    );
    assert!(!out.join("a.csv").exists());
    assert_eq!(
        notice_reason(&out, "a.csv").as_deref(),
        Some("extract-failed")
    );
    for (_, data) in tree(&out) {
        let text = String::from_utf8_lossy(&data).into_owned();
        assert!(!text.contains("bob77") && !text.contains("Zz9q"), "{text}");
    }
    // the operator is told why, in the report
    let report = fs::read_to_string(d.join("pii/report.json")).unwrap();
    assert!(
        report.contains("a.csv: left out because it is not read field by field"),
        "{report}"
    );
    assert!(!report.contains("Zz9q") && !report.contains("bob77"));
}

#[test]
fn a_csv_that_falls_back_hides_a_credential_in_doubled_quotes() {
    // it was left out until ruling R37: plain text did not read the doubled quotes
    let d = scratch("csv-fallback-quoted");
    let src = d.join("src");
    write(
        &src.join("a.csv"),
        b"id,detail\n1,\"{\"\"user\"\":\"\"bob77\"\"}\"\n2,\"x \"\"password\"\":\"\"Zz9q\"\"\n",
    );
    let out = d.join("out");
    let (r, _) = strip_to(&src, &out, &d.join("pii"), &[]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert_eq!(
        fs::read_to_string(out.join("a.csv")).unwrap(),
        "id,detail\n1,\"{\"\"user\"\":\"\"<LOGIN_1>\"\"}\"\n2,\"x \"\"password\"\":\"\"<SECRET_1>\"\"\n"
    );
}

#[test]
fn reconcile_rewrites_name_tokens_in_content_and_a_left_out_file_leaves_no_empty_folder() {
    // audit C2-4 item 4 (carried over): a record file's `src` holds its name in the
    // `{TOKEN}` form, which reconcile left as the old token while it renamed the file
    let d = scratch("rec-braces");
    let (vault, out1) = superseded(&d);
    let deliv = d.join("deliv");
    for (rel, data) in tree(&out1) {
        write(&deliv.join(rel), &data);
    }
    write(
        &deliv.join("{IP_1}.log.jsonl"),
        b"{\"src\": \"{IP_1}.log\", \"n\": 1, \"ts\": null, \"text\": \"x <IP_1> {IP_1}\"}\n",
    );
    let rec = d.join("rec");
    let r = run(&["reconcile", s(&deliv), s(&rec), "--project", s(&vault)]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    let j = fs::read_to_string(rec.join("{DEV0001.IP_1}.log.jsonl")).unwrap();
    assert_eq!(
        j,
        "{\"src\": \"{DEV0001.IP_1}.log\", \"n\": 1, \"ts\": null, \"text\": \"x <DEV0001.IP_1> {DEV0001.IP_1}\"}\n"
    );
    // audit C2-4 item 4: folder reverse left the folders it made for a file it then
    // left out; a cp1252 file whose original needs a character cp1252 lacks
    let dm = d.join("decode.json");
    write(
        &dm,
        "{\"<X_1>\": {\"original\": \"\u{3a9}mega-77\", \"category\": \"login\", \"count\": 1, \"files\": [], \"entity\": null}}\n"
            .as_bytes(),
    );
    let inp = d.join("in");
    write(&inp.join("sub/deep/a.txt"), b"caf\xe9 user=<X_1>\n");
    write(&inp.join("b.txt"), b"plain\n");
    let back = d.join("back");
    let r = run(&["reverse", s(&inp), s(&back), "--map", s(&dm)]);
    assert_eq!(code(&r), 12, "{}{}", summary(&r), err(&r));
    assert!(summary(&r).contains("\"left_out\": 1"), "{}", summary(&r));
    assert!(back.join("b.txt").is_file());
    assert!(!back.join("sub").exists(), "empty folders left behind");
}

#[test]
fn a_value_read_from_the_delimiter_on_is_still_one_cell() {
    // fix pass 4, found by a seeded hunt for issue 3's family: with `|` as the
    // delimiter the keyword check reads `password:|Zx9` from the `|` on, so the cell
    // rule did not fire; the correction pass then made `|bob77|0` one login (the row
    // lost its columns) and replaced only `Zx9` of the secret the log knew whole
    let d = scratch("pipe-after-keyword");
    let src = d.join("src");
    write(
        &src.join("m.csv"),
        b"k|v|w\nuser=|bob77|0\npassword:|\"Zx9 Qw7Lm\"|10\n",
    );
    write(
        &src.join("n.log"),
        b"login user=bob77 ok\npassword: \"Zx9 Qw7Lm\"\n",
    );
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &[]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert_eq!(
        fs::read_to_string(out.join("m.csv")).unwrap(),
        "k|v|w\nuser=|<LOGIN_1>|0\npassword:|<SECRET_1>|10\n"
    );
    assert_eq!(
        fs::read_to_string(out.join("n.log")).unwrap(),
        "login user=<LOGIN_1> ok\npassword: \"<SECRET_1>\"\n"
    );
    let v = run(&["verify", s(&out), "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
}

#[test]
fn a_name_with_no_free_place_under_255_bytes_is_left_out_as_name() {
    // Sol review C2, finding 2: two names of 255 bytes that differ only by case gave
    // the second `.dup1`, a name too long to create, and the run stopped with exit 1
    let d = scratch("name-clash");
    let upper = format!("{}.txt", "A".repeat(251));
    let lower = format!("{}.txt", "a".repeat(251));
    assert_eq!(upper.len(), 255);
    let inp = d.join("in");
    write(&inp.join(&upper), b"first\n");
    write(&inp.join(&lower), b"second\n");
    let map = d.join("m.json");
    decode_map(&map, &[("<HOST_1>", None)]);

    let rec = d.join("rec");
    let r = run(&["reconcile", s(&inp), s(&rec), "--map", s(&map)]);
    assert_eq!(code(&r), 12, "{}{}", summary(&r), err(&r));
    assert_eq!(fs::read(rec.join(&upper)).unwrap(), b"first\n");
    let names: Vec<String> = tree(&rec).into_iter().map(|(p, _)| p).collect();
    assert!(
        !names
            .iter()
            .any(|p| p.to_lowercase().starts_with("aaaa") && *p != upper),
        "{names:?}"
    );
    assert_eq!(notice_reason(&rec, &lower).as_deref(), Some("name"));
    for f in ["manifest.json", "reconcile_report.json"] {
        let j = fs::read_to_string(rec.join("_pii").join(f)).unwrap();
        assert!(j.contains("\"reason\": \"name\""), "{f}: {j}");
    }

    let back = d.join("back");
    let r = run(&["reverse", s(&inp), s(&back), "--map", s(&map)]);
    assert_eq!(code(&r), 12, "{}{}", summary(&r), err(&r));
    assert!(summary(&r).contains("\"left_out\": 1"), "{}", summary(&r));
    assert!(
        err(&r).contains(&format!("left out of the reversed copy: {lower} (name)")),
        "{}",
        err(&r)
    );
    assert_eq!(fs::read(back.join(&upper)).unwrap(), b"first\n");
    assert_eq!(tree(&back).len(), 1);
}

#[test]
fn a_single_file_with_a_255_byte_name_is_written_under_that_name() {
    // Sol review C2, finding 2 widened: the temporary name `.<name>.part-<pid>` made
    // any name over about 241 bytes fail with "File name too long" and exit 1
    let d = scratch("name-255");
    let long = format!("{}.log", "b".repeat(251));
    assert_eq!(long.len(), 255);
    let inp = d.join("in");
    write(&inp.join("sub").join(&long), b"text <HOST_1>\n");
    let map = d.join("m.json");
    decode_map(&map, &[("<HOST_1>", None)]);

    let rec = d.join("rec");
    let r = run(&["reconcile", s(&inp), s(&rec), "--map", s(&map)]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert_eq!(
        fs::read(rec.join("sub").join(&long)).unwrap(),
        b"text <HOST_1>\n"
    );

    let back = d.join("back");
    let r = run(&["reverse", s(&inp), s(&back), "--map", s(&map)]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert_eq!(fs::read(back.join("sub").join(&long)).unwrap(), b"text a\n");
    // no temporary file is left beside it
    assert_eq!(paths_under(&back).len(), 2, "{:?}", paths_under(&back));
}

// ------------------------------------------------------------------ integration

/// Every original in a decode map or vault map.
fn originals(map: &Path) -> Vec<String> {
    let j: serde_json::Value = serde_json::from_slice(&fs::read(map).unwrap()).unwrap();
    let entries = j.get("entries").unwrap_or(&j);
    entries
        .as_object()
        .unwrap()
        .iter()
        .filter(|(k, _)| k.starts_with('<'))
        .map(|(_, v)| v["original"].as_str().unwrap_or("").to_string())
        .collect()
}

/// Ruling R32, refined by R32b: objects and arrays under a login, user or token key,
/// and the `|` after `user=` in a pipe-separated file, are not values; the value after
/// one such opener is. A tree full of them scrubs with a clean check in strip, scan,
/// verify, reconcile and folder reverse, in plain text and field-aware files, and no
/// entry with no letter or digit reaches the map.
#[test]
fn objects_arrays_and_pipes_after_a_login_key_scrub_cleanly() {
    let d = scratch("r32-shapes");
    let src = d.join("src");
    write(
        &src.join("a.json"),
        b"{\"event\": \"login\", \"user\": {\"id\": 5, \"name\": \"x\"}, \"login\": [], \"token\": {}, \"ip\": \"10.9.8.7\"}\n",
    );
    write(
        &src.join("b.jsonl"),
        b"{\"token\": [4417, 3]}\n{\"user\": []}\n{\"login\": {\"id\": 6}}\n{\"user\": [[\"a\"], 1]}\n",
    );
    let log = "{\"event\": \"login\", \"user\": {\"id\": 5}}\n\"login\": [], \"user\": {}\nuser=|xq7| login=[ab12] token={cd34} ok\nhost 10.9.8.7\n";
    write(&src.join("c.log"), log.as_bytes());
    let csv = "k|v|w\nuser=|xq7|0\nlogin:|[a]|1\n10.9.8.7|a|b\n";
    write(&src.join("m.csv"), csv.as_bytes());
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &[]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert!(
        summary(&r).contains("\"verify\": \"PASS\""),
        "{}",
        summary(&r)
    );
    assert!(summary(&r).contains("\"left_out\": 0"), "{}", summary(&r));
    assert!(!out.join("_WITHHELD.txt").exists());
    let origs = originals(&map);
    assert!(
        origs.iter().all(|o| o.chars().any(|c| c.is_alphanumeric())),
        "{origs:?}"
    );
    assert_eq!(
        fs::read_to_string(out.join("a.json")).unwrap(),
        "{\n  \"event\": \"login\",\n  \"user\": {\n    \"id\": 5,\n    \"name\": \"x\"\n  },\n  \"login\": [],\n  \"token\": {},\n  \"ip\": \"<IP_1>\"\n}\n"
    );
    // the number at the head of a compact array is still replaced (chunk C2's rule)
    assert_eq!(
        fs::read_to_string(out.join("b.jsonl")).unwrap(),
        "{\"token\": [\"<SECRET_1>\", 3]}\n{\"user\": []}\n{\"login\": {\"id\": 6}}\n{\"user\": [[\"a\"], 1]}\n"
    );
    // R32b: the value after one opener is replaced
    assert_eq!(
        fs::read_to_string(out.join("c.log")).unwrap(),
        log.replace("10.9.8.7", "<IP_1>")
            .replace("xq7", "<LOGIN_1>")
            .replace("ab12", "<LOGIN_2>")
            .replace("cd34", "<SECRET_2>")
    );
    assert_eq!(
        fs::read_to_string(out.join("m.csv")).unwrap(),
        csv.replace("10.9.8.7", "<IP_1>")
            .replace("xq7", "<LOGIN_1>")
    );
    // scan counts what strip replaces
    let sc = run(&[
        "scan",
        s(&src),
        "--no-progress",
        "--pii-dir",
        s(&d.join("pii-scan")),
    ]);
    assert_eq!(code(&sc), 0, "{}", err(&sc));
    assert_eq!(count(&sc, "would_replace"), count(&r, "replacements"));
    // verify, with and without the map
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    let v = run(&["verify", s(&out), "--no-progress"]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    // reconcile onto the map's tokens, then verify the result
    let rec = d.join("rec");
    let rc = run(&["reconcile", s(&out), s(&rec), "--map", s(&map)]);
    assert_eq!(code(&rc), 0, "{}", err(&rc));
    assert!(!err(&rc).contains("damaged"), "{}", err(&rc));
    let v = run(&["verify", s(&rec), "--no-progress", "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    // folder reverse puts every plain file back as it was
    let back = d.join("back");
    let rv = run(&["reverse", s(&out), s(&back), "--map", s(&map)]);
    assert_eq!(code(&rv), 0, "{}", err(&rv));
    assert_eq!(fs::read_to_string(back.join("c.log")).unwrap(), log);
    assert_eq!(fs::read_to_string(back.join("m.csv")).unwrap(), csv);
    assert_eq!(
        fs::read_to_string(back.join("b.jsonl")).unwrap(),
        "{\"token\": [\"4417\", 3]}\n{\"user\": []}\n{\"login\": {\"id\": 6}}\n{\"user\": [[\"a\"], 1]}\n"
    );
    // record output reads the same way
    for fmt in ["jsonl", "csv"] {
        let o = d.join(format!("out-{fmt}"));
        let (r, map) = strip_to(
            &src,
            &o,
            &d.join(format!("pii-{fmt}")),
            &["--out-format", fmt],
        );
        assert_eq!(code(&r), 0, "{fmt}: {}{}", summary(&r), err(&r));
        let v = run(&["verify", s(&o), "--no-progress", "--map", s(&map)]);
        assert_eq!(code(&v), 0, "{fmt}: {}", summary(&v));
    }
    // a project vault: a second run on another tree keeps its JSON files
    let vault = d.join("vault");
    let p1 = d.join("p1");
    let r = run(&[
        "strip",
        s(&src),
        s(&p1),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    let src2 = d.join("src2");
    write(
        &src2.join("e.json"),
        b"{\"user\": {\"id\": 1}, \"login\": [2]}\n",
    );
    write(&src2.join("f.log"), b"obj { } list [ ] a | b token=[1]\n");
    let p2 = d.join("p2");
    let r = run(&[
        "strip",
        s(&src2),
        s(&p2),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert!(!err(&r).contains("damaged"), "{}", err(&r));
    assert!(p2.join("e.json").is_file());
    assert_eq!(
        fs::read_to_string(p2.join("f.log")).unwrap(),
        "obj { } list [ ] a | b token=[<SECRET_3>]\n"
    );
    let origs = originals(&vault.join("map.json"));
    assert!(
        origs.iter().all(|o| o.chars().any(|c| c.is_alphanumeric())),
        "{origs:?}"
    );
}

/// Ruling R32 as changed by R32c: a map saved by a build that minted `{`, `[` and `|`
/// as logins and credentials. Those entries are kept on load with no warning and
/// written back, but are never known values, so no brace, bracket or pipe of a later
/// file is replaced and every JSON file is kept; `reverse` still puts them back.
#[test]
fn a_map_entry_with_no_letter_or_digit_is_kept_on_load_and_never_known() {
    let d = scratch("r32-poisoned-map");
    let src = d.join("src");
    write(
        &src.join("a.json"),
        b"{\"user\": {\"id\": 5}, \"token\": [7]}\n",
    );
    write(
        &src.join("c.log"),
        b"user=carol88 obj { } list [ ] a | b at 10.9.8.7\n",
    );
    let vault = d.join("vault");
    let map = r#"{
  "_schema": "piiscrub-vault/1",
  "entries": {
    "<LOGIN_1>": {"original": "{", "category": "login", "count": 1, "files": []},
    "<SECRET_1>": {"original": "[", "category": "credential", "count": 1, "files": []},
    "<LOGIN_2>": {"original": "|", "category": "login", "count": 1, "files": []},
    "<IP_1>": {"original": "10.9.8.7", "category": "ipv4", "count": 1, "files": []}
  },
  "key_index": {"C\u0000login\u0000{": "<LOGIN_1>", "C\u0000credential\u0000[": "<SECRET_1>",
                "C\u0000login\u0000|": "<LOGIN_2>", "C\u0000ipv4\u000010.9.8.7": "<IP_1>"},
  "counters": {"LOGIN": 2, "SECRET": 1, "IP": 1}
}
"#;
    write(&vault.join("map.json"), map.as_bytes());
    let old = d.join("old.json");
    write(&old, map.as_bytes());
    // scan reads the vault and saves nothing
    let sc = run(&["scan", s(&src), "--no-progress", "--project", s(&vault)]);
    assert_eq!(code(&sc), 0, "{}", err(&sc));
    assert!(!err(&sc).contains("damaged"), "{}", err(&sc));
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert!(!err(&r).contains("damaged"), "{}", err(&r));
    assert!(summary(&r).contains("\"left_out\": 0"), "{}", summary(&r));
    assert_eq!(count(&sc, "would_replace"), count(&r, "replacements"));
    assert_eq!(
        fs::read_to_string(out.join("c.log")).unwrap(),
        "user=<LOGIN_3> obj { } list [ ] a | b at <IP_1>\n"
    );
    assert_eq!(
        fs::read_to_string(out.join("a.json")).unwrap(),
        "{\n  \"user\": {\n    \"id\": 5\n  },\n  \"token\": [\n    7\n  ]\n}\n"
    );
    // the old entries are written back with their tokens, next to the new one
    let saved = fs::read_to_string(vault.join("map.json")).unwrap();
    for t in [
        "<LOGIN_1>",
        "<SECRET_1>",
        "<LOGIN_2>",
        "<LOGIN_3>",
        "<IP_1>",
    ] {
        assert!(saved.contains(t), "{t} not in {saved}");
    }
    // a second run gives the same copy, with no warning
    let out2 = d.join("out2");
    let r = run(&[
        "strip",
        s(&src),
        s(&out2),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert!(!err(&r).contains("damaged"), "{}", err(&r));
    assert_eq!(tree(&out), tree(&out2));
    // verify and reconcile read the old map the same way, with no warning
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&old)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    assert!(!err(&v).contains("damaged"), "{}", err(&v));
    let rec = d.join("rec");
    let rc = run(&["reconcile", s(&out), s(&rec), "--map", s(&old)]);
    assert_eq!(code(&rc), 0, "{}", err(&rc));
    assert!(!err(&rc).contains("damaged"), "{}", err(&rc));
    assert_eq!(
        fs::read_to_string(rec.join("c.log")).unwrap(),
        "user=<LOGIN_3> obj { } list [ ] a | b at <IP_1>\n"
    );
    // reverse puts back what the earlier build wrote, with the old map and the vault
    let inp = d.join("in");
    write(&inp.join("old.log"), b"x <LOGIN_1>\"id\": 5} <IP_1>\n");
    for m in [&old, &vault.join("map.json")] {
        let back = d.join("back");
        let _ = fs::remove_dir_all(&back);
        let rv = run(&["reverse", s(&inp), s(&back), "--map", s(m)]);
        assert_eq!(code(&rv), 0, "{}", err(&rv));
        assert!(!err(&rv).contains("damaged"), "{}", err(&rv));
        assert_eq!(
            fs::read_to_string(back.join("old.log")).unwrap(),
            "x {\"id\": 5} 10.9.8.7\n"
        );
    }
    let one = d.join("one.log");
    let rv = run(&[
        "reverse",
        s(&inp.join("old.log")),
        s(&one),
        "--map",
        s(&old),
    ]);
    assert_eq!(code(&rv), 0, "{}", err(&rv));
    assert_eq!(
        fs::read_to_string(&one).unwrap(),
        "x {\"id\": 5} 10.9.8.7\n"
    );
}

/// Ruling R32c: a quoted login
/// with no letter or digit (a quoted dash for "no user") keeps one token over three
/// project runs, in a log and in JSONL, with no warning, and the copy of every run is
/// put back exactly with the vault.
#[test]
fn a_quoted_punctuation_login_keeps_its_token_in_a_project_vault() {
    let d = scratch("r32c-quoted-dash");
    let src = d.join("src");
    let log =
        "GET /a user=\"-\" from=10.3.2.1 agent=\"x\"\nGET /b user=\"carol88\" from=10.3.2.2\n";
    write(&src.join("a.log"), log.as_bytes());
    let jsonl = "{\"user\": \"-\", \"ip\": \"10.3.2.1\"}\n{\"user\": \"carol88\"}\n";
    write(&src.join("b.jsonl"), jsonl.as_bytes());
    let vault = d.join("vault");
    let mut copies = Vec::new();
    for n in ["p1", "p2", "p3"] {
        let o = d.join(n);
        let r = run(&[
            "strip",
            s(&src),
            s(&o),
            "--no-progress",
            "--project",
            s(&vault),
        ]);
        assert_eq!(code(&r), 0, "{n}: {}{}", summary(&r), err(&r));
        assert!(!err(&r).contains("damaged"), "{n}: {}", err(&r));
        assert!(
            summary(&r).contains("\"verify\": \"PASS\""),
            "{n}: {}",
            summary(&r)
        );
        let a = fs::read_to_string(o.join("a.log")).unwrap();
        assert!(
            a.starts_with("GET /a user=\"<LOGIN_1>\" from=<IP_1>"),
            "{n}: {a}"
        );
        let b = fs::read_to_string(o.join("b.jsonl")).unwrap();
        assert!(b.starts_with("{\"user\": \"<LOGIN_1>\""), "{n}: {b}");
        copies.push(o);
    }
    assert_eq!(tree(&copies[0]), tree(&copies[1]));
    assert_eq!(tree(&copies[0]), tree(&copies[2]));
    let origs = originals(&vault.join("map.json"));
    assert_eq!(origs.iter().filter(|o| *o == "-").count(), 1, "{origs:?}");
    for (k, o) in copies.iter().enumerate() {
        let back = d.join(format!("back{k}"));
        let rv = run(&[
            "reverse",
            s(o),
            s(&back),
            "--map",
            s(&vault.join("map.json")),
        ]);
        assert_eq!(code(&rv), 0, "{}", err(&rv));
        assert_eq!(fs::read_to_string(back.join("a.log")).unwrap(), log);
        assert_eq!(fs::read_to_string(back.join("b.jsonl")).unwrap(), jsonl);
    }
    // verify of a copy with the vault's map: no damaged-map warning
    let v = run(&[
        "verify",
        s(&copies[0]),
        "--no-progress",
        "--map",
        s(&vault.join("map.json")),
    ]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    assert!(!err(&v).contains("damaged"), "{}", err(&v));
}

#[test]
fn a_known_value_in_the_header_reconcile_writes_does_not_fail_a_later_verify() {
    // review of the plain-English audit: reconcile wrote the header of a notice it
    // starts as it is, so a password that is a word of it (here `valid`) made verify
    // of the reconciled copy fail on the notice's own text. It is now written as
    // strip writes it: the line that reads as a value becomes a bare `#`
    let d = scratch("rec-header-word");
    let src = d.join("src");
    let kw = format!("pass{}", "word");
    write(
        &src.join("a.log"),
        format!("Enter {kw}: valid is required\n").as_bytes(),
    );
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &[]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert!(!out.join("_WITHHELD.txt").exists());
    // a file reconcile cannot read, added to the copy: reconcile starts a notice
    write(&out.join("x.bin"), b"\x00\x01binary\x00");
    let rec = d.join("rec");
    let r = run(&["reconcile", s(&out), s(&rec), "--map", s(&map)]);
    assert_eq!(code(&r), 12, "{}", err(&r));
    let notice = fs::read_to_string(rec.join("_WITHHELD.txt")).unwrap();
    let lines: Vec<&str> = notice.lines().collect();
    assert_eq!(lines[4], "#", "{notice}");
    assert!(!notice.contains("valid"), "{notice}");
    assert!(
        lines[3].contains("no-extractor") && lines[5].contains("oversize"),
        "{notice}"
    );
    assert!(notice.contains("x.bin\tno-extractor"), "{notice}");
    let v = run(&["verify", s(&rec), "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
}

#[test]
fn a_known_value_in_the_notice_header_never_drops_the_notice() {
    // C2-final audit follow-up 2 (C1 code, ruling R17): a password that is a word of the
    // notice's fixed header (here `valid`) made the notice fail its own check, so a run that left a
    // file out ended with no notice and exit 10. This run's fixed lines hold no value;
    // one that reads as a known value is written as a bare `#`
    let d = scratch("notice-header-word");
    let src = d.join("src");
    let kw = format!("pass{}", "word");
    write(
        &src.join("a.log"),
        format!("Enter {kw}: valid is required\n").as_bytes(),
    );
    write(&src.join("b.bin"), b"\x00\x01\x02binary\x00");
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &[]);
    assert_eq!(code(&r), 12, "{}{}", summary(&r), err(&r));
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    let lines: Vec<&str> = notice.lines().collect();
    // the header line that says `not valid text`
    assert_eq!(lines[4], "#", "{notice}");
    assert!(!notice.contains("valid"), "{notice}");
    assert!(
        lines[3].contains("no-extractor") && lines[5].contains("oversize"),
        "{notice}"
    );
    assert!(lines.iter().any(|l| l.starts_with("# run ")), "{notice}");
    assert!(notice.contains("b.bin\tno-extractor"), "{notice}");
    let v = run(&["verify", s(&out), "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
}

#[test]
fn strip_leaves_out_a_name_with_no_free_place_under_255_bytes() {
    // routed from the C2 build (SOL-RESPONSE-C2.md, "Outside this chunk"): strip gets
    // the rule reconcile and folder reverse have. Two names of 255 bytes that differ
    // only by case: the second has no free name within 255 bytes (`.dup1` would make
    // it 260), so it is left out as `name` and the run exits 12; a 255 byte name, also
    // inside a folder whose name is 255 bytes, is written
    let d = scratch("strip-name-clash");
    let src = d.join("src");
    let upper = format!("{}.txt", "A".repeat(251));
    let lower = format!("{}.txt", "a".repeat(251));
    let folder = "f".repeat(255);
    assert_eq!((upper.len(), folder.len()), (255, 255));
    write(&src.join(&upper), b"first\n");
    write(&src.join(&lower), b"second\n");
    write(&src.join(&folder).join(&upper), b"deep\n");
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &[]);
    assert_eq!(code(&r), 12, "{}{}", summary(&r), err(&r));
    assert!(!err(&r).contains("cannot publish"), "{}", err(&r));
    let published = [&upper, &lower]
        .iter()
        .filter(|n| out.join(n.as_str()).is_file())
        .count();
    assert_eq!(published, 1);
    assert_eq!(
        fs::read_to_string(out.join(&folder).join(&upper)).unwrap(),
        "deep\n"
    );
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    let entries: Vec<&str> = notice.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(entries, vec!["(item 1)\tname"], "{notice}");
    let v = run(&["verify", s(&out), "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
}

/// Every file under `root`, read as bytes.
fn files_under(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    paths_under(root)
        .into_iter()
        .map(|p| root.join(p))
        .filter(|p| p.is_file())
        .map(|p| {
            let b = fs::read(&p).unwrap();
            (p, b)
        })
        .collect()
}

#[test]
fn no_file_written_into_a_delivered_copy_holds_an_absolute_path() {
    // the C2 audits' ruling, checked across the merged build: what strip (text and
    // records, standalone and project) and reconcile (with a map and in project mode)
    // write into a delivered copy holds tokens, names and hashes only
    let d = scratch("no-absolute-paths");
    let src = d.join("src");
    write(&src.join("a.log"), b"host 10.9.8.7 user=alice77 ok\n");
    write(&src.join("sub/b.csv"), b"id,who\n1,10.9.8.7\n");
    write(
        &src.join("c.jsonl"),
        b"{\"user\": \"alice77\", \"ip\": \"10.9.8.6\"}\n",
    );
    write(&src.join("d.bin"), b"\x00\x01bin");
    let vault = d.join("vault");
    let mut copies = Vec::new();
    for (name, more) in [
        ("text", vec![]),
        ("records", vec!["--out-format", "jsonl"]),
        ("csv-records", vec!["--out-format", "csv"]),
    ] {
        let out = d.join(format!("out-{name}"));
        let (r, _) = strip_to(&src, &out, &d.join(format!("pii-{name}")), &more);
        assert_eq!(code(&r), 12, "{name}: {}", err(&r));
        copies.push(out);
    }
    let outp = d.join("out-project");
    let r = run(&[
        "strip",
        s(&src),
        s(&outp),
        "--no-progress",
        "--project",
        s(&vault),
    ]);
    assert_eq!(code(&r), 12, "{}", err(&r));
    let rec_map = d.join("rec-map");
    let r = run(&[
        "reconcile",
        s(&copies[0]),
        s(&rec_map),
        "--map",
        s(&d.join("pii-text/decode.json")),
    ]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    let rec_proj = d.join("rec-project");
    let r = run(&["reconcile", s(&outp), s(&rec_proj), "--project", s(&vault)]);
    assert_eq!(code(&r), 0, "{}", err(&r));
    assert!(rec_proj.join("_pii/reconcile_report.json").is_file());
    copies.extend([outp, rec_map, rec_proj]);
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home".into());
    let needles = [
        d.to_string_lossy().into_owned(),
        home,
        "10.9.8.7".into(),
        "10.9.8.6".into(),
        "alice77".into(),
    ];
    for copy in &copies {
        for (p, b) in files_under(copy) {
            let t = String::from_utf8_lossy(&b);
            for n in &needles {
                assert!(!t.contains(n.as_str()), "{} holds {n}", p.display());
            }
        }
    }
}

/// Ruling R32b, plain text and field-aware files alike: a value left empty by one `{`,
/// `[` or `|` is read from after it; a quoted value is a value whatever it holds; an
/// unquoted login or credential with no letter or digit is not one; every string
/// directly in an array under a login or credential key in JSON or JSONL is one; and
/// an all-punctuation custom-rule match or denylist word is still replaced. Strip, scan
/// and verify agree, and folder reverse puts every file back.
#[test]
fn r32b_openers_quoted_values_arrays_and_rules_scrub_cleanly() {
    let d = scratch("r32b-shapes");
    let src = d.join("src");
    // keywords built at run time so no file holds a credential-shaped literal
    let pw = format!("pass{}", "word");
    let tk = format!("tok{}", "en");
    let log = format!(
        "{pw}=[hunter2] {tk}=|abc9|0 ok\n{{\"user\": {{\"id\": 5}}}}\n{pw}=\"!@#$\" next\n{tk}=!@#$ stays\nAuthorization: Basic ++++\nmark ~~~ and %%% end\n"
    );
    write(&src.join("p.log"), log.as_bytes());
    let jsonl = format!(
        "{{\"msg\": \"{pw}=[hunter3] {tk}=|abc8|0\", \"user\": {{\"id\": 5}}, \"{tk}\": [\"zz88r\", 5], \"{pw}\": \"!@#%\"}}\n"
    );
    write(&src.join("f.jsonl"), jsonl.as_bytes());
    let json = format!("{{\"{tk}\": [\"zz88s\", 6], \"login\": {{\"user\": \"kk41\", \"n\": 7}}}}");
    write(&src.join("g.json"), json.as_bytes());
    let cfg = d.join("rules.toml");
    write(
        &cfg,
        b"denylist = [\"%%%\"]\n[[custom]]\nname = \"tilde\"\ntype = \"literal\"\nvalue = \"~~~\"\n",
    );
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &["--config", s(&cfg)]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert!(
        summary(&r).contains("\"verify\": \"PASS\""),
        "{}",
        summary(&r)
    );
    assert!(summary(&r).contains("\"left_out\": 0"), "{}", summary(&r));
    let p = fs::read_to_string(out.join("p.log")).unwrap();
    let lines: Vec<&str> = p.lines().collect();
    // the value after one opener is replaced, the opener and closer stay
    assert!(
        lines[0].starts_with(&format!("{pw}=[<SECRET_"))
            && lines[0].contains(&format!("] {tk}=|<SECRET_"))
            && lines[0].ends_with("|0 ok"),
        "{p}"
    );
    // a quote after the brace: nothing is claimed
    assert_eq!(lines[1], "{\"user\": {\"id\": 5}}");
    // a quoted all-punctuation value is replaced; the same text unquoted is not a
    // value, and the quoted one is not a known value
    assert!(lines[2].starts_with(&format!("{pw}=\"<SECRET_")), "{p}");
    assert_eq!(lines[3], format!("{tk}=!@#$ stays"));
    assert_eq!(lines[4], "Authorization: Basic ++++");
    // the custom rule and the denylist are untouched by the letter-or-digit rule
    assert!(
        !lines[5].contains("~~~") && !lines[5].contains("%%%"),
        "{p}"
    );
    assert!(
        lines[5].starts_with("mark <") && lines[5].ends_with("> end"),
        "{p}"
    );
    let f = fs::read_to_string(out.join("f.jsonl")).unwrap();
    for v in ["hunter3", "abc8", "zz88r", "!@#%"] {
        assert!(!f.contains(v), "{v} in {f}");
    }
    assert!(
        f.contains("\"user\": {\"id\": 5}") && f.contains(", 5]"),
        "{f}"
    );
    let g = fs::read_to_string(out.join("g.json")).unwrap();
    for v in ["zz88s", "kk41"] {
        assert!(!g.contains(v), "{v} in {g}");
    }
    assert!(g.contains("    6\n") && g.contains("\"n\": 7"), "{g}");
    // scan counts what strip replaces; verify passes with and without the map
    let sc = run(&[
        "scan",
        s(&src),
        "--no-progress",
        "--pii-dir",
        s(&d.join("pii-scan")),
        "--config",
        s(&cfg),
    ]);
    assert_eq!(code(&sc), 0, "{}", err(&sc));
    assert_eq!(count(&sc, "would_replace"), count(&r, "replacements"));
    let v = run(&[
        "verify",
        s(&out),
        "--no-progress",
        "--map",
        s(&map),
        "--config",
        s(&cfg),
    ]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    let v = run(&["verify", s(&out), "--no-progress"]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    // folder reverse puts every file back as it was (JSON in its re-written layout)
    let back = d.join("back");
    let rv = run(&["reverse", s(&out), s(&back), "--map", s(&map)]);
    assert_eq!(code(&rv), 0, "{}", err(&rv));
    assert_eq!(fs::read_to_string(back.join("p.log")).unwrap(), log);
    assert_eq!(fs::read_to_string(back.join("f.jsonl")).unwrap(), jsonl);
    // the map holds the quoted all-punctuation values and the rule matches
    let origs = originals(&map);
    for v in ["!@#$", "!@#%", "~~~", "%%%", "zz88r", "zz88s", "kk41"] {
        assert!(origs.iter().any(|o| o == v), "{v} not in {origs:?}");
    }
}

/// Ruling R32c: a string in an array under a token key is read in a plain log by
/// itself, and the same value in a field-aware file of the same run gets the same
/// token. A project vault keeps custom-rule and denylist entries that hold no letter or
/// digit, with their tokens.
#[test]
fn r32b_an_array_string_learned_in_json_is_replaced_in_a_plain_log() {
    let d = scratch("r32b-known");
    let tk = format!("tok{}", "en");
    let line = format!("\"{tk}\": [\"zz88q\", 5]\n");
    let alone = d.join("alone");
    write(&alone.join("q.log"), line.as_bytes());
    let out = d.join("out-alone");
    let (r, _) = strip_to(&alone, &out, &d.join("pii-alone"), &[]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert_eq!(
        fs::read_to_string(out.join("q.log")).unwrap(),
        line.replace("zz88q", "<SECRET_1>")
    );
    let src = d.join("src");
    write(&src.join("q.log"), line.as_bytes());
    write(
        &src.join("j.jsonl"),
        format!("{{\"{tk}\": [\"zz88q\"]}}\n").as_bytes(),
    );
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &[]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    let q = fs::read_to_string(out.join("q.log")).unwrap();
    assert_eq!(q, line.replace("zz88q", "<SECRET_1>"));
    assert_eq!(
        fs::read_to_string(out.join("j.jsonl")).unwrap(),
        format!("{{\"{tk}\": [\"<SECRET_1>\"]}}\n")
    );
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    // a project vault: all-punctuation custom-rule and denylist entries are kept on
    // load, with no damaged-map warning, and keep their tokens
    let cfg = d.join("rules.toml");
    write(
        &cfg,
        b"denylist = [\"%%%\"]\n[[custom]]\nname = \"tilde\"\ntype = \"literal\"\nvalue = \"~~~\"\n",
    );
    let psrc = d.join("psrc");
    write(&psrc.join("a.log"), b"mark ~~~ and %%% end\n");
    let vault = d.join("vault");
    let mut outs = Vec::new();
    for n in ["p1", "p2"] {
        let o = d.join(n);
        let r = run(&[
            "strip",
            s(&psrc),
            s(&o),
            "--no-progress",
            "--project",
            s(&vault),
            "--config",
            s(&cfg),
        ]);
        assert_eq!(code(&r), 0, "{n}: {}{}", summary(&r), err(&r));
        assert!(!err(&r).contains("damaged"), "{n}: {}", err(&r));
        outs.push(fs::read_to_string(o.join("a.log")).unwrap());
    }
    assert!(
        !outs[0].contains("~~~") && !outs[0].contains("%%%"),
        "{}",
        outs[0]
    );
    assert_eq!(outs[0], outs[1]);
}

/// Ruling R32c: verify reads a
/// string in an array under a login or credential key as strip and scan do, so a raw
/// file fails the check in any layout; and a file named `.json` that is read as plain
/// text (one object per line, a trailing comma) has the value replaced, with a clean
/// check.
#[test]
fn verify_reads_a_string_in_an_array_under_a_login_or_credential_key() {
    let d = scratch("r32c-arrays");
    let tk = format!("tok{}", "en");
    let raw: [(&str, String); 5] = [
        ("x.jsonl", "{\"user\": [\"arrkid81\", 5]}\n".to_string()),
        ("x.json", format!("{{\"{tk}\": [\"arrkid81\"]}}\n")),
        (
            "x.json",
            "{\n  \"user\": [\n    \"arrkid81\"\n  ]\n}\n".to_string(),
        ),
        ("x.log", "\"user\": [\"arrkid81\", 5]\n".to_string()),
        ("x.json", format!("{{\"{tk}\": [\"arrkid81\", 5],}}\n")),
    ];
    for (k, (name, body)) in raw.iter().enumerate() {
        let dir = d.join(format!("v{k}"));
        write(&dir.join(name), body.as_bytes());
        let v = run(&["verify", s(&dir), "--no-progress"]);
        assert_eq!(code(&v), 10, "{name} {body:?}: {}", summary(&v));
        assert!(
            summary(&v).contains("\"leak_count\": 1"),
            "{name} {body:?}: {}",
            summary(&v)
        );
        let sc = run(&[
            "scan",
            s(&dir),
            "--no-progress",
            "--pii-dir",
            s(&d.join(format!("z{k}"))),
        ]);
        assert_eq!(code(&sc), 0, "{}", err(&sc));
        assert_eq!(count(&sc, "would_replace"), "1", "{name} {body:?}");
    }
    // files named .json that are read as plain text: the value is replaced
    let src = d.join("src");
    write(
        &src.join("lines.json"),
        format!("{{\"{tk}\": [\"ndarr94\", 5], \"user\": \"ndkid95\"}}\n{{\"n\": 2}}\n").as_bytes(),
    );
    write(
        &src.join("trailing.json"),
        format!("{{\"{tk}\": [\"trail96\", 5],}}\n").as_bytes(),
    );
    write(
        &src.join("valid.json"),
        format!("{{\"{tk}\": [\"goodarr97\", 5]}}").as_bytes(),
    );
    let out = d.join("out");
    let (r, map) = strip_to(&src, &out, &d.join("pii"), &[]);
    assert_eq!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert!(
        summary(&r).contains("\"verify\": \"PASS\""),
        "{}",
        summary(&r)
    );
    assert!(summary(&r).contains("\"left_out\": 0"), "{}", summary(&r));
    for (f, v) in [
        ("lines.json", "ndarr94"),
        ("trailing.json", "trail96"),
        ("valid.json", "goodarr97"),
    ] {
        let t = fs::read_to_string(out.join(f)).unwrap();
        assert!(!t.contains(v) && t.contains("<SECRET_"), "{f}: {t}");
    }
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
    assert_eq!(code(&v), 0, "{}", summary(&v));
    let back = d.join("back");
    let rv = run(&["reverse", s(&out), s(&back), "--map", s(&map)]);
    assert_eq!(code(&rv), 0, "{}", err(&rv));
    assert_eq!(
        fs::read(back.join("lines.json")).unwrap(),
        fs::read(src.join("lines.json")).unwrap()
    );
    assert_eq!(
        fs::read(back.join("trailing.json")).unwrap(),
        fs::read(src.join("trailing.json")).unwrap()
    );
    // an indented array in a file read as plain text cannot be read there: the
    // check sees the value, so the file is withheld with a warning, never published
    let bad = d.join("bad");
    write(
        &bad.join("indented.json"),
        format!("{{\n  \"{tk}\": [\n    \"multi98\",\n  ],\n}}\n").as_bytes(),
    );
    write(&bad.join("ok.log"), b"plain line\n");
    let bout = d.join("bout");
    let (r, _) = strip_to(&bad, &bout, &d.join("pii-bad"), &[]);
    assert_ne!(code(&r), 0, "{}{}", summary(&r), err(&r));
    assert!(!bout.join("indented.json").exists());
    assert!(bout.join("ok.log").is_file());
    for (_, b) in tree(&bout) {
        assert!(!String::from_utf8_lossy(&b).contains("multi98"));
    }
}

/// Ruling R32c: with the test-faults hook staging a JSONL file raw whose value sits
/// only in an array under a login key, the publish gate sees the value: the file is
/// withheld and the run fails, as it does for a plain string value.
#[cfg(feature = "test-faults")]
#[test]
fn a_raw_staged_array_value_is_withheld_by_the_publish_gate() {
    let d = scratch("r32c-raw-stage");
    for (k, body) in [
        "{\"user\": [\"arrkid81\", 5]}\n",
        "{\"user\": \"arrkid81\"}\n",
    ]
    .iter()
    .enumerate()
    {
        let src = d.join(format!("src{k}"));
        write(&src.join("good.jsonl"), body.as_bytes());
        let out = d.join(format!("out{k}"));
        let r = Command::new(bin())
            .args([
                "strip",
                s(&src),
                s(&out),
                "--no-progress",
                "--pii-dir",
                s(&d.join(format!("pii{k}"))),
            ])
            .env("PIISCRUB_TEST_FAULT", "raw-stage:good.jsonl")
            .output()
            .unwrap();
        assert_eq!(code(&r), 10, "{body}: {}{}", summary(&r), err(&r));
        assert!(!out.join("good.jsonl").exists(), "{body}");
        if out.exists() {
            for (_, b) in tree(&out) {
                assert!(!String::from_utf8_lossy(&b).contains("arrkid81"), "{body}");
            }
        }
    }
}
