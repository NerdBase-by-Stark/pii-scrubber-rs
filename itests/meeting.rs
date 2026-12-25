//! Where chunks C7 (Windows file names) and C8 (the window) meet the archive, record,
//! reconcile and folder reverse code: names that meet as a file and a folder, paths in
//! error lines, and the quarantine of archive members. Synthetic data only.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use piiscrub_rs::archive::Format;
use piiscrub_rs::archive::read::Times;
use piiscrub_rs::archive::write::Writer;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_piiscrub-rs")
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("meet-{name}"));
    if d.exists() {
        // a run that stopped part way may have left a folder without its permissions
        let _ = Command::new("chmod").args(["-R", "u+rwX", s(&d)]).status();
        fs::remove_dir_all(&d).unwrap();
    }
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn code(r: &Output) -> Option<i32> {
    r.status.code()
}

fn err(r: &Output) -> String {
    String::from_utf8_lossy(&r.stderr).into_owned()
}

fn write(p: &Path, data: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn text(p: &Path) -> String {
    fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Every file below `root`, by its path there.
fn files(root: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                out.push(s(p.strip_prefix(root).unwrap()).to_string());
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

fn times() -> Times {
    Times {
        mtime: 1_767_225_600,
        mode: 0o644,
        zip: None,
    }
}

/// An archive holding `members`; a name ending in `/` is a folder entry.
fn archive(p: &Path, fmt: Format, members: &[(&str, &[u8])]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut w = Writer::create(p, fmt).unwrap();
    for (name, data) in members {
        match name.strip_suffix('/') {
            Some(dir) => w.dir(dir.as_bytes(), &times()).unwrap(),
            None => w
                .file(name.as_bytes(), &times(), data.len() as u64, &mut &data[..])
                .unwrap(),
        }
    }
    w.finish().unwrap();
}

fn zip_names(p: &Path) -> Vec<String> {
    let mut z = zip::ZipArchive::new(fs::File::open(p).unwrap()).unwrap();
    (0..z.len())
        .map(|i| {
            let mut f = z.by_index(i).unwrap();
            f.read_to_end(&mut Vec::new()).unwrap();
            f.name().unwrap().into_owned()
        })
        .collect()
}

/// A line that teaches the run the login `who`.
#[cfg(feature = "test-faults")]
fn login(who: &str) -> String {
    format!("login us{}={who} ok\n", "er")
}

#[test]
fn a_file_and_a_folder_that_come_to_one_name_are_both_written() {
    // routed item 2 (a): the run used to stop with exit 1 while publishing, before the
    // map was saved
    let d = scratch("file-folder");
    let src = d.join("src");
    write(&src.join("192.0.2.1"), b"host 192.0.2.1 up\n");
    write(&src.join("{IP_1}/a.log"), b"one 192.0.2.1\n");
    write(&src.join("{IP_1}/b.log"), b"two 192.0.2.1\n");
    // and the other way round: the folder is met first
    write(&src.join("x/192.0.2.9"), b"in a folder\n");
    write(&src.join("x/192.0.2.9.d/c.log"), b"three\n");
    write(&src.join("x/{IP_2}.D"), b"four\n");
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    let e = err(&r);
    assert_eq!(code(&r), Some(0), "{e}");
    assert_eq!(
        files(&out),
        [
            "x/{IP_2}",
            "x/{IP_2}.D.dup1",
            "x/{IP_2}.d/c.log",
            "{IP_1}",
            "{IP_1}.dup1/a.log",
            "{IP_1}.dup1/b.log",
        ]
    );
    assert!(
        e.contains("warning: {IP_1}/a.log: written as {IP_1}.dup1/a.log because another output has the same name"),
        "{e}"
    );
    let map = src.join("_pii/decode.json");
    assert!(text(&map).contains("192.0.2.1"));
    let v = run(&["verify", s(&out), "--map", s(&map)]);
    assert_eq!(code(&v), Some(0), "{}", err(&v));
    // folder reverse of a tree with the same shape: restoring the name of the folder
    // `{IP_1}` gives the name the file `192.0.2.1` has
    let tree = d.join("tree");
    write(&tree.join("192.0.2.1"), b"file\n");
    write(&tree.join("{IP_1}/a.log"), b"<IP_1>\n");
    let back = d.join("back");
    let r = run(&["reverse", s(&tree), s(&back), "--map", s(&map)]);
    let e = err(&r);
    assert_eq!(code(&r), Some(0), "{e}");
    assert_eq!(files(&back), ["192.0.2.1", "192.0.2.1.dup1/a.log"]);
    assert_eq!(text(&back.join("192.0.2.1.dup1/a.log")), "192.0.2.1\n");
    assert!(!e.contains("192.0.2.1"), "{e}");
}

#[test]
fn a_file_and_a_folder_that_come_to_one_name_inside_an_archive_are_both_kept() {
    let d = scratch("file-folder-zip");
    let src = d.join("src");
    archive(
        &src.join("p.zip"),
        Format::Zip,
        &[
            ("192.0.2.1", b"host 192.0.2.1 up\n"),
            ("{IP_1}/", b""),
            ("{IP_1}/a.log", b"one\n"),
            ("\u{17f}.log", b"long s\n"),
            ("S.log", b"s\n"),
        ],
    );
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    // the last pair is one file on Windows, so it is kept apart on every platform
    assert_eq!(
        zip_names(&out.join("p.zip")),
        [
            "{IP_1}",
            "{IP_1}.dup1/",
            "{IP_1}.dup1/a.log",
            "\u{17f}.log",
            "S.log.dup1"
        ]
    );
}

#[test]
fn members_that_come_to_one_name_in_a_reverse_or_reconcile_are_both_kept() {
    // the zip used to stop the run (exit 1, a duplicate name) and the tar to hold two
    // members of one name, one of which is lost when it is unpacked
    let d = scratch("rewrite-clash");
    let m = map(&d);
    let old = d.join("superseded.json");
    let entry = |sup: &str| {
        format!(
            "{{\"original\": \"a\", \"category\": \"host\", \"count\": 1, \"files\": [], \"entity\": null{sup}}}"
        )
    };
    write(
        &old,
        format!(
            "{{\"<HOST_1>\": {}, \"<HOST_2>\": {}}}\n",
            entry(", \"superseded_by\": \"<HOST_2>\""),
            entry("")
        )
        .as_bytes(),
    );
    let members: [(&str, &[u8]); 6] = [
        ("192.0.2.9.log", b"raw\n"),
        ("{IP_1}.log", b"<IP_1>\n"),
        ("{HOST_1}/", b""),
        ("{HOST_1}/x.log", b"<HOST_1>\n"),
        ("{HOST_2}/", b""),
        ("{HOST_2}/x.log", b"<HOST_2>\n"),
    ];
    let tree = d.join("in");
    archive(&tree.join("p.zip"), Format::Zip, &members);
    archive(
        &tree.join("q.tar"),
        Format::Tar(piiscrub_rs::archive::Comp::None),
        &members,
    );
    let tar_names = |p: &Path| -> Vec<String> {
        let mut t = tar::Archive::new(fs::File::open(p).unwrap());
        t.entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect()
    };
    let back = d.join("back");
    let r = run(&["reverse", s(&tree), s(&back), "--map", s(&m)]);
    let e = err(&r);
    assert_eq!(code(&r), Some(0), "{e}");
    let want = [
        "192.0.2.9.log",
        "192.0.2.9.log.dup1",
        "{HOST_1}/",
        "{HOST_1}/x.log",
        "{HOST_2}/",
        "{HOST_2}/x.log",
    ];
    assert_eq!(zip_names(&back.join("p.zip")), want);
    assert_eq!(tar_names(&back.join("q.tar")), want);
    assert!(
        e.contains("warning: p.zip!{IP_1}.log was written with a .dup suffix"),
        "{e}"
    );
    assert!(!e.contains("192.0.2.9"), "{e}");
    let out = d.join("rec");
    let r = run(&["reconcile", s(&tree), s(&out), "--map", s(&old)]);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    let want = [
        "192.0.2.9.log",
        "{IP_1}.log",
        "{HOST_2}/",
        "{HOST_2}/x.log",
        "{HOST_2}.dup1/",
        "{HOST_2}.dup1/x.log",
    ];
    assert_eq!(zip_names(&out.join("p.zip")), want);
    assert_eq!(tar_names(&out.join("q.tar")), want);
    let report = text(&out.join("_pii/reconcile_report.json"));
    assert!(report.contains("because another member has the same name"));
    assert!(!report.contains("192.0.2.9"), "{report}");
}

#[test]
fn members_and_links_with_a_part_of_dots_and_spaces_are_left_out() {
    // routed finding 16
    let d = scratch("dots");
    let src = d.join("src");
    archive(
        &src.join("p.tar"),
        Format::Tar(piiscrub_rs::archive::Comp::None),
        &[
            (".../a.log", b"a\n"),
            ("d/. ./b.log", b"b\n"),
            ("d/ /c.log", b"c\n"),
            ("./d/.hidden. x", b"kept\n"),
        ],
    );
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    let notice = text(&out.join("_WITHHELD.txt"));
    for name in ["...", "d/. .", "d/ "] {
        assert!(notice.contains(&format!("p.tar!{name}/")), "{notice}");
    }
    assert_eq!(notice.matches("\tunsafe-member").count(), 3, "{notice}");
    let mut t = tar::Archive::new(fs::File::open(out.join("p.tar")).unwrap());
    let names: Vec<String> = t
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].ends_with("d/.hidden. x"), "{names:?}");
}

/// Run the program in a shell that first sets a file size limit of `blocks` half-KiB.
#[cfg(unix)]
fn run_small_files(blocks: u32, args: &[&str]) -> Output {
    Command::new("sh")
        .arg("-c")
        .arg(format!(
            "ulimit -f {blocks} && trap '' XFSZ && exec \"$0\" \"$@\""
        ))
        .arg(bin())
        .args(args)
        .output()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn a_record_output_that_cannot_be_written_names_its_source_file_masked() {
    // routed item 2 (b): the line held the raw name
    let d = scratch("records");
    let src = d.join("src");
    let line = "a line of plain text\n".repeat(300);
    write(&src.join("192.0.2.77.log"), line.as_bytes());
    let r = run_small_files(
        24,
        &[
            "strip",
            s(&src),
            s(&d.join("out")),
            "--no-progress",
            "--out-format",
            "jsonl",
        ],
    );
    let e = err(&r);
    assert_eq!(code(&r), Some(1), "{e}");
    assert!(
        e.contains("error: cannot write the output of [ipv4].log: "),
        "{e}"
    );
    assert!(!e.contains("192.0.2.77"), "{e}");
}

/// A decode map with one entry, `<IP_1>` for 192.0.2.9, and one for a login.
fn map(d: &Path) -> PathBuf {
    let p = d.join("decode.json");
    let entry = |original: &str, category: &str| {
        format!(
            "{{\"original\": \"{original}\", \"category\": \"{category}\", \"count\": 1, \"files\": [], \"entity\": null}}"
        )
    };
    write(
        &p,
        format!(
            "{{\"<IP_1>\": {}, \"<LOGIN_1>\": {}}}\n",
            entry("192.0.2.9", "ipv4"),
            entry("qwertyuio77", "login")
        )
        .as_bytes(),
    );
    p
}

/// Take away every permission of `p`; false when the user can still read it (root).
#[cfg(unix)]
fn lock(p: &Path, mode: u32) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    fs::File::open(p).is_err()
}

#[cfg(unix)]
#[test]
fn reconcile_names_a_path_it_cannot_read_masked() {
    // routed items 2 (c) and 3: the error line held the full raw path
    let d = scratch("reconcile-read");
    let m = map(&d);
    for (k, name, shown) in [
        (0, "192.0.2.9.log", "[ipv4].log"),
        (1, "aaa_qwertyuio77.log", "aaa_[known-value].log"),
        // an archive goes through its own reader
        (2, "sub/192.0.2.9.zip", "sub/[ipv4].zip"),
    ] {
        let tree = d.join(format!("in{k}"));
        let p = tree.join(name);
        archive(&p, Format::Zip, &[("a.log", b"x\n")]);
        if !lock(&p, 0o000) {
            return;
        }
        let r = run(&[
            "reconcile",
            s(&tree),
            s(&d.join(format!("out{k}"))),
            "--map",
            s(&m),
        ]);
        let e = err(&r);
        assert_eq!(code(&r), Some(1), "{e}");
        let tree = fs::canonicalize(&tree).unwrap();
        assert!(e.starts_with("error: cannot read: "), "{e}");
        assert!(
            e.contains(&format!("({})", tree.join(shown).display())),
            "{e}"
        );
        assert!(
            !e.contains("192.0.2.9") && !e.contains("qwertyuio77"),
            "{e}"
        );
    }
}

#[cfg(unix)]
#[test]
fn reconcile_and_reverse_name_a_path_they_cannot_write_masked() {
    let d = scratch("write-fails");
    let m = map(&d);
    let tree = d.join("in");
    let line = "a line of plain text\n".repeat(2000);
    // a delivered name holds a token, so reverse writes under the restored name; the
    // raw name is one reconcile meets in a tree nobody stripped
    write(&tree.join("d/{IP_1}.log"), line.as_bytes());
    let raw = d.join("raw");
    write(&raw.join("d/192.0.2.9.log"), line.as_bytes());
    for (cmd, input, shown) in [
        ("reverse", &tree, "d/[ipv4].log"),
        ("reconcile", &raw, "d/[ipv4].log"),
    ] {
        let out = d.join(cmd);
        let r = run_small_files(16, &[cmd, s(input), s(&out), "--map", s(&m)]);
        let e = err(&r);
        assert_eq!(code(&r), Some(1), "{cmd}: {e}");
        assert!(e.contains("error: cannot write: "), "{cmd}: {e}");
        assert!(e.contains(shown), "{cmd}: {e}");
        assert!(!e.contains("192.0.2.9"), "{cmd}: {e}");
    }
}

#[test]
fn folder_reverse_lists_what_it_leaves_out_with_values_masked() {
    // the input should be a delivered copy, but nothing makes it one (spec 2.4)
    let d = scratch("reverse-left");
    let m = map(&d);
    let tree = d.join("in");
    write(&tree.join("qwertyuio77.png"), b"\x89PNG\r\n\x1a\n\x00\x00");
    archive(
        &tree.join("p.zip"),
        Format::Zip,
        &[
            ("d/192.0.2.9.bin", b"\x00\x01\x02"),
            ("ok.log", b"<IP_1>\n"),
        ],
    );
    let r = run(&["reverse", s(&tree), s(&d.join("back")), "--map", s(&m)]);
    let e = err(&r);
    assert_eq!(code(&r), Some(12), "{e}");
    assert!(
        e.contains("left out of the reversed copy: [known-value].png (no-extractor)"),
        "{e}"
    );
    assert!(
        e.contains("left out of the reversed copy: p.zip!d/[ipv4].bin ("),
        "{e}"
    );
    assert!(
        !e.contains("192.0.2.9") && !e.contains("qwertyuio77"),
        "{e}"
    );
}

/// A JSON text with a home folder, whose backslashes are doubled, so the plain-text pass
/// misses it and the member's own check does not; `n` tells two of them apart.
fn escaped(n: u8) -> Vec<u8> {
    format!("{{\"n\": {n}, \"at\": \"C:\\\\Users\\\\tessa9\"}}\n").into_bytes()
}

#[test]
fn members_left_out_never_replace_each_other_in_the_quarantine() {
    // audit follow-up 2: both came to `p.zip!x!y!a.json`
    let d = scratch("quarantine-names");
    let src = d.join("src");
    archive(
        &src.join("p.zip"),
        Format::Zip,
        &[
            ("x/y/a.json", &escaped(1)),
            ("x!y!a.json", &escaped(2)),
            ("X!Y/A.json", &escaped(3)),
        ],
    );
    let (out, pii) = (d.join("out"), d.join("pii"));
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--pii-dir",
        s(&pii),
        "--extract-disable",
        "structured",
    ]);
    assert_eq!(code(&r), Some(10), "{}", err(&r));
    let runs: Vec<PathBuf> = fs::read_dir(pii.join("quarantine"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(runs.len(), 1);
    assert_eq!(
        files(&runs[0]),
        [
            "p.zip!X!Y!A.json.dup2",
            "p.zip!x!y!a.json",
            "p.zip!x!y!a.json.dup1"
        ]
    );
    for (name, n) in [
        ("p.zip!x!y!a.json", 1),
        ("p.zip!x!y!a.json.dup1", 2),
        ("p.zip!X!Y!A.json.dup2", 3),
    ] {
        let p = runs[0].join(name);
        assert!(text(&p).contains(&format!("\"n\": {n},")), "{name}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name}");
        }
    }
}

#[test]
fn a_member_that_cannot_be_quarantined_is_said_on_stderr_too() {
    // audit follow-up 3: the warning was in report.json only
    let d = scratch("quarantine-long");
    let src = d.join("src");
    let long = format!("{}/{}.json", "a".repeat(150), "b".repeat(150));
    archive(&src.join("p.zip"), Format::Zip, &[(&long, &escaped(1))]);
    let pii = d.join("pii");
    let r = run(&[
        "strip",
        s(&src),
        s(&d.join("out")),
        "--no-progress",
        "--pii-dir",
        s(&pii),
        "--extract-disable",
        "structured",
    ]);
    let e = err(&r);
    assert_eq!(code(&r), Some(10), "{e}");
    let line = "could not quarantine an archive member that failed verify";
    assert_eq!(e.matches(&format!("warning: {line}")).count(), 1, "{e}");
    assert!(text(&pii.join("report.json")).contains(line));
}

/// Strip `src` with a planted fault.
#[cfg(feature = "test-faults")]
fn strip_with_fault(src: &Path, out: &Path, fault: &str) -> Output {
    Command::new(bin())
        .args(["strip", s(src), s(out), "--no-progress"])
        .env("PIISCRUB_TEST_FAULT", fault)
        .output()
        .unwrap()
}

#[cfg(feature = "test-faults")]
#[test]
fn a_defect_never_names_a_file_by_a_value_a_later_file_makes_known() {
    // routed item 3, reproduced in chunk C8: the line held the file's first-pass name
    let d = scratch("defect");
    let src = d.join("src");
    write(&src.join("aaa_qwertyuio77.csv"), b"a,b\nqwertyuio77,2\n");
    write(&src.join("zzz.log"), login("qwertyuio77").as_bytes());
    // while files are still being read no name is final, so the file is counted
    let r = strip_with_fault(&src, &d.join("o1"), "panic:aaa_qwertyuio77.csv");
    assert_eq!(code(&r), Some(101), "{}", err(&r));
    assert_eq!(
        err(&r),
        "error: internal error, please report it (file 1 of 2)\n"
    );
    // once every file is read it is named, with its values masked
    let r = strip_with_fault(&src, &d.join("o2"), "panic-final:aaa_qwertyuio77.csv");
    assert_eq!(code(&r), Some(101), "{}", err(&r));
    assert_eq!(
        err(&r),
        "error: internal error, please report it (aaa_[known-value].csv)\n"
    );
    assert!(!d.join("o2").exists() || files(&d.join("o2")).is_empty());
    // an archive member is counted as its archive
    let src = d.join("src2");
    archive(&src.join("p.zip"), Format::Zip, &[("m.log", b"text\n")]);
    let r = strip_with_fault(&src, &d.join("o3"), "panic:p.zip!m.log");
    assert_eq!(
        err(&r),
        "error: internal error, please report it (file 1 of 1)\n"
    );
}
