//! `strip --jobs N` (feature F12): whatever N is and whichever worker ends first, a run
//! leaves what a run with one worker leaves. The acceptance group `feature-F12` compares
//! more trees; here the order in which workers end is forced (the test-faults build), so
//! that a fault in the order shows every time and not once in many runs, and defects
//! are planted inside workers.
//!
//! `cargo test --release --features test-faults --test jobs` uses the large tree.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use piiscrub_rs::archive::Format;
use piiscrub_rs::archive::read::Times;
use piiscrub_rs::archive::write::Writer;

#[path = "kinds.rs"]
mod kinds;
#[path = "workers.rs"]
mod workers;

use kinds::{capture, database, js, plain as escaped, tar, workbook};
use workers::{Left, same};

/// Plain text files in the large tree: a debug build is an order of magnitude slower.
const FILES: usize = if cfg!(debug_assertions) { 160 } else { 2000 };

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("jobs-{name}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn write(p: &Path, data: impl AsRef<[u8]>) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

/// Numbers that look random and are the same on every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize % n
    }
}

/// `n` small files whose values recur in different orders. Early files hold bare names
/// that only the last ones show to be logins. Every 50th file holds an address that is
/// complete only once its neighbour is a token, so a round of correction adds to the map
/// and every output corrected before is built again from its source.
fn plain(src: &Path, n: usize) {
    let mut d = Dice(7);
    for i in 0..n {
        let mut t = String::new();
        for _ in 0..1 + d.roll(12) {
            let who = d.roll(40);
            match d.roll(6) {
                0 => writeln!(t, "peer 10.7.{}.{} up", d.roll(9), d.roll(250)),
                1 => writeln!(t, "from u{who}.x@example.com to queue {}", d.roll(9)),
                2 => writeln!(t, "seen acct{who}q here, idle"),
                3 => writeln!(t, "mac 02:aa:bb:cc:0{}:1{} joined", d.roll(9), d.roll(9)),
                4 => writeln!(t, "GET https://srv{}.example.net/a 200", d.roll(60)),
                _ => writeln!(t, "nothing to see on line {}", d.roll(99)),
            }
            .unwrap();
        }
        if i % 50 == 20 {
            writeln!(
                t,
                "word&2001:db8:e90c:{i:x}::740_u{i}.q57@mail{i}.example.org ok"
            )
            .unwrap();
            // the same, and the file ten places on holds it in a form only the map can
            // see; and one complete one round later, once the login beside it is a token
            writeln!(t, "x aa:02:aa:bb:cc:{:02}:10.9.9.9 ok", i / 50 % 90).unwrap();
            writeln!(t, "x ab-aa:02:aa:bb:dd:{:02} ok", i / 50 % 90).unwrap();
        }
        if i % 50 == 30 {
            writeln!(
                t,
                "seen aa02aabbcc{0:02} aa02aabbdd{0:02} here",
                i / 50 % 90
            )
            .unwrap();
        }
        if i + 8 >= n {
            writeln!(t, "open /home/ab/x").unwrap();
            for who in (0..40).filter(|w| w % 8 == n - 1 - i) {
                writeln!(t, "open /home/acct{who}q/x").unwrap();
            }
        }
        write(&src.join(format!("d{}/f{i:05}.log", i % 7)), t);
    }
}

/// What a worker never does alone, between files it does: fields, archives, a database,
/// a capture that cannot be read, other encodings, files left out, values in names.
fn odd_ones(src: &Path) {
    let logins = "seen acct3q and acct4q, peer 10.7.1.1\n";
    for k in 0..6 {
        let dir = src.join(format!("d{k}"));
        write(
            &dir.join(format!("f0000{k}a.json")),
            format!("{{\"who\": \"acct{k}q\", \"note\": \"\\u0061cct{k}q 10.7.2.{k}\"}}\n"),
        );
        write(
            &dir.join(format!("f0000{k}b.csv")),
            format!("ip,who\n10.7.3.{k},acct{k}q\n\"a, b\",u{k}.x@example.com\n"),
        );
        write(
            &dir.join(format!("f0000{k}c.txt")),
            [&[0xff, 0xfe][..], &utf16(logins)].concat(),
        );
        write(&dir.join(format!("f0000{k}d.png")), b"\x89PNG\0");
        write(&dir.join(format!("f0000{k}e.log")), [0xc3, 0x28, 0, 1]);
        write(&dir.join(format!("10.7.4.{k}.log")), logins);
        write(&dir.join(format!("f0000{k}g.pcap")), b"not a capture");
        let p = dir.join(format!("f0000{k}h.zip"));
        let t = Times {
            mtime: 1_767_225_600,
            mode: 0o644,
            zip: None,
        };
        let mut w = Writer::create(&p, Format::Zip).unwrap();
        for (name, data) in [
            ("in/a.log", logins.to_string()),
            ("in/b.json", format!("{{\"who\": \"acct{k}q\"}}\n")),
        ] {
            w.file(name.as_bytes(), &t, data.len() as u64, &mut data.as_bytes())
                .unwrap();
        }
        w.finish().unwrap();
        let db = rusqlite::Connection::open(dir.join(format!("f0000{k}i.db"))).unwrap();
        db.execute_batch(&format!(
            "create table t(a, b); insert into t values ('acct{k}q', '10.7.5.{k}');"
        ))
        .unwrap();
    }
    // larger than one message of a worker, and with nothing to replace in the middle
    let mut big = String::new();
    for i in 0..9000 {
        writeln!(
            big,
            "line {i} of a longer file, peer 10.8.{}.7",
            i / 40 % 250
        )
        .unwrap();
    }
    write(&src.join("d1/f00009.big.log"), big);
}

fn utf16(t: &str) -> Vec<u8> {
    t.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Values known from a plain spelling in one file or from the denylist, for texts that
/// write them with escapes (ruling R36). One ends in a quote and one begins with one.
const KNOWN: [&str; 7] = [
    "CORP\\jdoe77",
    "anna.berg@example.org",
    "https://srv7.example.org/u/ann?q=1",
    "Lobby 55\"",
    "\"Quill\" stores",
    "J\u{fc}rgen \u{c9}toile",
    "D:\\media\\",
];

/// Line `i` of a log of JSON: a known value whole in its string, before the end of it and
/// two strings deep; a detected one with escapes in it; a password and a URL that go on
/// after an escaped delimiter; and new logins and passwords in escaped quotes (R37), also in a
/// value that starts with a date and is left alone itself; and logins after escaped blanks and
/// a header as a JSON key and value (R38).
fn spelled_line(i: usize) -> String {
    let v = KNOWN[i % KNOWN.len()];
    let w = KNOWN[(i / 3 + 1) % KNOWN.len()];
    let hex = js(w, &|c| c.is_ascii_alphabetic(), i.is_multiple_of(2));
    let doc = format!("{{\"t\":\"B:\\n{}\"}}", escaped(w));
    let deep = format!("{{\"o\":\"{}\",\"k\":{i}}}", escaped(&doc));
    let k = i % 19;
    let secret = format!(
        "{{\"password\":\"Kwz{k}\\\"p, Kwz\",\"user\" : [\"Kwz {k}\", 5],\"login\":\"2026-12-22 10:00 login=Kwz{k}d ok\"}}"
    );
    format!(
        "{{\"n\":{i},\"a\":\"{0}\",\"b\":\"at {0}\",\"c\":\"{hex}\",\"d\":\"{1}\",\
         \"e\":\"to \\u0061b{2}.new@example.org ok\",\"f\":\"password=Qab{2}\\u0026Zcd{2} y\",\
         \"g\":\"see https://h{2}.example.org/a_(b\\u0029/u?lang={2} y\",\
         \"h\":\"{3}\",\"i\":\"x token=\\\"Kwz{k} t\\\" y\",\"j\":\"up\\nlogin=Kwz{k}n y\\n\\tuser: Kwz{k}m\",\
         \"k\":\"{{\\\"Authorization\\\":\\\"Basic Kwz{k}Kwz=\\\"}}\"}}",
        escaped(v),
        escaped(&deep),
        i % 23,
        escaped(&secret),
    )
}

/// `lines` lines of `spelled_line` from the `from`th on.
fn spelled_lines(from: usize, lines: usize) -> String {
    (from..from + lines)
        .map(|i| spelled_line(i) + "\n")
        .collect()
}

/// A tree whose files write values with escapes, in every kind of file, `n` of each. The
/// plain spellings come last, and some files add to the map in a later round, so that a
/// text with escapes is read again from its source more than once.
fn spelled(d: &Path, n: usize) {
    let src = d.join("src");
    for k in 0..n {
        let dir = src.join(format!("d{}", k % 5));
        let name = |end: &str| dir.join(format!("s{k:03}{end}"));
        let text = spelled_lines(k * 5, 6);
        let texts: Vec<String> = (0..KNOWN.len())
            .map(|i| escaped(KNOWN[(i + k) % KNOWN.len()]))
            .collect();
        write(&name(".log"), &text);
        write(&name(""), format!("12:00 INFO {text}"));
        write(&name(".jsonl"), &text);
        write(&name(".json"), spelled_line(k));
        let rows: String = text
            .lines()
            .enumerate()
            .map(|(i, l)| format!("{i},\"{}\"\n", l.replace('"', "\"\"")))
            .collect();
        write(&name(".csv"), format!("n,doc\n{rows}"));
        // the same as text: a table in a log, in UTF-16, and packed
        write(&name(".tab.txt"), &rows);
        write(
            &name(".wide.txt"),
            [&[0xff, 0xfe][..], &utf16(&text)].concat(),
        );
        write(
            &name(".tar"),
            tar(&[("in/a.log", text.as_bytes()), ("b.jsonl", text.as_bytes())]),
        );
        write(&name(".pcap"), capture(&texts));
        write(&name(".xlsx"), workbook(&texts));
        database(&name(".db"), &texts);
        // a value complete only once its neighbour is a token
        write(
            &name(".late.log"),
            format!(
                "x aa:02:aa:bb:cc:{:02}:10.9.9.9 ok\\n{}\n",
                k % 90,
                texts[0]
            ),
        );
        write(
            &name(".seen.log"),
            format!("{{\"m\":\"seen aa02aabbcc{:02} \\\"here\\\"\"}}\n", k % 90),
        );
    }
    write(
        &src.join("zz.log"),
        "login=CORP\\jdoe77\nmail anna.berg@example.org ok\nget https://srv7.example.org/u/ann?q=1 ok\n",
    );
    let list: Vec<String> = KNOWN[3..]
        .iter()
        .map(|v| format!("\"{}\"", escaped(v)))
        .collect();
    write(
        &d.join("c.toml"),
        format!("denylist = [{}]\n", list.join(", ")),
    );
}

/// Names that teach the run a value once every content was checked, each after the last
/// (ruling R35 a); archives written under `.dupN` names and names that clash; a source
/// file with the tool's own name.
fn names(src: &Path) {
    write(&src.join("0.log"), "user=version\n");
    write(&src.join("version 10.9.0.1.log"), "ok\n");
    write(
        &src.join("k1.log"),
        "firmware 10.9.0.1user=firmware\nrelease 10.9.0.2\n",
    );
    write(
        &src.join("firmware 10.9.0.2.log"),
        "release 10.9.0.2user=release\n",
    );
    write(&src.join("release 10.9.0.3.log"), "seen 10.9.0.1\n");
    for i in 0..30 {
        write(
            &src.join(format!("m/f{i:02}.log")),
            format!(
                "build 10.9.0.{}\n{{\"m\":\"build\\t10.9.0.{}\"}}\n",
                i % 3 + 1,
                i % 2 + 1
            ),
        );
    }
    let packed = |v: &str| {
        let text = format!("{{\"who\":\"{v}\",\"m\":\"firmware 10.9.0.1\"}}\n");
        tar(&[
            ("in/a.log", text.as_bytes()),
            ("release 10.9.0.2.json", text.as_bytes()),
        ])
    };
    write(&src.join("A.tar"), packed("one"));
    write(&src.join("a.tar"), packed("two"));
    write(&src.join("b.tar.dup1"), packed("three"));
    write(&src.join("c.zip.dup2"), b"not an archive");
    write(
        &src.join("e.json.dup1"),
        "{\"m\":\"firmware\\u002010.9.0.1\"}\n",
    );
    write(&src.join("_pii"), "peer 10.9.0.9\n");
    write(&src.join("m/_pii"), "peer 10.9.0.8\n");
}

/// Strip `d/src` with a vault that starts empty, always at the same paths. With `d/c.toml`
/// that is the configuration, and with `d/pre` that is what the target already holds.
fn strip(d: &Path, jobs: &str, env: &[(&str, &str)]) -> Left {
    let program = Command::new(env!("CARGO_BIN_EXE_piiscrub-rs"));
    strip_with(program, d, jobs, env)
}

/// As `strip`, with the program as `program` starts it.
fn strip_with(mut program: Command, d: &Path, jobs: &str, env: &[(&str, &str)]) -> Left {
    for n in ["out", "zone", "vault"] {
        let _ = fs::remove_dir_all(d.join(n));
    }
    let (src, out, zone, vault) = (
        d.join("src"),
        d.join("out"),
        d.join("zone"),
        d.join("vault"),
    );
    program.args(["strip", s(&src), s(&out), "--pii-dir", s(&zone)]);
    let config = d.join("c.toml");
    if config.exists() {
        program.args(["--config", s(&config)]);
    }
    if d.join("pre").exists() {
        for e in fs::read_dir(d.join("pre")).unwrap() {
            fs::create_dir_all(out.join(e.unwrap().file_name())).unwrap();
        }
    }
    let r = program
        .args(["--project", s(&vault), "--no-progress", "--jobs", jobs])
        .envs(env.iter().copied())
        .output()
        .unwrap();
    let left = Left::of(r, &[&out, &zone, &vault]);
    // nothing of a run's own working files stays behind
    for e in fs::read_dir(d).unwrap() {
        let n = e.unwrap().file_name().into_string().unwrap();
        assert!(
            ["src", "out", "zone", "vault", "c.toml", "pre"].contains(&&*n),
            "{n} is left"
        );
    }
    assert!(!vault.join(".lock").exists(), "the lock is left");
    left
}

#[test]
fn any_number_of_workers_leaves_what_one_leaves() {
    let d = scratch("same");
    plain(&d.join("src"), FILES / 4);
    odd_ones(&d.join("src"));
    let one = strip(&d, "1", &[]);
    assert_eq!(one.code, Some(12), "{}", one.stderr);
    let text = std::str::from_utf8(&one.files["out/d1/f00001.log"]).unwrap();
    assert!(!text.contains("acct"), "{text}");
    for n in ["2", "3", "4", "8"] {
        same(&one, &strip(&d, n, &[]), &format!("--jobs {n}"));
    }
}

/// No value can be read in the text files of a copy as `spelled_line` writes it. In JSON
/// read field by field an escaped `&` or `)` ends a password or URL as a plain one does,
/// so what follows it stays.
#[track_caller]
fn hidden(one: &Left) {
    for (k, v) in one.files.iter().filter(|(k, _)| k.starts_with("out/")) {
        let t = String::from_utf8_lossy(v);
        for x in [
            "jdoe77", "Quill", "Lobby", "toile", "Zcd", ".new@", "?lang=", "Kwz",
        ] {
            let by_field =
                matches!(x, "Zcd" | "?lang=") && (k.contains(".json") || k.ends_with(".tar"));
            assert!(by_field || !t.contains(x), "{x} in {k}");
        }
    }
}

#[test]
fn any_number_of_workers_leaves_the_same_of_texts_with_escapes_and_names_that_teach() {
    let d = scratch("spelled");
    spelled(&d, 12);
    names(&d.join("src"));
    let one = strip(&d, "1", &[]);
    assert_eq!(one.code, Some(12), "{}", one.stderr);
    hidden(&one);
    let build = std::str::from_utf8(&one.files["out/m/f00.log"]).unwrap();
    assert!(build.starts_with("build <IP_"), "{build}");
    for n in ["2", "4", "8"] {
        same(&one, &strip(&d, n, &[]), &format!("--jobs {n}"));
    }
}

#[test]
fn a_target_that_is_refused_is_refused_alike() {
    // R34: a folder in the place of an output; nothing is published or saved
    let d = scratch("refused");
    spelled(&d, 4);
    names(&d.join("src"));
    fs::create_dir_all(d.join("pre/k1.log")).unwrap();
    let one = strip(&d, "1", &[]);
    assert_eq!(one.code, Some(1), "{}", one.stderr);
    assert!(
        one.stderr.contains("nothing was published"),
        "{}",
        one.stderr
    );
    assert_eq!(
        one.files.keys().collect::<Vec<_>>(),
        ["out/k1.log/", "stdout"]
    );
    for n in ["2", "4", "8"] {
        same(&one, &strip(&d, n, &[]), &format!("--jobs {n}"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_low_limit_on_open_files_gives_what_one_worker_gives_under_it() {
    // from what one worker needs to what the most workers need: 11 files kept for the
    // run at the usual archive depth, and two for each worker (`pool::usable`)
    const LIMITS: std::ops::RangeInclusive<u32> = 6..=81;
    // every limit takes nine minutes in a debug build
    const STEP: usize = if cfg!(debug_assertions) { 5 } else { 1 };
    let d = scratch("open-files");
    plain(&d.join("src"), 90);
    odd_ones(&d.join("src"));
    let under = |limit: u32, jobs: &str| {
        let mut bash = Command::new("bash");
        bash.args(["-c", "ulimit -n \"$0\" && exec \"$@\"", &limit.to_string()]);
        bash.arg(env!("CARGO_BIN_EXE_piiscrub-rs"));
        let mut left = strip_with(bash, &d, jobs, &[]);
        // fewer workers than asked for are named on stderr, and nowhere else
        let (lowered, rest): (Vec<_>, Vec<_>) = left
            .stderr
            .lines()
            .map(String::from)
            .partition(|l| l.starts_with("warning: --jobs "));
        assert!(lowered.len() <= 1, "{lowered:?}");
        left.stderr = rest.join("\n");
        (left, lowered.concat())
    };
    for limit in LIMITS.step_by(STEP) {
        let (one, line) = under(limit, "1");
        assert_eq!(
            (one.code, &*line),
            (Some(12), ""),
            "{limit}: {}",
            one.stderr
        );
        for jobs in ["2", "8", "64"] {
            for _ in 0..3 {
                let (many, line) = under(limit, jobs);
                same(&one, &many, &format!("limit {limit}, --jobs {jobs}"));
                if limit < 14 {
                    assert!(line.ends_with("open files than this run may have; it uses 1"));
                }
            }
        }
    }
}

#[test]
fn values_outside_1_to_64_are_usage_errors_and_other_commands_refuse_the_option() {
    let d = scratch("range");
    write(&d.join("src/a.log"), "x\n");
    let (src, out) = (d.join("src"), d.join("out"));
    let run = |args: &[&str]| {
        let r = Command::new(env!("CARGO_BIN_EXE_piiscrub-rs"))
            .args(args)
            .output()
            .unwrap();
        (r.status.code(), String::from_utf8(r.stderr).unwrap())
    };
    for bad in ["0", "-1", "65", "300", "two", ""] {
        let v = format!("--jobs={bad}");
        let (code, err) = run(&["strip", s(&src), s(&out), &v]);
        assert_eq!(code, Some(2), "{bad}: {err}");
    }
    for sub in [
        &["scan", s(&src)][..],
        &["verify", s(&src)],
        &["reverse", s(&src), s(&out), "--map", "m"],
        &["reconcile", s(&src), s(&out), "--map", "m"],
    ] {
        let (code, err) = run(&[sub, &["--jobs", "2"]].concat());
        assert_eq!(code, Some(2), "{sub:?}: {err}");
    }
    assert!(!out.exists() && !src.join("_pii").exists());
}

#[cfg(feature = "test-faults")]
mod faults {
    use super::*;
    use piiscrub_rs::scrub;

    const FAULT: &str = "PIISCRUB_TEST_FAULT";
    const SCHED: &str = "PIISCRUB_TEST_SCHED";

    /// Every order the workers can be made to end in.
    fn schedules() -> Vec<String> {
        let mut l: Vec<String> = ["head-slow", "tail-first", "ahead"]
            .map(String::from)
            .into();
        l.extend((1..=10).map(|n| format!("seed:{n}")));
        l
    }

    #[test]
    fn no_schedule_changes_a_byte_of_many_small_files() {
        let d = scratch("sched-small");
        plain(&d.join("src"), FILES);
        let one = strip(&d, "1", &[]);
        assert_eq!(one.code, Some(0), "{}", one.stderr);
        for sched in schedules() {
            same(&one, &strip(&d, "4", &[(SCHED, &sched)]), &sched);
        }
    }

    #[test]
    fn no_schedule_changes_a_byte_of_a_mixed_tree() {
        let d = scratch("sched-mixed");
        plain(&d.join("src"), 120);
        odd_ones(&d.join("src"));
        let one = strip(&d, "1", &[]);
        for sched in schedules() {
            for n in ["2", "4", "8"] {
                same(
                    &one,
                    &strip(&d, n, &[(SCHED, &sched)]),
                    &format!("{sched}, {n}"),
                );
            }
        }
    }

    /// Files longer than a window (8 MB read, 256 KB of it kept back), with values in other
    /// spellings at every distance from the places it may end: in lines of JSON, and in one
    /// line as long as the file, where the quotes round a value are told by the rest of it.
    fn borders(d: &Path) {
        const BLOCK: usize = scrub::BLOCK_BYTES;
        let src = d.join("src");
        for shift in [0, 5, 11] {
            for (kind, end) in [("lines", "\n"), ("one", "")] {
                let mut t = String::with_capacity(BLOCK + (1 << 19));
                t.push_str(&"-".repeat(shift));
                let fill = "nothing to see here, 12 of 40; ".repeat(33) + end;
                while t.len() < BLOCK - scrub::CARRY_BYTES - 6000 {
                    t.push_str(&fill);
                }
                for i in 0..36 {
                    t.push_str(&spelled_line(i));
                    t.push_str(end);
                }
                while t.len() < BLOCK - 6000 {
                    t.push_str(&fill);
                }
                for i in 0..36 {
                    t.push_str(&format!(
                        "{i},\"{}\",x{end}",
                        KNOWN[i % 7].replace('"', "\"\"")
                    ));
                    t.push_str(&spelled_line(i + 40));
                    t.push_str(end);
                }
                write(&src.join(format!("{kind}{shift}.log")), t);
            }
        }
        write(
            &src.join("zz.log"),
            "login=CORP\\jdoe77\nmail anna.berg@example.org ok\n",
        );
        let list: Vec<String> = KNOWN[2..]
            .iter()
            .map(|v| format!("\"{}\"", escaped(v)))
            .collect();
        write(
            &d.join("c.toml"),
            format!("denylist = [{}]\n", list.join(", ")),
        );
    }

    /// Every schedule at 2, 4 and 8 workers against one.
    fn every_schedule(d: &Path, one: &Left) {
        for sched in schedules() {
            for n in ["2", "4", "8"] {
                let many = strip(d, n, &[(SCHED, &sched)]);
                same(one, &many, &format!("{sched}, {n}"));
            }
        }
    }

    #[test]
    fn no_schedule_changes_a_byte_of_texts_with_escapes_and_names_that_teach() {
        let d = scratch("sched-spelled");
        spelled(&d, 12);
        names(&d.join("src"));
        let one = strip(&d, "1", &[]);
        assert_eq!(one.code, Some(12), "{}", one.stderr);
        hidden(&one);
        every_schedule(&d, &one);
    }

    #[test]
    fn no_schedule_changes_a_byte_where_a_window_ends_in_an_escaped_value() {
        let d = scratch("sched-borders");
        borders(&d);
        let one = strip(&d, "1", &[]);
        assert_eq!(one.code, Some(0), "{}", one.stderr);
        hidden(&one);
        if cfg!(debug_assertions) {
            // a debug build takes too long over files of this size for more
            return same(&one, &strip(&d, "4", &[(SCHED, "ahead")]), "ahead, 4");
        }
        for sched in schedules() {
            same(&one, &strip(&d, "4", &[(SCHED, &sched)]), &sched);
        }
        for n in ["2", "8"] {
            same(&one, &strip(&d, n, &[(SCHED, "ahead")]), n);
        }
    }

    #[test]
    fn no_schedule_changes_how_a_run_that_is_refused_ends() {
        let d = scratch("sched-refused");
        spelled(&d, 4);
        names(&d.join("src"));
        // a target that cannot take an output, and a value that comes after the checks
        for (fault, pre) in [
            ("", "pre/k1.log"),
            ("late-names:build", ""),
            ("late-publish:build", ""),
        ] {
            let _ = fs::remove_dir_all(d.join("pre"));
            if !pre.is_empty() {
                fs::create_dir_all(d.join(pre)).unwrap();
            }
            let one = strip(&d, "1", &[(FAULT, fault)]);
            assert_eq!(one.code, Some(1), "{fault}: {}", one.stderr);
            assert!(
                one.stderr.contains("nothing was published"),
                "{}",
                one.stderr
            );
            for sched in schedules() {
                for n in ["2", "4", "8"] {
                    let many = strip(&d, n, &[(FAULT, fault), (SCHED, &sched)]);
                    same(&one, &many, &format!("{fault}, {sched}, {n}"));
                }
            }
        }
    }

    #[test]
    fn a_fault_in_a_text_with_escapes_ends_the_run_as_with_one_worker() {
        let d = scratch("faults-spelled");
        spelled(&d, 4);
        let rel = "d1/s001.log";
        for sched in ["", "head-slow", "ahead", "seed:3"] {
            for (f, code) in [
                (format!("raw-stage:{rel}"), 10),
                (format!("panic:{rel}"), 101),
                // in a round, where it is read again from its source
                (format!("panic-final:{rel}"), 101),
            ] {
                let one = strip(&d, "1", &[(FAULT, &f)]);
                assert_eq!(one.code, Some(code), "{f}: {}", one.stderr);
                let many = strip(&d, "4", &[(FAULT, &f), (SCHED, sched)]);
                same(&one, &many, &format!("{f}, {sched}"));
            }
        }
    }

    #[test]
    fn a_fault_ends_the_run_as_with_one_worker() {
        let d = scratch("faults");
        plain(&d.join("src"), 60);
        odd_ones(&d.join("src"));
        // a file the run comes to in the middle of pass one
        let rel = "d3/f00024.log";
        // one that holds a value only a later file shows, so a round builds it again
        let again = (0..60)
            .map(|i| format!("d{}/f{i:05}.log", i % 7))
            .find(|f| {
                fs::read_to_string(d.join("src").join(f))
                    .unwrap()
                    .contains("seen acct")
            })
            .unwrap();
        for sched in ["", "head-slow", "ahead", "seed:3"] {
            for (f, code) in [
                (format!("raw-stage:{rel}"), 10),
                (format!("panic:{rel}"), 101),
                (format!("panic-final:{again}"), 101),
            ] {
                let one = strip(&d, "1", &[(FAULT, &f)]);
                assert_eq!(one.code, Some(code), "{f}: {}", one.stderr);
                let many = strip(&d, "4", &[(FAULT, &f), (SCHED, sched)]);
                same(&one, &many, &format!("{f}, {sched}"));
            }
            // a defect in the worker reads as one met in the same place by one worker
            let one = strip(&d, "1", &[(FAULT, &format!("panic:{rel}"))]);
            let env = [(FAULT, &*format!("panic-worker:{rel}")), (SCHED, sched)];
            same(
                &one,
                &strip(&d, "4", &env),
                &format!("panic-worker, {sched}"),
            );
            assert!(
                one.stderr.starts_with("error: internal error"),
                "{}",
                one.stderr
            );
            assert_eq!(one.stderr.lines().count(), 1, "{}", one.stderr);
            // and one in a round, which reads staged files, named by their place in the walk
            let env = [(FAULT, "panic-worker:1"), (SCHED, sched)];
            let many = strip(&d, "4", &env);
            assert_eq!(many.code, Some(101), "{}", many.stderr);
            assert_eq!(many.stderr.lines().count(), 1, "{}", many.stderr);
            assert!(many.files.keys().all(|k| !k.starts_with("out/")));
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_first_file_that_fails_ends_the_run_whatever_a_worker_met_after_it() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("unreadable");
        plain(&d.join("src"), 60);
        let p = d.join("src/d3/f00024.log");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
        let one = strip(&d, "1", &[]);
        assert_eq!(one.code, Some(1), "{}", one.stderr);
        assert!(one.files.keys().any(|k| k.starts_with("out/")));
        let mut faults = vec![String::new()];
        // files after the one that cannot be read, in walk order: never reached
        faults.extend(
            ["d3/f00031.log", "d3/f00038.log", "d4/f00004.log"]
                .map(|f| format!("panic-worker:{f}")),
        );
        for fault in &faults {
            for sched in ["", "head-slow", "tail-first", "ahead", "seed:5"] {
                let many = strip(&d, "4", &[(FAULT, fault), (SCHED, sched)]);
                same(&one, &many, &format!("{fault}, {sched}"));
            }
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }
}
