//! Ruling R35, on the program as a whole: what a name teaches reaches every content and
//! back, whatever the order; a file written as `.dupN` is read by its kind everywhere;
//! a token of any length is put back everywhere; a source file named `_pii` is listed.
//! Synthetic data only.

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(feature = "test-faults")]
use std::process::Command;
use std::process::Output;

use piiscrub_rs::archive::read::Times;
use piiscrub_rs::archive::write::Writer;
use piiscrub_rs::archive::{Comp, Format, format_of};

#[path = "as_one.rs"]
mod as_one;

use as_one::run;

/// Names in a source folder, and what each file holds.
type Files = Vec<(String, Vec<u8>)>;

/// An address the detector passes over after `firmware ` or `version `: a run that never
/// learns it leaves it as written, and one that does must replace it.
const ADDR: &str = "10.1.2.3";

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("whole-{name}"));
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

fn said(r: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    )
}

/// An archive of `members`; a member with no data is a folder, and one whose data starts
/// with `->` a symbolic link.
fn archive(format: Format, members: &[(&str, &[u8])]) -> Vec<u8> {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "whole-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let t = Times {
        mtime: 1_767_225_600,
        mode: 0o644,
        zip: None,
    };
    let mut w = Writer::create(&p, format).unwrap();
    for (name, data) in members {
        let n = name.as_bytes();
        match data.strip_prefix(b"->") {
            Some(target) => w.link(n, target, false, &t).unwrap(),
            None if data.is_empty() => w.dir(n, &t).unwrap(),
            None => w.file(n, &t, data.len() as u64, &mut &data[..]).unwrap(),
        }
    }
    w.finish().unwrap();
    let b = fs::read(&p).unwrap();
    fs::remove_file(&p).unwrap();
    b
}

fn zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    archive(Format::Zip, members)
}

fn single(comp: Comp, data: &[u8]) -> Vec<u8> {
    archive(Format::Single(comp), &[("x", data)])
}

/// A classic capture with no packet.
const PCAP: [u8; 24] = [
    0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
];

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// Strip `src` in a fresh target, standalone or with a vault, then check the copy with
/// the run's own map. Returns the target, the map and the run's output.
#[track_caller]
fn strip(
    src: &Path,
    tag: &str,
    vault: bool,
    opts: &[&str],
    code: i32,
) -> (PathBuf, PathBuf, Output) {
    let d = src.parent().unwrap();
    let (out, side) = (d.join(format!("out-{tag}")), d.join(format!("side-{tag}")));
    let zone = d.join(format!("zone-{tag}"));
    let mut args = vec![
        "strip",
        s(src),
        s(&out),
        "--no-progress",
        "--pii-dir",
        s(&zone),
    ];
    let map = if vault {
        args.extend(["--project", s(&side)]);
        side.join("map.json")
    } else {
        zone.join("decode.json")
    };
    args.extend(opts);
    let r = run(&args);
    assert_eq!(r.status.code(), Some(code), "{tag}: {}", said(&r));
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
    assert_eq!(v.status.code(), Some(0), "{tag}: {}", said(&v));
    (out, map, r)
}

#[test]
fn what_only_a_name_teaches_is_replaced_in_every_content() {
    let named = |n: &str| format!("version {ADDR}{n}");
    let member = |n: String, data: &[u8]| zip(&[(&n, data)]);
    let nested = member(
        "in.tar.gz".into(),
        &archive(Format::Tar(Comp::Gz), &[(&named(".log"), b"ok\n")]),
    );
    // each case: the files that hold the address in a name, and the expected exit code
    let cases: Vec<(&str, Files, i32)> = vec![
        ("file", vec![(named(".log"), b"ok\n".to_vec())], 0),
        ("no-ending", vec![(named(""), b"ok\n".to_vec())], 0),
        (
            "folder",
            vec![(format!("{}/x.log", named("")), b"ok\n".to_vec())],
            0,
        ),
        ("csv", vec![(named(".csv"), b"a,b\n".to_vec())], 0),
        ("json", vec![(named(".json"), b"{}\n".to_vec())], 0),
        ("derivative", vec![(named(".pcap"), PCAP.to_vec())], 0),
        (
            "archive",
            vec![(named(".zip"), zip(&[("a.txt", b"ok\n")]))],
            0,
        ),
        (
            "single",
            vec![(named(".log.gz"), single(Comp::Gz, b"ok\n"))],
            0,
        ),
        ("dup", vec![(named(".log.dup1"), b"ok\n".to_vec())], 0),
        ("left-out", vec![(named(".png"), b"\x89PNG\0".to_vec())], 12),
        (
            "member",
            vec![("m.zip".into(), member(named(".log"), b"ok\n"))],
            0,
        ),
        (
            "member-folder",
            vec![(
                "m.zip".into(),
                member(format!("{}/x.log", named("")), b"ok\n"),
            )],
            0,
        ),
        (
            "member-dir",
            vec![("m.zip".into(), member(named(""), b""))],
            0,
        ),
        (
            "member-derivative",
            vec![("m.zip".into(), member(named(".pcap"), &PCAP))],
            0,
        ),
        (
            "member-left-out",
            vec![("m.zip".into(), member(named(".png"), b"\x89PNG\0"))],
            12,
        ),
        ("nested", vec![("m.zip".into(), nested)], 0),
        (
            "link-target",
            vec![(
                "m.tar".into(),
                archive(
                    Format::Tar(Comp::None),
                    &[("l", format!("->{}", named(".log")).as_bytes())],
                ),
            )],
            0,
        ),
    ];
    let clear = format!("firmware {ADDR}\n");
    let escaped = format!(
        "{{\"n\": \"a\\\\firmware {}\"}}\n",
        ADDR.replace("10", "\\u0031\\u0030")
    );
    for (tag, files, code) in cases {
        let src = scratch(&format!("name-{tag}")).join("src");
        write(&src.join("a.log"), &clear);
        write(
            &src.join("a2.csv"),
            format!("k,v\n1,\"say \"\"firmware {ADDR}\"\"\"\n"),
        );
        write(&src.join("a3.json"), &escaped);
        write(&src.join("a4.zip"), zip(&[("in/a.log", clear.as_bytes())]));
        write(&src.join("z.log"), "user=version\n");
        for (n, data) in files {
            write(&src.join(n), data);
        }
        for (k, (vault, opts)) in [
            (false, &[][..]),
            (true, &[]),
            (false, &["--out-format", "jsonl"]),
            (true, &["--out-format", "csv"]),
        ]
        .into_iter()
        .enumerate()
        {
            let (out, map, r) = strip(&src, &format!("{tag}{k}"), vault, opts, code);
            assert!(
                fs::read_to_string(&map).unwrap().contains(ADDR),
                "{tag}: not learned"
            );
            assert!(
                said(&r).contains("\"verify\": \"PASS\""),
                "{tag}: {}",
                said(&r)
            );
            for p in walk(&out) {
                let b = fs::read(&p).unwrap();
                assert!(
                    !String::from_utf8_lossy(&b).contains(ADDR),
                    "{tag}: {}",
                    p.display()
                );
                assert!(!s(&p).contains(ADDR), "{tag}: {}", p.display());
            }
            let a = walk(&out)
                .into_iter()
                .find(|p| s(p).contains("/a.log"))
                .unwrap();
            assert!(
                fs::read_to_string(a).unwrap().contains("firmware <IP_"),
                "{tag}"
            );
        }
    }
}

#[test]
fn names_and_contents_can_teach_each_other_in_turn() {
    // each address a name gives up uncovers a login in a content, which uncovers the
    // next name: `user=` right after a guard word is read only once the word is a token
    let src = scratch("chain").join("src");
    write(&src.join("0.log"), "user=version\n");
    write(&src.join("version 10.9.0.1.log"), "ok\n");
    write(
        &src.join("k1.log"),
        "firmware 10.9.0.1user=firmware\nrelease 10.9.0.2\n",
    );
    write(&src.join("firmware 10.9.0.2.log"), "ok\n");
    write(&src.join("a.log"), "firmware 10.9.0.1\nrelease 10.9.0.2\n");
    for vault in [false, true] {
        let (out, _, _) = strip(&src, if vault { "v" } else { "s" }, vault, &[], 0);
        let a = fs::read_to_string(out.join("a.log")).unwrap();
        assert!(!a.contains("10.9.0."), "{a}");
    }
}

/// A fixed sequence of numbers (xorshift), so a failing case can be run again.
struct Rng(u64);

impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn of<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[self.next(of.len())]
    }
}

/// Words that hide the value after them until they are values themselves, and values.
const WORDS: [&str; 5] = ["version", "firmware", "release", "build", "acct77"];
const VALUES: [&str; 8] = [
    "10.1.2.3",
    "10.9.8.7",
    "2001:db8::a5",
    "02aabbcc0113",
    "02:aa:bb:cc:01:13",
    "acct77",
    "srv-q7.example.org",
    "ann.q7@example.org",
];

fn phrase(r: &mut Rng, for_name: bool) -> String {
    let (w, v) = (r.of(&WORDS), r.of(&VALUES));
    let t = match r.next(8) {
        0 => format!("user={w}"),
        1 => format!("{w} {v}"),
        2 => format!("{v}{}{w} {}", r.of(&[" ", "-", "_"]), r.of(&VALUES)),
        3 => format!("{w}={v}"),
        4 => format!("home/{w}"),
        5 => format!("{v}_{v}"),
        6 => format!("{w}{}{}", r.of(&["", " ", "."]), r.of(&VALUES)),
        _ => v.to_string(),
    };
    if for_name {
        t.replace('/', " ").replace(':', "-")
    } else {
        t
    }
}

fn body(r: &mut Rng, name: &str) -> Vec<u8> {
    let lines: Vec<String> = (0..1 + r.next(3)).map(|_| phrase(r, false)).collect();
    let esc = |t: &String| match r_esc(t) {
        true => t.replace("10.", "\\u0031\\u0030."),
        false => t.clone(),
    };
    if name.ends_with(".json") {
        let v: Vec<String> = lines.iter().map(|l| format!("\"{}\"", esc(l))).collect();
        format!("{{\"n\": [{}]}}\n", v.join(", ")).into_bytes()
    } else if name.ends_with(".csv") {
        let v: Vec<String> = lines
            .iter()
            .map(|l| format!("1,\"q\"\"{l}\"\"\""))
            .collect();
        format!("a,b\n{}\n", v.join("\n")).into_bytes()
    } else if name.ends_with(".pcap") {
        PCAP.to_vec()
    } else {
        format!("{}\n", lines.join("\n")).into_bytes()
    }
}

/// Every other line of its length is written with escapes.
fn r_esc(t: &str) -> bool {
    t.len().is_multiple_of(2)
}

fn name(r: &mut Rng) -> String {
    let dir = match r.next(5) {
        0 => format!("{}/", phrase(r, true)),
        1 => "home/".to_string(),
        _ => String::new(),
    };
    let dup = r.of(&["", "", "", ".dup1"]);
    format!(
        "{dir}{}{}{dup}",
        phrase(r, true),
        r.of(&[".log", ".log", ".csv", ".json", ".pcap", ""])
    )
}

#[test]
fn random_trees_whose_names_and_contents_teach_each_other_verify_with_their_own_map() {
    let root = scratch("fuzz");
    let seeds = std::env::var("PIISCRUB_FUZZ_SEEDS").map_or(250, |n| n.parse().unwrap());
    for seed in 1..=seeds {
        let mut r = Rng(u64::wrapping_mul(seed, 0x9E37_79B9_7F4A_7C15) | 1);
        let d = root.join(seed.to_string());
        let src = d.join("src");
        fs::create_dir_all(&src).unwrap();
        let mut home = false;
        for _ in 0..2 + r.next(5) {
            let n = name(&mut r);
            home |= n.starts_with("home");
            let data = body(&mut r, n.trim_end_matches(".dup1"));
            let (n, data) = if r.next(4) == 0 {
                let ending = r.of(&["m.zip", "m.tar", "m.tgz"]);
                let f = format_of(ending.as_bytes()).unwrap();
                let made = archive(f, &[(&n, &data), ("x.log", b"user=build\n")]);
                (format!("{}{ending}", r.next(100)), made)
            } else {
                (n, data)
            };
            // two names can meet as a file and a folder: the later one is not made
            let p = src.join(n);
            if fs::create_dir_all(p.parent().unwrap()).is_ok() && !p.is_dir() {
                let _ = fs::write(&p, data);
            }
        }
        let vault = seed % 2 == 0;
        let format = ["", "jsonl", "csv"][(seed % 3) as usize];
        let (out, zone, side) = (d.join("out"), d.join("zone"), d.join("side"));
        let mut a = vec![
            "strip",
            s(&src),
            s(&out),
            "--no-progress",
            "--pii-dir",
            s(&zone),
        ];
        let map = if vault {
            a.extend(["--project", s(&side)]);
            side.join("map.json")
        } else {
            zone.join("decode.json")
        };
        if !format.is_empty() {
            a.extend(["--out-format", format]);
        }
        let r = run(&a);
        // A derivative or a record file below a folder named `home` fails its own name
        // check when its source is named by an account (it did before R35 too): it is
        // left out, so the copy still holds.
        let below_home = home && r.status.code() == Some(10);
        assert!(
            r.status.success() || below_home,
            "seed {seed}: {}",
            said(&r)
        );
        // the copy, checked by another run of the program with the map this one saved
        let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
        assert_eq!(v.status.code(), Some(0), "seed {seed}: {}", said(&v));
    }
}

/// The gate's last check does not depend on the order of work: a value added to the map
/// after convergence stops the run, and nothing of it is published or saved.
#[cfg(feature = "test-faults")]
#[test]
fn a_value_added_to_the_map_after_the_last_check_stops_the_run() {
    for (k, point) in ["names", "publish"].into_iter().enumerate() {
        let d = scratch(&format!("late{k}"));
        let src = d.join("src");
        write(&src.join("a.log"), "seen quillon58 here\n");
        write(
            &src.join("m.zip"),
            zip(&[("b.log", b"seen quillon58 here\n")]),
        );
        write(&src.join("c.log"), "nothing\n");
        for (vault, jobs, order) in [
            (false, "1", ""),
            (true, "1", ""),
            (false, "4", "ahead"),
            (true, "4", "tail-first"),
            (true, "8", "seed:3"),
        ] {
            let (out, zone, side) = (d.join("out"), d.join("zone"), d.join("side"));
            let mut c = Command::new(env!("CARGO_BIN_EXE_piiscrub-rs"));
            c.args([
                "strip",
                s(&src),
                s(&out),
                "--no-progress",
                "--pii-dir",
                s(&zone),
                "--jobs",
                jobs,
            ]);
            if vault {
                c.args(["--project", s(&side)]);
            }
            let r = c
                .env("PIISCRUB_TEST_FAULT", format!("late-{point}:quillon58"))
                .env("PIISCRUB_TEST_SCHED", order)
                .output()
                .unwrap();
            assert_eq!(r.status.code(), Some(1), "{point}: {}", said(&r));
            assert!(said(&r).contains("nothing was published"), "{}", said(&r));
            assert!(!said(&r).contains("quillon58"), "{}", said(&r));
            for p in [&out, &zone.join("decode.json"), &side.join("map.json")] {
                assert!(!p.exists(), "{point}: {}", p.display());
            }
        }
    }
}

#[cfg(unix)]
const LINE: &str = "peer 10.44.5.9 up\n";

/// A file of each kind the tool reads, by its ending, holding one address, and the
/// address as the kind can write it in another spelling.
#[cfg(unix)]
fn kinds() -> Vec<(&'static str, Vec<u8>)> {
    let inner = zip(&[("n.log", LINE.as_bytes()), ("N.log", LINE.as_bytes())]);
    let db = |n: &str| {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("whole-{}-{n}", std::process::id()));
        let _ = fs::remove_file(&p);
        rusqlite::Connection::open(&p)
            .unwrap()
            .execute_batch("CREATE TABLE t (a); INSERT INTO t VALUES ('say \"10.44.5.9\"');")
            .unwrap();
        let b = fs::read(&p).unwrap();
        fs::remove_file(&p).unwrap();
        b
    };
    let tar = |c| {
        archive(
            Format::Tar(c),
            &[("t.log", LINE.as_bytes()), ("T.log", LINE.as_bytes())],
        )
    };
    vec![
        (".log", LINE.into()),
        (".csv", "a,b\n1,\"say \"\"10.44.5.9\"\"\"\n".into()),
        (".json", "{\"n\": \"x\\t\\u0031\\u0030.44.5.9\"}\n".into()),
        (".jsonl", "{\"n\": \"x\\t\\u0031\\u0030.44.5.9\"}\n".into()),
        (".zip", zip(&[("i.zip", &inner[..]), ("I.zip", &inner[..])])),
        (".tar", tar(Comp::None)),
        (".tar.gz", tar(Comp::Gz)),
        (".log.gz", single(Comp::Gz, LINE.as_bytes())),
        (".log.bz2", single(Comp::Bz2, LINE.as_bytes())),
        (".log.xz", single(Comp::Xz, LINE.as_bytes())),
        (
            ".json.gz",
            single(Comp::Gz, b"{\"n\": \"x\\t\\u0031\\u0030.44.5.9\"}\n"),
        ),
        (".pcap", PCAP.to_vec()),
        (".pcap.gz", single(Comp::Gz, &PCAP)),
        (".db", db("a.db")),
        (".sqlite", db("a.sqlite")),
    ]
}

#[cfg(unix)]
#[test]
fn a_file_written_under_a_dup_name_is_read_by_its_kind_everywhere() {
    for (ending, data) in kinds() {
        let d = scratch(&format!("dup{ending}"));
        let src = d.join("src");
        for n in ["aa", "aA", "Aa"] {
            write(&src.join(format!("{n}{ending}")), &data);
        }
        for (tag, opts) in [("plain", &[][..]), ("rec", &["--out-format", "csv"])] {
            let (out, map, _) = strip(&src, tag, false, opts, 0);
            let names: Vec<String> = walk(&out)
                .iter()
                .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names.len(), 3, "{ending}: {names:?}");
            for n in [".dup1", ".dup2"] {
                assert_eq!(
                    names.iter().filter(|x| x.ends_with(n)).count(),
                    1,
                    "{names:?}"
                );
            }
            // put back: every file, and none left out
            let back = d.join(format!("back-{tag}"));
            let r = run(&["reverse", s(&out), s(&back), "--map", s(&map)]);
            assert_eq!(r.status.code(), Some(0), "{ending}: {}", said(&r));
            assert_eq!(walk(&back).len(), 3, "{ending}");
            if tag == "plain" && !ending.starts_with(".pcap") {
                for p in walk(&back) {
                    let all = unpacked(&fs::read(&p).unwrap(), &p);
                    assert!(
                        all.contains("10.44.5.9"),
                        "{ending}: {}: {all}",
                        p.display()
                    );
                }
            }
            // rewritten to the current tokens, and checked
            let rec = d.join(format!("rec-{tag}"));
            let r = run(&["reconcile", s(&out), s(&rec), "--map", s(&map)]);
            assert_eq!(r.status.code(), Some(0), "{ending}: {}", said(&r));
            let v = run(&["verify", s(&rec), "--no-progress", "--map", s(&map)]);
            assert_eq!(v.status.code(), Some(0), "{ending}: {}", said(&v));
            // the copy stripped again
            strip(&out, &format!("again-{tag}"), false, &[], 0);
        }
        // a user's own files that end so, one of them as its kind and one that is not
        let own = d.join("own/src");
        write(&own.join(format!("x{ending}.dup1")), &data);
        write(&own.join(format!("y{ending}.DUP7.dup12")), &data);
        write(&own.join(format!("z{ending}.dup")), LINE);
        let (out, _, _) = strip(&own, "own", true, &[], 0);
        assert_eq!(walk(&out).len(), 3, "{ending}");
        // text named like a container is left out and listed, never copied as it is
        let text = d.join("text/src");
        write(&text.join(format!("t{ending}.dup1")), LINE);
        let odd =
            format_of(ending.as_bytes()).is_some() || [".pcap", ".db", ".sqlite"].contains(&ending);
        strip(&text, "text", false, &[], if odd { 12 } else { 0 });
    }
}

/// Everything a file says once every container in it is opened.
fn unpacked(data: &[u8], p: &Path) -> String {
    use std::io::Read;
    let name = p.to_string_lossy().to_lowercase();
    let name = name.split(".dup").next().unwrap();
    let mut b = Vec::new();
    if name.ends_with(".zip") {
        let mut z = ::zip::ZipArchive::new(std::io::Cursor::new(data)).unwrap();
        let mut all = String::new();
        for i in 0..z.len() {
            let mut f = z.by_index(i).unwrap();
            let n = f.name().unwrap().to_string();
            b.clear();
            f.read_to_end(&mut b).unwrap();
            all += &unpacked(&b, Path::new(&n));
        }
        return all;
    }
    if name.ends_with(".gz") {
        flate2::read::MultiGzDecoder::new(data)
            .read_to_end(&mut b)
            .unwrap();
    } else if name.ends_with(".bz2") {
        bzip2::read::MultiBzDecoder::new(data)
            .read_to_end(&mut b)
            .unwrap();
    } else if name.ends_with(".xz") {
        lzma_rust2::XzReader::new(data, true)
            .read_to_end(&mut b)
            .unwrap();
    } else {
        b = data.to_vec();
    }
    String::from_utf8_lossy(&b).into_owned()
}

#[test]
fn a_token_of_any_length_is_put_back_by_every_command() {
    for len in [255usize, 300, 5000, 300_000] {
        let d = scratch(&format!("long{len}"));
        let src = d.join("src");
        let line = "seen quillon58 here\n";
        let rows = "a,b\n1,quillon58\n";
        write(
            &src.join("a.log"),
            format!("{}{line}{line}", "x\n".repeat(600_000)),
        );
        write(&src.join("b.csv"), rows);
        write(&src.join("c.json"), "{\"n\": \"quillon58\"}\n");
        write(
            &src.join("d.zip"),
            zip(&[("in.log", line.as_bytes()), ("in.csv", rows.as_bytes())]),
        );
        let cfg = d.join("c.toml");
        write(
            &cfg,
            format!(
                "[[custom]]\nname = \"{}\"\nvalue = \"quillon58\"\ntype = \"literal\"\n",
                "A".repeat(len)
            ),
        );
        let (out, map, _) = strip(&src, "o", true, &["--config", s(&cfg)], 0);
        let a = fs::read_to_string(out.join("a.log")).unwrap();
        assert!(!a.contains("quillon58") && a.len() > 2 * len, "{len}");
        // the folder, and one file
        let back = d.join("back");
        let r = run(&["reverse", s(&out), s(&back), "--map", s(&map)]);
        assert_eq!(r.status.code(), Some(0), "{}", said(&r));
        for n in ["a.log", "b.csv"] {
            assert!(
                fs::read(src.join(n)).unwrap() == fs::read(back.join(n)).unwrap(),
                "{len} {n}"
            );
        }
        let c: serde_json::Value =
            serde_json::from_slice(&fs::read(back.join("c.json")).unwrap()).unwrap();
        assert_eq!(c["n"], "quillon58");
        let all = unpacked(&fs::read(back.join("d.zip")).unwrap(), Path::new("d.zip"));
        assert_eq!(all.matches("quillon58").count(), 2, "{len}");
        let one = d.join("one.log");
        let r = run(&["reverse", s(&out.join("a.log")), s(&one), "--map", s(&map)]);
        assert_eq!(r.status.code(), Some(0), "{}", said(&r));
        assert!(fs::read(&one).unwrap() == fs::read(src.join("a.log")).unwrap());
        // the token superseded by another long one: reconcile follows it everywhere
        let mut m: serde_json::Value = serde_json::from_slice(&fs::read(&map).unwrap()).unwrap();
        let old = format!("<{}_1>", "A".repeat(len));
        let new = format!("<{}_1>", "B".repeat(len));
        let e = m["entries"].as_object_mut().unwrap();
        let mut entry = e[&old].clone();
        e[&old]["superseded_by"] = new.clone().into();
        entry["original"] = "quillon59".into();
        e.insert(new.clone(), entry);
        let map2 = d.join("map2.json");
        write(&map2, serde_json::to_vec(&m).unwrap());
        let rec = d.join("rec");
        let r = run(&["reconcile", s(&out), s(&rec), "--map", s(&map2)]);
        assert_eq!(r.status.code(), Some(0), "{}", said(&r));
        for (n, count) in [("a.log", 2), ("b.csv", 1), ("c.json", 1), ("d.zip", 2)] {
            let t = unpacked(&fs::read(rec.join(n)).unwrap(), Path::new(n));
            assert!(!t.contains(&old), "{len} {n}");
            assert_eq!(t.matches(&new).count(), count, "{len} {n}");
        }
    }
}

#[test]
fn a_source_file_or_member_named_as_the_tools_folder_is_left_out_and_listed() {
    let d = scratch("own-name");
    let src = d.join("src");
    let line = "peer 10.44.5.9 up\n".as_bytes();
    write(&src.join("a.log"), line);
    write(&src.join("sub/_pii"), line);
    // a folder of that name is the tool's own: skipped, not left out
    write(&src.join("deep/_pii/x.log"), line);
    write(
        &src.join("m.zip"),
        zip(&[("in/_PII", line), ("in/_pii2", line)]),
    );
    let (out, map, r) = strip(&src, "o", true, &[], 12);
    let sum: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(sum["files_withheld"], 1, "{sum}");
    assert_eq!(sum["members_withheld"], 1, "{sum}");
    assert_eq!(sum["left_out"], 2, "{sum}");
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert_eq!(notice.matches("\tname").count(), 2, "{notice}");
    let report = fs::read_to_string(d.join("zone-o/report.json")).unwrap();
    assert!(
        report.contains("sub/_pii") && report.contains("m.zip!in/_PII"),
        "{report}"
    );
    assert!(!out.join("sub").exists() && !out.join("deep").exists());
    // the same in a folder that is put back or rewritten
    let hand = d.join("hand");
    write(&hand.join("a.log"), b"peer <IP_1> up\n");
    write(&hand.join("_pii"), b"peer <IP_1> up\n");
    for (cmd, to) in [("reverse", "back"), ("reconcile", "rec")] {
        let r = run(&[cmd, s(&hand), s(&d.join(to)), "--map", s(&map)]);
        assert_eq!(r.status.code(), Some(12), "{cmd}: {}", said(&r));
        assert!(d.join(to).join("a.log").exists());
    }
}
