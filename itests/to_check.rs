//! Ruling R41: the disclaimer beside every result, and the places to check that `strip`
//! and `verify` list.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[path = "kinds.rs"]
#[allow(dead_code)]
mod kinds;

const MISSED: &str = "Passwords in plain text can be written in ways this tool misses.";
const LOOK: &str = "look through the copy before you share it.";

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("src")).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_piiscrub-rs"))
        .args(args)
        .output()
        .unwrap()
}

fn text(p: &Path) -> String {
    String::from_utf8(fs::read(p).unwrap()).unwrap()
}

/// Strip `dir/src` with some workers: what it printed, and its `report.json` and page.
fn strip(dir: &Path, jobs: &str) -> (Output, String, String) {
    strip_with(dir, jobs, &[])
}

fn strip_with(dir: &Path, jobs: &str, more: &[&str]) -> (Output, String, String) {
    let (out, pii) = (dir.join("out"), dir.join("pii"));
    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_dir_all(&pii);
    let s = |p: &Path| p.to_str().unwrap().to_string();
    let (src, out, folder) = (s(&dir.join("src")), s(&out), s(&pii));
    let mut args = vec!["strip", &src, &out, "--pii-dir", &folder, "--jobs", jobs];
    args.extend(more);
    let r = run(&args);
    let read = |n: &str| text(&pii.join(n));
    (r, read("report.json"), read("report.html"))
}

/// The places in a JSON document, one to a line, without the quote each ends in.
fn listed(json: &str) -> Vec<String> {
    json.lines()
        .filter(|l| l.contains(": check after "))
        .map(|l| {
            l.trim()
                .trim_matches([',', '"', '\\'])
                .replace("\\\"", "\"")
        })
        .collect()
}

#[test]
fn a_run_lists_the_places_to_check_and_shows_no_value() {
    let d = scratch("to-check-places");
    let w = |n: &str, b: &[u8]| fs::write(d.join("src").join(n), b).unwrap();
    let missed = "{\"log\":\"password:\\tabc7x\"}\n";
    w("a.log", format!("ok\n{missed}").as_bytes());
    w(
        "b.log",
        b"x\n\npassword:\nabc7x\n{\"log\":\"token:\\nabc7x\"}\n",
    );
    // known from its first line, and left with a rest after it on the second
    w(
        "c.log",
        b"user=kobz2024q x\n{\"log\":\"password:\\tkobz2024q!kq77\"}\n",
    );
    w(
        "logs.tar",
        &kinds::tar(&[("in/app.log", missed.as_bytes())]),
    );
    kinds::database(&d.join("src/d.db"), &["password:\tok".into()]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(missed.as_bytes()).unwrap();
    w("one.log.gz", &gz.finish().unwrap());

    let (r, json, page) = strip(&d, "1");
    let err = String::from_utf8_lossy(&r.stderr).into_owned();
    assert_eq!(r.status.code(), Some(0), "{err}");
    let places = listed(&json);
    let want = [
        "a.log line 2: check after \"password",
        "b.log line 3: check after \"password",
        "b.log line 5: check after \"token",
        "c.log line 2: check after \"password",
        "logs.tar!in/app.log line 1: check after \"password",
    ];
    for x in want {
        assert_eq!(
            places.iter().filter(|p| *p == x).count(),
            1,
            "{x}: {places:?}"
        );
    }
    assert_eq!(places.len(), 6, "{places:?}");
    assert!(places[5].starts_with("one.log.gz"), "{places:?}");
    assert!(json.contains("\"verify\": \"PASS\""));
    assert!(err.contains("warning: 6 place(s) to check"), "{err}");
    let full = format!("{MISSED} Check the places listed, and {LOOK}");
    assert!(err.lines().any(|l| l == format!("note: {full}")), "{err}");
    let shown = format!("<b class=ok>PASS</b></p>\n<p>{full}</p>");
    assert!(page.contains(&shown));
    assert!(page.contains("<li>a.log line 2: check after &quot;password&quot;</li>"));

    // four workers and `verify` list the same, and nothing printed or saved shows a value
    let (r4, json4, _) = strip(&d, "4");
    assert_eq!((r4.status.code(), &r4.stderr), (Some(0), &r.stderr));
    assert_eq!(listed(&json4), places);
    let out = d.join("out");
    let v = run(&["verify", out.to_str().unwrap()]);
    let v_out = String::from_utf8_lossy(&v.stdout).into_owned();
    let v_err = String::from_utf8_lossy(&v.stderr).into_owned();
    assert_eq!(v.status.code(), Some(0), "{v_out}");
    assert!(v_out.contains("\"clean\": true") && v_out.contains("\"places_to_check\": ["));
    assert_eq!(listed(&v_out), places);
    assert!(v_err.contains("warning: 6 place(s) to check") && v_err.contains(&full));
    let stdout = String::from_utf8_lossy(&r.stdout).into_owned();
    for said in [&stdout, &err, &json, &page, &v_out, &v_err] {
        for value in ["abc7x", "kobz2024q", "kq77"] {
            assert!(!said.contains(value), "{value}: {said}");
        }
    }
}

#[test]
fn a_clean_tree_lists_nothing() {
    let d = scratch("to-check-clean");
    let log = "user=ann7 password=\"abc7x\" token: none\nPassword:\n\nport=22\n";
    fs::write(d.join("src/a.log"), log).unwrap();
    let (r, json, page) = strip(&d, "1");
    let short = format!("{MISSED} Look through the copy before you share it.");
    let out = d.join("out");
    let v = run(&["verify", out.to_str().unwrap()]);
    for r in [r, v] {
        let err = String::from_utf8_lossy(&r.stderr).into_owned();
        assert_eq!(r.status.code(), Some(0), "{err}");
        assert!(err.lines().any(|l| l == format!("note: {short}")), "{err}");
        assert!(!err.contains("to check"), "{err}");
        assert!(!String::from_utf8_lossy(&r.stdout).contains("places_to_check"));
    }
    assert!(listed(&json).is_empty() && json.contains(&short));
    assert!(page.contains(&short) && !page.contains("Check the places"));
}

/// The places that a strip with `more` options lists, with one worker and with four, and that
/// a verify with the same options lists.
fn places_with(dir: &Path, more: &[&str]) -> Vec<String> {
    let (one, json, _) = strip_with(dir, "1", more);
    let (four, json4, _) = strip_with(dir, "4", more);
    let places = listed(&json);
    assert_eq!((one.status.code(), four.status.code()), (Some(0), Some(0)));
    assert_eq!(
        (listed(&json4), &four.stderr),
        (places.clone(), &one.stderr)
    );
    let out = dir.join("out");
    let v = run(&[&["verify", out.to_str().unwrap()], more].concat());
    assert_eq!(v.status.code(), Some(0));
    assert_eq!(listed(&String::from_utf8_lossy(&v.stdout)), places);
    places
}

/// Many lines with a login the operator chose to leave do not push out the one place that
/// needs a look, in a file or in an archive.
#[test]
fn what_the_operator_chose_to_leave_is_no_place() {
    let d = scratch("to-check-chosen");
    let mut log = "user=admin1 ok\n{\"log\":\"login:\\tADMIN1\"}\n".repeat(150);
    log += "{\"log\":\"password:\\tabc7x\"}\n";
    fs::write(d.join("src/a.log"), &log).unwrap();
    let tar = kinds::tar(&[("in/b.log", log.as_bytes())]);
    fs::write(d.join("src/c.tar"), tar).unwrap();
    let config = d.join("piiscrub.toml");
    fs::write(&config, "allowlist = [\"Admin1\"]\n").unwrap();
    let want = [
        "a.log line 301: check after \"password",
        "c.tar!in/b.log line 301: check after \"password",
    ];
    assert_eq!(
        places_with(&d, &["--config", config.to_str().unwrap()]),
        want
    );
    // a verify that is not given the allowlist cannot know it, and lists them all
    let out = d.join("out");
    let v = run(&["verify", out.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&v.stderr).contains("warning: 602 place(s) to check"));

    assert_eq!(places_with(&d, &["--disable", "login"]), want);
    // with the other detector off, only the logins that are not found are places
    let logins = places_with(&d, &["--disable", "credential"]);
    assert!(logins.iter().all(|p| p.ends_with("login")), "{logins:?}");
}

/// One line that gives a key word as a value has that word replaced in the whole copy. The
/// places are listed all the same, by its token; `verify` needs the map for it.
#[test]
fn a_key_word_that_is_a_value_elsewhere_hides_no_place() {
    let d = scratch("to-check-word");
    let w = |n: &str, t: &str| fs::write(d.join("src").join(n), t).unwrap();
    w("a.env", "POSTGRES_PASSWORD=password\nx token={token}\n");
    let log = "{\"log\":\"password:\\tabc7x\"}\ntoken:\nabc7x\npassword=\"\" + \"abc7x\"\n";
    w("b.log", log);
    w("c.log", "Password:\u{a0}abc7x\nuser=- method=GET\n");
    fs::write(
        d.join("src/d.tar"),
        kinds::tar(&[("in/b.log", log.as_bytes())]),
    )
    .unwrap();
    let (r, json, _) = strip(&d, "1");
    assert_eq!(r.status.code(), Some(0));
    let copy = text(&d.join("out/b.log"));
    let token = |line: usize| {
        let line = copy.lines().nth(line).unwrap();
        line[line.find('<').unwrap()..=line.find('>').unwrap()].to_string()
    };
    let (password, token) = (token(0), token(1));
    let mut want = Vec::new();
    for file in ["b.log", "c.log", "d.tar!in/b.log"] {
        if file == "c.log" {
            want.push("c.log line 1: check after \"password".to_string());
            continue;
        }
        for (line, key) in [(1, &password), (2, &token), (4, &password)] {
            want.push(format!("{file} line {line}: check after \"{key}"));
        }
    }
    assert_eq!(listed(&json), want);
    let (r4, json4, _) = strip(&d, "4");
    assert_eq!((listed(&json4), r4.stderr), (want.clone(), r.stderr));
    let (out, map) = (d.join("out"), d.join("pii/decode.json"));
    let map = ["--map", map.to_str().unwrap()];
    let v = run(&[&["verify", out.to_str().unwrap()], &map[..]].concat());
    let v_out = String::from_utf8_lossy(&v.stdout).into_owned();
    assert_eq!((v.status.code(), listed(&v_out)), (Some(0), want));
    for said in [&json, &v_out] {
        assert!(!said.contains("abc7x"));
    }
}

/// What was in the target before the run is delivered with it, so it is looked at too.
#[test]
fn a_file_that_stays_in_the_target_is_looked_at() {
    let d = scratch("to-check-stays");
    fs::write(d.join("src/z.log"), "password:\nabc7x\n").unwrap();
    let out = d.join("out");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("b.log"), "pwd:\nabc7x\n").unwrap();
    fs::write(out.join("z.log"), "secret:\nabc7x\n").unwrap();
    let pii = d.join("pii");
    let r = run(&[
        "strip",
        d.join("src").to_str().unwrap(),
        out.to_str().unwrap(),
        "--pii-dir",
        pii.to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(0));
    let want = [
        "b.log line 1: check after \"pwd",
        "z.log line 1: check after \"password",
    ];
    assert_eq!(listed(&text(&pii.join("report.json"))), want);
}

/// A copy written as records lists the places of the text mirror and no others, by the
/// number that the record holds (`n`, or `packet` for a capture).
#[test]
fn a_copy_written_as_records_lists_the_same_places() {
    let d = scratch("to-check-records");
    let w = |n: &str, b: &[u8]| fs::write(d.join("src").join(n), b).unwrap();
    let log = "ok\nPassword:\nabc7x\ntoken:\r\n- abc7x\r\nlogin=\n    abc7x\n\
        password=\"\" + \"abc7x\"\nPassword:\u{a0}abc7x\nuser:\n";
    w("app.log", log.as_bytes());
    // keys with nothing behind them
    let keys = ["user", "password", "token"].map(|k| format!("{k}:\n  from: vault\n"));
    w("settings.yaml", keys.concat().as_bytes());
    let packets = ["hello", "password=\"\" + abc7x", "hello"].map(String::from);
    w("net.pcap", &kinds::capture(&packets));

    let numbers = |places: &[String], file: &str| -> Vec<String> {
        let of_file = places.iter().filter(|p| p.starts_with(file));
        of_file
            .map(|p| p.split(" line ").nth(1).unwrap().to_string())
            .collect()
    };
    let mirror = listed(&strip(&d, "1").1);
    let want = [
        "2: password",
        "4: token",
        "6: login",
        "8: password",
        "9: password",
    ]
    .map(|p| p.replace(": ", ": check after \""));
    assert_eq!(numbers(&mirror, "app.log"), want);
    assert_eq!(mirror.len(), want.len() + 1, "{mirror:?}");
    for (more, ending) in [
        (["--out-format", "jsonl"], "jsonl"),
        (["--out-format", "csv"], "csv"),
        (["--profile", "llm"], "jsonl"),
    ] {
        let (one, json, _) = strip_with(&d, "1", &more);
        let (four, json4, _) = strip_with(&d, "4", &more);
        let places = listed(&json);
        assert_eq!((one.status.code(), four.status.code()), (Some(0), Some(0)));
        assert_eq!((listed(&json4), four.stderr), (places.clone(), one.stderr));
        let app = format!("app.log.{ending}");
        assert_eq!(numbers(&places, &app), want, "{more:?}");
        let packet = ["2: check after \"password"];
        assert_eq!(numbers(&places, "net.pcap"), packet, "{more:?}");
        assert_eq!(places.len(), want.len() + 1, "{more:?} {places:?}");
        let copy = text(&d.join("out").join(&app));
        if ending == "csv" {
            assert!(copy.contains("app.log,2,,Password:\r\napp.log,3,,abc7x\r\n"));
            continue;
        }
        // the line is that of the record file too, and `verify` finds the same places
        let line = copy.lines().nth(1).unwrap();
        assert!(line.contains("\"n\": 2,") && line.contains("Password:"));
        let v = run(&["verify", d.join("out").to_str().unwrap()]);
        assert_eq!(listed(&String::from_utf8_lossy(&v.stdout)), places);
    }
}

/// One line that a program writes many times takes no more than its share of the list.
#[test]
fn a_repeated_line_hides_no_other_file() {
    let d = scratch("to-check-repeated");
    let line = "{\"msg\":\"Enter password:\\nAttempt 2 of 3\"}\n";
    fs::write(d.join("src/app.log"), line.repeat(544)).unwrap();
    fs::write(d.join("src/z.log"), "Password:\nabc7x\n").unwrap();
    let (r, json, page) = strip(&d, "1");
    let (r4, json4, _) = strip(&d, "4");
    let places = listed(&json);
    assert_eq!(places.len(), 11);
    assert_eq!(places[9], "app.log line 10: check after \"password");
    assert_eq!(places[10], "z.log line 1: check after \"password");
    assert!(json.contains("\"app.log: 534 more places\""));
    assert!(page.contains("<li>app.log: 534 more places</li>"));
    assert!(page.contains("The places are listed under Warnings below."));
    assert_eq!((listed(&json4), &r4.stderr), (places, &r.stderr));
    assert!(json4.contains("\"app.log: 534 more places\""));
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(err.contains("warning: 545 place(s) to check"), "{err}");
    let most = "(at most 10 a file and 200 lines";
    assert!(err.contains(&format!("in the report {most})")), "{err}");
    let v = run(&["verify", d.join("out").to_str().unwrap()]);
    let err = String::from_utf8_lossy(&v.stderr);
    assert!(err.contains(&format!("in the summary {most}; after a key word")));
    assert!(err.contains("only with --map or --project)"), "{err}");
    // no stated limit says that a place which is listed stays without a word
    assert!(json.contains("is at most listed as a place to check. Two forms"));
    assert!(json.contains("is at most listed as a place to check. Three things"));
}
