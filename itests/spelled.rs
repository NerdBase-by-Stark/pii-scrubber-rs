//! Ruling R36, on the program as a whole: a known value is replaced where a text writes it
//! with JSON escapes or doubled quotes, in every kind of file, takes the value's own token,
//! and goes back as the same value. Ruling R37: a login or credential in escaped or doubled
//! quotes is found as in the decoded text. Ruling R38: so is a login after an escaped line
//! break or tab, and a basic authorization header that is a JSON key and value. Ruling R39: a
//! value hidden with escaped text after it is learned without that text. Ruling R40: so is
//! one with a sign after it that ends a sentence. Synthetic data only.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::Value;

#[path = "as_one.rs"]
mod as_one;
#[path = "kinds.rs"]
mod kinds;

use as_one::run;
use kinds::{capture, database, js, plain, tar, workbook};

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("spelled-{name}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("src")).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn said(r: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    )
}

fn put(d: &Path, name: &str, data: impl AsRef<[u8]>) {
    let p = d.join("src").join(name);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn read(p: &Path) -> String {
    fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Strip `d/src` into `d/out`, check that `scan` counts what `strip` replaced and that
/// `verify` finds the copy clean and the source not, and put the copy back into `d/back`.
#[track_caller]
fn round(d: &Path, more: &[&str]) {
    round_from(d, more, 10);
}

/// The same for a source that `verify` ends with `raw` for.
#[track_caller]
fn round_from(d: &Path, more: &[&str], raw: i32) {
    let (src, out, z) = (d.join("src"), d.join("out"), d.join("z"));
    let zone = ["--no-progress", "--pii-dir", s(&z)];
    let r = run(&[&["strip", s(&src), s(&out)], &zone[..], more].concat());
    assert_eq!(r.status.code(), Some(0), "{}", said(&r));
    let map = match more.iter().position(|a| *a == "--project") {
        Some(i) => Path::new(more[i + 1]).join("map.json"),
        None => z.join("decode.json"),
    };
    let sum: Value = serde_json::from_slice(&r.stdout).unwrap();
    let common: Vec<&str> = more
        .chunks(2)
        .filter(|c| c[0] != "--project" && c[0] != "--out-format")
        .flatten()
        .copied()
        .collect();
    let zone2 = d.join("z2");
    let scan = run(&[
        &["scan", s(&src), "--no-progress", "--pii-dir", s(&zone2)],
        &common[..],
    ]
    .concat());
    let counted: Value = serde_json::from_slice(&scan.stdout).unwrap();
    if !more.contains(&"--project") {
        assert_eq!(
            counted["would_replace"],
            sum["replacements"],
            "{}",
            said(&scan)
        );
    }
    // the allowlist counts for the check too
    let conf: Vec<&str> = more
        .chunks(2)
        .filter(|c| c[0] == "--config")
        .flatten()
        .copied()
        .collect();
    let check = |t: &Path| {
        let verify = ["verify", s(t), "--no-progress", "--map", s(&map)];
        run(&[&verify[..], &conf].concat())
    };
    let v = check(&out);
    assert_eq!(v.status.code(), Some(0), "{}", said(&v));
    assert_eq!(check(&src).status.code(), Some(raw));
    let b = run(&["reverse", s(&out), s(&d.join("back")), "--map", s(&map)]);
    assert_eq!(b.status.code(), Some(0), "{}", said(&b));
}

/// Every spelling of one level a value is tried in.
fn spellings(v: &str) -> Vec<String> {
    vec![
        plain(v),
        plain(v).replace('/', "\\/"),
        js(v, &|c| !c.is_ascii(), false),
        js(v, &|c| !c.is_ascii(), true),
        js(v, &|_| true, false),
        js(v, &|c| c == v.chars().nth(1).unwrap(), true),
        // a string of a string
        plain(&plain(v)),
        plain(&js(v, &|_| true, true)),
    ]
}

/// Values with everything JSON escapes, and none; the denylist makes them known.
const VALUES: [&str; 6] = [
    "CORP\\jdoe77",
    "J\u{fc}rgen \u{c9}toile",
    "team-\u{1F600}-red",
    "say \"hi\" a/b\\c",
    "https://srv7.example.org/u/ann?q=1",
    "PlainQuillon",
];

fn denylist(d: &Path, values: &[&str]) -> String {
    let p = d.join("c.toml");
    let list: Vec<String> = values.iter().map(|v| format!("\"{}\"", plain(v))).collect();
    fs::write(&p, format!("denylist = [{}]\n", list.join(", "))).unwrap();
    s(&p).to_string()
}

#[test]
fn a_login_in_a_line_of_json_in_a_log_takes_its_own_token_and_goes_back() {
    let d = scratch("probe");
    let text =
        "user=\"CORP\\jdoe77\"\n{\"u\":\"CORP\\\\jdoe77\",\"m\":\"x\"}\nplain CORP\\jdoe77 end\n";
    put(&d, "app.log", text);
    round(&d, &[]);
    assert_eq!(
        read(&d.join("out/app.log")),
        "user=\"<LOGIN_1>\"\n{\"u\":\"<LOGIN_1>\",\"m\":\"x\"}\nplain <LOGIN_1> end\n"
    );
    assert_eq!(read(&d.join("back/app.log")), text);
}

#[test]
fn every_spelling_is_replaced_in_every_kind_of_file() {
    for (k, v) in VALUES.iter().enumerate() {
        let d = scratch(&format!("kinds-{k}"));
        put(&d, "0.log", format!("here is {v} once\n"));
        let all = spellings(v);
        let mut lines = String::new();
        for (n, t) in all.iter().enumerate() {
            lines.push_str(&format!(
                "12:00:0{n} INFO {{\"n\":{n},\"u\":\"{t}\",\"e\":\"\"}}\n"
            ));
        }
        put(&d, "a.log", &lines);
        put(&d, "noending", &lines);
        // UTF-16 with a mark, and a compressed file
        let mut wide = vec![0xFF, 0xFE];
        wide.extend(lines.encode_utf16().flat_map(u16::to_le_bytes));
        put(&d, "w.log", wide);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(lines.as_bytes()).unwrap();
        put(&d, "g.log.gz", gz.finish().unwrap());
        // cells, whose quotes are doubled around the JSON
        let mut csv = String::from("n,doc\n");
        for (n, t) in all.iter().enumerate() {
            csv.push_str(&format!(
                "{n},\"{{\"\"u\"\":\"\"{}\"\"}}\"\n",
                t.replace('"', "\"\"")
            ));
        }
        put(&d, "c.csv", &csv);
        put(&d, "c.txt", &csv);
        // a string in a string in JSON
        let mut nested = String::new();
        for t in &all {
            nested.push_str(&format!(
                "{}\n",
                serde_json::json!({"m": format!("{{\"u\":\"{t}\"}}")})
            ));
        }
        put(&d, "j.jsonl", &nested);
        put(&d, "j.log", &nested);
        put(
            &d,
            "sub/members.tar",
            tar(&[
                ("in/a.log", lines.as_bytes()),
                ("j.jsonl", nested.as_bytes()),
            ]),
        );
        put(&d, "cap.pcap", capture(&all));
        database(&d.join("src/rows.db"), &all);
        put(&d, "book.xlsx", workbook(&all));

        let cfg = denylist(&d, &[v]);
        round(&d, &["--config", &cfg]);
        let token = "<DENY_1>";
        let out = d.join("out");
        assert_eq!(
            read(&out.join("0.log")),
            format!("here is {token} once\n"),
            "{v}"
        );
        let mut files = 0;
        for p in walk(&out) {
            let bytes = fs::read(&p).unwrap();
            let text = if bytes.starts_with(&[0xFF, 0xFE]) {
                let u: Vec<u16> = bytes[2..]
                    .chunks(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16(&u).unwrap()
            } else if s(&p).ends_with(".gz") {
                let mut t = String::new();
                std::io::Read::read_to_string(
                    &mut flate2::read::GzDecoder::new(&bytes[..]),
                    &mut t,
                )
                .unwrap();
                t
            } else {
                String::from_utf8_lossy(&bytes).into_owned()
            };
            let want = if s(&p).ends_with("0.log") {
                1
            } else if s(&p).ends_with(".tar") {
                2 * all.len()
            } else {
                all.len()
            };
            assert_eq!(
                text.matches(token).count(),
                want,
                "{v} in {}: {text}",
                p.display()
            );
            files += 1;
        }
        assert_eq!(files, 13);
        // the lines are still JSON, and read as the value, after strip and after reverse
        for (dir, want) in [("out", token), ("back", *v)] {
            let doc = |l: &str| -> Value {
                let at = l.find('{').unwrap();
                serde_json::from_str(&l[at..]).unwrap_or_else(|e| panic!("{dir}: {e}: {l}"))
            };
            let lines = read(&d.join(dir).join("a.log"));
            assert_eq!(lines.lines().count(), all.len());
            for (n, l) in lines.lines().enumerate() {
                let mut got = doc(l)["u"].as_str().unwrap().to_string();
                if n >= 6 && dir == "back" {
                    // written as a string of a string, but not in one: it reads as the
                    // value either way
                    got = match serde_json::from_str::<String>(&format!("\"{got}\"")) {
                        Ok(x) if got != *v => x,
                        _ => got,
                    };
                }
                assert_eq!(got, want, "{dir}: {l}");
            }
            for name in ["j.jsonl", "j.log"] {
                for l in read(&d.join(dir).join(name)).lines() {
                    let inner = doc(l)["m"].as_str().unwrap().to_string();
                    let got = doc(&inner)["u"].as_str().unwrap().to_string();
                    let again = serde_json::from_str::<String>(&format!("\"{got}\""));
                    assert!(
                        got == want || again.is_ok_and(|x| x == want),
                        "{dir}/{name}: {l}"
                    );
                }
            }
            let mut rows = csv::ReaderBuilder::new()
                .from_path(d.join(dir).join("c.csv"))
                .unwrap();
            for r in rows.records() {
                let inner = r.unwrap()[1].to_string();
                doc(&inner);
            }
        }
    }
}

#[test]
fn a_value_is_known_in_other_spellings_whatever_taught_it() {
    let d = scratch("sources");
    // each: how the value is met, and its spelling in the JSON line of another file. The
    // JSON comes first in walk order, in the middle and last.
    let known = [
        (
            "mail J\u{fc}rgen ann.q7@example.org ok",
            "ann.q7@example.org",
            "\\u0061nn.q7\\u0040example.org",
        ),
        (
            "get https://srv7.example.org/u/ann?q=1 ok",
            "https://srv7.example.org/u/ann?q=1",
            "https:\\/\\/srv7.example.org\\/u\\/ann?q=1",
        ),
        ("peer 10.44.5.9 up", "10.44.5.9", "\\u0031\\u0030.44.5.9"),
        (
            "mac 02:aa:bb:cc:01:13 up",
            "02:aa:bb:cc:01:13",
            "02\\u003aAA\\u003abb:cc:01:13",
        ),
        ("login=CORP\\jdoe77 ok", "CORP\\jdoe77", "corp\\\\JDOE77"),
        (
            "site Depot \"North\" ok",
            "Depot \"North\"",
            "Depot \\\"North\\\"",
        ),
    ];
    let line = |t: &str| format!("{{\"id\": 7, \"v\": \"a {t} b\"}}\n");
    for (n, (clear, _, spelled)) in known.iter().enumerate() {
        put(&d, &format!("a{n}.log"), line(spelled));
        put(&d, &format!("b{n}.log"), format!("{clear}\n"));
        put(&d, &format!("c{n}.log"), line(spelled));
    }
    let ents = d.join("ents.csv");
    fs::write(
        &ents,
        "id,label,identifiers\n1,SITE,\"Depot \"\"North\"\"\"\n",
    )
    .unwrap();
    round(&d, &["--entities", s(&ents)]);
    for (n, (_, value, _)) in known.iter().enumerate() {
        let b = read(&d.join(format!("out/b{n}.log")));
        let token = b[b.rfind('<').unwrap()..=b.rfind('>').unwrap()].to_string();
        for f in ["a", "c"] {
            assert_eq!(
                read(&d.join(format!("out/{f}{n}.log"))),
                line(&token),
                "{value}"
            );
            let back = read(&d.join(format!("back/{f}{n}.log")));
            let doc: Value = serde_json::from_str(&back).unwrap();
            // the first spelling met is the one that goes back: a MAC in another case
            let got = doc["v"].as_str().unwrap();
            assert!(got.eq_ignore_ascii_case(&format!("a {value} b")), "{back}");
        }
    }
    // an entity and a denylist word that no file holds as it is
    let d = scratch("sources-only-spelled");
    put(&d, "a.log", line("Depot \\u0022North\\u0022"));
    put(&d, "b.log", line("K\\u00f6nig\\\\Q"));
    let ents = d.join("ents.csv");
    fs::write(
        &ents,
        "id,label,identifiers\n1,SITE,\"Depot \"\"North\"\"\"\n",
    )
    .unwrap();
    let cfg = denylist(&d, &["K\u{f6}nig\\Q"]);
    let z = d.join("z");
    let (src, out) = (d.join("src"), d.join("out"));
    let mut args = vec![
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--pii-dir",
        s(&z),
    ];
    args.extend(["--config", &cfg, "--entities", s(&ents)]);
    let r = run(&args);
    assert_eq!(r.status.code(), Some(0), "{}", said(&r));
    assert!(
        read(&d.join("out/a.log")).contains("a <DEV0001."),
        "{}",
        read(&d.join("out/a.log"))
    );
    assert_eq!(read(&d.join("out/b.log")), line("<DENY_1>"));
    assert!(read(&z.join("decode.json")).contains("\"K\u{f6}nig\\\\Q\""));
}

#[test]
fn an_earlier_vault_knows_its_values_in_every_spelling() {
    let d = scratch("vault");
    let vault = d.join("vault");
    put(
        &d,
        "a.log",
        "login=CORP\\jdoe77 at https://srv7.example.org/u/ann ok\n",
    );
    round(&d, &["--project", s(&vault)]);
    for x in ["src", "out", "back", "z", "z2"] {
        fs::remove_dir_all(d.join(x)).unwrap();
    }
    let text = "{\"u\":\"CORP\\\\jdoe77\",\"at\":\"https:\\/\\/srv7.example.org\\/u\\/ann\"}\n";
    put(&d, "CORP\\\\jdoe77.log", text);
    round(&d, &["--project", s(&vault)]);
    let out = walk(&d.join("out"));
    assert!(s(&out[0]).ends_with("/{LOGIN_1}.log"), "{out:?}");
    assert_eq!(read(&out[0]), "{\"u\":\"<LOGIN_1>\",\"at\":\"<URL_1>\"}\n");
}

#[test]
fn a_letter_of_an_escape_is_not_part_of_the_value_beside_it() {
    let d = scratch("beside");
    put(
        &d,
        "0.log",
        "login=CORP\\jdoe77 login=ewald5 mail ann.q7@example.org\n",
    );
    let cases = [
        // after \n, \t and a letter written as an escape: a whole token, or not one
        (
            r#"{"m":"hi\nCORP\\jdoe77\tewald5\r\nann.q7@example.org\u0021"}"#,
            r#"{"m":"hi\n<LOGIN_1>\t<LOGIN_2>\r\n<EMAIL_1>\u0021"}"#,
        ),
        (
            r#"{"m":"\u0041ewald5 ewald5\u0020x"}"#,
            r#"{"m":"\u0041ewald5 <LOGIN_2>\u0020x"}"#,
        ),
        (
            r#"{"m":"{\"k\":\"a\\newald5\"}"}"#,
            r#"{"m":"{\"k\":\"a\\n<LOGIN_2>\"}"}"#,
        ),
        // not JSON, the same escapes
        (r"msg=hi\newald5 ok", r"msg=hi\n<LOGIN_2> ok"),
        // Windows paths: a known value may stand after `\n`, so it is hidden, and all
        // else stays as it is
        (
            r"open C:\new\temp\ann C:\newald5\x D:\tmp\newald5 C:\Users2\ewald55",
            r"open C:\new\temp\ann C:\n<LOGIN_2>\x D:\tmp\n<LOGIN_2> C:\Users2\ewald55",
        ),
        (r"open C:\ewald5\x", r"open C:\<LOGIN_2>\x"),
        (
            r#"{"p":"C:\\newald5\\ewald5"}"#,
            r#"{"p":"C:\\n<LOGIN_2>\\<LOGIN_2>"}"#,
        ),
        (r"\x \u12 \ewald \\", r"\x \u12 \ewald \\"),
    ];
    for (n, (text, _)) in cases.iter().enumerate() {
        put(&d, &format!("{n}x.log"), format!("{text}\n"));
    }
    round(&d, &[]);
    for (n, (text, want)) in cases.iter().enumerate() {
        assert_eq!(read(&d.join(format!("out/{n}x.log"))), format!("{want}\n"));
        assert_eq!(read(&d.join(format!("back/{n}x.log"))), format!("{text}\n"));
    }
}

#[test]
fn a_detector_that_reads_the_text_as_written_does_not_take_an_escape_for_text() {
    let d = scratch("detectors");
    put(
        &d,
        "0.log",
        "mail ann.q7@example.org peer 10.44.5.9 get https://srv7.example.org/u/ann?q=1 ok\n",
    );
    let cases = [
        // a URL runs up to white space: here to the escape that gives it
        (
            r#"{"m":"https://srv7.example.org/u/ann?q=1\nann.q7@example.org"}"#,
            r#"{"m":"<URL_1>\n<EMAIL_1>"}"#,
        ),
        (
            r#"{"m":"{\"u\":\"https:\\/\\/srv7.example.org\\/u\\/ann?q=1\\u000a10.44.5.9\"}"}"#,
            r#"{"m":"{\"u\":\"<URL_1>\\u000a<IP_1>\"}"}"#,
        ),
        // the escapes of a URL are read where nothing shows JSON
        (
            r"at https://srv7.example.org\/u\\/ann?q=1\u003b ok",
            r"at <URL_1>\u003b ok",
        ),
        // the letter of an escape, itself written with escapes
        (
            r#"{"m":"{\"k\":\"a\u005C\u0074ann.q7@example.org\"}"}"#,
            r#"{"m":"{\"k\":\"a\u005C\u0074<EMAIL_1>\"}"}"#,
        ),
        (
            r#"{"m":"{\"k\":\"a\u005Ctann.q7@example.org\"}"}"#,
            r#"{"m":"{\"k\":\"a\u005Ct<EMAIL_1>\"}"}"#,
        ),
        // a path ends at a space, however that is written
        (
            r"at C:\new\temp\u0020x\n10.44.5.9; ok",
            r"at C:\new\temp\u0020x\n<IP_1>; ok",
        ),
    ];
    for (n, (text, _)) in cases.iter().enumerate() {
        put(&d, &format!("{n}x.log"), format!("{text}\n"));
    }
    round(&d, &[]);
    for (n, (_, want)) in cases.iter().enumerate() {
        assert_eq!(read(&d.join(format!("out/{n}x.log"))), format!("{want}\n"));
    }
}

#[test]
fn a_known_value_is_hidden_when_any_reading_of_the_text_before_it_makes_it_whole() {
    // the letter after the backslash may be a path's or an escape's: nobody can tell
    let d = scratch("any-reading");
    put(
        &d,
        "teach.log",
        "user=\"CORP\\jdoe77\"\nlogin=jdoe88\nlogin=CORP\\bob5\n",
    );
    let cases = [
        // JSON, JSON in a JSON string, and both with their quotes doubled in a log
        (r#"{"t": "B:\njdoe88"}"#, r#"{"t": "B:\n<LOGIN_2>"}"#),
        (r#"{"t": "B:\nCORP\\jdoe77"}"#, r#"{"t": "B:\n<LOGIN_1>"}"#),
        (
            r#"{"o": "{\"t\": \"B:\\njdoe88\"}"}"#,
            r#"{"o": "{\"t\": \"B:\\n<LOGIN_2>\"}"}"#,
        ),
        (
            r#"{"o": "{\"t\": \"B:\\nCORP\\\\jdoe77\"}"}"#,
            r#"{"o": "{\"t\": \"B:\\n<LOGIN_1>\"}"}"#,
        ),
        (
            r#"1,"{""t"": ""B:\njdoe88""}""#,
            r#"1,"{""t"": ""B:\n<LOGIN_2>""}""#,
        ),
        (
            r#"1,"{""t"": ""B:\nCORP\\jdoe77""}""#,
            r#"1,"{""t"": ""B:\n<LOGIN_1>""}""#,
        ),
        // a log that escapes line ends and tabs and nothing else, so no one reading of the
        // whole text shows the value after its escape
        (r"at B:\nCORP\bob5 ok", r"at B:\n<LOGIN_3> ok"),
        (r"C:\new\temp\tCORP\bob5", r"C:\new\temp\t<LOGIN_3>"),
        (r"a\\u000aCORP\bob5", r"a\\u000a<LOGIN_3>"),
        (r"a\u005cnCORP\bob5", r"a\u005cn<LOGIN_3>"),
        // a letter that no escape gives is the value's neighbour
        (
            r"C:\dir\xjdoe88 \u0041jdoe88",
            r"C:\dir\xjdoe88 \u0041jdoe88",
        ),
        // paths with no known value in them stay as they are
        (
            r"C:\new\temp\readme.txt D:\backup\files\nightly \\srv\tools",
            r"C:\new\temp\readme.txt D:\backup\files\nightly \\srv\tools",
        ),
    ];
    for (n, (text, _)) in cases.iter().enumerate() {
        put(&d, &format!("{n}x.log"), format!("{text}\n"));
    }
    put(
        &d,
        "t.csv",
        "id,j\n1,\"{\"\"t\"\": \"\"B:\\njdoe88\"\"}\"\n",
    );
    round(&d, &[]);
    for (n, (_, want)) in cases.iter().enumerate() {
        assert_eq!(read(&d.join(format!("out/{n}x.log"))), format!("{want}\n"));
    }
    assert_eq!(
        read(&d.join("out/t.csv")),
        "id,j\n1,\"{\"\"t\"\": \"\"B:\\n<LOGIN_2>\"\"}\"\n"
    );
}

#[test]
fn a_quote_with_blanks_round_it_is_found_doubled() {
    let d = scratch("lone-quote");
    put(
        &d,
        "a.log",
        "Rack 5 \" A\n\"x Rack 5 \"\" A\",\"\"\n{\"a\":\"\",\"b\":\"Rack 5 \\\" A\"}\n",
    );
    round(&d, &["--config", &denylist(&d, &["Rack 5 \" A"])]);
    assert_eq!(
        read(&d.join("out/a.log")),
        "<DENY_1>\n\"x <DENY_1>\",\"\"\n{\"a\":\"\",\"b\":\"<DENY_1>\"}\n"
    );
}

#[test]
fn a_quote_that_opens_or_closes_the_string_around_a_value_is_not_part_of_it() {
    // values that end or begin with a quote or a backslash, at the end or start of a string
    let d = scratch("string-quotes");
    let [north, quill, lobby] = ["Depot \"North\"", "\"Quill\" stores", "Lobby 55\""];
    let media = "D:\\media\\";
    let wants = ["<DENY_1>", "<DENY_2>", "<DENY_3>", "<DENY_4>"];
    let doubled = |t: &str| t.replace('"', "\"\"");
    // a document as a string of another
    let nest = |j: &str| format!(r#"{{"o": "{}"}}"#, plain(j));
    let mut cases: Vec<(String, String, bool)> = Vec::new();
    for (v, t) in [north, quill, lobby, media].into_iter().zip(wants) {
        for (before, after) in [("", ""), ("at ", ""), ("", " now"), ("at ", " now")] {
            let doc = |v: &str| format!(r#"{{"k": 6, "room": "{before}{v}{after}", "ok": true}}"#);
            let list = |v: &str| format!(r#"["{before}{v}{after}","",", x"]"#);
            for wrap in [&doc as &dyn Fn(&str) -> String, &list] {
                let (json, copy) = (wrap(&plain(v)), wrap(t));
                // as it stands, in one and two JSON strings, and in a quoted CSV cell
                let two = |j: &str| nest(&nest(j));
                cases.push((nest(&json), nest(&copy), true));
                cases.push((two(&json), two(&copy), true));
                let row = |j: &str| format!("7,\"{}\",x", doubled(j));
                cases.push((row(&json), row(&copy), false));
                let deep = |j: &str| row(&nest(j));
                cases.push((deep(&json), deep(&copy), false));
                cases.push((json, copy, true));
            }
            // a CSV cell, by itself and in a JSON string
            let cell = |v: &str| format!("8,\"{before}{v}{after}\",x");
            cases.push((cell(&doubled(v)), cell(t), false));
            cases.push((nest(&cell(&doubled(v))), nest(&cell(t)), false));
        }
    }
    // the quote or backslash before or after the value is the text's own
    for (text, copy) in [
        (r#"name="Lobby 55"" id="x""#, r#"name="<DENY_3>" id="x""#),
        (r#"a="b" name=""Quill" stores""#, r#"a="b" name="<DENY_2>""#),
        (r#"in C:\new\"Quill" stores"#, r"in C:\new\<DENY_2>"),
        (r"raw=D:\media\\tx", r"raw=<DENY_4>\tx"),
    ] {
        cases.push((text.into(), copy.into(), true));
    }
    for (n, (text, _, _)) in cases.iter().enumerate() {
        put(&d, &format!("{n:03}.log"), format!("{text}\n"));
    }
    round(
        &d,
        &["--config", &denylist(&d, &[north, quill, lobby, media])],
    );
    for (n, (text, want, whole)) in cases.iter().enumerate() {
        let copy = read(&d.join(format!("out/{n:03}.log")));
        assert_eq!(copy, format!("{want}\n"), "{text}");
        if *whole {
            let back = read(&d.join(format!("back/{n:03}.log")));
            match serde_json::from_str::<Value>(text) {
                Ok(json) => assert_eq!(serde_json::from_str::<Value>(&back).unwrap(), json),
                Err(_) => assert_eq!(back, format!("{text}\n")),
            }
        }
    }
}

#[test]
fn a_document_in_a_field_keeps_the_quotes_around_a_value() {
    let d = scratch("field-quotes");
    let inner = r#"{"d": "Lobby 55\"", "e": "\"Quill\" stores"}"#;
    let doc = format!(r#"{{"o": "{}", "n": "Lobby 55\""}}"#, plain(inner));
    put(&d, "a.json", format!("{doc}\n"));
    put(&d, "a.jsonl", format!("{doc}\n{doc}\n"));
    let cell = inner.replace('"', "\"\"");
    let table = format!("id,j\n1,\"{cell}\"\n");
    put(&d, "t.csv", &table);
    database(&d.join("src/t.db"), &[inner.to_string()]);
    let list = denylist(&d, &["Lobby 55\"", "\"Quill\" stores"]);
    round(&d, &["--config", &list]);
    let kept = |t: &str| {
        let v: Value = serde_json::from_str(t).unwrap();
        assert_eq!(v["n"], "<DENY_1>", "{t}");
        let o: Value = serde_json::from_str(v["o"].as_str().unwrap()).unwrap();
        assert_eq!((&o["d"], &o["e"]), (&"<DENY_1>".into(), &"<DENY_2>".into()));
    };
    kept(&read(&d.join("out/a.json")));
    read(&d.join("out/a.jsonl")).lines().for_each(kept);
    let want = r#""{""d"": ""<DENY_1>"", ""e"": ""<DENY_2>""}""#;
    for f in ["t.csv", "t.db.txt"] {
        let t = read(&d.join("out").join(f));
        assert!(t.contains(want), "{f}: {t}");
    }
    let json = |p: &str| serde_json::from_str::<Value>(&read(&d.join(p))).unwrap();
    assert_eq!(json("back/a.json"), json("src/a.json"));
    assert_eq!(read(&d.join("back/t.csv")), table);
}

#[test]
fn a_detected_value_with_ordinary_characters_as_escapes_is_taken_whole() {
    let values = [
        ("anna.berg@example.org", "<EMAIL_1>"),
        ("bob.new2@example.org", "<EMAIL_2>"),
        ("10.44.5.9", "<IP_1>"),
        ("02:aa:bb:cc:01:13", "<MAC_1>"),
        ("https://srv7.example.org/u/ann?q=1&b=2", "<URL_1>"),
        ("srv-b4.example.com", "<HOST_1>"),
    ];
    let one = |v: &str, k: usize| {
        let mut out = String::new();
        for (i, c) in v.char_indices() {
            if i == k {
                out.push_str(&format!("\\u{:04x}", c as u32));
            } else {
                out.push(c);
            }
        }
        out
    };
    // each file has its values once only, so nothing but the detector shows them
    for (n, (v, token)) in values.iter().enumerate() {
        let mut spelled: Vec<String> = [0, 1, v.len() / 2, v.len() - 2, v.len() - 1]
            .iter()
            .map(|&k| one(v, k))
            .collect();
        spelled.push(js(v, &|_| true, true));
        for (k, t) in spelled.iter().enumerate() {
            let d = scratch(&format!("ordinary-{n}-{k}"));
            let nested = serde_json::json!({ "o": format!("{{\"m\":\"x {t} y\"}}") });
            let files = [
                ("a.log", format!("{{\"m\":\"x {t} y\"}}\n")),
                ("b.log", format!("{nested}\n")),
                ("c.log", format!("1,\"{{\"\"m\"\": \"\"x {t} y\"\"}}\"\n")),
                ("d.log", format!("msg=x {t} y\n")),
                ("e.log", format!("plain {v} y\n")),
            ];
            for (name, text) in &files {
                put(&d, name, text);
            }
            round(&d, &[]);
            let token = token.replace(|c: char| c.is_ascii_digit(), "1");
            for (name, text) in &files {
                let mut want =
                    text.replace(&serde_json::json!(t).to_string().replace('"', ""), &token);
                want = want.replace(t, &token).replace(v, &token);
                assert_eq!(
                    read(&d.join("out").join(name)),
                    want,
                    "{v} as {t} in {name}"
                );
            }
            let map: Value = serde_json::from_str(&read(&d.join("z/decode.json"))).unwrap();
            assert_eq!(map.as_object().unwrap().len(), 1, "{map}");
        }
    }
}

#[test]
fn an_escape_ends_a_detected_value_only_when_what_it_gives_does() {
    let d = scratch("ends");
    let cases = [
        // `/` is one character of a token, a header and a home folder
        (
            r#"{"h":"Authorization: Bearer abcd1234\/efgh+x\u003d"}"#,
            r#"{"h":"Authorization: Bearer <BEARER_1>"}"#,
        ),
        (
            r#"{"p":"\/home\/ren\u00e9e\/x"}"#,
            r#"{"p":"\/home\/<WINUSER_1>\/x"}"#,
        ),
        // these are not part of the value beside them
        (
            r#"{"m":"\u003cuma.k@example.org\u003e"}"#,
            r#"{"m":"\u003c<EMAIL_1>\u003e"}"#,
        ),
        // the key and its sign may be written so too
        (
            r#"{"m":"log\u0069n\u003dzed_4 on"}"#,
            r#"{"m":"log\u0069n\u003d<LOGIN_1> on"}"#,
        ),
        // a drive's backslash before the value, which begins with the letter of an escape
        (
            r#"{"m":"C:\\ned\u002ek@example.org"}"#,
            r#"{"m":"C:\\<EMAIL_2>"}"#,
        ),
        // the quoted value goes on past a line break written in it
        (
            r#"{"password":"x\u0041b\ncd9 e"}"#,
            r#"{"password":"<SECRET_1>"}"#,
        ),
        // the reading that shows JSON says where an unquoted value ends
        (
            r#"{"m":"login=n\u0065d_7\nINFO on"}"#,
            r#"{"m":"login=<LOGIN_2>\nINFO on"}"#,
        ),
        (r"INFO https://srv9.example.org\/a\r\n", r"INFO <URL_1>\r\n"),
        (
            r"msg=(https://srv\u0039.example.org/a\u0029\u0020on",
            r"msg=(<URL_1>\u0029\u0020on",
        ),
    ];
    for (n, (text, _)) in cases.iter().enumerate() {
        put(&d, &format!("{n}x.log"), format!("{text}\n"));
    }
    round(&d, &[]);
    for (n, (_, want)) in cases.iter().enumerate() {
        assert_eq!(read(&d.join(format!("out/{n}x.log"))), format!("{want}\n"));
    }
}

/// `text` in a log as one and two levels of JSON, as a CSV cell that holds JSON, and as it is.
fn in_logs(text: &str) -> [(&'static str, String); 4] {
    let one = format!("{{\"m\":\"{text}\"}}");
    let two = format!("{{\"o\":\"{}\"}}", plain(&one));
    let cell = format!("1,\"{}\"", one.replace('"', "\"\""));
    [
        ("json1", one),
        ("json2", two),
        ("cell", cell),
        ("log", text.to_string()),
    ]
}

/// The document of a line of `in_logs`, with the one in its string read too.
fn document(kind: &str, line: &str) -> Value {
    let json = |t: &str| serde_json::from_str::<Value>(t).unwrap_or_else(|e| panic!("{t}: {e}"));
    match kind {
        "json1" => json(line),
        "json2" => json(json(line)["o"].as_str().unwrap()),
        "cell" => json(&line[3..line.len() - 1].replace("\"\"", "\"")),
        _ => Value::Null,
    }
}

/// Strip, verify and reverse each text in each kind of log and compare the line in the copy.
/// In a text and its copy `#` stands for what makes its values its own.
#[track_caller]
fn copies(name: &str, cases: &[(String, String)]) {
    let d = scratch(name);
    let mut lines = Vec::new();
    for (n, (text, want)) in cases.iter().enumerate() {
        let wanted = in_logs(want);
        for ((kind, line), (_, want)) in in_logs(text).into_iter().zip(wanted) {
            let line = line.replace('#', &format!("{n}{kind}"));
            let file = format!("{n}{kind}.log");
            put(&d, &file, format!("{line}\n"));
            lines.push((file, kind, line, want));
        }
    }
    round(&d, &[]);
    let number = regex::Regex::new("_[0-9]+>").unwrap();
    for (file, kind, line, want) in lines {
        let copy = read(&d.join("out").join(&file));
        assert_eq!(number.replace_all(copy.trim_end(), ">"), want, "{line}");
        document(kind, copy.trim_end());
        let back = read(&d.join("back").join(&file));
        assert_eq!(
            document(kind, back.trim_end()),
            document(kind, &line),
            "{line}"
        );
    }
}

#[test]
fn what_follows_an_escaped_delimiter_in_a_password_or_login_stays_hidden() {
    let mut cases = Vec::new();
    let mut add = |text: String, want: String| cases.push((text, want));
    for c in "&,;<>')]}{[|\"".chars() {
        let e = format!("\\u{:04x}", c as u32);
        for (key, token) in [
            ("password=", "<SECRET>"),
            ("login=", "<LOGIN>"),
            ("passw\\u006frd=", "<SECRET>"),
            ("login\\u003d", "<LOGIN>"),
        ] {
            for value in [
                format!("Qab#{e}Zcd#"),
                format!("Qab#{e}Zcd#{e}Mfg#"),
                format!("Qab#{e}Zcd#\\u002cMfg#"),
                format!("Qab#{e}\\u003bZcd#"),
            ] {
                add(format!("x {key}{value} y"), format!("x {key}{token} y"));
            }
        }
    }
    // a quote written `\"` that does not close a string
    for (key, token) in [("password=", "<SECRET>"), ("login=", "<LOGIN>")] {
        add(
            format!("x {key}Qab#\\\"Zcd# y"),
            format!("x {key}{token} y"),
        );
    }
    copies("delimiter", &cases);

    let d = scratch("delimiter-ends");
    let cases = [
        // white space and control characters end a value
        (
            r#"{"m":"password=Qab7\u0026Zcd9\u0020on"}"#,
            r#"{"m":"password=<SECRET_1>\u0020on"}"#,
        ),
        (
            r#"{"m":"login=Qab8\u003bZcd8\non"}"#,
            r#"{"m":"login=<LOGIN_1>\non"}"#,
        ),
        // a delimiter at either end is not part of it; the parts before an escape have the
        // tokens between (R39)
        (
            r#"{"m":"(password=Qab6\u0029\u002c on"}"#,
            r#"{"m":"(password=<SECRET_3>\u0029\u002c on"}"#,
        ),
        (
            r#"{"m":"login=\u0026Zcd5 on"}"#,
            r#"{"m":"login=\u0026<LOGIN_3> on"}"#,
        ),
        // `\"` closes the string here
        (
            r#"{"m":"{\"q\":\"password=Qab4\",\"n\":\"on\"}"}"#,
            r#"{"m":"{\"q\":\"password=<SECRET_4>\",\"n\":\"on\"}"}"#,
        ),
        (
            r#"{"o":"{\"m\":\"{\\\"q\\\":\\\"login=Qab3\\\",\\\"n\\\":1}\"}"}"#,
            r#"{"o":"{\"m\":\"{\\\"q\\\":\\\"login=<LOGIN_4>\\\",\\\"n\\\":1}\"}"}"#,
        ),
    ];
    for (n, (text, _)) in cases.iter().enumerate() {
        put(&d, &format!("{n}.log"), format!("{text}\n"));
    }
    round(&d, &[]);
    for (n, (text, want)) in cases.iter().enumerate() {
        assert_eq!(read(&d.join(format!("out/{n}.log"))), format!("{want}\n"));
        let back = read(&d.join(format!("back/{n}.log")));
        assert_eq!(document("json1", back.trim_end()), document("json1", text));
    }
}

#[test]
fn the_rest_of_a_url_after_an_escaped_closing_character_stays_hidden() {
    let mut cases = Vec::new();
    for c in "')]}".chars() {
        let e = format!("\\u{:04x}", c as u32);
        for rest in [
            "/u/Zcd#",
            "?lang=Zcd#",
            "/u?a=1&lang=Zcd#",
            ".Zcd#",
            &format!("/u{e}/Zcd#"),
            "/u\\u005d?lang=Zcd#",
        ] {
            cases.push((
                format!("x https://h#.example.org/a_(b{e}{rest} y"),
                "x <URL> y".to_string(),
            ));
        }
        // with nothing more of the URL after it, it is not part of it
        for rest in [" y", ". y", "\\u0020y", "\\u0022 y", "\\u003cb y"] {
            cases.push((
                format!("x https://h#.example.org/a{e}{rest}"),
                format!("x <URL>{e}{rest}"),
            ));
        }
    }
    // white space, control characters, double quotes and `<` `>` end a URL
    for c in " \t\n\u{1}\"<>".chars() {
        let e = format!("\\u{:04x}", c as u32);
        cases.push((
            format!("x https://h#.example.org/a{e}on y"),
            format!("x <URL>{e}on y"),
        ));
    }
    copies("closing", &cases);
}

#[test]
fn a_string_in_a_document_is_read_again_with_every_known_value() {
    // the detector sees a part of the URL in the inner text; the file that teaches the
    // whole comes later
    let d = scratch("nested");
    put(
        &d,
        "a.json",
        "{\"m\": \"{\\\"u\\\": \\\"x\\\\nann.q7@example.org\\\", \\\"v\\\": \\\"https:\\\\/\\\\/srv7.example.org\\\\/u\\\"}\"}\n",
    );
    put(
        &d,
        "z.log",
        "mail ann.q7@example.org get https://srv7.example.org/u ok\n",
    );
    round(&d, &[]);
    let t = read(&d.join("out/a.json"));
    let doc: Value = serde_json::from_str(&t).unwrap();
    let inner: Value = serde_json::from_str(doc["m"].as_str().unwrap()).unwrap();
    let z = read(&d.join("out/z.log"));
    let token = |k: usize| z.split_whitespace().nth(k).unwrap();
    assert_eq!(inner["u"], format!("x\n{}", token(1)), "{t}");
    assert_eq!(inner["v"], token(3), "{t}");
}

#[test]
fn a_value_goes_back_as_the_place_it_stands_in_writes_it() {
    let d = scratch("back");
    let v = "Aster \"Vale\", x\\y";
    let files = [
        (
            "doc.txt",
            "{\n  \"n\": \"Aster \\\"Vale\\\", x\\\\y\",\n  \"k\": [1, \"z\"]\n}\n",
        ),
        (
            "doc.json",
            "{\n  \"n\": \"Aster \\\"Vale\\\", x\\\\y\"\n}\n",
        ),
        (
            "list.jsonl",
            "[\"Aster \\\"Vale\\\", x\\\\y\"]\n\"Aster \\\"Vale\\\", x\\\\y\"\n",
        ),
        (
            "t.csv",
            "a,b\n1,\"Aster \"\"Vale\"\", x\\y\"\n2,\"on Aster \"\"Vale\"\", x\\y; ok\"\n3,\"{\"\"n\"\": \"\"Aster \\\"\"Vale\\\"\", x\\\\y\"\"}\"\n",
        ),
        (
            "p.log",
            "say Aster \"Vale\", x\\y now\nn=\"Aster \"Vale\", x\\y\"\n",
        ),
    ];
    for (n, t) in files {
        put(&d, n, t);
    }
    round(&d, &["--config", &denylist(&d, &[v])]);
    for (n, t) in files {
        assert!(!read(&d.join("out").join(n)).contains("Vale"), "{n}");
        assert_eq!(read(&d.join("back").join(n)), t, "{n}");
        // a file by itself goes back as it does in its folder
        let one = d.join("one");
        let map = d.join("z/decode.json");
        let r = run(&[
            "reverse",
            s(&d.join("out").join(n)),
            s(&one),
            "--map",
            s(&map),
        ]);
        assert_eq!(r.status.code(), Some(0), "{}", said(&r));
        assert_eq!(read(&one), t, "{n}");
    }
}

#[test]
fn a_backslash_before_a_slash_or_a_u_in_a_value_goes_back_into_json() {
    let d = scratch("own-backslash");
    let conf = d.join("c.toml");
    fs::write(&conf, "denylist = ['Q\\/x', 'Zed\\u0041b']\n").unwrap();
    let files = [
        ("a.json", r#"{"x":"Q\\/x","y":"Zed\\u0041b"}"#),
        ("a.jsonl", r#"{"x":"Q\\/x","y":"Zed\\u0041b"}"#),
        (
            "b.json",
            r#"{"event":"logon","user":"CORP\\u1234567","host":"wks1"}"#,
        ),
        (
            "b.jsonl",
            r#"{"event":"logon","user":"CORP\\u1234567","host":"wks1"}"#,
        ),
    ];
    for (name, text) in files {
        put(&d, name, format!("{text}\n"));
    }
    round(&d, &["--config", s(&conf)]);
    let json = |t: &str| serde_json::from_str::<Value>(t).unwrap();
    for (name, text) in files {
        let copy = read(&d.join("out").join(name));
        assert!(!copy.contains("Zed") && !copy.contains("1234567"), "{copy}");
        assert_eq!(
            json(&read(&d.join("back").join(name))),
            json(text),
            "{name}"
        );
    }
}

#[test]
fn records_and_reconcile_keep_escaped_values_hidden() {
    for fmt in ["jsonl", "csv"] {
        let d = scratch(&format!("records-{fmt}"));
        put(
            &d,
            "a.log",
            "login=CORP\\jdoe77 ok\n{\"u\":\"CORP\\\\jdoe77\"}\n{\"m\":\"{\\\"u\\\":\\\"CORP\\\\\\\\jdoe77\\\"}\"}\n",
        );
        round(&d, &["--out-format", fmt]);
        let t = read(&d.join(format!("out/a.log.{fmt}")));
        assert_eq!(t.matches("<LOGIN_1>").count(), 3, "{t}");
    }
}

// ------------------------------------------------------------------ ruling R37

/// `text` as a string of a document, `times` over: `{"m":"..."}`.
fn wrapped(text: &str, times: usize) -> String {
    (0..times).fold(text.to_string(), |t, _| {
        serde_json::json!({ "m": t }).to_string()
    })
}

/// What `wrapped` was given.
fn unwrapped(line: &str, times: usize) -> String {
    (0..times).fold(line.to_string(), |t, _| {
        let doc: Value = serde_json::from_str(&t).unwrap_or_else(|e| panic!("{e}: {t}"));
        doc["m"].as_str().unwrap().to_string()
    })
}

/// Texts with a value that stands in quotes, and their copies: `~` stands for the value, `@`
/// for its token. What follows the closing quote stays.
const QUOTED: [(&str, &str); 9] = [
    (r#"{"password":"~"}"#, r#"{"password":"@"}"#),
    (
        r#"{"n":1,"password": "~", "b":"stay"}"#,
        r#"{"n":1,"password": "@", "b":"stay"}"#,
    ),
    (r#"x password="~" stay"#, r#"x password="@" stay"#),
    (
        r#"x db_password : "~", stay"#,
        r#"x db_password : "@", stay"#,
    ),
    (r#"x "password":"~" stay"#, r#"x "password":"@" stay"#),
    (
        r#"{"password":["~",5,"~"],"b":["stay"]}"#,
        r#"{"password":["@",5,"@"],"b":["stay"]}"#,
    ),
    (
        r#"{"password":[true, "~", {"id":"stay"}]}"#,
        r#"{"password":[true, "@", {"id":"stay"}]}"#,
    ),
    (r#"password=["~", "~"] stay"#, r#"password=["@", "@"] stay"#),
    (
        r#"GET /a "password" = "~" {"b":"stay"}"#,
        r#"GET /a "password" = "@" {"b":"stay"}"#,
    ),
];

#[test]
fn a_docker_log_of_json_lines_hides_what_a_json_file_hides() {
    let d = scratch("docker");
    let app =
        r#"{"level":"info","username":"ann.docker7","password":"Zcd9q x","token":"t0k\"v","n":4}"#;
    let line = |app: &str| {
        serde_json::json!({"log": format!("{app}\n"), "stream": "stdout"}).to_string() + "\n"
    };
    put(&d, "c1-json.log", line(app));
    put(&d, "c1.jsonl", line(app));
    put(&d, "seen.log", "ann.docker7 said Zcd9q x and t0k\"v\n");
    round(&d, &[]);
    let copy = read(&d.join("out/c1-json.log"));
    let want = r#"{"level":"info","username":"<LOGIN_1>","password":"<SECRET_1>","token":"<SECRET_2>","n":4}"#;
    assert_eq!(copy, line(want));
    let doc = |t: &str| serde_json::from_str::<Value>(t).unwrap();
    assert_eq!(doc(&copy), doc(&read(&d.join("out/c1.jsonl"))));
    assert_eq!(
        read(&d.join("out/seen.log")),
        "<LOGIN_1> said <SECRET_1> and <SECRET_2>\n"
    );
    assert_eq!(read(&d.join("back/c1-json.log")), line(app));
}

#[test]
fn a_value_in_escaped_quotes_is_found_one_to_four_levels_deep() {
    let mut lines = Vec::new();
    for (n, (text, want)) in QUOTED.iter().enumerate() {
        for times in 1..=4 {
            let value = format!("Zc{n}d{times} q");
            lines.push((
                times,
                wrapped(&text.replace('~', &value), times),
                want,
                value,
            ));
        }
    }
    // alone, and with the plain spelling of each value in a later file
    for plainly in [false, true] {
        let d = scratch(&format!("quoted-deep-{plainly}"));
        for (i, (_, line, _, value)) in lines.iter().enumerate() {
            put(&d, &format!("a{i:02}.log"), format!("{line}\n"));
            if plainly {
                put(
                    &d,
                    &format!("b{i:02}.log"),
                    format!("password=\"{value}\"\n"),
                );
            }
        }
        round(&d, &[]);
        for (i, (times, line, want, _)) in lines.iter().enumerate() {
            let token = format!("<SECRET_{}>", i + 1);
            if plainly {
                let b = read(&d.join(format!("out/b{i:02}.log")));
                assert_eq!(b, format!("password=\"{token}\"\n"));
            }
            let copy = read(&d.join(format!("out/a{i:02}.log")));
            assert_eq!(
                unwrapped(copy.trim_end(), *times),
                want.replace('@', &token),
                "{line}"
            );
            let back = read(&d.join(format!("back/a{i:02}.log")));
            assert_eq!(back.trim_end(), line);
        }
    }
}

#[test]
fn a_value_in_escaped_quotes_is_found_in_every_kind_of_file() {
    let value = "Zcd9 q";
    let docs: Vec<String> = QUOTED.iter().map(|q| q.0.replace('~', value)).collect();
    let values = docs.iter().map(|t| t.matches(value).count()).sum::<usize>();
    let texts: Vec<String> = docs.iter().map(|t| plain(t)).collect();
    let lines: String = docs.iter().map(|t| wrapped(t, 1) + "\n").collect();
    let body: String = docs
        .iter()
        .map(|t| format!("12:00 INFO body=\"{}\" stay\n", plain(t)))
        .collect();
    let rows = |lines: &mut dyn Iterator<Item = &str>| -> String {
        lines
            .map(|t| format!("1,\"{}\",stay\n", t.replace('"', "\"\"")))
            .collect()
    };
    let flat_rows = rows(&mut docs.iter().map(String::as_str));
    let deep_rows = rows(&mut lines.lines());
    let mut wide = vec![0xFF, 0xFE];
    wide.extend(lines.encode_utf16().flat_map(u16::to_le_bytes));
    let packed = tar(&[
        ("in/a.log", lines.as_bytes()),
        ("in/body.txt", body.as_bytes()),
    ]);
    let db = scratch("quoted-kinds-db").join("t.db");
    database(&db, &texts);
    let files: [(&str, Vec<u8>); 14] = [
        ("a.log", lines.clone().into()),
        ("a.txt", lines.clone().into()),
        ("noending", lines.clone().into()),
        ("a.jsonl", lines.clone().into()),
        ("body.log", body.into()),
        ("rows.txt", flat_rows.clone().into()),
        ("rows.csv", flat_rows.into()),
        ("deep.log", deep_rows.clone().into()),
        ("deep.csv", deep_rows.into()),
        ("wide.log", wide),
        ("members.tar", packed),
        ("cap.pcap", capture(&texts)),
        ("rows.db", fs::read(&db).unwrap()),
        ("book.xlsx", workbook(&texts)),
    ];
    // each by itself: a value that one file teaches is hidden in the others anyway
    for (name, data) in files {
        let d = scratch("quoted-kinds");
        put(&d, name, data);
        round(&d, &[]);
        let copies = walk(&d.join("out"));
        assert_eq!(copies.len(), 1, "{copies:?}");
        let bytes = fs::read(&copies[0]).unwrap();
        // UTF-16 with the zeros left out is good enough to look for ASCII
        let text: String = bytes
            .iter()
            .filter(|b| **b != 0)
            .map(|b| *b as char)
            .collect();
        assert!(!text.contains("Zcd9"), "{name}: {text}");
        let want = if name == "members.tar" { 2 } else { 1 } * values;
        assert_eq!(text.matches("<SECRET_1>").count(), want, "{name}: {text}");
        assert!(text.contains("stay"), "{name}");
    }
}

#[test]
fn a_value_in_escaped_quotes_ends_where_its_string_ends_whatever_it_holds() {
    let d = scratch("quoted-values");
    let values = [
        r#"Q~a"Zcd"#,
        r#""Q~b""#,
        r#"Q~c\Zcd"#,
        r#"Q~d\"#,
        "Q~e\nZcd, x",
        "Q~f, ;&)]}{[|'<> Zcd",
        "Q~g: \"k\":\"v\"}",
        "J\u{fc}~h \u{1F600}",
        " Q~i ",
        "!@$~",
        r#"C:\t~j"x\y"z"#,
    ];
    let mut lines = Vec::new();
    for (n, v) in values.iter().enumerate() {
        for times in 1..=4 {
            let value = v.replace('~', &format!("{n}x{times}"));
            let doc = serde_json::json!({"token": value, "b": "stay", "user": [value, "", 5]});
            lines.push((times, value, wrapped(&doc.to_string(), times)));
        }
    }
    for (i, (_, value, line)) in lines.iter().enumerate() {
        put(&d, &format!("a{i:02}.log"), format!("{line}\n"));
        if !value.contains('\n') {
            put(
                &d,
                &format!("b{i:02}.txt"),
                format!("seen ({value}) stay\n"),
            );
        }
        let body = plain(&unwrapped(line, 1));
        put(
            &d,
            &format!("c{i:02}.log"),
            format!("INFO body=\"{body}\" stay\n"),
        );
    }
    round(&d, &[]);
    for (i, (times, value, line)) in lines.iter().enumerate() {
        let copy = read(&d.join(format!("out/a{i:02}.log")));
        let doc: Value = serde_json::from_str(&unwrapped(copy.trim_end(), *times)).unwrap();
        assert!(is_token(doc["token"].as_str().unwrap(), "SECRET"), "{copy}");
        assert_eq!(doc["b"], "stay");
        assert!(
            is_token(doc["user"][0].as_str().unwrap(), "LOGIN"),
            "{copy}"
        );
        assert_eq!(doc["user"][1], "");
        assert_eq!(doc["user"][2], 5);
        if !value.contains('\n') {
            let seen = read(&d.join(format!("out/b{i:02}.txt")));
            assert!(
                seen.starts_with("seen (<") && seen.ends_with(">) stay\n"),
                "{seen}"
            );
        }
        // the same document again, wherever it stands
        assert_eq!(read(&d.join(format!("back/a{i:02}.log"))).trim_end(), line);
        let c = |dir: &str| read(&d.join(dir).join(format!("c{i:02}.log")));
        assert!(!c("out").contains(&format!("x{times}")), "{}", c("out"));
        assert_eq!(c("back"), c("src"));
    }
}

#[test]
fn a_value_beside_one_that_ends_in_a_quote_leaves_the_list_as_it_is() {
    // after the escaped quote and the closing one of the value before it, the opening quote
    // of the next looked doubled, and the token took a closing quote with it
    let d = scratch("quoted-list");
    let values = [r#"Q~a""#, r#""Q~b""#, r#""Q~c"#, r#""Q~d""#, "Q~e"];
    let mut lines = Vec::new();
    for times in 1..=4 {
        for from in 0..values.len() {
            let list: Vec<String> = (0..values.len())
                .map(|k| values[(from + k) % values.len()].replace('~', &format!("{from}x{times}")))
                .collect();
            let mut list: Vec<Value> = list.into_iter().map(Value::from).collect();
            list.extend([Value::Bool(true), Value::Null]);
            let doc = serde_json::json!({"login": list, "z": "stay"});
            lines.push((times, wrapped(&doc.to_string(), times)));
        }
    }
    for (i, (_, line)) in lines.iter().enumerate() {
        put(&d, &format!("a{i:02}.log"), format!("{line}\n"));
    }
    round(&d, &[]);
    for (i, (times, line)) in lines.iter().enumerate() {
        let copy = read(&d.join(format!("out/a{i:02}.log")));
        let doc: Value = serde_json::from_str(&unwrapped(copy.trim_end(), *times)).unwrap();
        for k in 0..values.len() {
            assert!(
                is_token(doc["login"][k].as_str().unwrap(), "LOGIN"),
                "{copy}"
            );
        }
        assert_eq!(doc["login"][5], true);
        assert_eq!(doc["login"][6], Value::Null);
        assert_eq!(doc["z"], "stay");
        assert_eq!(read(&d.join(format!("back/a{i:02}.log"))).trim_end(), line);
    }
}

/// Is `s` one token with this prefix?
fn is_token(s: &str, prefix: &str) -> bool {
    s.strip_prefix(&format!("<{prefix}_"))
        .and_then(|s| s.strip_suffix('>'))
        .is_some_and(|n| n.parse::<u32>().is_ok())
}

#[test]
fn a_value_in_quotes_after_a_key_word_ends_at_its_quote_too() {
    let d = scratch("after-key-word");
    let cases = [
        (
            "x password=\"Qa\nZcd\" stay",
            "x password=\"<SECRET_1>\" stay",
        ),
        (r#"x login="Qb\Zcd" stay"#, r#"x login="<LOGIN_1>" stay"#),
        (
            r#"x password="C:\d\" user="b7" stay"#,
            r#"x password="<SECRET_2>" user="<LOGIN_2>" stay"#,
        ),
        // cut short: read as a value without quotes
        (r#"x password="Qc stay"#, r#"x password="<SECRET_3> stay"#),
    ];
    for (n, (text, _)) in cases.iter().enumerate() {
        put(&d, &format!("{n}.log"), wrapped(text, n % 2 + 1) + "\n");
    }
    round(&d, &[]);
    for (n, (text, want)) in cases.iter().enumerate() {
        let times = n % 2 + 1;
        let of = |dir: &str| read(&d.join(dir).join(format!("{n}.log")));
        assert_eq!(unwrapped(of("out").trim_end(), times), *want);
        assert_eq!(unwrapped(of("back").trim_end(), times), *text);
    }
}

#[test]
fn a_number_under_a_key_in_escaped_quotes_is_a_value_and_a_placeholder_is_not() {
    let d = scratch("quoted-scalars");
    let hidden = [
        (
            r#"{"token":81234567,"b":"stay"}"#,
            r#"{"token":<SECRET_1>,"b":"stay"}"#,
        ),
        (r#"{"user": 81234567}"#, r#"{"user": <LOGIN_1>}"#),
        (r#"{"token":[81234567, 5]}"#, r#"{"token":[<SECRET_1>, 5]}"#),
    ];
    let kept = [
        r#"{"token":"","b":"stay"}"#,
        r#"{"token":"none","user":"NULL"}"#,
        r#"{"token":true,"user":null,"login": false}"#,
        r#"{"token":["","off",null]}"#,
        r#"{"token":"****"}"#,
        r#"{"token":{"id":"stay"}}"#,
        r#"{"token":[]}"#,
        r#"{"login":"2026-12-22T10:00:00Z","user":"10:00"}"#,
        r#"x token="" user="" b="stay""#,
        r#"x token=''"#,
        r#"{"token":"<SECRET_1>"}"#,
        r#"{"token":"#,
    ];
    let mut n = 0;
    let mut want = Vec::new();
    for times in 1..=4 {
        for (text, copy) in hidden.iter().copied().chain(kept.iter().map(|k| (*k, *k))) {
            n += 1;
            put(&d, &format!("{n:03}.log"), wrapped(text, times) + "\n");
            want.push(wrapped(copy, times) + "\n");
            let row = |t: &str| format!("1,\"{}\",stay\n", t.replace('"', "\"\""));
            put(&d, &format!("{n:03}.txt"), row(text));
        }
    }
    round(&d, &[]);
    for (i, want) in want.iter().enumerate() {
        assert_eq!(&read(&d.join(format!("out/{:03}.log", i + 1))), want);
        let (text, copy) = hidden
            .iter()
            .copied()
            .chain(kept.iter().map(|k| (*k, *k)))
            .nth(i % (hidden.len() + kept.len()))
            .unwrap();
        assert_eq!(
            read(&d.join(format!("out/{:03}.txt", i + 1))),
            format!("1,\"{}\",stay\n", copy.replace('"', "\"\"")),
            "{text}"
        );
    }
}

#[test]
fn ordinary_lines_with_escaped_or_doubled_quotes_stay_as_they_are() {
    let d = scratch("quoted-ordinary");
    // each as the text of a JSON string, in a CSV row, and as it stands
    let texts = [
        r#"C:\apps\token\new "ok""#,
        r#"C:\users.txt \\nas\token\"x" y"#,
        r#"File "/srv/app/login.py", line 12, in user"#,
        "Traceback:\n\tat com.example_app.Token.read(Token.java:12)\n\tat \"user\"",
        r#"select "user", "token" from "t" where "a" = 'b' and "n" <> """#,
        r#"INSERT INTO t ("user","password") VALUES (?, ?)"#,
        r#"the password is wrong, "token" expired"#,
        r#"invalid user: """#,
        r#"no "password" given; expected "password":"#,
        r#"missing key "token" in {"a":"b","n":[1,"c"]}"#,
        r#"{"a":"b","empty":"","users":7,"tokens":["x"],"last_login":"never"}"#,
        r#"a="" b="x" c="""#,
        r#"user="" password="" note="nobody""#,
        r#"if (a.token=="" || b=="") return"#,
        r#"5"" pipe, 3"" bolt"#,
        r#"token usage: "#,
        r#""login" "logout""#,
        r#"password="none" b="stay""#,
    ];
    let mut n = 0;
    for t in texts {
        for text in [
            wrapped(t, 1),
            wrapped(t, 2),
            serde_json::json!({"log": format!("{t}\n"), "stream": "stdout"}).to_string(),
            format!("1,\"{}\",x", t.replace('"', "\"\"").replace('\n', " ")),
            t.to_string(),
        ] {
            n += 1;
            put(&d, &format!("{n:03}.log"), text + "\n");
        }
    }
    // one value, so that `round` has something to find
    put(&d, "zz.log", "peer 10.44.5.9 up\n");
    round(&d, &[]);
    for i in 1..=n {
        let name = format!("{i:03}.log");
        assert_eq!(
            read(&d.join("out").join(&name)),
            read(&d.join("src").join(&name))
        );
    }
}

#[test]
fn a_value_in_escaped_quotes_gets_the_token_its_plain_spelling_gets() {
    let d = scratch("quoted-tokens");
    let text = concat!(
        "{\"user\":\"ann.q7@example.org\",\"token\":\"zed77\"}\n",
        "{\"password\":\"at 10.44.5.9 now\",\"login\":\"zed77\"}\n",
        "login=\"zed77\" token=\"zed77\" user=\"SITE9\" password=\"Site9\"\n",
    );
    put(&d, "a.log", text);
    let deep: String = text.lines().map(|l| wrapped(l, 2) + "\n").collect();
    put(&d, "b.log", deep);
    put(&d, "z.log", "login=zed77 seen zed77\n");
    let cfg = denylist(&d, &["SITE9"]);
    round(&d, &["--config", &cfg]);
    let a = read(&d.join("out/a.log"));
    assert!(a.contains("\"<EMAIL_1>\",\"token\":\"<SECRET_1>\""), "{a}");
    let b = read(&d.join("out/b.log"));
    let same: String = b.lines().map(|l| unwrapped(l, 2) + "\n").collect();
    assert_eq!(same, a);
}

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

/// Values that are left alone (F2.4, the allowlist), or look like one but are not, since the
/// reason covers a whole value only: `~` stands for a login or credential inside, its key word
/// and its value. True where the text around that value stays.
const ALONE: [(bool, &str); 14] = [
    (true, "2026-12-22 10:00:00 ~ ok"),
    (true, "2026-12-22T10:00:00Z ~"),
    (true, "2026-12-22 10:00:00.125, ~, x"),
    (true, "2026-12-22/~ ok"),
    (true, "2026-12-22 said '~' ok"),
    (true, "2026-12-22 ~ and 2026-12-23 ok"),
    (false, "10:00:00 ~ ok"),
    (false, "none ~ ok"),
    (false, "NULL; ~"),
    (false, "off/~"),
    (false, "*** ~ ok"),
    (false, "-- ~ --"),
    (false, "!@#$ ~"),
    // these are on the allowlist; the copy holds another value, which is not
    (false, "site note ~ ok"),
];

/// A document with a value of `ALONE` in it.
struct Alone {
    key: &'static str,
    /// The value; `@` stands for the one inside.
    text: String,
    inner: String,
    prefix: &'static str,
}

impl Alone {
    fn held(&self) -> String {
        self.text.replace('@', &self.inner)
    }
}

fn alone(stays: bool) -> Vec<Alone> {
    let mut out = Vec::new();
    for (_, text) in ALONE.iter().filter(|a| a.0 == stays) {
        for (word, prefix) in [
            ("login", "LOGIN"),
            ("password", "SECRET"),
            ("token", "SECRET"),
        ] {
            for key in ["login", "password", "token"] {
                out.push(Alone {
                    key,
                    text: text.replace('~', &format!("{word}=@")),
                    inner: format!("Zc{}d7q", out.len()),
                    prefix,
                });
            }
        }
    }
    out
}

#[test]
fn a_value_that_is_left_alone_does_not_lose_the_find_inside_it() {
    for (kind, times, stays) in ["log", "csv", "jsonl"]
        .iter()
        .flat_map(|k| (0..=3).flat_map(move |t| [(k, t, true), (k, t, false)]))
    {
        let cases = alone(stays);
        let d = scratch(&format!("alone-{kind}-{times}-{stays}"));
        let allow: Vec<String> = cases
            .iter()
            .map(Alone::held)
            .filter(|h| h.starts_with("site"))
            .map(|h| format!("\"{h}\""))
            .collect();
        let conf = d.join("c.toml");
        fs::write(&conf, format!("allowlist = [{}]\n", allow.join(", "))).unwrap();
        for (i, case) in cases.iter().enumerate() {
            let doc = format!(r#"{{"{}":"{}","b":"stay"}}"#, case.key, case.held());
            let line = wrapped(&doc, times);
            let text = match *kind {
                "csv" => format!("n,doc\n1,\"{}\"\n", line.replace('"', "\"\"")),
                _ => format!("{line}\n"),
            };
            put(&d, &format!("a{i:03}.{kind}"), text);
        }
        round(&d, &["--config", s(&conf)]);
        for (i, case) in cases.iter().enumerate() {
            let doc = |dir: &str| {
                let text = read(&d.join(dir).join(format!("a{i:03}.{kind}")));
                assert!(dir != "out" || !text.contains(&case.inner), "{text}");
                let line = match *kind {
                    "csv" => {
                        let row = text.lines().nth(1).unwrap();
                        row[3..row.len() - 1].replace("\"\"", "\"")
                    }
                    _ => text.trim_end().to_string(),
                };
                let doc = unwrapped(&line, times);
                serde_json::from_str::<Value>(&doc).unwrap_or_else(|e| panic!("{e}: {doc}"))
            };
            let copy = doc("out");
            assert_eq!(copy["b"], "stay");
            assert_eq!(doc("back"), doc("src"));
            // read field by field, a value is taken whole when the other detector finds one
            // in it
            let own = (case.key == "login") == (case.prefix == "LOGIN");
            if stays && (own || *kind != "jsonl" || times > 0) {
                let got = copy[case.key].as_str().unwrap();
                let (before, after) = case.text.split_once('@').unwrap();
                let token = got.strip_prefix(before).and_then(|t| t.strip_suffix(after));
                assert!(token.is_some_and(|t| is_token(t, case.prefix)), "{got}");
            }
        }
    }
}

#[test]
fn a_find_inside_a_value_that_is_left_alone_may_stand_in_quotes_or_beside_others() {
    // every line by itself, `~` where a value stands, and the copy without the values
    let cases = [
        r#"{"login":"2026-12-22 login='~ x' ok","b":"stay"}"#,
        r#"{"login":"2026-12-22 \"login=~\" ok","b":"stay"}"#,
        r#"{"login":"2026-12-22 login=\"~ x\" ok","b":"stay"}"#,
        r#"{"token":["2026-12-22 token=~ ok","2026-12-23 token='~ y'"],"b":"stay"}"#,
        r#"{"token":["2026-12-22 token=~ ok",token=~,"~"],"b":"stay"}"#,
        r#"{"password":"2026-12-22 user=2026-12-23/user=~ ok","b":"stay"}"#,
        r#"token=2026-12-22/token=~ stay"#,
        r#"user=2026-12-22/user = '~ x' stay"#,
        r#"{\u0022login\u0022:\u00222026-12-22 login=~ ok\u0022,\u0022b\u0022:\u0022stay\u0022}"#,
        // a key in it without a value takes nothing of what follows
        r#"{"login":"2026-12-22 login=","b":"stay","password":"~ z"}"#,
        r#"{"login":"2026-12-22 login='","b":"stay","login":"it's ~"}"#,
    ];
    for times in 0..=2 {
        let d = scratch(&format!("alone-forms-{times}"));
        for (i, text) in cases.iter().enumerate() {
            let line = wrapped(&text.replace('~', &format!("Zc{i}d7q")), times);
            put(&d, &format!("a{i:02}.log"), format!("{line}\n"));
        }
        round(&d, &[]);
        for (i, text) in cases.iter().enumerate() {
            let copy = read(&d.join(format!("out/a{i:02}.log")));
            assert!(!copy.contains("d7q"), "{text} {times}: {copy}");
            let copy = unwrapped(copy.trim_end(), times);
            if times > 0 && text.contains("it's") {
                // as written, nothing but the next `'` ends the value of the inner key
                continue;
            }
            assert!(copy.contains("stay"), "{text} {times}: {copy}");
            assert!(copy.contains("2026-12-22"), "{text} {times}: {copy}");
            let is_json = |t: &str| serde_json::from_str::<Value>(t).is_ok();
            assert_eq!(is_json(&copy), is_json(&text.replace('~', "v")), "{copy}");
        }
    }
}

#[test]
fn a_value_on_the_allowlist_that_ends_at_an_escape_does_not_take_the_next_with_it() {
    let d = scratch("alone-escape");
    let conf = d.join("c.toml");
    let list = "allowlist = [\"abc\", \"http://abc.example/a\", \"http://abc.example/?u=http://b.example/Zc6d7q\"]\n";
    fs::write(&conf, list).unwrap();
    let lines = [
        r#"{"m":"password=abc\ntoken=~ ok"}"#,
        r#"{"m":"{\"m\":\"password=abc\\ttoken=~ ok\"}"}"#,
        r#"{"m":"user=abc\n(user=~ ok"}"#,
        r#"{"m":"password=abc\r\npassword=abc\r\nsecret='~ x' ok"}"#,
        r#"{"m":"see http://abc.example/a\n(http://~.example/b ok"}"#,
        r#"{"m":"password=abc\u000apassword=~ ok"}"#,
        "see http://abc.example/?u=http://b.example/~ ok",
    ];
    for (i, line) in lines.iter().enumerate() {
        let line = line.replace('~', &format!("Zc{i}d7q"));
        put(&d, &format!("a{i}.log"), format!("{line}\n"));
    }
    round(&d, &["--config", s(&conf)]);
    for i in 0..lines.len() {
        let copy = read(&d.join(format!("out/a{i}.log")));
        assert!(!copy.contains("d7q") && copy.contains(" ok"), "{copy}");
        if i < 6 {
            assert!(copy.contains("abc"), "{copy}");
        }
        let back = read(&d.join(format!("back/a{i}.log")));
        assert_eq!(back, read(&d.join(format!("src/a{i}.log"))));
    }
}

// ------------------------------------------------------------------ ruling R38

/// White space and control characters as a JSON string writes them.
const BLANKS: [&str; 12] = [
    r"\n", r"\r", r"\t", r"\b", r"\f", r"\r\n", r"\n\t", r"\u000a", r"\u000B", r"\u0000",
    r"\u001b", r"\u00a0",
];

/// Documents with a login after each of `BLANKS`, one key word after the other: the text, with
/// `~` for the value.
fn after_blanks() -> Vec<String> {
    let keys = [
        "login=",
        "user=",
        "username=",
        "LOGIN: ",
        "User:",
        "UserName = ",
    ];
    BLANKS
        .iter()
        .enumerate()
        .flat_map(|(i, b)| {
            let (k, l) = (keys[i % 6], keys[(i + 3) % 6]);
            [
                format!(r#"{{"log":"hello{b}{k}~ stay{b}","n":1}}"#),
                format!(r#"{{"log":"{b}{l}~{b} stay"}}"#),
                format!(r#"{{"log":"x{b}{k}'~ y', stay"}}"#),
            ]
        })
        .collect()
}

/// Headers as a JSON key and value, `~` for the encoded part.
const HEADERS: [&str; 6] = [
    r#"{"Authorization": "Basic ~==","b":"stay"}"#,
    r#"{"Authorization":"Basic ~","b":"stay"}"#,
    r#"{"proxy-authorization" : "basic  ~=","b":"stay"}"#,
    r#"{"PROXY-AUTHORIZATION":"BASIC ~", "b":"stay"}"#,
    r#"{"h":{"Accept":"*/*","aUTHORIZATION":"bASIC ~"},"b":"stay"}"#,
    r#"{"X-Proxy-Authorization":" Basic ~ stay"}"#,
];

#[test]
fn a_login_after_an_escaped_blank_and_a_header_in_json_are_found_at_every_depth() {
    let texts: Vec<(String, &str)> = after_blanks()
        .into_iter()
        .map(|t| (t, "LOGIN"))
        .chain(HEADERS.iter().map(|t| (t.to_string(), "BASIC")))
        .collect();
    for (kind, times) in ["log", "jsonl"]
        .iter()
        .flat_map(|k| (0..=3).map(move |t| (k, t)))
    {
        let d = scratch(&format!("late-deep-{kind}-{times}"));
        let line = |i: usize| wrapped(&texts[i].0.replace('~', &format!("Zc{i}d7q")), times);
        for i in 0..texts.len() {
            put(&d, &format!("a{i:02}.{kind}"), line(i) + "\n");
        }
        round(&d, &[]);
        for (i, (text, prefix)) in texts.iter().enumerate() {
            let copy = read(&d.join(format!("out/a{i:02}.{kind}")));
            assert!(!copy.contains("d7q"), "{copy}");
            assert!(copy.contains(&format!("<{prefix}_")), "{copy}");
            // a text that is JSON holds what it held but the value
            let doc =
                |t: &str| serde_json::from_str::<Value>(t).unwrap_or_else(|e| panic!("{e}: {t}"));
            let copy = unwrapped(copy.trim_end(), times);
            assert!(copy.contains("stay"), "{text}: {copy}");
            let back = read(&d.join(format!("back/a{i:02}.{kind}")));
            assert_eq!(doc(&back), doc(&line(i)));
            doc(&copy);
        }
    }
}

#[test]
fn the_forms_of_r38_are_found_in_every_kind_of_file() {
    let docs: Vec<String> = after_blanks()
        .iter()
        .map(String::as_str)
        .chain(HEADERS)
        .map(|t| t.replace('~', "Zcd9q"))
        .collect();
    let texts: Vec<String> = docs.iter().map(|t| plain(t)).collect();
    let lines: String = docs.iter().map(|t| format!("{t}\n")).collect();
    let deep: String = docs.iter().map(|t| wrapped(t, 1) + "\n").collect();
    let body: String = docs
        .iter()
        .map(|t| format!("12:00 INFO body=\"{}\" stay\n", plain(t)))
        .collect();
    let rows: String = docs
        .iter()
        .map(|t| format!("1,\"{}\",stay\n", t.replace('"', "\"\"")))
        .collect();
    let mut wide = vec![0xFF, 0xFE];
    wide.extend(lines.encode_utf16().flat_map(u16::to_le_bytes));
    let packed = tar(&[
        ("in/a.log", lines.as_bytes()),
        ("in/r.csv", rows.as_bytes()),
    ]);
    let db = scratch("late-kinds-db").join("t.db");
    database(&db, &texts);
    let files: [(&str, Vec<u8>); 13] = [
        ("a.log", lines.clone().into()),
        ("a.txt", lines.clone().into()),
        ("noending", deep.clone().into()),
        ("a.jsonl", lines.clone().into()),
        ("deep.jsonl", deep.into()),
        ("body.log", body.into()),
        ("rows.txt", rows.clone().into()),
        ("rows.csv", rows.into()),
        ("wide.log", wide),
        ("members.tar", packed),
        ("cap.pcap", capture(&texts)),
        ("rows.db", fs::read(&db).unwrap()),
        ("book.xlsx", workbook(&texts)),
    ];
    for (name, data) in files {
        let d = scratch("late-kinds");
        put(&d, name, data);
        round(&d, &[]);
        let copies = walk(&d.join("out"));
        assert_eq!(copies.len(), 1, "{copies:?}");
        let text: String = fs::read(&copies[0])
            .unwrap()
            .iter()
            .filter(|b| **b != 0)
            .map(|b| *b as char)
            .collect();
        assert!(!text.contains("Zcd9q"), "{name}: {text}");
        assert!(text.contains("stay"), "{name}");
        // each value has one token, whatever is written round it, but for what goes on past
        // it where nothing shows JSON
        assert!(
            text.contains("<LOGIN_1>") && text.contains("<BASIC_1>"),
            "{name}: {text}"
        );
    }
}

#[test]
fn a_raw_line_with_escaped_blanks_hides_a_login_as_it_hides_a_password() {
    let d = scratch("late-raw");
    // nothing shows JSON, so what follows up to a blank or a delimiter may be the value's
    let lines = [
        (r"hello\nlogin=~ ok", r"hello\nlogin=@ ok"),
        (r"C:\new\nlogin=~ ok", r"C:\new\nlogin=@ ok"),
        (r"C:\new\\tuser=~, ok", r"C:\new\\tuser=@, ok"),
        (r"hello\\\\nusername: ~ ok", r"hello\\\\nusername: @ ok"),
        (r"a\blogin=~\nx ok", r"a\blogin=@ ok"),
        (r"user=~\nlogin=~b ok", r"user=@ ok"),
    ];
    for (i, (line, _)) in lines.iter().enumerate() {
        put(
            &d,
            &format!("a{i}.log"),
            line.replace('~', &format!("Zc{i}d7q")) + "\n",
        );
    }
    round(&d, &[]);
    for (i, (line, want)) in lines.iter().enumerate() {
        // the sixth token is that of the fifth value without the text after it (R39)
        let n = if i < 5 { i + 1 } else { i + 2 };
        let want = want.replace('@', &format!("<LOGIN_{n}>")) + "\n";
        assert_eq!(read(&d.join(format!("out/a{i}.log"))), want, "{line}");
        let back = read(&d.join(format!("back/a{i}.log")));
        assert_eq!(back, read(&d.join(format!("src/a{i}.log"))));
    }
}

#[test]
fn several_logins_in_one_message_are_all_found() {
    let d = scratch("late-several");
    let app = "start\nlogin=Zc1d7q\nUser: Zc2d7q\r\n\tusername='Zc3d7q x'\npassword=Zc4d7q\n/user=Zc5d7q end";
    for times in 1..=4 {
        put(&d, &format!("a{times}.log"), wrapped(app, times) + "\n");
    }
    round(&d, &[]);
    for times in 1..=4 {
        let copy = read(&d.join(format!("out/a{times}.log")));
        let copy = unwrapped(copy.trim_end(), times);
        let mut left = copy.clone();
        for n in 1..=4 {
            left = left.replace(&format!("<LOGIN_{n}>"), "@");
        }
        assert_eq!(
            left, "start\nlogin=@\nUser: @\r\n\tusername='@'\npassword=<SECRET_1>\n/user=@ end",
            "{copy}"
        );
    }
}

#[test]
fn a_find_of_r38_leaves_no_part_of_a_value_that_was_hidden_whole_before() {
    // a known value that goes on past the end of the find, whatever order they are read in
    let known = [
        (
            "login=\"~ Zy\"",
            r#"{"m":"x\nlogin=~ Zy ok"}"#,
            r#"{"m":"x\nlogin=@ ok"}"#,
        ),
        (
            "password=\"~,Zy\"",
            r#"{"m":"x\n\tuser: ~,Zy ok"}"#,
            r#"{"m":"x\n\tuser: @ ok"}"#,
        ),
        (
            "token='~-Zy'",
            r#"{"Authorization":"Basic ~-Zy"}"#,
            r#"{"Authorization":"Basic @"}"#,
        ),
        (
            "token='~-Zy'",
            r#"{"m":"{\"Authorization\":\"Basic ~-Zy\"}"}"#,
            r#"{"m":"{\"Authorization\":\"Basic @\"}"}"#,
        ),
        (
            "login=\"~ Zy\"",
            r#"{"m":"x\nBearer ~ Zy ok"}"#,
            r#"{"m":"x\nBearer @ ok"}"#,
        ),
        ("login=\"~ Zy\"", r"x\nlogin=~ Zy ok", r"x\nlogin=@ ok"),
        // the find begins before it
        (
            "login=\"~ Zy\"",
            r#"{"m":"x\nhttp://a/~ Zy ok"}"#,
            r#"{"m":"x\n<URL_1>@ ok"}"#,
        ),
        (
            "login=\"~ Zy\"",
            r#"{"m":"x\nlogin=ab-~ Zy ok"}"#,
            r#"{"m":"x\nlogin=<LOGIN_9>@ ok"}"#,
        ),
    ];
    for taught_first in [true, false] {
        for ending in ["log", "jsonl"] {
            for (i, (teach, line, want)) in known.iter().enumerate() {
                // a string is read decoded there, where a login ends as in any plain text
                if ending == "jsonl" && !line.starts_with("{\"Auth") {
                    continue;
                }
                let d = scratch("late-known");
                let value = format!("Zc{i}d7qZz");
                let of = |t: &str| t.replace('~', &value) + "\n";
                put(&d, if taught_first { "a.log" } else { "z.log" }, of(teach));
                put(&d, &format!("m.{ending}"), of(line));
                round(&d, &[]);
                let copy = read(&d.join(format!("out/m.{ending}")));
                assert!(!copy.contains("Z"), "{line}: {copy}");
                // the tokens by their kind alone, and the blanks of a file written anew
                let shape = |t: &str| {
                    let mut out = String::new();
                    for part in t.split_inclusive('>') {
                        out.push_str(part.split('<').next().unwrap());
                        out.push_str(if part.contains('<') { "@" } else { "" });
                    }
                    out.replace(": ", ":")
                };
                assert_eq!(
                    shape(copy.trim_end()),
                    shape(&want.replace('@', "<A>")),
                    "{copy}"
                );
            }
        }
    }
    // a key that stands in the value found now, and whose own value goes on past it
    let d = scratch("late-inside");
    let lines = [
        r#"{"m":"x\nlogin=a7/user=\"Zc0d7q Zy\" ok"}"#,
        r#"x\nlogin=a7/user="Zc1d7q Zy" ok"#,
        r#"{"m":"x\nBearer abcdefgh/bearer Zc2d7qxyz"}"#,
        r#"{"m":"x\nhttp://a.example/\n/http://b.example/Zc3d7q ok"}"#,
        r#"{"m":"x\nlogin='a7 user=' Zc4d7q Zy' ok"}"#,
    ];
    for (i, line) in lines.iter().enumerate() {
        put(&d, &format!("a{i}.log"), format!("{line}\n"));
    }
    round(&d, &[]);
    for (i, line) in lines.iter().enumerate() {
        let copy = read(&d.join(format!("out/a{i}.log")));
        assert!(
            !copy.contains("d7q") && !copy.contains("Zy"),
            "{line}: {copy}"
        );
    }
}

#[test]
fn every_other_built_in_value_is_found_after_an_escaped_blank() {
    let (aws, google) = (
        format!("AK{}QWERTYUIOPASDF12", "IA"),
        format!("AI{}{}", "za", "Sy7Qh".repeat(7)),
    );
    let jwt = format!("ey{}.eyKbc2.sig7qq3", "Jhbk1");
    let values = [
        ("https://srv7.example.org/u/a7q", "URL"),
        (&*jwt, "JWT"),
        ("ann7q@example.org", "EMAIL"),
        (&*aws, "AWSKEY"),
        (&*google, "GAPIKEY"),
        ("Bearer abcd7q34efgh", "BEARER"),
        ("S-1-5-21-111-222-7333", "SID"),
        ("7c9e6679-7425-40de-944b-e07fc1f90ae7", "UUID"),
        ("9c:8e:99:12:34:56", "MAC"),
        ("9C-8E-99-12-34-57", "MAC"),
        ("9c8e.9912.3458", "MAC"),
        ("9c:8e:99:ff:fe:12:34:56", "CLOCKID"),
        ("10.77.3.9", "IP"),
        ("2a00:1450:4009::71", "IPV6"),
        ("2a00:1450:4009:1:2:3:4:71", "IPV6"),
        ("4111 1111 1111 1111", "CC"),
        ("srv7q.example.net", "HOST"),
        ("/home/ann7q/x", "WINUSER"),
        ("Authorization: Basic dXNlcnE6WmNk", "BASIC"),
    ];
    let d = scratch("late-others");
    let mut n = 0;
    for (value, _) in values {
        for (times, b) in [(1, "\n"), (1, "\t"), (2, "\r"), (3, "\u{8}"), (1, "\u{c}")] {
            put(
                &d,
                &format!("a{n:03}.log"),
                wrapped(&format!("x{b}{value} ok"), times) + "\n",
            );
            n += 1;
        }
    }
    round(&d, &[]);
    for i in 0..n {
        let (value, prefix) = values[i / 5];
        let times = [1, 1, 2, 3, 1][i % 5];
        let copy = read(&d.join(format!("out/a{i:03}.log")));
        let copy = unwrapped(copy.trim_end(), times);
        let (before, after) = (copy.find('<').unwrap(), copy.find('>').unwrap());
        assert!(is_token(&copy[before..=after], prefix), "{value}: {copy}");
        let kept = [&copy[..before], &copy[after + 1..]];
        let rest: usize = kept.iter().map(|k| k.len()).sum();
        let own = match prefix {
            "BEARER" => "Bearer ".len(),
            "WINUSER" => "/home//x".len(),
            "BASIC" => "Authorization: Basic ".len(),
            _ => 0,
        };
        assert_eq!(rest, "x\n ok".len() + own, "{value}: {copy}");
        assert_eq!(
            read(&d.join(format!("back/a{i:03}.log"))),
            read(&d.join(format!("src/a{i:03}.log")))
        );
    }
}

#[test]
fn a_header_in_json_hides_what_the_plain_header_hides_and_no_more() {
    // the rest of the header, and what a copy of it says; the same in both forms
    let schemes = [
        ("Basic Zc0d7q", "Basic <BASIC_1>"),
        ("basic  Zc1d+/7q==", "basic  <BASIC_2>"),
        ("Bearer abcd7q34efgh", "Bearer <BEARER_1>"),
        ("Digest realm=x, nonce=7q55", "Digest realm=x, nonce=7q55"),
        (
            "Digest username='Zc4 7q', nonce=7q55",
            "Digest username='<LOGIN_1>', nonce=7q55",
        ),
        ("Token abcd7q34t", "Token abcd7q34t"),
        ("ApiKey abcd7q34k", "ApiKey abcd7q34k"),
        ("Negotiate YIIabcd7q34", "Negotiate YIIabcd7q34"),
        ("NTLM TlRMTVNTUAAB7q", "NTLM TlRMTVNTUAAB7q"),
        ("abcd7q34n", "abcd7q34n"),
        ("Basic abc", "Basic abc"),
        ("Basic ++++", "Basic ++++"),
        ("BasicZc0 d7q8", "BasicZc0 d7q8"),
        ("Basic", "Basic"),
        ("", ""),
    ];
    let forms: [&dyn Fn(&str) -> String; 5] = [
        &|h| format!("Authorization: {h}"),
        &|h| format!(r#"{{"Authorization":"{h}"}}"#),
        &|h| format!(r#"{{"b":1, "Authorization" : "{h}" }}"#),
        &|h| wrapped(&format!(r#"{{"Authorization":"{h}"}}"#), 1),
        &|h| wrapped(&format!(r#"{{"Authorization":"{h}"}}"#), 3),
    ];
    let d = scratch("late-schemes");
    for (i, (header, _)) in schemes.iter().enumerate() {
        for (k, form) in forms.iter().enumerate() {
            put(&d, &format!("a{i:02}-{k}.log"), form(header) + "\n");
        }
        put(
            &d,
            &format!("b{i:02}.json"),
            format!("{{\n  \"Authorization\": \"{header}\"\n}}\n"),
        );
    }
    round(&d, &[]);
    for (i, (header, want)) in schemes.iter().enumerate() {
        for (k, form) in forms.iter().enumerate() {
            let copy = read(&d.join(format!("out/a{i:02}-{k}.log")));
            assert_eq!(copy, form(want) + "\n", "{header}");
        }
        let copy = read(&d.join(format!("out/b{i:02}.json")));
        assert_eq!(copy, format!("{{\n  \"Authorization\": \"{want}\"\n}}\n"));
    }
}

#[test]
fn a_login_after_a_key_without_a_value_or_at_the_end_of_a_raw_value_is_found() {
    let lines = [
        r#"{"m":"x\nlogin:\nuser: ~ ok"}"#,
        r#"{"m":"x\r\nlogin=\r\n\tuser:\r\nusername = ~\r\nok"}"#,
        r#"{"m":"x\npassword=\ntoken=~ ok"}"#,
        r#"{"m":"{\"m\":\"x\\nlogin:\\nuser: ~ ok\"}"}"#,
        r"x\nlogin=\nuser=~ ok",
        r"x\nlogin=Zc9d7q\nuser: ~ ok",
        r"x\nlogin=Zc9d7q\nuser = '~ y' ok",
        // the escapes and quotes of the header, and of its value
        r#"{"\u0041uthorization":"\u0042asic ~\/d7q+\u0064"} ok"#,
        r#"{"m":"{\"Authorization\":\"Basic ~\\/d7q\"} ok"}"#,
        r#"1,"{""Authorization"":""Basic ~""}",ok"#,
    ];
    let d = scratch("late-empty");
    for (i, line) in lines.iter().enumerate() {
        put(
            &d,
            &format!("a{i}.log"),
            line.replace('~', &format!("Zc{i}d7q")) + "\n",
        );
    }
    round(&d, &[]);
    for (i, line) in lines.iter().enumerate() {
        let copy = read(&d.join(format!("out/a{i}.log")));
        assert!(
            !copy.contains("d7q") && copy.contains("ok"),
            "{line}: {copy}"
        );
        // a key word is no value
        assert!(
            copy.to_lowercase()
                .contains(if i < 7 { "x" } else { "uthorization" }),
            "{copy}"
        );
    }
}

#[test]
fn ordinary_lines_with_paths_and_words_of_r38_stay_as_they_are() {
    let d = scratch("late-ordinary");
    let texts = [
        r"C:\new\nlogin\x.txt opened",
        r"C:\tools\tuser\bin;C:\base\buser",
        r"C:\new\nlogin.exe started, C:\temp\tuser.dll missing",
        r"\\nas\nusers\files\report.doc",
        r"D:\repo\feature\blogin-page\readme.md",
        r"copy C:\bin\name D:\files\bearer\note",
        r"regex \buser\b and \tlogin\t and \nusername",
        r"printf(\nuser logged in\n)",
        "Traceback:\n\tFile login.py, line 12, in user\n\tat Login.read(Login.java:12)",
        "at com.example_app.User.login(User.java:7)\n\tat user",
        "authorization failed: basic checks passed",
        "the authorization header was basic, not bearer",
        "Authorization: required\nproxy-authorization: none",
        r#"{"authorization":"required","basic":"abcdefgh","a":"Basic abcdefgh"}"#,
        r#"{"Authorization":null,"scheme":"Basic"}"#,
        r#"missing "Authorization" header; use "Basic" or "Bearer""#,
        "login:\nuser =\nusername: \"\"",
        "\nlogin=none \nuser=-- \nusername='***'",
        "\nlogin: Dec 22 10:15:01\nuser=10:00 ",
        "\n0:1:2\t12:34\n1.2.3\tab-cd\n-- fe\n::1",
        "\nlast_login=never\tsuperuser=no",
    ];
    let mut n = 0;
    for t in texts {
        for text in [
            t.to_string(),
            wrapped(t, 1),
            wrapped(t, 2),
            serde_json::json!({"log": format!("{t}\n"), "stream": "stdout"}).to_string(),
            format!("1,\"{}\",x", t.replace('"', "\"\"")),
        ] {
            n += 1;
            put(&d, &format!("{n:03}.log"), text + "\n");
        }
    }
    put(&d, "zz.log", "peer 10.44.5.9 up\n");
    round(&d, &[]);
    for i in 1..=n {
        let name = format!("{i:03}.log");
        assert_eq!(
            read(&d.join("out").join(&name)),
            read(&d.join("src").join(&name))
        );
    }
}

/// White space, control characters and delimiters as escapes that end a value, with what may
/// stand after them.
const TAILS: [&str; 16] = [
    r"\nreason=x",
    r"\r\nretry later",
    r"\treason=x ok",
    r"\n",
    r"\fpage=2",
    r"\bpage=2",
    r"\u000areason=x",
    r"\u0009retry later",
    r"\u0020reason=x",
    r"\u0026page=2",
    r"\u0027 ok",
    r"\u003Cb\u003E",
    r"\u0029 on",
    r"\u002cx=1\u003bz=2",
    r#"\"x"#,
    r"\npassword: q",
];

/// The key words, each with a value that stands alone in another file.
const TAILED: [(&str, &str); 6] = [
    ("login=", "quillon58"),
    ("user: ", "kessia.w41"),
    ("username=", r"CORP\jdoe77"),
    ("password=", "Zcd9qLm4x"),
    ("token: ", "Pwf9e21b38eefa"),
    ("api_key=", "kq8$Rt-5"),
];

/// Strip `files` with a second file that says each value of `TAILED` by itself: none can be
/// read anywhere in the copy. The folder, for more checks.
#[track_caller]
fn hidden_alone(name: &str, files: &[(String, Vec<u8>)]) -> PathBuf {
    let d = scratch(name);
    for (n, data) in files {
        put(&d, n, data);
    }
    let alone: String = TAILED
        .iter()
        .map(|(_, v)| format!("later {v} came back, stay\n"))
        .collect();
    // read before the others, and after them
    put(&d, "0.txt", &alone);
    put(&d, "zz.txt", &alone);
    round(&d, &[]);
    for p in walk(&d.join("out")) {
        let text: String = fs::read(&p)
            .unwrap()
            .iter()
            .filter(|b| **b != 0)
            .map(|b| *b as char)
            .collect();
        for (_, v) in TAILED {
            let shown = [v.to_string(), plain(v), plain(&plain(v))];
            assert!(
                !shown.iter().any(|v| text.contains(v)),
                "{v} in {}: {text}",
                p.display()
            );
        }
        assert!(text.contains("stay"), "{}", p.display());
    }
    d
}

/// Every key word and value with every tail, as the text of a line.
fn tailed() -> Vec<String> {
    TAILED
        .iter()
        .flat_map(|(key, v)| TAILS.map(|t| format!("failed {key}{v}{t}")))
        .collect()
}

#[test]
fn a_value_with_escaped_text_after_it_is_hidden_where_it_stands_alone() {
    let texts = tailed();
    let line = |f: &dyn Fn(&str) -> String| -> Vec<u8> {
        let lines: String = texts.iter().map(|t| f(t) + " stay\n").collect();
        lines.into_bytes()
    };
    // nothing shows JSON
    let raw: Vec<(String, Vec<u8>)> = vec![
        ("plain.log".into(), line(&|t| t.to_string())),
        ("msg.log".into(), line(&|t| format!("msg=\"{t}\""))),
        (
            "cell.log".into(),
            line(&|t| format!("1,\"{}\",a", t.replace('"', "\"\""))),
        ),
    ];
    let d = hidden_alone("tail-raw", &raw);
    for (n, _) in &raw {
        let (back, src) = (d.join("back").join(n), d.join("src").join(n));
        // a doubled quote comes back plain in a cell of a log (a stated limit)
        let quotes = |t: String| t.replace("\"\"", "\"");
        assert_eq!(quotes(read(&back)), quotes(read(&src)), "{n}");
    }
    // the string shows some escapes as such, or the line inside it does not show them
    for times in 1..=4 {
        let own = line(&|t| {
            let doc = format!("{{\"m\":\"{}\"}}", t.replace(r"CORP\", r"CORP\\"));
            wrapped(&doc, times - 1)
        });
        // each in a tree of its own: a value known with the escape in it can be read in both
        for data in [own, line(&|t| wrapped(t, times))] {
            let n = "deep.log";
            let d = hidden_alone("tail-deep", &[(n.into(), data)]);
            let of = |dir: &str| read(&d.join(dir).join(n));
            let (src, out, back) = (of("src"), of("out"), of("back"));
            let json = |l: &str| {
                let l = l.strip_suffix(" stay").unwrap_or(l);
                let v: Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}"));
                v
            };
            for ((s, o), b) in src.lines().zip(out.lines()).zip(back.lines()) {
                json(o);
                let (mut s, mut b) = (json(s).to_string(), json(b).to_string());
                for _ in 0..4 {
                    // inside a string an escape that nobody needs comes back plain
                    (s, b) = (decoded(&s), decoded(&b));
                }
                if s.contains("\\\"x") {
                    // a backslash of the value's own beside a quote: a stated limit
                    s = s.replace("\\\"x", "\"x");
                    b = b.replace("\\\"x", "\"x");
                }
                assert_eq!(s, b, "{n}");
            }
        }
    }
}

/// `s` with its escapes read once.
fn decoded(s: &str) -> String {
    piiscrub_rs::spelling::decode_json(s)
}

#[test]
fn a_value_with_escaped_text_after_it_is_hidden_alone_in_every_kind_of_file() {
    let texts = tailed();
    // the text of a string, where the escapes in it are text
    let strings: Vec<String> = texts.iter().map(|t| plain(t)).collect();
    let lines: String = strings
        .iter()
        .map(|t| format!("{{\"m\":\"{t}\",\"n\":\"stay\"}}\n"))
        .collect();
    let rows: String = texts
        .iter()
        .map(|t| format!("1,\"{}\",stay\n", t.replace('"', "\"\"")))
        .collect();
    let log = texts.join("\n") + "\nstay\n";
    let list = format!("[{},\"stay\"]\n", {
        let all: Vec<String> = strings.iter().map(|t| format!("\"{t}\"")).collect();
        all.join(",")
    });
    let packed = tar(&[("in/a.log", log.as_bytes()), ("in/r.csv", rows.as_bytes())]);
    let mut shown = strings.clone();
    shown.push("stay".to_string());
    let db = scratch("tail-kinds-db").join("t.db");
    database(&db, &shown);
    let mut wide = vec![0xFF, 0xFE];
    wide.extend(log.encode_utf16().flat_map(u16::to_le_bytes));
    for (name, data) in [
        ("a.jsonl", lines.into_bytes()),
        ("a.json", list.into_bytes()),
        ("rows.csv", rows.into_bytes()),
        ("noending", log.into_bytes()),
        ("wide.log", wide),
        ("members.tar", packed),
        ("cap.pcap", capture(&shown)),
        ("rows.db", fs::read(&db).unwrap()),
        ("book.xlsx", workbook(&shown)),
    ] {
        hidden_alone("tail-kinds", &[(name.to_string(), data)]);
    }
}

/// The originals of a map, in the order they were learned.
fn originals(d: &Path) -> Vec<String> {
    let map: Value = serde_json::from_str(&read(&d.join("z/decode.json"))).unwrap();
    let of = |t: &str| map[t]["original"].as_str().map(String::from);
    let mut all = Vec::new();
    for prefix in ["LOGIN", "SECRET"] {
        all.extend((1..).map_while(|n| of(&format!("<{prefix}_{n}>"))));
    }
    all
}

#[test]
fn a_domain_a_folder_or_a_word_before_a_backslash_is_not_learned_by_itself() {
    // (line, its copy, what is learned)
    let table: &[(&str, &str, &[&str])] = &[
        (
            r"user=CORP\nickt77 ok",
            "user=<LOGIN_1> ok",
            &[r"CORP\nickt77"],
        ),
        (
            r"user=CORP\tomt77: denied",
            "user=<LOGIN_1> denied",
            &[r"CORP\tomt77:", r"CORP\tomt77"],
        ),
        (r"user=corp\nick ok", "user=<LOGIN_1> ok", &[r"corp\nick"]),
        (r"user=AD01\rob7, ok", "user=<LOGIN_1>, ok", &[r"AD01\rob7"]),
        (
            r"user=CORP\u0026431 ok",
            "user=<LOGIN_1> ok",
            &[r"CORP\u0026431"],
        ),
        (
            r"password=my\new ok",
            "password=<SECRET_1> ok",
            &[r"my\new"],
        ),
        (
            r"pwd=C:\temp\new ok",
            "pwd=<SECRET_1> ok",
            &[r"C:\temp\new"],
        ),
        (
            r#"msg="user=CORP\nickt77\nreason=x""#,
            r#"msg="user=<LOGIN_1>""#,
            &[r"CORP\nickt77\nreason=x", r"CORP\nickt77"],
        ),
        // both readings are plausible: both are hidden
        (
            r"user=quillon58\nretry ok",
            "user=<LOGIN_1> ok",
            &[r"quillon58\nretry", "quillon58"],
        ),
        (
            r"password=Zcd9\nqLm4x ok",
            "password=<SECRET_1> ok",
            &[r"Zcd9\nqLm4x", "Zcd9"],
        ),
        // the text after it shows the escape
        (
            r"user=ann\nreason=x",
            "user=<LOGIN_1>",
            &[r"ann\nreason=x", "ann"],
        ),
        (
            r"user=CORP\jdoe77\nreason=x",
            "user=<LOGIN_1>",
            &[r"CORP\jdoe77\nreason=x", r"CORP\jdoe77"],
        ),
        (
            r#"msg="\"user=ann\" ok""#,
            r#"msg="\"user=<LOGIN_1>" ok""#,
            &[r"ann\", "ann"],
        ),
        // the quote closes the JSON string, so the backslash is the value's
        (
            r#"{"m":"user=CORP\\"}"#,
            r#"{"m":"user=<LOGIN_1>"}"#,
            &[r"CORP\"],
        ),
        // left alone, as by itself
        (
            r"login=none\nreason=x",
            "login=<LOGIN_1>",
            &[r"none\nreason=x"],
        ),
        // in quotes only blanks at the end are not the value's
        (
            r#"user="ann\n" ok"#,
            r#"user="<LOGIN_1>" ok"#,
            &[r"ann\n", "ann"],
        ),
        (
            r#"user="ann\nb" ok"#,
            r#"user="<LOGIN_1>" ok"#,
            &[r"ann\nb"],
        ),
        // never a part after the first
        (
            r"user=quillon58\nip=10.9.8.7\nreason=x",
            "user=<LOGIN_1><IP_1><LOGIN_3>",
            &[r"quillon58\nip=", "quillon58", r"\nreason=x"],
        ),
    ];
    // words that no line may take out of another file
    let words =
        "The CORP domain, corp and AD01 are up; my new pwd, a retry, C: and C:\\temp stay.\n";
    for (line, copy, learned) in table {
        let d = scratch("tail-table");
        put(&d, "a.log", format!("{line}\n"));
        put(&d, "words.txt", words);
        round(&d, &[]);
        assert_eq!(read(&d.join("out/a.log")), format!("{copy}\n"), "{line}");
        assert_eq!(read(&d.join("out/words.txt")), words, "{line}");
        assert_eq!(read(&d.join("back/a.log")), format!("{line}\n"));
        assert_eq!(&originals(&d), learned, "{line}");
    }
}

#[test]
fn a_part_on_the_allowlist_is_not_learned() {
    let d = scratch("tail-allowed");
    put(&d, "a.log", "user=quillon58\\nreason=x\n");
    put(&d, "b.txt", "quillon58 rang\n");
    let conf = d.join("c.toml");
    fs::write(&conf, "allowlist = [\"quillon58\"]\n").unwrap();
    round(&d, &["--config", s(&conf)]);
    assert_eq!(read(&d.join("out/b.txt")), "quillon58 rang\n");
}

#[test]
fn ordinary_lines_with_backslashes_stay_as_they_are_beside_values_with_tails() {
    let d = scratch("tail-ordinary");
    let texts = [
        r"C:\new\temp\readme.txt opened, D:\builds\release\notes.md saved",
        r"\\nas\backup\tools\run.exe started by the service",
        r"at Login.read(Login.java:12)\n\tat User.load(User.java:7)\n",
        "Traceback (most recent call last):\\n  File \\\"login.py\\\", line 12, in user\\n",
        r"The user logged in\nand the password was accepted\r\nNo token yet",
        r"first\u0026second \u003cb\u003ebold\u003c/b\u003e",
        r"regex ^\buser\b\s+\token\n$ matched",
        r"the domain\name form and the corp\nick form are both read",
        r"login=none password=*** token=null user=2026-12-24",
    ];
    let mut n = 0;
    for t in texts {
        for text in [
            t.to_string(),
            format!("msg=\"{t}\""),
            wrapped(t, 1),
            wrapped(t, 3),
        ] {
            n += 1;
            put(&d, &format!("{n:03}.log"), text + "\n");
        }
    }
    put(&d, "zz.log", tailed().join("\n") + "\n");
    round(&d, &[]);
    for i in 1..=n {
        let name = format!("{i:03}.log");
        let of = |dir: &str| read(&d.join(dir).join(&name));
        assert_eq!(of("out"), of("src"));
    }
}

#[test]
fn the_review_s_login_and_password_before_an_escaped_delimiter_are_hidden_alone() {
    let d = scratch("tail-review");
    let line = r#"{"ts":"2026-12-24T10:00:00Z","body":"login=bram77\u0026password=Pwf9e21b38eefa\u0026next=/home"}"#;
    put(&d, "a.log", format!("{line}\n"));
    put(
        &d,
        "note.txt",
        "bram77 could not sign in, old value Pwf9e21b38eefa was tried\n",
    );
    round(&d, &[]);
    assert_eq!(
        read(&d.join("out/a.log")),
        "{\"ts\":\"2026-12-24T10:00:00Z\",\"body\":\"login=<LOGIN_1><SECRET_1>\"}\n"
    );
    assert_eq!(
        read(&d.join("out/note.txt")),
        "<LOGIN_2> could not sign in, old value <SECRET_2> was tried\n"
    );
    let json = |t: &str| serde_json::from_str::<Value>(t).unwrap();
    assert_eq!(json(&read(&d.join("back/a.log"))), json(line));
}

#[test]
fn a_basic_header_with_escaped_text_after_it_is_hidden_where_it_stands_alone() {
    let d = scratch("tail-basic");
    let tails = [
        r"\nHost: x",
        r"\r\n",
        r"\tx",
        r"\u000ax",
        r"\u0026x=1",
        r#"\" x"#,
    ];
    let run: Vec<String> = (0..tails.len())
        .map(|n| format!("dXNlcjpwYX{n}z"))
        .collect();
    let line = |f: &dyn Fn(&str) -> String| -> String {
        let all = run.iter().zip(tails);
        all.map(|(v, t)| f(&format!("Authorization: Basic {v}{t}")) + "\n")
            .collect()
    };
    put(&d, "a.log", line(&|t| format!("msg=\"{t}\"")));
    put(&d, "zz.txt", run.join(" came back\n") + "\n");
    round(&d, &[]);
    for name in ["a.log", "zz.txt"] {
        let copy = read(&d.join("out").join(name));
        assert!(!run.iter().any(|v| copy.contains(v)), "{copy}");
    }
    assert_eq!(read(&d.join("back/a.log")), read(&d.join("src/a.log")));
}

/// What ends a sentence after a value of `TAILED`, and what follows (R40).
const SIGNED: [&str; 13] = [
    ". retry later",
    ": retry",
    ".",
    ":",
    "! no",
    "? no",
    "?! no",
    "... no",
    "\u{2026} no",
    "\u{3002}",
    "., and \"so\" on",
    r".\nreason=x",
    r":\tretry",
];

/// Each value of `TAILED` with each ending: `login failed for user=quillon58.`
fn signed() -> Vec<String> {
    TAILED
        .iter()
        .flat_map(|(key, v)| SIGNED.map(|t| format!("failed {key}{v}{t}")))
        .collect()
}

#[test]
fn a_value_with_a_sentence_sign_after_it_is_hidden_where_it_stands_alone() {
    // one ending at a time, since another one would teach the value too
    for end in SIGNED {
        let texts: Vec<String> = TAILED
            .iter()
            .map(|(key, v)| format!("failed {key}{v}{end}"))
            .collect();
        let line = |f: &dyn Fn(&str) -> String| -> Vec<u8> {
            let lines: String = texts.iter().map(|t| f(t) + " stay\n").collect();
            lines.into_bytes()
        };
        let d = hidden_alone("sign-raw", &[("a.log".into(), line(&|t| t.to_string()))]);
        let of = |dir: &str| read(&d.join(dir).join("a.log"));
        assert_eq!(of("back"), of("src"));
        let raw = of("out");
        for times in [1, 4] {
            let d = hidden_alone(
                "sign-deep",
                &[("a.log".into(), line(&|t| wrapped(t, times)))],
            );
            let of = |dir: &str| read(&d.join(dir).join("a.log"));
            // the copy is JSON that says what the copy of the plain text says
            let copy: String = of("out")
                .lines()
                .map(|l| unwrapped(l.strip_suffix(" stay").unwrap(), times) + " stay\n")
                .collect();
            assert_eq!(copy, raw, "{end}, {times} deep");
            assert_eq!(of("back"), of("src"), "{end}, {times} deep");
        }
    }
}

#[test]
fn a_value_with_a_sentence_sign_after_it_is_hidden_alone_in_every_kind_of_file() {
    // an address or a mail address in a login would take the capture's own token
    let texts = signed();
    let strings: Vec<String> = texts.iter().map(|t| plain(t)).collect();
    let rows: String = texts
        .iter()
        .map(|t| format!("1,\"{}\",stay\n", t.replace('"', "\"\"")))
        .collect();
    let lines: String = strings
        .iter()
        .map(|t| format!("{{\"m\":\"{t}\",\"n\":\"stay\"}}\n"))
        .collect();
    let log = texts.join("\n") + "\nstay\n";
    let packed = tar(&[("in/a.log", log.as_bytes()), ("in/r.csv", rows.as_bytes())]);
    let mut shown = strings.clone();
    shown.push("stay".to_string());
    let db = scratch("sign-kinds-db").join("t.db");
    database(&db, &shown);
    let mut wide = vec![0xFF, 0xFE];
    wide.extend(log.encode_utf16().flat_map(u16::to_le_bytes));
    for (name, data) in [
        ("a.jsonl", lines.into_bytes()),
        ("rows.csv", rows.into_bytes()),
        ("noending", log.into_bytes()),
        ("wide.log", wide),
        ("members.tar", packed),
        ("cap.pcap", capture(&shown)),
        ("rows.db", fs::read(&db).unwrap()),
        ("book.xlsx", workbook(&shown)),
    ] {
        hidden_alone("sign-kinds", &[(name.to_string(), data)]);
    }
}

/// Strip each line of a table (line, its copy, what is learned) in a log of its own beside
/// `words`, which have to stay.
#[track_caller]
fn learned_from(name: &str, table: &[(&str, &str, &[&str])], words: &str) {
    for (line, copy, learned) in table {
        let d = scratch(name);
        put(&d, "a.log", format!("{line}\n"));
        put(&d, "words.txt", words);
        round_from(&d, &[], if learned.is_empty() { 0 } else { 10 });
        assert_eq!(read(&d.join("out/a.log")), format!("{copy}\n"), "{line}");
        assert_eq!(read(&d.join("out/words.txt")), words, "{line}");
        assert_eq!(read(&d.join("back/a.log")), format!("{line}\n"));
        assert_eq!(&originals(&d), learned, "{line}");
    }
}

#[test]
fn only_the_value_is_learned_without_a_sign_and_never_a_word_the_line_would_not_teach() {
    let table: &[(&str, &str, &[&str])] = &[
        (
            "user=quillon58. ok",
            "user=<LOGIN_1> ok",
            &["quillon58.", "quillon58"],
        ),
        // the sign, then the escape
        (
            r"user=quillon58.\nreason=x",
            "user=<LOGIN_1>",
            &[r"quillon58.\nreason=x", "quillon58.", "quillon58"],
        ),
        // the part before the escape is no part of the value for sure, and may be a word
        (
            r"user=hello!\nretry ok",
            "user=<LOGIN_1> ok",
            &[r"hello!\nretry", "hello!"],
        ),
        (
            r"user=CORP\nickt77. ok",
            "user=<LOGIN_1> ok",
            &[r"CORP\nickt77.", r"CORP\nickt77"],
        ),
        // in quotes the sign is the value's
        (r#"user="ann7." ok"#, r#"user="<LOGIN_1>" ok"#, &["ann7."]),
        // a path, a drive, a time, a date, a month, a placeholder, stars
        (
            r"user: C:\temp\x: ok",
            "user: <LOGIN_1> ok",
            &[r"C:\temp\x:", r"C:\temp\x"],
        ),
        ("user: C: ok", "user: <LOGIN_1> ok", &["C:"]),
        ("user: 10:00: ok", "user: <LOGIN_1> ok", &["10:00:"]),
        ("user: 10:00:00. ok", "user: 10:00:00. ok", &[]),
        ("user: 2026-12-22: ok", "user: 2026-12-22: ok", &[]),
        ("user: Dec. 24", "user: <LOGIN_1> 24", &["Dec."]),
        (
            "the password: none.",
            "the password: <SECRET_1>",
            &["none."],
        ),
        ("the password: ***.", "the password: ***.", &[]),
        ("the password: ... or", "the password: ... or", &[]),
        // one character, and the next key word
        ("user: x.", "user: <LOGIN_1>", &["x."]),
        ("user: login: x", "user: <LOGIN_1> x", &["login:"]),
        (
            "wrong password: password.",
            "wrong password: <SECRET_1>",
            &["password."],
        ),
        // a sentence whose first word the line without a sign teaches as well
        (
            "the password: see below.",
            "the password: <SECRET_1> below.",
            &["see"],
        ),
    ];
    let words = "CORP says hello at 10:00 in Dec, D:\\temp and drive C stay: none, a login, a password too\n";
    learned_from("sign-table", table, words);
}

#[test]
fn a_value_on_the_allowlist_is_not_learned_without_its_sign() {
    let d = scratch("sign-allowed");
    put(&d, "a.log", "user=quillon58. ok\n");
    put(&d, "b.txt", "quillon58 rang\n");
    let conf = d.join("c.toml");
    fs::write(&conf, "allowlist = [\"quillon58\"]\n").unwrap();
    round(&d, &["--config", s(&conf)]);
    assert_eq!(read(&d.join("out/b.txt")), "quillon58 rang\n");
}

#[test]
fn a_bearer_token_at_the_end_of_a_sentence_is_hidden_where_it_stands_alone() {
    let d = scratch("sign-bearer");
    put(
        &d,
        "a.log",
        "Authorization: Bearer abcdefgh12.\nBearer sevench. x\n",
    );
    put(&d, "b.txt", "abcdefgh12 and sevench came back\n");
    round(&d, &[]);
    // what is too short to be a token without the sign is not one
    assert_eq!(
        read(&d.join("out/b.txt")),
        "<BEARER_2> and sevench came back\n"
    );
}
