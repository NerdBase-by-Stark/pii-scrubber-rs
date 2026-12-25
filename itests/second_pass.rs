//! The LLM pass (spec 11) end to end through `run::run_with`, with a stand-in model in
//! place of the HTTP client. This covers what the acceptance suite's two stub-server
//! tests check, on a machine where no loopback port may be opened: what each request
//! holds, how flagged values become known values, and the exit codes on a failed call.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use piiscrub_rs::commands;
use piiscrub_rs::config::Layer;
use piiscrub_rs::engine::is_token;
use piiscrub_rs::run::{self, RunArgs};
use piiscrub_rs::second_pass::{Model, SecondPass};
use piiscrub_rs::setup::Common;

type Log = Rc<RefCell<Vec<String>>>;

/// Flags every listed word a piece holds; fails every call when `fail` is set.
struct Stub {
    words: Vec<String>,
    log: Log,
    fail: bool,
}

impl Model for Stub {
    fn ask(&mut self, piece: &str) -> Result<String, String> {
        self.log.borrow_mut().push(piece.to_string());
        if self.fail {
            return Err("connection refused".into());
        }
        let found: Vec<&str> = self
            .words
            .iter()
            .map(String::as_str)
            .filter(|w| piece.contains(w))
            .collect();
        Ok(if found.is_empty() {
            "NONE".into()
        } else {
            found.join("\n")
        })
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn write(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}

fn args(src: &Path, out: &Path, vault: Option<&Path>, config: Option<&Path>) -> RunArgs {
    RunArgs {
        source: src.to_path_buf(),
        target: Some(out.to_path_buf()),
        common: Common {
            config: config.map(Path::to_path_buf),
            project: vault.map(Path::to_path_buf),
            no_progress: true,
            layer: Layer::default(),
            ..Common::default()
        },
        pii_dir: None,
        emit_entities: false,
        jobs: 1,
    }
}

/// Characters a request counts for under `max_chars`: each line plus its end.
fn measure(s: &str) -> usize {
    s.split('\n')
        .filter(|l| !l.is_empty())
        .map(|l| l.chars().count() + 1)
        .sum()
}

const MAX: usize = 300;

#[test]
fn flagged_values_become_known_in_every_file_later_runs_and_verify() {
    let d = scratch("second_flow");
    let src = d.join("src");
    let model = ["ProjQuillon", "ProjMarrowby", "ProjTessaly"];
    let detector = ["10.20.30.41", "10.20.30.42", "ann.lee@example.org"];
    write(
        &src.join("a.log"),
        "rec-1 meeting about ProjQuillon from 10.20.30.41 mail ann.lee@example.org\n",
    );
    let big: String = (0..60)
        .map(|i| {
            let v = if i % 20 == 0 { model[1] } else { "nothing" };
            format!("rec-{i:03} line about {v} from 10.20.30.42 here\n")
        })
        .collect();
    write(&src.join("b/big.log"), &big);
    write(
        &src.join("z-shared.log"),
        "also ProjQuillon here\nalso ProjMarrowby here\nand ProjTessaly too\n",
    );
    let cfg = d.join("llm.toml");
    write(&cfg, &format!("[llm]\nmax_chars = {MAX}\n"));
    let vault = d.join("vault");
    let log: Log = Rc::default();
    let make = |_: &piiscrub_rs::config::Config| {
        Ok(SecondPass::new(
            Box::new(Stub {
                words: model.iter().map(|w| w.to_string()).collect(),
                log: log.clone(),
                fail: false,
            }),
            MAX,
            false,
        ))
    };
    let out = d.join("out");
    let r = run::run_with(&args(&src, &out, Some(&vault), Some(&cfg)), Some(&make)).unwrap();
    assert_eq!(r.code, 0, "{:?}", r.stderr);

    let sent = log.borrow();
    assert!(sent.len() >= 3, "too few requests: {}", sent.len());
    let mut flagged: Vec<&str> = Vec::new();
    for (k, piece) in sent.iter().enumerate() {
        assert!(measure(piece) <= MAX, "request {k} is over max_chars");
        for v in detector {
            assert!(!piece.contains(v), "request {k} holds a detector value");
        }
        for v in &flagged {
            assert!(
                !piece.to_lowercase().contains(&v.to_lowercase()),
                "request {k} holds {v}, flagged earlier"
            );
        }
        flagged.extend(model.iter().filter(|w| piece.contains(*w)));
    }
    let big_requests = sent.iter().filter(|p| p.contains("rec-0")).count();
    assert!(
        big_requests >= 2,
        "big.log went in {big_requests} request(s)"
    );

    let map: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(vault.join("map.json")).unwrap()).unwrap();
    let entries = map["entries"].as_object().unwrap();
    let mut tokens = Vec::new();
    for v in model {
        let toks: Vec<&String> = entries
            .iter()
            .filter(|(_, e)| e["original"] == v)
            .map(|(t, _)| t)
            .collect();
        assert_eq!(toks.len(), 1, "{v} has {} entries", toks.len());
        assert!(
            is_token(toks[0]) && toks[0].starts_with("<LLM_"),
            "{}",
            toks[0]
        );
        assert_eq!(entries[toks[0].as_str()]["category"], "llm");
        tokens.push(toks[0].clone());
    }
    let a = fs::read_to_string(out.join("a.log")).unwrap();
    let b = fs::read_to_string(out.join("b/big.log")).unwrap();
    let z = fs::read_to_string(out.join("z-shared.log")).unwrap();
    assert!(a.contains(&tokens[0]) && b.contains(&tokens[1]), "{a}\n{b}");
    for t in &tokens {
        assert!(z.contains(t.as_str()), "z-shared.log lacks {t}: {z}");
    }
    for text in [&a, &b, &z] {
        for v in model.iter().chain(&detector) {
            assert!(!text.contains(v), "{v} left in the output");
        }
    }

    // a later run with the same vault and no pass keeps the tokens
    let s2 = d.join("s2");
    write(
        &s2.join("c.log"),
        "later ProjQuillon and ProjTessaly again\n",
    );
    let o2 = d.join("o2");
    let r2 = run::run(&args(&s2, &o2, Some(&vault), None)).unwrap();
    assert_eq!(r2.code, 0);
    let later = fs::read_to_string(o2.join("c.log")).unwrap();
    assert_eq!(
        later,
        format!("later {} and {} again\n", tokens[0], tokens[2])
    );

    // verify knows them too
    let common = args(&src, &out, Some(&vault), None).common;
    assert_eq!(commands::verify(&out, &common, None).unwrap().code, 0);
    write(&out.join("late.log"), "raw ProjMarrowby here\n");
    assert_eq!(commands::verify(&out, &common, None).unwrap().code, 10);
}

/// A zip of XML parts.
fn package(parts: &[(&str, &str)]) -> Vec<u8> {
    use std::io::Write;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in parts {
        w.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(data.as_bytes()).unwrap();
    }
    w.finish().unwrap().into_inner()
}

#[test]
fn office_and_database_text_goes_through_the_pass() {
    let d = scratch("second_office");
    let src = d.join("src");
    fs::create_dir_all(&src).unwrap();
    let rel = |kind: &str, target: &str| {
        format!(
            "<Relationships><Relationship Id=\"r1\" Type=\"/{kind}\" Target=\"{target}\"/></Relationships>"
        )
    };
    // the model flags one value in each file, and each file holds all three
    let docx = package(&[
        ("_rels/.rels", &rel("officeDocument", "d.xml")),
        (
            "d.xml",
            "<document><p><t>on Proj</t><t>Quillon from 10.20.30.41</t></p>\
             <p><t>and ProjMarrowby, ProjTessaly</t></p></document>",
        ),
    ]);
    let xlsx = package(&[
        ("_rels/.rels", &rel("officeDocument", "b.xml")),
        (
            "b.xml",
            "<workbook xmlns:r=\"r\"><sheets><sheet name=\"ProjMarrowby\" r:id=\"r1\"/></sheets></workbook>",
        ),
        ("_rels/b.xml.rels", &rel("worksheet", "s.xml")),
        (
            "s.xml",
            "<worksheet><sheetData><row><c t=\"str\"><v>ProjQuillon</v></c>\
             <c t=\"str\"><v>ProjTessaly, 10.20.30.42</v></c></row></sheetData></worksheet>",
        ),
    ]);
    let db = d.join("made.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(
            "CREATE TABLE ProjTessaly (ProjQuillon); INSERT INTO ProjTessaly VALUES ('ProjMarrowby');",
        )
        .unwrap();
    fs::write(src.join("a.docx"), &docx).unwrap();
    fs::write(src.join("b.xlsx"), &xlsx).unwrap();
    fs::copy(&db, src.join("c.db")).unwrap();
    // the same two in an archive
    let mut z = zip::ZipWriter::new(fs::File::create(src.join("d.zip")).unwrap());
    for (n, b) in [("m.docx", docx), ("m.db", fs::read(&db).unwrap())] {
        z.start_file(n, zip::write::SimpleFileOptions::default())
            .unwrap();
        std::io::Write::write_all(&mut z, &b).unwrap();
    }
    z.finish().unwrap();

    let log: Log = Rc::default();
    let words = ["ProjQuillon", "ProjMarrowby", "ProjTessaly"];
    let make = |_: &piiscrub_rs::config::Config| {
        Ok(SecondPass::new(
            Box::new(Stub {
                words: words.map(String::from).to_vec(),
                log: log.clone(),
                fail: false,
            }),
            MAX,
            false,
        ))
    };
    let out = d.join("out");
    let vault = d.join("vault");
    let r = run::run_with(&args(&src, &out, Some(&vault), None), Some(&make)).unwrap();
    assert_eq!(r.code, 0, "{:?}", r.stderr);
    let sent = log.borrow().concat();
    assert!(sent.contains("on ProjQuillon from <IP_1>"), "{sent}");
    assert!(!sent.contains("10.20.30.4"), "{sent}");
    let mut texts: Vec<String> = ["a.docx.txt", "b.xlsx.csv", "c.db.txt"]
        .iter()
        .map(|n| fs::read_to_string(out.join(n)).unwrap())
        .collect();
    let mut z = zip::ZipArchive::new(fs::File::open(out.join("d.zip")).unwrap()).unwrap();
    for n in ["m.docx.txt", "m.db.txt"] {
        let mut t = String::new();
        std::io::Read::read_to_string(&mut z.by_name(n).unwrap(), &mut t).unwrap();
        texts.push(t);
    }
    for t in &texts {
        assert!(!t.to_lowercase().contains("proj"), "{t}");
        for k in 1..=3 {
            assert_eq!(t.matches(&format!("<LLM_{k}>")).count(), 1, "{t}");
        }
    }
    let common = args(&src, &out, Some(&vault), None).common;
    assert_eq!(commands::verify(&out, &common, None).unwrap().code, 0);
}

#[test]
fn a_failed_call_warns_or_exits_11_and_leaves_the_detectors_result() {
    let d = scratch("second_fail");
    let src = d.join("src");
    let text: String = (0..30)
        .map(|i| format!("line {i} from 10.0.{i}.1 about ProjQuillon\n"))
        .collect();
    write(&src.join("a.log"), &text);
    write(&src.join("b.log"), "peer 10.9.9.9 only\n");
    let plain = d.join("plain");
    let s0 = d.join("s0");
    copy(&src, &s0);
    assert_eq!(run::run(&args(&s0, &plain, None, None)).unwrap().code, 0);
    for strict in [false, true] {
        let s = d.join(format!("s{strict}"));
        copy(&src, &s);
        let out = d.join(format!("o{strict}"));
        let log: Log = Rc::default();
        let make = |_: &piiscrub_rs::config::Config| {
            Ok(SecondPass::new(
                Box::new(Stub {
                    words: vec!["ProjQuillon".into()],
                    log: log.clone(),
                    fail: true,
                }),
                200,
                strict,
            ))
        };
        let r = run::run_with(&args(&s, &out, None, None), Some(&make)).unwrap();
        assert_eq!(r.code, if strict { 11 } else { 0 });
        assert_eq!(
            log.borrow().len(),
            1,
            "the pass goes on after a failed call"
        );
        assert!(r.stderr.iter().any(|l| l.contains("LLM pass stopped")));
        let summary = piiscrub_rs::json::to_stdout_string(&r.summary);
        assert_eq!(summary.contains("llm_strict_failed"), strict, "{summary}");
        for f in ["a.log", "b.log"] {
            assert_eq!(
                fs::read(out.join(f)).unwrap(),
                fs::read(plain.join(f)).unwrap(),
                "{f} differs from a run without the pass"
            );
        }
    }
}

/// A file that still fails verify is withheld, and its text never reaches the model
/// (spec 11). The test-faults hook stages one file raw; the variable it reads is set
/// for a child run of this same test, since a test may not change its own environment.
/// Run with `cargo test --features test-faults --test second_pass`.
#[cfg(feature = "test-faults")]
#[test]
fn a_file_that_fails_verify_is_never_sent() {
    const CHILD: &str = "PIISCRUB_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "a_file_that_fails_verify_is_never_sent",
                "--exact",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .env("PIISCRUB_TEST_FAULT", "raw-stage:raw.log")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let d = scratch("second_raw");
    let src = d.join("src");
    write(
        &src.join("raw.log"),
        "raw ProjQuillon from 10.61.2.3 mail cy.ro@example.org\n",
    );
    write(&src.join("ok.log"), "fine ProjMarrowby from 10.61.2.4\n");
    let log: Log = Rc::default();
    let make = |_: &piiscrub_rs::config::Config| {
        Ok(SecondPass::new(
            Box::new(Stub {
                words: vec!["ProjQuillon".into(), "ProjMarrowby".into()],
                log: log.clone(),
                fail: false,
            }),
            MAX,
            false,
        ))
    };
    let out = d.join("out");
    let r = run::run_with(&args(&src, &out, None, None), Some(&make)).unwrap();
    assert_ne!(r.code, 0, "a raw stage must fail the publish gate");
    assert!(!out.join("raw.log").exists(), "the raw file was published");
    let sent = log.borrow();
    assert!(
        sent.iter().any(|p| p.contains("ProjMarrowby")),
        "the clean file was not reviewed: {sent:?}"
    );
    for p in sent.iter() {
        for v in ["ProjQuillon", "10.61.2.3", "cy.ro@example.org", "raw "] {
            assert!(!p.contains(v), "the withheld file was sent: {p:?}");
        }
    }
}

fn copy(from: &Path, to: &Path) {
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            write(
                &to.join(e.file_name()),
                &fs::read_to_string(e.path()).unwrap(),
            );
        }
    }
}

/// Every spelling a file format can give `v`, written once or inside another string.
fn spellings(v: &str) -> Vec<String> {
    let json = |s: &str| {
        let t = serde_json::to_string(s).unwrap();
        t[1..t.len() - 1].to_string()
    };
    let hex: String = v.chars().map(|c| format!("\\u{:04x}", c as u32)).collect();
    let mut out = vec![
        v.to_string(),
        json(v),
        json(&json(v)),
        json(v).replace('/', "\\/"),
        v.replace('"', "\"\""),
        json(v).replace('"', "\"\""),
        json(v).replace("\\\"", "\\u0022"),
        hex,
    ];
    out.dedup();
    out
}

/// Files that hold `v` as each format writes it, after `a.log`, which holds it as it is.
fn spelled_tree(src: &Path, v: &str) {
    let all = spellings(v);
    let (json, slash, quote22, hex) = (&all[1], &all[3], &all[6], all.last().unwrap());
    write(&src.join("a.log"), &format!("note {v} here\n"));
    let doc = format!(
        "{{\"note\":\"{json}\",\"k {json}\":[\"on {slash}\",\"{quote22} it\",\"{hex}\"]}}\n"
    );
    write(&src.join("b.json"), &doc);
    write(&src.join("b2.jsonl"), &format!("{doc}{doc}"));
    write(&src.join("b3.json.dup1"), &doc);
    let rows = format!(
        "id,text\n1,\"{0}\"\n2,\"by {0}, ok\"\n",
        v.replace('"', "\"\"")
    );
    write(&src.join("c.csv"), &rows);
    // JSON in a CSV cell and in a log line, and in a string of JSON
    let inner = serde_json::to_string(&serde_json::json!({ "n": v })).unwrap();
    write(
        &src.join("c2.csv"),
        &format!("id,text\n1,\"{}\"\n", inner.replace('"', "\"\"")),
    );
    write(&src.join("d.log"), &format!("got {inner} and {hex}\n"));
    write(
        &src.join("d2.json"),
        &serde_json::to_string(&serde_json::json!({ "m": inner })).unwrap(),
    );
    let db = src.join("e.db");
    let c = rusqlite::Connection::open(&db).unwrap();
    c.execute_batch("CREATE TABLE t (a)").unwrap();
    c.execute("INSERT INTO t VALUES (?1)", [format!("cell {v}, end")])
        .unwrap();
    drop(c);
    let members = package(&[("in.json", &doc), ("in.csv", &rows), ("x/in.jsonl", &doc)]);
    fs::write(src.join("f.zip"), &members).unwrap();
    let mut z = zip::ZipWriter::new(fs::File::create(src.join("g.zip")).unwrap());
    z.start_file("deep.zip", zip::write::SimpleFileOptions::default())
        .unwrap();
    std::io::Write::write_all(&mut z, &members).unwrap();
    z.finish().unwrap();
}

/// The reviewer's case for ruling R35 (b), as given.
#[test]
fn a_value_the_model_has_named_is_not_sent_again_in_escaped_form() {
    let d = scratch("second_reviewed_case");
    let src = d.join("src");
    write(&src.join("a.log"), "Aster\"Vale\n");
    write(&src.join("b.json"), "{\"note\":\"Aster\\\"Vale\"}\n");
    let log: Log = Rc::default();
    let make = |_: &piiscrub_rs::config::Config| {
        Ok(SecondPass::new(
            Box::new(Stub {
                words: vec!["Aster\"Vale".into()],
                log: log.clone(),
                fail: false,
            }),
            MAX,
            false,
        ))
    };
    let a = args(&src, &d.join("out"), Some(&d.join("vault")), None);
    let r = run::run_with(&a, Some(&make)).unwrap();
    assert_eq!(r.code, 0, "{:?}", r.stderr);
    let sent = log.borrow();
    assert_eq!(sent[0], "Aster\"Vale\n");
    assert_eq!(sent.len(), 2);
    assert!(!sent[1].contains("Aster"), "sent again: {}", sent[1]);
}

#[test]
fn no_request_holds_a_known_value_however_its_file_spells_it() {
    // ruling R35 (b): the value is known from each source in turn; from the model, the
    // one request that taught it is the only one that may hold it
    for (k, v) in ["Aster\"Vale", "Quill/on\\58\"x"].into_iter().enumerate() {
        for from in ["model", "denylist", "entity", "detector", "name"] {
            for max in [100, 8000] {
                let d = scratch(&format!("second_spelled_{k}_{from}_{max}"));
                let src = d.join("src");
                spelled_tree(&src, v);
                let cfg = d.join("c.toml");
                let mut toml = String::new();
                let mut entities = None;
                match from {
                    "denylist" => {
                        toml = format!("denylist = [{}]\n", serde_json::to_string(v).unwrap());
                    }
                    "entity" => {
                        let p = d.join("e.csv");
                        let cell = v.replace('"', "\"\"");
                        write(
                            &p,
                            &format!(
                                "id,type,pretty_name,identifiers,notes\nDEV0001,x,y,\"{cell}\",\n"
                            ),
                        );
                        entities = Some(p);
                    }
                    "detector" => {
                        // a quoted secret ends at its own kind of quote
                        write(&src.join("z.log"), &format!("pass{}='{v}'\n", "word"));
                    }
                    "name" if !v.contains('/') => {
                        toml = format!("denylist = [{}]\n", serde_json::to_string(v).unwrap());
                        write(&src.join(format!("a {v}.log")), "ok\n");
                    }
                    _ => {}
                }
                write(&cfg, &toml);
                let log: Log = Rc::default();
                let make = |_: &piiscrub_rs::config::Config| {
                    Ok(SecondPass::new(
                        Box::new(Stub {
                            words: vec![v.to_string()],
                            log: log.clone(),
                            fail: false,
                        }),
                        max,
                        false,
                    ))
                };
                let mut a = args(&src, &d.join("out"), Some(&d.join("vault")), Some(&cfg));
                a.common.entities = entities;
                let r = run::run_with(&a, Some(&make)).unwrap();
                assert_eq!(r.code, 0, "{from}: {:?}", r.stderr);
                let sent = log.borrow();
                assert!(sent.len() > 8, "{from}: {} requests", sent.len());
                let holds = |p: &String| spellings(v).iter().any(|s| p.contains(s.as_str()));
                let held: Vec<&String> = sent.iter().filter(|p| holds(p)).collect();
                let taught = usize::from(
                    !matches!(from, "denylist" | "entity" | "detector") && toml.is_empty(),
                );
                assert_eq!(held.len(), taught, "{v} from {from}, {max}: {held:#?}");
                // the structure still reaches the model
                assert!(
                    sent.iter().any(|p| p.contains("\"note\": \"<")),
                    "{sent:#?}"
                );
                let target = d.join("out");
                let v = commands::verify(&target, &a.common, None).unwrap();
                assert_eq!(v.code, 0, "{from}");
            }
        }
    }
}

#[test]
fn a_value_flagged_in_one_piece_is_replaced_in_the_escaped_text_of_later_ones() {
    // one long JSON line and one CSV cell, cut many times: no part of the value may be
    // sent after the piece that taught it, wherever the cuts fall
    let v = "Aster\"Vale";
    for (name, data) in [
        ("a.json", {
            let items: Vec<String> = (0..80)
                .map(|i| format!("{} {v} it", "w".repeat(i % 37)))
                .collect();
            serde_json::to_string(&serde_json::json!({ "n": items.join(" ") })).unwrap()
        }),
        ("a.csv", {
            let items: Vec<String> = (0..80)
                .map(|i| format!("{} {v} it", "w".repeat(i % 37)))
                .collect();
            format!("a,b\n1,\"{}\"\n", items.join(" ").replace('"', "\"\""))
        }),
    ] {
        let d = scratch(&format!("second_long_{name}"));
        let src = d.join("src");
        write(&src.join(name), &data);
        let log: Log = Rc::default();
        let make = |_: &piiscrub_rs::config::Config| {
            Ok(SecondPass::new(
                Box::new(Stub {
                    words: vec![v.to_string()],
                    log: log.clone(),
                    fail: false,
                }),
                90,
                false,
            ))
        };
        let a = args(&src, &d.join("out"), Some(&d.join("vault")), None);
        let r = run::run_with(&a, Some(&make)).unwrap();
        assert_eq!(r.code, 0, "{:?}", r.stderr);
        let sent = log.borrow();
        let first = sent.iter().position(|p| p.contains(v)).expect("taught");
        for p in &sent[first + 1..] {
            assert!(!p.contains("Aster") && !p.contains("Vale"), "{name}: {p}");
        }
        let out = fs::read_to_string(d.join("out").join(name)).unwrap();
        assert!(!out.contains("Aster") && !out.contains("Vale"), "{out}");
        assert_eq!(out.matches("<LLM_1>").count(), 80);
    }
}

#[test]
fn a_value_flagged_as_a_log_writes_it_is_replaced_where_a_file_reads_it() {
    // the log holds a line of JSON, so the model names the value with its escape; the
    // structured file shows it without
    let d = scratch("second_escaped_first");
    let src = d.join("src");
    write(&src.join("a.log"), "got {\"n\":\"Aster\\\"Vale\"}\n");
    write(&src.join("b.json"), "{\"n\":\"Aster\\\"Vale\"}\n");
    let log: Log = Rc::default();
    let make = |_: &piiscrub_rs::config::Config| {
        Ok(SecondPass::new(
            Box::new(Stub {
                words: vec!["Aster\\\"Vale".into()],
                log: log.clone(),
                fail: false,
            }),
            MAX,
            false,
        ))
    };
    let a = args(&src, &d.join("out"), Some(&d.join("vault")), None);
    let r = run::run_with(&a, Some(&make)).unwrap();
    assert_eq!(r.code, 0, "{:?}", r.stderr);
    let sent = log.borrow();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(!sent[1].contains("Vale"), "{sent:?}");
    let b = fs::read_to_string(d.join("out/b.json")).unwrap();
    assert!(!b.contains("Vale"), "{b}");
}

#[test]
fn a_token_with_a_long_name_is_never_cut_for_a_request() {
    for len in [300, 5000] {
        let d = scratch(&format!("second_long_token_{len}"));
        let src = d.join("src");
        let name = "A".repeat(len);
        write(
            &src.join("a.log"),
            &format!("{}\n", "seen quillon58 here ".repeat(40)),
        );
        let cfg = d.join("c.toml");
        write(
            &cfg,
            &format!("[[custom]]\nname = \"{name}\"\nvalue = \"quillon58\"\ntype = \"literal\"\n"),
        );
        let log: Log = Rc::default();
        let make = |_: &piiscrub_rs::config::Config| {
            Ok(SecondPass::new(
                Box::new(Stub {
                    words: vec![],
                    log: log.clone(),
                    fail: false,
                }),
                MAX,
                false,
            ))
        };
        let r = run::run_with(&args(&src, &d.join("out"), None, Some(&cfg)), Some(&make)).unwrap();
        assert_eq!(r.code, 0, "{:?}", r.stderr);
        for p in log.borrow().iter() {
            assert!(!p.contains("quillon58"));
            let rest = p.replace(&format!("<{name}_1>"), "");
            assert!(!rest.contains("AA"), "a part of a token was sent: {rest}");
        }
        assert!(!log.borrow().is_empty());
    }
}

#[test]
fn a_long_line_of_escaped_values_is_never_cut_inside_one() {
    // R36: a plain line longer than `max_chars`, full of denylist words written with
    // escapes and doubled quotes; no request may hold a part of one. The words are pieces
    // that stand nowhere else, so any two characters of one that go out are seen.
    let words = [
        "QZKW\\XVJQ",
        "\u{17d}\u{153}\u{17d} \"ZKXV\" WQ/JZ",
        "KQXZ\u{1F600}VWKJ",
    ];
    let hex = |v: &str| -> String {
        let units = v.encode_utf16();
        units.map(|u| format!("\\u{u:04X}")).collect()
    };
    let esc = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"");
    let spell = |v: &str, n: usize| match n % 6 {
        0 => esc(v),
        1 => hex(v),
        2 => v.replace('"', "\"\""),
        3 => esc(&esc(v)),
        4 => esc(&hex(v)),
        _ => esc(v).replace('/', "\\/"),
    };
    for (case, max) in [(0, 23), (1, 40), (2, 64), (3, 150)] {
        let d = scratch(&format!("second_cuts_{case}"));
        let src = d.join("src");
        let mut line = String::from("m=");
        let mut n = 0;
        while line.len() < 30_000 {
            let gap = "lorem ipsum,dolor;amet".get(..n % 23).unwrap();
            line.push_str(&format!("{gap}|{}|", spell(words[n % 3], n / 3 + case)));
            n += 1;
        }
        write(&src.join("a.log"), &format!("{line}\n"));
        let cfg = d.join("c.toml");
        let list: Vec<String> = words.iter().map(|w| format!("\"{}\"", esc(w))).collect();
        write(
            &cfg,
            &format!(
                "denylist = [{}]\n[llm]\nmax_chars = {max}\n",
                list.join(", ")
            ),
        );
        // the pass is handed the source as well as the copy, whose values are gone
        // already: it must be safe by itself
        let log: Log = Rc::default();
        let model = Stub {
            words: vec!["ipsum".into()],
            log: log.clone(),
            fail: false,
        };
        let mut pass = SecondPass::new(Box::new(model), max, false);
        let mut vault = piiscrub_rs::vault::Vault::new();
        for w in words {
            vault.resolve_plain("denylist", "DENY", w, false);
        }
        pass.begin(&vault, &|_, _, _| false);
        let no_skip = |_: &str, _: &str| false;
        let enc = piiscrub_rs::encoding::Enc::Utf8;
        pass.review_file(&src.join("a.log"), enc, None, &mut vault, &no_skip)
            .unwrap();
        assert_eq!(pass.failure(), None);
        assert!(log.borrow().len() > 50, "{}", log.borrow().len());
        for p in log.borrow().iter() {
            assert!(measure(p) <= max, "over {max}: {p}");
            // what is left is the padding, tokens and what goes between
            let mut rest = p.clone();
            while let (Some(a), Some(b)) = (rest.find('<'), rest.find('>')) {
                rest.replace_range(a..=b, "");
            }
            assert!(
                !rest.contains(['\\', '/', '"', '\u{17d}', '\u{153}', '\u{1F600}'])
                    && !rest
                        .chars()
                        .any(|c| c.is_ascii_uppercase() || c.is_ascii_digit()),
                "max {max}: {p:?}"
            );
        }
        // and through the whole program
        let log2: Log = Rc::default();
        let make = |_: &piiscrub_rs::config::Config| {
            let model = Stub {
                words: vec!["dolor;am".into()],
                log: log2.clone(),
                fail: false,
            };
            Ok(SecondPass::new(Box::new(model), max, false))
        };
        let r = run::run_with(&args(&src, &d.join("out"), None, Some(&cfg)), Some(&make)).unwrap();
        assert_eq!(r.code, 0, "{:?}", r.stderr);
        for p in log2.borrow().iter() {
            assert!(!p.contains(['\\', '\u{17d}']) && !p.contains("ZK"), "{p:?}");
        }
    }
}

#[test]
fn a_flagged_value_with_escapes_is_not_sent_in_part_later_on_its_line() {
    // the value becomes known by the reply to the first piece; its other spellings on the
    // same long line are then cut around too
    let value = "Quarzit\\\\Vermeil";
    let all: String = "Quarzit\\Vermeil"
        .encode_utf16()
        .map(|u| format!("\\u{u:04x}"))
        .collect();
    for max in [37, 60, 90] {
        let mut line = format!("first {value} then ");
        for n in 0..200 {
            line.push_str(&";abcdefgh"[..n % 10]);
            line.push(',');
            line.push_str(if n % 2 == 0 { &all } else { value });
            line.push(',');
        }
        let log: Log = Rc::default();
        let model = Stub {
            words: vec![value.into()],
            log: log.clone(),
            fail: false,
        };
        let mut pass = SecondPass::new(Box::new(model), max, false);
        let mut vault = piiscrub_rs::vault::Vault::new();
        pass.begin(&vault, &|_, _, _| false);
        pass.review_text(&line, &mut vault, &|_, _| false).unwrap();
        for p in log.borrow().iter().skip(1) {
            for part in ["Quar", "arzit", "Ver", "meil", "\\u00"] {
                assert!(!p.contains(part), "max {max}: {p:?}");
            }
        }
    }
}
