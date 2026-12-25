//! Ruling R33: a login is one value in any letter case, in every place a known value is
//! replaced, checked or put back. Synthetic data only.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use piiscrub_rs::archive::Format;
use piiscrub_rs::archive::read::Times;
use piiscrub_rs::archive::write::Writer;

/// One login in the spellings the tests use; the first is the one a log line teaches.
const SPELLINGS: [&str; 4] = ["quillon58", "QUILLON58", "Quillon58", "qUILLoN58"];

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("login-case-{name}"));
    if d.exists() {
        fs::remove_dir_all(&d).unwrap();
    }
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_piiscrub-rs"))
        .args(args)
        .output()
        .unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn write(p: &Path, data: impl AsRef<[u8]>) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn text(p: &Path) -> String {
    fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[track_caller]
fn expect(r: &Output, code: i32) {
    assert_eq!(
        r.status.code(),
        Some(code),
        "{}\n{}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
}

fn json(r: &Output) -> serde_json::Value {
    serde_json::from_slice(&r.stdout).unwrap()
}

/// A line that teaches the run the login `who`, or shows it one more time.
fn login(who: &str) -> String {
    format!("us{}={who} ok\n", "er")
}

fn utf16(t: &str) -> Vec<u8> {
    let mut v = vec![0xff, 0xfe];
    v.extend(t.encode_utf16().flat_map(u16::to_le_bytes));
    v
}

fn zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "login-case-{}-{:?}.zip",
        std::process::id(),
        std::thread::current().id()
    ));
    let times = Times {
        mtime: 1_767_225_600,
        mode: 0o644,
        zip: None,
    };
    let mut w = Writer::create(&p, Format::Zip).unwrap();
    for (name, data) in members {
        w.file(name.as_bytes(), &times, data.len() as u64, &mut &data[..])
            .unwrap();
    }
    w.finish().unwrap();
    let b = fs::read(&p).unwrap();
    fs::remove_file(&p).unwrap();
    b
}

/// A classic capture of one UDP packet (discard port) that carries `payload`.
fn pcap(payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 0xb2, 0x02, 0, 0, 0, 0, 0xa1, 0x08, 0x00];
    f.extend([0x45, 0]);
    f.extend(((28 + payload.len()) as u16).to_be_bytes());
    f.extend([0, 1, 0x40, 0, 64, 17, 0, 0]);
    f.extend([192, 0, 2, 1, 192, 0, 2, 2]);
    f.extend(40000u16.to_be_bytes());
    f.extend(9u16.to_be_bytes());
    f.extend(((8 + payload.len()) as u16).to_be_bytes());
    f.extend([0, 0]);
    f.extend(payload);
    let mut out = 0xa1b2_c3d4u32.to_le_bytes().to_vec();
    out.extend([2, 0, 4, 0]);
    for v in [
        0,
        0,
        65535,
        1,
        1_700_000_000,
        0,
        f.len() as u32,
        f.len() as u32,
    ] {
        out.extend(u32::to_le_bytes(v));
    }
    out.extend(f);
    out
}

/// Every name and content below `root`, archive members included, as (path, text);
/// UTF-16 files are decoded.
fn contents(root: &Path) -> Vec<(String, String)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = s(p.strip_prefix(root).unwrap()).to_string();
            if p.is_dir() {
                walk(root, &p, out);
            } else if rel.ends_with(".zip") {
                let mut z = zip::ZipArchive::new(fs::File::open(&p).unwrap()).unwrap();
                for i in 0..z.len() {
                    let mut m = z.by_index(i).unwrap();
                    let mut t = String::new();
                    m.read_to_string(&mut t).unwrap();
                    out.push((format!("{rel}!{}", m.name().unwrap()), t));
                }
            } else {
                let b = fs::read(&p).unwrap();
                let t = match b.strip_prefix(&[0xff, 0xfe]) {
                    Some(u) => {
                        let units: Vec<u16> = u
                            .chunks(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        String::from_utf16(&units).unwrap()
                    }
                    None => String::from_utf8(b).unwrap(),
                };
                out.push((rel, t));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// No name and no content below `root` holds `value` in any letter case.
#[track_caller]
fn holds_none(root: &Path, value: &str) {
    let low = value.to_lowercase();
    for (name, body) in contents(root) {
        assert!(!name.to_lowercase().contains(&low), "name {name}");
        assert!(!body.to_lowercase().contains(&low), "{name}: {body:.300}");
    }
}

/// The entries of a decode map, or of a vault's map, as (token, original, category), in file order.
fn entries(decode: &Path) -> Vec<(String, String, String)> {
    let v: serde_json::Value = serde_json::from_str(&text(decode)).unwrap();
    v.get("entries")
        .unwrap_or(&v)
        .as_object()
        .unwrap()
        .iter()
        .filter(|(k, _)| k.starts_with('<'))
        .map(|(k, e)| {
            let f = |n: &str| e[n].as_str().unwrap().to_string();
            (k.clone(), f("original"), f("category"))
        })
        .collect()
}

fn logins(decode: &Path) -> Vec<(String, String)> {
    entries(decode)
        .into_iter()
        .filter(|e| e.2 == "login")
        .map(|e| (e.0, e.1))
        .collect()
}

fn one(token: &str, original: &str) -> Vec<(String, String)> {
    vec![(token.to_string(), original.to_string())]
}

/// A vault map with the plain entries `(token, original, category)`, each under the key
/// an older build wrote: the value as written.
fn vault(dir: &Path, list: &[(&str, &str, &str)]) {
    let mut keys = serde_json::Map::new();
    let mut ents = serde_json::Map::new();
    let mut counters = serde_json::Map::new();
    for (tok, orig, cat) in list {
        keys.insert(format!("C\0{cat}\0{orig}"), (*tok).into());
        ents.insert(
            tok.to_string(),
            serde_json::json!({"original": orig, "category": cat, "count": 1, "files": ["old.log"], "entity": null}),
        );
        let (prefix, n) = tok.trim_matches(['<', '>']).rsplit_once('_').unwrap();
        counters.insert(prefix.to_string(), n.parse::<i64>().unwrap().into());
    }
    let map = serde_json::json!({
        "_schema": "piiscrub-vault/1", "key_index": keys, "entries": ents,
        "counters": counters, "entities": {}, "entity_counters": {}, "nets": {}
    });
    write(&dir.join("map.json"), serde_json::to_string(&map).unwrap());
}

#[test]
fn a_login_in_any_case_is_one_token_in_every_kind_of_file_and_name() {
    let d = scratch("everywhere");
    let src = d.join("src");
    let [low, up, cap, mix] = SPELLINGS;
    // read before the line that teaches the login
    write(&src.join("a.log"), format!("{up} came by, then ({cap})\n"));
    write(
        &src.join("b.log"),
        format!("{}{up} {cap},{mix};{low}\n{}", login(low), login(mix)),
    );
    write(&src.join(format!("{up}/{cap}.log")), "nothing here\n");
    write(
        &src.join("c.json"),
        format!(
            "{{\"name\": \"{up}\", \"us{}\": \"{cap}\", \"esc\": \"\\u0051UILLON58\"}}\n",
            "er"
        ),
    );
    write(&src.join("d.csv"), format!("id,who\n1,{up}\n2,\"{mix}\"\n"));
    write(
        &src.join("e.jsonl"),
        format!("{{\"who\": \"{cap}\"}}\n{{\"who\": \"by {up} now\"}}\n"),
    );
    write(
        &src.join("f.pcap"),
        pcap(format!("hello {up} bye {mix}").as_bytes()),
    );
    write(
        &src.join("g.zip"),
        zip(&[
            (&format!("{up}/notes-{cap}.log"), b"plain\n"),
            ("m.log", format!("seen {mix} here\n").as_bytes()),
            ("m.json", format!("{{\"who\": \"{up}\"}}\n").as_bytes()),
        ]),
    );
    write(&src.join("h.log"), utf16(&format!("wide {up} and {cap}\n")));
    // longer than one 8 MiB block of the stream, each line in another spelling
    let long: String = (0..240_000)
        .map(|i| format!("{i:06} filler text by {} and more\n", SPELLINGS[i % 4]))
        .collect();
    assert!(long.len() > 8 << 20);
    write(&src.join("i.log"), &long);

    let sc = run(&["scan", s(&src)]);
    expect(&sc, 0);
    let out = d.join("out");
    let st = run(&["strip", s(&src), s(&out)]);
    expect(&st, 0);
    assert_eq!(json(&sc)["would_replace"], json(&st)["replacements"]);

    let decode = src.join("_pii/decode.json");
    assert_eq!(logins(&decode), one("<LOGIN_1>", low));
    holds_none(&out, low);
    let got = |rel: &str| {
        contents(&out)
            .into_iter()
            .find(|c| c.0 == rel)
            .unwrap_or_else(|| panic!("no {rel}"))
            .1
    };
    let t = "<LOGIN_1>";
    assert_eq!(got("a.log"), format!("{t} came by, then ({t})\n"));
    assert_eq!(
        got("b.log"),
        format!("{}{t} {t},{t};{t}\n{}", login(t), login(t))
    );
    assert_eq!(got("{LOGIN_1}/{LOGIN_1}.log"), "nothing here\n");
    assert_eq!(got("c.json").matches(t).count(), 3);
    assert_eq!(got("d.csv").matches(t).count(), 2);
    assert_eq!(got("e.jsonl").matches(t).count(), 2);
    assert_eq!(got("f.pcap.txt").matches(t).count(), 2);
    assert_eq!(got("g.zip!{LOGIN_1}/notes-{LOGIN_1}.log"), "plain\n");
    assert_eq!(got("g.zip!m.log"), format!("seen {t} here\n"));
    assert_eq!(got("g.zip!m.json").matches(t).count(), 1);
    assert_eq!(got("h.log"), format!("wide {t} and {t}\n"));
    assert_eq!(got("i.log").matches(t).count(), 240_000);
    expect(&run(&["verify", s(&out), "--map", s(&decode)]), 0);

    // verify fails on each spelling written back, in content and in a name
    for sp in SPELLINGS {
        let bad = d.join("bad");
        write(&bad.join("x.log"), format!("back {sp} again\n"));
        expect(&run(&["verify", s(&bad), "--map", s(&decode)]), 10);
        fs::remove_dir_all(&bad).unwrap();
        write(&bad.join(format!("{sp}.log")), "clean\n");
        expect(&run(&["verify", s(&bad), "--map", s(&decode)]), 10);
        fs::remove_dir_all(&bad).unwrap();
    }

    // the spelling the map holds comes back, in every place
    let back = d.join("back");
    expect(
        &run(&["reverse", s(&out), s(&back), "--map", s(&decode)]),
        0,
    );
    assert_eq!(
        text(&back.join("a.log")),
        format!("{low} came by, then ({low})\n")
    );
    assert!(back.join(format!("{low}/{low}.log")).is_file());
}

#[test]
fn record_output_holds_no_spelling_either() {
    let d = scratch("records");
    let [low, up, cap, _] = SPELLINGS;
    let src = d.join("src");
    write(
        &src.join(format!("{up}.log")),
        format!("{cap} first\n{}", login(low)),
    );
    for fmt in ["jsonl", "csv"] {
        let out = d.join(fmt);
        expect(&run(&["strip", s(&src), s(&out), "--out-format", fmt]), 0);
        holds_none(&out, low);
        assert!(out.join(format!("{{LOGIN_1}}.log.{fmt}")).is_file());
    }
}

#[test]
fn a_later_run_into_the_same_vault_keeps_the_one_token() {
    let d = scratch("later-run");
    let [low, up, cap, mix] = SPELLINGS;
    let v = d.join("vault");
    let strip = |n: &str, body: String| {
        let (src, out) = (d.join(format!("src{n}")), d.join(format!("out{n}")));
        write(&src.join("x.log"), body);
        expect(&run(&["strip", s(&src), s(&out), "--project", s(&v)]), 0);
        text(&out.join("x.log"))
    };
    assert_eq!(strip("1", login(up)), login("<LOGIN_1>"));
    // as a known value only, then read by the detector, in spellings not yet met
    assert_eq!(
        strip("2", format!("by {low} or {cap}\n")),
        "by <LOGIN_1> or <LOGIN_1>\n"
    );
    assert_eq!(
        strip("3", login(low) + &login(mix) + &login(up)),
        login("<LOGIN_1>").repeat(3)
    );
    assert_eq!(logins(&v.join("map.json")), one("<LOGIN_1>", up));
}

#[test]
fn letters_outside_ascii_fold_as_they_do_for_host_names() {
    let d = scratch("non-ascii");
    let src = d.join("src");
    let pairs = [
        ("j\u{fc}rgen77", "J\u{dc}RGEN77"),
        ("stra\u{df}er9", "STRASSER9"),
        (
            "\u{3c3}\u{3bf}\u{3c6}\u{3bf}\u{3c2}4",
            "\u{3a3}\u{39f}\u{3a6}\u{39f}\u{3a3}4",
        ),
        ("\u{436}\u{443}\u{43a}8", "\u{416}\u{423}\u{41a}8"),
    ];
    for (i, (a, b)) in pairs.iter().enumerate() {
        // one spelling before the login is learned, one read by the detector after it
        write(&src.join(format!("{i}a.log")), format!("seen {b} first\n"));
        write(&src.join(format!("{i}b.log")), login(a) + &login(b));
        write(
            &src.join(format!("{i}c-{b}.log")),
            utf16(&format!("wide {b} and {a}\n")),
        );
    }
    let out = d.join("out");
    expect(&run(&["strip", s(&src), s(&out)]), 0);
    let decode = src.join("_pii/decode.json");
    let want: Vec<(String, String)> = pairs
        .iter()
        .enumerate()
        .map(|(i, p)| (format!("<LOGIN_{}>", i + 1), p.0.to_string()))
        .collect();
    assert_eq!(logins(&decode), want);
    for (i, (a, b)) in pairs.iter().enumerate() {
        holds_none(&out, a);
        holds_none(&out, b);
        assert_eq!(
            text(&out.join(format!("{i}a.log"))),
            format!("seen <LOGIN_{}> first\n", i + 1)
        );
        let bad = d.join("bad");
        write(&bad.join("x.log"), format!("back {b}\n"));
        expect(&run(&["verify", s(&bad), "--map", s(&decode)]), 10);
    }
}

#[test]
fn a_credential_and_a_basic_header_stay_exact() {
    let d = scratch("exact");
    let src = d.join("src");
    // built from pieces, so no file holds a credential-shaped literal
    let key = format!("pass{}", "word");
    let secret = format!("Wx{}", "7qLm");
    let b64 = format!("c3lu{}", "OnRoZXRpYw");
    let head = format!("Authori{}: Ba{} ", "zation", "sic");
    let (secret_up, b64_low) = (secret.to_uppercase(), b64.to_lowercase());
    write(
        &src.join("a.log"),
        format!("{key}={secret} x\n{head}{b64}\n{secret} {secret_up} {b64} {b64_low}\n"),
    );
    // two passwords that differ only in case are two values
    write(&src.join("b.log"), format!("{key}={secret_up} x\n"));
    let out = d.join("out");
    expect(&run(&["strip", s(&src), s(&out)]), 0);
    let decode = src.join("_pii/decode.json");
    let got: Vec<(String, String)> = entries(&decode).into_iter().map(|e| (e.0, e.1)).collect();
    assert_eq!(
        got,
        [
            ("<SECRET_1>".to_string(), secret.clone()),
            ("<BASIC_1>".to_string(), b64.clone()),
            ("<SECRET_2>".to_string(), secret_up),
        ]
    );
    assert_eq!(
        text(&out.join("a.log")),
        format!("{key}=<SECRET_1> x\n{head}<BASIC_1>\n<SECRET_1> <SECRET_2> <BASIC_1> {b64_low}\n")
    );
}

#[test]
fn an_older_vault_with_two_spellings_keeps_both_tokens() {
    let d = scratch("old-vault");
    let [low, up, cap, mix] = SPELLINGS;
    // the second entry is the lower-case one, so its key is also the folded one
    for (n, first, second) in [("up-first", up, low), ("low-first", low, up)] {
        let v = d.join(n);
        vault(
            &v,
            &[
                ("<LOGIN_1>", first, "login"),
                ("<LOGIN_2>", second, "login"),
            ],
        );
        let before: serde_json::Value = serde_json::from_str(&text(&v.join("map.json"))).unwrap();
        let src = d.join(format!("{n}-src"));
        write(
            &src.join("x.log"),
            format!(
                "{}{}{}bare {first} {second} {cap} {mix}\n",
                login(first),
                login(second),
                login(cap)
            ),
        );
        let out = d.join(format!("{n}-out"));
        expect(&run(&["strip", s(&src), s(&out), "--project", s(&v)]), 0);
        let (a, b) = ("<LOGIN_1>", "<LOGIN_2>");
        assert_eq!(
            text(&out.join("x.log")),
            format!("{}{}{}bare {a} {b} {a} {a}\n", login(a), login(b), login(a)),
            "{n}"
        );
        let after: serde_json::Value = serde_json::from_str(&text(&v.join("map.json"))).unwrap();
        assert_eq!(before["key_index"], after["key_index"], "{n}");
        assert_eq!(after["entries"].as_object().unwrap().len(), 2);
        // both still reverse to their own original
        let back = d.join(format!("{n}-back.log"));
        let r = run(&[
            "reverse",
            s(&out.join("x.log")),
            s(&back),
            "--map",
            s(&v.join("map.json")),
        ]);
        expect(&r, 0);
        assert!(text(&back).ends_with(&format!("bare {first} {second} {first} {first}\n")));
        // reconcile and folder reverse replace tokens only; what they say about a file
        // they leave out shows no spelling of the login
        let deliv = d.join(format!("{n}-deliv"));
        write(&deliv.join("y.log"), format!("{a} {b}\n"));
        write(&deliv.join(format!("{mix}.bin")), [0u8, 0]);
        let map = v.join("map.json");
        for cmd in ["reconcile", "reverse"] {
            let to = d.join(format!("{n}-{cmd}"));
            let r = run(&[cmd, s(&deliv), s(&to), "--map", s(&map)]);
            expect(&r, 12);
            let said = format!(
                "{}{}{}",
                String::from_utf8_lossy(&r.stdout),
                String::from_utf8_lossy(&r.stderr),
                fs::read_to_string(to.join("_WITHHELD.txt")).unwrap_or_default()
            );
            assert!(said.contains("no-extractor"), "{cmd}: {said}");
            assert!(!said.to_lowercase().contains(low), "{cmd}: {said}");
        }
    }
}

#[test]
fn an_older_vault_with_one_spelling_links_a_new_one_to_it() {
    let d = scratch("old-vault-one");
    let [low, up, cap, _] = SPELLINGS;
    let v = d.join("vault");
    vault(&v, &[("<LOGIN_1>", up, "login")]);
    let src = d.join("src");
    write(&src.join("x.log"), login(cap) + &login(low));
    let out = d.join("out");
    expect(&run(&["strip", s(&src), s(&out), "--project", s(&v)]), 0);
    assert_eq!(text(&out.join("x.log")), login("<LOGIN_1>").repeat(2));
    let map: serde_json::Value = serde_json::from_str(&text(&v.join("map.json"))).unwrap();
    // the old line, and one new line under the folded key (spec 5.4 rule 3)
    assert_eq!(
        map["key_index"],
        serde_json::json!({format!("C\0login\0{up}"): "<LOGIN_1>", format!("C\0login\0{low}"): "<LOGIN_1>"})
    );
}

#[test]
fn an_entity_that_names_a_login_in_another_case_wins() {
    let d = scratch("entity");
    let [low, up, cap, _] = SPELLINGS;
    // the vault already knows the login by a plain token
    let v = d.join("vault");
    vault(&v, &[("<LOGIN_1>", low, "login")]);
    let ent = d.join("ent.csv");
    write(
        &ent,
        format!("id,type,pretty_name,identifiers,notes\nu1,person,Q,{up},\n"),
    );
    let src = d.join("src");
    write(
        &src.join(format!("{cap}.log")),
        format!("{}bare {cap} {up}, x.{low}\n", login(low)),
    );
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--project",
        s(&v),
        "--entities",
        s(&ent),
    ]);
    expect(&r, 0);
    holds_none(&out, low);
    let (name, body) = contents(&out).remove(0);
    let t = format!(
        "<{}>",
        name.trim_start_matches('{').trim_end_matches("}.log")
    );
    assert!(t.contains('.') && !t.contains("LOGIN"), "{t}");
    assert_eq!(body, format!("{}bare {t} {t}, x.{t}\n", login(&t)));
    let map = v.join("map.json");
    expect(&run(&["verify", s(&out), "--map", s(&map)]), 0);
    // the older plain token still reverses
    let old = d.join("old.log");
    write(&old, "<LOGIN_1>\n");
    let back = d.join("back.log");
    expect(&run(&["reverse", s(&old), s(&back), "--map", s(&map)]), 0);
    assert_eq!(text(&back), format!("{low}\n"));
}

#[test]
fn the_allowlist_keeps_a_login_that_is_an_ordinary_word() {
    let d = scratch("allow");
    let src = d.join("src");
    write(
        &src.join("x.log"),
        format!("{}Backup of BACKUP done\n", login("backup")),
    );
    let cfg = d.join("c.toml");
    write(&cfg, "allowlist = [\"Backup\"]\n");
    let out = d.join("out");
    expect(&run(&["strip", s(&src), s(&out), "--config", s(&cfg)]), 0);
    assert_eq!(text(&out.join("x.log")), text(&src.join("x.log")));
    // without it, the cost the README states
    let out = d.join("out2");
    expect(&run(&["strip", s(&src), s(&out)]), 0);
    assert!(text(&out.join("x.log")).ends_with("<LOGIN_1> of <LOGIN_1> done\n"));
}
