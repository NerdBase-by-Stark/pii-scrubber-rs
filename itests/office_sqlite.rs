//! End-to-end checks of Office files and SQLite databases (chunk C5) that the
//! acceptance suite does not reach: the same file on its own and in archives of any
//! depth, compressed files, values a CSV cell writes with doubled quotes, records,
//! side files, limits shared across an archive, and the private scratch files.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use piiscrub_rs::archive::read::Times;
use piiscrub_rs::archive::write::Writer;
use piiscrub_rs::archive::{Comp, Format};
use rusqlite::Connection;

const OD: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("office-{name}"));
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

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn json(r: &Output) -> serde_json::Value {
    serde_json::from_slice(&r.stdout).unwrap()
}

/// The sorted names of what stands in the folder `d`.
fn names(d: &Path) -> Vec<String> {
    let mut l: Vec<_> = fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    l.sort();
    l
}

/// Strip `d/src` into `d/out`, expecting exit code `code`, then verify the copy with the
/// run's map. Returns the report.
fn strip(d: &Path, code: i32, more: &[&str]) -> serde_json::Value {
    let (src, out) = (d.join("src"), d.join("out"));
    let r = run(&[&["strip", s(&src), s(&out), "--no-progress"], more].concat());
    let err = String::from_utf8_lossy(&r.stderr);
    assert_eq!(r.status.code(), Some(code), "{err}");
    let map = src.join("_pii/decode.json");
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
    assert_eq!(v.status.code(), Some(0), "{}", json(&v));
    // the scratch copies of what was read are gone
    let left: Vec<_> = fs::read_dir(src.join("_pii"))
        .unwrap()
        .filter(|e| e.as_ref().unwrap().path().is_dir())
        .collect();
    assert!(left.is_empty(), "{left:?}");
    serde_json::from_slice(&fs::read(src.join("_pii/report.json")).unwrap()).unwrap()
}

/// An archive's bytes, holding `members` (name, content).
fn archive(fmt: Format, members: &[(&str, &[u8])]) -> Vec<u8> {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("office-archive-{:?}", std::thread::current().id()));
    let t = Times {
        mtime: 1_767_225_600,
        mode: 0o644,
        zip: None,
    };
    let mut w = Writer::create(&p, fmt).unwrap();
    for (name, data) in members {
        w.file(name.as_bytes(), &t, data.len() as u64, &mut &data[..])
            .unwrap();
    }
    w.finish().unwrap();
    let b = fs::read(&p).unwrap();
    fs::remove_file(&p).unwrap();
    b
}

fn zip_members(b: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut z = zip::ZipArchive::new(Cursor::new(b)).unwrap();
    (0..z.len())
        .map(|i| {
            let mut f = z.by_index(i).unwrap();
            let mut v = Vec::new();
            f.read_to_end(&mut v).unwrap();
            (f.name().unwrap().to_string(), v)
        })
        .collect()
}

fn tgz_members(b: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut t = tar::Archive::new(flate2::read::GzDecoder::new(b));
    t.entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
            let mut v = Vec::new();
            e.read_to_end(&mut v).unwrap();
            (name, v)
        })
        .collect()
}

fn package(parts: &[(&str, String)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in parts {
        w.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(data.as_bytes()).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn rels(of: &[(&str, &str)]) -> String {
    let one = |(k, (kind, target)): (usize, &(&str, &str))| {
        format!("<Relationship Id=\"r{k}\" Type=\"{OD}/{kind}\" Target=\"{target}\"/>")
    };
    format!(
        "<Relationships>{}</Relationships>",
        of.iter().enumerate().map(one).collect::<String>()
    )
}

/// The package `b` with `who` (XML text) as its author and last-modified-by.
fn with_authors(b: &[u8], who: &str) -> Vec<u8> {
    let core = format!(
        "<c:p xmlns:c=\"c\"><c:creator>{who}</c:creator><c:lastModifiedBy>{who}</c:lastModifiedBy></c:p>"
    );
    let mut parts: Vec<(String, String)> = zip_members(b)
        .into_iter()
        .map(|(n, d)| (n, String::from_utf8(d).unwrap()))
        .collect();
    let to_core = format!(
        "<Relationship Id=\"core\" Type=\"{OD}/core-properties\" Target=\"core.xml\"/></Relationships>"
    );
    parts[0].1 = parts[0].1.replace("</Relationships>", &to_core);
    parts.push(("core.xml".into(), core));
    let parts: Vec<(&str, String)> = parts.iter().map(|(n, d)| (&n[..], d.clone())).collect();
    package(&parts)
}

/// Slides of one paragraph each.
fn pptx(text: &str) -> Vec<u8> {
    package(&[
        (
            "_rels/.rels",
            rels(&[("officeDocument", "ppt/presentation.xml")]),
        ),
        ("ppt/presentation.xml", "<presentation/>".into()),
        (
            "ppt/_rels/presentation.xml.rels",
            rels(&[("slide", "slides/slide1.xml")]),
        ),
        (
            "ppt/slides/slide1.xml",
            format!("<sld><p><r><t>{text}</t></r></p></sld>"),
        ),
    ])
}

/// A document of one paragraph per text.
fn docx(texts: &[&str]) -> Vec<u8> {
    let body: String = texts
        .iter()
        .map(|t| format!("<w:p><w:r><w:t>{t}</w:t></w:r></w:p>"))
        .collect();
    package(&[
        (
            "_rels/.rels",
            rels(&[("officeDocument", "word/document.xml")]),
        ),
        (
            "word/document.xml",
            format!("<w:document xmlns:w=\"w\"><w:body>{body}</w:body></w:document>"),
        ),
    ])
}

/// A workbook of one sheet of inline strings.
fn xlsx(rows: &[&[&str]]) -> Vec<u8> {
    let rows: String = rows
        .iter()
        .map(|r| {
            let cells: String = r
                .iter()
                .map(|c| format!("<c t=\"inlineStr\"><is><t>{c}</t></is></c>"))
                .collect();
            format!("<row>{cells}</row>")
        })
        .collect();
    package(&[
        (
            "_rels/.rels",
            rels(&[("officeDocument", "xl/workbook.xml")]),
        ),
        (
            "xl/workbook.xml",
            "<workbook xmlns:r=\"r\"><sheets><sheet name=\"S\" r:id=\"r0\"/></sheets></workbook>"
                .into(),
        ),
        (
            "xl/_rels/workbook.xml.rels",
            rels(&[("worksheet", "sheet1.xml")]),
        ),
        (
            "xl/sheet1.xml",
            format!("<worksheet><sheetData>{rows}</sheetData></worksheet>"),
        ),
    ])
}

fn db(sql: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("office-db-{:?}", std::thread::current().id()));
    let _ = fs::remove_file(&p);
    let c = Connection::open(&p).unwrap();
    c.execute_batch(sql).unwrap();
    c.close().unwrap();
    fs::read(&p).unwrap()
}

fn warnings(report: &serde_json::Value) -> String {
    report["warnings"].to_string()
}

#[test]
fn a_file_reads_the_same_on_its_own_and_at_any_depth_in_archives() {
    let d = scratch("depth");
    let src = d.join("src");
    let files = [
        ("r.docx", docx(&["see 10.20.30.40", "mail ann@example.org"])),
        (
            "s.xlsx",
            xlsx(&[&["ip", "who"], &["10.20.30.41", "a, \"b\" 10.20.30.42"]]),
        ),
        (
            "t.db",
            db("CREATE TABLE t (ip, n); INSERT INTO t VALUES ('10.20.30.43', 1.5), (NULL, x'00');"),
        ),
    ];
    for (n, b) in &files {
        fs::write(src.join(n), b).unwrap();
    }
    let members: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, &b[..])).collect();
    let one = archive(Format::Zip, &members);
    let two = archive(
        Format::Tar(Comp::Gz),
        &[("in.zip", &one), ("t.db", &files[2].1)],
    );
    let three = archive(Format::Zip, &[("deep.tgz", &two)]);
    fs::write(src.join("z.zip"), &three).unwrap();
    strip(&d, 0, &[]);
    let out = d.join("out");
    let alone: Vec<(String, Vec<u8>)> = ["r.docx.txt", "s.xlsx.csv", "t.db.txt"]
        .iter()
        .map(|n| (n.to_string(), fs::read(out.join(n)).unwrap()))
        .collect();
    let text = String::from_utf8(alone[0].1.clone()).unwrap();
    assert_eq!(text, "see <IP_1>\nmail <EMAIL_1>\n");
    assert_eq!(
        String::from_utf8(alone[1].1.clone()).unwrap(),
        "# sheet: S\nip,who\n<IP_2>,\"a, \"\"b\"\" <IP_3>\"\n"
    );
    assert_eq!(
        String::from_utf8(alone[2].1.clone()).unwrap(),
        "# table: t\nip,n\n<IP_4>,1.5\n,<blob 1 bytes>\n"
    );
    let top = zip_members(&fs::read(out.join("z.zip")).unwrap());
    let mid = tgz_members(&top[0].1);
    assert_eq!((mid[0].0.as_str(), &mid[1]), ("in.zip", &alone[2]));
    assert_eq!(zip_members(&mid[0].1), alone);
}

#[test]
fn a_compressed_file_becomes_its_uncompressed_derivative_everywhere() {
    // spec 9.5, also for a file compressed twice and beside a file of the same name
    let d = scratch("compressed");
    let src = d.join("src");
    let data = db("CREATE TABLE t (ip); INSERT INTO t VALUES ('10.20.30.40');");
    let gz = archive(Format::Single(Comp::Gz), &[("t.db", &data)]);
    let twice = archive(Format::Single(Comp::Xz), &[("t.db.gz", &gz)]);
    fs::write(src.join("a.db.gz"), &gz).unwrap();
    fs::write(src.join("b.db.gz.xz"), &twice).unwrap();
    fs::write(
        src.join("c.docx.gz"),
        archive(Format::Single(Comp::Gz), &[("c.docx", b"no")]),
    )
    .unwrap();
    let members: [(&str, &[u8]); 4] = [
        ("m/t.db", &data),
        ("m/t.db.gz", &gz),
        ("n.db.gz.xz", &twice),
        (
            "plain.log.gz",
            &archive(Format::Single(Comp::Gz), &[("p", b"10.20.30.40\n")]),
        ),
    ];
    fs::write(src.join("z.zip"), archive(Format::Zip, &members)).unwrap();
    let report = strip(&d, 12, &[]);
    let out = d.join("out");
    let want = b"# table: t\nip\n<IP_1>\n";
    for n in ["a.db.txt", "b.db.txt"] {
        assert_eq!(fs::read(out.join(n)).unwrap(), want, "{n}");
    }
    let m = zip_members(&fs::read(out.join("z.zip")).unwrap());
    let names: Vec<&str> = m.iter().map(|x| x.0.as_str()).collect();
    assert_eq!(
        names,
        ["m/t.db.txt", "m/t.db.txt.dup1", "n.db.txt", "plain.log.gz"]
    );
    assert!(m[..3].iter().all(|x| x.1 == want));
    // named as the file is, not as its text would have been
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("c.docx.gz\textract-failed"), "{notice}");
    assert!(warnings(&report).contains("c.docx.gz: not a readable Office file"));
    // the manifest holds the hash of the file in the source
    let man = fs::read_to_string(src.join("_pii/manifest.json")).unwrap();
    use sha2::Digest;
    let sha: String = sha2::Sha256::digest(&gz)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(man.contains(&sha));
}

#[test]
fn a_value_with_quotes_is_replaced_in_a_cell_wherever_it_stands() {
    // a CSV cell doubles the quotes of `zq"7"kx`, so the value must be found before the
    // cell is written, also when only a later file makes it known
    let d = scratch("quotes");
    let src = d.join("src");
    let deny = d.join("deny.toml");
    fs::write(&deny, "denylist = ['zq\"7\"kx']\n").unwrap();
    let data = db("CREATE TABLE t (a, b); INSERT INTO t VALUES ('x, zq\"7\"kx', 'zq\"7\"kx');");
    fs::write(src.join("a.db"), &data).unwrap();
    fs::write(
        src.join("b.xlsx"),
        xlsx(&[&["x, zq&quot;7&quot;kx", "zq&quot;7&quot;kx"]]),
    )
    .unwrap();
    fs::write(src.join("c.zip"), archive(Format::Zip, &[("a.db", &data)])).unwrap();
    strip(&d, 0, &["--config", s(&deny)]);
    let out = d.join("out");
    let member = zip_members(&fs::read(out.join("c.zip")).unwrap())
        .remove(0)
        .1;
    for text in [
        fs::read(out.join("a.db.txt")).unwrap(),
        fs::read(out.join("b.xlsx.csv")).unwrap(),
        member,
    ] {
        let t = String::from_utf8(text).unwrap();
        assert!(!t.contains("zq") && !t.contains("kx"), "{t}");
    }
}

#[test]
fn a_value_known_only_from_a_later_file_is_replaced_in_an_earlier_one() {
    let d = scratch("known_later");
    let src = d.join("src");
    fs::write(src.join("a.docx"), docx(&["seen jdoe here"])).unwrap();
    fs::write(src.join("b.xlsx"), xlsx(&[&["jdoe", "x"]])).unwrap();
    fs::write(
        src.join("c.db"),
        db("CREATE TABLE jdoe (jdoe); INSERT INTO jdoe VALUES ('jdoe');"),
    )
    .unwrap();
    fs::write(src.join("z.log"), "open /home/jdoe/x\n").unwrap();
    strip(&d, 0, &[]);
    for n in ["a.docx.txt", "b.xlsx.csv", "c.db.txt"] {
        let t = fs::read_to_string(d.join("out").join(n)).unwrap();
        assert!(t.contains("<WINUSER_1>") && !t.contains("jdoe"), "{n}: {t}");
    }
}

#[test]
fn records_take_the_place_of_the_text_but_not_of_a_sheet() {
    // spec 8.6
    let d = scratch("records");
    let src = d.join("src");
    fs::write(src.join("a.docx"), docx(&["see 10.20.30.40"])).unwrap();
    fs::write(src.join("b.xlsx"), xlsx(&[&["10.20.30.40"]])).unwrap();
    fs::write(
        src.join("c.db"),
        db("CREATE TABLE t (a); INSERT INTO t VALUES ('10.20.30.40');"),
    )
    .unwrap();
    strip(&d, 0, &["--out-format", "jsonl"]);
    let out = d.join("out");
    let read = |n: &str| fs::read_to_string(out.join(n)).unwrap();
    assert_eq!(
        read("a.docx.jsonl"),
        "{\"src\": \"a.docx\", \"n\": 1, \"ts\": null, \"text\": \"see <IP_1>\"}\n"
    );
    assert_eq!(read("b.xlsx.csv"), "# sheet: S\n<IP_1>\n");
    assert!(read("c.db.jsonl").ends_with("\"text\": \"<IP_1>\"}\n"));
}

#[test]
fn side_files_are_left_out_with_a_warning_in_archives_too() {
    let d = scratch("side");
    let src = d.join("src");
    let data = db("CREATE TABLE t (a); INSERT INTO t VALUES (1);");
    let members: [(&str, &[u8]); 5] = [
        ("x/a.db", &data),
        ("x/a.db-wal", b"unmerged"),
        ("x/b.db", &data),
        ("x/b.db-journal", b"old pages"),
        ("y/a.db", &data),
    ];
    fs::write(src.join("z.zip"), archive(Format::Zip, &members)).unwrap();
    fs::write(src.join("top.db"), &data).unwrap();
    fs::write(src.join("top.db-journal"), b"old pages").unwrap();
    let report = strip(&d, 12, &[]);
    let w = warnings(&report);
    assert!(w.contains("z.zip!x/a.db: a -wal file"), "{w}");
    assert!(w.contains("z.zip!x/b.db: a -journal file"), "{w}");
    assert!(w.contains("\"top.db: a -journal file"), "{w}");
    assert!(!w.contains("z.zip!y/a.db"), "{w}");
    let m = zip_members(&fs::read(d.join("out/z.zip")).unwrap());
    let names: Vec<&str> = m.iter().map(|x| x.0.as_str()).collect();
    assert_eq!(names, ["x/a.db.txt", "x/b.db.txt", "y/a.db.txt"]);
}

#[test]
fn a_source_folder_with_live_side_files_does_not_change() {
    let d = scratch("live_side_files");
    let src = d.join("src");
    // the connection stays open, so SQLite keeps the side files in the folder
    let live = Connection::open(src.join("w.db")).unwrap();
    live.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE TABLE t (a); INSERT INTO t VALUES ('10.20.30.40');
         PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint=0;
         INSERT INTO t VALUES ('10.20.30.41');",
    )
    .unwrap();
    let list = || -> Vec<(String, Vec<u8>)> {
        names(&src)
            .into_iter()
            .filter(|n| n != "_pii")
            .map(|n| (n.clone(), fs::read(src.join(n)).unwrap()))
            .collect()
    };
    let before = list();
    let present: Vec<_> = before.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(present, ["w.db", "w.db-shm", "w.db-wal"]);
    strip(&d, 12, &[]);
    // not assert_eq, which would print whole files
    assert!(list() == before, "the source folder changed");
    live.close().unwrap();
}

#[test]
fn what_an_archive_may_expand_to_is_shared_by_its_files() {
    // each database is within the limit; together they are not
    let d = scratch("shared_limit");
    let src = d.join("src");
    let data = db("CREATE TABLE t (a); INSERT INTO t VALUES (printf('%.*c', 300000, 'x'));");
    let members: [(&str, &[u8]); 3] = [("a.db", &data), ("b.db", &data), ("c.log", b"ok\n")];
    fs::write(src.join("z.zip"), archive(Format::Zip, &members)).unwrap();
    fs::write(src.join("alone.db"), &data).unwrap();
    let cfg = d.join("c.toml");
    fs::write(&cfg, "[extract]\nmax_out_bytes = 1048576\n").unwrap();
    let report = strip(&d, 12, &["--config", s(&cfg)]);
    let m = zip_members(&fs::read(d.join("out/z.zip")).unwrap());
    let names: Vec<&str> = m.iter().map(|x| x.0.as_str()).collect();
    assert_eq!(names, ["a.db.txt", "c.log"]);
    assert!(d.join("out/alone.db.txt").exists());
    assert!(warnings(&report).contains("z.zip!b.db: over the extraction limits"));
}

#[test]
fn a_turned_off_extractor_leaves_its_files_out() {
    let d = scratch("disabled");
    let src = d.join("src");
    let (o, q) = (docx(&["10.20.30.40"]), db("CREATE TABLE t (a);"));
    fs::write(src.join("a.docx"), &o).unwrap();
    fs::write(src.join("b.db"), &q).unwrap();
    fs::write(
        src.join("z.zip"),
        archive(Format::Zip, &[("a.docx", &o), ("b.db", &q)]),
    )
    .unwrap();
    strip(
        &d,
        12,
        &["--extract-disable", "office", "--extract-disable", "sqlite"],
    );
    let out = d.join("out");
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    for n in ["a.docx", "b.db", "z.zip!a.docx", "z.zip!b.db"] {
        assert!(notice.contains(&format!("{n}\tno-extractor")), "{notice}");
    }
    assert!(!out.join("a.docx.txt").exists() && !out.join("b.db.txt").exists());
}

#[test]
fn scan_counts_what_strip_replaces_and_writes_no_copy() {
    let d = scratch("scan");
    let src = d.join("src");
    fs::write(src.join("a.docx"), docx(&["10.20.30.40 and 10.20.30.41"])).unwrap();
    fs::write(
        src.join("b.db"),
        db("CREATE TABLE t (a); INSERT INTO t VALUES ('10.20.30.40');"),
    )
    .unwrap();
    let r = run(&["scan", s(&src), "--no-progress"]);
    assert_eq!(json(&r)["would_replace"], 3);
    assert_eq!(names(&d), ["src"]);
    assert_eq!(names(&src), ["_pii", "a.docx", "b.db"]);
    assert_eq!(
        names(&src.join("_pii")),
        ["scan_report.html", "scan_report.json"]
    );
    strip(&d, 0, &[]);
    let r = run(&["strip", s(&src), s(&d.join("out2")), "--no-progress"]);
    assert_eq!(json(&r)["replacements"], 3);
}

/// An entity table in `d` that gives one person the one identifier `name`.
fn entities(d: &Path, name: &str) -> PathBuf {
    let p = d.join("entities.csv");
    let quoted = name.replace('"', "\"\"");
    fs::write(
        &p,
        format!("id,type,pretty_name,identifiers,notes\nP1,person,p,\"{quoted}\",\n"),
    )
    .unwrap();
    p
}

#[test]
fn an_author_with_quotes_is_replaced_wherever_the_file_stands() {
    // audit issue 1: the author line of a document or of slides was written with
    // CSV's doubled quotes, which hid the name in plain text
    for (k, name) in ["Rita \"Rio\" Vole", "Vole, Rita", "\"Rio\", Rita"]
        .iter()
        .enumerate()
    {
        let d = scratch(&format!("authors{k}"));
        let src = d.join("src");
        let xml = name.replace('"', "&quot;");
        let files = [
            ("d.docx", with_authors(&docx(&["plain words"]), &xml)),
            ("p.pptx", with_authors(&pptx("plain words"), &xml)),
            ("s.xlsx", with_authors(&xlsx(&[&["plain words"]]), &xml)),
        ];
        let members: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, &b[..])).collect();
        let inner = archive(Format::Zip, &members);
        fs::write(
            src.join("z.tgz"),
            archive(Format::Tar(Comp::Gz), &[("in.zip", &inner)]),
        )
        .unwrap();
        for (n, b) in &files {
            fs::write(src.join(n), b).unwrap();
            for (c, end) in [(Comp::Gz, "gz"), (Comp::Bz2, "bz2")] {
                fs::write(
                    src.join(format!("{end}-{n}.{end}")),
                    archive(Format::Single(c), &[(n, b)]),
                )
                .unwrap();
            }
        }
        strip(&d, 0, &["--entities", s(&entities(&d, name))]);
        let out = d.join("out");
        let nested = tgz_members(&fs::read(out.join("z.tgz")).unwrap());
        let nested = zip_members(&nested[0].1);
        for (j, n) in ["d.docx.txt", "p.pptx.txt", "s.xlsx.csv"]
            .iter()
            .enumerate()
        {
            let mut texts = vec![nested[j].1.clone()];
            for pre in ["", "gz-", "bz2-"] {
                texts.push(fs::read(out.join(format!("{pre}{n}"))).unwrap());
            }
            for t in texts {
                let t = String::from_utf8(t).unwrap();
                let mut lines = t.lines();
                for _ in 0..2 {
                    let l = lines.next().unwrap();
                    assert!(l.starts_with("# author: <") && l.ends_with('>'), "{n}: {t}");
                }
                assert!(!t.contains("Rio") && !t.contains("Vole"), "{n}: {t}");
            }
        }
    }
}

#[test]
fn an_author_line_with_nothing_to_replace_keeps_its_quotes() {
    // the bytes the Python edition writes for the same files
    let d = scratch("author_parity");
    let src = d.join("src");
    let who = "the &quot;night&quot; shift, late";
    fs::write(src.join("d.docx"), with_authors(&docx(&["words"]), who)).unwrap();
    fs::write(src.join("p.pptx"), with_authors(&pptx("words"), who)).unwrap();
    strip(&d, 0, &[]);
    let read = |n: &str| fs::read_to_string(d.join("out").join(n)).unwrap();
    let author = "# author: the \"night\" shift, late\n";
    assert_eq!(read("d.docx.txt"), format!("{author}{author}words\n"));
    assert_eq!(
        read("p.pptx.txt"),
        format!("{author}{author}# slide 1\nwords\n")
    );
}

#[test]
fn verify_reads_the_text_of_a_database_as_rows() {
    // audit issue 2: a value that becomes known after the copy was made, in a cell
    // that doubled its quotes
    let d = scratch("verify_rows");
    let src = d.join("src");
    fs::write(
        src.join("x.db"),
        db("CREATE TABLE t (a, b);
            INSERT INTO t VALUES (1, 'at Rack \"A\", north now');"),
    )
    .unwrap();
    strip(&d, 0, &[]);
    let row = fs::read(d.join("out/x.db.txt")).unwrap();
    assert!(String::from_utf8_lossy(&row).contains("\"at Rack \"\"A\"\", north now\""));
    let mut made: Vec<(String, Vec<u8>)> = Vec::new();
    for n in [
        "x.db.txt",
        "x.sqlite.txt",
        "X.SQLITE3.TXT",
        "x.db.txt.dup1",
        "x.xlsx.csv",
    ] {
        let one = archive(Format::Zip, &[("ok.log", b"fine\n"), (n, &row)]);
        let two = archive(Format::Tar(Comp::Gz), &[("in.zip", &one)]);
        made.push((n.into(), row.clone()));
        made.push(("z.zip".into(), one));
        made.push(("z.tgz".into(), two));
        made.push((
            format!("{n}.gz"),
            archive(Format::Single(Comp::Gz), &[(n, &row)]),
        ));
    }
    // records made of the rows double the quotes once more, or escape them
    for f in ["jsonl", "csv"] {
        let out = d.join(f);
        let r = run(&[
            "strip",
            s(&src),
            s(&out),
            "--no-progress",
            "--out-format",
            f,
        ]);
        assert_eq!(r.status.code(), Some(0));
        let n = format!("x.db.{f}");
        let b = fs::read(out.join(&n)).unwrap();
        made.push(("z.zip".into(), archive(Format::Zip, &[(&n, &b)])));
        made.push((n, b));
    }
    let known = entities(&d, "Rack \"A\", north");
    let other = entities(&scratch("verify_rows_other"), "Rack \"B\", north");
    let t = d.join("t");
    for (n, b) in &made {
        let _ = fs::remove_dir_all(&t);
        fs::create_dir(&t).unwrap();
        fs::write(t.join(n), b).unwrap();
        let code = |e: &Path| {
            let r = run(&["verify", s(&t), "--no-progress", "--entities", s(e)]);
            (r.status.code(), json(&r))
        };
        let (c, j) = code(&known);
        assert_eq!(c, Some(10), "{n}: {j}");
        let (c, j) = code(&other);
        assert_eq!(c, Some(0), "{n}: {j}");
    }
}

/// Every file below `root`, by its path with `/`, sorted; archives are opened.
fn everything(root: &Path) -> Vec<(String, String)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = s(p.strip_prefix(root).unwrap()).replace('\\', "/");
            if p.is_dir() {
                walk(root, &p, out);
            } else if rel.ends_with(".zip") {
                for (n, b) in zip_members(&fs::read(&p).unwrap()) {
                    out.push((format!("{rel}!{n}"), String::from_utf8(b).unwrap()));
                }
            } else {
                out.push((rel, fs::read_to_string(&p).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

fn gz(b: &[u8]) -> Vec<u8> {
    let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    w.write_all(b).unwrap();
    w.finish().unwrap()
}

/// A capture with no packets.
fn empty_capture() -> Vec<u8> {
    let mut b = 0xa1b2_c3d4u32.to_le_bytes().to_vec();
    b.extend([2, 0, 4, 0]);
    for v in [0u32, 0, 65535, 1] {
        b.extend(v.to_le_bytes());
    }
    b
}

#[test]
fn a_derivative_and_a_folder_of_its_name_are_both_written() {
    // audit follow-up: the run stopped with exit 1 while it published, and no
    // map was saved
    let d = scratch("folder_clash");
    let src = d.join("src");
    let q = db("CREATE TABLE t (a); INSERT INTO t VALUES ('10.20.30.40');");
    let files: [(&str, Vec<u8>, &str); 6] = [
        ("a.db", q.clone(), "a.db.txt"),
        ("b.docx", docx(&["10.20.30.40"]), "b.docx.txt"),
        ("c.xlsx", xlsx(&[&["10.20.30.40"]]), "c.xlsx.csv"),
        ("d.pptx", pptx("10.20.30.40"), "d.pptx.txt"),
        ("e.pcap", empty_capture(), "e.pcap.txt"),
        ("f.db.gz", gz(&q), "f.db.txt"),
    ];
    let mut first: Vec<(String, Vec<u8>)> = Vec::new();
    let mut last = Vec::new();
    for (name, data, folder) in &files {
        fs::write(src.join(name), data).unwrap();
        fs::create_dir_all(src.join(folder)).unwrap();
        fs::write(src.join(folder).join("in.log"), "at 10.20.30.40\n").unwrap();
        first.push((name.to_string(), data.clone()));
        last.push((format!("{folder}/in.log"), b"at 10.20.30.40\n".to_vec()));
    }
    // the same as members, the file met before the folder and after it
    let zipped = |l: &[(String, Vec<u8>)]| {
        let m: Vec<(&str, &[u8])> = l.iter().map(|(n, b)| (&n[..], &b[..])).collect();
        archive(Format::Zip, &m)
    };
    let forward = [first.clone(), last.clone()].concat();
    let backward = [last, first].concat();
    fs::write(src.join("y.zip"), zipped(&forward)).unwrap();
    fs::write(src.join("z.zip"), zipped(&backward)).unwrap();
    let report = strip(&d, 0, &[]);
    let got: Vec<String> = everything(&d.join("out"))
        .into_iter()
        .map(|(n, t)| {
            assert!(!t.contains("10.20.30.40"), "{n}: {t}");
            n
        })
        .collect();
    let mut want = Vec::new();
    for (_, _, folder) in &files {
        // a file of the source keeps its name, and a member met first
        want.push(format!("{folder}/in.log"));
        want.push(format!("{folder}.dup1"));
        want.push(format!("y.zip!{folder}"));
        want.push(format!("y.zip!{folder}.dup1/in.log"));
        want.push(format!("z.zip!{folder}/in.log"));
        want.push(format!("z.zip!{folder}.dup1"));
    }
    want.sort();
    assert_eq!(got, want);
    assert!(
        warnings(&report)
            .contains("a.db: written as a.db.txt.dup1 because another output has the same name")
    );
}

#[test]
fn derivative_names_go_through_the_final_name_rules() {
    let d = scratch("final_names");
    let src = d.join("src");
    let q = db("CREATE TABLE t (a); INSERT INTO t VALUES ('10.20.30.40');");
    // one name on Windows, and on a disk that ignores letter case
    fs::write(src.join("a.DB"), &q).unwrap();
    fs::write(src.join("A.db"), &q).unwrap();
    // the source's name fits and the derivative's does not
    let long = format!("{}.docx", "n".repeat(248));
    fs::write(src.join(&long), docx(&["x"])).unwrap();
    // a name of a left-out file stays that file's
    fs::write(src.join("k.db"), &q).unwrap();
    fs::write(src.join("k.db.txt"), b"\x00\x01\x02binary").unwrap();
    let report = strip(&d, 12, &[]);
    assert_eq!(
        names(&d.join("out")),
        [
            "A.db.txt",
            "_WITHHELD.txt",
            "a.DB.txt.dup1",
            "k.db.txt.dup1"
        ]
    );
    let left: Vec<(&str, &str)> = report["withheld"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| (w["file"].as_str().unwrap(), w["reason"].as_str().unwrap()))
        .collect();
    assert_eq!(left, [("k.db.txt", "no-extractor"), (&long, "name")]);
}

#[test]
fn a_login_is_replaced_in_any_letter_case_in_every_place_of_these_files() {
    // ruling R33 where chunk C5 writes text: cells, table and column names, authors,
    // sheet names, slides, and the names of files and members
    let d = scratch("login_case");
    let src = d.join("src");
    let sheet = {
        let b = xlsx(&[&["by Quillon58", "qUILLoN58"]]);
        let parts: Vec<(String, String)> = zip_members(&b)
            .into_iter()
            .map(|(n, x)| {
                let x = String::from_utf8(x).unwrap();
                (n, x.replace("name=\"S\"", "name=\"QUILLON58 list\""))
            })
            .collect();
        let parts: Vec<(&str, String)> = parts.iter().map(|(n, x)| (&n[..], x.clone())).collect();
        package(&parts)
    };
    let files: [(&str, Vec<u8>); 4] = [
        (
            "a-QUILLON58.docx",
            with_authors(&docx(&["seen QUILLON58 there"]), "Quillon58"),
        ),
        (
            "b-Quillon58.db",
            db("CREATE TABLE \"T QUILLON58\" (\"by Quillon58\", b);
                INSERT INTO \"T QUILLON58\" VALUES ('qUILLoN58', 'and QUILLON58');"),
        ),
        ("c.xlsx", with_authors(&sheet, "QUILLON58")),
        (
            "d.pptx",
            with_authors(&pptx("then Quillon58 left"), "qUILLoN58"),
        ),
    ];
    let members: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, &b[..])).collect();
    fs::write(src.join("e.zip"), archive(Format::Zip, &members)).unwrap();
    for (n, b) in &files {
        fs::write(src.join(n), b).unwrap();
    }
    fs::write(src.join("f.db.gz"), gz(&files[1].1)).unwrap();
    // the one line that teaches the login, in the file read last
    fs::write(src.join("z.log"), format!("us{}=quillon58 ok\n", "er")).unwrap();
    let r = run(&["scan", s(&src), "--no-progress"]);
    let would = json(&r)["would_replace"].clone();
    strip(&d, 0, &[]);
    let out = d.join("out");
    let got = everything(&out);
    let mut tokens = 0;
    for (n, t) in &got {
        assert!(!n.to_lowercase().contains("quillon58"), "{n}");
        assert!(!t.to_lowercase().contains("quillon58"), "{n}: {t}");
        assert!(!t.contains("LOGIN_2"), "{n}: {t}");
        tokens += t.matches("<LOGIN_1>").count();
    }
    // four in the database, twice in the gzip and the zip as well, and so on
    assert_eq!(tokens, 3 * 4 + 2 * (3 + 5 + 3) + 1);
    let names: Vec<&str> = got.iter().map(|x| x.0.as_str()).collect();
    assert_eq!(
        names,
        [
            "a-{LOGIN_1}.docx.txt",
            "b-{LOGIN_1}.db.txt",
            "c.xlsx.csv",
            "d.pptx.txt",
            "e.zip!a-{LOGIN_1}.docx.txt",
            "e.zip!b-{LOGIN_1}.db.txt",
            "e.zip!c.xlsx.csv",
            "e.zip!d.pptx.txt",
            "f.db.txt",
            "z.log",
        ]
    );
    let r = run(&["strip", s(&src), s(&d.join("out2")), "--no-progress"]);
    assert_eq!(json(&r)["replacements"], would);
    // verify fails on each spelling put back into a derivative
    let map = src.join("_pii/decode.json");
    for (file, spelling) in [
        ("b-{LOGIN_1}.db.txt", "QUILLON58"),
        ("c.xlsx.csv", "Quillon58"),
        ("d.pptx.txt", "qUILLoN58"),
    ] {
        let p = out.join(file);
        let was = fs::read_to_string(&p).unwrap();
        fs::write(&p, was.replacen("<LOGIN_1>", spelling, 1)).unwrap();
        let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
        assert_eq!(v.status.code(), Some(10), "{file}");
        fs::write(&p, was).unwrap();
    }
}

#[test]
fn messages_about_these_files_show_their_names_masked() {
    let d = scratch("masked");
    let src = d.join("src");
    let q = db("CREATE TABLE t (a); INSERT INTO t VALUES (1);");
    let bad: &[u8] = b"PK not a package";
    let inner = archive(
        Format::Zip,
        &[("10.20.30.44.docx", bad), ("home/quillon58/q.db", bad)],
    );
    let members: [(&str, &[u8]); 5] = [
        ("10.20.30.42/quillon58.xlsx", bad),
        ("home/marla77/m.docx", bad),
        ("10.20.30.43.db", &q),
        ("10.20.30.43.db-wal", b"unmerged"),
        ("10.20.30.45.zip", &inner),
    ];
    fs::write(src.join("10.20.30.41.zip"), archive(Format::Zip, &members)).unwrap();
    fs::write(src.join("a-QUILLON58.docx"), bad).unwrap();
    fs::write(src.join("b-quillon58.db"), &q).unwrap();
    fs::write(src.join("b-quillon58.db-journal"), b"old").unwrap();
    fs::write(
        src.join("c-quillon58.db.gz"),
        [&gz(&q)[..], b"tail"].concat(),
    )
    .unwrap();
    // read last, so the messages must wait for it
    fs::write(src.join("z.log"), format!("us{}=quillon58 ok\n", "er")).unwrap();
    let r = run(&["strip", s(&src), s(&d.join("out")), "--no-progress"]);
    assert_eq!(r.status.code(), Some(12));
    let screen = [r.stdout, r.stderr].concat();
    let screen = String::from_utf8(screen).unwrap();
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(src.join("_pii/report.json")).unwrap()).unwrap();
    let w = warnings(&report);
    for text in [&screen, &w] {
        for value in ["quillon58", "10.20.30.4", "marla77"] {
            assert!(!text.to_lowercase().contains(value), "{value}: {text}");
        }
    }
    for line in [
        "\"a-[known-value].docx: not a readable Office file",
        "\"b-[known-value].db: a -journal file exists",
        "\"[ipv4].zip![ipv4]/[known-value].xlsx: not a readable Office file",
        "\"[ipv4].zip!home/[windows_user_path]/m.docx: not a readable Office file",
        "\"[ipv4].zip![ipv4].db: a -wal file exists",
        "\"[ipv4].zip![ipv4].zip![ipv4].docx: not a readable Office file",
        "\"[ipv4].zip![ipv4].zip!home/[windows_user_path]/q.db: not a readable SQLite database",
    ] {
        assert!(w.contains(line), "{line}\n{w}");
    }
    // the report's own lists keep the names, for the person who holds it
    let left = report["withheld"].to_string();
    assert!(left.contains("a-QUILLON58.docx"), "{left}");
}

#[test]
fn a_slide_deck_that_names_one_slide_over_and_over_costs_one_reading() {
    // 1,000 relationships to one slide of 60,000 empty paragraphs took 15 s
    let d = scratch("repeated_slides");
    let src = d.join("src");
    let of = vec![("slide", "slides/s.xml"); 20_000];
    let body = "<p><r><t></t></r></p>".repeat(60_000);
    let deck = package(&[
        (
            "_rels/.rels",
            rels(&[("officeDocument", "ppt/presentation.xml")]),
        ),
        ("ppt/presentation.xml", "<presentation/>".into()),
        ("ppt/_rels/presentation.xml.rels", rels(&of)),
        ("ppt/slides/s.xml", format!("<sld>{body}</sld>")),
    ]);
    fs::write(src.join("a.pptx"), &deck).unwrap();
    fs::write(
        src.join("b.zip"),
        archive(Format::Zip, &[("a.pptx", &deck), ("ok.log", b"ok\n")]),
    )
    .unwrap();
    let started = std::time::Instant::now();
    let report = strip(&d, 12, &[]);
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    assert_eq!(names(&d.join("out")), ["_WITHHELD.txt", "b.zip"]);
    assert_eq!(report["withheld"][0]["reason"], "extract-failed");
    assert_eq!(report["withheld"][1]["file"], "b.zip!a.pptx");
}

#[cfg(feature = "test-faults")]
#[test]
fn a_defect_while_a_file_is_extracted_names_that_file() {
    // R24: the item is set before the extractor runs, not when its text is scrubbed
    let d = scratch("defect");
    let src = d.join("src");
    fs::write(src.join("a.log"), "plain\n").unwrap();
    fs::write(src.join("b-10.20.30.40.docx"), docx(&["x"])).unwrap();
    let r = Command::new(env!("CARGO_BIN_EXE_piiscrub-rs"))
        .args(["strip", s(&src), s(&d.join("out")), "--no-progress"])
        .env("PIISCRUB_TEST_FAULT", "panic:b-10.20.30.40.docx")
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(101));
    assert_eq!(
        String::from_utf8(r.stderr).unwrap(),
        "error: internal error, please report it (file 2 of 2)\n"
    );
    // nothing is left: no scratch text, no report and no copy
    assert_eq!(names(&src), ["a.log", "b-10.20.30.40.docx"]);
    assert!(!d.join("out").exists());
}
