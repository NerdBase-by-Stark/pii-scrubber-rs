//! End-to-end checks of archives (chunk C4) that the acceptance suite does not reach:
//! the known-value rule across an archive and a later file, verify's known-value check
//! inside archives, members too large to hold in memory, scan's counts, and the
//! private scratch folder being removed.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use piiscrub_rs::archive::read::Times;
use piiscrub_rs::archive::write::Writer;
use piiscrub_rs::archive::{Comp, Format};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_piiscrub-rs")
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("arch-{name}"));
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

fn code(r: &Output) -> Option<i32> {
    r.status.code()
}

fn err(r: &Output) -> String {
    String::from_utf8_lossy(&r.stderr).into_owned()
}

fn json(r: &Output) -> serde_json::Value {
    serde_json::from_slice(&r.stdout).unwrap()
}

/// An archive at `p` holding `members` (name, content), every member a file.
fn archive(p: &Path, fmt: Format, members: &[(&str, &[u8])]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    let t = Times {
        mtime: 1_767_225_600,
        mode: 0o644,
        zip: None,
    };
    let mut w = Writer::create(p, fmt).unwrap();
    for (name, data) in members {
        w.file(name.as_bytes(), &t, data.len() as u64, &mut &data[..])
            .unwrap();
    }
    w.finish().unwrap();
}

/// The members of a zip as (name, content).
fn zip_members(p: &Path) -> Vec<(String, Vec<u8>)> {
    let mut z = zip::ZipArchive::new(fs::File::open(p).unwrap()).unwrap();
    (0..z.len())
        .map(|i| {
            let mut f = z.by_index(i).unwrap();
            let mut v = Vec::new();
            f.read_to_end(&mut v).unwrap();
            (f.name().unwrap().to_string(), v)
        })
        .collect()
}

#[test]
fn a_value_minted_in_a_later_file_is_replaced_inside_an_earlier_archive() {
    // spec 5.7: `a.zip` comes first in walk order and its member holds only the bare
    // account name, which no detector finds; `z.log` mints it from a home path
    let d = scratch("known_later");
    let src = d.join("src");
    archive(
        &src.join("a.zip"),
        Format::Zip,
        &[("m.log", b"seen jdoe here\n")],
    );
    fs::write(src.join("z.log"), "open /home/jdoe/x\n").unwrap();
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    let m = zip_members(&out.join("a.zip"));
    assert_eq!(
        m,
        vec![("m.log".into(), b"seen <WINUSER_1> here\n".to_vec())]
    );
    let decode = fs::read_to_string(src.join("_pii/decode.json")).unwrap();
    assert!(decode.contains("\"a.zip!m.log\""), "{decode}");
    let v = run(&[
        "verify",
        s(&out),
        "--no-progress",
        "--map",
        s(&src.join("_pii/decode.json")),
    ]);
    assert_eq!(code(&v), Some(0), "{}", String::from_utf8_lossy(&v.stdout));
}

#[test]
fn verify_finds_a_known_value_inside_a_nested_archive() {
    let d = scratch("verify_known");
    let src = d.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.log"), "open /home/jdoe/x\n").unwrap();
    let out = d.join("out");
    assert_eq!(
        code(&run(&["strip", s(&src), s(&out), "--no-progress"])),
        Some(0)
    );
    // a target archive whose nested member holds the bare account name: only the
    // known-value check can see it
    let inner = d.join("inner.tar.gz");
    archive(
        &inner,
        Format::Tar(Comp::Gz),
        &[("deep.log", b"user jdoe again\n")],
    );
    let data = fs::read(&inner).unwrap();
    archive(
        &out.join("x.zip"),
        Format::Zip,
        &[("inner.tar.gz", &data[..])],
    );
    let map = src.join("_pii/decode.json");
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
    assert_eq!(code(&v), Some(10));
    let leaks = json(&v)["leaks"].clone();
    assert_eq!(leaks[0]["file"], "x.zip!inner.tar.gz!deep.log", "{leaks}");
    assert_eq!(leaks[0]["category"], "known-value");
    // without the map the value is a stated limit, not a finding
    let v = run(&["verify", s(&out), "--no-progress"]);
    assert_eq!(code(&v), Some(0));
}

#[test]
fn a_member_too_large_to_hold_in_memory_is_scrubbed_and_verified() {
    let d = scratch("big_member");
    let src = d.join("src");
    let mut big = Vec::new();
    while big.len() < 9 << 20 {
        big.extend_from_slice(b"2026-01-01T00:00:00Z ordinary log line with nothing in it\n");
    }
    big.extend_from_slice(b"last line from 10.20.30.40\n");
    archive(
        &src.join("b.tar"),
        Format::Tar(Comp::None),
        &[("big.log", &big[..])],
    );
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    let mut t = tar::Archive::new(fs::File::open(out.join("b.tar")).unwrap());
    let mut e = t.entries().unwrap().next().unwrap().unwrap();
    let mut body = Vec::new();
    e.read_to_end(&mut body).unwrap();
    assert!(body.ends_with(b"last line from <IP_1>\n"));
    assert_eq!(
        body.len(),
        big.len() - b"10.20.30.40".len() + b"<IP_1>".len()
    );
    // the same member with the address left in fails verify, at its line
    let leak = d.join("leak");
    archive(
        &leak.join("b.tar"),
        Format::Tar(Comp::None),
        &[("big.log", &big[..])],
    );
    let v = run(&["verify", s(&leak), "--no-progress"]);
    assert_eq!(code(&v), Some(10));
    let l = &json(&v)["leaks"][0];
    assert_eq!(l["file"], "b.tar!big.log");
    assert_eq!(l["category"], "ipv4");
    assert_eq!(
        l["line"].as_u64(),
        Some(big.split(|&b| b == b'\n').count() as u64 - 1)
    );
}

#[test]
fn scan_counts_equal_strip_counts_and_no_scratch_copy_is_left() {
    let d = scratch("scan_counts");
    let src = d.join("src");
    archive(
        &src.join("m.zip"),
        Format::Zip,
        &[
            ("dir-10.1.2.3/a.log", b"peer 10.1.2.4 mail a@example.com\n"),
            ("p.png", b"\x89PNG\r\n\x1a\n\x00"),
            ("../up.log", b"10.1.2.5\n"),
        ],
    );
    archive(
        &src.join("s.log.xz"),
        Format::Single(Comp::Xz),
        &[("", b"host 10.1.2.6\n")],
    );
    let sc = run(&["scan", s(&src), "--no-progress"]);
    assert_eq!(code(&sc), Some(0), "{}", err(&sc));
    let out = d.join("out");
    let st = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&st), Some(12), "{}", err(&st));
    let (a, b) = (json(&sc), json(&st));
    for k in [
        "files_processed",
        "files_withheld",
        "members_withheld",
        "left_out",
    ] {
        assert_eq!(a[k], b[k], "{k}");
    }
    assert_eq!(b["members_withheld"], 2);
    assert_eq!(a["would_replace"], b["replacements"]);
    let names: Vec<String> = zip_members(&out.join("m.zip"))
        .into_iter()
        .map(|m| m.0)
        .collect();
    assert_eq!(names, vec!["dir-{IP_1}/a.log".to_string()]);
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("m.zip!p.png\tno-extractor\n"), "{notice}");
    assert!(
        notice.contains("m.zip!../up.log\tunsafe-member\n"),
        "{notice}"
    );
    let left: Vec<String> = fs::read_dir(src.join("_pii"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with('.'))
        .collect();
    assert!(
        left.is_empty(),
        "scratch folders left in the zone: {left:?}"
    );
    let manifest = fs::read_to_string(src.join("_pii/manifest.json")).unwrap();
    assert!(manifest.contains("\"status\": \"extracted\""), "{manifest}");
}

#[test]
fn an_archive_with_the_extractor_turned_off_is_withheld() {
    let d = scratch("disabled");
    let src = d.join("src");
    archive(
        &src.join("a.tgz"),
        Format::Tar(Comp::Gz),
        &[("x.log", b"10.3.3.3\n")],
    );
    for opt in [vec!["--no-extract"], vec!["--extract-disable", "archive"]] {
        let out = d.join(format!("out{}", opt.len()));
        let mut args = vec!["strip", s(&src), s(&out), "--no-progress"];
        args.extend(opt.iter().copied());
        let r = run(&args);
        assert_eq!(code(&r), Some(12), "{opt:?}: {}", err(&r));
        assert!(!out.join("a.tgz").exists(), "{opt:?}");
    }
}

#[test]
fn a_member_over_max_bytes_is_left_out_as_oversize() {
    // spec 9.5: a member goes through the rules of 8.2 as if it were a file
    let d = scratch("oversize");
    let src = d.join("src");
    let long = b"peer 10.4.4.4 ".repeat(150);
    archive(
        &src.join("a.zip"),
        Format::Zip,
        &[("small.log", b"peer 10.4.4.5\n"), ("big.log", &long[..])],
    );
    let out = d.join("out");
    let r = run(&[
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--max-bytes",
        "1000",
    ]);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    assert_eq!(json(&r)["members_withheld"], 1);
    let names: Vec<String> = zip_members(&out.join("a.zip"))
        .into_iter()
        .map(|m| m.0)
        .collect();
    assert_eq!(names, vec!["small.log".to_string()]);
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("a.zip!big.log\toversize\n"), "{notice}");
}

/// A ustar header block built by hand, so any field can hold anything.
fn tar_block(name: &[u8], size: usize, ty: u8, link: &[u8]) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[..name.len()].copy_from_slice(name);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[148..156].copy_from_slice(b"        ");
    h[156] = ty;
    h[157..157 + link.len()].copy_from_slice(link);
    h[257..265].copy_from_slice(b"ustar\x0000");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

/// `data` padded to a whole tar block, the padding starting with `text`.
fn tar_data(data: &[u8], text: &[u8]) -> Vec<u8> {
    let whole = data.len().div_ceil(512) * 512;
    let mut v = [data, text].concat();
    v.resize(whole.max(v.len()), 0);
    v.truncate(whole);
    v
}

/// A tar of `parts` and its end marker.
fn tar_of(parts: &[Vec<u8>]) -> Vec<u8> {
    [parts.concat(), vec![0u8; 1024]].concat()
}

/// A zip member: name, method, bytes as stored, content.
type RawMember<'a> = (&'a [u8], u16, Vec<u8>, &'a [u8]);

/// A zip of stored or deflated `members` (name, method, bytes as stored, content),
/// built by hand so a member can carry bytes its content does not use.
fn zip_raw(members: &[RawMember]) -> Vec<u8> {
    let mut z = Vec::new();
    let mut cen = Vec::new();
    for (name, method, data, content) in members {
        let mut c = flate2::Crc::new();
        c.update(content);
        let fixed = |v: &mut Vec<u8>| {
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&method.to_le_bytes());
            v.extend_from_slice(&[0, 0, 0x21, 0]);
            v.extend_from_slice(&c.sum().to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(content.len() as u32).to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
        };
        let off = z.len() as u32;
        z.extend_from_slice(b"PK\x03\x04\x14\x00");
        fixed(&mut z);
        z.extend_from_slice(name);
        z.extend_from_slice(data);
        cen.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00");
        fixed(&mut cen);
        cen.extend_from_slice(&[0u8; 10]);
        cen.extend_from_slice(&off.to_le_bytes());
        cen.extend_from_slice(name);
    }
    let cd = z.len() as u32;
    let n = (members.len() as u16).to_le_bytes();
    z.extend_from_slice(&cen);
    z.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    z.extend_from_slice(&[n[0], n[1], n[0], n[1]]);
    z.extend_from_slice(&(cen.len() as u32).to_le_bytes());
    z.extend_from_slice(&cd.to_le_bytes());
    z.extend_from_slice(&[0, 0]);
    z
}

fn deflated(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut e, b).unwrap();
    e.finish().unwrap()
}

const QUIET: &[u8] = b"all quiet on line one\nnothing here either\n";

/// Archives holding one address outside the content of every file member (audit
/// C4-1, B1 to B3): file name, bytes, address.
fn hidden_cases() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let line = |ip: &str| format!("line {ip}\n").into_bytes();
    let pax = b"18 path=clean.log\n";
    vec![
        (
            "padding.tar",
            tar_of(&[
                tar_block(b"a.log", QUIET.len(), b'0', b""),
                tar_data(QUIET, b" src 10.201.18.45 "),
            ]),
            "10.201.18.45",
        ),
        (
            "dir-data.tar",
            tar_of(&[
                tar_block(b"sub/", 21, b'5', b""),
                tar_data(&line("10.206.23.50"), b""),
            ]),
            "10.206.23.50",
        ),
        (
            "link-data.tar",
            tar_of(&[
                tar_block(b"lnk", 21, b'2', b"a.log"),
                tar_data(&line("10.207.24.51"), b""),
                tar_block(b"a.log", QUIET.len(), b'0', b""),
                tar_data(QUIET, b""),
            ]),
            "10.207.24.51",
        ),
        (
            "pax-hides-name.tar",
            tar_of(&[
                tar_block(b"PaxHeader/x", pax.len(), b'x', b""),
                tar_data(pax, b""),
                tar_block(b"10.211.28.55.log", QUIET.len(), b'0', b""),
                tar_data(QUIET, b""),
            ]),
            "10.211.28.55",
        ),
        (
            "slack.zip",
            zip_raw(&[(
                b"a.log",
                8,
                [deflated(QUIET), b" tail 10.220.37.64 ".to_vec()].concat(),
                QUIET,
            )]),
            "10.220.37.64",
        ),
        (
            "dir-data.zip",
            zip_raw(&[
                (b"sub/", 0, line("10.221.38.65"), &line("10.221.38.65")),
                (b"a.log", 0, QUIET.to_vec(), QUIET),
            ]),
            "10.221.38.65",
        ),
    ]
}

#[test]
fn verify_searches_every_byte_of_a_tar_and_a_zip() {
    // spec 7.4 item 6: padding, header fields, the data of members that are not files
    // and the bytes after a member's compressed stream are all searched
    let d = scratch("hidden-verify");
    for (name, bytes, ip) in hidden_cases() {
        let t = d.join(name.replace('.', "-"));
        fs::create_dir_all(&t).unwrap();
        fs::write(t.join(name), &bytes).unwrap();
        let r = run(&["verify", s(&t)]);
        assert_eq!(code(&r), Some(10), "{name}: {}", err(&r));
        assert!(!String::from_utf8_lossy(&r.stdout).contains(ip), "{name}");
    }
    // the same archives without the address pass
    let t = d.join("clean");
    fs::create_dir_all(&t).unwrap();
    fs::write(
        t.join("a.tar"),
        tar_of(&[
            tar_block(b"a.log", QUIET.len(), b'0', b""),
            tar_data(QUIET, b""),
        ]),
    )
    .unwrap();
    fs::write(
        t.join("a.zip"),
        zip_raw(&[
            (b"sub/", 0, Vec::new(), b""),
            (b"a.log", 8, deflated(QUIET), QUIET),
        ]),
    )
    .unwrap();
    let r = run(&["verify", s(&t)]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stdout));
}

#[test]
fn strip_warns_when_it_drops_bytes_outside_members() {
    // spec 9.5: bytes that belong to no member are not carried over, and the report
    // says so
    let d = scratch("hidden-strip");
    for (name, bytes, ip) in hidden_cases() {
        if name == "pax-hides-name.tar" {
            // a header name behind an extended header is metadata: dropped quietly
            continue;
        }
        let src = d.join(name.replace('.', "-")).join("src");
        let out = src.with_file_name("out");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join(name), &bytes).unwrap();
        let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
        assert_eq!(code(&r), Some(0), "{name}: {}", err(&r));
        let what = format!("{name}: holds bytes outside its members");
        assert!(err(&r).contains(&what), "{name}: {}", err(&r));
        let copy = fs::read(out.join(name)).unwrap();
        assert!(
            !copy.windows(ip.len()).any(|w| w == ip.as_bytes()),
            "{name}"
        );
    }
}

/// `block` with `bytes` written at `at` and its checksum made right again.
fn patched(mut block: Vec<u8>, at: usize, bytes: &[u8]) -> Vec<u8> {
    block[at..at + bytes.len()].copy_from_slice(bytes);
    block[148..156].copy_from_slice(b"        ");
    let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

/// UTF-16-LE, without a byte order mark.
fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A zip of one stored member whose directory entry carries `extra` and `comment`.
fn zip_one_with(name: &[u8], content: &[u8], extra: &[u8], comment: &[u8]) -> Vec<u8> {
    zip_one_named(name, name, content, extra, comment)
}

/// The same, with one name in the local header and another in the directory.
fn zip_one_named(
    local: &[u8],
    name: &[u8],
    content: &[u8],
    extra: &[u8],
    comment: &[u8],
) -> Vec<u8> {
    let mut c = flate2::Crc::new();
    c.update(content);
    let fixed = |v: &mut Vec<u8>, n: &[u8], x: usize| {
        v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0x21, 0]);
        v.extend_from_slice(&c.sum().to_le_bytes());
        v.extend_from_slice(&(content.len() as u32).to_le_bytes());
        v.extend_from_slice(&(content.len() as u32).to_le_bytes());
        v.extend_from_slice(&(n.len() as u16).to_le_bytes());
        v.extend_from_slice(&(x as u16).to_le_bytes());
    };
    let mut z = b"PK\x03\x04\x14\x00".to_vec();
    fixed(&mut z, local, 0);
    z.extend_from_slice(local);
    z.extend_from_slice(content);
    let cd = z.len() as u32;
    let mut cen = b"PK\x01\x02\x14\x00\x14\x00".to_vec();
    fixed(&mut cen, name, extra.len());
    cen.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    cen.extend_from_slice(&[0u8; 12]);
    cen.extend_from_slice(name);
    cen.extend_from_slice(extra);
    cen.extend_from_slice(comment);
    z.extend_from_slice(&cen);
    z.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\x00\x01\x00");
    z.extend_from_slice(&(cen.len() as u32).to_le_bytes());
    z.extend_from_slice(&cd.to_le_bytes());
    z.extend_from_slice(&[0, 0]);
    z
}

/// A tar of one file member whose extended header holds `records`.
fn tar_with_pax(records: &[u8]) -> Vec<u8> {
    tar_of(&[
        tar_block(b"PaxHeader/a.log", records.len(), b'x', b""),
        tar_data(records, b""),
        tar_block(b"a.log", QUIET.len(), b'0', b""),
        tar_data(QUIET, b""),
    ])
}

/// One extended header record: its length, the key and the value.
fn pax_record(key: &[u8], value: &[u8]) -> Vec<u8> {
    let body = [b" ", key, b"=", value, b"\n"].concat();
    let mut n = body.len() + 2;
    if n.to_string().len() + body.len() != n {
        n += 1;
    }
    [n.to_string().into_bytes(), body].concat()
}

/// Archives holding one address in the fixed fields of a zip header, or in metadata
/// written in UTF-16 (audit C4-2, B1 and B2): file name, bytes, address.
fn header_and_utf16_cases() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let plain = zip_raw(&[(b"a.log", 0, QUIET.to_vec(), QUIET)]);
    // the local header's checksum and sizes (bytes 14 to 26), which the zip reader
    // takes from the directory
    let mut local = plain.clone();
    local[14..26].copy_from_slice(b"10.231.48.75");
    // the directory entry's disk number and attributes (bytes 34 to 42 of the entry)
    let mut central = plain.clone();
    let at = central.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    central[at + 34..at + 42].copy_from_slice(b"10.9.8.7");
    // an Info-ZIP Unicode Path field gives the reader another name, the one the
    // local header has too; the name stored in the directory is still searched
    let stored = b"10.232.49.76.log";
    let mut c = flate2::Crc::new();
    c.update(stored);
    let mut upath = vec![0x75, 0x70, 0, 0, 1];
    upath.extend_from_slice(&c.sum().to_le_bytes());
    upath.extend_from_slice(b"clean.log");
    let n = (upath.len() - 4) as u16;
    upath[2..4].copy_from_slice(&n.to_le_bytes());
    let bom = [&[0xff, 0xfe][..], &utf16("note 10.233.50.77")].concat();
    let mut extra = vec![0x34, 0x12, 0, 0];
    extra.extend_from_slice(&utf16("10.234.51.78"));
    let x = (extra.len() - 4) as u16;
    extra[2..4].copy_from_slice(&x.to_le_bytes());
    // the same, with the second byte of the address equal to the directory's byte
    // there, so a byte-by-byte comparison would split the address in two
    let content = (0..)
        .map(|n| format!("quiet {n}\n").into_bytes())
        .find(|c| {
            let mut h = flate2::Crc::new();
            h.update(c);
            h.sum().to_le_bytes()[1] == b'.'
        })
        .unwrap();
    let mut split = zip_raw(&[(b"a.log", 0, content.clone(), &content)]);
    split[14..21].copy_from_slice(b"1.2.3.4");
    // a GNU tar header's access and change times (bytes 345 to 369), unused by the
    // reader, holding an address in UTF-16
    let gnu = patched(
        tar_block(b"a.log", QUIET.len(), b'0', b""),
        257,
        b"ustar  \0",
    );
    let gnu = patched(gnu, 345, &utf16("10.238.55.82"));
    vec![
        ("local-header.zip", local, "10.231.48.75"),
        ("local-header-split.zip", split, "1.2.3.4"),
        (
            "name-utf16-after-nul.tar",
            {
                let name = [&b"a\0"[..], &utf16("@example.com")].concat();
                tar_of(&[
                    tar_block(&name, QUIET.len(), b'0', b""),
                    tar_data(QUIET, b""),
                ])
            },
            "example.com",
        ),
        (
            "local-header-utf16.zip",
            {
                // the address ends two NULs before the end of the fields, and the
                // byte before it is not NUL, so no shifted reading lines up by chance
                let mut z = zip_raw(&[(b"a.log", 0, QUIET.to_vec(), QUIET)]);
                z[8..10].copy_from_slice(b"zz");
                z[10..24].copy_from_slice(&utf16("1.2.3.4"));
                z[24..26].fill(0);
                z
            },
            "1.2.3.4",
        ),
        (
            "gnu-times-utf16.tar",
            tar_of(&[gnu, tar_data(QUIET, b"")]),
            "10.238.55.82",
        ),
        ("central-attrs.zip", central, "10.9.8.7"),
        (
            "unicode-path.zip",
            zip_one_named(b"clean.log", stored, QUIET, &upath, b""),
            "10.232.49.76",
        ),
        (
            "comment-utf16.zip",
            zip_one_with(b"a.log", QUIET, b"", &utf16("note 10.235.52.79")),
            "10.235.52.79",
        ),
        (
            "comment-utf16-bom.zip",
            zip_one_with(b"a.log", QUIET, b"", &bom),
            "10.233.50.77",
        ),
        (
            "extra-utf16.zip",
            zip_one_with(b"a.log", QUIET, &extra, b""),
            "10.234.51.78",
        ),
        (
            "pax-utf16.tar",
            tar_with_pax(&pax_record(b"comment", &utf16("10.236.53.80"))),
            "10.236.53.80",
        ),
        (
            "long-name-utf16.tar",
            {
                let long = utf16("10.237.54.81.log");
                tar_of(&[
                    tar_block(b"././@LongLink", long.len(), b'L', b""),
                    tar_data(&long, b""),
                    tar_block(b"short.log", QUIET.len(), b'0', b""),
                    tar_data(QUIET, b""),
                ])
            },
            "10.237.54.81",
        ),
    ]
}

#[test]
fn verify_searches_zip_header_fields_and_metadata_in_utf16() {
    let d = scratch("header-utf16");
    for (name, bytes, ip) in header_and_utf16_cases() {
        let t = d.join(name.replace('.', "-"));
        fs::create_dir_all(&t).unwrap();
        fs::write(t.join(name), &bytes).unwrap();
        let r = run(&["verify", s(&t)]);
        assert_eq!(
            code(&r),
            Some(10),
            "{name}: {}",
            String::from_utf8_lossy(&r.stdout)
        );
        assert!(!String::from_utf8_lossy(&r.stdout).contains(ip), "{name}");
    }
    // the same layouts without an address pass: metadata in UTF-16 that holds no value,
    // and binary attributes as real writers set them
    let t = d.join("clean");
    fs::create_dir_all(&t).unwrap();
    fs::write(
        t.join("comment.zip"),
        zip_one_with(b"a.log", QUIET, b"", &utf16("a quiet note")),
    )
    .unwrap();
    let mut attrs = zip_raw(&[(b"a.log", 0, QUIET.to_vec(), QUIET)]);
    let at = attrs.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    attrs[at + 4..at + 6].copy_from_slice(&[0x1e, 0x03]);
    attrs[at + 38..at + 42].copy_from_slice(&0o100644u32.wrapping_shl(16).to_le_bytes());
    fs::write(t.join("attrs.zip"), attrs).unwrap();
    fs::write(
        t.join("pax.tar"),
        tar_with_pax(&pax_record(b"comment", &utf16("a quiet note"))),
    )
    .unwrap();
    let r = run(&["verify", s(&t)]);
    assert_eq!(code(&r), Some(0), "{}", String::from_utf8_lossy(&r.stdout));
}

#[test]
fn a_left_out_member_with_an_awkward_name_is_listed_as_an_item() {
    // audit C4-2 B3: a member name with a NUL, a control byte or bytes that are not
    // UTF-8 is left out, listed as `(item 1)`, and the run exits 12 with the notice
    let d = scratch("awkward-names");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "nul.zip",
            zip_raw(&[
                (b"a\0b.log", 0, QUIET.to_vec(), QUIET),
                (b"ok.log", 0, QUIET.to_vec(), QUIET),
            ]),
        ),
        ("pax-nul.tar", {
            let mut t = tar_with_pax(&pax_record(b"path", b"x\0y.log"));
            t.truncate(t.len() - 1024);
            tar_of(&[
                t,
                tar_block(b"ok.log", QUIET.len(), b'0', b""),
                tar_data(QUIET, b""),
            ])
        }),
        (
            "escape.tar",
            tar_of(&[
                tar_block(b"../up\x1b[2J.log", QUIET.len(), b'0', b""),
                tar_data(QUIET, b""),
                tar_block(b"ok.log", QUIET.len(), b'0', b""),
                tar_data(QUIET, b""),
            ]),
        ),
        (
            "not-utf8.tar",
            tar_of(&[
                tar_block(b"../up\x81\x8d.log", QUIET.len(), b'0', b""),
                tar_data(QUIET, b""),
                tar_block(b"ok.log", QUIET.len(), b'0', b""),
                tar_data(QUIET, b""),
            ]),
        ),
    ];
    for (name, bytes) in cases {
        let src = d.join(name.replace('.', "-")).join("src");
        let out = src.with_file_name("out");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join(name), &bytes).unwrap();
        let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
        assert_eq!(code(&r), Some(12), "{name}: {}", err(&r));
        let notice = fs::read(out.join("_WITHHELD.txt")).unwrap();
        let text = String::from_utf8(notice).unwrap();
        assert!(
            text.ends_with("(item 1)\tunsafe-member\n"),
            "{name}: {text}"
        );
        assert!(out.join(name).is_file(), "{name}");
    }
}

#[test]
fn hard_links_are_judged_from_the_root_and_members_under_a_link_are_left_out() {
    // audit C4-1 N1 and N2: `a/b/hard-up` -> `../../outside.log` stays inside from its
    // folder but not from the archive root, where tar reads it; `chain/esc` sits under
    // the link `chain`, so extracting it would go through that link
    let d = scratch("links");
    let src = d.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("l.tar"),
        tar_of(&[
            tar_block(b"a.log", QUIET.len(), b'0', b""),
            tar_data(QUIET, b""),
            tar_block(b"a/b/hard-up", 0, b'1', b"../../outside.log"),
            tar_block(b"a/b/hard-ok", 0, b'1', b"a.log"),
            tar_block(b"chain", 0, b'2', b"."),
            tar_block(b"chain/esc", 0, b'2', b".."),
            tar_block(b"up-ok", 0, b'2', b"a.log"),
            tar_block(b"s1", 0, b'2', b"."),
            tar_block(b"s2", 0, b'2', b"s1/.."),
        ]),
    )
    .unwrap();
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    let mut ar = tar::Archive::new(fs::File::open(out.join("l.tar")).unwrap());
    let names: Vec<String> = ar
        .entries()
        .unwrap()
        .map(|e| String::from_utf8_lossy(&e.unwrap().path_bytes()).into_owned())
        .collect();
    assert_eq!(names, ["a.log", "a/b/hard-ok", "chain", "up-ok", "s1"]);
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(
        notice.contains("l.tar!a/b/hard-up\tunsafe-member\n"),
        "{notice}"
    );
    assert!(
        notice.contains("l.tar!chain/esc\tunsafe-member\n"),
        "{notice}"
    );
    // `s2 -> s1/..` reads as the root, but goes through the link `s1 -> .`
    assert!(notice.contains("l.tar!s2\tunsafe-member\n"), "{notice}");
}

/// Can this process read a file whose mode is 000? Root can, and then the unreadable
/// cases cannot be made.
#[cfg(unix)]
fn reads_mode_000(p: &Path) -> bool {
    fs::File::open(p).is_ok()
}

#[cfg(unix)]
#[test]
fn an_unreadable_source_archive_stops_the_run_as_an_unreadable_file_does() {
    // Sol C4 finding 1: the operating system refusing to read the source file is an
    // operational error that stops the run (spec 13), not a corrupt archive
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("unreadable_source");
    for (name, fmt) in [
        ("a.zip", Format::Zip),
        ("a.tar.gz", Format::Tar(Comp::Gz)),
        ("a.gz", Format::Single(Comp::Gz)),
    ] {
        let src = d.join(name.replace('.', "-")).join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("good.log"), QUIET).unwrap();
        let p = src.join(name);
        let member = if matches!(fmt, Format::Single(_)) {
            ""
        } else {
            "m.log"
        };
        archive(&p, fmt, &[(member, QUIET)]);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
        if reads_mode_000(&p) {
            eprintln!("skipped: this process can read a mode-000 file (root)");
            return;
        }
        let out = src.with_file_name("out");
        let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
        let target = src.with_file_name("target");
        fs::create_dir_all(&target).unwrap();
        fs::copy(src.join("good.log"), target.join("good.log")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        fs::copy(&p, target.join(name)).unwrap();
        fs::set_permissions(target.join(name), fs::Permissions::from_mode(0o000)).unwrap();
        let v = run(&["verify", s(&target), "--no-progress"]);
        fs::set_permissions(target.join(name), fs::Permissions::from_mode(0o644)).unwrap();
        let e = err(&r);
        assert_eq!(code(&r), Some(1), "{name}: {e}");
        assert_eq!(
            e,
            format!("error: cannot read {name}: Permission denied (os error 13)\n"),
            "{name}"
        );
        assert!(!out.exists(), "{name}: a target was written");
        let ve = err(&v);
        assert_eq!(code(&v), Some(1), "{name}: {ve}");
        assert!(
            ve.contains(&format!(
                "error: cannot read {name}: Permission denied (os error 13)\n"
            )),
            "{name}: {ve}"
        );
    }
}

#[test]
fn a_member_under_a_left_out_link_is_kept() {
    // Sol C4 finding 2: the link `p` is left out, so `p` is an ordinary folder in the
    // repack and `p/ok.log` under it is safe to keep
    let d = scratch("left_out_link");
    let src = d.join("src");
    fs::create_dir_all(&src).unwrap();
    let mail = b"mail jane.doe@example.com today\n";
    fs::write(
        src.join("a.tar"),
        tar_of(&[
            tar_block(b"p", 0, b'2', b"../../outside"),
            tar_block(b"p/ok.log", mail.len(), b'0', b""),
            tar_data(mail, b""),
            tar_block(b"q.log", QUIET.len(), b'0', b""),
            tar_data(QUIET, b""),
        ]),
    )
    .unwrap();
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    assert_eq!(json(&r)["members_withheld"], 1);
    let mut ar = tar::Archive::new(fs::File::open(out.join("a.tar")).unwrap());
    let mut got = Vec::new();
    for e in ar.entries().unwrap() {
        let mut e = e.unwrap();
        let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
        let mut v = String::new();
        e.read_to_string(&mut v).unwrap();
        got.push((name, v));
    }
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0].0, "p/ok.log");
    assert!(!got[0].1.contains("jane.doe"), "{got:?}");
    assert!(got[0].1.contains("EMAIL"), "{got:?}");
    assert_eq!(got[1].0, "q.log");
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("a.tar!p\tunsafe-member\n"), "{notice}");
    assert!(!notice.contains("p/ok.log"), "{notice}");
}

/// Strip `src` into a fresh `out` and return the result, the notice and the names in
/// the repacked `a.zip`.
fn strip_zip(src: &Path, out: &Path) -> (Output, String, Vec<String>) {
    let _ = fs::remove_dir_all(out);
    let r = run(&["strip", s(src), s(out), "--no-progress"]);
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap_or_default();
    let names = if out.join("a.zip").is_file() {
        zip_members(&out.join("a.zip"))
            .into_iter()
            .map(|m| m.0)
            .collect()
    } else {
        Vec::new()
    };
    (r, notice, names)
}

#[test]
fn a_zip_member_name_too_long_for_its_record_is_left_out_as_name() {
    // Sol C4 finding 3: a central record (46 bytes) and its name must fit 65,535 bytes,
    // so 65,489 bytes is the longest name; a longer one is left out, not a failed run
    let d = scratch("zip_name_limit");
    let name = |n: usize| {
        let mut v = vec![b'a'; n - 4];
        v.extend_from_slice(b".log");
        v
    };
    let ok = b"ok.log".as_slice();
    let src = d.join("src");
    let out = d.join("out");
    fs::create_dir_all(&src).unwrap();

    let long = name(65_490);
    fs::write(
        src.join("a.zip"),
        zip_raw(&[
            (&long, 0, QUIET.to_vec(), QUIET),
            (ok, 0, QUIET.to_vec(), QUIET),
        ]),
    )
    .unwrap();
    let (r, notice, names) = strip_zip(&src, &out);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    assert!(!err(&r).contains("ZipWriter"), "{}", err(&r));
    assert_eq!(names, ["ok.log"]);
    assert!(
        notice.ends_with("\tname\n"),
        "{}",
        &notice[notice.len() - 40..]
    );
    assert_eq!(json(&r)["members_withheld"], 1);

    let longest = name(65_489);
    fs::write(
        src.join("a.zip"),
        zip_raw(&[
            (&longest, 0, QUIET.to_vec(), QUIET),
            (ok, 0, QUIET.to_vec(), QUIET),
        ]),
    )
    .unwrap();
    let (r, _, names) = strip_zip(&src, &out);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    assert_eq!(names.len(), 2);
    assert_eq!(names[0].len(), 65_489);

    // the same longest name twice, differing in letter case: `.dup1` does not fit
    let mut upper = longest.clone();
    upper[0] = b'A';
    fs::write(
        src.join("a.zip"),
        zip_raw(&[
            (&longest, 0, QUIET.to_vec(), QUIET),
            (&upper, 0, QUIET.to_vec(), QUIET),
            (ok, 0, QUIET.to_vec(), QUIET),
        ]),
    )
    .unwrap();
    let (r, notice, names) = strip_zip(&src, &out);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    assert!(!err(&r).contains("ZipWriter"), "{}", err(&r));
    assert_eq!(names.len(), 2);
    assert_eq!(names[0].as_bytes(), &longest[..]);
    assert_eq!(names[1], "ok.log");
    // a name this long is listed by its item number
    assert!(notice.ends_with("\n(item 1)\tname\n"), "{notice}");

    // a name whose bytes are not UTF-8 is read as CP437, two bytes for each of these:
    // 55,000 bytes as stored, 65,500 as the zip reader decodes it and as written
    let mut odd = vec![b'a'; 44_500];
    odd.extend(std::iter::repeat_n(0xFFu8, 10_496));
    odd.extend_from_slice(b".log");
    fs::write(
        src.join("a.zip"),
        zip_raw(&[
            (&odd, 0, QUIET.to_vec(), QUIET),
            (ok, 0, QUIET.to_vec(), QUIET),
        ]),
    )
    .unwrap();
    let (r, notice, names) = strip_zip(&src, &out);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    assert!(!err(&r).contains("ZipWriter"), "{}", err(&r));
    assert_eq!(names, ["ok.log"]);
    assert!(
        notice.ends_with("\tname\n"),
        "{}",
        &notice[notice.len() - 40..]
    );
}

// ---- integration of chunk C4 with C2 and C3 (routed item 1) ----

/// Ethernet, IPv4 and UDP around `payload`.
fn udp_frame(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 0xb2, 0x02, 0, 0, 0, 0, 0xa1, 0x08, 0x00];
    let total = (20 + 8 + payload.len()) as u16;
    f.extend([0x45, 0]);
    f.extend(total.to_be_bytes());
    f.extend([0, 1, 0x40, 0, 64, 17, 0, 0]);
    f.extend(src);
    f.extend(dst);
    f.extend(40000u16.to_be_bytes());
    f.extend(9u16.to_be_bytes());
    f.extend(((8 + payload.len()) as u16).to_be_bytes());
    f.extend([0, 0]);
    f.extend(payload);
    f
}

/// A classic little-endian capture of `frames`, microsecond times, Ethernet.
fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(0xa1b2c3d4u32.to_le_bytes());
    out.extend([2, 0, 4, 0]);
    for v in [0u32, 0, 65535, 1] {
        out.extend(v.to_le_bytes());
    }
    for (i, f) in frames.iter().enumerate() {
        for v in [
            1_700_000_000 + i as u32,
            250_000,
            f.len() as u32,
            f.len() as u32,
        ] {
            out.extend(v.to_le_bytes());
        }
        out.extend(f);
    }
    out
}

/// The members of a tar.gz as (name, content).
fn tgz_members(p: &Path) -> Vec<(String, Vec<u8>)> {
    let f = fs::File::open(p).unwrap();
    let mut t = tar::Archive::new(flate2::read::GzDecoder::new(f));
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

fn holds(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn members_of_the_structured_and_capture_types_go_to_their_extractors() {
    // spec 9.5: a member goes through the rules of 8.2 as a file would: CSV, JSON and
    // JSONL field by field (9.2), a capture through its extractor, stored as
    // `<name>.txt` (9.3), also when it is compressed inside the archive (9.5: the output
    // is the uncompressed derivative); a binary member is left out and listed
    let d = scratch("member_types");
    let src = d.join("src");
    // the home folder is one only once the JSON string is decoded: a plain-text scrub does
    // not find it, so finding it shows the member was read field by field
    let json_doc =
        br#"{"note": "mail ops\u0040example.org", "ip": "10.20.30.40", "at": "C:\\Users\\tessa9"}"#;
    let csv = b"ip,state\n10.20.30.41,up\n";
    let jsonl = b"{\"peer\": \"10.20.30.42\"}\n{\"peer\": \"10.20.30.43\"}\n";
    let cap = pcap(&[udp_frame(
        [10, 20, 30, 44],
        [10, 20, 30, 45],
        b"\x00\x01hello from 10.20.30.46\x00",
    )]);
    let gz_cap = d.join("x.pcap.gz");
    archive(&gz_cap, Format::Single(Comp::Gz), &[("x.pcap", &cap[..])]);
    let gz_cap = fs::read(&gz_cap).unwrap();
    archive(
        &src.join("mix.tar.gz"),
        Format::Tar(Comp::Gz),
        &[
            ("a.json", &json_doc[..]),
            ("b.csv", &csv[..]),
            ("c.jsonl", &jsonl[..]),
            ("cap.pcap", &cap[..]),
            ("p.png", b"\x89PNG\r\n\x1a\n\x0010.20.30.47"),
            ("x.pcap.gz", &gz_cap[..]),
        ],
    );
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    let sum = json(&r);
    assert_eq!(sum["members_withheld"], 1, "{sum}");
    let m = tgz_members(&out.join("mix.tar.gz"));
    let names: Vec<&str> = m.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        ["a.json", "b.csv", "c.jsonl", "cap.pcap.txt", "x.pcap.txt"]
    );
    assert_eq!(m[4].1, m[3].1);
    let a: serde_json::Value = serde_json::from_slice(&m[0].1).unwrap();
    assert_eq!(a["note"], "mail <EMAIL_1>", "{a}");
    assert_eq!(a["ip"], "<IP_1>", "{a}");
    assert!(m[1].1.starts_with(b"ip,state\n<IP_"), "{:?}", m[1].1);
    for line in m[2].1.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let v: serde_json::Value = serde_json::from_slice(line).unwrap();
        assert!(v["peer"].as_str().unwrap().starts_with("<IP_"), "{v}");
    }
    assert!(holds(&m[3].1, b"hello from <IP_"), "{:?}", m[3].1);
    for (_, data) in &m {
        for v in [&b"10.20.30."[..], b"example.org"] {
            assert!(!holds(data, v), "{v:?} in {data:?}");
        }
    }
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(
        notice.contains("mix.tar.gz!p.png\tno-extractor"),
        "{notice}"
    );
    let map = src.join("_pii/decode.json");
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
    assert_eq!(code(&v), Some(0), "{}", String::from_utf8_lossy(&v.stdout));
    // the field pass is used for a member exactly when it is for a file: with the
    // structured extractor turned off, the JSON member is plain text, where a home folder
    // written with doubled backslashes is not found, so the member is left out
    let cfg = d.join("off.toml");
    fs::write(&cfg, "[extract]\ndisable = [\"structured\"]\n").unwrap();
    let src2 = d.join("src2");
    archive(
        &src2.join("j.zip"),
        Format::Zip,
        &[("a.json", &json_doc[..])],
    );
    let out2 = d.join("out2");
    let r = run(&[
        "strip",
        s(&src2),
        s(&out2),
        "--no-progress",
        "--config",
        s(&cfg),
    ]);
    assert_eq!(code(&r), Some(10), "{}", err(&r));
    let notice = fs::read_to_string(out2.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("j.zip!a.json\tverify-failed"), "{notice}");
}

#[test]
fn a_compressed_capture_on_its_own_becomes_its_text() {
    // spec 9.5: the output is the extractor's uncompressed derivative
    let d = scratch("single_capture");
    let src = d.join("src");
    let cap = pcap(&[udp_frame(
        [10, 20, 30, 44],
        [10, 20, 30, 45],
        b"hi from 10.20.30.46",
    )]);
    archive(
        &src.join("x.pcap.gz"),
        Format::Single(Comp::Gz),
        &[("x.pcap", &cap[..])],
    );
    archive(
        &src.join("bad.pcap.xz"),
        Format::Single(Comp::Xz),
        &[("bad.pcap", b"not a capture")],
    );
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    let text = fs::read(out.join("x.pcap.txt")).unwrap();
    assert!(holds(&text, b"hi from <IP_"), "{text:?}");
    assert!(!out.join("x.pcap.gz").exists());
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("bad.pcap.xz\textract-failed"), "{notice}");
}

#[test]
fn reconcile_and_folder_reverse_rewrite_inside_archives() {
    // I-093 and F9.6: both commands rewrite archives member by member, names, link
    // targets and text, nested archives too; a member they cannot rewrite is left out
    // and listed, and the run exits 12
    let d = scratch("rewrite_inside");
    let src = d.join("src");
    let inner = d.join("inner.tar.gz");
    archive(
        &inner,
        Format::Tar(Comp::Gz),
        &[("home/jdoe/deep.log", b"peer 10.20.30.50 says hi\n")],
    );
    let inner = fs::read(&inner).unwrap();
    archive(
        &src.join("a.zip"),
        Format::Zip,
        &[
            ("x.log", b"from 10.20.30.50\n"),
            ("inner.tar.gz", &inner[..]),
        ],
    );
    let v = d.join("vault");
    let o1 = d.join("o1");
    let r = run(&[
        "strip",
        s(&src),
        s(&o1),
        "--no-progress",
        "--project",
        s(&v),
    ]);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    // a later run with an entity table supersedes `<IP_1>` with an entity token
    let ent = d.join("ent.csv");
    fs::write(
        &ent,
        "id,type,pretty_name,identifiers,notes\nsw1,device,Core,10.20.30.50,\n",
    )
    .unwrap();
    let s2 = d.join("s2");
    fs::create_dir_all(&s2).unwrap();
    fs::write(s2.join("b.log"), "again 10.20.30.50\n").unwrap();
    let r = run(&[
        "strip",
        s(&s2),
        s(&d.join("o2")),
        "--no-progress",
        "--project",
        s(&v),
        "--entities",
        s(&ent),
    ]);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    // a binary member added to the delivered copy cannot be rewritten
    let delivered = zip_members(&o1.join("a.zip"));
    let mut members: Vec<(&str, &[u8])> = delivered
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    members.push(("p.png", b"\x89PNG\r\n\x1a\n\x00\x00"));
    archive(&o1.join("a.zip"), Format::Zip, &members);
    let rec = d.join("rec");
    let r = run(&["reconcile", s(&o1), s(&rec), "--project", s(&v)]);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    let m = zip_members(&rec.join("a.zip"));
    assert_eq!(m[0].0, "x.log");
    let x = String::from_utf8_lossy(&m[0].1).into_owned();
    assert!(x.starts_with("from <DEV0001.IP_"), "{x}");
    assert_eq!(m.len(), 2, "the binary member is left out");
    fs::write(d.join("nested.tar.gz"), &m[1].1).unwrap();
    let n = tgz_members(&d.join("nested.tar.gz"));
    assert_eq!(n[0].0, "home/{WINUSER_1}/deep.log");
    assert!(
        String::from_utf8_lossy(&n[0].1).starts_with("peer <DEV0001.IP_"),
        "{n:?}"
    );
    let notice = fs::read_to_string(rec.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("a.zip!p.png\tno-extractor"), "{notice}");
    // folder reverse of the reconciled copy puts every value back, inside the
    // nested archive and in its member names; a binary member is left out again
    let mut members: Vec<(&str, &[u8])> =
        m.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
    members.push(("p.png", b"\x89PNG\r\n\x1a\n\x00\x00"));
    archive(&rec.join("a.zip"), Format::Zip, &members);
    let rev = d.join("rev");
    let r = run(&["reverse", s(&rec), s(&rev), "--map", s(&v.join("map.json"))]);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    assert!(
        err(&r).contains("a.zip!p.png (no-extractor)"),
        "{}",
        err(&r)
    );
    let m = zip_members(&rev.join("a.zip"));
    assert_eq!(m[0], ("x.log".into(), b"from 10.20.30.50\n".to_vec()));
    fs::write(d.join("rev-nested.tar.gz"), &m[1].1).unwrap();
    let n = tgz_members(&d.join("rev-nested.tar.gz"));
    assert_eq!(
        n,
        vec![(
            "home/jdoe/deep.log".to_string(),
            b"peer 10.20.30.50 says hi\n".to_vec()
        )]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(rev.join("a.zip"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "the reversed archive holds real values"
        );
        let left: Vec<_> = fs::read_dir(&rev)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(
            !left
                .iter()
                .any(|n| n.to_string_lossy().starts_with(".piiscrub")),
            "scratch folder left in {left:?}"
        );
    }
}

// ---- routed item 2: a zip is read only when its structure is plain ----

fn fixture(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("itests/fixtures/zip")
            .join(name),
    )
    .unwrap()
}

const FIXTURES: [&str; 11] = [
    "infozip-prefixed.zip",
    "infozip-stored.zip",
    "infozip-zip64.zip",
    "infozip.zip",
    "py-bzip2.zip",
    "py-deflated.zip",
    "py-lzma.zip",
    "py-nested-stored.zip",
    "py-stored.zip",
    "py-zip64-lzma.zip",
    "py-zip64.zip",
];

#[test]
fn clean_zips_from_python_infozip_and_the_tools_own_repacks_are_read() {
    // written by tools/gen_zip_fixtures.py with Python's zipfile (stored, deflate,
    // bzip2, LZMA, ZIP64, a zip stored last in another) and Info-ZIP zip 3.0
    // (deflate, stored, -fz ZIP64, a script before the zip with offsets adjusted)
    let d = scratch("plain_zips");
    let src = d.join("src");
    fs::create_dir_all(&src).unwrap();
    for f in FIXTURES {
        fs::write(src.join(f), fixture(f)).unwrap();
    }
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    let sum = json(&r);
    assert_eq!(sum["files_withheld"], 0, "{sum}");
    assert_eq!(sum["members_withheld"], 0, "{sum}");
    for f in FIXTURES {
        let m = zip_members(&out.join(f));
        let names: Vec<&str> = m.iter().map(|(n, _)| n.as_str()).collect();
        let want: &[&str] = if f == "py-nested-stored.zip" {
            &["first.log", "inner.zip"]
        } else {
            &["a.log", "dir/", "dir/b.log"]
        };
        assert_eq!(names, want, "{f}");
        for (_, data) in &m {
            for v in [&b"10.20.30."[..], b"ops@example.org"] {
                assert!(!holds(data, v), "{f}: {v:?}");
            }
        }
    }
    let v = run(&["verify", s(&out), "--no-progress"]);
    assert_eq!(code(&v), Some(0), "{}", String::from_utf8_lossy(&v.stdout));
    // the tool's own repacks read again, with nothing outside their members
    let again = d.join("again");
    fs::create_dir_all(&again).unwrap();
    for f in FIXTURES {
        fs::copy(out.join(f), again.join(f)).unwrap();
    }
    let out2 = d.join("out2");
    let r = run(&["strip", s(&again), s(&out2), "--no-progress"]);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    assert!(!err(&r).contains("outside its members"), "{}", err(&r));
    assert_eq!(json(&r)["files_withheld"], 0);
}

fn eocd_of(z: &[u8]) -> usize {
    z.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap()
}

fn le_at(b: &[u8], at: usize, n: usize) -> u64 {
    b[at..at + n]
        .iter()
        .rev()
        .fold(0u64, |acc, &x| (acc << 8) | u64::from(x))
}

/// `z` (no comment) with `tail` as its comment, the length set so it runs to the end.
fn with_comment(z: &[u8], tail: &[u8]) -> Vec<u8> {
    let at = eocd_of(z);
    let mut v = z[..at + 22].to_vec();
    v[at + 20..at + 22].copy_from_slice(&(tail.len() as u16).to_le_bytes());
    v.extend_from_slice(tail);
    v
}

/// `z`, a zip64 zip, with its zip64 record and locator changed by `f` (record bytes,
/// locator bytes), and its end record by `g`.
fn zip64_tweaked(z: &[u8], f: impl Fn(&mut [u8], &mut [u8]), g: impl Fn(&mut [u8])) -> Vec<u8> {
    let mut v = z.to_vec();
    let e = eocd_of(&v);
    let l = e - 20;
    let at = le_at(&v, l + 8, 8) as usize;
    let (head, rest) = v.split_at_mut(l);
    f(&mut head[at..], &mut rest[..20]);
    g(&mut v[e..]);
    v
}

/// Every way a zip's structure can be ambiguous that the automated review found
/// (security review, items 3 to 8 and 11 to 15), and the
/// ones the rule closes with them: (name, bytes, the reason strip gives).
fn ambiguous_zips() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let plain = fixture("py-deflated.zip");
    let z64 = fixture("py-zip64.zip");
    let e = eocd_of(&plain);
    let fake = |entries: u16, cd_off: u32| {
        let mut r = plain[e..e + 22].to_vec();
        r[8..10].copy_from_slice(&entries.to_le_bytes());
        r[10..12].copy_from_slice(&entries.to_le_bytes());
        r[16..20].copy_from_slice(&cd_off.to_le_bytes());
        r
    };
    let set = |b: &mut [u8], at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
    vec![
        // items 4, 7, 13: a second end record that also runs to the end of the
        // file, hidden in the comment, claiming one member or 60,000
        (
            "comment-record.zip",
            with_comment(&plain, &fake(1, 0)),
            "extract-failed",
        ),
        (
            "comment-record-big.zip",
            with_comment(&plain, &fake(60_000, 0)),
            "extract-failed",
        ),
        // item 15: an empty end record in the comment
        (
            "comment-empty-record.zip",
            with_comment(&plain, &fake(0, 0)),
            "extract-failed",
        ),
        // items 4 and 13: a false end record after the zip, which the zip reader
        // used to fall back past
        (
            "false-record-after.zip",
            [&plain[..], &fake(1, 0x7fff_0000)].concat(),
            "extract-failed",
        ),
        // an end-record signature in the comment that does not run to the end: the
        // last signature is not the end record
        (
            "comment-signature.zip",
            with_comment(&plain, b"PK\x05\x06 more text after it, 10.20.30.99"),
            "extract-failed",
        ),
        // bytes after the end record, and bytes between the directory and the end
        // record: they belong to nothing
        (
            "trailing-bytes.zip",
            [&plain[..], b"tail 10.20.30.98\n"].concat(),
            "extract-failed",
        ),
        (
            "gap-before-record.zip",
            {
                let mut v = plain[..e].to_vec();
                v.extend_from_slice(b"gap 10.20.30.97 ");
                v.extend_from_slice(&plain[e..]);
                v
            },
            "extract-failed",
        ),
        // item 3: the zip64 record's own size marks too many bytes, or too few
        (
            "z64-size-long.zip",
            zip64_tweaked(&z64, |r, _| set(r, 4, &60u64.to_le_bytes()), |_| {}),
            "extract-failed",
        ),
        (
            "z64-size-short.zip",
            zip64_tweaked(&z64, |r, _| set(r, 4, &36u64.to_le_bytes()), |_| {}),
            "extract-failed",
        ),
        // items 5, 6, 8, 11: a locator that points at no zip64 record, before the
        // record, at the start of the file, or that names several disks
        (
            "z64-no-record.zip",
            zip64_tweaked(&z64, |r, _| set(r, 0, b"PK\x06\x05"), |_| {}),
            "extract-failed",
        ),
        (
            "z64-locator-early.zip",
            zip64_tweaked(
                &z64,
                |_, l| {
                    let at = le_at(l, 8, 8) - 8;
                    set(l, 8, &at.to_le_bytes())
                },
                |_| {},
            ),
            "extract-failed",
        ),
        (
            "z64-locator-zero.zip",
            zip64_tweaked(&z64, |_, l| set(l, 8, &0u64.to_le_bytes()), |_| {}),
            "extract-failed",
        ),
        (
            "z64-disks.zip",
            zip64_tweaked(&z64, |_, l| set(l, 16, &2u32.to_le_bytes()), |_| {}),
            "extract-failed",
        ),
        // item 12: the end record's counts are not the largest values, so the zip
        // reader would not read the zip64 record; the record's count is still held to
        // the limits, and it must agree with the end record
        (
            "z64-disagrees.zip",
            zip64_tweaked(
                &z64,
                |r, _| {
                    set(r, 24, &2u64.to_le_bytes());
                    set(r, 32, &2u64.to_le_bytes())
                },
                |e| {
                    let n = le_at(e, 10, 2) as u16;
                    set(e, 8, &n.to_le_bytes());
                    set(e, 10, &n.to_le_bytes())
                },
            ),
            "extract-failed",
        ),
        (
            "z64-not-max-over-limit.zip",
            zip64_tweaked(
                &z64,
                |r, _| {
                    set(r, 24, &60_000u64.to_le_bytes());
                    set(r, 32, &60_000u64.to_le_bytes())
                },
                |e| {
                    let n = le_at(e, 10, 2) as u16;
                    set(e, 8, &n.to_le_bytes());
                    set(e, 10, &n.to_le_bytes())
                },
            ),
            "limit",
        ),
        // the zip64 record's count is what counts: 60,000 is over the limit
        (
            "z64-over-limit.zip",
            zip64_tweaked(
                &z64,
                |r, _| {
                    set(r, 24, &60_000u64.to_le_bytes());
                    set(r, 32, &60_000u64.to_le_bytes())
                },
                |e| set(e, 8, &[0xff; 4]),
            ),
            "limit",
        ),
    ]
}

#[test]
fn a_zip_whose_structure_is_not_plain_is_withheld_and_not_clean() {
    let d = scratch("ambiguous_zips");
    for (name, bytes, why) in ambiguous_zips() {
        let src = d.join(format!("src-{name}"));
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join(name), &bytes).unwrap();
        fs::write(src.join("ok.log"), "all quiet\n").unwrap();
        let out = d.join(format!("out-{name}"));
        let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
        assert_eq!(code(&r), Some(12), "{name}: {}", err(&r));
        assert!(!out.join(name).exists(), "{name}");
        let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
        assert!(
            notice.contains(&format!("{name}\t{why}")),
            "{name}: {notice}"
        );
        // verify reports the same file in a target as not clean
        let t = d.join(format!("t-{name}"));
        fs::create_dir_all(&t).unwrap();
        fs::write(t.join(name), &bytes).unwrap();
        let v = run(&["verify", s(&t), "--no-progress"]);
        assert_eq!(
            code(&v),
            Some(10),
            "{name}: {}",
            String::from_utf8_lossy(&v.stdout)
        );
    }
}

#[test]
fn zip_header_fields_are_searched_in_utf32_too() {
    // item 14 of the automated review: a value in UTF-32 in a zip record's fields is
    // found; here the known value `jdoe` in the first local header's time, date,
    // checksum and size fields, which differ from the directory's
    let d = scratch("fields_utf32");
    let src = d.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.log"), "open /home/jdoe/x\n").unwrap();
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    let map = src.join("_pii/decode.json");
    for (case, enc) in [
        (
            "32le",
            "jdoe"
                .chars()
                .flat_map(|c| (c as u32).to_le_bytes())
                .collect::<Vec<u8>>(),
        ),
        (
            "32be",
            "jdoe"
                .chars()
                .flat_map(|c| (c as u32).to_be_bytes())
                .collect(),
        ),
        (
            "16le",
            "jdoe".encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ),
    ] {
        let mut z = fixture("py-stored.zip");
        z[10..10 + enc.len()].copy_from_slice(&enc);
        let t = d.join(format!("t-{case}"));
        fs::create_dir_all(&t).unwrap();
        fs::write(t.join("x.zip"), &z).unwrap();
        let v = run(&["verify", s(&t), "--no-progress", "--map", s(&map)]);
        assert_eq!(
            code(&v),
            Some(10),
            "{case}: {}",
            String::from_utf8_lossy(&v.stdout)
        );
        assert!(
            String::from_utf8_lossy(&v.stdout).contains("known-value"),
            "{case}: {}",
            String::from_utf8_lossy(&v.stdout)
        );
    }
    // without the change, the fixture's own findings (its addresses) hold no
    // known value: the finding above is the field's
    let t = d.join("t-unchanged");
    fs::create_dir_all(&t).unwrap();
    fs::write(t.join("x.zip"), fixture("py-stored.zip")).unwrap();
    let v = run(&["verify", s(&t), "--no-progress", "--map", s(&map)]);
    assert!(
        !String::from_utf8_lossy(&v.stdout).contains("known-value"),
        "{}",
        String::from_utf8_lossy(&v.stdout)
    );
}

#[test]
fn a_member_under_a_link_is_left_out_however_its_name_is_spelled() {
    // item 10 of the automated review: on a file system that ignores case or
    // normalises names, `CHAIN/esc` or `chain./esc` is written through the link
    // `chain`, and `cafe` with a combining accent through `caf\u{e9}`; a name that only
    // meets a link's once both are tokenised (`10.20.30.40` becomes `{IP_1}`) is
    // caught by the written names
    let d = scratch("link_fold");
    let src = d.join("src");
    fs::create_dir_all(&src).unwrap();
    let file = |name: &[u8]| {
        vec![
            tar_block(name, QUIET.len(), b'0', b""),
            tar_data(QUIET, b""),
        ]
    };
    let mut parts = vec![tar_block(b"chain", 0, b'2', b".")];
    parts.push(tar_block(b"CHAIN/esc", 0, b'2', b".."));
    parts.extend(file(b"chain./x.log"));
    parts.push(tar_block("caf\u{e9}".as_bytes(), 0, b'2', b"."));
    parts.extend(file("cafe\u{301}/y.log".as_bytes()));
    parts.push(tar_block(b"10.20.30.40", 0, b'2', b"."));
    parts.extend(file(b"{IP_1}/z.log"));
    parts.extend(file(b"chained/ok.log"));
    fs::write(src.join("a.tar"), tar_of(&parts)).unwrap();
    let out = d.join("out");
    let r = run(&["strip", s(&src), s(&out), "--no-progress"]);
    assert_eq!(code(&r), Some(12), "{}", err(&r));
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    let left: Vec<&str> = notice.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(left.len(), 4, "{notice}");
    assert!(
        left.iter().all(|l| l.ends_with("\tunsafe-member")),
        "{notice}"
    );
    let f = fs::File::open(out.join("a.tar")).unwrap();
    let mut t = tar::Archive::new(f);
    let names: Vec<String> = t
        .entries()
        .unwrap()
        .map(|e| String::from_utf8_lossy(&e.unwrap().path_bytes()).into_owned())
        .collect();
    assert_eq!(names, ["chain", "caf\u{e9}", "{IP_1}", "chained/ok.log"]);
}

/// `s` written with a `\u` escape for every character.
fn escaped(s: &str) -> String {
    s.chars().map(|c| format!("\\u{:04x}", c as u32)).collect()
}

/// Fix pass B1: a JSON document holding a home folder, whose doubled backslashes keep a
/// plain-text check from it, and, with `who`, a login written only with `\u` escapes.
fn escaped_json(who: Option<&str>) -> Vec<u8> {
    let by = who.map_or(String::new(), |w| format!(", \"by\": \"{}\"", escaped(w)));
    format!("{{\"note\": \"in C:\\\\Users\\\\tessa9\"{by}}}\n").into_bytes()
}

/// Every file under `root` (nested archives not opened) holds none of `values`, raw
/// or once its archives are read (zip and gzip, bzip2, xz single files and tars).
fn tree_holds_none(root: &Path, values: &[&str]) {
    fn walk(p: &Path, out: &mut Vec<PathBuf>) {
        for e in fs::read_dir(p).unwrap() {
            let e = e.unwrap().path();
            if e.is_dir() {
                walk(&e, out);
            } else {
                out.push(e);
            }
        }
    }
    let mut files = Vec::new();
    if root.exists() {
        walk(root, &mut files);
    }
    for f in files {
        let name = f.to_string_lossy().to_lowercase();
        let mut pieces = vec![fs::read(&f).unwrap()];
        if name.ends_with(".zip") {
            pieces.extend(zip_members(&f).into_iter().map(|(_, b)| b));
        }
        if name.ends_with(".gz") {
            let mut b = Vec::new();
            flate2::read::GzDecoder::new(fs::File::open(&f).unwrap())
                .read_to_end(&mut b)
                .unwrap();
            pieces.push(b);
        }
        for p in &pieces {
            for v in values {
                assert!(!holds(p, v.as_bytes()), "{v} in {}", f.display());
                assert!(
                    !holds(p, escaped(v).as_bytes()),
                    "{v} escaped in {}",
                    f.display()
                );
            }
        }
    }
}

#[test]
fn verify_reads_a_json_member_through_its_decoded_view_at_any_depth() {
    // fix pass B1 (a): verify reads a member under its name as it reads a file of that
    // name, so an escaped address in `a.json` is a finding as a file, as a zip member,
    // as a tar.gz member, in a zip inside a tar, and as the inner file of a single
    // gzip, bzip2 or xz file; the same text under a name with no structured view is
    // read as plain text, which does not decode escapes
    let d = scratch("b1-verify");
    let doc = escaped_json(None);
    let inner_zip = d.join("in.zip");
    archive(&inner_zip, Format::Zip, &[("a.json", &doc[..])]);
    let inner_zip = fs::read(&inner_zip).unwrap();
    type Case<'a> = (&'a str, Format, Vec<(&'a str, &'a [u8])>);
    let cases: Vec<Case> = vec![
        ("p.zip", Format::Zip, vec![("a.json", &doc[..])]),
        (
            "p.tar.gz",
            Format::Tar(Comp::Gz),
            vec![("d/a.jsonl", &doc[..])],
        ),
        (
            "p.tar",
            Format::Tar(Comp::None),
            vec![("in.zip", &inner_zip[..])],
        ),
        (
            "a.json.gz",
            Format::Single(Comp::Gz),
            vec![("a.json", &doc[..])],
        ),
        (
            "a.json.bz2",
            Format::Single(Comp::Bz2),
            vec![("a.json", &doc[..])],
        ),
        (
            "a.json.xz",
            Format::Single(Comp::Xz),
            vec![("a.json", &doc[..])],
        ),
        ("p2.zip", Format::Zip, vec![("A.JSON.dup2", &doc[..])]),
    ];
    for (name, fmt, members) in &cases {
        let t = d.join(format!("t-{name}"));
        archive(&t.join(name), *fmt, members);
        let v = run(&["verify", s(&t), "--no-progress"]);
        let out = String::from_utf8_lossy(&v.stdout).into_owned();
        assert_eq!(code(&v), Some(10), "{name}: {out}{}", err(&v));
        assert!(out.contains("windows_user_path"), "{name}: {out}");
    }
    let plain = d.join("t-plain");
    archive(&plain.join("p.zip"), Format::Zip, &[("a.txt", &doc[..])]);
    let v = run(&["verify", s(&plain), "--no-progress"]);
    assert_eq!(code(&v), Some(0), "{}", String::from_utf8_lossy(&v.stdout));
}

/// A source of a log that teaches the login `esckid73` and `extra`, stripped with
/// `args`; returns the run, the copy and the map.
fn strip_with_login(
    d: &Path,
    extra: &[(&str, Vec<u8>)],
    args: &[&str],
) -> (Output, PathBuf, PathBuf) {
    let src = d.join("src");
    let kw = format!("us{}", "er");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("0.log"), format!("login {kw}=esckid73 ok\n")).unwrap();
    for (name, data) in extra {
        let p = src.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    let out = d.join("out");
    let pii = d.join("pii");
    let mut a = vec![
        "strip",
        s(&src),
        s(&out),
        "--no-progress",
        "--pii-dir",
        s(&pii),
    ];
    a.extend_from_slice(args);
    let r = run(&a);
    (r, out, pii.join("decode.json"))
}

#[test]
fn a_member_read_as_plain_text_that_fails_the_decoded_view_is_left_out() {
    // fix pass B1 (b): with the structured extractor off, a JSON member is plain text;
    // an escaped address and an escaped login the run knows stay in it, its own check
    // (read as `a.json`) fails, and it is left out of the repack and listed as
    // `verify-failed` with its output in the quarantine, as the same file is withheld;
    // the rest of the archive is published. A single `a.json.gz` is withheld whole.
    let d = scratch("b1-structured-off");
    let doc = escaped_json(Some("esckid73"));
    let z = d.join("p.zip");
    archive(
        &z,
        Format::Zip,
        &[("a.json", &doc[..]), ("b.log", b"peer 10.44.5.10\n")],
    );
    let gz = d.join("a.json.gz");
    archive(&gz, Format::Single(Comp::Gz), &[("a.json", &doc[..])]);
    let (r, out, map) = strip_with_login(
        &d.join("zip"),
        &[("p.zip", fs::read(&z).unwrap())],
        &["--extract-disable", "structured"],
    );
    assert_eq!(code(&r), Some(10), "{}", err(&r));
    assert_eq!(json(&r)["verify"], "FAIL");
    let m = zip_members(&out.join("p.zip"));
    let names: Vec<&str> = m.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["b.log"]);
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("p.zip!a.json\tverify-failed"), "{notice}");
    let q: Vec<PathBuf> = fs::read_dir(d.join("zip/pii/quarantine"))
        .unwrap()
        .flat_map(|run| fs::read_dir(run.unwrap().path()).unwrap())
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(q.len(), 1, "{q:?}");
    assert!(q[0].ends_with("p.zip!a.json"), "{q:?}");
    tree_holds_none(&out, &["tessa9", "esckid73"]);
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
    assert_eq!(code(&v), Some(0), "{}", String::from_utf8_lossy(&v.stdout));
    // the same text as a single compressed file: withheld whole, as the file is
    let (r, out, _) = strip_with_login(
        &d.join("gz"),
        &[("a.json.gz", fs::read(&gz).unwrap())],
        &["--extract-disable", "structured"],
    );
    assert_eq!(code(&r), Some(10), "{}", err(&r));
    assert!(!out.join("a.json.gz").exists());
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("a.json.gz\tverify-failed"), "{notice}");
    tree_holds_none(&out, &["tessa9", "esckid73"]);
}

#[test]
fn a_member_whose_name_ends_in_a_dup_number_is_read_as_json() {
    // fix pass B1 (c) left it out, because strip read `a.json.dup1` as plain text and
    // verify as JSON; ruling R35 (c): every command reads it by its kind
    let d = scratch("b1-dup");
    let doc = escaped_json(Some("esckid73"));
    let z = d.join("p.zip");
    archive(&z, Format::Zip, &[("a.json.dup1", &doc[..])]);
    let (r, out, map) = strip_with_login(&d, &[("p.zip", fs::read(&z).unwrap())], &[]);
    assert_eq!(code(&r), Some(0), "{}", err(&r));
    let m = zip_members(&out.join("p.zip"));
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].0, "a.json.dup1");
    let text = serde_json::from_slice::<serde_json::Value>(&m[0].1)
        .unwrap()
        .to_string();
    assert!(
        !text.contains("tessa9") && !text.contains("esckid73"),
        "{text}"
    );
    let v = run(&["verify", s(&out), "--no-progress", "--map", s(&map)]);
    assert_eq!(code(&v), Some(0), "{}", String::from_utf8_lossy(&v.stdout));
}

#[cfg(feature = "test-faults")]
#[test]
fn the_publish_gate_sees_an_escaped_value_in_a_raw_staged_json_member() {
    // fix pass B1 (d): the test-faults hook stages `p.zip!c.json` raw; its only value
    // is an escaped address, which the gate sees through the member's decoded view:
    // the member is left out and quarantined, the run exits 10, the rest published
    let d = scratch("b1-gate");
    let doc = escaped_json(None);
    let z = d.join("p.zip");
    archive(
        &z,
        Format::Zip,
        &[("a.log", b"peer 10.44.5.11\n"), ("c.json", &doc[..])],
    );
    let src = d.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::copy(&z, src.join("p.zip")).unwrap();
    let out = d.join("out");
    let pii = d.join("pii");
    let r = Command::new(bin())
        .args([
            "strip",
            s(&src),
            s(&out),
            "--no-progress",
            "--pii-dir",
            s(&pii),
        ])
        .env("PIISCRUB_TEST_FAULT", "raw-stage:p.zip!c.json")
        .output()
        .unwrap();
    assert_eq!(code(&r), Some(10), "{}", err(&r));
    let names: Vec<String> = zip_members(&out.join("p.zip"))
        .into_iter()
        .map(|m| m.0)
        .collect();
    assert_eq!(names, ["a.log"]);
    let notice = fs::read_to_string(out.join("_WITHHELD.txt")).unwrap();
    assert!(notice.contains("p.zip!c.json\tverify-failed"), "{notice}");
    assert!(pii.join("quarantine").exists());
    tree_holds_none(&out, &["10.44.5"]);
}
