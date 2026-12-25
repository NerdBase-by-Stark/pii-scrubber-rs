//! Every byte of a tar or zip reaches the visitor (spec 7.4 item 6): the cases of
//! audit C4-1 (B1, B2), each hiding one address where a reader that follows only file
//! members would not look, and clean archives from which nothing extra is handed over.

use std::io::{Read, Write};

use super::read::{Budget, Member, Res, Src, Visitor, stop_of, visit};
use super::{Comp, Format};
use crate::config::ExtractLimits;

/// What a visitor gets: member content, and everything verify searches besides it
/// (bytes outside members, member metadata, stray metadata).
#[derive(Default)]
struct All {
    content: Vec<u8>,
    searched: Vec<u8>,
    /// The bytes handed over as belonging to no member.
    outside: Vec<u8>,
}

impl Visitor for All {
    fn member(&mut self, m: &Member, data: &mut dyn Read) -> Res<()> {
        data.read_to_end(&mut self.content).map_err(stop_of)?;
        for t in &m.meta {
            self.searched.extend_from_slice(t);
            self.searched.push(b'\n');
        }
        Ok(())
    }
    fn outside(&mut self, data: &mut dyn Read) -> Res<()> {
        let mut b = Vec::new();
        data.read_to_end(&mut b).map_err(stop_of)?;
        if b.iter().any(|&c| c != 0) {
            self.searched.extend_from_slice(&b);
            self.searched.push(b'\n');
            self.outside.extend_from_slice(&b);
        }
        Ok(())
    }
    fn stray_meta(&mut self, text: &[u8]) -> Res<()> {
        self.searched.extend_from_slice(text);
        self.searched.push(b'\n');
        Ok(())
    }
    fn fields(&mut self, b: &[u8]) -> Res<()> {
        self.stray_meta(b)
    }
}

fn read(bytes: &[u8], fmt: Format) -> All {
    let mut got = All::default();
    let limits = ExtractLimits {
        max_out_bytes: 1 << 30,
        max_depth: 3,
        max_members: 100,
    };
    visit(Src::Mem(bytes), fmt, b"x", &Budget::new(limits), &mut got)
        .unwrap_or_else(|e| panic!("{e:?}"));
    got
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The address hidden in case `k`.
fn ip(k: u32) -> Vec<u8> {
    format!("10.{}.{}.{}", 200 + k % 50, 17 + k, 44 + k).into_bytes()
}

const CLEAN: &[u8] = b"all quiet on line one\nnothing here either\n";
const USTAR: &[u8] = b"ustar\x0000";
const GNU: &[u8] = b"ustar  \x00";
const TAR: Format = Format::Tar(Comp::None);

/// A tar header block, built by hand so any field can hold anything.
#[derive(Clone, Copy)]
struct H<'a> {
    name: &'a [u8],
    size: usize,
    ty: u8,
    link: &'a [u8],
    prefix: &'a [u8],
    magic: &'a [u8],
    tail: &'a [u8],
}

impl Default for H<'_> {
    fn default() -> Self {
        H {
            name: b"a.log",
            size: CLEAN.len(),
            ty: b'0',
            link: b"",
            prefix: b"",
            magic: USTAR,
            tail: b"",
        }
    }
}

impl H<'_> {
    fn block(&self) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..self.name.len()].copy_from_slice(self.name);
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", self.size).as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = self.ty;
        h[157..157 + self.link.len()].copy_from_slice(self.link);
        h[257..265].copy_from_slice(self.magic);
        h[345..345 + self.prefix.len()].copy_from_slice(self.prefix);
        h[500..500 + self.tail.len()].copy_from_slice(self.tail);
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }
}

/// `data` padded to a whole block with `fill`.
fn pad(data: &[u8], fill: u8) -> Vec<u8> {
    let mut v = data.to_vec();
    v.resize(data.len().div_ceil(512) * 512, fill);
    v
}

/// `data` padded to a whole block, the padding starting with `text`.
fn pad_with(data: &[u8], text: &[u8]) -> Vec<u8> {
    let mut v = data.to_vec();
    v.extend_from_slice(text);
    let mut v = pad(&v, b' ');
    v.truncate(data.len().div_ceil(512) * 512);
    v
}

fn tar(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut t = parts.concat();
    t.extend_from_slice(&[0u8; 1024]);
    t
}

/// One pax record, its length counted as the format asks.
fn pax(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut n = body.len() + 1;
    while format!("{n}{body}").len() != n {
        n = format!("{n}{body}").len();
    }
    format!("{n}{body}").into_bytes()
}

/// The tar cases of audit C4-1 (B1): name, archive bytes, address.
fn tar_cases() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    let line = |k| [b"line ".to_vec(), ip(k), b"\n".to_vec()].concat();
    let gap = |k| [b" src ".to_vec(), ip(k), b" ".to_vec()].concat();
    let long = b"clean-long.log\0";
    let mut v = vec![
        (
            "v01 padding",
            tar(&[H::default().block(), pad_with(CLEAN, &gap(1))]),
            ip(1),
        ),
        (
            "v02 link name of a file",
            tar(&[
                H {
                    link: &ip(2),
                    ..H::default()
                }
                .block(),
                pad(CLEAN, 0),
            ]),
            ip(2),
        ),
        (
            "v03 header tail",
            tar(&[
                H {
                    tail: &ip(3)[..10],
                    ..H::default()
                }
                .block(),
                pad(CLEAN, 0),
            ]),
            ip(3)[..10].to_vec(),
        ),
        (
            "v04 GNU prefix area",
            tar(&[
                H {
                    prefix: &ip(4),
                    magic: GNU,
                    ..H::default()
                }
                .block(),
                pad(CLEAN, 0),
            ]),
            ip(4),
        ),
    ];
    for (case, k, ty, name, magic) in [
        ("v05 sparse member data", 5, b'S', &b"a.log"[..], GNU),
        ("v06 folder member data", 6, b'5', b"sub/", USTAR),
        ("v08 unknown member type data", 8, b'V', b"vol", USTAR),
        ("v10 pipe member data", 10, b'6', b"pipe", USTAR),
    ] {
        let body = line(k);
        v.push((
            case,
            tar(&[
                H {
                    name,
                    size: body.len(),
                    ty,
                    magic,
                    ..H::default()
                }
                .block(),
                pad(&body, 0),
            ]),
            ip(k),
        ));
    }
    let body = line(7);
    v.push((
        "v07 link member data",
        tar(&[
            H {
                name: b"lnk",
                size: body.len(),
                ty: b'2',
                link: b"a.log",
                ..H::default()
            }
            .block(),
            pad(&body, 0),
            H::default().block(),
            pad(CLEAN, 0),
        ]),
        ip(7),
    ));
    let px = pax("path", "clean.log");
    let hidden = [ip(11), b".log".to_vec()].concat();
    v.push((
        "v11 header name behind a pax path",
        tar(&[
            H {
                name: b"PaxHeader/x",
                size: px.len(),
                ty: b'x',
                ..H::default()
            }
            .block(),
            pad(&px, 0),
            H {
                name: &hidden,
                ..H::default()
            }
            .block(),
            pad(CLEAN, 0),
        ]),
        ip(11),
    ));
    let hidden = [ip(12), b".log".to_vec()].concat();
    let long_head = H {
        name: b"././@LongLink",
        size: long.len(),
        ty: b'L',
        magic: GNU,
        ..H::default()
    };
    v.push((
        "v12 header name behind a GNU long name",
        tar(&[
            long_head.block(),
            pad(long, 0),
            H {
                name: &hidden,
                magic: GNU,
                ..H::default()
            }
            .block(),
            pad(CLEAN, 0),
        ]),
        ip(12),
    ));
    let gnu_file = H {
        magic: GNU,
        ..H::default()
    };
    v.push((
        "v13 name of a GNU long-name entry",
        tar(&[
            H {
                name: &ip(13),
                ..long_head
            }
            .block(),
            pad(long, 0),
            gnu_file.block(),
            pad(CLEAN, 0),
        ]),
        ip(13),
    ));
    let mut long_padded = pad_with(long, &[b" ".to_vec(), ip(14), b" ".to_vec()].concat());
    // NULs after the text, as the audit's case has them
    for b in long_padded.iter_mut().skip(long.len() + 2 + ip(14).len()) {
        *b = 0;
    }
    v.push((
        "v14 padding of a GNU long-name entry",
        tar(&[
            long_head.block(),
            long_padded,
            gnu_file.block(),
            pad(CLEAN, 0),
        ]),
        ip(14),
    ));
    v
}

#[test]
fn every_tar_byte_is_handed_over() {
    for (case, bytes, value) in tar_cases() {
        let got = read(&bytes, TAR);
        assert!(
            has(&got.searched, &value),
            "{case}: {:?}",
            String::from_utf8_lossy(&got.searched)
        );
        assert!(!has(&got.content, &value), "{case}");
    }
    // v09: the padding case inside gzip
    let raw = tar(&[H::default().block(), pad_with(CLEAN, &ip(9))]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&raw).unwrap();
    let got = read(&gz.finish().unwrap(), Format::Tar(Comp::Gz));
    assert!(has(&got.searched, &ip(9)));
}

#[test]
fn a_clean_tar_hands_over_nothing_extra() {
    // hand-built, ustar and GNU
    for magic in [USTAR, GNU] {
        let h = H {
            magic,
            ..H::default()
        };
        let got = read(&tar(&[h.block(), pad(CLEAN, 0)]), TAR);
        assert!(got.searched.is_empty(), "{:?}", got.searched);
        assert_eq!(got.content, CLEAN);
    }
    // the tar crate's writer, with a folder, a link and a GNU long name
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(CLEAN.len() as u64);
    h.set_mode(0o644);
    let long = format!("{}/f.log", "d".repeat(150));
    b.append_data(&mut h, &long, CLEAN).unwrap();
    let mut d = tar::Header::new_gnu();
    d.set_entry_type(tar::EntryType::Directory);
    d.set_size(0);
    d.set_mode(0o755);
    b.append_data(&mut d, "sub/", &[][..]).unwrap();
    let mut l = tar::Header::new_gnu();
    l.set_entry_type(tar::EntryType::Symlink);
    l.set_size(0);
    l.set_mode(0o777);
    b.append_link(&mut l, "lnk", "sub").unwrap();
    let got = read(&b.into_inner().unwrap(), TAR);
    // searched besides the content: the long-name entry's own header name, and the
    // first 100 bytes of the long name the writer also put in the member's header
    assert_eq!(
        String::from_utf8_lossy(&got.searched),
        format!("././@LongLink\n{}\n", &long[..100])
    );
}

/// A zip member: name, method, bytes as stored, CRC-32 and size of the content.
type ZipMember<'a> = (&'a [u8], u16, Vec<u8>, u32, usize);

/// A zip of `members` (name, method, bytes as stored, CRC-32 and size of the content),
/// built by hand so a member can carry anything.
fn zip_of(members: &[ZipMember]) -> Vec<u8> {
    fn n16(v: &mut Vec<u8>, x: usize) {
        v.extend_from_slice(&u16::try_from(x).unwrap().to_le_bytes());
    }
    fn n32(v: &mut Vec<u8>, x: u64) {
        v.extend_from_slice(&u32::try_from(x).unwrap().to_le_bytes());
    }
    let mut z = Vec::new();
    let mut cen = Vec::new();
    for (name, method, data, crc, size) in members {
        let off = z.len() as u64;
        z.extend_from_slice(b"PK\x03\x04");
        n16(&mut z, 20);
        n16(&mut z, 0);
        n16(&mut z, usize::from(*method));
        n16(&mut z, 0);
        n16(&mut z, 0x21);
        n32(&mut z, u64::from(*crc));
        n32(&mut z, data.len() as u64);
        n32(&mut z, *size as u64);
        n16(&mut z, name.len());
        n16(&mut z, 0);
        z.extend_from_slice(name);
        z.extend_from_slice(data);
        cen.extend_from_slice(b"PK\x01\x02");
        n16(&mut cen, 20);
        n16(&mut cen, 20);
        n16(&mut cen, 0);
        n16(&mut cen, usize::from(*method));
        n16(&mut cen, 0);
        n16(&mut cen, 0x21);
        n32(&mut cen, u64::from(*crc));
        n32(&mut cen, data.len() as u64);
        n32(&mut cen, *size as u64);
        n16(&mut cen, name.len());
        for _ in 0..4 {
            n16(&mut cen, 0);
        }
        n32(&mut cen, 0);
        n32(&mut cen, off);
        cen.extend_from_slice(name);
    }
    let cd = z.len() as u64;
    z.extend_from_slice(&cen);
    z.extend_from_slice(b"PK\x05\x06");
    n16(&mut z, 0);
    n16(&mut z, 0);
    n16(&mut z, members.len());
    n16(&mut z, members.len());
    n32(&mut z, cen.len() as u64);
    n32(&mut z, cd);
    n16(&mut z, 0);
    z
}

fn crc(b: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(b);
    c.sum()
}

fn deflated(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn bzipped(b: &[u8]) -> Vec<u8> {
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

/// A zip LZMA member: version, properties, then the raw stream, with or without an
/// end marker.
fn lzma(b: &[u8], end_marker: bool) -> Vec<u8> {
    let opts = lzma_rust2::LzmaOptions::with_preset(6);
    let mut w = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &opts, end_marker).unwrap();
    w.write_all(b).unwrap();
    let props = w.props();
    let raw = w.finish().unwrap();
    let mut data = vec![9, 20, 5, 0, props];
    data.extend_from_slice(&opts.dict_size.to_le_bytes());
    data.extend_from_slice(&raw);
    data
}

#[test]
fn every_zip_byte_is_handed_over() {
    let slack = |k| [b" tail ".to_vec(), ip(k), b" ".to_vec()].concat();
    let line = [b"line ".to_vec(), ip(21), b"\n".to_vec()].concat();
    let cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        (
            "v20 deflate slack",
            zip_of(&[(
                b"a.log",
                8,
                [deflated(CLEAN), slack(20)].concat(),
                crc(CLEAN),
                CLEAN.len(),
            )]),
            ip(20),
        ),
        (
            "v21 folder entry data",
            zip_of(&[
                (b"sub/", 0, line.clone(), crc(&line), line.len()),
                (b"a.log", 0, CLEAN.to_vec(), crc(CLEAN), CLEAN.len()),
            ]),
            ip(21),
        ),
        (
            "v42 bzip2 slack",
            zip_of(&[(
                b"a.log",
                12,
                [bzipped(CLEAN), slack(42)].concat(),
                crc(CLEAN),
                CLEAN.len(),
            )]),
            ip(42),
        ),
        (
            "LZMA slack",
            zip_of(&[(
                b"a.log",
                14,
                [lzma(CLEAN, true), slack(43)].concat(),
                crc(CLEAN),
                CLEAN.len(),
            )]),
            ip(43),
        ),
    ];
    for (case, bytes, value) in cases {
        let got = read(&bytes, Format::Zip);
        assert!(
            has(&got.searched, &value),
            "{case}: {:?}",
            String::from_utf8_lossy(&got.searched)
        );
        assert!(!has(&got.content, &value), "{case}");
    }
}

#[test]
fn a_clean_zip_hands_over_nothing_extra() {
    for (method, data) in [
        (0, CLEAN.to_vec()),
        (8, deflated(CLEAN)),
        (12, bzipped(CLEAN)),
        (14, lzma(CLEAN, true)),
        (14, lzma(CLEAN, false)),
    ] {
        let z = zip_of(&[
            (b"sub/", 0, Vec::new(), 0, 0),
            (b"a.log", method, data, crc(CLEAN), CLEAN.len()),
        ]);
        let got = read(&z, Format::Zip);
        assert!(got.outside.is_empty(), "method {method}: {:?}", got.outside);
        // the records' fixed fields are searched too, and nothing else
        assert!(!has(&got.searched, b"quiet"), "method {method}");
        assert_eq!(got.content, CLEAN, "method {method}");
    }
}

#[test]
fn a_compressed_member_that_stops_short_is_corrupt() {
    // the stream ends early, so the content is shorter than the stated size
    let short = &CLEAN[..10];
    for (method, data) in [(8, deflated(short)), (12, bzipped(short))] {
        let z = zip_of(&[(b"a.log", method, data, crc(short), CLEAN.len())]);
        let limits = ExtractLimits {
            max_out_bytes: 1 << 30,
            max_depth: 3,
            max_members: 100,
        };
        let r = visit(
            Src::Mem(&z),
            Format::Zip,
            b"x",
            &Budget::new(limits),
            &mut All::default(),
        );
        assert!(
            matches!(r, Err(super::read::Stop::Corrupt(_))),
            "method {method}: {r:?}"
        );
    }
}
