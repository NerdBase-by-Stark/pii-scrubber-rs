//! Writing a repack (spec 9.5): the same format, members in the order given. Zip keeps
//! member times and carries no comment or extra field; tar keeps mode and modification
//! time, with empty owner names, ids 0 and no extended headers (long names use GNU
//! long-name entries); a single compressed file holds one stream with no embedded file
//! name or time.

use std::io::{self, Read, Write};
use std::path::Path;

use super::Format;
use super::codec::Encoder;
use super::read::Times;
use crate::fsutil::{self, Guarded};

/// The latest modification time a tar header holds in octal (the year 2242).
const MTIME_MAX: u64 = 0o77_777_777_777;

/// The longest member name a tar repack writes.
pub const NAME_MAX: usize = 65_535;

/// The longest name a zip member gets, measured as written (`zip_name_len`). Derived
/// from the record sizes: a central directory record has 46 bytes before the name and
/// must fit, with its name and extra field, in 65,535 bytes (the local record has 30
/// bytes before the name and an extra field no larger, so it fits whenever the central
/// one does). This writer emits no extra field but the ZIP64 one, which a record
/// carries when the member's sizes may reach 4 GiB or it starts 4 GiB or more into the
/// archive; that field is at most 28 bytes (a 4-byte header, 16 for the two sizes and
/// 8 for the offset), so a record that may carry it leaves 28 bytes less for the name.
pub const ZIP_NAME_MAX: usize = 65_535 - 46;
pub const ZIP64_NAME_MAX: usize = ZIP_NAME_MAX - 28;

/// Where the zip writer starts using ZIP64 fields for sizes and offsets.
const ZIP64_AT: u64 = u32::MAX as u64;

pub enum Writer {
    /// The writer and an upper bound on the bytes written so far, which is where the
    /// next member's record starts at most.
    Zip(Box<zip::ZipWriter<Guarded>>, u64),
    Tar(tar::Builder<Encoder<Guarded>>),
    Single(Encoder<Guarded>),
}

fn zip_io(e: zip::result::ZipError) -> io::Error {
    match e {
        zip::result::ZipError::Io(e) => e,
        e => io::Error::other(e.to_string()),
    }
}

fn zip_name(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// The bytes a zip member's name takes in its records: the name after `zip_name`'s
/// conversion (which writes each invalid UTF-8 sequence as three bytes), with the `/`
/// the zip writer adds to a folder's name that does not end in `/` or `\`.
pub fn zip_name_len(name: &[u8], dir: bool) -> usize {
    let n = zip_name(name);
    let slash = dir && !matches!(n.chars().last(), Some('/' | '\\'));
    n.len() + usize::from(slash)
}

/// An upper bound on the bytes a member of `size` bytes takes once deflated: deflate
/// adds 5 bytes per stored block of up to 65,535 bytes; this allows far more.
fn deflated_max(size: u64) -> u64 {
    size.saturating_add(size / 1024).saturating_add(1024)
}

/// May the zip record of a member of `size` bytes carry its sizes in a ZIP64 field?
pub fn zip64_sizes(size: u64) -> bool {
    deflated_max(size) >= ZIP64_AT
}

/// Does a zip member name fit its records? `zip64` says whether the record may carry
/// the ZIP64 field.
pub fn zip_name_fits(name: &[u8], dir: bool, zip64: bool) -> bool {
    let max = if zip64 { ZIP64_NAME_MAX } else { ZIP_NAME_MAX };
    zip_name_len(name, dir) <= max
}

/// The writer refuses a name that does not fit rather than hand it to the zip library,
/// whose error would leave its own message on stderr. Names are checked when they are
/// chosen; this is reached only for a member that starts 4 GiB or more into the
/// archive, which cannot be known then.
fn zip_name_check(name: &[u8], dir: bool, zip64: bool) -> io::Result<usize> {
    if !zip_name_fits(name, dir, zip64) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a member name is too long for its zip record",
        ));
    }
    Ok(zip_name_len(name, dir))
}

fn zip_options(t: &Times, size: u64) -> zip::write::SimpleFileOptions {
    zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(t.zip.unwrap_or_default())
        .large_file(size >= u64::from(u32::MAX))
}

impl Writer {
    /// A new repack at `path` (created, not private: it goes to the target).
    pub fn create(path: &Path, fmt: Format) -> io::Result<Writer> {
        let f = fsutil::create(path, false)?;
        Ok(match fmt {
            Format::Zip => Writer::Zip(Box::new(zip::ZipWriter::new(f)), 0),
            Format::Tar(c) => Writer::Tar(tar::Builder::new(Encoder::new(c, f)?)),
            Format::Single(c) => Writer::Single(Encoder::new(c, f)?),
        })
    }

    pub fn dir(&mut self, name: &[u8], t: &Times) -> io::Result<()> {
        match self {
            Writer::Zip(z, at) => {
                let len = zip_name_check(name, true, *at >= ZIP64_AT)?;
                z.add_directory(zip_name(name), zip_options(t, 0))
                    .map_err(zip_io)?;
                *at += 30 + len as u64;
                Ok(())
            }
            Writer::Tar(b) => {
                let mut n = name.to_vec();
                if !n.ends_with(b"/") {
                    n.push(b'/');
                }
                let h = header(tar::EntryType::Directory, 0, t);
                append(b, h, &n, None, &mut io::empty())
            }
            Writer::Single(_) => Ok(()),
        }
    }

    /// A member with the `size` bytes of `data`.
    pub fn file(
        &mut self,
        name: &[u8],
        t: &Times,
        size: u64,
        data: &mut dyn Read,
    ) -> io::Result<()> {
        let mut data = data.take(size);
        let copied = match self {
            Writer::Zip(z, at) => {
                let len = zip_name_check(name, false, zip64_sizes(size) || *at >= ZIP64_AT)?;
                z.start_file(zip_name(name), zip_options(t, size))
                    .map_err(zip_io)?;
                // the local record, its ZIP64 field (20 bytes) and the name, then the data
                *at = at.saturating_add(50 + len as u64 + deflated_max(size));
                io::copy(&mut data, z.as_mut())?
            }
            Writer::Tar(b) => {
                let h = header(tar::EntryType::Regular, size, t);
                let mut counted = CountRead { inner: data, n: 0 };
                append(b, h, name, None, &mut counted)?;
                counted.n
            }
            Writer::Single(e) => io::copy(&mut data, e)?,
        };
        if copied != size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "a staged member was shorter than expected",
            ));
        }
        Ok(())
    }

    /// A tar link member (a zip has none: its links are read as files).
    pub fn link(&mut self, name: &[u8], target: &[u8], hard: bool, t: &Times) -> io::Result<()> {
        if let Writer::Tar(b) = self {
            let ty = if hard {
                tar::EntryType::Link
            } else {
                tar::EntryType::Symlink
            };
            append(b, header(ty, 0, t), name, Some(target), &mut io::empty())?;
        }
        Ok(())
    }

    /// End the archive and the compressed stream.
    pub fn finish(self) -> io::Result<()> {
        let mut f = match self {
            Writer::Zip(z, _) => z.finish().map_err(zip_io)?,
            Writer::Tar(b) => b.into_inner()?.finish()?,
            Writer::Single(e) => e.finish()?,
        };
        f.flush()
    }
}

struct CountRead<R> {
    inner: R,
    n: u64,
}

impl<R: Read> Read for CountRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.n += n as u64;
        Ok(n)
    }
}

fn header(ty: tar::EntryType, size: u64, t: &Times) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(ty);
    h.set_size(size);
    h.set_mode(t.mode & 0o7777);
    // kept when it fits the 11 octal digits of the field; a later time would be written
    // as base-256 bytes, which can be any bytes, so it is written as 0 (ruling B)
    h.set_mtime(if t.mtime <= MTIME_MAX { t.mtime } else { 0 });
    h.set_uid(0);
    h.set_gid(0);
    h
}

/// Put `value` in a 100-byte header field, or, when longer, emit a GNU long-name (or
/// long-link) entry before the member and put the first 100 bytes in the field.
fn long_field<W: Write>(
    b: &mut tar::Builder<W>,
    field: &mut [u8; 100],
    value: &[u8],
    ty: tar::EntryType,
) -> io::Result<()> {
    if value.len() > field.len() {
        let mut data = value.to_vec();
        data.push(0);
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(ty);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        let name = b"././@LongLink";
        h.as_old_mut().name[..name.len()].copy_from_slice(name);
        h.set_cksum();
        b.append(&h, &data[..])?;
    }
    let n = value.len().min(field.len());
    field.fill(0);
    field[..n].copy_from_slice(&value[..n]);
    Ok(())
}

fn append<W: Write>(
    b: &mut tar::Builder<W>,
    mut h: tar::Header,
    name: &[u8],
    link: Option<&[u8]>,
    data: &mut dyn Read,
) -> io::Result<()> {
    let mut field = [0u8; 100];
    long_field(b, &mut field, name, tar::EntryType::GNULongName)?;
    h.as_old_mut().name = field;
    if let Some(l) = link {
        let mut lf = [0u8; 100];
        long_field(b, &mut lf, l, tar::EntryType::GNULongLink)?;
        h.as_old_mut().linkname = lf;
    }
    h.set_cksum();
    b.append(&h, data)
}

#[cfg(test)]
mod tests {
    use super::super::Comp;
    use super::super::read::{Budget, Kind, Member, Res, Src, Visitor, visit};
    use super::*;

    #[derive(Default)]
    struct Collect {
        got: Vec<(Vec<u8>, Kind, Vec<u8>, u64)>,
        outside: Vec<u8>,
    }

    impl Visitor for Collect {
        fn member(&mut self, m: &Member, data: &mut dyn Read) -> Res<()> {
            let mut v = Vec::new();
            data.read_to_end(&mut v).unwrap();
            self.got
                .push((m.name.clone(), m.kind.clone(), v, m.times.mtime));
            Ok(())
        }
        fn outside(&mut self, data: &mut dyn Read) -> Res<()> {
            data.read_to_end(&mut self.outside).unwrap();
            Ok(())
        }
    }

    fn limits() -> super::super::Limits {
        super::super::Limits {
            max_out_bytes: 1 << 30,
            max_depth: 3,
            max_members: 1000,
        }
    }

    #[test]
    fn each_format_writes_what_it_reads() {
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/unit-tmp/archive_write");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let long = format!("{}/x.log", "d".repeat(150));
        let t = Times {
            mtime: 1_767_225_600,
            mode: 0o640,
            zip: zip::DateTime::from_date_and_time(2026, 1, 1, 0, 0, 0).ok(),
        };
        for (name, fmt) in [
            ("a.zip", Format::Zip),
            ("a.tar", Format::Tar(Comp::None)),
            ("a.tar.gz", Format::Tar(Comp::Gz)),
            ("a.tar.bz2", Format::Tar(Comp::Bz2)),
            ("a.tar.xz", Format::Tar(Comp::Xz)),
        ] {
            let p = d.join(name);
            let mut w = Writer::create(&p, fmt).unwrap();
            w.dir(b"d", &t).unwrap();
            w.file(b"d/a.log", &t, 6, &mut &b"hello\n"[..]).unwrap();
            w.file(long.as_bytes(), &t, 3, &mut &b"abc"[..]).unwrap();
            w.link(b"d/l", b"a.log", false, &t).unwrap();
            w.finish().unwrap();
            let mut c = Collect::default();
            visit(
                Src::File(&p),
                fmt,
                name.as_bytes(),
                &Budget::new(limits()),
                &mut c,
            )
            .unwrap();
            let names: Vec<String> = c
                .got
                .iter()
                .map(|g| String::from_utf8_lossy(&g.0).into_owned())
                .collect();
            let tarred = !matches!(fmt, Format::Zip);
            let mut want = vec!["d/".to_string(), "d/a.log".into(), long.clone()];
            if tarred {
                want.push("d/l".into());
            }
            assert_eq!(names, want, "{name}");
            assert_eq!(c.got[1].2, b"hello\n");
            assert!(
                c.outside.iter().all(|&b| b == 0),
                "{name}: bytes outside members"
            );
            if tarred {
                assert_eq!(c.got[1].3, t.mtime);
                assert_eq!(c.got[3].1, Kind::Symlink(b"a.log".to_vec()));
            }
        }
        let p = d.join("s.log.gz");
        let mut w = Writer::create(&p, Format::Single(Comp::Gz)).unwrap();
        w.file(b"", &t, 4, &mut &b"text"[..]).unwrap();
        w.finish().unwrap();
        let mut c = Collect::default();
        visit(
            Src::File(&p),
            Format::Single(Comp::Gz),
            b"s.log.gz",
            &Budget::new(limits()),
            &mut c,
        )
        .unwrap();
        assert_eq!(c.got[0].0, b"s.log");
        assert_eq!(c.got[0].2, b"text");
        let raw = std::fs::read(&p).unwrap();
        assert_eq!(raw[3] & 0x08, 0, "a gzip file name was written");
    }

    #[test]
    fn a_zip_name_is_measured_as_written_and_refused_before_the_zip_library() {
        // Sol C4 finding 3: the zip writer stores 65,489 name bytes at most in a record
        // with no extra field (46 + 65,489 = 65,535); a folder gets a `/`; an invalid
        // UTF-8 byte is written as the three bytes of U+FFFD
        assert_eq!(zip_name_len(b"a\xffb", false), 5);
        assert_eq!(zip_name_len(b"d", true), 2);
        assert_eq!(zip_name_len(b"d/", true), 2);
        assert_eq!(zip_name_len(b"d\\", true), 2);
        assert!(zip64_sizes(u64::from(u32::MAX)));
        assert!(!zip64_sizes(1 << 20));
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/unit-tmp/archive_zip_names");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let t = Times::default();
        let p = d.join("a.zip");
        let mut w = Writer::create(&p, Format::Zip).unwrap();
        let file = vec![b'f'; ZIP_NAME_MAX];
        w.file(&file, &t, 4, &mut &b"text"[..]).unwrap();
        let dir = vec![b'd'; ZIP_NAME_MAX - 1];
        w.dir(&dir, &t).unwrap();
        // one byte too many, or few enough bytes that become too many once converted
        let over = vec![b'g'; ZIP_NAME_MAX + 1];
        let mut odd = vec![b'h'; ZIP_NAME_MAX - 10];
        odd.extend_from_slice(&[0xff; 6]);
        for (name, dir) in [(&over, false), (&dir, true), (&odd, false)] {
            let mut name = name.clone();
            if dir {
                name[0] = b'e';
                name.push(b'e');
            }
            let e = if dir {
                w.dir(&name, &t)
            } else {
                w.file(&name, &t, 4, &mut &b"text"[..])
            }
            .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        }
        w.finish().unwrap();
        let mut c = Collect::default();
        visit(
            Src::File(&p),
            Format::Zip,
            b"a.zip",
            &Budget::new(limits()),
            &mut c,
        )
        .unwrap();
        let names: Vec<usize> = c.got.iter().map(|g| g.0.len()).collect();
        assert_eq!(names, [ZIP_NAME_MAX, ZIP_NAME_MAX]);
    }

    #[test]
    fn a_tar_header_holds_only_octal_numbers() {
        // ruling B: a time past the octal field would be written as base-256 bytes,
        // which can be any bytes; it is written as 0
        let huge = u64::from_be_bytes(*b"\x001.2.3.4");
        for (mtime, want) in [
            (1_767_225_600, 1_767_225_600),
            (MTIME_MAX, MTIME_MAX),
            (huge, 0),
        ] {
            let t = Times {
                mtime,
                mode: 0o4755,
                zip: None,
            };
            let h = header(tar::EntryType::Regular, 0, &t);
            assert_eq!(h.mtime().unwrap(), want);
            assert!(
                h.as_bytes()[136..148]
                    .iter()
                    .all(|&b| b == 0 || (b'0'..=b'7').contains(&b))
            );
        }
    }
}
