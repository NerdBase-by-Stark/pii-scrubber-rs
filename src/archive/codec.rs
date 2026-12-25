//! The three compressed forms (spec 9.5): gzip, bzip2 and xz, read with every variant
//! the Python standard library writes (several members or streams, a stored file name,
//! each xz check type, the legacy `.lzma` form that Python's reader also accepts) and
//! written with no embedded file name or time.

use std::io::{self, BufRead, BufReader, Read, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Comp {
    None,
    Gz,
    Bz2,
    Xz,
}

const XZ_MAGIC: &[u8] = &[0xFD, b'7', b'z', b'X', b'Z', 0];

/// The most memory an xz or lzma decoder may take, in KiB. The largest preset
/// (`-9e`) needs a 64 MiB dictionary; a stream that asks for more than this is refused
/// rather than allowed to allocate whatever its header claims.
pub const LZMA_MEM_KB: u32 = 256 * 1024;

/// A reader of the decompressed stream.
pub struct Decoder<'a> {
    inner: Inner<'a>,
}

enum Inner<'a> {
    Gz(Box<MultiGz<BufReader<Box<dyn Read + 'a>>>>),
    Other(Box<dyn Read + 'a>),
}

impl Decoder<'_> {
    /// Text the gzip headers carried (file names, comments, extra fields): a repack
    /// drops it, verify searches it.
    pub fn header_text(&mut self) -> Vec<Vec<u8>> {
        match &mut self.inner {
            Inner::Gz(g) => std::mem::take(&mut g.meta),
            Inner::Other(_) => Vec::new(),
        }
    }
}

impl Read for Decoder<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.inner {
            Inner::Gz(g) => g.read(buf),
            Inner::Other(r) => r.read(buf),
        }
    }
}

pub fn decoder<'a>(c: Comp, r: impl Read + 'a) -> io::Result<Decoder<'a>> {
    let mut r: Box<dyn Read + 'a> = Box::new(r);
    let inner = match c {
        Comp::None => Inner::Other(r),
        Comp::Gz => Inner::Gz(Box::new(MultiGz {
            cur: Some(flate2::bufread::GzDecoder::new(BufReader::new(r))),
            meta: Vec::new(),
            meta_len: 0,
        })),
        Comp::Bz2 => Inner::Other(Box::new(bzip2::read::MultiBzDecoder::new(r))),
        Comp::Xz => {
            let mut head = [0u8; 6];
            let mut n = 0;
            while n < head.len() {
                match r.read(&mut head[n..]) {
                    Ok(0) => break,
                    Ok(k) => n += k,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            let whole = io::Cursor::new(head[..n].to_vec()).chain(r);
            Inner::Other(if head[..n] == *XZ_MAGIC {
                Box::new(lzma_rust2::XzReader::new_mem_limit(
                    whole,
                    true,
                    LZMA_MEM_KB,
                ))
            } else {
                Box::new(lzma_rust2::LzmaReader::new_mem_limit(
                    whole,
                    LZMA_MEM_KB,
                    None,
                )?)
            })
        }
    };
    Ok(Decoder { inner })
}

/// gzip members one after another, as Python's reader takes them: zero bytes after a
/// member are skipped, anything else must be another member.
struct MultiGz<R: BufRead> {
    cur: Option<flate2::bufread::GzDecoder<R>>,
    meta: Vec<Vec<u8>>,
    /// Bytes of header text kept so far.
    meta_len: usize,
}

/// The most gzip header text kept for verify; a stream that carries more is refused
/// as corrupt rather than held in memory without bound.
const GZ_META_MAX: usize = 1 << 20;

impl<R: BufRead> Read for MultiGz<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let Some(d) = &mut self.cur else {
                return Ok(0);
            };
            let n = d.read(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            let d = self.cur.take().expect("a member");
            if let Some(h) = d.header() {
                for t in [h.filename(), h.comment(), h.extra()].into_iter().flatten() {
                    if !t.is_empty() {
                        self.meta_len += t.len();
                        if self.meta_len > GZ_META_MAX {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "too much gzip header text",
                            ));
                        }
                        self.meta.push(t.to_vec());
                    }
                }
            }
            let mut r = d.into_inner();
            loop {
                let b = r.fill_buf()?;
                if b.is_empty() {
                    return Ok(0);
                }
                let zeros = b.iter().take_while(|&&x| x == 0).count();
                if zeros == 0 {
                    break;
                }
                r.consume(zeros);
            }
            self.cur = Some(flate2::bufread::GzDecoder::new(r));
        }
    }
}

/// A writer that compresses into `W`; `finish` ends the stream.
pub enum Encoder<W: Write> {
    Plain(W),
    Gz(flate2::write::GzEncoder<W>),
    Bz2(bzip2::write::BzEncoder<W>),
    Xz(Box<lzma_rust2::XzWriter<W>>),
}

impl<W: Write> Encoder<W> {
    /// Compression as the Python standard library does by default: gzip and bzip2 at
    /// level 9, xz at preset 6 with a CRC64 check; gzip with time 0 and no file name.
    pub fn new(c: Comp, w: W) -> io::Result<Self> {
        Ok(match c {
            Comp::None => Encoder::Plain(w),
            Comp::Gz => Encoder::Gz(
                flate2::GzBuilder::new()
                    .mtime(0)
                    .write(w, flate2::Compression::best()),
            ),
            Comp::Bz2 => Encoder::Bz2(bzip2::write::BzEncoder::new(w, bzip2::Compression::best())),
            Comp::Xz => Encoder::Xz(Box::new(lzma_rust2::XzWriter::new(
                w,
                lzma_rust2::XzOptions::with_preset(6),
            )?)),
        })
    }

    pub fn finish(self) -> io::Result<W> {
        match self {
            Encoder::Plain(w) => Ok(w),
            Encoder::Gz(e) => e.finish(),
            Encoder::Bz2(e) => e.finish(),
            Encoder::Xz(e) => e.finish(),
        }
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Encoder::Plain(w) => w.write(buf),
            Encoder::Gz(e) => e.write(buf),
            Encoder::Bz2(e) => e.write(buf),
            Encoder::Xz(e) => e.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Encoder::Plain(w) => w.flush(),
            Encoder::Gz(e) => e.flush(),
            Encoder::Bz2(e) => e.flush(),
            Encoder::Xz(e) => e.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(c: Comp, data: &[u8]) -> Vec<u8> {
        let mut e = Encoder::new(c, Vec::new()).unwrap();
        e.write_all(data).unwrap();
        let packed = e.finish().unwrap();
        let mut out = Vec::new();
        decoder(c, &packed[..])
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn each_codec_round_trips() {
        let data = b"one line of text\nand another 10.1.2.3\n".repeat(50);
        for c in [Comp::None, Comp::Gz, Comp::Bz2, Comp::Xz] {
            assert_eq!(round(c, &data), data, "{c:?}");
        }
        assert_eq!(round(Comp::Xz, b""), b"");
    }

    #[test]
    fn several_streams_are_read_as_one() {
        let mut two = Vec::new();
        for part in [&b"first\n"[..], b"second\n"] {
            let mut e = Encoder::new(Comp::Gz, Vec::new()).unwrap();
            e.write_all(part).unwrap();
            two.extend(e.finish().unwrap());
        }
        let mut out = String::new();
        decoder(Comp::Gz, &two[..])
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "first\nsecond\n");
    }

    #[test]
    fn gzip_header_text_is_kept_and_zero_padding_skipped() {
        let mut named = Vec::new();
        {
            let mut e = flate2::GzBuilder::new()
                .filename("inner-name.log")
                .write(&mut named, flate2::Compression::default());
            e.write_all(b"body\n").unwrap();
            e.finish().unwrap();
        }
        named.extend_from_slice(&[0, 0, 0]);
        let mut d = decoder(Comp::Gz, &named[..]).unwrap();
        let mut out = Vec::new();
        d.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"body\n");
        assert_eq!(d.header_text(), vec![b"inner-name.log".to_vec()]);
    }

    #[test]
    fn gzip_header_text_is_bounded() {
        let mut many = Vec::new();
        for k in 0..20 {
            let mut e = flate2::GzBuilder::new()
                .filename(format!("{k}-{}", "n".repeat(60_000)))
                .write(&mut many, flate2::Compression::default());
            e.write_all(b"x").unwrap();
            e.finish().unwrap();
        }
        let mut d = decoder(Comp::Gz, &many[..]).unwrap();
        assert!(d.read_to_end(&mut Vec::new()).is_err());
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        for c in [Comp::Gz, Comp::Bz2, Comp::Xz] {
            let junk = b"this is not a compressed stream at all, not even close".repeat(3);
            let r = decoder(c, &junk[..]).and_then(|mut d| {
                let mut v = Vec::new();
                d.read_to_end(&mut v)
            });
            assert!(r.is_err(), "{c:?}");
        }
    }
}
