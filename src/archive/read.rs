//! Reading an archive member by member (spec 9.5). Every reader counts the bytes it
//! really expands, not the sizes members declare (I-099), and the members it meets,
//! against one budget for the whole source file (spec 9.1). Bytes that belong to no
//! member are handed over too, so a repack can warn that it dropped them and verify can
//! search them (spec 7.4 item 6).

use std::cell::Cell;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use super::tarblock::{BLOCK, Kept, Tap, Used, header_rest};
use super::{Format, Limits, inner_name};
use crate::error::Error;

/// Where an archive's bytes are: a file, or bytes already in memory.
#[derive(Clone, Copy)]
pub enum Src<'a> {
    File(&'a Path),
    Mem(&'a [u8]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink(Vec<u8>),
    Hardlink(Vec<u8>),
    /// A device or a pipe.
    Special,
    /// A member type this build does not read (a sparse file, a volume label).
    Other,
}

/// What a repack keeps of a member's metadata (spec 9.5): zip times; tar mode and
/// modification time.
#[derive(Clone, Copy, Debug, Default)]
pub struct Times {
    pub mtime: u64,
    pub mode: u32,
    pub zip: Option<zip::DateTime>,
}

pub struct Member {
    /// The name as stored (a zip name as the zip reader decodes it, as UTF-8).
    pub name: Vec<u8>,
    pub kind: Kind,
    pub times: Times,
    /// Text stored with the member that is not its name, link target or content: tar
    /// owner names and extended headers, zip comments, extra fields and the name in the
    /// local header. A repack drops it; verify searches it.
    pub meta: Vec<Vec<u8>>,
}

/// Why reading stopped.
#[derive(Debug)]
pub enum Stop {
    /// The archive cannot be read: corrupt, truncated, or a variant this build does not
    /// read.
    Corrupt(String),
    /// A member is encrypted.
    Encrypted,
    /// An extraction limit was reached.
    Limit(String),
    /// The source file itself cannot be read: the operating system refused to open it
    /// or failed part-way through a read. The run stops, as for an unreadable plain
    /// file; the caller words the error, because only it knows the name as the run
    /// shows it (spec 13).
    Source(io::Error),
    /// The run must stop: an interrupt, or an error writing what was read.
    Run(Error),
}

pub type Res<T> = std::result::Result<T, Stop>;

impl From<Error> for Stop {
    fn from(e: Error) -> Self {
        Stop::Run(e)
    }
}

/// Marks an I/O error raised by a `Counted` reader at a limit or an interrupt, or by
/// the source file's own reader (`SourceFile`).
#[derive(Debug)]
enum Halt {
    Limit(String),
    Interrupted,
    Source(io::Error),
}

impl std::fmt::Display for Halt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Halt::Limit(m) => f.write_str(m),
            Halt::Interrupted => f.write_str("interrupted"),
            Halt::Source(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Halt {}

/// An I/O error met while reading an archive, as a `Stop`. An error the decoders or
/// the zip reader raise about the data means the archive is corrupt; a marked one
/// keeps its meaning.
pub fn stop_of(e: io::Error) -> Stop {
    let text = e.to_string();
    match e.into_inner().map(|x| x.downcast::<Halt>()) {
        Some(Ok(h)) => match *h {
            Halt::Limit(m) => Stop::Limit(m),
            Halt::Interrupted => Stop::Run(Error::Interrupted),
            Halt::Source(e) => Stop::Source(e),
        },
        _ => Stop::Corrupt(text),
    }
}

/// The source file's reader: an error the operating system raises while reading or
/// seeking it is marked, so it stops the run instead of being taken for a corrupt
/// archive. Its kind is kept, so a read that was merely interrupted is retried.
struct SourceFile(BufReader<File>);

impl SourceFile {
    fn open(p: &Path) -> Res<Self> {
        let f = File::open(p).map_err(Stop::Source)?;
        Ok(SourceFile(BufReader::new(f)))
    }
}

fn marked(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::Interrupted {
        return e;
    }
    io::Error::new(e.kind(), Halt::Source(e))
}

impl Read for SourceFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(marked)
    }
}

impl Seek for SourceFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.0.seek(pos).map_err(marked)
    }
}

/// The limits of one source file, shared by every archive nested in it.
pub struct Budget {
    pub limits: Limits,
    members: Cell<u64>,
    bytes: Cell<u64>,
}

impl Budget {
    pub fn new(limits: Limits) -> Self {
        Budget {
            limits,
            members: Cell::new(0),
            bytes: Cell::new(0),
        }
    }

    /// Count one more member.
    pub fn member(&self) -> Res<()> {
        let n = self.members.get() + 1;
        self.members.set(n);
        if n > self.limits.max_members {
            return Err(Stop::Limit(format!(
                "more than {} members (max_members)",
                self.limits.max_members
            )));
        }
        Ok(())
    }

    /// Bytes the source file may still expand to.
    pub fn bytes_left(&self) -> u64 {
        self.limits.max_out_bytes.saturating_sub(self.bytes.get())
    }

    /// Count bytes an extractor wrote.
    pub fn spend(&self, n: u64) {
        self.bytes.set(self.bytes.get().saturating_add(n));
    }

    fn add_bytes(&self, n: usize) -> io::Result<()> {
        let total = self.bytes.get() + n as u64;
        self.bytes.set(total);
        if total > self.limits.max_out_bytes {
            return Err(io::Error::other(Halt::Limit(format!(
                "more than {} bytes expanded (max_out_bytes)",
                self.limits.max_out_bytes
            ))));
        }
        Ok(())
    }
}

/// A reader whose bytes count against the budget; it also stops on an interrupt.
pub struct Counted<'b, R> {
    inner: R,
    budget: &'b Budget,
}

impl<'b, R: Read> Counted<'b, R> {
    pub fn new(inner: R, budget: &'b Budget) -> Self {
        Counted { inner, budget }
    }
}

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if crate::interrupt::check().is_err() {
            return Err(io::Error::other(Halt::Interrupted));
        }
        let n = self.inner.read(buf)?;
        self.budget.add_bytes(n)?;
        Ok(n)
    }
}

/// A reader of exactly `left` bytes: ending early is an error, so a truncated tar
/// member is never taken for a short one.
struct Exact<R> {
    inner: R,
    left: u64,
}

impl<R: Read> Read for Exact<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the archive ends inside a member",
            ));
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// What reading an archive hands over.
pub trait Visitor {
    /// One member, in archive order. `data` is its content (empty for a folder or a
    /// link); what the visitor does not read is skipped.
    fn member(&mut self, m: &Member, data: &mut dyn Read) -> Res<()>;
    /// One stretch of bytes that belongs to no member: before a zip's first member,
    /// between or after members, after a tar's end marker.
    fn outside(&mut self, data: &mut dyn Read) -> Res<()>;
    /// Text that belongs to no member: a tar's global extended header.
    fn stray_meta(&mut self, _text: &[u8]) -> Res<()> {
        Ok(())
    }
    /// Fields of a zip record that hold numbers no reader checks, or numbers that
    /// differ from the directory's. Searched for text; a repack drops them.
    fn fields(&mut self, _b: &[u8]) -> Res<()> {
        Ok(())
    }
}

/// Read the archive at `src`, of format `fmt`; `name` is its file name (a single
/// compressed file's member is named after it, less the compression ending).
pub fn visit(src: Src, fmt: Format, name: &[u8], budget: &Budget, v: &mut dyn Visitor) -> Res<()> {
    match (fmt, src) {
        (Format::Zip, Src::File(p)) => visit_zip(SourceFile::open(p)?, budget, v),
        (Format::Zip, Src::Mem(b)) => visit_zip(io::Cursor::new(b), budget, v),
        (Format::Tar(c), _) => with_reader(src, |r| {
            let mut d = super::codec::decoder(c, r).map_err(stop_of)?;
            visit_tar(Counted::new(&mut d, budget), budget, v)?;
            for t in d.header_text() {
                v.stray_meta(&t)?;
            }
            Ok(())
        }),
        (Format::Single(c), _) => with_reader(src, |r| {
            let mut d = super::codec::decoder(c, r).map_err(stop_of)?;
            budget.member()?;
            let m = Member {
                name: inner_name(name),
                kind: Kind::File,
                times: Times::default(),
                meta: Vec::new(),
            };
            {
                let mut data = Counted::new(&mut d, budget);
                v.member(&m, &mut data)?;
                drain(&mut data)?;
            }
            for t in d.header_text() {
                v.stray_meta(&t)?;
            }
            Ok(())
        }),
    }
}

fn with_reader<T>(src: Src, f: impl FnOnce(Box<dyn Read + '_>) -> Res<T>) -> Res<T> {
    match src {
        Src::File(p) => f(Box::new(SourceFile::open(p)?)),
        Src::Mem(b) => f(Box::new(b)),
    }
}

/// Read what is left of a member, so a truncated stream or a bad checksum is found.
fn drain(r: &mut dyn Read) -> Res<()> {
    io::copy(r, &mut io::sink()).map(|_| ()).map_err(stop_of)
}

fn zip_err(e: zip::result::ZipError) -> Stop {
    match e {
        zip::result::ZipError::Io(e) => stop_of(e),
        e => Stop::Corrupt(e.to_string()),
    }
}

/// Where one zip member sits in the file.
struct Span {
    header_start: u64,
    data_start: u64,
    data_len: u64,
    descriptor: bool,
    central_start: u64,
    crc: u32,
    size: u64,
    /// The name, extra field and comment as the zip reader gave them.
    name: Vec<u8>,
    extra: Vec<u8>,
    comment: Vec<u8>,
}

/// The largest central directory read: it is held in memory by the zip reader, so a
/// larger one is refused as over the limits (a directory of 50,000 members with
/// ordinary names takes a few MiB).
const CENTRAL_MAX: u64 = 64 << 20;

fn visit_zip<R: Read + Seek>(mut r: R, budget: &Budget, v: &mut dyn Visitor) -> Res<()> {
    // the structure is read from the end and must be plain (`layout`); its member count
    // and directory size are checked against the limits before the zip reader loads
    // the directory
    let len = r.seek(SeekFrom::End(0)).map_err(stop_of)?;
    let lay = layout(&mut r, len, &budget.limits)?;
    r.seek(SeekFrom::Start(0)).map_err(stop_of)?;
    let mut z = zip::ZipArchive::new(r).map_err(zip_err)?;
    // the zip reader is the one reader of members: what it took for the end record,
    // the directory and the comment must be what `layout` found, else two readers
    // could take the archive differently
    let comment = z.comment().to_vec();
    if z.len() as u64 != lay.entries
        || z.offset() != lay.offset
        || z.central_directory_start() != lay.cd_start
        || comment.len() as u64 != len - lay.eocd - 22
    {
        return Err(not_plain("the zip reader took another end record"));
    }
    if z.has_duplicate_names() {
        // the reader keeps only the last of two members with one name, so the other
        // could not be read: the archive is refused rather than repacked without it
        return Err(Stop::Corrupt("two members have the same name".into()));
    }
    for i in 0..z.len() {
        let e = z.by_index_data(i).map_err(zip_err)?;
        if e.encrypted() || e.flags().is_encrypted() {
            return Err(Stop::Encrypted);
        }
    }
    let mut spans: Vec<Span> = Vec::new();
    for i in 0..z.len() {
        crate::interrupt::check()?;
        budget.member()?;
        let (m, span) = {
            let f = z.by_index_raw(i).map_err(zip_err)?;
            let mut meta = Vec::new();
            if !f.comment_raw().is_empty() {
                meta.push(f.comment_raw().to_vec());
            }
            if let Some(x) = f.extra_data().filter(|x| !x.is_empty()) {
                meta.push(x);
            }
            let m = Member {
                name: f.name().map_err(zip_err)?.as_bytes().to_vec(),
                kind: if f.is_dir() { Kind::Dir } else { Kind::File },
                times: Times {
                    zip: f.last_modified(),
                    ..Times::default()
                },
                meta,
            };
            let span = Span {
                header_start: f.header_start(),
                data_start: f.data_start().unwrap_or(f.header_start()),
                data_len: f.compressed_size(),
                descriptor: f.flags().is_using_data_descriptor(),
                central_start: f.central_header_start(),
                crc: f.crc32(),
                size: f.size(),
                name: f.name_raw().to_vec(),
                extra: f.extra_data().unwrap_or_default(),
                comment: f.comment_raw().to_vec(),
            };
            (m, span)
        };
        zip_data(&mut z, i, &m, budget, v)?;
        spans.push(span);
    }
    let mut r = z.into_inner();
    if read_at(&mut r, lay.eocd + 22, comment.len() as u64)? != comment {
        return Err(not_plain("the zip reader took another comment"));
    }
    // every byte of the file must be a local header and member data, a directory
    // entry, the zip64 record and locator, or the end record; only bytes before the
    // first of them (a prefix such as a script) may be anything, and they are handed
    // over as outside bytes. The fixed fields of those records are searched too.
    let mut ranges: Vec<(u64, u64)> = vec![(lay.eocd, len)];
    let rec = read_at(&mut r, lay.eocd, 22)?;
    stray_fields(&rec, 4, 20, v)?;
    let dir_end = match lay.zip64 {
        Some((at, loc)) => {
            ranges.push((at, loc));
            ranges.push((loc, lay.eocd));
            let z64 = read_at(&mut r, at, loc - at)?;
            stray_fields(&z64, 12, 56, v)?;
            // the record's extensible data sector: text no reader checks
            if z64.len() > 56 {
                v.stray_meta(&z64[56..])?;
            }
            let l = read_at(&mut r, loc, 20)?;
            stray_fields(&l, 4, 20, v)?;
            at
        }
        None => lay.eocd,
    };
    // the directory: its entries one after another, filling exactly the stated size
    let mut next = lay.cd_start;
    for s in &spans {
        let head = read_at(&mut r, s.header_start, 30)?;
        let c = read_at(&mut r, s.central_start, 46)?;
        if head.len() < 30 || c.len() < 46 {
            return Err(Stop::Corrupt("a zip header is cut short".into()));
        }
        // the local header's fields: each the same as the directory's, or (checksum
        // and sizes, which a data descriptor or a zip64 field may carry instead) zero
        // or all ones; if any field is not, all of them are searched together
        let same = [(4, 6), (6, 8), (8, 10), (10, 12), (12, 14)]
            .iter()
            .all(|&(l, c0)| head[l..l + 2] == c[c0..c0 + 2])
            && [(14, 16), (18, 20), (22, 24)].iter().all(|&(l, c0)| {
                let f = &head[l..l + 4];
                f == &c[c0..c0 + 4] || f.iter().all(|&b| b == 0) || f.iter().all(|&b| b == 0xff)
            });
        if !same {
            stray_fields(&head, 4, 26, v)?;
        }
        // the local header's own name and extra field: searched when they say more
        // than the central directory does
        let nlen = le(&head, 26, 2);
        let xlen = le(&head, 28, 2);
        let rest = read_at(&mut r, s.header_start + 30, nlen + xlen)?;
        if rest != s.name {
            v.stray_meta(&rest)?;
        }
        let mut data_end = s.data_start.saturating_add(s.data_len);
        if s.descriptor {
            let d = read_at(&mut r, data_end, 24)?;
            data_end = data_end.saturating_add(descriptor_len(&d, s.crc, s.data_len, s.size));
        }
        ranges.push((s.header_start, data_end));
        // the directory entry's fields, all together: some are checked by no reader
        // (version made by, disk number, attributes), and a value could run from those
        // into the ones that are; the name, extra field and comment as stored, when
        // the zip reader gave others (an Info-ZIP Unicode Path field replaces the name)
        stray_fields(&c, 4, 46, v)?;
        let (n, x, k) = (le(&c, 28, 2), le(&c, 30, 2), le(&c, 32, 2));
        let raw = read_at(&mut r, s.central_start + 46, n + x + k)?;
        if raw.len() as u64 != n + x + k {
            return Err(Stop::Corrupt("a zip header is cut short".into()));
        }
        let (rn, rest) = raw.split_at(n as usize);
        let (rx, rk) = rest.split_at(x as usize);
        for (stored, given) in [(rn, &s.name), (rx, &s.extra), (rk, &s.comment)] {
            if !stored.is_empty() && stored != given.as_slice() {
                v.stray_meta(stored)?;
            }
        }
        if let Some(t) = odd_text(&s.name) {
            v.stray_meta(&t)?;
        }
        if s.central_start != next {
            return Err(not_plain("the zip directory has a gap or an overlap"));
        }
        next = s.central_start + 46 + n + x + k;
    }
    if next != dir_end {
        return Err(not_plain("the zip directory does not fill its stated size"));
    }
    ranges.push((lay.cd_start, dir_end));
    ranges.sort_unstable();
    let first = ranges[0].0;
    let mut at = first;
    for &(s, e) in &ranges {
        if s != at || e < s {
            return Err(not_plain(
                "bytes of the zip belong to no member or record, or to two",
            ));
        }
        at = e;
    }
    if at != len {
        return Err(not_plain("the zip does not end with its end record"));
    }
    if first > 0 {
        r.seek(SeekFrom::Start(0)).map_err(stop_of)?;
        v.outside(&mut Counted::new((&mut r).take(first), budget))?;
    }
    if !comment.is_empty() {
        v.outside(&mut &comment[..])?;
    }
    Ok(())
}

/// Hand member `i`'s data over: a file's as its content, a folder's (which should have
/// none) to `outside`. Deflate and bzip2 data is decoded here, not by the zip reader,
/// so the bytes of the stated compressed size that come after the end of the stream
/// are found and handed to `outside` too (spec 7.4 item 6). A stored member's data is
/// its whole stated size.
fn zip_data<R: Read + Seek>(
    z: &mut zip::ZipArchive<R>,
    i: usize,
    m: &Member,
    budget: &Budget,
    v: &mut dyn Visitor,
) -> Res<()> {
    use zip::CompressionMethod as M;
    let dir = m.kind == Kind::Dir;
    if dir {
        v.member(m, &mut io::empty())?;
    }
    let mut give = |d: &mut dyn Read| -> Res<()> {
        let mut d = Counted::new(d, budget);
        if dir {
            v.outside(&mut d)?;
        } else {
            v.member(m, &mut d)?;
        }
        drain(&mut d)
    };
    let raw = z.by_index_raw(i).map_err(zip_err)?;
    let (method, size, crc) = (raw.compression(), raw.size(), raw.crc32());
    match method {
        M::Deflated => {
            let mut d = flate2::bufread::DeflateDecoder::new(io::BufReader::new(raw));
            give(&mut Checked::new(&mut d, size, crc))?;
            unused(d.into_inner(), budget, v)
        }
        M::Bzip2 => {
            let mut d = bzip2::bufread::BzDecoder::new(io::BufReader::new(raw));
            give(&mut Checked::new(&mut d, size, crc))?;
            unused(d.into_inner(), budget, v)
        }
        M::LZMA => {
            let mut d = lzma_member(raw, size)?;
            give(&mut Checked::new(&mut d, size, crc))?;
            let (rest, held) = d.into_parts();
            unused(io::Cursor::new(held).chain(rest), budget, v)
        }
        _ => {
            drop(raw);
            give(&mut z.by_index(i).map_err(zip_err)?)
        }
    }
}

/// The bytes of a member's compressed size its stream did not use.
fn unused(mut rest: impl Read, budget: &Budget, v: &mut dyn Visitor) -> Res<()> {
    let mut rest = Counted::new(&mut rest, budget);
    v.outside(&mut rest)?;
    drain(&mut rest)
}

/// Up to `n` bytes of `r` from `start` (fewer at the end of the file).
fn read_at<R: Read + Seek>(r: &mut R, start: u64, n: u64) -> Res<Vec<u8>> {
    r.seek(SeekFrom::Start(start)).map_err(stop_of)?;
    let mut out = Vec::new();
    r.take(n).read_to_end(&mut out).map_err(stop_of)?;
    Ok(out)
}

/// The length of the data descriptor starting with `head` of a member with this
/// checksum and sizes: an optional signature, the checksum, then the two sizes in four
/// bytes each, or eight in a zip64 archive. Only a descriptor whose checksum and sizes
/// match is accounted for; anything else is left to be searched as outside bytes.
fn descriptor_len(head: &[u8], crc: u32, csize: u64, size: u64) -> u64 {
    let sig = if head.starts_with(b"PK\x07\x08") {
        4
    } else {
        0
    };
    let fits = |n: usize| head.len() >= sig + 4 + 2 * n;
    if !fits(4) || le(head, sig, 4) != u64::from(crc) {
        return 0;
    }
    let small = csize <= u64::from(u32::MAX) && size <= u64::from(u32::MAX);
    if small && le(head, sig + 4, 4) == csize && le(head, sig + 8, 4) == size {
        return (sig + 12) as u64;
    }
    if fits(8) && le(head, sig + 4, 8) == csize && le(head, sig + 12, 8) == size {
        return (sig + 20) as u64;
    }
    0
}

/// Hand the bytes of `rec` from `s` to `e` (whole fields, side by side, so a value
/// that runs across two of them is searched whole) to `Visitor::fields`, as they are:
/// a NUL at either end may be half of a character in UTF-16.
fn stray_fields(rec: &[u8], s: usize, e: usize, v: &mut dyn Visitor) -> Res<()> {
    let f = rec.get(s..e.min(rec.len())).unwrap_or_default();
    if f.iter().any(|&b| b != 0) {
        v.fields(f)?;
    }
    Ok(())
}

fn le(b: &[u8], at: usize, n: usize) -> u64 {
    b[at..at + n]
        .iter()
        .rev()
        .fold(0u64, |acc, &x| (acc << 8) | u64::from(x))
}

/// A zip whose structure is not plain is refused as corrupt (withheld as
/// `extract-failed` by strip, not clean for verify).
fn not_plain(why: &str) -> Stop {
    Stop::Corrupt(format!("the zip's structure is not plain: {why}"))
}

/// The plain structure of a zip, read from its end.
#[derive(Debug)]
struct Layout {
    /// Where the end record starts; with its comment it runs to the end of the file.
    eocd: u64,
    /// Members and directory size, as the records state them.
    entries: u64,
    /// Where the directory really is, and the archive offset: the number of bytes
    /// before the zip that its stated offsets do not count (a prefix whose offsets
    /// were not adjusted).
    cd_start: u64,
    offset: u64,
    /// The zip64 record and its locator, when the zip has them.
    zip64: Option<(u64, u64)>,
}

const EOCD_SIG: &[u8] = b"PK\x05\x06";
const MAX16: u64 = 0xffff;
const MAX32: u64 = 0xffff_ffff;

/// Read a zip's structure from its end, and refuse it unless it is plain (the
/// ruling on the zip end record, which replaced a parser that weighed several end
/// records against each other):
///
/// - exactly one end record in the last 64 KiB and 22 bytes: the last end record
///   signature there, whose comment runs exactly to the end of the file; no other
///   signature there has a comment that does;
/// - a zip64 locator right before it, if there is one, pointing at a zip64 record that
///   ends exactly where the locator starts, and every field of the end record either
///   equal to the zip64 record's or holding its largest value;
/// - one disk, and the directory exactly before the zip64 record (or the end record),
///   starting with an entry;
/// - every count any of these records states within the limits.
///
/// `visit_zip` then checks that the zip reader took the same, and that every byte of
/// the file is accounted for.
fn layout<R: Read + Seek>(r: &mut R, len: u64, limits: &Limits) -> Res<Layout> {
    let tail_len = len.min(22 + 65_535);
    let base = len - tail_len;
    let tail = read_at(r, base, tail_len)?;
    let runs_to_end =
        |p: usize| p + 22 <= tail.len() && base + p as u64 + 22 + le(&tail, p + 20, 2) == len;
    let sigs: Vec<usize> = tail
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == EOCD_SIG)
        .map(|(p, _)| p)
        .collect();
    let Some(&p) = sigs.last() else {
        return Err(Stop::Corrupt("no end record: not a zip".into()));
    };
    if !runs_to_end(p) {
        return Err(not_plain(
            "the last end record does not run to the end of the file",
        ));
    }
    if sigs[..sigs.len() - 1].iter().any(|&q| runs_to_end(q)) {
        return Err(not_plain("more than one end record"));
    }
    let eocd = base + p as u64;
    let f = |at: usize, n: usize| le(&tail, p + at, n);
    let (disk, cd_disk, n_disk, n, cd_size, cd_off) =
        (f(4, 2), f(6, 2), f(8, 2), f(10, 2), f(12, 4), f(16, 4));
    let over = |entries: u64, size: u64| -> Res<()> {
        if entries > limits.max_members {
            return Err(Stop::Limit(format!(
                "more than {} members (max_members)",
                limits.max_members
            )));
        }
        if size > CENTRAL_MAX {
            return Err(Stop::Limit("the zip directory is too large".into()));
        }
        Ok(())
    };
    // a zip64 locator right before the end record
    let loc_at = eocd.checked_sub(20);
    let loc = match loc_at {
        Some(l) => read_at(r, l, 20)?,
        None => Vec::new(),
    };
    let mut zip64 = None;
    let (mut eff, mut eff_disk) = ((n_disk, n, cd_size, cd_off), (disk, cd_disk));
    if let Some(l) = loc_at.filter(|_| loc.starts_with(b"PK\x06\x07")) {
        let (z_disk, at, disks) = (le(&loc, 4, 4), le(&loc, 8, 8), le(&loc, 16, 4));
        if z_disk != 0 || disks > 1 || at >= l {
            return Err(not_plain("its zip64 locator is not for one disk"));
        }
        let head = read_at(r, at, 56)?;
        if head.len() < 56 || !head.starts_with(b"PK\x06\x06") {
            return Err(not_plain(
                "its zip64 locator does not point at a zip64 record",
            ));
        }
        let size = le(&head, 4, 8);
        if size < 44 || at.checked_add(12).and_then(|x| x.checked_add(size)) != Some(l) {
            return Err(not_plain(
                "its zip64 record does not end where the locator starts",
            ));
        }
        // its extensible data sector is read whole to be searched
        if size - 44 > META_MAX {
            return Err(Stop::Limit("the zip64 record is too large".into()));
        }
        let g = |at: usize, n: usize| le(&head, at, n);
        let (zd, zcd, zn_disk, zn, zsize, zoff) =
            (g(16, 4), g(20, 4), g(24, 8), g(32, 8), g(40, 8), g(48, 8));
        // with a zip64 record, the end record's fields that hold their largest value
        // only send the reader to it; the others must equal it (below)
        over(zn_disk.max(zn), zsize)?;
        // each field of the end record is the zip64 record's, or its largest value
        let agree = |small: u64, big: u64, max: u64| small == big || small == max;
        if !(agree(disk, zd, MAX16)
            && agree(cd_disk, zcd, MAX16)
            && agree(n_disk, zn_disk, MAX16)
            && agree(n, zn, MAX16)
            && agree(cd_size, zsize, MAX32)
            && agree(cd_off, zoff, MAX32))
        {
            return Err(not_plain("its end record and zip64 record disagree"));
        }
        if z_disk != zcd {
            return Err(not_plain("its zip64 locator and record disagree"));
        }
        eff = (zn_disk, zn, zsize, zoff);
        eff_disk = (zd, zcd);
        zip64 = Some((at, l));
    } else {
        // with no zip64 record, a field holding its largest value is a real count
        over(n_disk.max(n), cd_size)?;
    }
    let (e_disk, e_n, e_size, e_off) = eff;
    if eff_disk != (0, 0) || e_disk != e_n {
        return Err(not_plain("it is not a zip of one disk"));
    }
    // the directory ends where the zip64 record, or else the end record, starts
    let dir_end = zip64.map_or(eocd, |(at, _)| at);
    let Some(cd_start) = dir_end.checked_sub(e_size) else {
        return Err(not_plain(
            "its directory is larger than the bytes before it",
        ));
    };
    let Some(offset) = cd_start.checked_sub(e_off) else {
        return Err(not_plain("its directory is not where it says"));
    };
    // a zip64 record's own offset counts from the start of the file
    if zip64.is_some() && offset != 0 {
        return Err(not_plain("a zip64 zip with bytes before it"));
    }
    if e_n == 0 {
        if e_size != 0 {
            return Err(not_plain("an empty zip with a directory"));
        }
    } else if e_size / 46 < e_n {
        // every entry takes at least 46 bytes
        return Err(not_plain("its directory is too small for its members"));
    } else if read_at(r, cd_start, 4)? != b"PK\x01\x02" {
        return Err(not_plain("its directory does not start with an entry"));
    }
    Ok(Layout {
        eocd,
        entries: e_n,
        cd_start,
        offset,
        zip64,
    })
}

/// A zip member stored with LZMA (method 14), read with the same decoder as xz files
/// (the caller checks its size and checksum). The `zip` crate's own LZMA support (its `lzma`
/// feature, which this build leaves off) would compile the decoder with its unsafe
/// optimisations, which the crate policy keeps off.
fn lzma_member<R: Read>(mut raw: R, size: u64) -> Res<lzma_rust2::LzmaReader<R>> {
    let mut head = [0u8; 4];
    raw.read_exact(&mut head).map_err(stop_of)?;
    let props_len = u16::from_le_bytes([head[2], head[3]]) as usize;
    if props_len < 5 {
        return Err(Stop::Corrupt("bad LZMA properties".into()));
    }
    let mut props = vec![0u8; props_len];
    raw.read_exact(&mut props).map_err(stop_of)?;
    let dict = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
    let need = lzma_rust2::lzma_get_memory_usage_by_props(dict, props[0])
        .map_err(|e| Stop::Corrupt(e.to_string()))?;
    if need > super::codec::LZMA_MEM_KB {
        return Err(Stop::Corrupt("LZMA dictionary too large".into()));
    }
    // the declared size; the stream must end there, with or without an end marker,
    // so the bytes it did not use are exactly what follows it; a size that lies shows
    // as a checksum that does not match
    let mut d = lzma_rust2::LzmaReader::new_with_props(raw, size, props[0], dict, None)
        .map_err(|e| Stop::Corrupt(e.to_string()))?;
    d.set_relaxed_end_condition(false);
    Ok(d)
}

/// Checks a member's size and CRC-32 when its data ends, so a stream that stops short
/// is not taken for a short member.
struct Checked<R> {
    inner: R,
    crc: flate2::Crc,
    want: u32,
    size: u64,
    got: u64,
}

impl<R: Read> Checked<R> {
    fn new(inner: R, size: u64, crc: u32) -> Self {
        Checked {
            inner,
            crc: flate2::Crc::new(),
            want: crc,
            size,
            got: 0,
        }
    }
}

impl<R: Read> Read for Checked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 && !buf.is_empty() {
            if self.got != self.size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "member size does not match",
                ));
            }
            if self.crc.sum() != self.want {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "member checksum does not match",
                ));
            }
        }
        self.crc.update(&buf[..n]);
        self.got += n as u64;
        Ok(n)
    }
}

/// The largest GNU long name, long link or extended header this reader takes into
/// memory; a larger one is refused as corrupt.
const META_MAX: u64 = 1 << 20;

fn read_meta(r: &mut dyn Read, size: u64) -> Res<Vec<u8>> {
    if size > META_MAX {
        return Err(Stop::Corrupt("a tar extended header is too large".into()));
    }
    let mut v = Vec::with_capacity(size as usize);
    Exact {
        inner: r,
        left: size,
    }
    .read_to_end(&mut v)
    .map_err(stop_of)?;
    Ok(v)
}

fn trim_nul(b: &[u8]) -> Vec<u8> {
    let end = b.iter().rposition(|&c| c != 0).map_or(0, |p| p + 1);
    b[..end].to_vec()
}

/// Read a tar stream whose bytes already count against `budget`. Every byte of the
/// stream is handed over (spec 7.4 item 6): file data as the member's content; the
/// data of other members, padding that is not zero and header fields nothing reads to
/// `outside`; header name text the reader did not use as metadata.
fn visit_tar(r: impl Read, budget: &Budget, v: &mut dyn Visitor) -> Res<()> {
    use tar::EntryType as T;
    let kept = Kept::new();
    let mut ar = tar::Archive::new(Tap::new(r, &kept));
    {
        let mut entries = ar.entries().map_err(stop_of)?.raw(true);
        let mut long_name: Option<Vec<u8>> = None;
        let mut long_link: Option<Vec<u8>> = None;
        let mut pax: Option<Vec<u8>> = None;
        loop {
            // keep what the reader takes in itself: the last member's padding and
            // the next header block
            kept.borrow_mut().resume();
            let Some(e) = entries.next() else { break };
            crate::interrupt::check()?;
            let mut e = e.map_err(stop_of)?;
            let (start, gap) = kept.borrow_mut().pause();
            let h = e.header().clone();
            let before = e
                .raw_header_position()
                .checked_sub(start)
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n + BLOCK == gap.len())
                .ok_or_else(|| Stop::Corrupt("tar positions do not add up".into()))?;
            outside_unless_zero(&gap[..before], v)?;
            let size = h.entry_size().map_err(stop_of)?;
            let ty = h.entry_type();
            let pending = long_name.is_some() || long_link.is_some() || pax.is_some();
            match ty {
                T::GNULongName | T::GNULongLink | T::XHeader | T::XGlobalHeader => {
                    if ty == T::XGlobalHeader && pending {
                        return Err(Stop::Corrupt(
                            "a global header inside a member's headers".into(),
                        ));
                    }
                    let rest = header_rest(
                        h.as_bytes(),
                        Used {
                            name: false,
                            link: false,
                            owners: false,
                        },
                    );
                    for t in &rest.moved {
                        v.stray_meta(t)?;
                    }
                    outside_unless_zero(&rest.loose, v)?;
                    let text = read_meta(&mut e, size)?;
                    let slot = match ty {
                        T::GNULongName => &mut long_name,
                        T::GNULongLink => &mut long_link,
                        T::XHeader => &mut pax,
                        _ => {
                            v.stray_meta(&text)?;
                            continue;
                        }
                    };
                    if slot.is_some() {
                        return Err(Stop::Corrupt("two extended headers for one member".into()));
                    }
                    *slot = Some(text);
                    continue;
                }
                _ => {}
            }
            budget.member()?;
            let mut name_used = long_name.is_none();
            let mut link_used = long_link.is_none();
            let mut name = trim_nul(
                &long_name
                    .take()
                    .unwrap_or_else(|| h.path_bytes().into_owned()),
            );
            let mut link = long_link.take().map(|l| trim_nul(&l)).unwrap_or_else(|| {
                h.link_name_bytes()
                    .map(|l| l.into_owned())
                    .unwrap_or_default()
            });
            let mut mtime = h.mtime().map_err(stop_of)?;
            let mut meta: Vec<Vec<u8>> = [h.username_bytes(), h.groupname_bytes()]
                .into_iter()
                .flatten()
                .map(trim_nul)
                .filter(|b| !b.is_empty())
                .collect();
            if let Some(p) = pax.take() {
                for x in tar::PaxExtensions::new(&p) {
                    let x = x.map_err(stop_of)?;
                    match x.key_bytes() {
                        b"path" => {
                            name = x.value_bytes().to_vec();
                            name_used = false;
                        }
                        b"linkpath" => {
                            link = x.value_bytes().to_vec();
                            link_used = false;
                        }
                        b"size" => {
                            let declared = std::str::from_utf8(x.value_bytes())
                                .ok()
                                .and_then(|s| s.trim().parse::<u64>().ok());
                            if declared != Some(size) {
                                return Err(Stop::Corrupt(
                                    "an extended header changes a member's size".into(),
                                ));
                            }
                        }
                        b"mtime" => {
                            let whole = x.value_bytes().split(|&b| b == b'.').next().unwrap_or(b"");
                            if let Some(t) =
                                std::str::from_utf8(whole).ok().and_then(|s| s.parse().ok())
                            {
                                mtime = t;
                            }
                        }
                        _ => {}
                    }
                }
                meta.push(p);
            }
            let kind = match ty {
                T::Regular | T::Continuous if name.ends_with(b"/") && size == 0 => Kind::Dir,
                T::Regular | T::Continuous => Kind::File,
                T::Directory => Kind::Dir,
                T::Symlink => Kind::Symlink(link),
                T::Link => Kind::Hardlink(link),
                T::Char | T::Block | T::Fifo => Kind::Special,
                _ => Kind::Other,
            };
            let rest = header_rest(
                h.as_bytes(),
                Used {
                    name: name_used,
                    link: link_used && matches!(kind, Kind::Symlink(_) | Kind::Hardlink(_)),
                    owners: true,
                },
            );
            meta.extend(rest.moved);
            let target = match &kind {
                Kind::Symlink(t) | Kind::Hardlink(t) => Some(t.as_slice()),
                _ => None,
            };
            meta.extend(odd_text(&name).into_iter().chain(target.and_then(odd_text)));
            let m = Member {
                name,
                kind,
                times: Times {
                    mtime,
                    mode: h.mode().map_err(stop_of)? & 0o7777,
                    zip: None,
                },
                meta,
            };
            let mut data = Exact {
                inner: &mut e,
                left: size,
            };
            if m.kind == Kind::File {
                v.member(&m, &mut data)?;
            } else {
                // a folder, link or special member carries no content: data it does
                // carry belongs to no member
                v.member(&m, &mut io::empty())?;
                if size > 0 {
                    v.outside(&mut data)?;
                }
            }
            drain(&mut data)?;
            outside_unless_zero(&rest.loose, v)?;
        }
        if long_name.is_some() || long_link.is_some() || pax.is_some() {
            return Err(Stop::Corrupt(
                "the archive ends after a member's headers".into(),
            ));
        }
    }
    // the last member's padding and the end marker the reader took in
    let (_, tail) = kept.borrow_mut().pause();
    outside_unless_zero(&tail, v)?;
    let mut rest = ar.into_inner();
    v.outside(&mut rest)?;
    if kept.borrow().total() == 0 {
        return Err(Stop::Corrupt("empty file".into()));
    }
    Ok(())
}

/// A name or link target the name check, which reads it as UTF-8, could misread: one
/// holding a NUL (text in UTF-16) or bytes that are not UTF-8 (text in cp1252). It is
/// searched as metadata too, in every reading.
fn odd_text(b: &[u8]) -> Option<Vec<u8>> {
    (b.contains(&0) || std::str::from_utf8(b).is_err()).then(|| b.to_vec())
}

/// Hand `b` to `outside` when it holds anything but zeros.
fn outside_unless_zero(b: &[u8], v: &mut dyn Visitor) -> Res<()> {
    if b.iter().any(|&c| c != 0) {
        v.outside(&mut &b[..])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ExtractLimits;

    fn limits() -> Limits {
        ExtractLimits {
            max_out_bytes: 1 << 30,
            max_depth: 3,
            max_members: 100,
        }
    }

    /// A zip of one member stored with `method`, written by hand.
    fn zip_one(name: &[u8], method: u16, flags: u16, data: &[u8], crc: u32, size: u32) -> Vec<u8> {
        let mut z = Vec::new();
        let le16 = |v: &mut Vec<u8>, x: u16| v.extend_from_slice(&x.to_le_bytes());
        let le32 = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_le_bytes());
        z.extend_from_slice(b"PK\x03\x04");
        le16(&mut z, 63);
        le16(&mut z, flags);
        le16(&mut z, method);
        le16(&mut z, 0);
        le16(&mut z, 0x21);
        le32(&mut z, crc);
        le32(&mut z, data.len() as u32);
        le32(&mut z, size);
        le16(&mut z, name.len() as u16);
        le16(&mut z, 0);
        z.extend_from_slice(name);
        z.extend_from_slice(data);
        let cd = z.len() as u32;
        z.extend_from_slice(b"PK\x01\x02");
        le16(&mut z, 63);
        le16(&mut z, 63);
        le16(&mut z, flags);
        le16(&mut z, method);
        le16(&mut z, 0);
        le16(&mut z, 0x21);
        le32(&mut z, crc);
        le32(&mut z, data.len() as u32);
        le32(&mut z, size);
        le16(&mut z, name.len() as u16);
        for _ in 0..4 {
            le16(&mut z, 0);
        }
        le32(&mut z, 0);
        le32(&mut z, 0);
        z.extend_from_slice(name);
        let cd_len = z.len() as u32 - cd;
        z.extend_from_slice(b"PK\x05\x06");
        for _ in 0..2 {
            le16(&mut z, 0);
        }
        le16(&mut z, 1);
        le16(&mut z, 1);
        le32(&mut z, cd_len);
        le32(&mut z, cd);
        le16(&mut z, 0);
        z
    }

    #[derive(Default)]
    struct Got {
        members: Vec<(Vec<u8>, Vec<u8>)>,
        outside: Vec<u8>,
    }

    impl Visitor for Got {
        fn member(&mut self, m: &Member, data: &mut dyn Read) -> Res<()> {
            let mut v = Vec::new();
            data.read_to_end(&mut v).map_err(stop_of)?;
            self.members.push((m.name.clone(), v));
            Ok(())
        }
        fn outside(&mut self, data: &mut dyn Read) -> Res<()> {
            data.read_to_end(&mut self.outside).map_err(stop_of)?;
            Ok(())
        }
    }

    fn lzma_member_bytes(text: &[u8]) -> Vec<u8> {
        let opts = lzma_rust2::LzmaOptions::with_preset(6);
        let mut w = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &opts, true).unwrap();
        std::io::Write::write_all(&mut w, text).unwrap();
        let props = w.props();
        let raw = w.finish().unwrap();
        let mut data = vec![9, 20, 5, 0, props];
        data.extend_from_slice(&opts.dict_size.to_le_bytes());
        data.extend_from_slice(&raw);
        data
    }

    #[test]
    fn a_zip_member_stored_with_lzma_is_read_and_its_checksum_checked() {
        let text = b"lzma member text 10.0.0.9\n".repeat(20);
        let mut crc = flate2::Crc::new();
        crc.update(&text);
        let data = lzma_member_bytes(&text);
        let z = zip_one(b"l.log", 14, 2, &data, crc.sum(), text.len() as u32);
        let mut got = Got::default();
        visit(
            Src::Mem(&z),
            Format::Zip,
            b"a.zip",
            &Budget::new(limits()),
            &mut got,
        )
        .unwrap();
        assert_eq!(got.members, vec![(b"l.log".to_vec(), text.clone())]);
        let bad = zip_one(b"l.log", 14, 2, &data, crc.sum() ^ 1, text.len() as u32);
        let r = visit(
            Src::Mem(&bad),
            Format::Zip,
            b"a.zip",
            &Budget::new(limits()),
            &mut Got::default(),
        );
        assert!(matches!(r, Err(Stop::Corrupt(_))), "{r:?}");
    }

    #[test]
    fn the_source_file_failing_to_read_is_not_a_corrupt_archive() {
        // Sol C4 finding 1: on Linux a folder opens as a file and every read of it
        // fails, which stands for a disk error met after a successful open; a file
        // that is not there fails at the open; both are the source file's own errors
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/unit-tmp/archive_source_err");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let gone = d.join("gone.zip");
        let fmts = [
            Format::Zip,
            Format::Tar(super::super::Comp::None),
            Format::Tar(super::super::Comp::Gz),
            Format::Tar(super::super::Comp::Xz),
            Format::Single(super::super::Comp::Bz2),
        ];
        for fmt in fmts {
            for (p, os) in [(&d, 21), (&gone, 2)] {
                let r = visit(
                    Src::File(p),
                    fmt,
                    b"a.zip",
                    &Budget::new(limits()),
                    &mut Got::default(),
                );
                match r {
                    Err(Stop::Source(e)) => assert_eq!(e.raw_os_error(), Some(os), "{fmt:?}"),
                    r => panic!("{fmt:?} {os}: {r:?}"),
                }
            }
        }
        // an error about the data, from a decoder, is still a corrupt archive
        let r = visit(
            Src::Mem(b"not gzip at all"),
            Format::Tar(super::super::Comp::Gz),
            b"a.tar.gz",
            &Budget::new(limits()),
            &mut Got::default(),
        );
        assert!(matches!(r, Err(Stop::Corrupt(_))), "{r:?}");
    }

    #[test]
    fn bytes_before_a_zip_are_handed_over_and_limits_count_real_bytes() {
        let text = b"stored member\n";
        let mut crc = flate2::Crc::new();
        crc.update(text);
        let mut z = b"#!/bin/sh\necho prefix\n".to_vec();
        let body = zip_one(b"s.log", 0, 0, text, crc.sum(), text.len() as u32);
        z.extend_from_slice(&body);
        let mut got = Got::default();
        visit(
            Src::Mem(&z),
            Format::Zip,
            b"a.zip",
            &Budget::new(limits()),
            &mut got,
        )
        .unwrap();
        assert_eq!(got.members[0].1, text);
        assert_eq!(got.outside, b"#!/bin/sh\necho prefix\n");
        // a member that declares 14 bytes but the budget allows 10
        let small = ExtractLimits {
            max_out_bytes: 10,
            ..limits()
        };
        let r = visit(
            Src::Mem(&body),
            Format::Zip,
            b"a.zip",
            &Budget::new(small),
            &mut Got::default(),
        );
        assert!(matches!(r, Err(Stop::Limit(_))), "{r:?}");
        let few = ExtractLimits {
            max_members: 0,
            ..limits()
        };
        let r = visit(
            Src::Mem(&body),
            Format::Zip,
            b"a.zip",
            &Budget::new(few),
            &mut Got::default(),
        );
        assert!(matches!(r, Err(Stop::Limit(_))), "{r:?}");
    }

    #[test]
    fn bytes_between_the_zip_directory_and_its_end_record_withhold_it() {
        let text = b"stored member\n";
        let mut crc = flate2::Crc::new();
        crc.update(text);
        let z = zip_one(b"s.log", 0, 0, text, crc.sum(), text.len() as u32);
        let at = z.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        let mut spliced = z[..at].to_vec();
        spliced.extend_from_slice(b"PK\x05\x05 hidden 10.66.0.1");
        spliced.extend_from_slice(&z[at..]);
        // the bytes belong to no member or record: the zip is not plain
        let r = visit(
            Src::Mem(&spliced),
            Format::Zip,
            b"a.zip",
            &Budget::new(limits()),
            &mut Got::default(),
        );
        assert!(matches!(r, Err(Stop::Corrupt(_))), "{r:?}");
        // nothing is outside a zip the writer made
        let mut clean = Got::default();
        visit(
            Src::Mem(&z),
            Format::Zip,
            b"a.zip",
            &Budget::new(limits()),
            &mut clean,
        )
        .unwrap();
        assert!(clean.outside.is_empty(), "{:?}", clean.outside);
    }

    #[test]
    fn a_zip_whose_end_record_claims_too_many_members_is_refused_before_loading() {
        let text = b"x";
        let mut crc = flate2::Crc::new();
        crc.update(text);
        let mut z = zip_one(b"s.log", 0, 0, text, crc.sum(), 1);
        let at = z.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        z[at + 8..at + 12].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        let r = visit(
            Src::Mem(&z),
            Format::Zip,
            b"a.zip",
            &Budget::new(limits()),
            &mut Got::default(),
        );
        assert!(matches!(r, Err(Stop::Limit(_))), "{r:?}");
    }

    #[test]
    fn only_a_matching_data_descriptor_is_accounted_for() {
        let text = b"stored member\n";
        let mut crc = flate2::Crc::new();
        crc.update(text);
        let z = zip_one(b"s.log", 0, 8, text, crc.sum(), text.len() as u32);
        let cd = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        let mut desc = b"PK\x07\x08".to_vec();
        desc.extend_from_slice(&crc.sum().to_le_bytes());
        desc.extend_from_slice(&(text.len() as u32).to_le_bytes());
        desc.extend_from_slice(&(text.len() as u32).to_le_bytes());
        for stray in [&b""[..], b"10.0.0.1"] {
            let mut ins = desc.clone();
            ins.extend_from_slice(stray);
            let mut spliced = z[..cd].to_vec();
            spliced.extend_from_slice(&ins);
            spliced.extend_from_slice(&z[cd..]);
            let at = spliced
                .windows(4)
                .rposition(|w| w == b"PK\x05\x06")
                .unwrap();
            let off = (cd + ins.len()) as u32;
            spliced[at + 16..at + 20].copy_from_slice(&off.to_le_bytes());
            let mut got = Got::default();
            let r = visit(
                Src::Mem(&spliced),
                Format::Zip,
                b"a.zip",
                &Budget::new(limits()),
                &mut got,
            );
            // a matching descriptor is part of its member; a byte after it belongs
            // to nothing, so the zip is not plain
            if stray.is_empty() {
                assert!(r.is_ok(), "{r:?}");
                assert!(got.outside.is_empty(), "{:?}", got.outside);
            } else {
                assert!(matches!(r, Err(Stop::Corrupt(_))), "{r:?}");
            }
        }
    }

    #[test]
    fn an_end_record_hidden_in_the_comment_withholds_the_zip() {
        let text = b"x";
        let mut crc = flate2::Crc::new();
        crc.update(text);
        let mut z = zip_one(b"s.log", 0, 0, text, crc.sum(), 1);
        let at = z.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        // the real record claims more members than allowed; the comment holds a false
        // record that claims one
        z[at + 8..at + 12].copy_from_slice(&[0x60, 0xea, 0x60, 0xea]);
        let mut fake = z[at..at + 22].to_vec();
        fake[8..12].copy_from_slice(&[1, 0, 1, 0]);
        let n = z.len();
        z[n - 2..].copy_from_slice(&22u16.to_le_bytes());
        z.extend_from_slice(&fake);
        // two end records run to the end of the file: refused before any limit is
        // weighed, so neither claim is believed
        let r = visit(
            Src::Mem(&z),
            Format::Zip,
            b"a.zip",
            &Budget::new(limits()),
            &mut Got::default(),
        );
        assert!(matches!(r, Err(Stop::Corrupt(_))), "{r:?}");
    }

    #[test]
    fn a_false_end_record_after_the_zip_withholds_it() {
        let text = b"x";
        let mut crc = flate2::Crc::new();
        crc.update(text);
        let mut z = zip_one(b"s.log", 0, 0, text, crc.sum(), 1);
        let at = z.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        let mut fake = z[at..at + 22].to_vec();
        fake[16..20].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
        z.extend_from_slice(&fake);
        // the last end record is the false one; no fall-back to the one before it
        let r = visit(
            Src::Mem(&z),
            Format::Zip,
            b"a.zip",
            &Budget::new(limits()),
            &mut Got::default(),
        );
        assert!(matches!(r, Err(Stop::Corrupt(_))), "{r:?}");
    }

    #[test]
    fn truncated_and_hostile_tars_are_corrupt_not_panics() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(5000);
        h.set_mode(0o644);
        h.as_old_mut().name[..5].copy_from_slice(b"a.log");
        h.set_cksum();
        b.append(&h, &vec![b'x'; 5000][..]).unwrap();
        let t = b.into_inner().unwrap();
        for cut in [0, 100, 600, 3000] {
            let r = visit(
                Src::Mem(&t[..cut]),
                Format::Tar(super::super::Comp::None),
                b"a.tar",
                &Budget::new(limits()),
                &mut Got::default(),
            );
            assert!(matches!(r, Err(Stop::Corrupt(_))), "cut {cut}: {r:?}");
        }
        // a GNU long name that claims more than the reader takes into memory
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::GNULongName);
        h.set_size(1 << 40);
        h.set_cksum();
        let mut big = h.as_bytes().to_vec();
        big.extend_from_slice(&[b'n'; 2048]);
        let r = visit(
            Src::Mem(&big),
            Format::Tar(super::super::Comp::None),
            b"a.tar",
            &Budget::new(limits()),
            &mut Got::default(),
        );
        assert!(matches!(r, Err(Stop::Corrupt(_))), "{r:?}");
        // data after the end marker is handed over
        let mut t2 = t.clone();
        t2.extend_from_slice(b"trailing text");
        let mut got = Got::default();
        visit(
            Src::Mem(&t2),
            Format::Tar(super::super::Comp::None),
            b"a.tar",
            &Budget::new(limits()),
            &mut got,
        )
        .unwrap();
        assert!(got.outside.ends_with(b"trailing text"));
    }

    /// `z` with a zip64 end record and locator put before its end record; `tweak`
    /// changes the two before they go in.
    fn with_zip64(z: &[u8], tweak: impl Fn(&mut Vec<u8>, &mut Vec<u8>)) -> Vec<u8> {
        let at = z.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        let eocd = &z[at..];
        let mut rec = b"PK\x06\x06".to_vec();
        rec.extend_from_slice(&44u64.to_le_bytes());
        rec.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        for _ in 0..2 {
            rec.extend_from_slice(&le(eocd, 10, 2).to_le_bytes());
        }
        rec.extend_from_slice(&le(eocd, 12, 4).to_le_bytes());
        rec.extend_from_slice(&le(eocd, 16, 4).to_le_bytes());
        let mut loc = b"PK\x06\x07\0\0\0\0".to_vec();
        loc.extend_from_slice(&(at as u64).to_le_bytes());
        loc.extend_from_slice(&1u32.to_le_bytes());
        tweak(&mut rec, &mut loc);
        // the end record says its member count is in the zip64 record
        let mut eocd = eocd.to_vec();
        eocd[8..12].copy_from_slice(&[0xff; 4]);
        [&z[..at], &rec, &loc, &eocd[..]].concat()
    }

    #[test]
    fn a_zip64_locator_must_point_to_a_record_that_ends_where_it_starts() {
        let text = b"stored member\n";
        let mut crc = flate2::Crc::new();
        crc.update(text);
        let z = zip_one(b"s.log", 0, 0, text, crc.sum(), text.len() as u32);
        let read = |b: &[u8]| {
            let mut got = Got::default();
            let r = visit(
                Src::Mem(b),
                Format::Zip,
                b"a.zip",
                &Budget::new(limits()),
                &mut got,
            );
            r.map(|()| got)
        };
        let good = read(&with_zip64(&z, |_, _| {})).unwrap();
        assert_eq!(good.members[0].1, text);
        assert!(good.outside.is_empty(), "{:?}", good.outside);
        // the locator points before the record, so the record would hide 8 bytes
        let off = with_zip64(&z, |_, l| {
            let at = le(l, 8, 8) - 8;
            l[8..16].copy_from_slice(&at.to_le_bytes());
        });
        let r = read(&off).map(|g| (g.members.len(), g.outside));
        assert!(matches!(r, Err(Stop::Corrupt(_))), "{r:?}");
        // the record claims to run past the locator
        let long = with_zip64(&z, |r, _| r[4..12].copy_from_slice(&4096u64.to_le_bytes()));
        assert!(matches!(read(&long), Err(Stop::Corrupt(_))));
        // the locator points to no record at all
        let none = with_zip64(&z, |r, _| r[..4].copy_from_slice(b"PK\x06\x05"));
        assert!(matches!(read(&none), Err(Stop::Corrupt(_))));
    }

    #[test]
    fn a_zip64_zip_stored_last_in_another_is_read() {
        // the inner zip's end record and zip64 locator sit in the outer zip's last
        // 64 KiB, the locator pointing to where the record is in the inner zip; the
        // reader never looks past the outer zip's own end record, and neither do the
        // limits
        let text = b"stored member\n";
        let mut crc = flate2::Crc::new();
        crc.update(text);
        let inner = with_zip64(
            &zip_one(b"s.log", 0, 0, text, crc.sum(), text.len() as u32),
            |_, _| {},
        );
        let mut got = Got::default();
        visit(
            Src::Mem(&inner),
            Format::Zip,
            b"in.zip",
            &Budget::new(limits()),
            &mut got,
        )
        .unwrap();
        assert_eq!(got.members[0].1, text);
        let mut c = flate2::Crc::new();
        c.update(&inner);
        let outer = zip_one(b"in.zip", 0, 0, &inner, c.sum(), inner.len() as u32);
        let mut got = Got::default();
        visit(
            Src::Mem(&outer),
            Format::Zip,
            b"out.zip",
            &Budget::new(limits()),
            &mut got,
        )
        .unwrap();
        assert_eq!(got.members[0].1, inner);
        assert!(got.outside.is_empty(), "{:?}", got.outside);
    }

    #[test]
    fn an_empty_zip_stops_the_search_for_end_records() {
        // a false record before the real one claims more members than allowed; the
        // zip reader takes the empty archive's record and never looks further back
        let mut false_rec = b"PK\x05\x06\0\0\0\0".to_vec();
        false_rec.extend_from_slice(&[0x60, 0xea, 0x60, 0xea]);
        false_rec.extend_from_slice(&[0; 10]);
        let mut z = false_rec.clone();
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&[0; 12]);
        z.extend_from_slice(&22u32.to_le_bytes());
        z.extend_from_slice(&[0, 0]);
        let mut got = Got::default();
        visit(
            Src::Mem(&z),
            Format::Zip,
            b"a.zip",
            &Budget::new(limits()),
            &mut got,
        )
        .unwrap();
        assert!(got.members.is_empty());
        assert_eq!(got.outside, false_rec);
    }

    #[derive(Default)]
    struct Meta(Vec<u8>);

    impl Visitor for Meta {
        fn member(&mut self, _: &Member, _: &mut dyn Read) -> Res<()> {
            Ok(())
        }
        fn outside(&mut self, _: &mut dyn Read) -> Res<()> {
            Ok(())
        }
        fn stray_meta(&mut self, text: &[u8]) -> Res<()> {
            self.0.extend_from_slice(text);
            Ok(())
        }
        fn fields(&mut self, b: &[u8]) -> Res<()> {
            self.stray_meta(b)
        }
    }

    #[test]
    fn end_record_and_header_fields_no_reader_checks_are_searched() {
        let text = b"stored member\n";
        let mut crc = flate2::Crc::new();
        crc.update(text);
        let z = zip_one(b"s.log", 0, 0, text, crc.sum(), text.len() as u32);
        let seen = |b: &[u8]| {
            let mut m = Meta::default();
            visit(
                Src::Mem(b),
                Format::Zip,
                b"a.zip",
                &Budget::new(limits()),
                &mut m,
            )
            .unwrap();
            m.0
        };
        // the directory entry's external attributes, which no reader checks (every
        // field of the end record is now checked against the structure)
        let mut e = z.clone();
        let at = e.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        e[at + 38..at + 42].copy_from_slice(b"wx\0\0");
        assert!(seen(&e).windows(2).any(|w| w == b"wx"));
        // the local header's time and date, unlike the directory's
        let mut l = z.clone();
        l[10..14].copy_from_slice(b"WXYZ");
        assert!(seen(&l).windows(4).any(|w| w == b"WXYZ"));
        // a local header whose fields equal the directory's adds nothing to search
        let clean = seen(&z);
        assert!(
            !clean.windows(2).any(|w| w == b"WX" || w == b"wx"),
            "{clean:?}"
        );
    }
}
