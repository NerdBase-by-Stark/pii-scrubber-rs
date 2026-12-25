//! Writing a rewritten copy of a delivered tree, shared by `reconcile` and folder
//! `reverse` (spec 10, feature F9): the path guards, the per-file decision, the
//! `.dupN` rule for clashing names, and atomic writes with hashes. An archive of the
//! types of 9.5 is rewritten member by member into a new one of the same format
//! (`write_archive`, I-093, F9.6).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::encoding::{Classifier, Enc, Kind};
use crate::error::{Error, Result};
use crate::fsutil;
use crate::rewrite::{self, Lookup};
use crate::walk::{self, Item};

/// Check `IN` and `OUT` before anything is created (spec 10.2, F9.3): `IN` is an
/// existing folder, `OUT` does not exist or is an empty folder, they differ and
/// neither holds the other. Returns both resolved.
pub fn check_in_out(input: &Path, output: &Path) -> Result<(PathBuf, PathBuf)> {
    let inp = fsutil::resolve(input).map_err(|e| Error::io("cannot resolve", input, e))?;
    let out = fsutil::resolve(output).map_err(|e| Error::io("cannot resolve", output, e))?;
    if !inp.is_dir() {
        return Err(Error::Op(format!(
            "input is not an existing folder ({})",
            inp.display()
        )));
    }
    if fsutil::same_path(&inp, &out)
        || fsutil::is_within(&inp, &out)
        || fsutil::is_within(&out, &inp)
    {
        return Err(Error::Op(format!(
            "input and output must differ and must not be inside each other ({}, {})",
            inp.display(),
            out.display()
        )));
    }
    if out.exists() {
        if !out.is_dir() {
            return Err(Error::Op(format!(
                "output exists and is not a folder ({})",
                out.display()
            )));
        }
        let mut rd = fs::read_dir(&out).map_err(|e| Error::io("cannot read", &out, e))?;
        if rd.next().is_some() {
            return Err(Error::Op(format!(
                "output folder is not empty; give a new or empty folder ({})",
                out.display()
            )));
        }
    }
    Ok((inp, out))
}

/// What to do with one item of the input tree.
pub enum Content {
    Text(Enc),
    /// An archive of the types of spec 9.5, rewritten member by member.
    Archive(crate::archive::Format),
    /// Left out, with the reason code of spec 7.2 (or `symlink`).
    Left(&'static str),
}

/// How a path of the input or output tree is named in an error line: the folder the
/// operator typed as it is, and every value a check finds in the names below it shown as
/// its category (spec 2.4). The flag says whether the path is a file's. Callers build it
/// on `names::shown_below`.
pub type Show<'a> = &'a dyn Fn(&Path, bool) -> PathBuf;

/// The per-file decision: links and special files, types this build cannot open and
/// binary types are left out; an archive is rewritten member by member; otherwise the
/// content decides, by the rules of 8.3.
pub fn classify(item: &Item, show: Show) -> Result<Content> {
    let size = match item.kind {
        walk::Kind::Link => return Ok(Content::Left("symlink")),
        walk::Kind::Special => return Ok(Content::Left("no-extractor")),
        walk::Kind::OwnName => return Ok(Content::Left("name")),
        walk::Kind::File(n) => n,
    };
    let name = item
        .parts
        .last()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if crate::run::owner_of(&name) == Some("archive")
        && let Some(fmt) = crate::archive::format_of(name.as_bytes())
    {
        return Ok(Content::Archive(fmt));
    }
    if crate::run::owner_of(&name).is_some_and(|o| o != "structured")
        || crate::run::binary_ending(&name)
    {
        return Ok(Content::Left("no-extractor"));
    }
    let read_err = |e| Error::io("cannot read", &show(&item.path, true), e);
    let mut f = File::open(&item.path).map_err(read_err)?;
    let mut c = Classifier::new();
    let mut buf = vec![0u8; (1 << 20).min(size as usize + 1)];
    loop {
        crate::interrupt::check()?;
        let n = f.read(&mut buf).map_err(read_err)?;
        if n == 0 {
            break;
        }
        c.feed(&buf[..n]);
    }
    Ok(match c.finish() {
        Kind::Text(enc) => Content::Text(enc),
        Kind::Binary => Content::Left("no-extractor"),
        Kind::Undecodable => Content::Left("undecodable"),
    })
}

/// The output paths a run has given, for the clash rule of spec 8.5: two outputs clash
/// when their whole paths are the same, ignoring case, and also when one output's path is
/// a folder on the way to the other, because no file system holds a file and a folder of
/// one name.
#[derive(Default)]
pub struct Places {
    files: HashSet<Vec<u8>>,
    /// Every folder on the way to a file, and every folder given by itself.
    folders: HashSet<Vec<u8>>,
    /// Compare as Windows does whatever the platform: for paths inside an archive.
    everywhere: bool,
}

impl Places {
    /// For the members of one archive, which may be unpacked on any platform.
    pub fn in_archive() -> Places {
        Places {
            everywhere: true,
            ..Places::default()
        }
    }

    /// The key of a path (`fsutil::name_key_bytes`).
    pub fn key(&self, parts: &[Vec<u8>]) -> Vec<u8> {
        key(parts, self.everywhere)
    }

    pub fn add_file(&mut self, parts: &[Vec<u8>]) {
        self.files.insert(self.key(parts));
        self.add_folder(&parts[..parts.len().saturating_sub(1)]);
    }

    /// `parts` and every folder above it.
    pub fn add_folder(&mut self, parts: &[Vec<u8>]) {
        for n in (1..=parts.len()).rev() {
            if !self.folders.insert(self.key(&parts[..n])) {
                // its own folders were added with it
                break;
            }
        }
    }

    /// Which part of a new output's path clashes: a folder that is a file already given,
    /// else the last part.
    /// A folder given by itself (`is_dir`) may be one that holds a file already given.
    fn clash(
        &self,
        parts: &[Vec<u8>],
        is_dir: bool,
        also: &dyn Fn(&[Vec<u8>]) -> bool,
    ) -> Option<usize> {
        let last = parts.len().checked_sub(1)?;
        (0..last)
            .find(|&k| self.files.contains(&self.key(&parts[..=k])))
            .or_else(|| {
                let key = self.key(parts);
                let taken = self.files.contains(&key)
                    || !is_dir && self.folders.contains(&key)
                    || also(parts);
                taken.then_some(last)
            })
    }

    /// `parts` with the first free `.dupN` on each part that clashes; `None` when
    /// nothing does. `also` names further paths the new one may not have. A suffixed name
    /// may be too long for the platform: the caller checks what it gets. `fits` ends the
    /// search early for a path that can only get longer.
    pub fn free(
        &self,
        parts: &[Vec<u8>],
        is_dir: bool,
        also: &dyn Fn(&[Vec<u8>]) -> bool,
        fits: &dyn Fn(&[Vec<u8>]) -> bool,
    ) -> Option<Vec<Vec<u8>>> {
        let mut placed = parts.to_vec();
        let mut tries = vec![0usize; parts.len()];
        while let Some(k) = self.clash(&placed, is_dir, also) {
            tries[k] += 1;
            placed[k] = parts[k].clone();
            placed[k].extend_from_slice(format!(".dup{}", tries[k]).as_bytes());
            if !fits(&placed) {
                break;
            }
        }
        (placed != parts).then_some(placed)
    }
}

/// Output names already given, compared without regard to case (spec 8.5, F9.2),
/// folder by folder: a folder keeps the place it was first given for every file in
/// it, and a different source folder whose new name clashes gets `.dupN` itself, so
/// two folders are never merged.
/// A path as its parts, each a name in bytes.
type Parts = Vec<Vec<u8>>;

#[derive(Default)]
pub struct Names {
    /// Output path (`fsutil::name_key_bytes`) to the source path that holds it.
    taken: HashMap<Vec<u8>, Vec<Vec<u8>>>,
    /// Source folder to its output folder.
    dirs: HashMap<Vec<Vec<u8>>, Vec<Vec<u8>>>,
    /// For the members of one archive: compared as Windows compares names on every
    /// platform, and with no rule for one part (the archive's writer has its own).
    archive: bool,
}

/// The key a path is compared by; `everywhere` as in `Places`.
fn key(parts: &[Vec<u8>], everywhere: bool) -> Vec<u8> {
    let path = parts.join(&b'/');
    if everywhere {
        fsutil::name_key_bytes_as(&path, true)
    } else {
        fsutil::name_key_bytes(&path)
    }
}

impl Names {
    /// For the members of one archive, which may be unpacked on any platform.
    pub fn in_archive() -> Names {
        Names {
            archive: true,
            ..Names::default()
        }
    }

    /// Reserve a name that no file may take (the notice file).
    pub fn reserve(&mut self, parts: &[Vec<u8>]) {
        self.taken.insert(key(parts, self.archive), Vec::new());
    }

    /// Give the file at source path `src` its output path, from the new name of each
    /// part in `out`: unchanged, or with `.dup1`, `.dup2` on the part that clashes.
    /// Returns the place and whether any part was changed, or `None` when some part
    /// has no free name that fits (`osname::fits`); nothing is recorded then, and the
    /// caller leaves the file out with reason `name` (spec 8.5).
    pub fn place(&mut self, src: &[Vec<u8>], out: &[Vec<u8>]) -> Option<(Vec<Vec<u8>>, bool)> {
        self.place_as(src, out, false)
    }

    /// `place` for a file, or with `is_dir` for a folder that an archive holds an entry
    /// for: the files in it then go where it went.
    pub fn place_as(
        &mut self,
        src: &[Vec<u8>],
        out: &[Vec<u8>],
        is_dir: bool,
    ) -> Option<(Vec<Vec<u8>>, bool)> {
        let archive = self.archive;
        let fits = |p: &[u8]| archive || crate::osname::fits(p);
        let key = |p: &[Vec<u8>]| key(p, archive);
        let mut placed: Vec<Vec<u8>> = Vec::with_capacity(out.len());
        let mut moved = false;
        // recorded only once every part has a place; keys of different depth never
        // clash (a part holds no `/`), so the pending ones need no lookup. A file and a
        // folder share one table, so a file named like a folder, or the other way
        // round, clashes like two files do
        let mut taken: Vec<(Vec<u8>, Parts)> = Vec::new();
        let mut dirs: Vec<(Parts, Parts)> = Vec::new();
        for (k, name) in out.iter().enumerate() {
            let sp = src[..=k].to_vec();
            let folder = is_dir || k + 1 < src.len();
            if folder && let Some(p) = self.dirs.get(&sp) {
                placed = p.clone();
                continue;
            }
            if !fits(name) {
                return None;
            }
            placed.push(name.clone());
            for n in 1.. {
                if !self.taken.contains_key(&key(&placed)) {
                    break;
                }
                let mut cand = name.clone();
                cand.extend_from_slice(format!(".dup{n}").as_bytes());
                if !fits(&cand) {
                    return None;
                }
                *placed.last_mut().expect("a name") = cand;
                moved = true;
            }
            taken.push((key(&placed), sp.clone()));
            if folder {
                dirs.push((sp, placed.clone()));
            }
        }
        self.taken.extend(taken);
        self.dirs.extend(dirs);
        Some((placed, moved))
    }
}

pub fn hex(d: impl AsRef<[u8]>) -> String {
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

struct HashRead<'a, R: Read> {
    inner: R,
    h: &'a mut Sha256,
}

impl<R: Read> Read for HashRead<'_, R> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(b)?;
        self.h.update(&b[..n]);
        Ok(n)
    }
}

struct HashWrite<'a> {
    inner: &'a mut dyn Write,
    h: &'a mut Sha256,
}

impl Write for HashWrite<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(b)?;
        self.h.update(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// One rewritten file.
pub struct Written {
    pub replaced: usize,
    pub src_sha: String,
    pub out_sha: String,
}

/// Why one file could not be written.
pub enum WriteFail {
    /// The file is left out with this reason; nothing of it was written.
    Left(&'static str),
    Stop(Error),
}

/// Rewrite the tokens of `src` into `dst`, atomically: the file is complete or absent.
/// `private` creates it 0600. Folders on the way are created (0700 when private).
pub fn write_rewritten(
    src: &Path,
    enc: Enc,
    dst: &Path,
    private: bool,
    look: &dyn Lookup,
    braces: bool,
    show: Show,
) -> std::result::Result<Written, WriteFail> {
    let read_err = |e| WriteFail::Stop(Error::io("cannot read", &show(src, true), e));
    let existed = make_parent(dst, private, show)?;
    let left = |why| leave(dst, &existed, why);
    let f = File::open(src).map_err(read_err)?;
    let (mut hs, mut ho) = (Sha256::new(), Sha256::new());
    let mut fail = None;
    let mut replaced = 0;
    let res = fsutil::write_atomic_short(dst, private, false, |w| {
        let mut r = HashRead {
            inner: f,
            h: &mut hs,
        };
        let mut sink = HashWrite {
            inner: w,
            h: &mut ho,
        };
        let name = src.file_name().unwrap_or_default().to_string_lossy();
        match rewrite::rewrite_stream(&mut r, enc, look, braces, &name, &mut sink) {
            Ok(n) => {
                replaced = n;
                Ok(())
            }
            Err(e) => {
                let msg = std::io::Error::other("stopped");
                fail = Some(e);
                Err(msg)
            }
        }
    });
    match (res, fail) {
        (Ok(()), _) => Ok(Written {
            replaced,
            src_sha: hex(hs.finalize()),
            out_sha: hex(ho.finalize()),
        }),
        (Err(_), Some(rewrite::Fail::Undecodable)) => left("undecodable"),
        (Err(_), Some(rewrite::Fail::Unencodable)) => left("unencodable"),
        (Err(_), Some(rewrite::Fail::Stop(e))) => Err(WriteFail::Stop(e)),
        (Err(_), Some(rewrite::Fail::Read(e))) => Err(read_err(e)),
        (Err(e), None) if too_long(&e) => left("name"),
        (Err(_), Some(rewrite::Fail::Write(e))) | (Err(e), None) => Err(WriteFail::Stop(
            Error::io("cannot write", &show(dst, true), e),
        )),
    }
}

/// Create the folders on the way to `dst` (0700 when private). Returns the nearest
/// folder that already existed, so that a file left out can take away the empty
/// folders made for it below that.
fn make_parent(
    dst: &Path,
    private: bool,
    show: Show,
) -> std::result::Result<Option<PathBuf>, WriteFail> {
    let existed = dst
        .parent()
        .and_then(|p| p.ancestors().find(|a| a.is_dir()))
        .map(Path::to_path_buf);
    if let Some(parent) = dst.parent() {
        let made = if private {
            // inside OUT, which `reverse` made private before writing anything
            fsutil::private_subdir(parent)
        } else {
            fs::create_dir_all(parent)
        };
        match made {
            Ok(()) => {}
            // a name the file system refuses leaves this one file out (spec 8.5)
            Err(e) if too_long(&e) => {
                leave::<()>(dst, &existed, "name")?;
            }
            Err(e) => {
                return Err(WriteFail::Stop(Error::io(
                    "cannot create an output folder",
                    &show(parent, false),
                    e,
                )));
            }
        }
    }
    Ok(existed)
}

/// Leave `dst` out with reason `why`, taking away the empty folders made for it.
fn leave<T>(
    dst: &Path,
    existed: &Option<PathBuf>,
    why: &'static str,
) -> std::result::Result<T, WriteFail> {
    if let (Some(parent), Some(existed)) = (dst.parent(), existed) {
        for d in parent.ancestors().take_while(|d| *d != existed.as_path()) {
            if fs::remove_dir(d).is_err() {
                break;
            }
        }
    }
    Err(WriteFail::Left(why))
}

/// A private scratch folder for archive members, removed when it goes out of scope
/// (on every exit path, an error included).
pub struct Scratch(pub crate::archive::check::Spill);

impl Scratch {
    /// A new folder that must not exist yet, inside `parent`.
    pub fn new_in(parent: &Path) -> Scratch {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        Scratch(crate::archive::check::Spill::fresh(parent.join(format!(
            ".piiscrub-rewrite-{}-{nanos}",
            std::process::id()
        ))))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.0.clear();
    }
}

/// How the members of an archive are rewritten: `name` for each part of a member
/// name or link target, and the token lookup for text members (`braces` also
/// rewrites `{TOKEN}`). Counts the tokens replaced in text members.
pub struct MemberRewrite<'a> {
    pub name: &'a dyn Fn(&[u8]) -> Vec<u8>,
    pub look: &'a dyn Lookup,
    pub braces: bool,
    pub replaced: usize,
    /// For the archive's own paths in an error line.
    pub show: Show<'a>,
}

impl crate::archive::rewrite::Rewrite for MemberRewrite<'_> {
    fn name_part(&mut self, part: &[u8]) -> Vec<u8> {
        (self.name)(part)
    }

    fn text(
        &mut self,
        name: &[u8],
        data: crate::scrub::Source,
        enc: Enc,
        out: &mut dyn Write,
    ) -> Result<Option<&'static str>> {
        let mut r: Box<dyn Read> = match data {
            crate::scrub::Source::Bytes(b) => Box::new(b),
            crate::scrub::Source::File(p) => {
                Box::new(File::open(p).map_err(|e| Error::io("cannot read", p, e))?)
            }
            crate::scrub::Source::Open(f) => {
                f().map_err(|e| Error::Op(format!("cannot read an archive member: {e}")))?
            }
        };
        let name = String::from_utf8_lossy(name);
        match rewrite::rewrite_stream(&mut r, enc, self.look, self.braces, &name, out) {
            Ok(n) => {
                self.replaced += n;
                Ok(None)
            }
            Err(rewrite::Fail::Undecodable) => Ok(Some("undecodable")),
            Err(rewrite::Fail::Unencodable) => Ok(Some("unencodable")),
            Err(rewrite::Fail::Stop(e)) => Err(e),
            Err(rewrite::Fail::Read(e)) => {
                Err(Error::Op(format!("cannot read an archive member: {e}")))
            }
            Err(rewrite::Fail::Write(e)) => Err(Error::Op(format!(
                "cannot write a rewritten archive member: {e}"
            ))),
        }
    }
}

/// One rewritten archive: the file's hashes and token count, and the members left out
/// of it (name as stored, a nested member as `inner!member`, with the reason).
pub struct ArchiveWritten {
    pub written: Written,
    pub left_out: Vec<(Vec<u8>, &'static str)>,
    /// Members written under a `.dupN` name: the name as stored, and as written.
    pub moved: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Rewrite the archive `src`, whose file name is `name`, into `dst` member by member
/// (spec 9.5, I-093, F9.6), atomically: the new archive is built in the private
/// scratch folder, then copied into place under a temporary name and renamed. An
/// archive that cannot be read (corrupt or ambiguous, encrypted, over a limit) is left
/// out whole with that reason; members that cannot be rewritten are left out and
/// listed. `private` creates the file 0600.
pub fn write_archive(
    src: &Path,
    name: &[u8],
    dst: &Path,
    private: bool,
    limits: crate::archive::Limits,
    scratch: &mut Scratch,
    f: &mut MemberRewrite,
) -> std::result::Result<ArchiveWritten, WriteFail> {
    use crate::archive::read::Stop;
    let show = f.show;
    let read_err = |e| WriteFail::Stop(Error::io("cannot read", &show(src, true), e));
    let spill = &mut scratch.0;
    let (tmp, file) = spill.file().map_err(|e| {
        WriteFail::Stop(Error::io("cannot write a scratch file in", spill.dir(), e))
    })?;
    drop(file);
    let _ = fs::remove_file(&tmp);
    let r = crate::archive::rewrite::rewrite(src, name, &tmp, limits, spill, f);
    let done = match r {
        Ok(d) => d,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return match e {
                Stop::Run(e) => Err(WriteFail::Stop(e)),
                Stop::Source(e) => Err(read_err(e)),
                Stop::Encrypted => Err(WriteFail::Left("encrypted")),
                Stop::Limit(_) => Err(WriteFail::Left("limit")),
                Stop::Corrupt(_) => Err(WriteFail::Left("extract-failed")),
            };
        }
    };
    let res = (|| {
        let existed = make_parent(dst, private, show)?;
        let src_sha = hash_of(src).map_err(read_err)?;
        let built =
            File::open(&tmp).map_err(|e| WriteFail::Stop(Error::io("cannot read", &tmp, e)))?;
        let mut ho = Sha256::new();
        let res = fsutil::write_atomic_short(dst, private, false, |w| {
            let mut r = HashRead {
                inner: built,
                h: &mut ho,
            };
            std::io::copy(&mut r, w).map(|_| ())
        });
        match res {
            Ok(()) => Ok(ArchiveWritten {
                written: Written {
                    replaced: f.replaced,
                    src_sha,
                    out_sha: hex(ho.finalize()),
                },
                left_out: done.left_out,
                moved: done.moved,
            }),
            Err(e) if too_long(&e) => leave(dst, &existed, "name"),
            Err(e) => Err(WriteFail::Stop(Error::io(
                "cannot write",
                &show(dst, true),
                e,
            ))),
        }
    })();
    let _ = fs::remove_file(&tmp);
    res
}

fn hash_of(p: &Path) -> std::io::Result<String> {
    let mut h = Sha256::new();
    let mut r = HashRead {
        inner: File::open(p)?,
        h: &mut h,
    };
    std::io::copy(&mut r, &mut std::io::sink())?;
    Ok(hex(h.finalize()))
}

/// The file system refused a name or path as too long (`ENAMETOOLONG`).
fn too_long(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::InvalidFilename
}

/// The path of output `parts` under `base`.
pub fn path_of(base: &Path, parts: &[Vec<u8>]) -> PathBuf {
    let mut p = base.to_path_buf();
    for part in parts {
        p.push(os_string(part));
    }
    p
}

#[cfg(unix)]
fn os_string(b: &[u8]) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(b.to_vec())
}

#[cfg(not(unix))]
fn os_string(b: &[u8]) -> std::ffi::OsString {
    crate::osname::from_bytes(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pystr::PyStr;

    struct NoTokens;
    impl Lookup for NoTokens {
        fn longest(&self) -> usize {
            0
        }
        fn get(&self, _: &str) -> Option<&PyStr> {
            None
        }
    }

    fn parts(p: &[&[u8]]) -> Vec<Vec<u8>> {
        p.iter().map(|x| x.to_vec()).collect()
    }

    #[test]
    fn place_gives_dup_names_within_name_max_and_records_nothing_it_cannot_place() {
        let mut n = Names::default();
        let a = vec![b'A'; 250];
        let low = vec![b'a'; 250];
        let p = parts(&[b"d", &a]);
        assert_eq!(n.place(&p, &p), Some((p.clone(), false)));
        // `.dup1` still fits in 255 bytes
        let q = parts(&[b"d", &low]);
        let mut dup = low.clone();
        dup.extend_from_slice(b".dup1");
        assert_eq!(n.place(&q, &q), Some((parts(&[b"d", &dup]), true)));
        // a 255 byte name that clashes has no free name
        let big = vec![b'B'; 255];
        let big_low = vec![b'b'; 255];
        let r = parts(&[b"x", &big]);
        assert_eq!(n.place(&r, &r).map(|x| x.1), Some(false));
        assert_eq!(
            n.place(&parts(&[b"x", &big_low]), &parts(&[b"x", &big_low])),
            None
        );
        // a file that cannot be placed records nothing: the folder `q` it would have
        // opened is still free for another source folder
        let over = vec![b'c'; 256];
        assert_eq!(
            n.place(&parts(&[b"q", &over]), &parts(&[b"q", &over])),
            None
        );
        let t = parts(&[b"Q", b"f"]);
        assert_eq!(
            n.place(&t, &parts(&[b"q", b"f"])),
            Some((parts(&[b"q", b"f"]), false))
        );
        // a name over the limit is never placed
        let over = parts(&[&vec![b'c'; 256]]);
        assert_eq!(n.place(&over, &over), None);
    }

    #[test]
    fn a_file_and_a_folder_of_one_name_clash_in_either_order() {
        // routed item 2 (a), for `reconcile` and folder `reverse`
        let file = parts(&[b"192.0.2.1"]);
        let inside = parts(&[b"{IP_1}", b"a.log"]);
        let second = parts(&[b"{IP_1}", b"b.log"]);
        let one = parts(&[b"{IP_1}"]);
        let mut n = Names::default();
        assert_eq!(n.place(&file, &one), Some((one.clone(), false)));
        assert_eq!(
            n.place(&inside, &inside),
            Some((parts(&[b"{IP_1}.dup1", b"a.log"]), true))
        );
        // the folder keeps its new name for every file in it
        assert_eq!(
            n.place(&second, &second).map(|p| p.0),
            Some(parts(&[b"{IP_1}.dup1", b"b.log"]))
        );
        let mut n = Names::default();
        assert_eq!(n.place(&inside, &inside).map(|p| p.1), Some(false));
        assert_eq!(n.place(&file, &one), Some((parts(&[b"{IP_1}.dup1"]), true)));
    }

    #[test]
    fn places_gives_dup_names_to_files_and_folders_that_meet() {
        let none = |_: &[Vec<u8>]| false;
        let any = |_: &[Vec<u8>]| true;
        let mut p = Places::default();
        p.add_file(&parts(&[b"d", b"a.log"]));
        // the same path in another case, a folder where a file is, a file where a folder is
        for (new, want) in [
            (parts(&[b"D", b"A.LOG"]), parts(&[b"D", b"A.LOG.dup1"])),
            (
                parts(&[b"d", b"a.log", b"x"]),
                parts(&[b"d", b"a.log.dup1", b"x"]),
            ),
            (parts(&[b"D"]), parts(&[b"D.dup1"])),
        ] {
            assert_eq!(p.free(&new, false, &none, &any), Some(want));
        }
        assert_eq!(p.free(&parts(&[b"d", b"b.log"]), false, &none, &any), None);
        assert_eq!(p.free(&parts(&[b"e", b"a.log"]), false, &none, &any), None);
        // suffixed names that are taken too
        p.add_file(&parts(&[b"d", b"a.log.dup1", b"x"]));
        assert_eq!(
            p.free(&parts(&[b"d", b"a.log"]), false, &none, &any),
            Some(parts(&[b"d", b"a.log.dup2"]))
        );
        assert_eq!(
            p.free(&parts(&[b"d", b"a.log", b"x"]), false, &none, &any),
            Some(parts(&[b"d", b"a.log.dup1", b"x.dup1"]))
        );
        // a name refused for another reason, and a search that cannot succeed
        let taken = |q: &[Vec<u8>]| q == parts(&[b"n"]);
        assert_eq!(
            p.free(&parts(&[b"n"]), false, &taken, &any),
            Some(parts(&[b"n.dup1"]))
        );
        assert_eq!(
            p.free(&parts(&[b"n"]), false, &any, &none),
            Some(parts(&[b"n.dup1"]))
        );
        // inside an archive names are compared as Windows compares them on any platform
        let mut p = Places::in_archive();
        p.add_file(&parts(&["\u{17f}.log".as_bytes()]));
        assert_eq!(
            p.free(&parts(&[b"S.log"]), false, &none, &any),
            Some(parts(&[b"S.log.dup1"]))
        );
        // a folder given by itself may already hold a file, but may not be one
        p.add_file(&parts(&[b"d", b"x"]));
        assert_eq!(p.free(&parts(&[b"d"]), true, &none, &any), None);
        assert_eq!(
            p.free(&parts(&[b"d", b"x"]), true, &none, &any),
            Some(parts(&[b"d", b"x.dup1"]))
        );
    }

    #[test]
    fn a_name_the_file_system_refuses_leaves_the_file_out_and_no_empty_folder() {
        let d = std::env::temp_dir().join(format!("piiscrub-outtree-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let src = d.join("src.txt");
        fs::write(&src, b"text\n").unwrap();
        let out = d.join("out");
        fs::create_dir_all(&out).unwrap();
        let long = "n".repeat(300);
        let as_is = |p: &Path, _| p.to_path_buf();
        // as a file name: the rename is refused
        let r = write_rewritten(
            &src,
            Enc::Utf8,
            &out.join("sub").join(&long),
            false,
            &NoTokens,
            false,
            &as_is,
        );
        assert!(matches!(r, Err(WriteFail::Left("name"))));
        // as a folder name: creating the folder is refused
        let r = write_rewritten(
            &src,
            Enc::Utf8,
            &out.join(&long).join("f.txt"),
            true,
            &NoTokens,
            false,
            &as_is,
        );
        assert!(matches!(r, Err(WriteFail::Left("name"))));
        assert_eq!(
            fs::read_dir(&out).unwrap().count(),
            0,
            "a folder or temporary file was left"
        );
        // a name of 255 bytes is written, with no temporary file left beside it
        let ok = "m".repeat(255);
        let r = write_rewritten(
            &src,
            Enc::Utf8,
            &out.join(&ok),
            false,
            &NoTokens,
            false,
            &as_is,
        );
        assert!(matches!(r, Ok(Written { replaced: 0, .. })));
        assert_eq!(fs::read(out.join(&ok)).unwrap(), b"text\n");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
        fs::remove_dir_all(&d).unwrap();
    }
}
