//! Rewriting a repacked archive member by member into a new one of the same format:
//! names and link targets part by part, text members through a text rewrite, nested
//! archives the same way to the depth limit. This is the repack path `reconcile` uses
//! to rewrite superseded tokens inside archives (I-093, spec 10.2) and folder `reverse`
//! uses to restore values inside archives (F9.6); both commands arrive with chunk C2,
//! so this chunk delivers the archive side and its tests.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use super::check::{Held, Spill, classify, hold};
use super::read::{self, Budget, Kind, Member, Res, Src, Stop, Visitor};
use super::write::{NAME_MAX, Writer, zip_name_fits};
use super::{Format, Limits, Links, format_of, name_parts, unsafe_link, unsafe_name};
use crate::encoding::Enc;
use crate::error::{Error, Result};
use crate::outtree::Names;
use crate::scrub::Source;

/// What a rewrite does to names and text.
pub trait Rewrite {
    /// One part of a member name or link target.
    fn name_part(&mut self, part: &[u8]) -> Vec<u8>;
    /// A text member named `name` in encoding `enc`, written to `out` in the same encoding. Returns
    /// the reason when the member is to be left out instead (for example a value that
    /// cannot be written in the member's encoding).
    fn text(
        &mut self,
        name: &[u8],
        data: Source,
        enc: Enc,
        out: &mut dyn Write,
    ) -> Result<Option<&'static str>>;
}

/// The members a rewrite left out, by their name as stored, with the reason.
#[derive(Debug, Default)]
pub struct Rewritten {
    pub left_out: Vec<(Vec<u8>, &'static str)>,
    /// The members written under a `.dupN` name because another member's new name is
    /// the same (spec 8.5): the name as stored, and as written.
    pub moved: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Rewrite the archive at `src`, whose file name is `name`, into `dst`. Members that
/// are not text, unsafe, or of a type no rewrite reads are left out and listed. The
/// archive itself failing to read (corrupt, encrypted, over a limit) is the `Stop`;
/// the source file itself failing to read is `Stop::Source`, which the caller reports
/// as an operational error naming the file as the run shows it.
pub fn rewrite(
    src: &Path,
    name: &[u8],
    dst: &Path,
    limits: Limits,
    spill: &mut Spill,
    f: &mut dyn Rewrite,
) -> Res<Rewritten> {
    let fmt = format_of(name).ok_or_else(|| Stop::Corrupt("not an archive name".into()))?;
    let budget = Budget::new(limits);
    let mut out = Rewritten::default();
    let r = rewrite_at(
        Src::File(src),
        fmt,
        name,
        dst,
        1,
        &budget,
        spill,
        f,
        &mut out,
    );
    if r.is_err() {
        let _ = fs::remove_file(dst);
    }
    r.map(|_| out)
}

fn run_err(e: io::Error) -> Stop {
    Stop::Run(Error::Op(format!("cannot write a rewritten archive: {e}")))
}

#[allow(clippy::too_many_arguments)]
fn rewrite_at(
    src: Src,
    fmt: Format,
    name: &[u8],
    dst: &Path,
    depth: u64,
    budget: &Budget,
    spill: &mut Spill,
    f: &mut dyn Rewrite,
    out: &mut Rewritten,
) -> Res<()> {
    let w = Writer::create(dst, fmt).map_err(run_err)?;
    let mut v = Rewriter {
        w: Some(w),
        depth,
        budget,
        spill,
        f,
        out,
        single: matches!(fmt, Format::Single(_)),
        links: Links::default(),
        out_links: Links::default(),
        names: Names::in_archive(),
        zip: matches!(fmt, Format::Zip),
    };
    read::visit(src, fmt, name, budget, &mut v)?;
    v.w.take().expect("writer").finish().map_err(run_err)
}

struct Rewriter<'r> {
    w: Option<Writer>,
    depth: u64,
    budget: &'r Budget,
    spill: &'r mut Spill,
    f: &'r mut dyn Rewrite,
    out: &'r mut Rewritten,
    single: bool,
    links: Links,
    /// The links written, by their new names: rewriting can make two names meet.
    out_links: Links,
    /// The names written: rewriting can also make two members meet.
    names: Names,
    zip: bool,
}

impl Rewriter<'_> {
    fn rename(&mut self, n: &[u8]) -> Vec<u8> {
        name_parts(n)
            .iter()
            .map(|p| self.f.name_part(p))
            .collect::<Vec<_>>()
            .join(&b'/')
    }

    fn left(&mut self, m: &Member, why: &'static str) -> Res<()> {
        self.out.left_out.push((m.name.clone(), why));
        Ok(())
    }

    /// Put the rewritten data of member `m` in the new archive from a scratch file.
    fn add(&mut self, m: &Member, new_name: &[u8], p: &Path) -> Res<()> {
        let w = self.w.as_mut().expect("writer");
        let mut file = File::open(p).map_err(run_err)?;
        let size = file.metadata().map_err(run_err)?.len();
        w.file(new_name, &m.times, size, &mut file).map_err(run_err)
    }

    fn scratch(&mut self) -> Res<(PathBuf, crate::fsutil::Guarded)> {
        self.spill.file().map_err(run_err)
    }
}

impl Visitor for Rewriter<'_> {
    fn member(&mut self, m: &Member, data: &mut dyn Read) -> Res<()> {
        if !self.single && (unsafe_name(&m.name) || self.links.under(&m.name)) {
            return self.left(m, "unsafe-member");
        }
        let new_name = if self.single {
            Vec::new()
        } else {
            self.rename(&m.name)
        };
        if !self.single && self.out_links.under(&new_name) {
            return self.left(m, "unsafe-member");
        }
        let is_dir = m.kind == Kind::Dir;
        // a member that is left out for its kind or its link takes no name; one left
        // out for its content does, which at worst gives another a `.dupN` it could do
        // without
        let refused = match &m.kind {
            Kind::Symlink(t) => unsafe_link(t, &m.name, false),
            Kind::Hardlink(t) => unsafe_link(t, &m.name, true),
            Kind::Special | Kind::Other => true,
            Kind::Dir | Kind::File => false,
        };
        let new_name = if self.single || refused {
            new_name
        } else {
            let placed = self
                .names
                .place_as(&name_parts(&m.name), &name_parts(&new_name), is_dir);
            let Some((parts, moved)) = placed else {
                return self.left(m, "name");
            };
            let placed = parts.join(&b'/');
            let fits = if self.zip {
                zip_name_fits(&placed, is_dir, true)
            } else {
                placed.len() <= NAME_MAX
            };
            if placed != m.name && !fits {
                return self.left(m, "name");
            }
            if self.out_links.under(&placed) {
                return self.left(m, "unsafe-member");
            }
            if moved {
                self.out.moved.push((m.name.clone(), placed.clone()));
            }
            placed
        };
        match &m.kind {
            Kind::Dir => {
                let w = self.w.as_mut().expect("writer");
                return w.dir(&new_name, &m.times).map_err(run_err);
            }
            Kind::Symlink(t) | Kind::Hardlink(t) => {
                let hard = matches!(m.kind, Kind::Hardlink(_));
                if unsafe_link(t, &m.name, hard) {
                    return self.left(m, "unsafe-member");
                }
                // only a link that is written can lead a later member astray
                self.links.add(&m.name);
                self.out_links.add(&new_name);
                let target = self.rename(t);
                let w = self.w.as_mut().expect("writer");
                return w.link(&new_name, &target, hard, &m.times).map_err(run_err);
            }
            Kind::Special => return self.left(m, "unsafe-member"),
            Kind::Other => return self.left(m, "extract-failed"),
            Kind::File => {}
        }
        let held = hold(data, self.spill)?;
        let (p, _) = self.scratch()?;
        // `None`: the member is written; `Some(why)`: it is left out
        let r = (|| -> Res<Option<&'static str>> {
            if let Some(fmt) = format_of(&m.name) {
                if self.depth >= self.budget.limits.max_depth {
                    return Err(Stop::Limit("archives nested too deep (max_depth)".into()));
                }
                let mut sub = Rewritten::default();
                let r = rewrite_at(
                    held.src(),
                    fmt,
                    &m.name,
                    &p,
                    self.depth + 1,
                    self.budget,
                    self.spill,
                    self.f,
                    &mut sub,
                );
                return match r {
                    Ok(()) => {
                        let prefix = |n: Vec<u8>| [&m.name[..], b"!", &n[..]].concat();
                        self.out
                            .left_out
                            .extend(sub.left_out.into_iter().map(|(n, w)| (prefix(n), w)));
                        let new_prefix = |n: Vec<u8>| [&new_name[..], b"!", &n[..]].concat();
                        self.out.moved.extend(
                            sub.moved
                                .into_iter()
                                .map(|(a, b)| (prefix(a), new_prefix(b))),
                        );
                        Ok(None)
                    }
                    Err(Stop::Corrupt(_)) => Ok(Some("extract-failed")),
                    Err(e) => Err(e),
                };
            }
            match classify(&held).map_err(Stop::Run)? {
                crate::encoding::Kind::Text(enc) => {
                    let mut file = crate::fsutil::create(&p, true).map_err(run_err)?;
                    let why = self.f.text(&m.name, held.source(), enc, &mut file)?;
                    file.flush().map_err(run_err)?;
                    Ok(why)
                }
                crate::encoding::Kind::Undecodable => Ok(Some("undecodable")),
                crate::encoding::Kind::Binary => Ok(Some("no-extractor")),
            }
        })();
        let res = match r {
            Ok(None) => self.add(m, &new_name, &p),
            Ok(Some(why)) => self.left(m, why),
            Err(e) => Err(e),
        };
        let _ = fs::remove_file(&p);
        Held::drop_file(held);
        res
    }

    fn outside(&mut self, data: &mut dyn Read) -> Res<()> {
        io::copy(data, &mut io::sink())
            .map(|_| ())
            .map_err(read::stop_of)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Comp;
    use super::super::read::Times;
    use super::*;

    /// Restores `{T1}`/`<T1>` to `value`, as reverse would.
    struct Restore;

    impl Rewrite for Restore {
        fn name_part(&mut self, part: &[u8]) -> Vec<u8> {
            String::from_utf8_lossy(part)
                .replace("{T1}", "value-one")
                .into_bytes()
        }
        fn text(
            &mut self,
            _name: &[u8],
            data: Source,
            _enc: Enc,
            out: &mut dyn Write,
        ) -> Result<Option<&'static str>> {
            let mut s = Vec::new();
            match data {
                Source::Bytes(b) => s.extend_from_slice(b),
                Source::File(p) => s = fs::read(p).map_err(|e| Error::io("read", p, e))?,
                Source::Open(f) => {
                    f().and_then(|mut r| r.read_to_end(&mut s))
                        .map_err(|e| Error::Op(e.to_string()))?;
                }
            }
            let t = String::from_utf8_lossy(&s).replace("<T1>", "value-one");
            out.write_all(t.as_bytes())
                .map_err(|e| Error::Op(e.to_string()))?;
            Ok(None)
        }
    }

    #[test]
    fn names_and_text_are_rewritten_inside_nested_archives() {
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/unit-tmp/archive_rewrite");
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let t = Times::default();
        let inner = d.join("inner.tar.gz");
        let mut w = Writer::create(&inner, Format::Tar(Comp::Gz)).unwrap();
        w.file(b"dir-{T1}/x.log", &t, 9, &mut &b"was <T1>\n"[..])
            .unwrap();
        w.link(b"l", b"dir-{T1}/x.log", false, &t).unwrap();
        w.finish().unwrap();
        let outer = d.join("outer.zip");
        let mut w = Writer::create(&outer, Format::Zip).unwrap();
        let data = fs::read(&inner).unwrap();
        w.file(b"inner.tar.gz", &t, data.len() as u64, &mut &data[..])
            .unwrap();
        w.file(b"pic.png", &t, 5, &mut &b"\x89PNG\x00"[..]).unwrap();
        w.finish().unwrap();
        let limits = Limits {
            max_out_bytes: 1 << 30,
            max_depth: 3,
            max_members: 100,
        };
        let mut spill = Spill::new(d.join("spill"));
        let dst = d.join("out.zip");
        let r = rewrite(&outer, b"outer.zip", &dst, limits, &mut spill, &mut Restore).unwrap();
        assert_eq!(r.left_out, vec![(b"pic.png".to_vec(), "no-extractor")]);
        let z = fs::read(&dst).unwrap();
        let mut zip = zip::ZipArchive::new(io::Cursor::new(z)).unwrap();
        assert_eq!(zip.len(), 1);
        let mut nested = Vec::new();
        zip.by_index(0).unwrap().read_to_end(&mut nested).unwrap();
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(&nested[..]));
        let mut seen = Vec::new();
        for e in tar.entries().unwrap() {
            let mut e = e.unwrap();
            let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
            let link = e
                .link_name_bytes()
                .map(|l| String::from_utf8_lossy(&l).into_owned());
            let mut body = String::new();
            e.read_to_string(&mut body).unwrap();
            seen.push((name, link, body));
        }
        assert_eq!(
            seen[0],
            ("dir-value-one/x.log".into(), None, "was value-one\n".into())
        );
        assert_eq!(seen[1].1.as_deref(), Some("dir-value-one/x.log"));
    }
}
