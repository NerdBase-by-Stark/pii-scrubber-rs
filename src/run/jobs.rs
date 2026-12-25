//! What a worker of `--jobs` does for one item (feature F12): the reading and the
//! looking, never a token, a file or a message. A job is made from the item's record
//! alone and holds copies, so nothing the run changes meanwhile reaches a worker. It
//! reads only the item's own source or staged output, which only the item's own turn
//! ever writes, and that comes after the job.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{check_output, hex, mk_engine};
use crate::encoding::{self, Classifier, Enc, Kind};
use crate::engine::KnownSet;
use crate::error::Result;
use crate::fault;
use crate::interrupt;
use crate::scrub::{self, BLOCK_BYTES, Fail, Mode, Planned, Scratch, Source, Step};
use crate::setup::Prepared;
use crate::verify::Findings;

use super::pool::{self, Feed, Outbox};

/// The feed of one item.
pub(super) type ItemFeed = Feed<Found>;
pub(super) type Pool = pool::Pool<Job, Found>;

#[derive(Clone, PartialEq, Debug)]
pub(super) struct Job {
    /// The file to read.
    pub path: PathBuf,
    /// The `dns` setting of the item's engines (`Rec::dns`).
    pub dns: Option<u16>,
    pub task: Task,
}

#[derive(Clone, PartialEq, Debug)]
pub(super) enum Task {
    /// Pass one of a plain text file of this size: read it, tell what it is, and find
    /// what the detectors see.
    First { size: u64 },
    /// A source read before, looked through again: with the detectors alone, or for a
    /// text with escapes with every value the round knows as well (R36).
    Rebuild { enc: Enc, known: bool },
    /// A round's look at a staged output, with every value the round knows.
    Round {
        enc: Enc,
        /// Check it first, and stop there when nothing is left to correct.
        check: Option<OutputView>,
        /// Then plan its correction.
        correct: bool,
    },
}

/// How a check names and reads a staged output (`check_output`).
#[derive(Clone, PartialEq, Debug)]
pub(super) struct OutputView {
    /// The item's source path parts, for an error message.
    pub parts: Vec<Vec<u8>>,
    pub name: String,
}

/// What a worker reports, in this order; each kind of job leaves out what it does not do.
pub(super) enum Found {
    /// The source file's kind and SHA-256.
    Source(std::result::Result<(Kind, String), Fail>),
    /// The findings of the check.
    Checked(Result<Findings>),
    /// The scrub, as `scrub::replay` takes it.
    Scrub(Planned),
}

/// Is a source file of this size read into memory, or streamed twice?
pub(super) fn is_small(size: u64) -> bool {
    size <= BLOCK_BYTES as u64
}

/// Read a source file to its end: its kind and SHA-256. With `keep` its bytes are left
/// in `data`.
pub(super) fn read_source(
    path: &Path,
    keep: bool,
    data: &mut Vec<u8>,
) -> std::result::Result<(Kind, String), Fail> {
    let mut f = File::open(path).map_err(Fail::Read)?;
    if keep {
        data.clear();
        f.read_to_end(data).map_err(Fail::Read)?;
        return Ok((encoding::classify(data), hex(Sha256::digest(&data))));
    }
    let mut c = Classifier::new();
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        interrupt::check().map_err(Fail::Stop)?;
        let n = f.read(&mut buf).map_err(Fail::Read)?;
        if n == 0 {
            return Ok((c.finish(), hex(h.finalize())));
        }
        c.feed(&buf[..n]);
        h.update(&buf[..n]);
    }
}

/// Do `job` with the known values of its round (none for the other tasks).
pub(super) fn run(
    prep: &Prepared,
    known: &[&KnownSet],
    job: Job,
    scratch: &mut Scratch,
    out: &mut Outbox<Found>,
) {
    let Job { path, dns, task } = job;
    fault::panic_in_job(&path);
    // an error from the outbox means that nobody waits for the rest
    let _ = match task {
        Task::First { size } => first(prep, &path, dns, size, scratch, out),
        Task::Rebuild { enc, known: all } => {
            let known = if all { known } else { &[] };
            plan(prep, known, dns, Source::File(&path), enc, scratch, out)
        }
        Task::Round {
            enc,
            check,
            correct,
        } => check
            .map_or(Ok(false), |view| {
                let engine = mk_engine(prep, known.to_vec());
                let f = check_output(&engine, dns, &path, enc, &view, scratch);
                let ended = f.as_ref().map_or(true, Findings::settled);
                out.put(Found::Checked(f), 0).map(|()| ended)
            })
            .and_then(|ended| {
                if ended || !correct {
                    return Ok(());
                }
                plan(prep, known, dns, Source::File(&path), enc, scratch, out)
            }),
    };
}

fn first(
    prep: &Prepared,
    path: &Path,
    dns: Option<u16>,
    size: u64,
    scratch: &mut Scratch,
    out: &mut Outbox<Found>,
) -> Result<()> {
    let small = is_small(size);
    let mut data = std::mem::take(&mut scratch.data);
    let r = read_source(path, small, &mut data);
    let enc = match &r {
        Ok((Kind::Text(enc), _)) => Some(*enc),
        _ => None,
    };
    let mut done = out.put(Found::Source(r), 0);
    if let (Ok(()), Some(enc)) = (&done, enc) {
        let src = if small {
            Source::Bytes(&data)
        } else {
            Source::File(path)
        };
        done = plan(prep, &[], dns, src, enc, scratch, out);
    }
    scratch.data = data;
    done
}

/// Find what a scrub would replace and report it window by window.
fn plan(
    prep: &Prepared,
    known: &[&KnownSet],
    dns: Option<u16>,
    src: Source,
    enc: Enc,
    scratch: &mut Scratch,
    out: &mut Outbox<Found>,
) -> Result<()> {
    let mut engine = mk_engine(prep, known.to_vec());
    engine.dns = dns;
    let end = scrub::scrub(
        &engine,
        src,
        enc,
        Mode::Plan(&mut |step| {
            let bytes = match &step {
                Step::Opened => 0,
                Step::Window(text, a) => {
                    let read: usize = a.reads.iter().map(|r| r.1.len()).sum();
                    text.len() + size_of_val(&a.claims[..]) + size_of_val(&a.reads[..]) + read
                }
            };
            out.put(Found::Scrub(Planned::Step(step)), bytes)
                .map_err(Fail::Stop)
        }),
        &mut std::io::sink(),
        &mut Default::default(),
        false,
        scratch,
    );
    out.put(Found::Scrub(Planned::End(end)), 0)
}

impl Feed<Found> {
    /// The source file's kind and SHA-256, as `read_source` gives them.
    pub(super) fn source(&mut self) -> std::result::Result<(Kind, String), Fail> {
        match self.take() {
            Found::Source(r) => r,
            _ => unreachable!("pass one reports the source first"),
        }
    }

    /// The findings of the check, as `check_output` gives them.
    pub(super) fn checked(&mut self) -> Result<Findings> {
        match self.take() {
            Found::Checked(r) => r,
            _ => unreachable!("a check reports before a scrub"),
        }
    }

    /// The next step of the scrub.
    pub(super) fn step(&mut self) -> Planned {
        match self.take() {
            Found::Scrub(p) => p,
            _ => unreachable!("only the scrub is left"),
        }
    }
}
