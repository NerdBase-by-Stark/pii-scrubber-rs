//! The worker threads of `strip --jobs N` (feature F12). One thread, the one that runs
//! the run, does everything that changes anything, in the order a run with one worker
//! does it. Workers only read files and work out what they hold. What a worker finds
//! waits in the feed of its item until the run comes to that item, so when a worker
//! finishes never decides anything.
//!
//! This module knows nothing of scrubbing: a job is any `J`, and what a worker reports
//! any `E`, in the order it was put. The jobs of a run are in `jobs.rs`.

use std::any::Any;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};

use crate::defect;
use crate::error::{Error, Result};
use crate::fault;
use crate::fsutil;
use crate::interrupt;
use crate::scrub::Scratch;

/// Jobs given out for each worker, so that one has work while the run is busy with an
/// earlier item. A job not yet started holds only its description.
const AHEAD: usize = 4;

/// What a worker reports is sent once it holds this many bytes, or the job ends. A
/// small file is so one message, and its worker goes on to the next file; the worker
/// of a larger one waits until the run has taken what it sent. This bounds memory.
const SEND_BYTES: usize = 256 * 1024;

/// The most files a worker holds open at a time: the one it reads, and the same one
/// again while it looks ahead for the end of a private key (`scrub::last_key_end`).
const WORKER_FILES: u64 = 2;

/// Open files kept for the run itself while workers hold theirs, besides one for each
/// level of nested archives. It needs at most three: an output, and its source open
/// twice. The rest is to spare.
const RUN_FILES: u64 = 8;

/// The number of workers to use when `jobs` are asked for, with the warning when that
/// is more than the cores this process may use (F12.7), or more than its limit on open
/// files has room for beside the run's own, with archives read `depth` levels deep: a
/// run must never fail for want of a file that a worker holds (F12.2).
pub fn usable(jobs: usize, depth: u64) -> (usize, Option<String>) {
    if jobs < 2 {
        return (jobs, None);
    }
    // where the system cannot tell, the number asked for stands
    let cores = std::thread::available_parallelism().map_or(jobs, |n| n.get());
    let files = fsutil::files_left().map_or(jobs, |left| {
        let room = left.saturating_sub(RUN_FILES.saturating_add(depth)) / WORKER_FILES;
        // one worker thread beside the run is no gain
        if room < 2 {
            1
        } else {
            room.min(jobs as u64) as usize
        }
    });
    if cores.min(files) >= jobs {
        (jobs, None)
    } else if cores <= files {
        let line = format!(
            "warning: --jobs {jobs} is more than the {cores} core(s) this run may use; it uses {cores}"
        );
        (cores, Some(line))
    } else {
        let line = format!(
            "warning: --jobs {jobs} needs more open files than this run may have; it uses {files}"
        );
        (files, Some(line))
    }
}

/// What a worker sends at one time; the last message of a job holds its panic, if it
/// had one.
struct Message<E> {
    events: Vec<E>,
    panic: Option<Box<dyn Any + Send>>,
}

/// Where a worker puts what it finds.
pub struct Outbox<E> {
    to: SyncSender<Message<E>>,
    held: Vec<E>,
    bytes: usize,
}

impl<E> Outbox<E> {
    /// Report `event`, which holds about `bytes` bytes. An error means that the run does
    /// not want the rest of this job.
    pub fn put(&mut self, event: E, bytes: usize) -> Result<()> {
        self.held.push(event);
        self.bytes += bytes;
        if self.bytes >= SEND_BYTES {
            return self.send(None);
        }
        Ok(())
    }

    fn send(&mut self, panic: Option<Box<dyn Any + Send>>) -> Result<()> {
        self.bytes = 0;
        let events = std::mem::take(&mut self.held);
        self.to
            .send(Message { events, panic })
            .map_err(|_| Error::Interrupted)
    }
}

/// What the worker of one item found, for the thread that runs the run.
pub struct Feed<E> {
    from: Receiver<Message<E>>,
    events: std::vec::IntoIter<E>,
    panic: Option<Box<dyn Any + Send>>,
}

impl<E> Feed<E> {
    /// The next event, waiting for it if need be. A panic of the worker is raised here,
    /// where a run with one worker would have met it.
    pub fn take(&mut self) -> E {
        loop {
            if let Some(e) = self.events.next() {
                return e;
            }
            if let Some(p) = self.panic.take() {
                defect::raise_again(p);
            }
            let m = self.from.recv().expect("a worker reports how its job ends");
            self.events = m.events.into_iter();
            self.panic = m.panic;
        }
    }
}

struct Order<J, E> {
    /// The item's place in the list.
    at: usize,
    job: J,
    to: SyncSender<Message<E>>,
}

/// The jobs given out over one list of items, held by the thread that runs the run.
pub struct Pool<J, E> {
    queue: Sender<Order<J, E>>,
    /// Items with a job, in list order: the job and where its events come from.
    given: VecDeque<(usize, J, Receiver<Message<E>>)>,
    /// The first place in the list not looked at yet.
    next: usize,
    len: usize,
    /// The most jobs given out at a time; 0 with no worker thread.
    most: usize,
    unwanted: Arc<AtomicBool>,
}

impl<J: Clone + PartialEq, E> Pool<J, E> {
    /// Called when the run comes to the item at place `at`: gives out jobs for the items
    /// ahead, and returns what a worker finds for this one. `plan` says what the job at
    /// a place is, or that it has none. `None` means that the run does the item itself:
    /// it has no job, there are no workers, or its job is no longer what was given out.
    pub fn turn(&mut self, at: usize, plan: impl Fn(usize) -> Option<J>) -> Option<Feed<E>> {
        if self.most == 0 {
            return None;
        }
        while self.next < self.len && self.given.len() < self.most {
            let at = self.next;
            self.next += 1;
            if let Some(job) = plan(at) {
                let (to, from) = sync_channel(1);
                let order = Order {
                    at,
                    job: job.clone(),
                    to,
                };
                if self.queue.send(order).is_ok() {
                    self.given.push_back((at, job, from));
                }
            }
        }
        fault::schedule_turn();
        let (_, job, from) = self.given.pop_front_if(|g| g.0 == at)?;
        (plan(at) == Some(job)).then(|| Feed {
            from,
            events: Vec::new().into_iter(),
            panic: None,
        })
    }
}

impl<J, E> Drop for Pool<J, E> {
    /// The run is done with the list, or stops early (an error, an interrupt, a panic):
    /// a worker in the middle of a job stops at its next check or send.
    fn drop(&mut self) {
        self.unwanted.store(true, Ordering::Relaxed);
    }
}

/// Run `body` over a list of `len` items with `workers` threads that do `work`; every
/// thread has ended when this returns or unwinds. With one worker no thread is started
/// and the pool gives out nothing, so `body` does every item itself.
pub fn with<J: Send, E: Send, T>(
    workers: usize,
    len: usize,
    work: impl Fn(J, &mut Scratch, &mut Outbox<E>) + Sync,
    body: impl FnOnce(&mut Pool<J, E>) -> T,
) -> T {
    let (queue, orders) = channel();
    let mut pool = Pool {
        queue,
        given: VecDeque::new(),
        next: 0,
        len,
        most: 0,
        unwanted: Arc::new(AtomicBool::new(false)),
    };
    if workers < 2 {
        return body(&mut pool);
    }
    let orders = Mutex::new(orders);
    let (orders, work) = (&orders, &work);
    std::thread::scope(|s| {
        // the pool is dropped before the threads are waited for
        let mut pool = pool;
        for _ in 0..workers {
            let unwanted = pool.unwanted.clone();
            let started = std::thread::Builder::new()
                .name("piiscrub-job".into())
                // as much stack as the thread that does the same work with one worker
                .stack_size(8 << 20)
                .spawn_scoped(s, move || serve(orders, work, unwanted));
            if started.is_err() {
                // the run is the same with the workers there are, or with none
                break;
            }
            pool.most += AHEAD;
        }
        body(&mut pool)
    })
}

/// One worker: take jobs in the order they were given out until there are no more.
fn serve<J, E>(
    orders: &Mutex<Receiver<Order<J, E>>>,
    work: &(impl Fn(J, &mut Scratch, &mut Outbox<E>) + Sync),
    unwanted: Arc<AtomicBool>,
) {
    interrupt::also_stop_on(unwanted.clone());
    let mut scratch = Scratch::default();
    loop {
        let order = orders.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(Order { at, job, to }) = order else {
            return;
        };
        if unwanted.load(Ordering::Relaxed) {
            return;
        }
        fault::schedule_job(at);
        let mut out = Outbox {
            to,
            held: Vec::new(),
            bytes: 0,
        };
        let panic = defect::carry(|| work(job, &mut scratch, &mut out)).err();
        if panic.is_some() {
            scratch = Scratch::default();
        }
        // an error means only that the run no longer wants it
        let _ = out.send(panic);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Condvar;
    use std::sync::atomic::AtomicUsize;

    /// Places of jobs that have ended, and a wait for one of them.
    #[derive(Default)]
    struct Ended(Mutex<Vec<usize>>, Condvar);

    impl Ended {
        fn add(&self, at: usize) {
            self.0.lock().unwrap().push(at);
            self.1.notify_all();
        }

        fn wait_for(&self, at: usize) {
            let l = self.0.lock().unwrap();
            let _l = self.1.wait_while(l, |l| !l.contains(&at)).unwrap();
        }
    }

    #[test]
    fn items_are_taken_in_list_order_whatever_order_the_jobs_end_in() {
        const LEN: usize = 40;
        let ended = Ended::default();
        let (busy, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let got = with(
            4,
            LEN,
            |at: usize, _, out| {
                most.fetch_max(busy.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                // of each four jobs that run side by side the last ends first
                if at % 4 != 3 {
                    ended.wait_for(at + 1);
                }
                let _ = out.put(at * 10, 0);
                let _ = out.put(at * 10 + 1, 0);
                busy.fetch_sub(1, Ordering::SeqCst);
                ended.add(at);
            },
            |pool| {
                let mut got = Vec::new();
                for at in 0..LEN {
                    let mut f = pool.turn(at, Some).expect("a feed");
                    got.extend([f.take(), f.take()]);
                }
                got
            },
        );
        let want: Vec<usize> = (0..LEN).flat_map(|k| [k * 10, k * 10 + 1]).collect();
        assert_eq!(got, want);
        assert_ne!(ended.0.into_inner().unwrap(), (0..LEN).collect::<Vec<_>>());
        assert!(most.into_inner() <= 4);
    }

    /// A job that reports without end, more at a time than is kept.
    fn endless(at: usize, _: &mut Scratch, out: &mut Outbox<usize>) {
        while out.put(at, SEND_BYTES).is_ok() {}
    }

    #[test]
    fn a_feed_that_is_dropped_frees_its_worker() {
        with(2, 50, endless, |pool| {
            for at in 0..50 {
                assert_eq!(pool.turn(at, Some).expect("a feed").take(), at);
            }
        });
    }

    #[test]
    fn every_worker_ends_when_the_run_stops_early() {
        // blocked while it sends, and busy between checks
        with(4, 50, endless, |pool| {
            assert_eq!(pool.turn(0, Some).expect("a feed").take(), 0);
        });
        let busy = |_: usize, _: &mut Scratch, out: &mut Outbox<usize>| {
            let _ = out.put(1, SEND_BYTES);
            while interrupt::check().is_ok() {
                std::thread::yield_now();
            }
        };
        with(4, 50, busy, |pool| {
            assert_eq!(pool.turn(0, Some).expect("a feed").take(), 1);
        });
        // and when the run's own thread panics
        let r = std::panic::catch_unwind(|| {
            with(4, 50, endless, |pool| {
                pool.turn(0, Some).expect("a feed").take();
                defect::raise_again(Box::new("stop"));
            })
        });
        assert!(r.is_err());
    }

    #[test]
    fn the_run_does_an_item_itself_when_it_has_no_job_or_another_one() {
        // odd places have no job, and the job at 4 is not the one given out
        let own = with(
            3,
            9,
            |job: usize, _, out| {
                let _ = out.put(job, 0);
            },
            |pool| {
                let mut own = Vec::new();
                for at in 0..9 {
                    let plan = |k| (k % 2 == 0).then_some(if at == 4 { k + 100 } else { k });
                    match pool.turn(at, plan) {
                        Some(mut f) => assert_eq!(f.take(), at),
                        None => own.push(at),
                    }
                }
                own
            },
        );
        assert_eq!(own, [1, 3, 4, 5, 7]);
        // with one worker there is no thread and no job
        with(1, 3, endless, |pool| {
            assert!(pool.turn(0, Some).is_none());
        });
    }

    #[test]
    fn a_panic_in_a_job_is_raised_when_its_item_is_reached_and_not_before() {
        let work = |at: usize, _: &mut Scratch, out: &mut Outbox<usize>| {
            let _ = out.put(at, 0);
            if at == 2 {
                defect::raise_again(Box::new("job"));
            }
        };
        with(3, 9, work, |pool| {
            assert_eq!(pool.turn(0, Some).expect("a feed").take(), 0);
            assert_eq!(pool.turn(1, Some).expect("a feed").take(), 1);
            let mut f = pool.turn(2, Some).expect("a feed");
            // what the job found before it is still there
            assert_eq!(f.take(), 2);
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.take()));
            assert!(r.is_err());
            assert_eq!(pool.turn(3, Some).expect("a feed").take(), 3);
        });
    }

    #[test]
    fn more_workers_than_cores_are_lowered_with_one_line() {
        assert_eq!(usable(1, 3), (1, None));
        let cores = std::thread::available_parallelism().unwrap().get();
        let (n, line) = usable(cores + 1, 3);
        assert_eq!(n, cores);
        assert!(line.unwrap().starts_with("warning: --jobs "));
        // archives nested so deep that their files alone could reach any limit
        #[cfg(target_os = "linux")]
        {
            let (n, line) = usable(2, u64::MAX);
            assert_eq!(n, 1);
            assert!(line.unwrap().contains("open files"));
        }
    }
}
