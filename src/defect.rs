//! A defect in the program (spec 13, R24). If it ever panics, the user sees one line,
//! `error: internal error, please report it (<file>)`, with no source location and no
//! backtrace. The lock and staging are released as the panic unwinds, and the process
//! exits 101, apart from the operational errors of exit 1.
//!
//! The file is named only as every other line names one: with each value a check finds
//! shown as its category (spec 2.4). That takes the run's own map and detectors, which a
//! panic hook cannot reach, so inside `naming` the hook stays quiet and the line is
//! printed where the run can be asked.

use std::any::Any;
use std::cell::Cell;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, Ordering};

/// Set by `install`: the command-line programs name the file. The window program has
/// its own hook, which never does (spec 14.2).
static INSTALLED: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// A panic on this thread is told about elsewhere: `naming` prints its line, or
    /// `carry` hands it to the thread that orders the run.
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

/// The line printed for a panic.
pub fn message(file: Option<&str>) -> String {
    match file {
        Some(f) => format!("error: internal error, please report it ({f})"),
        None => "error: internal error, please report it".to_string(),
    }
}

fn print(file: Option<&str>) {
    let _ = writeln!(std::io::stderr().lock(), "{}", message(file));
}

/// Replace the default panic message. A panic that leaves `main` then exits 101.
pub fn install() {
    INSTALLED.store(true, Ordering::SeqCst);
    std::panic::set_hook(Box::new(|_| {
        if !QUIET.get() {
            print(None);
        }
    }));
}

/// Do `work` on `state`. If it panics, print the one line with the file `name` gives,
/// then let the panic go on unwinding. A panic inside `name` leaves the line without a
/// file. Does nothing of its own unless `install` was called.
pub fn naming<S, T>(
    state: &mut S,
    work: impl FnOnce(&mut S) -> T,
    name: impl FnOnce(&S) -> Option<String>,
) -> T {
    if !INSTALLED.load(Ordering::SeqCst) {
        return work(state);
    }
    QUIET.set(true);
    let done = catch_unwind(AssertUnwindSafe(|| work(state)));
    let done = done.inspect_err(|_| {
        let file = catch_unwind(AssertUnwindSafe(|| name(state)))
            .ok()
            .flatten();
        print(file.as_deref());
    });
    QUIET.set(false);
    done.unwrap_or_else(|panic| resume_unwind(panic))
}

/// Is a panic on this thread told about elsewhere, so that a hook prints nothing?
pub fn quiet() -> bool {
    QUIET.get()
}

/// Do `work` in a worker thread of `--jobs`. A panic prints nothing here: it is given
/// back, and `raise_again` raises it on the thread that orders the run, at the point
/// where a run with one worker would have met it.
pub fn carry(work: impl FnOnce()) -> Result<(), Box<dyn Any + Send>> {
    QUIET.set(true);
    let done = catch_unwind(AssertUnwindSafe(work));
    QUIET.set(false);
    done
}

/// Raise a panic that `carry` gave back, through this thread's own hook.
pub fn raise_again(panic: Box<dyn Any + Send>) -> ! {
    std::panic::panic_any(panic)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_line_without_a_source_location() {
        assert_eq!(
            message(Some("[ipv4].log")),
            "error: internal error, please report it ([ipv4].log)"
        );
        assert_eq!(message(None), "error: internal error, please report it");
    }
}
