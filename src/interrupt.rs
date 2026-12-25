//! Ctrl+C and the terminate signal (spec 13): a flag the run checks often. The window's
//! Cancel sets the same flag, so a cancelled run stops exactly as an interrupted one
//! does (spec 14.1 item 6).

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{Error, Result};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// In a worker of `--jobs`: set once the run no longer wants its results.
    static UNWANTED: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// From now on `check` on this thread also stops when `flag` is set, so that a worker
/// whose run has ended (an error, say) stops as soon as an interrupted one does.
pub fn also_stop_on(flag: Arc<AtomicBool>) {
    UNWANTED.set(Some(flag));
}

/// Install the handler once. Failure to install is not fatal: the run then simply
/// cannot be stopped cleanly, which the operating system's default handles.
pub fn install() {
    let _ = ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::SeqCst));
}

pub fn check() -> Result<()> {
    let unwanted =
        || UNWANTED.with_borrow(|f| f.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)));
    if INTERRUPTED.load(Ordering::Relaxed) || unwanted() {
        Err(Error::Interrupted)
    } else {
        Ok(())
    }
}

/// Stop the run in progress as Ctrl+C would (the window's Cancel).
pub fn request() {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

/// Whether a stop was asked for and not yet cleared.
pub fn requested() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

/// Forget a stop once its run has ended, so the window's next run starts afresh.
pub fn clear() {
    INTERRUPTED.store(false, Ordering::SeqCst);
}
