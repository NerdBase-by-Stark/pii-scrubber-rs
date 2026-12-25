//! Progress for a front end that is not a terminal: the window shows files done of
//! total and the current file (spec 14.1 item 5). The command line draws its own bar
//! on stderr and sets no observer, so nothing here changes its output.
//!
//! A file's name is final only once every file has been read, because a later file can
//! make a value in an earlier name known. So while files are read the core reports
//! counts alone, and it names a file only as that file is published, under the name
//! it was verified with (spec 14.2).

use std::sync::{Arc, Mutex};

/// Called with files done, files in all, and the item just published as it is named in
/// the target, a name that passed verify; empty while files are still being read, when
/// no name is final yet.
pub type Observer = Arc<dyn Fn(usize, usize, &str) + Send + Sync>;

static OBSERVER: Mutex<Option<Observer>> = Mutex::new(None);

/// Watch progress until the guard is dropped.
pub fn watch(observer: Observer) -> Watch {
    if let Ok(mut o) = OBSERVER.lock() {
        *o = Some(observer);
    }
    Watch(())
}

/// Ends the watch when dropped, on every path out of a run.
pub struct Watch(());

impl Drop for Watch {
    fn drop(&mut self) {
        if let Ok(mut o) = OBSERVER.lock() {
            *o = None;
        }
    }
}

/// Tell the observer, if there is one.
pub fn report(done: usize, total: usize, current: &str) {
    // clone it out, so the observer runs without the lock held
    let observer = OBSERVER.lock().ok().and_then(|o| o.clone());
    if let Some(f) = observer {
        f(done, total, current);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn reports_only_while_watched() {
        let seen = Arc::new(AtomicUsize::new(0));
        let s = seen.clone();
        report(1, 2, "");
        {
            let _w = watch(Arc::new(move |done, _, _| {
                s.fetch_add(done, Ordering::SeqCst);
            }));
            report(3, 4, "a.log");
        }
        report(5, 6, "");
        assert_eq!(seen.load(Ordering::SeqCst), 3);
    }
}
