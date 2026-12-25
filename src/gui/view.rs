//! What the window says about a finished run (spec 14.1 item 7): the exit code in
//! words, verify's findings, and the list of what was left out. Kept apart from the
//! drawing so it can be tested without a screen.

use std::io::Read;
use std::path::{Path, PathBuf};

use super::form::{Action, Field, Form};
use super::session::Finished;
use crate::json::J;

/// The notice file a copy carries when something was left out (feature F8).
pub const NOTICE: &str = "_WITHHELD.txt";

/// The most of the notice the window reads; the whole list is in the report.
const NOTICE_LIMIT: u64 = 1 << 20;

fn count(summary: Option<&J>, key: &str) -> i64 {
    match summary.and_then(|s| s.get(key)) {
        Some(J::Int(n)) => *n,
        _ => 0,
    }
}

/// The exit code in plain words, for this action.
pub fn meaning(f: &Finished) -> String {
    let s = f.summary.as_ref();
    match f.exit_code {
        0 => match f.action {
            Action::Scan => "Finished. Nothing was written apart from the scan report.".into(),
            Action::Strip => {
                "Finished. Everything in the copy passed verify, and nothing was left out.".into()
            }
            Action::Verify => "Clean: verify found no value that is still readable.".into(),
            Action::Reverse if f.text.is_some() => {
                "Finished. The restored text is shown below and has not been saved.".into()
            }
            Action::Reverse => "Finished. The real values are back in the output.".into(),
            Action::Reconcile => "Finished. The copy now uses the current tokens.".into(),
            Action::Selftest | Action::TokenGuide => "Finished.".into(),
        },
        // what an error leaves behind depends on the action (audit C8-2 item 3)
        1 => {
            let after = match f.action {
                Action::Strip => " Nothing unverified was put in the copy.",
                Action::Reverse => {
                    " Anything restored before the error is in the output and holds real \
                     values: keep it private."
                }
                Action::Reconcile => {
                    " The output folder may hold only part of the copy: do not share it."
                }
                _ => "",
            };
            format!("Stopped by an error; see the message.{after}")
        }
        2 => "Not started: a field or option is not valid.".into(),
        3 => "Not started: the vault is locked by another run.".into(),
        10 => match f.action {
            Action::Verify => format!(
                "Verify found {} value(s) that are still readable; see the findings below.",
                count(s, "leak_count")
            ),
            // a file already in the target that fails stays there as it was, so this
            // never says the copy is clean (audit C8-1 item 2)
            _ => {
                let left = count(s, "left_out");
                let mut m = String::from(
                    "Verify found something. Do not share this copy until verify passes. The \
                     files that failed are listed below and in the report: those this run \
                     made were held back, but any that were already in the target are still \
                     there as they were.",
                );
                if left > 0 {
                    m.push_str(&format!(
                        " The copy is also incomplete: {left} item(s) were left out; the list \
                         and the reasons are in the report."
                    ));
                }
                m
            }
        },
        11 => "A model call failed.".into(),
        // Reverse and Reconcile write no report (audit C8-2 item 3)
        12 => {
            let n = count(s, "left_out");
            match f.action {
                Action::Reverse => format!(
                    "Finished, but {n} item(s) were left out of the output. The list and the \
                     reasons are below."
                ),
                Action::Reconcile => format!(
                    "Finished, but the copy is incomplete: {n} item(s) were left out. The list \
                     and the reasons are in {NOTICE} in the output folder."
                ),
                _ => format!(
                    "Finished, but the copy is incomplete: {n} item(s) were left out. The list \
                     and the reasons are below and in the report."
                ),
            }
        }
        // what a stop leaves behind depends on the action (audit C8-2 item 2)
        130 => match f.action {
            Action::Strip => "Cancelled. Nothing more was written and the vault map is \
                              unchanged. Repeat the run before sharing or reversing the copy."
                .into(),
            Action::Reverse => "Cancelled. Anything restored before the stop is in the output \
                                and holds real values: keep it private, and repeat into a new \
                                or empty folder. Cancelled pasted text is not shown."
                .into(),
            Action::Reconcile => "Cancelled. The output folder holds only part of the copy: \
                                  do not share it, and repeat into a new or empty folder."
                .into(),
            Action::Verify => {
                "Cancelled. Verify did not finish, so it says nothing about the copy.".into()
            }
            _ => "Cancelled.".into(),
        },
        101 => "Internal error in the program; please report it.".into(),
        n => format!("Ended with exit code {n}."),
    }
}

/// Whether the notice's lines may be shown after this run. Only where they cannot
/// hold a value the window must not show, and only after a run that finished: a Strip
/// that exited 12 wrote its notice and has passed verify on every file of the target,
/// the notice included. Reverse writes no notice of its own (its own omissions are its
/// "left out of the reversed copy" lines, F9.5); after a Reverse that finished (0 or
/// 12) a notice in the output is the one the copy carried, restored from IN (F8.9): it
/// lists what was left out when the copy was made, in a folder that had to be new or
/// empty, and Reverse output may hold real values. After a failed or cancelled run a
/// notice in the folder may be an older run's (audit C8-2 item 1).
pub fn shows_notice(action: Action, exit_code: i32) -> bool {
    matches!(
        (action, exit_code),
        (Action::Strip, 12) | (Action::Reverse, 0 | 12)
    )
}

/// The heading over the notice's list: for Strip the list this run wrote; for Reverse
/// the list the copy carried from the run that made it (Sol's review of chunk C8,
/// finding 2).
pub fn notice_heading(action: Action, n: usize) -> String {
    match action {
        Action::Reverse => format!(
            "Left out when this copy was made (from the copy's {NOTICE}): {n} item(s), with \
             the reason"
        ),
        _ => format!("Left out of the copy: {n} item(s), with the reason"),
    }
}

/// The heading over the list of what this Reverse left out of its output.
pub fn reverse_left_out_heading(n: usize) -> String {
    format!("Left out of the reversed copy by this run: {n} item(s), with the reason")
}

/// The start of the line a folder Reverse prints for each file it leaves out (F9.5).
const REVERSE_LEFT_OUT: &str = "warning: left out of the reversed copy: ";

/// A Reverse's messages split into what this run left out (name and reason, each
/// already shown without values by the session) and the other lines, in order.
pub fn reverse_left_out(messages: &[String]) -> (Vec<(String, String)>, Vec<String>) {
    let mut left = Vec::new();
    let mut other = Vec::new();
    for m in messages {
        let item = m
            .strip_prefix(REVERSE_LEFT_OUT)
            .and_then(|rest| rest.rsplit_once(" ("))
            .and_then(|(name, why)| Some((name, why.strip_suffix(')')?)));
        match item {
            Some((name, why)) => left.push((name.to_string(), why.to_string())),
            None => other.push(m.clone()),
        }
    }
    (left, other)
}

/// The findings in verify's summary (`leaks`, the first 50): file, category, line.
pub fn findings(summary: &J) -> Vec<(String, String, i64)> {
    let Some(J::Arr(leaks)) = summary.get("leaks") else {
        return Vec::new();
    };
    leaks
        .iter()
        .map(|l| {
            let text = |k: &str| match l.get(k) {
                Some(J::Str(s)) => s.lossy(),
                _ => String::new(),
            };
            let line = match l.get("line") {
                Some(J::Int(n)) => *n,
                _ => 0,
            };
            (text("file"), text("category"), line)
        })
        .collect()
}

/// The folder a run wrote its copy into, where the notice of what was left out sits.
pub fn copy_folder(form: &Form) -> Option<PathBuf> {
    let field = match form.action {
        Action::Strip => Field::Target,
        Action::Reverse | Action::Reconcile => Field::Out,
        _ => return None,
    };
    form.field(field).map(PathBuf::from).filter(|p| p.is_dir())
}

/// What the notice lists: each left-out item and its reason, in the order written. A
/// line that is not `path TAB reason` is shown whole. Reads at most 1 MiB, and
/// nothing when the notice is a link.
pub fn left_out(folder: &Path) -> Vec<(String, String)> {
    let path = folder.join(NOTICE);
    // only a plain file this run wrote, never a link to somewhere else
    if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
        return Vec::new();
    }
    let Ok(f) = std::fs::File::open(&path) else {
        return Vec::new();
    };
    // and the file opened is that file: a link swapped in after the check is refused
    if !still_the_file(&path, &f) {
        return Vec::new();
    }
    let mut data = Vec::new();
    if f.take(NOTICE_LIMIT).read_to_end(&mut data).is_err() {
        return Vec::new();
    }
    String::from_utf8_lossy(&data)
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| match l.split_once('\t') {
            Some((p, r)) => (p.to_string(), r.to_string()),
            None => (l.to_string(), String::new()),
        })
        .collect()
}

/// Whether the open file `f` is the plain file `path` names now, not something a link
/// led to (Sol's review of fix pass 2).
fn still_the_file(path: &Path, f: &std::fs::File) -> bool {
    let (Ok(named), Ok(opened)) = (std::fs::symlink_metadata(path), f.metadata()) else {
        return false;
    };
    let both_files = named.is_file() && opened.is_file();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        both_files && named.dev() == opened.dev() && named.ino() == opened.ino()
    }
    #[cfg(not(unix))]
    both_files
}

/// The HTML report a run wrote, when it is still a plain file there.
pub fn report(summary: &J) -> Option<PathBuf> {
    summary
        .get("report")
        .and_then(J::as_str)
        .map(PathBuf::from)
        .filter(|p| report_is_plain_file(p).is_ok())
}

/// Whether the report may be handed to the browser: the path's last part must be a
/// plain file, never a link (Sol's review of chunk C8, finding 4). Checked when the run
/// ends and again at the click. The opener is given a path, so this narrows the gap
/// between the check and the opening; it cannot close it.
pub fn report_is_plain_file(path: &Path) -> Result<(), &'static str> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(()),
        Ok(m) if m.file_type().is_symlink() => Err("it is now a link, not the report file"),
        Ok(_) => Err("it is no longer a plain file"),
        Err(_) => Err("it is no longer there"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::session::Progress;
    use crate::json::Obj;

    fn finished(action: Action, code: i32, summary: Option<J>) -> Finished {
        Finished {
            action,
            summary,
            text: None,
            exit_code: code,
            messages: Vec::new(),
            progress: Progress::default(),
            cancelled: code == 130,
        }
    }

    #[test]
    fn the_exit_code_in_words() {
        let s = Obj::new().put("left_out", J::Int(3)).build();
        let m = meaning(&finished(Action::Strip, 12, Some(s)));
        assert!(m.contains("incomplete") && m.contains('3'), "{m}");
        let m = meaning(&finished(Action::Strip, 10, None));
        assert!(
            m.contains("Do not share this copy") && m.contains("already in the target"),
            "{m}"
        );
        assert!(!m.contains("left out"), "{m}");
        let s = Obj::new().put("left_out", J::Int(1)).build();
        let m = meaning(&finished(Action::Strip, 10, Some(s)));
        assert!(m.contains("incomplete: 1 item(s) were left out"), "{m}");
        assert!(meaning(&finished(Action::Strip, 130, None)).contains("Cancelled"));
        assert!(meaning(&finished(Action::Verify, 0, None)).contains("Clean"));
        assert!(meaning(&finished(Action::Strip, 42, None)).contains("42"));
    }

    /// Audit C8-2 items 2 and 3: the words for exit 1, 12 and 130 fit the action.
    #[test]
    fn the_words_for_an_error_a_stop_and_a_gap_fit_the_action() {
        let s = Obj::new().put("left_out", J::Int(2)).build();
        let m = |a, c, s: Option<&J>| meaning(&finished(a, c, s.cloned()));
        // only Strip promises that nothing unverified went into the copy
        assert!(m(Action::Strip, 1, None).contains("Nothing unverified"));
        for a in [
            Action::Scan,
            Action::Verify,
            Action::Reverse,
            Action::Reconcile,
        ] {
            assert!(
                !m(a, 1, None).contains("Nothing unverified"),
                "{}",
                m(a, 1, None)
            );
        }
        assert!(m(Action::Reverse, 1, None).contains("real values"));
        assert!(m(Action::Reconcile, 1, None).contains("do not share"));
        // Reverse and Reconcile write no report
        for a in [Action::Reverse, Action::Reconcile] {
            let t = m(a, 12, Some(&s));
            assert!(!t.contains("report") && t.contains('2'), "{t}");
        }
        assert!(m(Action::Reconcile, 12, Some(&s)).contains(NOTICE));
        assert!(m(Action::Strip, 12, Some(&s)).contains("report"));
        // a stopped Reverse says what stays in the output; only Strip speaks of the vault
        let r = m(Action::Reverse, 130, None);
        assert!(
            r.contains("real values") && r.contains("new or empty folder"),
            "{r}"
        );
        assert!(!r.contains("vault map"), "{r}");
        assert!(m(Action::Reconcile, 130, None).contains("do not share"));
        assert!(m(Action::Verify, 130, None).contains("says nothing about the copy"));
        assert!(m(Action::Strip, 130, None).contains("vault map is unchanged"));
        assert!(!m(Action::Scan, 130, None).contains("vault"));
    }

    /// Audit C8-2 item 1: the notice is shown only after a run that wrote it and
    /// finished: a Strip that exited 12, a Reverse that exited 0 or 12.
    #[test]
    fn the_notice_is_shown_only_after_a_finished_strip_or_reverse() {
        assert!(shows_notice(Action::Strip, 12));
        assert!(shows_notice(Action::Reverse, 0));
        assert!(shows_notice(Action::Reverse, 12));
        for code in [1, 2, 3, 10, 101, 130] {
            assert!(!shows_notice(Action::Reverse, code), "reverse {code}");
        }
        for code in [0, 1, 10, 130] {
            assert!(!shows_notice(Action::Strip, code), "strip {code}");
        }
        for a in [Action::Scan, Action::Verify, Action::Reconcile] {
            assert!(!shows_notice(a, 12));
        }
    }

    /// Sol's review of chunk C8, finding 2: a Reverse's own omissions are taken from
    /// its lines, apart from the notice the copy carried.
    #[test]
    fn a_reverses_own_omissions_are_split_from_its_other_lines() {
        let lines: Vec<String> = [
            "warning: left out of the reversed copy: sub/[email] (no-extractor)",
            "warning: [email] was written with a .dup suffix because another restored name is the same",
            "warning: left out of the reversed copy: odd",
            "warning: 1 item(s) left out of the reversed copy",
        ]
        .iter()
        .map(|l| l.to_string())
        .collect();
        let (left, other) = reverse_left_out(&lines);
        assert_eq!(left, vec![("sub/[email]".into(), "no-extractor".into())]);
        assert_eq!(other, lines[1..].to_vec());
        assert!(notice_heading(Action::Reverse, 2).contains("when this copy was made"));
        assert!(notice_heading(Action::Reverse, 2).contains(NOTICE));
        assert_eq!(
            notice_heading(Action::Strip, 2),
            "Left out of the copy: 2 item(s), with the reason"
        );
        assert!(reverse_left_out_heading(3).contains("by this run: 3 item(s)"));
    }

    /// Sol's review of chunk C8, finding 4: the report is a plain file, never a link.
    #[cfg(unix)]
    #[test]
    fn a_report_that_is_a_link_is_refused() {
        let d = scratch("report-link");
        let report = d.join("report.html");
        std::fs::write(&report, "<html></html>").unwrap();
        assert_eq!(report_is_plain_file(&report), Ok(()));
        let s = crate::json::Obj::new()
            .put("report", J::s(&report.to_string_lossy()))
            .build();
        assert_eq!(super::report(&s), Some(report.clone()));
        let elsewhere = d.join("elsewhere.html");
        std::fs::write(&elsewhere, "x").unwrap();
        std::fs::remove_file(&report).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &report).unwrap();
        assert!(report_is_plain_file(&report).is_err());
        assert_eq!(super::report(&s), None);
        assert!(report_is_plain_file(&d.join("gone.html")).is_err());
        assert!(report_is_plain_file(&d).is_err());
    }

    #[test]
    fn findings_and_the_notice_are_read() {
        let leak = Obj::new()
            .put("file", J::s("a.log"))
            .put("category", J::s("ipv4"))
            .put("line", J::Int(4))
            .build();
        let s = Obj::new().put("leaks", J::Arr(vec![leak])).build();
        assert_eq!(findings(&s), vec![("a.log".into(), "ipv4".into(), 4)]);
        let d = scratch("notice");
        std::fs::write(
            d.join(NOTICE),
            "# PII Scrubber: items left out of this copy\n# run x\nimg.png\tno-extractor\nodd\n",
        )
        .unwrap();
        assert_eq!(
            left_out(&d),
            vec![
                ("img.png".to_string(), "no-extractor".to_string()),
                ("odd".to_string(), String::new())
            ]
        );
        assert!(left_out(Path::new("/no/such/folder")).is_empty());
    }

    /// A notice that is a link is never followed (audit C8-2 item 1).
    #[cfg(unix)]
    #[test]
    fn a_notice_that_is_a_link_is_not_read() {
        let d = scratch("link");
        let elsewhere = d.join("elsewhere.txt");
        std::fs::write(&elsewhere, "secret.log\tno-extractor\n").unwrap();
        let out = d.join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::os::unix::fs::symlink(&elsewhere, out.join(NOTICE)).unwrap();
        assert!(left_out(&out).is_empty());
    }

    /// The file opened must be the file the path names when it is checked again: an
    /// open handle of another file (as a link swapped in would give) is refused.
    #[cfg(unix)]
    #[test]
    fn an_opened_file_that_is_not_the_named_one_is_refused() {
        let d = scratch("swap");
        let named = d.join(NOTICE);
        let other = d.join("other.txt");
        std::fs::write(&named, "a.png\tno-extractor\n").unwrap();
        std::fs::write(&other, "secret.log\tno-extractor\n").unwrap();
        let f = std::fs::File::open(&named).unwrap();
        assert!(still_the_file(&named, &f));
        let g = std::fs::File::open(&other).unwrap();
        assert!(!still_the_file(&named, &g));
        std::fs::remove_file(&named).unwrap();
        std::os::unix::fs::symlink(&other, &named).unwrap();
        assert!(!still_the_file(&named, &g));
    }

    /// A fresh folder for one test, inside the build's own folder (never the system's
    /// temporary folder, audit C8-2 item 9); emptied first, left for inspection.
    fn scratch(name: &str) -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        let d = exe
            .parent()
            .unwrap()
            .join("piiscrub-test-scratch")
            .join(format!("view-{name}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}
