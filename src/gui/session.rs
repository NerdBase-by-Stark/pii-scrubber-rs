//! The functions the window's buttons call, and the headless entry calls the same way
//! (spec 14.3): `validate` checks the form, `start` runs it on the command line's own
//! core in a worker thread, `cancel` stops it as an interrupt does.
//!
//! A run is the command line's: the form becomes the argument list the command line
//! would be given, the command line's own parser reads it, and `cli::dispatch` runs it.
//! There is no second copy of the run logic (spec 14.2, I-122).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use clap::error::{ContextKind, ContextValue, ErrorKind};

use super::form::{self, Action, Field, Form, Kind, Value};
use crate::cli::{self, Cli, Done, Program};
use crate::commands;
use crate::interrupt;
use crate::json::J;
use crate::progress;

/// A message shown beside a field (spec 14.1 item 4, 14.3 `validation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// A field name (`source`, `target`, `in`, `out`, `paste`), an option name
    /// (`map`, `max-bytes`), `action`, or `options` when no one field is to blame.
    pub field: String,
    pub message: String,
}

impl Message {
    pub fn new(field: &str, message: impl Into<String>) -> Message {
        Message {
            field: field.to_string(),
            message: message.into(),
        }
    }
}

/// A form that passed `validate`, ready to run.
pub struct Plan {
    action: Action,
    work: Work,
    /// The map of a Reverse, to hide values in the names its warnings list.
    reverse_map: Option<PathBuf>,
}

enum Work {
    /// The command line, parsed by its own parser.
    Cli(Box<Cli>),
    /// Reverse of pasted text: the result stays in memory.
    Paste { text: String, map: PathBuf },
}

impl Plan {
    pub fn action(&self) -> Action {
        self.action
    }
}

/// The program name the argument list starts with, as the command line's.
const PROGRAM: &str = "piiscrub-rs";

/// Check the form with the command line's own checks (spec 14.1 item 4): a field the
/// action needs and lacks, an input that does not exist, an option the command does
/// not take or a value of the wrong kind, and then everything the command line's
/// parser checks. Nothing is read beyond whether the input paths exist, and nothing
/// is created.
pub fn validate(form: &Form) -> Result<Plan, Vec<Message>> {
    let action = form.action;
    let mut msgs = Vec::new();
    let uses = action.fields();
    for f in Field::ALL {
        if form.field(f).is_some() && !uses.contains(&f) {
            msgs.push(Message::new(
                f.name(),
                format!("{} does not use this field", action.label()),
            ));
        }
    }
    let paste = action == Action::Reverse && form.fields.contains_key(&Field::Paste);
    let required: &[Field] = match action {
        Action::Scan => &[Field::Source],
        Action::Strip => &[Field::Source, Field::Target],
        Action::Verify => &[Field::Target],
        Action::Reverse if paste => &[Field::Paste],
        Action::Reverse | Action::Reconcile => &[Field::In, Field::Out],
        Action::Selftest | Action::TokenGuide => &[],
    };
    for &f in required {
        if form.field(f).is_none() {
            msgs.push(Message::new(f.name(), missing(action, f)));
        }
    }
    if paste {
        for f in [Field::In, Field::Out] {
            if form.field(f).is_some() {
                msgs.push(Message::new(
                    f.name(),
                    "give pasted text or an input and output, not both",
                ));
            }
        }
    }
    // the inputs must exist; outputs are checked by the run, as on the command line
    let must_exist: &[(Field, bool)] = match action {
        Action::Scan | Action::Strip => &[(Field::Source, true)],
        Action::Verify => &[(Field::Target, true)],
        Action::Reverse => &[(Field::In, false)],
        Action::Reconcile => &[(Field::In, true)],
        Action::Selftest | Action::TokenGuide => &[],
    };
    for &(f, folder) in must_exist {
        if let Some(p) = form.field(f) {
            let p = Path::new(p);
            if !p.exists() {
                msgs.push(Message::new(f.name(), "does not exist"));
            } else if folder && !p.is_dir() {
                msgs.push(Message::new(f.name(), "is not a folder"));
            }
        }
    }
    check_options(form, paste, &mut msgs);
    if !msgs.is_empty() {
        return Err(msgs);
    }
    let work = if paste {
        let Some(Value::Text(map)) = form.option("map") else {
            return Err(vec![Message::new(
                "map",
                "choose the decode map or vault map",
            )]);
        };
        Work::Paste {
            text: form.fields.get(&Field::Paste).cloned().unwrap_or_default(),
            map: PathBuf::from(map),
        }
    } else {
        let argv = arguments(form);
        match cli::parse_from(Program::Standard, argv) {
            Ok(c) => Work::Cli(Box::new(c)),
            Err(e) => return Err(vec![from_clap(&e)]),
        }
    };
    let reverse_map = match (action, form.option("map")) {
        (Action::Reverse, Some(Value::Text(m))) if !paste => Some(PathBuf::from(m)),
        _ => None,
    };
    Ok(Plan {
        action,
        work,
        reverse_map,
    })
}

fn missing(action: Action, f: Field) -> String {
    match (action, f) {
        (_, Field::Source) => "choose the folder to read".into(),
        (Action::Verify, Field::Target) => "choose the stripped folder to check".into(),
        (_, Field::Target) => "choose a new or empty folder for the stripped copy".into(),
        (_, Field::In) => "choose the input".into(),
        (_, Field::Out) => "choose where the output goes".into(),
        (_, Field::Paste) => "paste the text to reverse".into(),
    }
}

/// Options: each must be one the command takes, with a value of the right kind.
fn check_options(form: &Form, paste: bool, msgs: &mut Vec<Message>) {
    let action = form.action;
    let accepted = form::accepted(action);
    for (name, value) in &form.options {
        let Some(spec) = accepted.iter().find(|o| &o.name == name) else {
            // named only when it is the form's own vocabulary (spec 14.3)
            let (field, what) = if form::is_option_name(name) {
                (
                    name.as_str(),
                    format!("{} has no option --{name}", action.label()),
                )
            } else {
                (
                    "options",
                    format!("{} was given an option it does not take", action.label()),
                )
            };
            let offered: Vec<String> = form::offered(action)
                .into_iter()
                .map(|o| format!("--{}", o.name))
                .collect();
            msgs.push(Message::new(
                field,
                format!("{what}; its options are: {}", offered.join(" ")),
            ));
            continue;
        };
        if paste && name != "map" && form.option(name).is_some() {
            msgs.push(Message::new(
                name,
                "Reverse of pasted text takes only a map",
            ));
            continue;
        }
        let fits = match (&spec.kind, value) {
            (Kind::Switch, Value::Switch(_)) => true,
            (Kind::Switch, _) => false,
            (Kind::List, Value::List(_) | Value::Text(_)) => true,
            (_, Value::Text(_)) => true,
            _ => false,
        };
        if !fits {
            let want = match spec.kind {
                Kind::Switch => "true or false",
                Kind::List => "a list of values",
                _ => "one value",
            };
            msgs.push(Message::new(name, format!("--{name} takes {want}")));
        }
    }
    let has = |n: &str| form.option(n).is_some();
    match action {
        Action::Reverse if !has("map") => {
            msgs.push(Message::new("map", "choose the decode map or vault map"));
        }
        Action::Reconcile if !has("map") && !has("project") => {
            msgs.push(Message::new(
                "map",
                "choose a decode map or vault map, or a project",
            ));
        }
        _ => {}
    }
}

/// The argument list the command line would be given for this form. Every value is
/// joined to its option with `=` and the paths come after `--`, so no value is ever
/// read as an option, whatever it starts with.
pub fn arguments(form: &Form) -> Vec<OsString> {
    let action = form.action;
    let mut argv: Vec<OsString> = vec![PROGRAM.into()];
    let Some(sub) = action.subcommand() else {
        argv.push(
            match action {
                Action::Selftest => "--selftest",
                _ => "--token-guide",
            }
            .into(),
        );
        return argv;
    };
    argv.push(sub.into());
    // the window draws its own progress (spec 14.1 item 5), never a bar on stderr
    if form::accepted(action)
        .iter()
        .any(|o| o.name == "no-progress")
    {
        argv.push("--no-progress".into());
    }
    for (name, value) in &form.options {
        if name == "no-progress" {
            continue;
        }
        match value {
            Value::Switch(true) => argv.push(format!("--{name}").into()),
            Value::Switch(false) => {}
            Value::Text(t) if t.is_empty() => {}
            Value::Text(t) => argv.push(format!("--{name}={t}").into()),
            Value::List(items) => argv.extend(items.iter().map(|t| format!("--{name}={t}").into())),
        }
    }
    argv.push("--".into());
    for &f in action.fields() {
        if let Some(v) = form.field(f) {
            argv.push(v.into());
        }
    }
    argv
}

/// A parser error as a message beside the option it names. The message is built from
/// the kind of error and the option's name, never from the value given, so it cannot
/// echo a value (spec 14.2, 14.3).
fn from_clap(e: &clap::Error) -> Message {
    let field = match e.get(ContextKind::InvalidArg) {
        Some(ContextValue::String(s)) => s
            .trim_start_matches('-')
            .split(['=', ' ', '<'])
            .next()
            .filter(|n| form::is_option_name(n))
            .unwrap_or("options")
            .to_string(),
        _ => "options".to_string(),
    };
    let what = match e.kind() {
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => "is not a valid value".to_string(),
        k => k.as_str().unwrap_or("is not accepted").to_string(),
    };
    let mut message = if field == "options" {
        format!("an option: {what}")
    } else {
        format!("--{field}: {what}")
    };
    if let Some(ContextValue::Strings(valid)) = e.get(ContextKind::ValidValue) {
        message.push_str(&format!("; one of: {}", valid.join(", ")));
    }
    Message { field, message }
}

/// Where a run is: files done of total, and the item just done (spec 14.1 item 5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    /// How many progress reports the run has made.
    pub updates: u64,
    pub done: usize,
    pub total: usize,
    /// The item just published, by the name it has in the target, which passed verify;
    /// empty while files are being read, since a name is not final until all are read.
    pub current: String,
}

/// What a run ended with (spec 14.1 item 7, 14.3).
#[derive(Debug)]
pub struct Finished {
    pub action: Action,
    /// The document the command line prints, when it prints one.
    pub summary: Option<J>,
    /// What the window shows for an action that prints text: Self-test, Token guide,
    /// and the restored text of a Reverse of pasted text.
    pub text: Option<String>,
    pub exit_code: i32,
    /// The lines the command line prints on stderr: warnings, or the error.
    pub messages: Vec<String>,
    pub progress: Progress,
    pub cancelled: bool,
}

/// Whether a run is going. Cancel and the end of a run take this lock, so a Cancel
/// pressed as a run ends can never stop the next one.
static RUNNING: Mutex<bool> = Mutex::new(false);

fn running() -> std::sync::MutexGuard<'static, bool> {
    RUNNING.lock().unwrap_or_else(|p| p.into_inner())
}

/// A run in its worker thread.
pub struct Running {
    action: Action,
    handle: JoinHandle<Finished>,
    progress: Arc<Mutex<Progress>>,
}

impl Running {
    /// Where the run is now.
    pub fn progress(&self) -> Progress {
        self.progress.lock().map(|p| p.clone()).unwrap_or_default()
    }

    pub fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    /// Press Cancel.
    pub fn cancel(&self) {
        cancel();
    }

    /// Wait for the run to end.
    pub fn wait(self) -> Finished {
        // the worker catches every panic itself, so joining cannot fail
        let action = self.action;
        self.handle.join().unwrap_or_else(|_| Finished {
            action,
            summary: None,
            text: None,
            exit_code: 101,
            messages: vec![crate::defect::message(None)],
            progress: Progress::default(),
            cancelled: false,
        })
    }
}

/// Stop the run in progress, as Ctrl+C does (spec 14.1 item 6, section 13). Does
/// nothing when no run is going.
pub fn cancel() {
    let r = running();
    if *r {
        interrupt::request();
    }
}

/// Run a checked form in a worker thread, so the window stays responsive (spec 14.1
/// item 9). `on_progress` is called in the worker after each progress report. Refused
/// while another run is going: the core keeps one run per process.
pub fn start(
    plan: Plan,
    on_progress: Box<dyn Fn(&Progress) + Send + Sync>,
) -> Result<Running, Message> {
    {
        let mut r = running();
        if *r {
            return Err(Message::new("action", "a run is already going"));
        }
        *r = true;
    }
    let shared = Arc::new(Mutex::new(Progress::default()));
    let mine = shared.clone();
    let observer: progress::Observer = Arc::new(move |done, total, current| {
        let snapshot = match mine.lock() {
            Ok(mut p) => {
                p.updates += 1;
                p.done = done;
                p.total = total;
                p.current = current.to_string();
                p.clone()
            }
            Err(_) => return,
        };
        on_progress(&snapshot);
    });
    let theirs = shared.clone();
    let action = plan.action;
    let spawned = std::thread::Builder::new()
        .name("piiscrub-run".into())
        // as much stack as the command line's main thread has on Linux
        .stack_size(8 << 20)
        .spawn(move || {
            let watch = progress::watch(observer);
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(plan)));
            drop(watch);
            let (summary, text, exit_code, messages) =
                ended.unwrap_or_else(|_| (None, None, 101, vec![crate::defect::message(None)]));
            {
                let mut r = running();
                *r = false;
                interrupt::clear();
            }
            Finished {
                action,
                summary,
                text,
                exit_code,
                messages,
                progress: theirs.lock().map(|p| p.clone()).unwrap_or_default(),
                cancelled: exit_code == 130,
            }
        });
    match spawned {
        Ok(handle) => Ok(Running {
            action,
            handle,
            progress: shared,
        }),
        Err(e) => {
            *running() = false;
            Err(Message::new("action", format!("cannot start the run: {e}")))
        }
    }
}

type Ended = (Option<J>, Option<String>, i32, Vec<String>);

fn execute(plan: Plan) -> Ended {
    let (summary, text, code, messages) = run_work(plan.work);
    let messages = match &plan.reverse_map {
        Some(map) => hide_values_in_reverse_names(messages, map),
        None => messages,
    };
    (summary, text, code, messages)
}

/// The start of the line folder Reverse prints for each file it leaves out, followed
/// by the file's name in IN and ` (<reason>)` (`revtree.rs`, F9.5).
const REVERSE_LEFT_OUT: &str = "warning: left out of the reversed copy: ";
/// The line folder Reverse prints for a file it wrote under a `.dup` name: `warning: `,
/// the file's name in IN, then this ending (`revtree.rs`, spec 8.5).
const REVERSE_DUP_END: &str =
    " was written with a .dup suffix because another restored name is the same";
/// What stands for a name when the map cannot be read to mask it.
const NAME_NOT_SHOWN: &str = "[name not shown]";

/// One line of a folder Reverse's messages, by what it may hold.
enum ReverseLine<'a> {
    /// A form known to hold no name: passed on unchanged.
    Plain,
    /// A file left out: its name in IN and the reason.
    LeftOut { name: &'a str, why: &'a str },
    /// A file written under a `.dup` name: its name in IN.
    Dup { name: &'a str },
    /// The error that stopped the run; it may end with a path.
    Error(&'a str),
    /// Anything else: it may hold a name, so it is not shown.
    Unknown,
}

fn reverse_line(l: &str) -> ReverseLine<'_> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = l.strip_prefix(REVERSE_LEFT_OUT) {
        return match rest.rsplit_once(" (") {
            Some((name, why)) if why.ends_with(')') => ReverseLine::LeftOut { name, why },
            _ => ReverseLine::Unknown,
        };
    }
    let count = l
        .strip_prefix("warning: ")
        .and_then(|r| r.strip_suffix(" item(s) left out of the reversed copy"));
    let damaged = l
        .strip_prefix("warning: the map is damaged: ")
        .and_then(|r| r.strip_suffix(" whose key is not a token ignored"))
        .and_then(|r| {
            r.strip_suffix(" entry")
                .or_else(|| r.strip_suffix(" entries"))
        });
    if count.or(damaged).is_some_and(digits) {
        return ReverseLine::Plain;
    }
    if let Some(name) = l
        .strip_prefix("warning: ")
        .and_then(|r| r.strip_suffix(REVERSE_DUP_END))
    {
        return ReverseLine::Dup { name };
    }
    match l.strip_prefix("error: ") {
        Some(msg) => ReverseLine::Error(msg),
        None => ReverseLine::Unknown,
    }
}

/// The error that stopped a folder Reverse, without the path it may name. An error
/// names the file involved in brackets at its end (spec 13), and for "cannot write"
/// that is a restored name in OUT, which holds real values by design. What is kept is
/// the text before the first `:` or `(`, and an operating system's reason
/// (`<text> (os error N)`), which names no file.
fn error_without_path(msg: &str) -> String {
    let cut = msg.find([':', '(']).unwrap_or(msg.len());
    let head = msg[..cut].trim_end();
    if head.is_empty() || head.contains(['/', '\\']) {
        return "error: the run stopped [the message names a path, which is not shown]".into();
    }
    if cut == msg.len() {
        return format!("error: {msg}");
    }
    let reason = msg[cut..]
        .strip_prefix(": ")
        .and_then(os_reason)
        .map_or(String::new(), |r| format!(": {r}"));
    format!("error: {head}{reason} [path not shown]")
}

/// The leading `<text> (os error N)` of `s`, as the standard library writes an
/// operating system's error, if `s` starts with one.
fn os_reason(s: &str) -> Option<&str> {
    const MARK: &str = " (os error ";
    let at = s.find(MARK)?;
    let text = &s[..at];
    let tail = &s[at + MARK.len()..];
    let close = tail.find(')')?;
    let plain = !text.is_empty() && !text.contains(['(', ')', '/', '\\', '"', '\'']);
    let code = &tail[..close];
    (plain && !code.is_empty() && code.bytes().all(|b| b.is_ascii_digit()))
        .then(|| &s[..at + MARK.len() + close + 1])
}

/// Folder Reverse names files by their name in IN: each file it leaves out (F9.5) and
/// each file it writes under a `.dup` name (spec 8.5), and the error that stops it may
/// end with a path. IN is meant to be a delivered copy, whose names hold tokens, but
/// nothing makes it one, and the window shows these lines and writes them to
/// RESULT.json, which may hold no original value (spec 14.2, 14.3). So a value in a
/// name is replaced by its category, as the core does for the names it shows (spec
/// 2.4): with the built-in detectors and the map's known values, as Reconcile does.
/// When the map cannot be read the name is not shown at all. The rule refuses by
/// default: only the two forms known to hold no name pass unchanged, an error loses its
/// path, and any other line is not shown.
fn hide_values_in_reverse_names(lines: Vec<String>, map: &Path) -> Vec<String> {
    use crate::engine::{Engine, KnownSet};
    let named = lines.iter().any(|l| {
        matches!(
            reverse_line(l),
            ReverseLine::LeftOut { .. } | ReverseLine::Dup { .. }
        )
    });
    // the map is read only when some line names a file
    let loaded = named
        .then(|| {
            crate::setup::read_map(map, true)
                .and_then(|v| Ok((v, crate::setup::prepare(&crate::setup::Common::default())?)))
                .ok()
        })
        .flatten();
    let known = loaded.as_ref().map(|(vault, _)| {
        KnownSet::build(vault, 0..vault.len(), &|cat: &str, orig: &str, entity| {
            !entity && crate::canon::is_wellknown(cat, orig)
        })
    });
    let engine = loaded
        .as_ref()
        .zip(known.as_ref())
        .map(|((_, prep), known)| Engine {
            dets: &prep.dets,
            known: vec![known],
            structured: false,
            dns: None,
        });
    let shown = |name: &str| -> String {
        match &engine {
            Some(engine) => {
                let parts: Vec<Vec<u8>> = name.split('/').map(|p| p.as_bytes().to_vec()).collect();
                crate::names::shown_path(engine, &parts, true).lossy()
            }
            None => NAME_NOT_SHOWN.to_string(),
        }
    };
    let masked = |l: &str| -> Option<String> {
        Some(match reverse_line(l) {
            ReverseLine::Plain => return None,
            ReverseLine::LeftOut { name, why } => {
                format!("{REVERSE_LEFT_OUT}{} ({why}", shown(name))
            }
            ReverseLine::Dup { name } => format!("warning: {}{REVERSE_DUP_END}", shown(name)),
            ReverseLine::Error(msg) => error_without_path(msg),
            ReverseLine::Unknown => {
                "warning: [a message that may name a file is not shown]".to_string()
            }
        })
    };
    lines.into_iter().map(|l| masked(&l).unwrap_or(l)).collect()
}

fn run_work(work: Work) -> Ended {
    match work {
        Work::Cli(c) => match cli::dispatch(*c) {
            Ok(Done::Text(t)) => (None, Some(t), 0, Vec::new()),
            Ok(Done::Summary(out)) => (Some(out.summary), None, out.code, out.stderr),
            Err(e) => (None, None, e.exit_code(), vec![e.to_string()]),
        },
        Work::Paste { text, map } => match commands::reverse_text(&text, &map) {
            Ok((restored, out)) => (Some(out.summary), Some(restored), out.code, out.stderr),
            Err(e) => (None, None, e.exit_code(), vec![e.to_string()]),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(action: Action, fields: &[(Field, &str)], opts: &[(&str, Value)]) -> Form {
        let mut f = Form::new(action);
        for (k, v) in fields {
            f.fields.insert(*k, v.to_string());
        }
        for (k, v) in opts {
            f.options.insert(k.to_string(), v.clone());
        }
        f
    }

    fn errors(f: &Form) -> Vec<Message> {
        match validate(f) {
            Ok(_) => Vec::new(),
            Err(m) => m,
        }
    }

    fn has(msgs: &[Message], field: &str) -> bool {
        msgs.iter()
            .any(|m| m.field == field && !m.message.trim().is_empty())
    }

    fn here() -> String {
        std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn missing_fields_are_named() {
        assert!(has(&errors(&form(Action::Scan, &[], &[])), "source"));
        let src = here();
        let m = errors(&form(Action::Strip, &[(Field::Source, &src)], &[]));
        assert!(has(&m, "target") && !has(&m, "source"));
        let m = errors(&form(Action::Reverse, &[(Field::In, &src)], &[]));
        assert!(has(&m, "out") && has(&m, "map"));
        let m = errors(&form(
            Action::Reconcile,
            &[(Field::In, &src), (Field::Out, "x")],
            &[],
        ));
        assert!(has(&m, "map"));
        assert!(has(
            &errors(&form(Action::Reverse, &[(Field::Paste, "")], &[])),
            "paste"
        ));
    }

    #[test]
    fn inputs_must_exist_and_fields_must_fit_the_action() {
        let m = errors(&form(
            Action::Strip,
            &[
                (Field::Source, "/no/such/folder/here"),
                (Field::Target, "t"),
            ],
            &[],
        ));
        assert!(has(&m, "source"));
        let m = errors(&form(
            Action::Scan,
            &[(Field::Source, &here()), (Field::Target, "t")],
            &[],
        ));
        assert!(has(&m, "target"));
        let m = errors(&form(
            Action::Reverse,
            &[(Field::Paste, "x"), (Field::In, &here())],
            &[("map", Value::Text("m.json".into()))],
        ));
        assert!(has(&m, "in"));
    }

    #[test]
    fn options_are_checked_by_name_and_kind() {
        let src = here();
        let base = [(Field::Source, src.as_str()), (Field::Target, "t")];
        let m = errors(&form(
            Action::Strip,
            &base,
            &[("map", Value::Text("m".into()))],
        ));
        assert!(has(&m, "map"), "{m:?}");
        let m = errors(&form(
            Action::Strip,
            &base,
            &[("no-extract", Value::Text("yes".into()))],
        ));
        assert!(has(&m, "no-extract"));
        let m = errors(&form(
            Action::Strip,
            &base,
            &[("profile", Value::List(vec!["a".into()]))],
        ));
        assert!(has(&m, "profile"));
        let m = errors(&form(
            Action::Strip,
            &base,
            &[("help", Value::Switch(true))],
        ));
        assert!(has(&m, "options"));
        let m = errors(&form(
            Action::Strip,
            &base,
            &[("a@example.com", Value::Switch(true))],
        ));
        assert!(
            has(&m, "options") && !format!("{m:?}").contains("example"),
            "{m:?}"
        );
        let m = errors(&form(
            Action::Scan,
            &base[..1],
            &[("map", Value::Text("m".into()))],
        ));
        assert!(has(&m, "map"), "{m:?}");
        // the parser's own checks, named by option
        let m = errors(&form(
            Action::Strip,
            &base,
            &[("max-bytes", Value::Text("lots".into()))],
        ));
        assert!(has(&m, "max-bytes"), "{m:?}");
        assert!(
            !format!("{m:?}").contains("lots"),
            "the value is echoed: {m:?}"
        );
        let m = errors(&form(
            Action::Strip,
            &base,
            &[("profile", Value::Text("nope".into()))],
        ));
        assert!(has(&m, "profile"), "{m:?}");
        let m = errors(&form(
            Action::Reverse,
            &[(Field::Paste, "x")],
            &[
                ("map", Value::Text("m".into())),
                ("project", Value::Text("p".into())),
            ],
        ));
        assert!(has(&m, "project"), "{m:?}");
    }

    #[test]
    fn the_argument_list_keeps_values_apart_from_options() {
        let src = here();
        let f = form(
            Action::Strip,
            &[(Field::Source, "-odd source"), (Field::Target, "--target")],
            &[
                ("exclude", Value::List(vec!["*.tmp".into(), "-x".into()])),
                ("no-extract", Value::Switch(true)),
                ("max-bytes", Value::Text("10".into())),
                ("profile", Value::Text(String::new())),
                ("emit-entities", Value::Switch(false)),
            ],
        );
        let argv: Vec<String> = arguments(&f)
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            argv,
            [
                "piiscrub-rs",
                "strip",
                "--no-progress",
                "--exclude=*.tmp",
                "--exclude=-x",
                "--max-bytes=10",
                "--no-extract",
                "--",
                "-odd source",
                "--target"
            ]
        );
        assert!(cli::parse_from(Program::Standard, arguments(&f)).is_ok());
        let f = form(
            Action::Reverse,
            &[(Field::In, &src), (Field::Out, "o")],
            &[("map", Value::Text("m".into()))],
        );
        let argv: Vec<String> = arguments(&f)
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(argv, ["piiscrub-rs", "reverse", "--map=m", "--", &src, "o"]);
        let argv = arguments(&form(Action::TokenGuide, &[], &[]));
        assert_eq!(argv, ["piiscrub-rs", "--token-guide"]);
    }

    #[test]
    fn refused_options_pass_the_parser_and_are_refused_by_the_run() {
        // --llm is hidden and refused by the run, exactly as on the command line
        let src = here();
        let f = form(
            Action::Strip,
            &[(Field::Source, &src), (Field::Target, "t")],
            &[("llm", Value::Switch(true))],
        );
        assert!(validate(&f).is_ok());
    }

    /// Sol's review of chunk C8, finding 1: every folder Reverse line is masked by
    /// default; only the two forms known to hold no name pass unchanged.
    #[test]
    fn folder_reverse_lines_are_masked_unless_known_to_hold_no_name() {
        let lines: Vec<String> = [
            "warning: the map is damaged: 2 entries whose key is not a token ignored",
            "warning: 3 item(s) left out of the reversed copy",
            "warning: left out of the reversed copy: a/x@example.com.png (no-extractor)",
            "warning: x@example.com.txt was written with a .dup suffix because another restored name is the same",
            "error: cannot write: Permission denied (os error 13) (/o/x@example.com.txt)",
            "error: map not found (/m/x@example.com/decode.json)",
            "error: could not make /o/x@example.com private to the current user (denied); protect it by hand",
            "error: interrupted",
            "error: internal error, please report it",
            "warning: some new line naming x@example.com",
            "note x@example.com",
        ]
        .iter()
        .map(|l| l.to_string())
        .collect();
        // a map that cannot be read: names are not shown at all
        let out = hide_values_in_reverse_names(lines.clone(), Path::new("/no/such/map.json"));
        assert_eq!(
            out,
            [
                "warning: the map is damaged: 2 entries whose key is not a token ignored",
                "warning: 3 item(s) left out of the reversed copy",
                "warning: left out of the reversed copy: [name not shown] (no-extractor)",
                "warning: [name not shown] was written with a .dup suffix because another restored name is the same",
                "error: cannot write: Permission denied (os error 13) [path not shown]",
                "error: map not found [path not shown]",
                "error: the run stopped [the message names a path, which is not shown]",
                "error: interrupted",
                "error: internal error, please report it",
                "warning: [a message that may name a file is not shown]",
                "warning: [a message that may name a file is not shown]",
            ]
        );
        for l in &out {
            assert!(!l.contains("x@example.com"), "{l}");
        }
        // lines that look like the named forms but are not exactly them are not shown
        let odd = vec![
            "warning: left out of the reversed copy: x@example.com".to_string(),
            "warning: x item(s) left out of the reversed copy".to_string(),
            "warning: the map is damaged: x@example.com entry whose key is not a token ignored"
                .to_string(),
        ];
        for l in hide_values_in_reverse_names(odd, Path::new("/no/such/map.json")) {
            assert_eq!(l, "warning: [a message that may name a file is not shown]");
        }
    }

    #[test]
    fn an_os_reason_is_kept_only_in_its_standard_form() {
        assert_eq!(
            os_reason("Permission denied (os error 13) (/p)"),
            Some("Permission denied (os error 13)")
        );
        assert_eq!(os_reason("bad \"x@example.com\" (os error 1)"), None);
        assert_eq!(os_reason("a/b (os error 1)"), None);
        assert_eq!(os_reason("text (os error x)"), None);
        assert_eq!(os_reason("no code"), None);
    }
}
