//! The window `piiscrub-rs-gui` (spec 14, chunk C8), apart from the drawing: the form
//! (generated from the command line's table), the checks, the runs on the command
//! line's own core, the headless test entry and what the window says about a result.
//! The drawing lives in the program itself (`src/bin/piiscrub-rs-gui/`), so this part
//! builds and is tested without the window toolkit.
//!
//! The window never runs the LLM pass (spec 14.2, Assumption A2): it runs the core as
//! `piiscrub-rs`, which refuses `--llm`, and the program holds no network code.

pub mod form;
pub mod headless;
pub mod session;
pub mod view;

use std::path::PathBuf;

use clap::Parser;

use crate::report::{PROMISE, VERSION_LINE};

const TEMPLATE: &str =
    "{name} {version}\n{about}\n\n{usage-heading} {usage}\n\n{all-args}{after-help}";
const AFTER: &str = "With no option it opens the window. The window does everything piiscrub-rs does, apart from the LLM second pass, which is only in piiscrub-rs-llm.";

/// The window program's own command line.
#[derive(Parser, Debug)]
#[command(
    name = "piiscrub-rs-gui",
    version = VERSION_LINE,
    about = PROMISE,
    help_template = TEMPLATE,
    after_help = AFTER
)]
pub struct GuiArgs {
    /// Run the form in REQUEST.json without opening a window (the test interface)
    #[arg(long, value_name = "REQUEST.json", requires = "result")]
    pub headless: Option<PathBuf>,
    /// Where --headless writes its result
    #[arg(long, value_name = "RESULT.json", requires = "headless")]
    pub result: Option<PathBuf>,
    /// Write the list of actions and options the window offers, and exit
    #[arg(
        long = "headless-form",
        value_name = "FORM.json",
        conflicts_with = "headless"
    )]
    pub headless_form: Option<PathBuf>,
}

/// The panic hook of the window program: one line, never a file name. The core names
/// the file being processed (spec 13, R24), but during the first pass that name is not
/// final and can hold a value only a later file makes known; the window never shows a
/// name before it is final (spec 14.2), and its terminal gets the same rule.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|_| {
        use std::io::Write;
        if crate::defect::quiet() {
            // a worker of `--jobs`: the run's own thread raises it again
            return;
        }
        let _ = writeln!(std::io::stderr().lock(), "{}", crate::defect::message(None));
    }));
}

/// Why the window could not open, in one plain line (spec 13): no display at all is
/// said plainly; otherwise the toolkit's message without the source locations it
/// carries (a build machine's paths, audit C8-2 item 6).
pub fn window_error(toolkit: &str) -> String {
    if cfg!(all(unix, not(target_os = "macos")))
        && ["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"]
            .iter()
            .all(|v| std::env::var_os(v).is_none_or(|x| x.is_empty()))
    {
        return "error: cannot open the window: no display was found (DISPLAY and \
                WAYLAND_DISPLAY are not set)"
            .into();
    }
    format!(
        "error: cannot open the window: {}",
        without_locations(toolkit)
    )
}

/// `text` without ` at <file>.rs:<line>[:<column>]` source locations, and on one line.
fn without_locations(text: &str) -> String {
    let one_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: Vec<&str> = Vec::new();
    let mut words = one_line.split(' ').peekable();
    while let Some(w) = words.next() {
        if w == "at" && words.peek().is_some_and(|n| is_location(n)) {
            words.next();
            if let Some(last) = out.last_mut() {
                *last = last.trim_end_matches(':');
            }
            continue;
        }
        out.push(w);
    }
    out.join(" ")
}

/// `<anything>.rs:<digits>[:<digits>][:]`
fn is_location(word: &str) -> bool {
    let w = word.trim_end_matches(':');
    let Some((file, nums)) = w.split_once(".rs:") else {
        return false;
    };
    !file.is_empty()
        && !nums.is_empty()
        && nums
            .split(':')
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// What the program does after reading its command line.
pub enum Entry {
    /// Open the window.
    Window,
    /// Exit with this code: a headless run, `--headless-form`, `--help`, `--version`
    /// or a usage error.
    Exit(i32),
}

/// Read the window program's command line and do everything that needs no window.
pub fn entry() -> Entry {
    let args = match GuiArgs::try_parse() {
        Ok(a) => a,
        Err(e) => {
            let _ = e.print();
            return Entry::Exit(e.exit_code());
        }
    };
    if let (Some(req), Some(res)) = (&args.headless, &args.result) {
        return Entry::Exit(headless::run(req, res));
    }
    if let Some(path) = &args.headless_form {
        return Entry::Exit(match headless::write_form(path) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("error: cannot write the form: {e} ({})", path.display());
                1
            }
        });
    }
    Entry::Window
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_line_is_well_formed() {
        GuiArgs::command().debug_assert();
        let help = GuiArgs::command().render_help().to_string();
        assert!(help.lines().take(5).any(|l| l == PROMISE), "{help}");
        assert!(GuiArgs::try_parse_from(["piiscrub-rs-gui", "--headless", "r.json"]).is_err());
        assert!(GuiArgs::try_parse_from(["piiscrub-rs-gui", "--result", "r.json"]).is_err());
        assert!(GuiArgs::try_parse_from(["piiscrub-rs-gui"]).is_ok());
    }

    /// Audit C8-2 item 6: the toolkit's message loses its source locations.
    #[test]
    fn a_toolkit_error_has_no_source_location() {
        let raw = "winit EventLoopError: os error at /home/someone/.cargo/registry/src/index/\
                   winit-0.30.13/src/platform_impl/linux/mod.rs:765: neither WAYLAND_DISPLAY \
                   nor WAYLAND_SOCKET nor DISPLAY is set.";
        let t = without_locations(raw);
        assert_eq!(
            t,
            "winit EventLoopError: os error neither WAYLAND_DISPLAY nor WAYLAND_SOCKET nor \
             DISPLAY is set."
        );
        assert!(!t.contains("/home") && !t.contains(".rs"), "{t}");
        let t = without_locations("failed: at C:\\b\\src\\x.rs:12:5 then\nmore");
        assert_eq!(t, "failed then more");
        // words that only look a little like a location stay
        assert_eq!(
            without_locations("look at main.rs: it"),
            "look at main.rs: it"
        );
        assert_eq!(without_locations("at x.rs:a1"), "at x.rs:a1");
    }
}
