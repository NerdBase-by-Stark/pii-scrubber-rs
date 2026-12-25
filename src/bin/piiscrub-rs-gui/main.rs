//! `piiscrub-rs-gui`: the window of the Rust edition of PII Scrubber (spec 14, chunk
//! C8). It does everything `piiscrub-rs` does, on the same core, apart from the LLM
//! second pass (Assumption A2). `--headless REQUEST.json --result RESULT.json` runs a
//! form without a window; that is how the window is tested (spec 14.3).
#![forbid(unsafe_code)]
// no console window beside the window on Windows (spec 15)
#![windows_subsystem = "windows"]

mod window;

use std::process::ExitCode;

use piiscrub_rs::gui::{self, Entry};

fn main() -> ExitCode {
    // a panic prints one `error:` line and the run's lock and staging are released as
    // it unwinds (spec 13, R24); the line names no file, as the window never shows a
    // name before it is final (spec 14.2)
    gui::install_panic_hook();
    // Ctrl+C stops a run as Cancel does (spec 13, 14.1 item 6)
    piiscrub_rs::interrupt::install();
    let code = match gui::entry() {
        Entry::Exit(code) => code,
        Entry::Window => window::run(),
    };
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
