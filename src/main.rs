//! `piiscrub-rs`: the command line of the Rust edition of PII Scrubber.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use piiscrub_rs::cli::{self, Program};

fn main() -> ExitCode {
    cli::main(Program::Standard)
}
