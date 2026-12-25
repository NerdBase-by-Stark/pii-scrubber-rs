//! `piiscrub-rs-llm`: the command line with the optional LLM second pass (spec 11,
//! decision Q6). The same source as `piiscrub-rs`, built with the cargo feature `llm`.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use piiscrub_rs::cli::{self, Program};

fn main() -> ExitCode {
    cli::main(Program::Llm)
}
