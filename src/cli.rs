//! The command line (spec 2): `piiscrub-rs scan|strip|verify|reverse|reconcile`,
//! `--selftest`, `--token-guide`, `--version`. Parts of later chunks are refused, never
//! ignored (spec 2.7). `piiscrub-rs-llm` is the same command line with `strip --llm`
//! (spec 11, Q6).

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::commands;
use crate::config::Layer;
use crate::error::{Error, Result};
use crate::guide;
use crate::reconcile;
use crate::report::PROMISE;
use crate::revtree;
use crate::run::{self, Outcome, RunArgs};
use crate::setup::Common;

const TEMPLATE: &str =
    "{name} {version}\n{about}\n\n{usage-heading} {usage}\n\n{all-args}{after-help}";
/// A command's own help. It has no name line: clap would print `piiscrub-rs-strip`,
/// which is no program, and a command has no version; the usage line names it.
const SUB_TEMPLATE: &str = "{about}\n\n{usage-heading} {usage}\n\n{all-args}{after-help}";
const AFTER: &str = "This is the Rust edition of PII Scrubber. Exit codes: 0 done, 1 error, 2 usage, 3 vault locked, 10 verify found something, 12 done but something was left out, 130 interrupted.";
const AFTER_LLM: &str = "This is the Rust edition of PII Scrubber with the optional LLM second pass (strip --llm). Exit codes: 0 done, 1 error, 2 usage, 3 vault locked, 10 verify found something, 11 a model call failed with --llm-strict, 12 done but something was left out, 130 interrupted.";

#[derive(Parser, Debug)]
#[command(
    name = "piiscrub-rs",
    version = crate::report::VERSION_LINE,
    about = PROMISE,
    help_template = TEMPLATE,
    after_help = AFTER,
    arg_required_else_help = true,
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Run a built-in check of the engine and exit
    #[arg(long)]
    pub selftest: bool,
    /// Print a note that tells a model how to read the tokens, and exit
    #[arg(long = "token-guide")]
    pub token_guide: bool,
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Dry run: find values and write the scan report, change nothing
    #[command(help_template = SUB_TEMPLATE)]
    Scan(ScanArgs),
    /// Write the stripped copy, the map, the report and the manifest, then verify
    #[command(help_template = SUB_TEMPLATE)]
    Strip(StripArgs),
    /// Check a stripped copy for values that are still readable (changes nothing)
    #[command(help_template = SUB_TEMPLATE)]
    Verify(VerifyArgs),
    /// Put the real values back into a file or a whole folder using a decode map or vault map
    #[command(help_template = SUB_TEMPLATE)]
    Reverse(ReverseArgs),
    /// Write a copy of an earlier stripped copy with its out-of-date tokens replaced by the current ones
    #[command(help_template = SUB_TEMPLATE)]
    Reconcile(ReconcileArgs),
}

#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("tokens").required(true).multiple(true).args(["map", "project"])))]
pub struct ReconcileArgs {
    /// The earlier stripped copy (never changed)
    pub input: PathBuf,
    /// A new or empty folder for the rewritten copy
    pub output: PathBuf,
    /// The decode.json or vault map.json to take the current tokens from (wins over --project)
    #[arg(long, value_name = "MAP")]
    pub map: Option<PathBuf>,
    /// Project folder to take the current tokens from (no other run can use it meanwhile)
    #[arg(long, value_name = "DIR")]
    pub project: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct CommonArgs {
    /// TOML config file (piiscrub.toml)
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Named preset
    #[arg(long, value_parser = ["generic", "llm", "network-gear", "pcap-text", "syslog", "windows-logs"])]
    pub profile: Option<String>,
    /// Project folder that keeps one map, so a value gets the same token in every run
    #[arg(long, value_name = "DIR")]
    pub project: Option<PathBuf>,
    /// Entity table CSV (default: <project>/entities.csv)
    #[arg(long, value_name = "CSV")]
    pub entities: Option<PathBuf>,
    /// Turn a detector on by name (repeatable; the names are listed below)
    #[arg(long, value_name = "CAT")]
    pub enable: Vec<String>,
    /// Turn a detector off by name (repeatable; the names are listed below)
    #[arg(long, value_name = "CAT")]
    pub disable: Vec<String>,
    /// Only files matching this glob (repeatable)
    #[arg(long, value_name = "GLOB")]
    pub include: Vec<String>,
    /// Leave out files matching this glob (repeatable)
    #[arg(long, value_name = "GLOB")]
    pub exclude: Vec<String>,
    /// Files larger than N bytes are left out of the copy and listed
    #[arg(long = "max-bytes", value_name = "N")]
    pub max_bytes: Option<i64>,
    /// Accepted for compatibility; changes no output byte
    #[arg(long = "stream-threshold", value_name = "N")]
    pub stream_threshold: Option<i64>,
    /// No progress bar
    #[arg(long = "no-progress")]
    pub no_progress: bool,
    /// Turn every extractor off
    #[arg(long = "no-extract")]
    pub no_extract: bool,
    /// Turn one extractor off: archive, office, pcap, sqlite, structured (repeatable)
    #[arg(long = "extract-disable", value_name = "NAME")]
    pub extract_disable: Vec<String>,
}

#[derive(Args, Debug)]
pub struct ScanArgs {
    /// The folder to read
    pub source: PathBuf,
    #[command(flatten)]
    pub common: CommonArgs,
    /// Token style for new plain tokens
    #[arg(long = "alias-style", value_parser = ["opaque", "structured"])]
    pub alias_style: Option<String>,
    /// Write the map, reports and manifest here instead of SOURCE/_pii
    #[arg(long = "pii-dir", value_name = "DIR")]
    pub pii_dir: Option<PathBuf>,
    /// Write a starter entity table (entities_starter.csv) into the sensitive folder
    #[arg(long = "emit-entities")]
    pub emit_entities: bool,
}

#[derive(Args, Debug)]
pub struct StripArgs {
    /// The folder to read
    pub source: PathBuf,
    /// The folder for the stripped copy
    pub target: PathBuf,
    #[command(flatten)]
    pub common: CommonArgs,
    /// Token style for new plain tokens
    #[arg(long = "alias-style", value_parser = ["opaque", "structured"])]
    pub alias_style: Option<String>,
    /// Output shape: the text mirror, or one record per line as csv or jsonl
    #[arg(long = "out-format", value_parser = ["text", "csv", "jsonl"])]
    pub out_format: Option<String>,
    /// Write the map, reports and manifest here instead of SOURCE/_pii
    #[arg(long = "pii-dir", value_name = "DIR")]
    pub pii_dir: Option<PathBuf>,
    /// Write a starter entity table (entities_starter.csv) into the sensitive folder
    #[arg(long = "emit-entities")]
    pub emit_entities: bool,
    /// Read plain text files with N worker threads, 1 to 64; the output is the same
    #[arg(long, value_name = "N", default_value_t = 1, hide_default_value = true,
          value_parser = clap::value_parser!(u8).range(1..=64))]
    pub jobs: u8,
    #[command(flatten)]
    pub llm: LlmArgs,
}

/// The LLM options (spec 11). `piiscrub-rs` hides them and refuses them with a clear
/// message (decision Q6); `piiscrub-rs-llm` shows them.
#[derive(Args, Debug)]
pub struct LlmArgs {
    /// Second pass: ask a model about the already-scrubbed text
    #[arg(long, hide = true)]
    pub llm: bool,
    /// Request format: ollama (default), openai or anthropic
    #[arg(long = "llm-provider", hide = true, value_name = "NAME")]
    pub llm_provider: Option<String>,
    /// Model server (default http://127.0.0.1:11434)
    #[arg(long = "llm-endpoint", hide = true, value_name = "URL")]
    pub llm_endpoint: Option<String>,
    /// Model name (required, here or in the [llm] table)
    #[arg(long = "llm-model", hide = true, value_name = "NAME")]
    pub llm_model: Option<String>,
    /// Environment variable that holds the key (default PIISCRUB_LLM_KEY)
    #[arg(long = "llm-key-env", hide = true, value_name = "VAR")]
    pub llm_key_env: Option<String>,
    /// Allow an endpoint that is not this machine
    #[arg(long = "allow-cloud", hide = true)]
    pub allow_cloud: bool,
    /// Keep the key no longer than the pass needs it
    #[arg(long = "forget-key", hide = true)]
    pub forget_key: bool,
    /// Exit 11 when a model call fails
    #[arg(long = "llm-strict", hide = true)]
    pub llm_strict: bool,
}

/// Ids of the LLM options, shown in `piiscrub-rs-llm --help`.
const LLM_IDS: &[&str] = &[
    "llm",
    "llm_provider",
    "llm_endpoint",
    "llm_model",
    "llm_key_env",
    "allow_cloud",
    "forget_key",
    "llm_strict",
];

/// Which program is running: the standard one, or the build with the LLM pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    Standard,
    Llm,
}

impl Program {
    pub fn name(self) -> &'static str {
        match self {
            Program::Standard => "piiscrub-rs",
            Program::Llm => "piiscrub-rs-llm",
        }
    }

    /// The LLM pass is there only in `piiscrub-rs-llm` built with the `llm` feature.
    fn has_llm(self) -> bool {
        cfg!(feature = "llm") && self == Program::Llm
    }
}

impl LlmArgs {
    fn any(&self) -> bool {
        self.llm
            || self.llm_provider.is_some()
            || self.llm_endpoint.is_some()
            || self.llm_model.is_some()
            || self.llm_key_env.is_some()
            || self.allow_cloud
            || self.forget_key
            || self.llm_strict
    }
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// The stripped copy to check
    pub target: PathBuf,
    #[command(flatten)]
    pub common: CommonArgs,
    /// A decode.json or map.json for the known-value check
    #[arg(long, value_name = "MAP")]
    pub map: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct ReverseArgs {
    /// A file, or a folder whose files and names are all reversed
    pub input: PathBuf,
    /// The output file, or a new or empty folder (made private: it holds real values)
    pub output: PathBuf,
    /// The decode.json or vault map.json
    #[arg(long, value_name = "MAP", required = true)]
    pub map: PathBuf,
}

fn positive(v: Option<i64>, name: &str) -> Result<Option<u64>> {
    match v {
        None => Ok(None),
        Some(n) if n > 0 => Ok(Some(n as u64)),
        Some(_) => Err(Error::Op(format!("{name} must be above 0"))),
    }
}

fn common(
    c: &CommonArgs,
    alias_style: Option<&String>,
    out_format: Option<&String>,
) -> Result<Common> {
    let layer = Layer {
        enable: c.enable.clone(),
        disable: c.disable.clone(),
        include: c.include.clone(),
        exclude: c.exclude.clone(),
        max_bytes: positive(c.max_bytes, "--max-bytes")?,
        stream_threshold: positive(c.stream_threshold, "--stream-threshold")?,
        alias_style: alias_style.cloned(),
        out_format: out_format.cloned(),
        extract_enabled: c.no_extract.then_some(false),
        extract_disable: c.extract_disable.clone(),
        ..Layer::default()
    };
    Ok(Common {
        config: c.config.clone(),
        profile: c.profile.clone(),
        project: c.project.clone(),
        entities: c.entities.clone(),
        layer,
        no_progress: c.no_progress,
    })
}

pub enum Done {
    Summary(Outcome),
    Text(String),
}

/// The command-line table under the program's own name. The parser is built from it,
/// and so is the window's form (spec 14.2), so the two cannot drift.
pub fn command(program: Program) -> clap::Command {
    let mut cmd = Cli::command().name(program.name()).bin_name(program.name());
    // the commands that take --enable and --disable name the detectors under their
    // options; the window lists them itself, with what each finds
    let names = detector_names();
    for sub in ["scan", "strip", "verify"] {
        cmd = cmd.mut_subcommand(sub, |s| s.after_help(&names));
    }
    if program.has_llm() {
        cmd = cmd.after_help(AFTER_LLM).mut_subcommand("strip", |mut s| {
            for id in LLM_IDS {
                s = s.mut_arg(*id, |a| a.hide(false));
            }
            s
        });
    }
    cmd
}

/// The detector names for `--enable` and `--disable`, and which are off by default,
/// made from the detectors' own table.
fn detector_names() -> String {
    let all: Vec<&str> = crate::detect::BUILTINS.iter().map(|b| b.0).collect();
    let off: Vec<&str> = crate::detect::BUILTINS
        .iter()
        .filter(|b| !b.3)
        .map(|b| b.0)
        .collect();
    format!(
        "Detector names for --enable and --disable: {}. Off unless enabled: {}. The README says what each finds.",
        all.join(", "),
        off.join(", ")
    )
}

/// Parse the command line under the program's own name.
pub fn parse(program: Program) -> std::result::Result<Cli, clap::Error> {
    parse_from(program, std::env::args_os())
}

/// Parse the given arguments (the first is the program name) as `parse` does: the
/// window checks and runs its form through this (spec 14.1 item 4, 14.2).
pub fn parse_from<I, T>(program: Program, args: I) -> std::result::Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let m = command(program).try_get_matches_from(args)?;
    Cli::from_arg_matches(&m)
}

/// The whole program: parse, run, print the one JSON document, exit (spec 2.3, 2.4).
pub fn main(program: Program) -> ExitCode {
    // a panic prints one `error:` line and exits 101 (spec 13, R24)
    crate::defect::install();
    crate::interrupt::install();
    let parsed = match parse(program) {
        Ok(c) => c,
        Err(e) => {
            let code = e.exit_code();
            let _ = e.print();
            return ExitCode::from(code as u8);
        }
    };
    let code = match dispatch_as(parsed, program) {
        Ok(Done::Text(t)) => {
            let _ = writeln!(std::io::stdout().lock(), "{t}");
            0
        }
        Ok(Done::Summary(out)) => {
            let _ = writeln!(
                std::io::stdout().lock(),
                "{}",
                crate::json::to_stdout_string(&out.summary)
            );
            let mut err = std::io::stderr().lock();
            for line in &out.stderr {
                let _ = writeln!(err, "{line}");
            }
            out.code
        }
        Err(e) => {
            let _ = writeln!(std::io::stderr().lock(), "{e}");
            e.exit_code()
        }
    };
    ExitCode::from(code as u8)
}

/// Whether this strip runs the LLM pass: only with `--llm`, only in the build that has
/// it. Elsewhere any LLM option is refused (D-Q6.2); in `piiscrub-rs-llm` an LLM option
/// without `--llm` is refused too, never ignored (spec 2.7).
fn wants_llm(program: Program, l: &LlmArgs) -> Result<bool> {
    if !program.has_llm() {
        return if l.any() {
            Err(Error::Usage(
                "--llm is not in this build; use piiscrub-rs-llm".into(),
            ))
        } else {
            Ok(false)
        };
    }
    if !l.llm && l.any() {
        return Err(Error::Usage(
            "the --llm-* options, --allow-cloud and --forget-key need --llm".into(),
        ));
    }
    Ok(l.llm)
}

#[cfg(feature = "llm")]
fn strip_with_llm(args: &RunArgs, l: &LlmArgs) -> Result<Outcome> {
    run::run_with(args, Some(&|cfg| crate::llm::prepare(l, cfg)))
}

#[cfg(not(feature = "llm"))]
fn strip_with_llm(_: &RunArgs, _: &LlmArgs) -> Result<Outcome> {
    Err(Error::Usage(
        "--llm is not in this build; use piiscrub-rs-llm".into(),
    ))
}

/// Run the parsed command line of `piiscrub-rs`.
pub fn dispatch(cli: Cli) -> Result<Done> {
    dispatch_as(cli, Program::Standard)
}

/// Run the parsed command line of the given program.
pub fn dispatch_as(cli: Cli, program: Program) -> Result<Done> {
    if cli.token_guide {
        if cli.selftest || cli.cmd.is_some() {
            return Err(Error::Usage(
                "--token-guide takes no other option or command".into(),
            ));
        }
        return Ok(Done::Text(guide::TEXT.into()));
    }
    if cli.selftest {
        return match commands::selftest() {
            Ok(()) => Ok(Done::Text("selftest: OK".into())),
            Err(e) => Err(Error::Op(format!("selftest: {e}"))),
        };
    }
    match cli.cmd {
        None => Err(Error::Usage(format!(
            "no command given; see {} --help",
            program.name()
        ))),
        Some(Cmd::Reconcile(a)) => reconcile::reconcile(&reconcile::Args {
            input: a.input,
            output: a.output,
            map: a.map,
            project: a.project,
        })
        .map(Done::Summary),
        Some(Cmd::Scan(a)) => {
            let c = common(&a.common, a.alias_style.as_ref(), None)?;
            let args = RunArgs {
                source: a.source,
                target: None,
                common: c,
                pii_dir: a.pii_dir,
                emit_entities: a.emit_entities,
                jobs: 1,
            };
            run::run(&args).map(Done::Summary)
        }
        Some(Cmd::Strip(a)) => {
            let llm = wants_llm(program, &a.llm)?;
            let c = common(&a.common, a.alias_style.as_ref(), a.out_format.as_ref())?;
            let args = RunArgs {
                source: a.source,
                target: Some(a.target),
                common: c,
                pii_dir: a.pii_dir,
                emit_entities: a.emit_entities,
                jobs: a.jobs.into(),
            };
            if llm {
                strip_with_llm(&args, &a.llm).map(Done::Summary)
            } else {
                run::run(&args).map(Done::Summary)
            }
        }
        Some(Cmd::Verify(a)) => {
            let c = common(&a.common, None, None)?;
            commands::verify(&a.target, &c, a.map.as_deref()).map(Done::Summary)
        }
        Some(Cmd::Reverse(a)) if a.input.is_dir() => {
            revtree::reverse_tree(&a.input, &a.output, &a.map).map(Done::Summary)
        }
        Some(Cmd::Reverse(a)) => commands::reverse(&a.input, &a.output, &a.map).map(Done::Summary),
    }
}
