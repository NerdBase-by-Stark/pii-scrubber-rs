//! Configuration (spec 3): profile, then the config file, then the command line.
//! Lists are merged without duplicates; single values are overridden by the later layer.
//! Every key, type, category and rule is checked before any file is read.

use std::path::{Path, PathBuf};

use crate::detect;
use crate::error::{Error, Result};

pub const EXTRACTORS: &[&str] = &["archive", "office", "pcap", "sqlite", "structured"];
const LOOKAROUND_HINT: &str = "rewrite the rule without look-around: match the surrounding text and put the part to replace in a group named pii, for example (?P<pii>...)";

#[derive(Clone, Debug, PartialEq)]
pub enum RuleKind {
    Regex,
    Literal,
}

#[derive(Clone, Debug)]
pub struct CustomRule {
    pub name: String,
    pub kind: RuleKind,
    pub value: String,
    /// The pattern as compiled: ASCII-only `\w`, `\d`, `\s` and `\b` (spec 4.4).
    pub compiled: Option<String>,
}

/// One layer of settings; `None` means "not set here".
#[derive(Clone, Debug, Default)]
pub struct Layer {
    pub enable: Vec<String>,
    pub disable: Vec<String>,
    pub custom: Vec<CustomRule>,
    pub allowlist: Vec<String>,
    pub denylist: Vec<String>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub max_bytes: Option<u64>,
    pub stream_threshold: Option<u64>,
    pub alias_style: Option<String>,
    pub out_format: Option<String>,
    pub keep_wellknown: Option<bool>,
    pub extra_tlds: Vec<String>,
    pub keep_syslog_pairs: Option<bool>,
    pub extract_enabled: Option<bool>,
    pub extract_disable: Vec<String>,
    pub extract_limits: ExtractLimits<Option<u64>>,
    pub llm: LlmLayer,
}

/// The limits of every extraction (spec 3 `[extract]`, 9.1): expanded bytes per source
/// file, archive nesting depth and members per source file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtractLimits<T> {
    pub max_out_bytes: T,
    pub max_depth: T,
    pub max_members: T,
}

impl ExtractLimits<u64> {
    /// The defaults of spec 3 `[extract]`.
    pub const DEFAULT: ExtractLimits<u64> = ExtractLimits {
        max_out_bytes: 512 * 1024 * 1024,
        max_depth: 3,
        max_members: 50_000,
    };
}

/// The `[llm]` table (spec 3, 11). Only `piiscrub-rs-llm` uses it, and only with
/// `--llm`; it never holds a key, only the name of the variable that does.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LlmLayer {
    pub provider: Option<String>,
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub key_env: Option<String>,
    pub max_chars: Option<u64>,
}

/// The settings a run uses.
#[derive(Clone, Debug)]
pub struct Config {
    pub enabled: Vec<String>,
    pub custom: Vec<CustomRule>,
    pub allowlist: Vec<String>,
    pub denylist: Vec<String>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub max_bytes: u64,
    pub stream_threshold: u64,
    pub structured: bool,
    pub keep_wellknown: bool,
    pub extra_tlds: Vec<String>,
    pub keep_syslog_pairs: bool,
    pub extract_enabled: bool,
    pub extract_disable: Vec<String>,
    /// The extraction limits (`[extract] max_out_bytes`, `max_depth`, `max_members`).
    pub extract_limits: ExtractLimits<u64>,
    pub llm: LlmLayer,
    pub config_file: Option<PathBuf>,
    /// Record output (spec 8.6); `None` is the text mirror.
    pub out_format: Option<crate::records::Format>,
}

fn push_unique(dst: &mut Vec<String>, src: &[String]) {
    for s in src {
        if !dst.contains(s) {
            dst.push(s.clone());
        }
    }
}

impl Layer {
    fn merge(&mut self, o: &Layer) {
        push_unique(&mut self.enable, &o.enable);
        push_unique(&mut self.disable, &o.disable);
        self.custom.extend(o.custom.iter().cloned());
        push_unique(&mut self.allowlist, &o.allowlist);
        push_unique(&mut self.denylist, &o.denylist);
        push_unique(&mut self.include, &o.include);
        push_unique(&mut self.exclude, &o.exclude);
        push_unique(&mut self.extra_tlds, &o.extra_tlds);
        push_unique(&mut self.extract_disable, &o.extract_disable);
        macro_rules! over {
            ($($f:ident),*) => { $( if o.$f.is_some() { self.$f = o.$f.clone(); } )* };
        }
        over!(
            max_bytes,
            stream_threshold,
            alias_style,
            out_format,
            keep_wellknown,
            keep_syslog_pairs,
            extract_enabled
        );
        let (a, b) = (&mut self.llm, &o.llm);
        macro_rules! over_llm {
            ($($f:ident),*) => { $( if b.$f.is_some() { a.$f = b.$f.clone(); } )* };
        }
        over_llm!(provider, endpoint, model, key_env, max_chars);
        let (mine, theirs) = (&mut self.extract_limits, &o.extract_limits);
        mine.max_out_bytes = theirs.max_out_bytes.or(mine.max_out_bytes);
        mine.max_depth = theirs.max_depth.or(mine.max_depth);
        mine.max_members = theirs.max_members.or(mine.max_members);
    }
}

/// The profiles and what each changes, in plain words. The window shows the line of
/// the chosen one and README.md holds the same lines; unit tests keep them equal, and
/// equal to the names the command line accepts.
pub const PROFILES: &[(&str, &str)] = &[
    ("generic", "Nothing."),
    (
        "network-gear",
        "Turns `mac_bare` on, and `credit_card`, `windows_user_path` and `windows_sid` off.",
    ),
    (
        "syslog",
        "Reads only `*.log` and `*.txt`, and leaves syslog words such as `daemon.info` as written.",
    ),
    ("windows-logs", "Reads only `*.log`, `*.txt` and `*.csv`."),
    ("pcap-text", "Reads only `*.txt` and `*.csv`."),
    (
        "llm",
        "Writes JSONL records and uses the `structured` token style.",
    ),
];

/// A profile's settings (spec 3).
pub fn profile(name: &str) -> Result<Layer> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut l = Layer::default();
    match name {
        "generic" => {}
        "network-gear" => {
            l.disable = s(&["credit_card", "windows_user_path", "windows_sid"]);
            l.enable = s(&["mac_bare"]);
        }
        "syslog" => {
            l.include = s(&["*.log", "*.txt"]);
            l.keep_syslog_pairs = Some(true);
        }
        "windows-logs" => l.include = s(&["*.log", "*.txt", "*.csv"]),
        "pcap-text" => l.include = s(&["*.txt", "*.csv"]),
        "llm" => {
            l.alias_style = Some("structured".into());
            l.out_format = Some("jsonl".into());
        }
        other => return Err(Error::Usage(format!("unknown profile {other}"))),
    }
    Ok(l)
}

fn err(path: &Path, msg: impl std::fmt::Display) -> Error {
    Error::Op(format!("{}: {msg}", path.display()))
}

fn strings(path: &Path, key: &str, v: &toml::Value) -> Result<Vec<String>> {
    let arr = v
        .as_array()
        .ok_or_else(|| err(path, format!("{key} must be a list of strings")))?;
    arr.iter()
        .map(|x| {
            x.as_str()
                .map(str::to_string)
                .ok_or_else(|| err(path, format!("{key} must be a list of strings")))
        })
        .collect()
}

fn positive(path: &Path, key: &str, v: &toml::Value) -> Result<u64> {
    match v.as_integer() {
        Some(n) if n > 0 => Ok(n as u64),
        _ => Err(err(path, format!("{key} must be a whole number above 0"))),
    }
}

fn boolean(path: &Path, key: &str, v: &toml::Value) -> Result<bool> {
    v.as_bool()
        .ok_or_else(|| err(path, format!("{key} must be true or false")))
}

fn string(path: &Path, key: &str, v: &toml::Value) -> Result<String> {
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| err(path, format!("{key} must be a string")))
}

fn table<'a>(path: &Path, key: &str, v: &'a toml::Value) -> Result<&'a toml::Table> {
    v.as_table()
        .ok_or_else(|| err(path, format!("[{key}] must be a table")))
}

/// Read and check a config file (spec 3, F4.1, Q5).
pub fn load_file(path: &Path) -> Result<Layer> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| err(path, format!("cannot read the config file: {e}")))?;
    // the parser's own message quotes the line, which can hold a denylist word or a
    // rule's text, so only where the problem is gets printed (spec 2.4)
    let doc: toml::Table = text.parse().map_err(|e: toml::de::Error| {
        match e.span().map(|sp| line_col(&text, sp.start)) {
            Some((line, col)) => err(path, format!("not valid TOML at line {line}, column {col}")),
            None => err(path, "not valid TOML"),
        }
    })?;
    let mut l = Layer::default();
    for (k, v) in &doc {
        match k.as_str() {
            "detectors" => {
                for (dk, dv) in table(path, k, v)? {
                    match dk.as_str() {
                        "enable" => l.enable = strings(path, "detectors.enable", dv)?,
                        "disable" => l.disable = strings(path, "detectors.disable", dv)?,
                        other => return Err(err(path, format!("unknown key detectors.{other}"))),
                    }
                }
            }
            "custom" => {
                let arr = v
                    .as_array()
                    .ok_or_else(|| err(path, "[[custom]] must be a list of tables"))?;
                for (i, item) in arr.iter().enumerate() {
                    l.custom.push(custom_rule(path, i, item)?);
                }
            }
            "allowlist" => l.allowlist = strings(path, k, v)?,
            "denylist" => l.denylist = strings(path, k, v)?,
            "include" => l.include = strings(path, k, v)?,
            "exclude" => l.exclude = strings(path, k, v)?,
            "max_bytes" => l.max_bytes = Some(positive(path, k, v)?),
            "stream_threshold" => l.stream_threshold = Some(positive(path, k, v)?),
            "alias_style" => l.alias_style = Some(string(path, k, v)?),
            "out_format" => l.out_format = Some(string(path, k, v)?),
            "keep_wellknown" => l.keep_wellknown = Some(boolean(path, k, v)?),
            "keep_syslog_pairs" => l.keep_syslog_pairs = Some(boolean(path, k, v)?),
            "extra_tlds" => {
                l.extra_tlds = extra_tlds(
                    path,
                    &strings(path, k, v)
                        .map_err(|_| err(path, "extra_tlds must be a list of host-name endings"))?,
                )?
            }
            "extract" => {
                for (ek, ev) in table(path, k, v)? {
                    match ek.as_str() {
                        "enabled" => {
                            l.extract_enabled = Some(boolean(path, "extract.enabled", ev)?)
                        }
                        "disable" => l.extract_disable = strings(path, "extract.disable", ev)?,
                        "max_out_bytes" => {
                            l.extract_limits.max_out_bytes =
                                Some(positive(path, "extract.max_out_bytes", ev)?)
                        }
                        "max_depth" => {
                            l.extract_limits.max_depth =
                                Some(positive(path, "extract.max_depth", ev)?)
                        }
                        "max_members" => {
                            l.extract_limits.max_members =
                                Some(positive(path, "extract.max_members", ev)?)
                        }
                        other => return Err(err(path, format!("unknown key extract.{other}"))),
                    }
                }
            }
            "llm" => {
                // kept for piiscrub-rs-llm; no setting here can turn the pass on (spec 11)
                for (lk, lv) in table(path, k, v)? {
                    let key = format!("llm.{lk}");
                    match lk.as_str() {
                        "provider" => l.llm.provider = Some(string(path, &key, lv)?),
                        "endpoint" => l.llm.endpoint = Some(string(path, &key, lv)?),
                        "model" => l.llm.model = Some(string(path, &key, lv)?),
                        "key_env" => l.llm.key_env = Some(string(path, &key, lv)?),
                        "max_chars" => l.llm.max_chars = Some(positive(path, &key, lv)?),
                        "enabled" => {
                            boolean(path, "llm.enabled", lv)?;
                        }
                        other => return Err(err(path, format!("unknown key llm.{other}"))),
                    }
                }
            }
            other => return Err(err(path, format!("unknown key {other}"))),
        }
    }
    Ok(l)
}

/// The 1-based line and column (in characters) of byte offset `at` in `text`.
fn line_col(text: &str, at: usize) -> (usize, usize) {
    let at = crate::text::floor_boundary(text, at.min(text.len()));
    let before = &text[..at];
    let line = before.bytes().filter(|&b| b == b'\n').count() + 1;
    let start = before.rfind('\n').map_or(0, |k| k + 1);
    (line, before[start..].chars().count() + 1)
}

/// F4.1: labels of ASCII letters, digits and `-` joined by dots, optional leading dot.
fn extra_tlds(path: &Path, v: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for (k, e) in v.iter().enumerate() {
        let t = e.strip_prefix('.').unwrap_or(e).to_ascii_lowercase();
        let ok = !t.is_empty()
            && t.split('.').all(|lab| {
                !lab.is_empty() && lab.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if !ok {
            return Err(err(
                path,
                format!("extra_tlds entry {} is not a host-name ending", k + 1),
            ));
        }
        out.push(t);
    }
    Ok(out)
}

/// One `[[custom]]` table, the `i`-th from 0. Messages name the rule by its number and
/// name (the name is a token prefix, written into every output it matches) and never
/// quote its pattern, which can hold a real value (spec 2.4).
fn custom_rule(path: &Path, i: usize, v: &toml::Value) -> Result<CustomRule> {
    let n = i + 1;
    let t = v
        .as_table()
        .ok_or_else(|| err(path, format!("custom rule {n} must be a table")))?;
    let mut name = None;
    let mut kind = RuleKind::Regex;
    let mut value = None;
    for (k, x) in t {
        match k.as_str() {
            "name" => name = Some(string(path, "custom.name", x)?),
            "value" => value = Some(string(path, "custom.value", x)?),
            "type" => {
                kind = match string(path, "custom.type", x)?.as_str() {
                    "regex" => RuleKind::Regex,
                    "literal" => RuleKind::Literal,
                    _ => {
                        return Err(err(
                            path,
                            format!("custom rule {n}: type must be regex or literal"),
                        ));
                    }
                }
            }
            other => return Err(err(path, format!("unknown key custom.{other}"))),
        }
    }
    let name = name.ok_or_else(|| err(path, format!("custom rule {n} needs a name")))?;
    let value =
        value.ok_or_else(|| err(path, format!("custom rule {n} ('{name}') needs a value")))?;
    if value.is_empty() {
        return Err(err(
            path,
            format!("custom rule {n} ('{name}') has an empty value"),
        ));
    }
    let compiled = match kind {
        RuleKind::Literal => None,
        RuleKind::Regex => {
            let p = ascii_classes(&value).map_err(|feature| match feature {
                "look-ahead" | "look-behind" => err(
                    path,
                    format!(
                        "custom rule {n} ('{name}') uses {feature}, which is not supported; {LOOKAROUND_HINT}"
                    ),
                ),
                other => err(
                    path,
                    format!("custom rule {n} ('{name}') uses {other}, which is not supported"),
                ),
            })?;
            // the compiler's message quotes the pattern: only a fixed sentence is printed
            if regex::Regex::new(&p).is_err() {
                return Err(err(
                    path,
                    format!(
                        "custom rule {n} ('{name}') is not a regular expression this build can compile"
                    ),
                ));
            }
            Some(p)
        }
    };
    Ok(CustomRule {
        name,
        kind,
        value,
        compiled,
    })
}

/// Rewrite `\w`, `\d`, `\s`, `\b` (and their negations) to ASCII-only forms, and
/// refuse look-around and back-references (spec 4.4, Q5).
fn ascii_classes(p: &str) -> std::result::Result<String, &'static str> {
    const W: &str = "0-9A-Za-z_";
    const S: &str = "\\t\\n\\x0B\\x0C\\r ";
    let chars: Vec<char> = p.chars().collect();
    let mut out = String::with_capacity(p.len() + 16);
    let mut depth = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            let n = chars[i + 1];
            i += 2;
            let inside = depth > 0;
            let rep: Option<String> = match n {
                'd' => Some(if inside { "0-9".into() } else { "[0-9]".into() }),
                'D' => Some("[^0-9]".into()),
                'w' => Some(if inside { W.into() } else { format!("[{W}]") }),
                'W' => Some(format!("[^{W}]")),
                's' => Some(if inside { S.into() } else { format!("[{S}]") }),
                'S' => Some(format!("[^{S}]")),
                'b' if !inside => Some("(?-u:\\b)".into()),
                'B' if !inside => Some("(?-u:\\B)".into()),
                '1'..='9' if !inside => return Err("back-references"),
                'k' if !inside && chars.get(i) == Some(&'<') => return Err("back-references"),
                _ => None,
            };
            match rep {
                Some(r) => out.push_str(&r),
                None => {
                    out.push('\\');
                    out.push(n);
                }
            }
            continue;
        }
        if depth == 0 && c == '(' && chars.get(i + 1) == Some(&'?') {
            let rest: String = chars[i + 2..chars.len().min(i + 4)].iter().collect();
            if rest.starts_with('=') || rest.starts_with('!') {
                return Err("look-ahead");
            }
            if rest.starts_with("<=") || rest.starts_with("<!") {
                return Err("look-behind");
            }
        }
        if c == '[' {
            depth += 1;
            out.push(c);
            i += 1;
            // a leading ^ and a leading ] are part of the class
            if chars.get(i) == Some(&'^') {
                out.push('^');
                i += 1;
            }
            if chars.get(i) == Some(&']') {
                out.push_str("\\]");
                i += 1;
            }
            continue;
        }
        if c == ']' && depth > 0 {
            depth -= 1;
        }
        out.push(c);
        i += 1;
    }
    Ok(out)
}

/// Options from the command line, as one more layer.
pub struct Cli<'a> {
    pub profile: Option<&'a str>,
    pub config: Option<&'a Path>,
    pub layer: Layer,
}

/// Resolve the run's settings: profile, then `--config` (or the vault's
/// `piiscrub.toml`, feature F7), then the command line.
pub fn resolve(cli: Cli, vault_config: Option<&Path>) -> Result<Config> {
    let mut l = Layer::default();
    if let Some(p) = cli.profile {
        l.merge(&profile(p)?);
    }
    let file = match cli.config {
        Some(p) => Some(p.to_path_buf()),
        None => vault_config.filter(|p| p.is_file()).map(Path::to_path_buf),
    };
    if let Some(p) = &file {
        if !p.is_file() {
            return Err(err(p, "config file not found"));
        }
        let fl = load_file(p)?;
        if let Some(f) = fl.out_format.as_deref() {
            check_out_format(f, p)?;
        }
        l.merge(&fl);
    }
    if let Some(f) = cli.layer.out_format.as_deref() {
        check_out_format(f, Path::new("command line"))?;
    }
    l.merge(&cli.layer);
    let names = detect::builtin_names();
    // a name is not repeated in the message: it may have come from a config file (2.4)
    if l.enable
        .iter()
        .chain(&l.disable)
        .any(|c| !names.contains(&c.as_str()))
    {
        return Err(Error::Op(format!(
            "an unknown detector category is named; valid names: {}",
            names.join(", ")
        )));
    }
    if l.extract_disable
        .iter()
        .any(|x| !EXTRACTORS.contains(&x.as_str()))
    {
        return Err(Error::Op(format!(
            "an unknown extractor name is given; valid names: {}",
            EXTRACTORS.join(", ")
        )));
    }
    let structured = match l.alias_style.as_deref() {
        None | Some("opaque") => false,
        Some("structured") => true,
        Some(_) => {
            let at = file
                .as_ref()
                .map(|p| format!("{}: ", p.display()))
                .unwrap_or_default();
            return Err(Error::Op(format!(
                "{at}alias_style must be opaque or structured"
            )));
        }
    };
    let enabled = detect::BUILTINS
        .iter()
        .filter(|b| {
            !l.disable.iter().any(|d| d == b.0) && (b.3 || l.enable.iter().any(|e| e == b.0))
        })
        .map(|b| b.0.to_string())
        .collect();
    Ok(Config {
        enabled,
        custom: l.custom,
        allowlist: l.allowlist,
        denylist: l.denylist,
        include: l.include,
        exclude: l.exclude,
        max_bytes: l.max_bytes.unwrap_or(1 << 62),
        stream_threshold: l.stream_threshold.unwrap_or(50 * 1024 * 1024),
        structured,
        keep_wellknown: l.keep_wellknown.unwrap_or(true),
        extra_tlds: l.extra_tlds,
        keep_syslog_pairs: l.keep_syslog_pairs.unwrap_or(false),
        extract_enabled: l.extract_enabled.unwrap_or(true),
        extract_disable: l.extract_disable,
        extract_limits: ExtractLimits {
            max_out_bytes: l
                .extract_limits
                .max_out_bytes
                .unwrap_or(ExtractLimits::DEFAULT.max_out_bytes),
            max_depth: l
                .extract_limits
                .max_depth
                .unwrap_or(ExtractLimits::DEFAULT.max_depth),
            max_members: l
                .extract_limits
                .max_members
                .unwrap_or(ExtractLimits::DEFAULT.max_members),
        },
        llm: l.llm,
        config_file: file,
        out_format: l
            .out_format
            .as_deref()
            .and_then(crate::records::Format::parse),
    })
}

fn check_out_format(f: &str, where_: &Path) -> Result<()> {
    match f {
        "text" | "csv" | "jsonl" => Ok(()),
        other => Err(Error::Op(format!(
            "{}: out_format must be text, csv or jsonl, not {other}",
            where_.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_profile_is_described_and_the_readme_has_the_same_line() {
        let readme = include_str!("../README.md");
        for (name, changes) in PROFILES {
            assert!(profile(name).is_ok(), "{name}");
            let row = format!("| `{name}` | {changes} |");
            assert!(readme.contains(&row), "README lacks the row: {row}");
        }
        // the names the command line accepts for --profile, no more and no fewer
        let cmd = crate::cli::command(crate::cli::Program::Standard);
        let arg = cmd
            .find_subcommand("strip")
            .and_then(|c| c.get_arguments().find(|a| a.get_id() == "profile"))
            .unwrap();
        let mut accepted: Vec<String> = arg
            .get_possible_values()
            .iter()
            .map(|v| v.get_name().to_string())
            .collect();
        let mut described: Vec<String> = PROFILES.iter().map(|p| p.0.to_string()).collect();
        accepted.sort();
        described.sort();
        assert_eq!(accepted, described);
    }

    #[test]
    fn ascii_rewrite_and_lookaround() {
        assert_eq!(ascii_classes(r"id=\d+").unwrap(), "id=[0-9]+");
        assert_eq!(ascii_classes(r"[\w.]+").unwrap(), "[0-9A-Za-z_.]+");
        assert_eq!(ascii_classes(r"(?<=id=)[0-9]+"), Err("look-behind"));
        assert_eq!(ascii_classes(r"[0-9]+(?=ms)"), Err("look-ahead"));
        assert!(ascii_classes(r"serial=(?P<pii>[A-Z0-9]{8})").is_ok());
        assert!(ascii_classes(r"(?<pii>x)").is_ok());
        assert_eq!(ascii_classes(r"(a)\1"), Err("back-references"));
    }
}
