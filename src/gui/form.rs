//! The window's form (spec 14.1, 14.3): the actions, the fields each one uses, and the
//! options each one offers, generated from the command-line table the parser is built
//! from (spec 14.2), so the window and the command line cannot drift.

use std::collections::BTreeMap;

use clap::ArgAction;

use crate::cli::{self, Program};

/// What the window can do: every command of spec 2.1 (D-Q8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Action {
    Scan,
    Strip,
    Verify,
    Reverse,
    Reconcile,
    Selftest,
    TokenGuide,
}

impl Action {
    pub const ALL: [Action; 7] = [
        Action::Scan,
        Action::Strip,
        Action::Verify,
        Action::Reverse,
        Action::Reconcile,
        Action::Selftest,
        Action::TokenGuide,
    ];

    /// The name in `REQUEST.json` and in `--headless-form` (spec 14.3).
    pub fn name(self) -> &'static str {
        match self {
            Action::Scan => "scan",
            Action::Strip => "strip",
            Action::Verify => "verify",
            Action::Reverse => "reverse",
            Action::Reconcile => "reconcile",
            Action::Selftest => "selftest",
            Action::TokenGuide => "token-guide",
        }
    }

    pub fn from_name(name: &str) -> Option<Action> {
        Action::ALL.into_iter().find(|a| a.name() == name)
    }

    /// The name on the window's button.
    pub fn label(self) -> &'static str {
        match self {
            Action::Scan => "Scan",
            Action::Strip => "Strip",
            Action::Verify => "Verify",
            Action::Reverse => "Reverse",
            Action::Reconcile => "Reconcile",
            Action::Selftest => "Self-test",
            Action::TokenGuide => "Token guide",
        }
    }

    /// The command line's subcommand, for the actions that have one.
    pub fn subcommand(self) -> Option<&'static str> {
        match self {
            Action::Scan => Some("scan"),
            Action::Strip => Some("strip"),
            Action::Verify => Some("verify"),
            Action::Reverse => Some("reverse"),
            Action::Reconcile => Some("reconcile"),
            Action::Selftest | Action::TokenGuide => None,
        }
    }

    /// The fields this action can use, in the order the window shows them. Reverse
    /// takes `in` and `out`, or `paste` instead of both.
    pub fn fields(self) -> &'static [Field] {
        match self {
            Action::Scan => &[Field::Source],
            Action::Strip => &[Field::Source, Field::Target],
            Action::Verify => &[Field::Target],
            Action::Reverse => &[Field::In, Field::Out, Field::Paste],
            Action::Reconcile => &[Field::In, Field::Out],
            Action::Selftest | Action::TokenGuide => &[],
        }
    }

    /// One line on what the action does: the command line's own help line.
    pub fn about(self) -> String {
        match self.subcommand() {
            Some(sub) => cli::command(Program::Standard)
                .find_subcommand(sub)
                .and_then(|c| c.get_about().map(|a| a.to_string()))
                .unwrap_or_default(),
            None => {
                let id = match self {
                    Action::Selftest => "selftest",
                    _ => "token_guide",
                };
                let help = cli::command(Program::Standard)
                    .get_arguments()
                    .find(|a| a.get_id() == id)
                    .and_then(|a| a.get_help().map(|h| h.to_string()))
                    .unwrap_or_default();
                // the command line exits after these; the window stays open
                help.trim_end_matches(" and exit")
                    .trim_end_matches(',')
                    .to_string()
            }
        }
    }
}

/// A field of the form that is not an option: the command's positional arguments, and
/// the pasted text of Reverse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    Source,
    Target,
    In,
    Out,
    Paste,
}

impl Field {
    pub const ALL: [Field; 5] = [
        Field::Source,
        Field::Target,
        Field::In,
        Field::Out,
        Field::Paste,
    ];

    /// The key in `REQUEST.json` (spec 14.3).
    pub fn name(self) -> &'static str {
        match self {
            Field::Source => "source",
            Field::Target => "target",
            Field::In => "in",
            Field::Out => "out",
            Field::Paste => "paste",
        }
    }

    pub fn from_name(name: &str) -> Option<Field> {
        Field::ALL.into_iter().find(|f| f.name() == name)
    }

    pub fn label(self) -> &'static str {
        match self {
            Field::Source => "Source folder",
            Field::Target => "Target folder",
            Field::In => "Input",
            Field::Out => "Output",
            Field::Paste => "Pasted text",
        }
    }
}

impl Field {
    /// One line on what the field is for: the command line's own help line for that
    /// argument. Pasted text is not an argument and has none.
    pub fn help(self, action: Action) -> String {
        let id = match self {
            Field::Source => "source",
            Field::Target => "target",
            Field::In => "input",
            Field::Out => "output",
            Field::Paste => return String::new(),
        };
        action
            .subcommand()
            .and_then(|sub| {
                cli::command(Program::Standard)
                    .find_subcommand(sub)
                    .and_then(|c| c.get_positionals().find(|a| a.get_id() == id).cloned())
            })
            .and_then(|a| a.get_help().map(|h| h.to_string()))
            .unwrap_or_default()
    }
}

/// A description as the window shows it: the README's line without its code marks.
pub fn plain(text: &str) -> String {
    text.replace('`', "")
}

/// One detector as the window lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detector {
    pub name: &'static str,
    /// Its token, such as `<IP_n>`.
    pub token: String,
    /// Whether it is on when no option, profile or config changes it.
    pub on: bool,
    pub finds: String,
}

/// Every built-in detector with what it finds, for the window's list under the options.
pub fn detectors() -> Vec<Detector> {
    crate::detect::BUILTINS
        .iter()
        .map(|&(name, prefix, _, on)| Detector {
            name,
            token: format!("<{prefix}_n>"),
            on,
            finds: crate::detect::DESCRIPTIONS
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, d)| plain(d))
                .unwrap_or_default(),
        })
        .collect()
}

/// What the action does not look for unless it is told to: the detectors that are off,
/// by name, and the names nobody can find without a list. Empty for an action that
/// takes no detector options.
pub fn not_found_by_default(action: Action) -> Vec<String> {
    if !offered(action).iter().any(|o| o.name == "enable") {
        return Vec::new();
    }
    let off: Vec<String> = detectors()
        .into_iter()
        .filter(|d| !d.on)
        .map(|d| format!("{} ({})", lower_first(&d.finds), d.name))
        .collect();
    vec![
        format!(
            "Off by default: {}. Turn one on by name under --enable, with a profile, or in the config file.",
            off.join("; ")
        ),
        "There is no detector for national ID numbers, dates of birth or street addresses."
            .to_string(),
        "Names of people, sites and devices in ordinary text are found only if you list them, in an entity table (--entities) or a denylist in the config file (--config), or if a custom rule in that file matches them. By default, two kinds are found without a list: a host name with a known ending, such as core.example.com, and a user name after a key word, such as user= or login:."
            .to_string(),
    ]
}

/// The text with a lower-case first letter, unless it starts with an abbreviation.
fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match (c.next(), c.clone().next()) {
        (Some(a), Some(b)) if a.is_ascii_uppercase() && b.is_ascii_lowercase() => {
            format!("{}{}", a.to_ascii_lowercase(), c.as_str())
        }
        _ => s.to_string(),
    }
}

/// What a choice of an option means, where the choice needs saying: a profile.
pub fn choice_help(option: &str, choice: &str) -> Option<String> {
    match option {
        "profile" => crate::config::PROFILES
            .iter()
            .find(|(n, _)| *n == choice)
            .map(|(_, d)| format!("Changes: {}", lower_first(&plain(d)))),
        _ => None,
    }
}

/// The kind of control an option gets (spec 14.1 item 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A tick box.
    Switch,
    /// A list editor, for a repeatable option.
    List,
    /// A choice from a fixed set.
    Choice(Vec<String>),
    /// A number field.
    Number,
    /// A path field with a file picker.
    File,
    /// A path field with a folder picker.
    Folder,
    /// Free text.
    Text,
}

/// One option of one action, as the command line defines it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptionSpec {
    /// The long name without the dashes, as in `REQUEST.json`.
    pub name: String,
    pub kind: Kind,
    /// The command line's help line for it.
    pub help: String,
    /// Hidden from `--help`: an option this build refuses (spec 2.7), or one only
    /// another program offers. The window shows no control for it.
    pub hidden: bool,
}

/// Options the window accepts for no action: they make the parser print text and
/// exit, which a form has no use for.
const NEVER: &[&str] = &["help", "version"];

/// Options the window accepts but shows no control for, because it always behaves as
/// if they were given: the window draws its own progress, never a bar on stderr.
const IMPLIED: &[&str] = &["no-progress"];

fn kind_of(arg: &clap::Arg) -> Kind {
    match arg.get_action() {
        ArgAction::SetTrue => return Kind::Switch,
        ArgAction::Append => return Kind::List,
        _ => {}
    }
    let choices: Vec<String> = arg
        .get_possible_values()
        .iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| v.get_name().to_string())
        .collect();
    if !choices.is_empty() {
        return Kind::Choice(choices);
    }
    let value_name = arg
        .get_value_names()
        .and_then(|v| v.first())
        .map(|v| v.as_str().to_string())
        .unwrap_or_default();
    match value_name.as_str() {
        "DIR" => Kind::Folder,
        "PATH" | "CSV" | "MAP" => Kind::File,
        "N" => Kind::Number,
        _ => Kind::Text,
    }
}

/// Every option the command line accepts for the action, hidden ones included, in
/// the order the parser lists them. Self-test and Token guide take none.
pub fn accepted(action: Action) -> Vec<OptionSpec> {
    let Some(sub) = action.subcommand() else {
        return Vec::new();
    };
    let cmd = cli::command(Program::Standard);
    let Some(sc) = cmd.find_subcommand(sub) else {
        return Vec::new();
    };
    sc.get_arguments()
        .filter(|a| !a.is_positional())
        .filter_map(|a| {
            let long = a.get_long()?;
            if NEVER.contains(&long) {
                return None;
            }
            Some(OptionSpec {
                name: long.to_string(),
                kind: kind_of(a),
                help: a.get_help().map(|h| h.to_string()).unwrap_or_default(),
                hidden: a.is_hide_set() || IMPLIED.contains(&long),
            })
        })
        .collect()
}

/// Whether some action accepts an option of this name: the form's own vocabulary,
/// which messages may name. Any other text of a request is never echoed.
pub fn is_option_name(name: &str) -> bool {
    Action::ALL
        .into_iter()
        .any(|a| accepted(a).iter().any(|o| o.name == name))
}

/// The options the window shows a control for: every option the command's `--help`
/// lists apart from `--no-progress` (D-Q8.1, D-Q8.3).
pub fn offered(action: Action) -> Vec<OptionSpec> {
    accepted(action).into_iter().filter(|o| !o.hidden).collect()
}

/// A value the form holds for one option (spec 14.3: a string or number for a value,
/// a list for a repeatable option, `true` for a switch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Text(String),
    List(Vec<String>),
    Switch(bool),
}

/// The form as the window holds it, and as `REQUEST.json` describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Form {
    pub action: Action,
    pub fields: BTreeMap<Field, String>,
    pub options: BTreeMap<String, Value>,
}

impl Form {
    pub fn new(action: Action) -> Form {
        Form {
            action,
            fields: BTreeMap::new(),
            options: BTreeMap::new(),
        }
    }

    /// A field's text, or `None` when it is empty.
    pub fn field(&self, f: Field) -> Option<&str> {
        self.fields
            .get(&f)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }

    /// An option's value, or `None` when it is not set (an empty text, an empty list
    /// or an unticked box is not set).
    pub fn option(&self, name: &str) -> Option<&Value> {
        self.options.get(name).filter(|v| match v {
            Value::Text(t) => !t.is_empty(),
            Value::List(l) => !l.is_empty(),
            Value::Switch(b) => *b,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_path_field_and_every_choice_of_a_profile_has_a_description() {
        for a in Action::ALL {
            for f in a.fields() {
                let help = f.help(a);
                assert_eq!(
                    help.is_empty(),
                    *f == Field::Paste,
                    "{} {}",
                    a.name(),
                    f.name()
                );
            }
            for spec in offered(a) {
                assert!(!spec.help.is_empty(), "{} --{}", a.name(), spec.name);
                if let (Kind::Choice(choices), "profile") = (&spec.kind, spec.name.as_str()) {
                    for c in choices {
                        let help = choice_help("profile", c).unwrap_or_default();
                        assert!(help.starts_with("Changes: "), "{c}");
                        assert!(!help.contains('`'), "{help}");
                    }
                }
            }
        }
        assert_eq!(choice_help("alias-style", "opaque"), None);
        for a in Action::ALL {
            let about = a.about();
            assert!(!about.is_empty() && !about.contains("exit"), "{about}");
        }
    }

    #[test]
    fn the_command_line_names_every_detector_where_one_can_be_chosen() {
        let cmd = cli::command(Program::Standard);
        for a in Action::ALL {
            let Some(sub) = a.subcommand().and_then(|s| cmd.find_subcommand(s)) else {
                continue;
            };
            let after = sub.get_after_help().map(|h| h.to_string());
            if not_found_by_default(a).is_empty() {
                assert_eq!(after, None, "{}", a.name());
                continue;
            }
            let after = after.unwrap_or_default();
            for d in detectors() {
                assert!(after.contains(d.name), "{}: {}", a.name(), d.name);
            }
            assert!(
                after.contains("Off unless enabled: mac_bare, phone."),
                "{after}"
            );
        }
    }

    #[test]
    fn what_is_off_by_default_is_named_where_detectors_can_be_chosen() {
        let all = detectors();
        assert_eq!(all.len(), crate::detect::BUILTINS.len());
        assert!(
            all.iter()
                .all(|d| !d.finds.is_empty() && !d.finds.contains('`'))
        );
        let off: Vec<&str> = all.iter().filter(|d| !d.on).map(|d| d.name).collect();
        assert_eq!(off, ["mac_bare", "phone"]);
        for a in [Action::Scan, Action::Strip, Action::Verify] {
            let lines = not_found_by_default(a);
            assert!(lines[0].contains("phone numbers (phone)"), "{}", lines[0]);
            assert!(lines[0].contains("(mac_bare)"), "{}", lines[0]);
            assert!(lines[0].starts_with("Off by default: "));
            assert!(lines[0].contains("with a profile, or in the config file"));
            assert!(lines[2].contains("user= or login:"), "{}", lines[2]);
            assert!(lines[2].contains("core.example.com"), "{}", lines[2]);
        }
        for a in [
            Action::Reverse,
            Action::Reconcile,
            Action::Selftest,
            Action::TokenGuide,
        ] {
            assert!(not_found_by_default(a).is_empty(), "{}", a.name());
        }
    }

    #[test]
    fn every_action_has_a_unique_name() {
        for a in Action::ALL {
            assert_eq!(Action::from_name(a.name()), Some(a));
        }
        assert_eq!(Action::from_name("token_guide"), None);
        for f in Field::ALL {
            assert_eq!(Field::from_name(f.name()), Some(f));
        }
    }

    #[test]
    fn kinds_come_from_the_parser_table() {
        let strip = accepted(Action::Strip);
        let kind = |n: &str| strip.iter().find(|o| o.name == n).map(|o| o.kind.clone());
        assert_eq!(kind("no-extract"), Some(Kind::Switch));
        assert_eq!(kind("exclude"), Some(Kind::List));
        assert_eq!(kind("max-bytes"), Some(Kind::Number));
        assert_eq!(kind("jobs"), Some(Kind::Number));
        assert_eq!(kind("project"), Some(Kind::Folder));
        assert_eq!(kind("pii-dir"), Some(Kind::Folder));
        assert_eq!(kind("config"), Some(Kind::File));
        assert_eq!(kind("entities"), Some(Kind::File));
        match kind("profile") {
            Some(Kind::Choice(c)) => assert!(c.contains(&"network-gear".to_string())),
            other => panic!("profile is {other:?}"),
        }
        assert_eq!(
            kind("out-format"),
            Some(Kind::Choice(vec![
                "text".into(),
                "csv".into(),
                "jsonl".into()
            ]))
        );
        assert_eq!(
            accepted(Action::Verify)
                .iter()
                .find(|o| o.name == "map")
                .map(|o| o.kind.clone()),
            Some(Kind::File)
        );
    }

    #[test]
    fn refused_and_implied_options_get_no_control() {
        let strip = offered(Action::Strip);
        for hidden in ["llm", "llm-model", "allow-cloud", "no-progress"] {
            assert!(!strip.iter().any(|o| o.name == hidden), "{hidden} shown");
            assert!(
                accepted(Action::Strip).iter().any(|o| o.name == hidden),
                "{hidden} not accepted"
            );
        }
        assert!(!accepted(Action::Strip).iter().any(|o| o.name == "help"));
        assert!(offered(Action::Selftest).is_empty());
        assert!(offered(Action::TokenGuide).is_empty());
    }

    #[test]
    fn each_command_offers_what_its_help_lists() {
        for a in Action::ALL {
            let Some(sub) = a.subcommand() else { continue };
            let mut cmd = cli::command(Program::Standard);
            let help = cmd
                .find_subcommand_mut(sub)
                .expect("subcommand")
                .render_help()
                .to_string();
            let offered: Vec<String> = offered(a).into_iter().map(|o| o.name).collect();
            for word in help.split(|c: char| c.is_whitespace() || c == ',') {
                let Some(name) = word.strip_prefix("--") else {
                    continue;
                };
                let name: String = name
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                if name.is_empty() || name == "help" || name == "no-progress" {
                    continue;
                }
                assert!(offered.contains(&name), "{sub}: --{name} not offered");
            }
        }
    }

    #[test]
    fn the_control_that_turns_an_extractor_off_names_every_one() {
        for a in [Action::Scan, Action::Strip] {
            let o = offered(a);
            let o = o.iter().find(|o| o.name == "extract-disable").unwrap();
            assert_eq!(o.kind, Kind::List);
            let named: Vec<&str> = o.help.split([' ', ',', ':']).collect();
            for x in crate::config::EXTRACTORS {
                assert!(named.contains(x), "{x} is not in: {}", o.help);
            }
        }
    }

    #[test]
    fn empty_values_are_not_set() {
        let mut f = Form::new(Action::Strip);
        f.fields.insert(Field::Source, String::new());
        f.options.insert("exclude".into(), Value::List(vec![]));
        f.options.insert("no-extract".into(), Value::Switch(false));
        f.options
            .insert("profile".into(), Value::Text(String::new()));
        assert_eq!(f.field(Field::Source), None);
        assert_eq!(f.option("exclude"), None);
        assert_eq!(f.option("no-extract"), None);
        assert_eq!(f.option("profile"), None);
        assert!(!Action::Strip.about().is_empty());
        assert!(!Action::TokenGuide.about().is_empty());
        assert!(!Action::Selftest.about().is_empty());
    }
}
