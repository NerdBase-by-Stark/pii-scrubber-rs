//! The headless entry, the window's test interface (spec 14.3):
//! `piiscrub-rs-gui --headless REQUEST.json --result RESULT.json` and
//! `piiscrub-rs-gui --headless-form FORM.json`. It reads and writes files, not
//! streams, because the Windows window program has no console.
//!
//! The request fills the same `Form` the window fills, and is checked, started and
//! cancelled by the same functions the buttons call (`session`).

use std::io::Read;
use std::path::Path;

use serde_json::Value as Js;

use super::form::{self, Action, Field, Form, Value};
use super::session::{self, Finished, Message};
use crate::fsutil;
use crate::json::{self, J, Obj};

/// The largest `REQUEST.json` read; it holds a form, and at most a pasted text.
const MAX_REQUEST: u64 = 64 << 20;

/// The most items a request may hold: values (text, numbers, lists, objects, `true`,
/// `false`, `null`) and the names of object members. A form holds a few dozen; the cap
/// keeps the parsed request small whatever the file holds (audit C8-2 item 5: 30
/// million numbers took 3.8 GB before they were refused).
const MAX_ITEMS: usize = 100_000;

/// Whether the JSON text holds more than `MAX_ITEMS` items, counted without parsing
/// it. An item starts at a `"` that opens a string, at `[` or `{`, and at the first
/// character of a number or of `true`, `false` or `null`. For valid JSON the count is
/// exact; anything else is refused by the parser afterwards.
fn too_many_items(bytes: &[u8]) -> bool {
    let (mut n, mut in_str, mut esc, mut in_word) = (0usize, false, false, false);
    for &b in bytes {
        if in_str {
            match (esc, b) {
                (true, _) => esc = false,
                (false, b'\\') => esc = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
            continue;
        }
        let starts = match b {
            b'"' => {
                in_str = true;
                true
            }
            b'[' | b'{' => true,
            b'-' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'.' | b'+' => !in_word,
            _ => false,
        };
        // a number or word goes on until a character that cannot be part of one
        in_word = matches!(b, b'-' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'.' | b'+');
        if starts {
            n += 1;
            if n > MAX_ITEMS {
                return true;
            }
        }
    }
    false
}

/// The keys of the request that are not fields or options.
const ACTION: &str = "action";
const OPTIONS: &str = "options";
const CANCEL_AFTER: &str = "cancel_after_files";
/// Options the request may also give at its top level, as the window's own fields.
const TOP_OPTIONS: &[&str] = &["map", "profile", "project", "entities"];

/// A request read into the form, and when to press Cancel.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub form: Form,
    pub cancel_after_files: Option<u64>,
}

/// Read `REQUEST.json` into a form. Anything that does not fit the form is a message
/// beside the field it names, never ignored.
pub fn parse_request(bytes: &[u8]) -> Result<Request, Vec<Message>> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    if too_many_items(bytes) {
        return Err(vec![Message::new(
            "request",
            format!(
                "REQUEST.json holds more than {MAX_ITEMS} values and names; a form holds \
                 far fewer"
            ),
        )]);
    }
    let doc: Js = serde_json::from_slice(bytes).map_err(|e| {
        vec![Message::new(
            "request",
            format!("REQUEST.json is not valid JSON: {e}"),
        )]
    })?;
    let Js::Object(top) = doc else {
        return Err(vec![Message::new(
            "request",
            "REQUEST.json must hold one object",
        )]);
    };
    let mut msgs = Vec::new();
    let action = match top.get(ACTION) {
        Some(Js::String(a)) => Action::from_name(a),
        _ => None,
    };
    let Some(action) = action else {
        let names: Vec<&str> = Action::ALL.iter().map(|a| a.name()).collect();
        return Err(vec![Message::new(
            ACTION,
            format!("choose an action: one of {}", names.join(", ")),
        )]);
    };
    let mut form = Form::new(action);
    let mut cancel_after_files = None;
    for (key, value) in &top {
        let key = key.as_str();
        if key == ACTION {
            continue;
        }
        if key == CANCEL_AFTER {
            match value {
                Js::Null => {}
                Js::Number(n) if n.as_u64().is_some() => cancel_after_files = n.as_u64(),
                _ => msgs.push(Message::new(key, "must be a whole number of files")),
            }
        } else if key == OPTIONS {
            match value {
                Js::Null => {}
                Js::Object(opts) => {
                    for (name, v) in opts {
                        match option_value(v) {
                            Ok(Some(val)) => {
                                form.options.insert(name.clone(), val);
                            }
                            Ok(None) => {}
                            // a name the form does not know is never echoed (spec 14.3)
                            Err(m) if form::is_option_name(name) => {
                                msgs.push(Message::new(name, m));
                            }
                            Err(m) => msgs.push(Message::new(OPTIONS, m)),
                        }
                    }
                }
                _ => msgs.push(Message::new(key, "must be an object")),
            }
        } else if let Some(f) = Field::from_name(key) {
            match value {
                Js::Null => {}
                Js::String(s) => {
                    form.fields.insert(f, s.clone());
                }
                _ => msgs.push(Message::new(key, "must be text")),
            }
        } else if !TOP_OPTIONS.contains(&key) {
            // the key is not echoed: RESULT.json holds no text of the request (spec 14.3)
            let mut keys = vec![ACTION, OPTIONS, CANCEL_AFTER];
            keys.extend(Field::ALL.iter().map(|f| f.name()));
            keys.extend(TOP_OPTIONS);
            msgs.push(Message::new(
                "request",
                format!(
                    "holds a key that is not part of the form; the keys are: {}",
                    keys.join(", ")
                ),
            ));
        }
    }
    // the window's own fields for options: the same value may also be in `options`
    for &name in TOP_OPTIONS {
        match top.get(name) {
            None | Some(Js::Null) => {}
            Some(Js::String(s)) if s.is_empty() => {}
            Some(Js::String(s)) => {
                let v = Value::Text(s.clone());
                match form.options.get(name) {
                    Some(other) if form.option(name).is_some() && *other != v => {
                        msgs.push(Message::new(name, "given twice, with two different values"));
                    }
                    _ => {
                        form.options.insert(name.to_string(), v);
                    }
                }
            }
            Some(_) => msgs.push(Message::new(name, "must be text")),
        }
    }
    if msgs.is_empty() {
        Ok(Request {
            form,
            cancel_after_files,
        })
    } else {
        Err(msgs)
    }
}

/// One option's value: a string or number for a value, a list for a repeatable
/// option, `true` or `false` for a switch; `null` leaves it unset.
fn option_value(v: &Js) -> Result<Option<Value>, String> {
    Ok(Some(match v {
        Js::Null => return Ok(None),
        Js::Bool(b) => Value::Switch(*b),
        Js::String(s) => Value::Text(s.clone()),
        Js::Number(n) => Value::Text(n.to_string()),
        Js::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                match it {
                    Js::String(s) => out.push(s.clone()),
                    Js::Number(n) => out.push(n.to_string()),
                    _ => return Err("a list must hold text or numbers".into()),
                }
            }
            Value::List(out)
        }
        Js::Object(_) => return Err("must be text, a number, a list or true".into()),
    }))
}

fn read_request(path: &Path) -> std::io::Result<Vec<u8>> {
    let f = std::fs::File::open(path)?;
    let mut data = Vec::new();
    f.take(MAX_REQUEST + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_REQUEST {
        return Err(std::io::Error::other(format!(
            "larger than {} MiB",
            MAX_REQUEST >> 20
        )));
    }
    Ok(data)
}

/// Run one request and write its result. Returns the exit code, which is the command
/// line's: 2 when validation stops the run, 130 when cancelled (spec 14.3).
pub fn run(request: &Path, result: &Path) -> i32 {
    let (validation, finished, code, messages) = match read_request(request) {
        Err(e) => (
            Vec::new(),
            None,
            1,
            vec![format!(
                "error: cannot read the request: {e} ({})",
                request.display()
            )],
        ),
        Ok(bytes) => match parse_request(&bytes) {
            Err(msgs) => (msgs, None, 2, Vec::new()),
            Ok(req) => match session::validate(&req.form) {
                Err(msgs) => (msgs, None, 2, Vec::new()),
                Ok(plan) => match run_plan(plan, req.cancel_after_files) {
                    Ok(f) => {
                        let code = f.exit_code;
                        (Vec::new(), Some(f), code, Vec::new())
                    }
                    Err(m) => (Vec::new(), None, 1, vec![format!("error: {}", m.message)]),
                },
            },
        },
    };
    let doc = result_doc(&validation, finished.as_ref(), code, messages);
    let mut bytes = json::to_stdout_string(&doc).into_bytes();
    bytes.push(b'\n');
    // a pasted Reverse puts real values in the result, so it is private from the start
    if let Err(e) = fsutil::write_atomic(result, &bytes, true) {
        eprintln!("error: cannot write the result: {e} ({})", result.display());
        return 1;
    }
    code
}

/// Start the checked form and wait for it; press Cancel once `cancel_after` files are
/// done, as a person watching the progress would.
fn run_plan(plan: session::Plan, cancel_after: Option<u64>) -> Result<Finished, Message> {
    let running = session::start(
        plan,
        Box::new(move |p| {
            if cancel_after.is_some_and(|n| p.done as u64 >= n) {
                session::cancel();
            }
        }),
    )?;
    if cancel_after == Some(0) {
        running.cancel();
    }
    Ok(running.wait())
}

/// `RESULT.json` (spec 14.3). `messages` carries what the command line would print on
/// stderr (warnings, or the error), which the window shows too.
fn result_doc(
    validation: &[Message],
    finished: Option<&Finished>,
    exit_code: i32,
    mut messages: Vec<String>,
) -> J {
    let validation = J::Arr(
        validation
            .iter()
            .map(|m| {
                Obj::new()
                    .put("field", J::s(&m.field))
                    .put("message", J::s(&m.message))
                    .build()
            })
            .collect(),
    );
    let (summary, text, updates, last, cancelled) = match finished {
        Some(f) => {
            messages.extend(f.messages.iter().cloned());
            (
                f.summary.clone().unwrap_or(J::Null),
                J::opt_s(f.text.as_deref()),
                f.progress.updates,
                [f.progress.done, f.progress.total],
                f.cancelled,
            )
        }
        None => (J::Null, J::Null, 0, [0, 0], false),
    };
    Obj::new()
        .put("validation", validation)
        .put("summary", summary)
        .put("text", text)
        .put("exit_code", J::Int(exit_code as i64))
        .put("progress_updates", J::Int(updates as i64))
        .put(
            "last_progress",
            J::Arr(last.iter().map(|&n| J::Int(n as i64)).collect()),
        )
        .put("cancelled", J::Bool(cancelled))
        .put(
            "messages",
            J::Arr(messages.iter().map(|m| J::s(m)).collect()),
        )
        .build()
}

/// The form's own list of what it offers, for every action (spec 14.3):
/// `{"commands": {"scan": ["config", ...], ..., "selftest": [], "token-guide": []}}`.
pub fn form_doc() -> J {
    let mut commands = Obj::new();
    for a in Action::ALL {
        let names = form::offered(a)
            .into_iter()
            .map(|o| J::s(&o.name))
            .collect();
        commands.push(a.name(), J::Arr(names));
    }
    Obj::new().put("commands", commands.build()).build()
}

/// Write `form_doc` to `path`.
pub fn write_form(path: &Path) -> std::io::Result<()> {
    fsutil::write_atomic(path, &json::to_file_bytes(&form_doc()), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad(text: &str) -> Vec<Message> {
        parse_request(text.as_bytes()).expect_err("should be refused")
    }

    /// Audit C8-2 item 5: a request with a huge number of items is refused before it
    /// is parsed, and one at the limit is still read.
    #[test]
    fn a_request_with_too_many_items_is_refused_before_parsing() {
        let refused = |text: &str| {
            parse_request(text.as_bytes())
                .err()
                .is_some_and(|m| m.len() == 1 && m[0].message.contains("more than 100000"))
        };
        // the document, "action", "scan", "options", its object, "enable", the list:
        // seven items before the list's elements
        let list = |n: usize, item: &str| {
            format!(
                r#"{{"action": "scan", "options": {{"enable": [{}]}}}}"#,
                vec![item; n].join(", ")
            )
        };
        for item in ["1", "-2.5e+3", "true", "null", r#""x""#, "[]", "{}"] {
            assert!(
                too_many_items(list(MAX_ITEMS - 7 + 1, item).as_bytes()),
                "{item}"
            );
            assert!(
                !too_many_items(list(MAX_ITEMS - 7, item).as_bytes()),
                "{item}"
            );
        }
        assert!(refused(&list(MAX_ITEMS, "1")));
        // members count by name and value: Sol's 50,000 empty objects are 100,001 items
        let members =
            |n: usize| format!(r#"{{"action": "scan"{}}}"#, r#", "options": {}"#.repeat(n));
        assert!(!too_many_items(members((MAX_ITEMS - 3) / 2).as_bytes()));
        assert!(too_many_items(members((MAX_ITEMS - 3) / 2 + 1).as_bytes()));
        // commas, brackets and braces inside strings are not items
        let text = format!(
            r#"{{"action": "reverse", "paste": "{}"}}"#,
            ",[{1".repeat(MAX_ITEMS)
        );
        let r = parse_request(text.as_bytes()).expect("pasted text is one item");
        assert_eq!(
            r.form.field(Field::Paste).map(str::len),
            Some(4 * MAX_ITEMS)
        );
        // an escaped quote does not end the string
        let text = format!(
            r#"{{"action": "reverse", "paste": "\"{}"}}"#,
            "[".repeat(MAX_ITEMS)
        );
        assert!(parse_request(text.as_bytes()).is_ok());
    }

    #[test]
    fn a_request_fills_the_form() {
        let r = parse_request(
            br#"{"action": "strip", "source": "s", "target": "t", "profile": "generic",
                "options": {"max-bytes": 1000, "exclude": ["*.tmp", 7], "no-extract": true,
                            "alias-style": null}, "cancel_after_files": 2}"#,
        )
        .unwrap();
        assert_eq!(r.form.action, Action::Strip);
        assert_eq!(r.form.field(Field::Source), Some("s"));
        assert_eq!(r.cancel_after_files, Some(2));
        assert_eq!(
            r.form.options.get("max-bytes"),
            Some(&Value::Text("1000".into()))
        );
        assert_eq!(
            r.form.options.get("exclude"),
            Some(&Value::List(vec!["*.tmp".into(), "7".into()]))
        );
        assert_eq!(r.form.options.get("no-extract"), Some(&Value::Switch(true)));
        assert_eq!(
            r.form.options.get("profile"),
            Some(&Value::Text("generic".into()))
        );
        assert!(!r.form.options.contains_key("alias-style"));
    }

    #[test]
    fn a_byte_order_mark_is_allowed() {
        let mut b = b"\xef\xbb\xbf".to_vec();
        b.extend_from_slice(br#"{"action": "selftest"}"#);
        assert_eq!(parse_request(&b).unwrap().form.action, Action::Selftest);
    }

    #[test]
    fn what_does_not_fit_is_refused_by_name() {
        let field = |m: Vec<Message>| m.into_iter().map(|m| m.field).collect::<Vec<_>>();
        assert_eq!(field(bad("[1]")), ["request"]);
        assert_eq!(field(bad("{")), ["request"]);
        assert_eq!(field(bad("{}")), ["action"]);
        assert_eq!(field(bad(r#"{"action": "format"}"#)), ["action"]);
        assert_eq!(
            field(bad(r#"{"action": "scan", "colour": "red"}"#)),
            ["request"]
        );
        // a name the form does not know is never echoed back
        let m =
            bad(r#"{"action": "scan", "a.b@example.com": 1, "options": {"x@example.org": {}}}"#);
        assert!(!format!("{m:?}").contains("example"), "{m:?}");
        assert_eq!(field(bad(r#"{"action": "scan", "source": 3}"#)), ["source"]);
        assert_eq!(
            field(bad(r#"{"action": "scan", "cancel_after_files": -1}"#)),
            ["cancel_after_files"]
        );
        assert_eq!(
            field(bad(r#"{"action": "scan", "options": {"exclude": [{}]}}"#)),
            ["exclude"]
        );
        assert_eq!(
            field(bad(
                r#"{"action": "scan", "profile": "generic", "options": {"profile": "syslog"}}"#
            )),
            ["profile"]
        );
        // the same value in both places is one value
        let r = parse_request(
            br#"{"action": "scan", "profile": "generic", "options": {"profile": "generic"}}"#,
        )
        .unwrap();
        assert_eq!(
            r.form.options.get("profile"),
            Some(&Value::Text("generic".into()))
        );
    }

    #[test]
    fn deep_nesting_is_refused_not_a_crash() {
        let deep = format!(
            r#"{{"action": "scan", "options": {{"x": {}{}}}}}"#,
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert_eq!(bad(&deep)[0].field, "request");
    }

    #[test]
    fn the_form_lists_every_action() {
        let doc = form_doc();
        let cmds = doc.get("commands").expect("commands");
        for a in Action::ALL {
            assert!(cmds.get(a.name()).is_some(), "{}", a.name());
        }
        match cmds.get("reverse") {
            Some(J::Arr(v)) => assert_eq!(v, &vec![J::s("map")]),
            other => panic!("{other:?}"),
        }
    }
}
