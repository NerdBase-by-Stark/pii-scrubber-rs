//! The window itself (spec 14.1): drawing only. The form, its checks, the runs and the
//! words for a result are in `piiscrub_rs::gui`, which the headless test entry uses
//! too, so what the buttons do is what the tests check (spec 14.3).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use eframe::egui::{self, Color32, RichText};

use piiscrub_rs::fsutil;
use piiscrub_rs::gui::form::{self, Action, Field, Form, Kind, OptionSpec, Value};
use piiscrub_rs::gui::session::{self, Finished, Message, Running};
use piiscrub_rs::gui::view;
use piiscrub_rs::interrupt;
use piiscrub_rs::json;
use piiscrub_rs::report::{PROMISE, VERSION_LINE};

/// Open the window and run it until it is closed. Returns the exit code.
pub fn run() -> i32 {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PII Scrubber (piiscrub-rs-gui)")
            .with_inner_size([1040.0, 780.0])
            .with_min_inner_size([640.0, 480.0]),
        ..Default::default()
    };
    match eframe::run_native(
        "piiscrub-rs-gui",
        options,
        Box::new(|cc| {
            let ctx = cc.egui_ctx.clone();
            watch_interrupt(move || ctx.request_repaint());
            Ok(Box::new(App::new()))
        }),
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{}", piiscrub_rs::gui::window_error(&e.to_string()));
            1
        }
    }
}

/// How often an idle window looks for Ctrl+C or a terminate signal.
const INTERRUPT_POLL: std::time::Duration = std::time::Duration::from_millis(200);

/// Wake the window when Ctrl+C or a terminate signal arrives, so an idle window acts on
/// it at once and not at its next repaint (audit C8-1 3b, C8-2 item 7). The thread
/// only sleeps and reads a flag; it ends with the program.
fn watch_interrupt(wake: impl Fn() + Send + 'static) {
    let _ = std::thread::Builder::new()
        .name("piiscrub-interrupt-watch".into())
        .spawn(move || {
            loop {
                std::thread::sleep(INTERRUPT_POLL);
                if interrupt::requested() {
                    wake();
                }
            }
        });
}

/// How Reverse takes its input (spec 14.1 item 3).
#[derive(Clone, Copy, PartialEq, Eq)]
enum RevMode {
    File,
    Folder,
    Paste,
}

/// What the user typed or picked for one option.
enum Input {
    Switch(bool),
    Text(String),
    List(Vec<String>),
}

/// The controls of one action, kept while the user switches between actions.
struct Controls {
    specs: Vec<OptionSpec>,
    fields: BTreeMap<Field, String>,
    inputs: BTreeMap<String, Input>,
    /// The entry being typed into each list editor.
    pending: BTreeMap<String, String>,
}

impl Controls {
    fn new(action: Action) -> Controls {
        let specs = form::offered(action);
        let inputs = specs
            .iter()
            .map(|s| {
                let input = match s.kind {
                    Kind::Switch => Input::Switch(false),
                    Kind::List => Input::List(Vec::new()),
                    _ => Input::Text(String::new()),
                };
                (s.name.clone(), input)
            })
            .collect();
        Controls {
            specs,
            fields: BTreeMap::new(),
            inputs,
            pending: BTreeMap::new(),
        }
    }
}

/// A run in progress, with the form it was started from.
struct Active {
    running: Running,
    form: Form,
}

/// A finished run as the window shows it.
struct Shown {
    finished: Finished,
    headline: String,
    /// The lines of the notice in the copy (`_WITHHELD.txt`): for Strip what this run
    /// left out, for Reverse what was left out when the copy was made.
    notice: Vec<(String, String)>,
    /// What this Reverse left out of its output, from its own lines (F9.5).
    omitted: Vec<(String, String)>,
    /// The run's other message lines, in order.
    lines: Vec<String>,
    report: Option<PathBuf>,
    summary: Option<String>,
    /// Reversed pasted text is shown until the user clears it, and saved only if they
    /// ask (spec 14.1 item 3).
    pasted: Option<String>,
}

struct App {
    action: Action,
    controls: BTreeMap<Action, Controls>,
    rev_mode: RevMode,
    validation: Vec<Message>,
    active: Option<Active>,
    shown: Option<Shown>,
    /// A short line about the last thing the user did (saved, could not open...).
    note: Option<String>,
    confirm_close: bool,
    close_when_done: bool,
}

impl App {
    fn new() -> App {
        App {
            action: Action::Scan,
            controls: Action::ALL
                .into_iter()
                .map(|a| (a, Controls::new(a)))
                .collect(),
            rev_mode: RevMode::File,
            validation: Vec::new(),
            active: None,
            shown: None,
            note: None,
            confirm_close: false,
            close_when_done: false,
        }
    }

    fn controls(&mut self) -> &mut Controls {
        self.controls
            .entry(self.action)
            .or_insert_with(|| Controls::new(self.action))
    }

    /// The fields this action shows now.
    fn fields(&self) -> Vec<Field> {
        match (self.action, self.rev_mode) {
            (Action::Reverse, RevMode::Paste) => vec![Field::Paste],
            (Action::Reverse, _) => vec![Field::In, Field::Out],
            (a, _) => a.fields().to_vec(),
        }
    }

    /// The form as the controls hold it: only what this action shows.
    fn form(&self) -> Form {
        let mut f = Form::new(self.action);
        let Some(c) = self.controls.get(&self.action) else {
            return f;
        };
        for field in self.fields() {
            if let Some(v) = c.fields.get(&field) {
                f.fields.insert(field, v.clone());
            }
        }
        for (name, input) in &c.inputs {
            // an unticked box, an empty text or an empty list is not given
            let v = match input {
                Input::Switch(true) => Value::Switch(true),
                Input::Text(t) if !t.is_empty() => Value::Text(t.clone()),
                Input::List(l) if !l.is_empty() => Value::List(l.clone()),
                _ => continue,
            };
            f.options.insert(name.clone(), v);
        }
        f
    }

    fn message(&self, field: &str) -> Option<&str> {
        self.validation
            .iter()
            .find(|m| m.field == field)
            .map(|m| m.message.as_str())
    }

    fn start(&mut self, ctx: &egui::Context) {
        self.note = None;
        // an entry typed into a list editor counts, as if Add had been pressed
        let Controls {
            inputs, pending, ..
        } = self.controls();
        for (name, input) in inputs.iter_mut() {
            if let (Input::List(items), Some(p)) = (input, pending.get_mut(name))
                && !p.is_empty()
            {
                items.push(std::mem::take(p));
            }
        }
        let form = self.form();
        match session::validate(&form) {
            Err(msgs) => self.validation = msgs,
            Ok(plan) => {
                self.validation.clear();
                let repaint = ctx.clone();
                match session::start(plan, Box::new(move |_| repaint.request_repaint())) {
                    Ok(running) => {
                        self.shown = None;
                        self.active = Some(Active { running, form });
                    }
                    Err(m) => self.validation = vec![m],
                }
            }
        }
    }

    /// Take the result of a run that has ended.
    fn collect(&mut self) {
        if !self
            .active
            .as_ref()
            .is_some_and(|a| a.running.is_finished())
        {
            return;
        }
        let Some(Active { running, form }) = self.active.take() else {
            return;
        };
        let mut finished = running.wait();
        // the notice's lines are shown only where this run wrote them and they cannot
        // hold a value the window must not show (`view::shows_notice`)
        let notice = view::copy_folder(&form)
            .filter(|_| view::shows_notice(form.action, finished.exit_code))
            .map(|d| view::left_out(&d))
            .unwrap_or_default();
        // a Reverse lists what it left out in its own lines, not in a notice
        let (omitted, lines) = if finished.action == Action::Reverse {
            view::reverse_left_out(&finished.messages)
        } else {
            (Vec::new(), finished.messages.clone())
        };
        let report = finished.summary.as_ref().and_then(view::report);
        let summary = finished.summary.as_ref().map(json::to_stdout_string);
        // the restored text of a pasted Reverse stays only in `pasted`
        let pasted = if finished.action == Action::Reverse && form.field(Field::Paste).is_some() {
            finished.text.take()
        } else {
            None
        };
        self.shown = Some(Shown {
            headline: view::meaning(&finished),
            finished,
            notice,
            omitted,
            lines,
            report,
            summary,
            pasted,
        });
    }

    fn top(&self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.heading("PII Scrubber");
            ui.weak(format!("Rust edition {VERSION_LINE}"));
        });
        ui.label(PROMISE);
        ui.add_space(6.0);
    }

    fn actions(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.strong("Action");
        ui.add_space(4.0);
        let busy = self.active.is_some();
        for a in Action::ALL {
            let r = ui.add_enabled(!busy, egui::Button::selectable(self.action == a, a.label()));
            if r.on_hover_text(a.about()).clicked() && self.action != a {
                self.action = a;
                self.validation.clear();
            }
        }
    }

    fn main(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(6.0);
            ui.heading(self.action.label());
            ui.label(self.action.about());
            if self.action == Action::Strip {
                ui.weak("The AI second pass is not in the window; it is only in piiscrub-rs-llm.");
            }
            for line in form::not_found_by_default(self.action) {
                ui.label(line);
            }
            ui.add_space(8.0);
            let busy = self.active.is_some();
            ui.add_enabled_ui(!busy, |ui| {
                self.field_controls(ui);
                self.option_controls(ui);
            });
            self.detector_list(ui);
            if let Some(m) = self.message("action").or(self.message("request")) {
                ui.colored_label(Color32::RED, m);
            }
            if let Some(m) = self.message("options") {
                ui.colored_label(Color32::RED, m);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let label = format!("Run {}", self.action.label());
                if ui.add_enabled(!busy, egui::Button::new(label)).clicked() {
                    self.start(&ctx);
                }
                if busy && ui.button("Cancel").clicked() {
                    session::cancel();
                }
            });
            if let Some(note) = &self.note {
                ui.label(note.as_str());
            }
            ui.separator();
            self.progress(ui);
            self.result(ui);
        });
    }

    fn field_controls(&mut self, ui: &mut egui::Ui) {
        if self.action == Action::Reverse {
            ui.horizontal(|ui| {
                ui.label("Reverse");
                ui.radio_value(&mut self.rev_mode, RevMode::File, "a file");
                ui.radio_value(&mut self.rev_mode, RevMode::Folder, "a folder");
                ui.radio_value(&mut self.rev_mode, RevMode::Paste, "pasted text");
            });
        }
        // only Reverse can take a file; every other action's fields are folders
        let mode = if self.action == Action::Reverse {
            self.rev_mode
        } else {
            RevMode::Folder
        };
        for field in self.fields() {
            let msg = self.message(field.name()).map(str::to_string);
            let c = self.controls();
            let value = c.fields.entry(field).or_default();
            if field == Field::Paste {
                let label = ui.label("Paste the tokenised text to reverse:");
                ui.add(
                    egui::TextEdit::multiline(value)
                        .desired_rows(6)
                        .desired_width(f32::INFINITY),
                )
                .labelled_by(label.id);
            } else {
                let pick = match (field, mode) {
                    (Field::In, RevMode::File) => Pick::File,
                    (Field::Out, RevMode::File) => Pick::Save,
                    _ => Pick::Folder,
                };
                let label = match (field, mode) {
                    (Field::In, RevMode::File) => "Input file",
                    (Field::Out, RevMode::File) => "Output file",
                    (Field::In, _) => "Input folder",
                    (Field::Out, _) => "Output folder (new or empty)",
                    (f, _) => f.label(),
                };
                if let Some(note) = path_row(ui, label, value, pick) {
                    self.note = Some(note);
                }
                let help = field.help(self.action);
                if !help.is_empty() {
                    ui.weak(help);
                }
            }
            if let Some(m) = msg {
                ui.colored_label(Color32::RED, m);
            }
        }
    }

    fn option_controls(&mut self, ui: &mut egui::Ui) {
        if self.controls().specs.is_empty() {
            return;
        }
        let msgs: BTreeMap<String, String> = self
            .validation
            .iter()
            .map(|m| (m.field.clone(), m.message.clone()))
            .collect();
        let mut note = None;
        let c = self.controls();
        let specs = c.specs.clone();
        egui::CollapsingHeader::new("Options")
            .default_open(true)
            .id_salt(("options", c.specs.len()))
            .show(ui, |ui| {
                egui::Grid::new("options-grid")
                    .num_columns(3)
                    .spacing([12.0, 6.0])
                    .striped(true)
                    .show(ui, |ui| {
                        for spec in &specs {
                            let label = ui
                                .label(RichText::new(format!("--{}", spec.name)).monospace())
                                .on_hover_text(&spec.help);
                            let Some(input) = c.inputs.get_mut(&spec.name) else {
                                ui.end_row();
                                continue;
                            };
                            let pending = c.pending.entry(spec.name.clone()).or_default();
                            ui.vertical(|ui| {
                                if let Some(n) = option_control(ui, spec, input, pending, label.id)
                                {
                                    note = Some(n);
                                }
                                if let Some(m) = msgs.get(&spec.name) {
                                    ui.colored_label(Color32::RED, m);
                                }
                            });
                            ui.vertical(|ui| {
                                ui.weak(&spec.help);
                                // what the chosen value means, where the name does not say
                                if let Some(Input::Text(chosen)) = c.inputs.get(&spec.name)
                                    && let Some(means) = form::choice_help(&spec.name, chosen)
                                {
                                    ui.label(means);
                                }
                            });
                            ui.end_row();
                        }
                    });
            });
        if note.is_some() {
            self.note = note;
        }
    }

    /// The detector names that --enable and --disable take, with what each finds. It
    /// starts closed, so the form stays short.
    fn detector_list(&self, ui: &mut egui::Ui) {
        if form::not_found_by_default(self.action).is_empty() {
            return;
        }
        egui::CollapsingHeader::new(DETECTOR_LIST)
            .default_open(false)
            .show(ui, |ui| {
                egui::Grid::new("detector-grid")
                    .num_columns(4)
                    .spacing([12.0, 4.0])
                    .striped(true)
                    .show(ui, |ui| {
                        for head in ["Name", "By default", "Token", "What it finds"] {
                            ui.strong(head);
                        }
                        ui.end_row();
                        for d in form::detectors() {
                            ui.monospace(d.name);
                            ui.label(if d.on { "on" } else { "off" });
                            ui.monospace(d.token);
                            ui.label(d.finds);
                            ui.end_row();
                        }
                    });
            });
    }

    fn progress(&self, ui: &mut egui::Ui) {
        let Some(active) = &self.active else {
            return;
        };
        let p = active.running.progress();
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(format!("{} is running.", active.form.action.label()));
        });
        if p.total > 0 {
            let frac = p.done as f32 / p.total as f32;
            ui.add(egui::ProgressBar::new(frac).text(format!("{} of {} files", p.done, p.total)));
            if !p.current.is_empty() {
                ui.label(format!("Last written: {}", p.current));
            }
        }
    }

    fn result(&mut self, ui: &mut egui::Ui) {
        let Some(shown) = &mut self.shown else {
            return;
        };
        let f = &shown.finished;
        let colour = match f.exit_code {
            0 => Color32::from_rgb(0, 140, 60),
            12 | 130 | 2 => Color32::from_rgb(200, 120, 0),
            _ => Color32::RED,
        };
        ui.label(RichText::new(&shown.headline).color(colour).strong());
        ui.weak(format!("Exit code {}", f.exit_code));
        // what this Reverse left out is the list the exit 12 headline points to
        if !shown.omitted.is_empty() {
            ui.add_space(6.0);
            ui.strong(view::reverse_left_out_heading(shown.omitted.len()));
            pairs(ui, "omitted", &shown.omitted);
        }
        if !shown.lines.is_empty() {
            ui.add_space(6.0);
            rows(ui, "messages", shown.lines.len(), |ui, k| {
                ui.label(shown.lines[k].as_str());
            });
        }
        if let Some(s) = &f.summary {
            let found = view::findings(s);
            if !found.is_empty() {
                ui.add_space(6.0);
                ui.strong("What verify found (file, category, line):");
                egui::Grid::new("findings").striped(true).show(ui, |ui| {
                    for (file, cat, line) in &found {
                        ui.monospace(file.as_str());
                        ui.monospace(cat.as_str());
                        ui.monospace(line.to_string());
                        ui.end_row();
                    }
                });
            }
        }
        if f.action == Action::Reconcile && f.exit_code == 12 {
            ui.label(format!(
                "The list of what was left out is in {} in the output folder. The window \
                 does not show it, because a reconciled copy is not checked again.",
                view::NOTICE
            ));
        }
        if !shown.notice.is_empty() {
            ui.add_space(6.0);
            egui::CollapsingHeader::new(view::notice_heading(f.action, shown.notice.len()))
                .default_open(true)
                .show(ui, |ui| pairs(ui, "notice", &shown.notice));
        }
        if let Some(report) = &shown.report {
            ui.add_space(6.0);
            if ui.button("Open the report in the browser").clicked() {
                // checked again at the click: the file may have changed since the run
                self.note = Some(match open_in_browser(report) {
                    Ok(()) => "The report was handed to the system's browser.".into(),
                    Err(e) => format!("Could not open the report: {e}"),
                });
            }
        }
        if let Some(text) = &f.text {
            ui.add_space(6.0);
            let label = ui.strong(f.action.label());
            let mut shown_text = text.as_str();
            ui.add(
                egui::TextEdit::multiline(&mut shown_text)
                    .code_editor()
                    .desired_width(f32::INFINITY),
            )
            .labelled_by(label.id);
        }
        let mut clear = false;
        if let Some(pasted) = &shown.pasted {
            ui.add_space(6.0);
            let label = ui.colored_label(
                Color32::RED,
                "Real values are on screen. They have not been written anywhere; save them \
                 only if you need to, and keep the file private.",
            );
            let mut view_text = pasted.as_str();
            ui.add(
                egui::TextEdit::multiline(&mut view_text)
                    .desired_rows(6)
                    .desired_width(f32::INFINITY),
            )
            .labelled_by(label.id);
            ui.horizontal(|ui| {
                if ui.button("Save...").clicked()
                    && let Some(path) = rfd::FileDialog::new().save_file()
                {
                    // the restored text holds real values, so the file is private
                    self.note = Some(match fsutil::write_atomic(&path, pasted.as_bytes(), true) {
                        Ok(()) => format!("Saved to {}", path.display()),
                        Err(e) => format!("Could not save: {e}"),
                    });
                }
                clear = ui.button("Clear").clicked();
            });
        }
        if clear {
            shown.pasted = None;
        }
        if let Some(summary) = &shown.summary {
            ui.add_space(6.0);
            egui::CollapsingHeader::new("Summary (what piiscrub-rs prints)").show(ui, |ui| {
                ui.monospace(summary.as_str());
            });
        }
    }

    fn closing(&mut self, ctx: &egui::Context) {
        let asked = ctx.input(|i| i.viewport().close_requested());
        if asked && self.active.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if !self.close_when_done {
                self.confirm_close = true;
            }
        }
        if self.confirm_close {
            let modal = egui::Modal::new(egui::Id::unique("confirm-close")).show(ctx, |ui| {
                ui.heading("A run is going");
                ui.label(
                    "Closing the window cancels it. It stops as an interrupt does: nothing \
                     unverified stays in the copy and the vault map is unchanged.",
                );
                ui.horizontal(|ui| {
                    if ui.button("Cancel the run and close").clicked() {
                        session::cancel();
                        self.close_when_done = true;
                        self.confirm_close = false;
                    }
                    if ui.button("Keep running").clicked() {
                        self.confirm_close = false;
                    }
                });
            });
            if modal.should_close() {
                self.confirm_close = false;
            }
        }
        if self.close_when_done && self.active.is_none() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        // Ctrl+C in the terminal that started the window: cancel a run, then close
        if interrupt::requested() && self.active.is_none() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

impl App {
    /// One frame of the whole window.
    fn draw(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.collect();
        if self.active.is_some() {
            // keep the spinner turning between progress reports
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
        egui::Panel::top("top").show(ui, |ui| self.top(ui));
        egui::Panel::left("actions")
            .resizable(false)
            .exact_size(150.0)
            .show(ui, |ui| self.actions(ui));
        egui::CentralPanel::default().show(ui, |ui| self.main(ui));
        self.closing(&ctx);
    }
}

/// The height of a list in the result; longer lists scroll.
const LIST_HEIGHT: f32 = 240.0;

/// The heading of the list of detector names.
const DETECTOR_LIST: &str = "Detector names for --enable and --disable";

/// `count` rows in a scroll area of fixed height that draws only the rows in view, so
/// every row can be reached and a long list stays quick to draw (Sol's review of chunk
/// C8, finding 3). A row is one line: long lines scroll sideways and never wrap.
fn rows(ui: &mut egui::Ui, id: &str, count: usize, mut row: impl FnMut(&mut egui::Ui, usize)) {
    let height = ui
        .text_style_height(&egui::TextStyle::Body)
        .max(ui.text_style_height(&egui::TextStyle::Monospace));
    egui::ScrollArea::both()
        .id_salt(id)
        .max_height(LIST_HEIGHT)
        .auto_shrink([false, true])
        .show_rows(ui, height, count, |ui, range| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            for k in range {
                row(ui, k);
            }
        });
}

/// A list of (name, reason) rows.
fn pairs(ui: &mut egui::Ui, id: &str, items: &[(String, String)]) {
    rows(ui, id, items.len(), |ui, k| {
        let (name, why) = &items[k];
        ui.horizontal(|ui| {
            ui.monospace(name.as_str());
            ui.label(why.as_str());
        });
    });
}

/// Which native picker a path field opens.
#[derive(Clone, Copy)]
enum Pick {
    File,
    Save,
    Folder,
}

/// A path field: its label, the text, and a button for the native picker. Returns a
/// note when the picked path cannot be used.
fn path_row(ui: &mut egui::Ui, label: &str, value: &mut String, pick: Pick) -> Option<String> {
    let mut note = None;
    ui.horizontal(|ui| {
        let label = ui.label(label);
        ui.add(egui::TextEdit::singleline(value).desired_width(520.0))
            .labelled_by(label.id);
        if ui.button("Browse...").clicked() {
            match picked(value, pick) {
                Ok(Some(p)) => *value = p,
                Ok(None) => {}
                Err(n) => note = Some(n),
            }
        }
    });
    note
}

/// Ask the system's picker for a path, starting where the field points.
fn picked(current: &str, pick: Pick) -> Result<Option<String>, String> {
    let mut d = rfd::FileDialog::new();
    let start = Path::new(current);
    let dir = if start.is_dir() {
        Some(start)
    } else {
        start.parent().filter(|p| p.is_dir())
    };
    if let Some(dir) = dir {
        d = d.set_directory(dir);
    }
    let chosen = match pick {
        Pick::File => d.pick_file(),
        Pick::Save => d.save_file(),
        Pick::Folder => d.pick_folder(),
    };
    match chosen {
        None => Ok(None),
        Some(p) => p.into_os_string().into_string().map(Some).map_err(|_| {
            "That path is not valid text (UTF-8); type it in, or rename the folder.".to_string()
        }),
    }
}

/// The control for one option, by its kind (spec 14.1 item 2). Returns a note when a
/// picked path cannot be used.
fn option_control(
    ui: &mut egui::Ui,
    spec: &OptionSpec,
    input: &mut Input,
    pending: &mut String,
    label: egui::Id,
) -> Option<String> {
    let mut note = None;
    match (&spec.kind, input) {
        (Kind::Switch, Input::Switch(b)) => {
            ui.checkbox(b, "").labelled_by(label);
        }
        (Kind::List, Input::List(items)) => {
            let mut remove = None;
            for (i, item) in items.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.monospace(item.as_str());
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                items.remove(i);
            }
            ui.horizontal(|ui| {
                let r = ui
                    .add(egui::TextEdit::singleline(pending).desired_width(200.0))
                    .labelled_by(label);
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.button("Add").clicked() || enter) && !pending.is_empty() {
                    items.push(std::mem::take(pending));
                }
            });
        }
        (Kind::Choice(choices), Input::Text(t)) => {
            let shown = if t.is_empty() {
                "(default)"
            } else {
                t.as_str()
            };
            egui::ComboBox::from_id_salt(&spec.name)
                .selected_text(shown.to_string())
                .show_ui(ui, |ui| {
                    ui.selectable_value(t, String::new(), "(default)");
                    for c in choices {
                        ui.selectable_value(t, c.clone(), c.as_str());
                    }
                })
                .response
                .labelled_by(label);
        }
        (Kind::Number, Input::Text(t)) => {
            ui.add(egui::TextEdit::singleline(t).desired_width(120.0))
                .labelled_by(label);
        }
        (Kind::File | Kind::Folder, Input::Text(t)) => {
            let pick = if spec.kind == Kind::Folder {
                Pick::Folder
            } else {
                Pick::File
            };
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(t).desired_width(320.0))
                    .labelled_by(label);
                if ui.button("Browse...").clicked() {
                    match picked(t, pick) {
                        Ok(Some(p)) => *t = p,
                        Ok(None) => {}
                        Err(n) => note = Some(n),
                    }
                }
            });
        }
        (_, Input::Text(t)) => {
            ui.add(egui::TextEdit::singleline(t).desired_width(320.0))
                .labelled_by(label);
        }
        _ => {}
    }
    note
}

/// Hand the report to the system's browser (spec 14.1 item 8), only while its path
/// names a plain file and not a link (`view::report_is_plain_file`).
fn open_in_browser(path: &Path) -> std::io::Result<()> {
    view::report_is_plain_file(path).map_err(std::io::Error::other)?;
    let mut child = browser_command(path)?.spawn()?;
    // reap it when it ends, so it never lingers
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// The one program the window starts, with the report as its only argument: never a
/// shell, and no other program (ruling on spec 1.2 and 14.1 item 8). The
/// path is made absolute, so the opener cannot read it as one of its own options, and
/// the opener's output goes nowhere.
fn browser_command(path: &Path) -> std::io::Result<std::process::Command> {
    use std::process::{Command, Stdio};
    let path = std::path::absolute(path)?;
    // the system's own explorer.exe by its full path: a bare name would be looked for
    // first in the folder the window program sits in, such as Downloads
    #[cfg(windows)]
    let mut cmd = Command::new(explorer(std::env::var_os("SystemRoot")));
    #[cfg(target_os = "macos")]
    let mut cmd = Command::new("/usr/bin/open");
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = Command::new("xdg-open");
    cmd.arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(cmd)
}

/// The system's explorer.exe by its full path: from `SystemRoot` when that is a full
/// path, otherwise the usual place (Sol's review of fix pass 2: a relative value would
/// be looked for beside the program).
#[cfg(windows)]
fn explorer(system_root: Option<std::ffi::OsString>) -> PathBuf {
    system_root
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("explorer.exe")
}

/// The window's own tests: the real widgets, clicked through their accessibility tree
/// with no screen. What a person must still check by eye is in the suite's manual
/// checks (G1 to G13).
#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::Duration;

    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    use super::*;
    use piiscrub_rs::cli::{self, Program};

    /// The core keeps one run per process, so the tests that run take turns.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    fn harness() -> Harness<'static, App> {
        let mut h = Harness::new_ui_state(|ui, app: &mut App| app.draw(ui), App::new());
        h.set_size(egui::vec2(1400.0, 4000.0));
        h.run_steps(2);
        h
    }

    /// A fresh folder for one test, inside the build's own folder, never the system's
    /// temporary folder (audit C8-2 item 9).
    fn scratch(name: &str) -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        let d = exe
            .parent()
            .unwrap()
            .join("piiscrub-test-scratch")
            .join(format!("window-{name}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn files(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if !root.exists() {
            return out;
        }
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
        out.sort();
        out
    }

    fn set(h: &mut Harness<App>, action: Action, field: Field, value: &Path) {
        h.state_mut()
            .controls
            .get_mut(&action)
            .unwrap()
            .fields
            .insert(field, value.to_string_lossy().into_owned());
    }

    /// Click the button (or radio button) with this label.
    fn click(h: &mut Harness<App>, label: &str) {
        use egui::accesskit::Role;
        let node = h
            .query_by_role_and_label(Role::Button, label)
            .or_else(|| h.query_by_role_and_label(Role::RadioButton, label))
            .unwrap_or_else(|| h.get_by_label(label));
        node.click();
        h.run_steps(2);
    }

    /// Step the window until the run it started has ended and been shown.
    fn wait(h: &mut Harness<App>) {
        for _ in 0..3000 {
            h.step();
            if h.state().active.is_none() {
                h.run_steps(2);
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the run did not end");
    }

    #[test]
    fn every_action_and_option_has_a_control() {
        let mut h = harness();
        for a in Action::ALL {
            click(&mut h, a.label());
            assert!(h.query_by_label(&format!("Run {}", a.label())).is_some());
            for spec in form::offered(a) {
                assert!(
                    h.query_by_label(&format!("--{}", spec.name)).is_some(),
                    "{}: no control for --{}",
                    a.name(),
                    spec.name
                );
            }
            // refused and implied options get none (spec 2.7, Assumption A2)
            for hidden in ["--llm", "--no-progress"] {
                assert!(h.query_by_label(hidden).is_none(), "{hidden} shown");
            }
        }
    }

    #[test]
    fn fields_profiles_and_detectors_are_described_in_the_window() {
        let mut h = harness();
        click(&mut h, Action::Strip.label());
        // each path field says what it is for, in the command line's own words
        for f in [Field::Source, Field::Target] {
            let help = f.help(Action::Strip);
            assert!(h.query_by_label(&help).is_some(), "{help}");
        }
        // what is off by default is said before a run, not only in the README
        for line in form::not_found_by_default(Action::Strip) {
            assert!(h.query_by_label(&line).is_some(), "{line}");
        }
        // a profile's name does not say what it changes; the window does, once chosen
        let means = form::choice_help("profile", "network-gear").unwrap();
        assert!(h.query_by_label(&means).is_none());
        let c = h.state_mut().controls.get_mut(&Action::Strip).unwrap();
        c.inputs
            .insert("profile".into(), Input::Text("network-gear".into()));
        h.run_steps(2);
        assert!(h.query_by_label(&means).is_some(), "{means}");
        // the names --enable takes are listed with what each finds, once opened
        assert!(h.query_by_label("Phone numbers").is_none());
        click(&mut h, DETECTOR_LIST);
        h.run_steps(4);
        assert!(h.query_by_label("phone").is_some());
        assert!(h.query_by_label("Phone numbers").is_some());
        assert!(h.query_by_label("<PHONE_n>").is_some());
        // an action that takes no detector has neither the lines nor the list
        click(&mut h, Action::Reconcile.label());
        // Reconcile takes folders, whatever Reverse was last set to
        assert!(h.query_by_label("Input folder").is_some());
        assert!(h.query_by_label("Output folder (new or empty)").is_some());
        assert!(h.query_by_label("Input file").is_none());
        assert!(h.query_by_label(DETECTOR_LIST).is_none());
        assert!(h.query_by_label_contains("Not replaced unless").is_none());
    }

    #[test]
    fn an_empty_field_is_named_beside_it_and_nothing_runs() {
        let mut h = harness();
        click(&mut h, "Strip");
        click(&mut h, "Run Strip");
        assert!(h.query_by_label("choose the folder to read").is_some());
        assert!(
            h.query_by_label("choose a new or empty folder for the stripped copy")
                .is_some()
        );
        assert!(h.state().active.is_none() && h.state().shown.is_none());
    }

    #[test]
    fn a_strip_from_the_window_reports_what_was_left_out() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        let d = scratch("strip");
        write(&d.join("src/a.log"), "peer 10.1.2.3 at host.example.com\n");
        write(&d.join("src/skip.tmp"), "temporary\n");
        std::fs::write(d.join("src/img.png"), b"\x89PNG\r\n\x1a\n\x00binary").unwrap();
        let mut h = harness();
        click(&mut h, "Strip");
        set(&mut h, Action::Strip, Field::Source, &d.join("src"));
        set(&mut h, Action::Strip, Field::Target, &d.join("out"));
        // typed into the --exclude list but not added: Run still uses it
        h.state_mut()
            .controls
            .get_mut(&Action::Strip)
            .unwrap()
            .pending
            .insert("exclude".into(), "*.tmp".into());
        click(&mut h, "Run Strip");
        wait(&mut h);
        assert!(
            !d.join("out/skip.tmp").exists(),
            "the typed pattern was not used"
        );
        assert!(
            h.query_by_label("*.tmp").is_some(),
            "the pattern is now in the list"
        );
        let shown = h.state().shown.as_ref().expect("a result");
        assert_eq!(shown.finished.exit_code, 12);
        assert!(
            h.query_by_label_contains("the copy is incomplete: 1 item(s)")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Left out of the copy: 1 item(s)")
                .is_some()
        );
        assert!(h.query_by_label("no-extractor").is_some());
        assert!(h.query_by_label("Open the report in the browser").is_some());
        assert!(h.query_by_label("Exit code 12").is_some());
        // nothing the window shows holds the value (spec 14.2)
        let tree = format!("{:?}", h.root());
        assert!(!tree.contains("10.1.2.3"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn verify_findings_are_shown_by_file_category_and_line() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        let d = scratch("verify");
        write(&d.join("target/ok.log"), "nothing here\n");
        write(&d.join("target/late.log"), "first line\nlate 10.7.7.7\n");
        let mut h = harness();
        click(&mut h, "Verify");
        set(&mut h, Action::Verify, Field::Target, &d.join("target"));
        click(&mut h, "Run Verify");
        wait(&mut h);
        assert_eq!(h.state().shown.as_ref().unwrap().finished.exit_code, 10);
        assert!(
            h.query_by_label_contains("Verify found 1 value(s) that are still readable")
                .is_some()
        );
        assert!(h.query_by_label("late.log").is_some());
        assert!(h.query_by_label("ipv4").is_some());
        assert!(h.query_by_label("2").is_some());
        assert!(!format!("{:?}", h.root()).contains("10.7.7.7"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pasted_text_is_shown_under_a_warning_and_not_written() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        let d = scratch("paste");
        write(&d.join("src/a.log"), "peer 10.1.2.3\n");
        let argv = ["piiscrub-rs", "strip", "--no-progress", "--"]
            .map(String::from)
            .into_iter()
            .chain([d.join("src"), d.join("out")].map(|p| p.to_string_lossy().into_owned()));
        let c = cli::parse_from(Program::Standard, argv).unwrap();
        assert!(cli::dispatch(c).is_ok());
        let tokenised = std::fs::read_to_string(d.join("out/a.log")).unwrap();
        let before = files(&d);
        let mut h = harness();
        click(&mut h, "Reverse");
        click(&mut h, "pasted text");
        {
            let c = h.state_mut().controls.get_mut(&Action::Reverse).unwrap();
            c.fields
                .insert(Field::Paste, tokenised.trim_end().to_string());
            let map = d.join("src/_pii/decode.json");
            c.inputs.insert(
                "map".into(),
                Input::Text(map.to_string_lossy().into_owned()),
            );
        }
        click(&mut h, "Run Reverse");
        wait(&mut h);
        assert_eq!(
            h.state().shown.as_ref().and_then(|s| s.pasted.as_deref()),
            Some("peer 10.1.2.3")
        );
        assert!(
            h.query_by_label_contains("Real values are on screen")
                .is_some()
        );
        assert_eq!(files(&d), before, "nothing was written");
        click(&mut h, "Clear");
        assert!(h.state().shown.as_ref().unwrap().pasted.is_none());
        assert!(
            h.query_by_label_contains("Real values are on screen")
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn closing_during_a_run_asks_then_cancels() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        let d = scratch("close");
        let line = "2026-01-02T03:04:05Z peer 10.1.2.3 mail someone@example.com\n";
        for i in 0..60 {
            write(&d.join(format!("src/f{i:02}.log")), &line.repeat(4000));
        }
        let mut h = harness();
        click(&mut h, "Strip");
        set(&mut h, Action::Strip, Field::Source, &d.join("src"));
        set(&mut h, Action::Strip, Field::Target, &d.join("out"));
        click(&mut h, "Run Strip");
        assert!(h.state().active.is_some(), "the run started");
        h.input_mut()
            .viewports
            .entry(egui::ViewportId::ROOT)
            .or_default()
            .events
            .push(egui::ViewportEvent::Close);
        h.run_steps(2);
        assert!(h.query_by_label("A run is going").is_some());
        click(&mut h, "Cancel the run and close");
        wait(&mut h);
        let shown = h.state().shown.as_ref().expect("a result");
        assert_eq!(shown.finished.exit_code, 130);
        assert!(shown.finished.cancelled);
        assert!(h.query_by_label_contains("Cancelled.").is_some());
        assert!(files(&d.join("out")).is_empty(), "nothing is published");
        // and then the window closes itself
        let closing = h
            .output()
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .is_some_and(|v| v.commands.contains(&egui::ViewportCommand::Close));
        assert!(closing, "the window did not close after the cancel");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The progress line names a file only once its name is final: a value in a name
    /// that a later file makes known must never be shown (spec 14.2, audit C8-1 item 1).
    #[test]
    fn progress_names_a_file_only_once_its_name_is_final() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        let d = scratch("progress");
        let login = "wobekinapu42";
        // walked first, so its name is read before the login name is known
        write(&d.join(format!("src/aaa_{login}.log")), "nothing to see\n");
        write(
            &d.join("src/zzz/auth.log"),
            &format!("login attempt user={login} from 10.20.30.40\n"),
        );
        let mut f = Form::new(Action::Strip);
        f.fields
            .insert(Field::Source, d.join("src").to_string_lossy().into_owned());
        f.fields
            .insert(Field::Target, d.join("out").to_string_lossy().into_owned());
        let plan = session::validate(&f).expect("a valid form");
        let seen = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let s = seen.clone();
        let run = session::start(
            plan,
            Box::new(move |p| s.lock().unwrap().push(p.current.clone())),
        )
        .expect("started");
        let fin = run.wait();
        assert_eq!(fin.exit_code, 0, "{:?}", fin.messages);
        let out = d.join("out");
        let names: Vec<String> = files(&out)
            .iter()
            .map(|p| p.strip_prefix(&out).unwrap().to_string_lossy().into_owned())
            .collect();
        // the case under test happened: the name was tokenised only after the later file
        assert!(
            names.iter().any(|n| n.starts_with("aaa_{LOGIN_")),
            "{names:?}"
        );
        let seen = seen.lock().unwrap();
        assert!(!seen.is_empty());
        assert!(seen.iter().all(|c| !c.contains(login)), "{seen:?}");
        // every name shown is one the copy holds, and the late one is among them
        assert!(
            seen.iter()
                .filter(|c| !c.is_empty())
                .all(|c| names.contains(c)),
            "{seen:?} {names:?}"
        );
        assert!(
            seen.iter().any(|c| c.starts_with("aaa_{LOGIN_")),
            "{seen:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A Strip that exits 10 because of a file already in the target must not say the
    /// copy is clean, and must still say what was left out (audit C8-1 item 2).
    #[test]
    fn a_strip_that_fails_verify_never_calls_the_copy_safe() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        let d = scratch("dirty");
        write(&d.join("src/a.log"), "nothing here\n");
        std::fs::write(d.join("src/img.png"), b"\x89PNG\r\n\x1a\n\x00binary").unwrap();
        write(&d.join("out/old.log"), "peer 10.9.8.7\n");
        let mut h = harness();
        click(&mut h, "Strip");
        set(&mut h, Action::Strip, Field::Source, &d.join("src"));
        set(&mut h, Action::Strip, Field::Target, &d.join("out"));
        click(&mut h, "Run Strip");
        wait(&mut h);
        let shown = h.state().shown.as_ref().expect("a result");
        assert_eq!(shown.finished.exit_code, 10);
        // the file that failed is still in the target, so the window must not say otherwise
        assert!(d.join("out/old.log").exists());
        let head = shown.headline.clone();
        assert!(!head.contains("are not in the copy;"), "{head}");
        assert!(head.contains("Do not share this copy"), "{head}");
        assert!(head.contains("already in the target"), "{head}");
        assert!(head.contains("1 item(s) were left out"), "{head}");
        assert!(h.query_by_label("old.log").is_some());
        assert!(!format!("{:?}", h.root()).contains("10.9.8.7"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Audit C8-2 item 1: after a Reverse that did not finish, a notice already in the
    /// chosen output folder is not shown as if it were this run's.
    #[test]
    fn a_failed_reverse_never_shows_an_older_notice() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        let d = scratch("old-notice");
        write(&d.join("src/a.log"), "peer 10.1.2.3\n");
        let argv = ["piiscrub-rs", "strip", "--no-progress", "--"]
            .map(String::from)
            .into_iter()
            .chain([d.join("src"), d.join("tok")].map(|p| p.to_string_lossy().into_owned()));
        let c = cli::parse_from(Program::Standard, argv).unwrap();
        assert!(cli::dispatch(c).is_ok());
        // the output folder holds an earlier run's notice, so this Reverse is refused
        write(
            &d.join("out").join(view::NOTICE),
            "old-file.log\tno-extractor\n",
        );
        let mut h = harness();
        click(&mut h, "Reverse");
        click(&mut h, "a folder");
        set(&mut h, Action::Reverse, Field::In, &d.join("tok"));
        set(&mut h, Action::Reverse, Field::Out, &d.join("out"));
        h.state_mut()
            .controls
            .get_mut(&Action::Reverse)
            .unwrap()
            .inputs
            .insert(
                "map".into(),
                Input::Text(
                    d.join("src/_pii/decode.json")
                        .to_string_lossy()
                        .into_owned(),
                ),
            );
        click(&mut h, "Run Reverse");
        wait(&mut h);
        let shown = h.state().shown.as_ref().expect("a result");
        assert_ne!(shown.finished.exit_code, 0, "{:?}", shown.finished.messages);
        assert!(shown.notice.is_empty(), "{:?}", shown.notice);
        assert!(h.query_by_label_contains("Left out").is_none());
        assert!(h.query_by_label_contains("old-file.log").is_none());
    }

    /// Ruling on spec 1.2: the report is handed to one fixed program, as one
    /// absolute argument, with no shell.
    #[test]
    fn the_report_is_handed_to_one_fixed_program_as_one_absolute_argument() {
        let cmd = browser_command(Path::new("-x/report.html")).unwrap();
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args.len(), 1);
        let arg = Path::new(args[0]);
        assert!(arg.is_absolute(), "{arg:?}");
        assert!(arg.ends_with("-x/report.html"), "{arg:?}");
        #[cfg(all(unix, not(target_os = "macos")))]
        assert_eq!(cmd.get_program(), "xdg-open");
        #[cfg(windows)]
        {
            let p = Path::new(cmd.get_program());
            assert!(p.is_absolute() && p.ends_with("explorer.exe"), "{p:?}");
            assert_eq!(
                explorer(Some("Windows".into())),
                Path::new(r"C:\Windows\explorer.exe")
            );
            assert_eq!(explorer(None), Path::new(r"C:\Windows\explorer.exe"));
            assert_eq!(
                explorer(Some(r"D:\Win".into())),
                Path::new(r"D:\Win\explorer.exe")
            );
        }
    }

    /// Audit C8-2 item 7: Ctrl+C or a terminate signal wakes an idle window.
    #[test]
    fn an_interrupt_wakes_the_window() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        let (tx, rx) = std::sync::mpsc::channel();
        watch_interrupt(move || {
            let _ = tx.send(());
        });
        assert!(
            rx.recv_timeout(INTERRUPT_POLL * 3).is_err(),
            "woke with no interrupt"
        );
        interrupt::request();
        let woke = rx.recv_timeout(Duration::from_secs(5)).is_ok();
        interrupt::clear();
        assert!(woke, "the window was not woken");
    }

    /// A result drawn from a finished run made up in the test.
    fn shown(action: Action, code: i32, messages: Vec<String>) -> Shown {
        let finished = Finished {
            action,
            summary: None,
            text: None,
            exit_code: code,
            messages,
            progress: Default::default(),
            cancelled: false,
        };
        let (omitted, lines) = view::reverse_left_out(&finished.messages);
        Shown {
            headline: view::meaning(&finished),
            finished,
            notice: Vec::new(),
            omitted,
            lines,
            report: None,
            summary: None,
            pasted: None,
        }
    }

    /// Sol's review of chunk C8, finding 3: every line of a long Reverse result can be
    /// reached in the window, and only the rows in view are drawn, so it stays quick.
    #[test]
    fn a_long_reverse_result_keeps_every_line_and_draws_only_rows_in_view() {
        let mut h = harness();
        let n = 525;
        let mut messages: Vec<String> = (0..n)
            .map(|k| format!("warning: left out of the reversed copy: item-{k}.png (no-extractor)"))
            .collect();
        messages.push(format!(
            "warning: {n} item(s) left out of the reversed copy"
        ));
        h.state_mut().shown = Some(shown(Action::Reverse, 12, messages));
        h.run_steps(2);
        let s = h.state().shown.as_ref().unwrap();
        assert_eq!(s.omitted.len(), n);
        assert_eq!(s.omitted[n - 1].0, format!("item-{}.png", n - 1));
        assert_eq!(s.lines.len(), 1);
        assert!(
            h.query_by_label(&view::reverse_left_out_heading(n))
                .is_some()
        );
        assert!(h.query_by_label("item-0.png").is_some());
        // rows below the list's height are not drawn until scrolled to
        assert!(h.query_by_label(&format!("item-{}.png", n - 1)).is_none());
        assert!(h.query_by_label_contains("not shown").is_none());
        assert!(h.query_by_label_contains("more line(s)").is_none());
        // scrolled to its end with the mouse wheel, the list draws its last row
        let at = h.get_by_label("item-0.png").rect().center();
        h.hover_at(at);
        for _ in 0..4 {
            h.event(egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Page,
                delta: egui::vec2(0.0, -100.0),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
                modifiers: egui::Modifiers::NONE,
            });
            h.run_steps(2);
        }
        assert!(h.query_by_label(&format!("item-{}.png", n - 1)).is_some());
    }

    /// Sol's review of chunk C8, finding 2: after a Reverse, the notice the copy carried
    /// is labelled as the earlier run's, and the list the headline points to holds what
    /// this Reverse left out.
    #[test]
    fn a_reverse_keeps_the_copys_notice_apart_from_what_it_left_out() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        let d = scratch("carried-notice");
        write(&d.join("src/a.log"), "peer 10.1.2.3\n");
        std::fs::write(d.join("src/pic.png"), b"\x89PNG\r\n\x1a\n\x00binary").unwrap();
        let argv = ["piiscrub-rs", "strip", "--no-progress", "--"]
            .map(String::from)
            .into_iter()
            .chain([d.join("src"), d.join("tok")].map(|p| p.to_string_lossy().into_owned()));
        let c = cli::parse_from(Program::Standard, argv).unwrap();
        match cli::dispatch(c) {
            Ok(cli::Done::Summary(o)) => assert_eq!(o.code, 12, "{:?}", o.stderr),
            _ => panic!("the strip did not finish"),
        }
        assert!(d.join("tok").join(view::NOTICE).is_file());
        std::fs::write(d.join("tok/other.png"), b"\x89PNG\r\n\x1a\n\x00binary").unwrap();
        let mut h = harness();
        click(&mut h, "Reverse");
        click(&mut h, "a folder");
        set(&mut h, Action::Reverse, Field::In, &d.join("tok"));
        set(&mut h, Action::Reverse, Field::Out, &d.join("out"));
        h.state_mut()
            .controls
            .get_mut(&Action::Reverse)
            .unwrap()
            .inputs
            .insert(
                "map".into(),
                Input::Text(
                    d.join("src/_pii/decode.json")
                        .to_string_lossy()
                        .into_owned(),
                ),
            );
        click(&mut h, "Run Reverse");
        wait(&mut h);
        let s = h.state().shown.as_ref().expect("a result");
        assert_eq!(s.finished.exit_code, 12, "{:?}", s.finished.messages);
        let names = |l: &[(String, String)]| l.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
        assert_eq!(names(&s.omitted), ["other.png"]);
        assert_eq!(names(&s.notice), ["pic.png"]);
        assert!(s.headline.contains("1 item(s) were left out") && s.headline.contains("below"));
        assert!(
            h.query_by_label(&view::reverse_left_out_heading(1))
                .is_some()
        );
        assert!(
            h.query_by_label(&view::notice_heading(Action::Reverse, 1))
                .is_some()
        );
        assert!(h.query_by_label_contains("Left out of the copy").is_none());
        assert!(h.query_by_label("other.png").is_some());
        assert!(h.query_by_label("pic.png").is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Sol's review of chunk C8, finding 4: a report swapped for a link after the run
    /// is refused at the click, with a plain reason.
    #[cfg(unix)]
    #[test]
    fn a_report_replaced_by_a_link_is_refused_at_the_click() {
        let d = scratch("report-link");
        let report = d.join("report.html");
        write(&report, "<html></html>");
        let elsewhere = d.join("elsewhere.html");
        write(&elsewhere, "x");
        let mut h = harness();
        let mut s = shown(Action::Strip, 0, Vec::new());
        s.report = Some(report.clone());
        h.state_mut().shown = Some(s);
        h.run_steps(2);
        std::fs::remove_file(&report).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &report).unwrap();
        click(&mut h, "Open the report in the browser");
        let note = h.state().note.clone().unwrap_or_default();
        assert_eq!(
            note,
            "Could not open the report: it is now a link, not the report file"
        );
    }
}
