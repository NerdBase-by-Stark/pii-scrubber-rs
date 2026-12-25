//! The extractors that turn a container into a text derivative: Office files (spec 9.6)
//! and SQLite databases (spec 9.7), chunk C5. Each reads its file once and writes the
//! recovered text to a private scratch file; the run then scrubs that text exactly as it
//! scrubs any other (spec 9.1), so nothing here tokenises or writes to the target.
//!
//! Every file is hostile: what one source file may expand to, however it is nested, is
//! bounded by one `Allowance`.

pub mod office;
pub mod sqlite;

use std::cell::Cell;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Duration;

use crate::archive::Limits;
use crate::archive::check::Spill;
use crate::archive::read::{Budget, Res, Stop};
use crate::error::Error;
use crate::interrupt;

/// What one source file may still use: the bytes it may expand to, shared by every
/// archive, Office file and database nested in it, and the work SQLite may do for it.
pub struct Allowance {
    pub budget: Budget,
    /// Steps of SQLite's engine left.
    steps: Cell<u64>,
    /// Time left for SQLite's engine, for work its steps do not count.
    time: Cell<Duration>,
}

impl Allowance {
    pub fn new(limits: Limits) -> Self {
        Allowance {
            budget: Budget::new(limits),
            steps: Cell::new(sqlite::MAX_STEPS),
            time: Cell::new(sqlite::MAX_TIME),
        }
    }
}

/// Does this extractor write its text to a scratch file (as opposed to a capture, which
/// is read again for each pass)?
pub fn is_container(extractor: &str) -> bool {
    matches!(extractor, "office" | "sqlite")
}

/// Is the text this extractor recovers from a file of this name made of comma-separated
/// rows? Each cell is then tokenised by itself, as in a CSV file (spec 9.2).
pub fn is_rows(extractor: &str, name: &str) -> bool {
    extractor == "sqlite" || (extractor == "office" && is_xlsx(name))
}

/// The ending a derivative adds to its source's name (spec 9.1, 9.4).
pub fn ending(extractor: &str, name: &str) -> &'static str {
    if extractor == "office" && is_xlsx(name) {
        ".csv"
    } else {
        ".txt"
    }
}

fn is_xlsx(name: &str) -> bool {
    crate::names::kind_name(name).ends_with(".xlsx")
}

/// Write the text of the file at `path`, called `name`, to `out`. A file that cannot be
/// read is `Stop::Corrupt`, a password-protected one `Stop::Encrypted`, and one that
/// needs more than the allowance `Stop::Limit`; `out` may then hold part of the text,
/// which the caller discards. Returns warnings for the report.
pub fn extract(
    extractor: &str,
    path: &Path,
    name: &str,
    allowance: &Allowance,
    spill: &mut Spill,
    out: &mut dyn Write,
) -> Res<Vec<String>> {
    let mut text = Text::new(out, allowance.budget.bytes_left());
    match extractor {
        "sqlite" => sqlite::extract(path, allowance, &mut text)?,
        _ => office::extract(path, name, allowance, spill, &mut text)?,
    }
    let notes = std::mem::take(&mut text.notes);
    let written = text.finish()?;
    allowance.budget.spend(written);
    Ok(notes)
}

/// Writes recovered text, counting its bytes against the allowance. Text that is rows
/// (`is_rows`) is written as CSV with LF endings, quoted only where needed; any other
/// text only with `line`, which changes no character but a line break.
pub struct Text<'w> {
    out: BufWriter<&'w mut dyn Write>,
    left: u64,
    written: u64,
    fields: usize,
    /// The current row holds nothing but empty fields so far.
    empty: bool,
    rows: u64,
    /// Warnings for the report.
    pub notes: Vec<String>,
}

fn write_err(e: std::io::Error) -> Stop {
    Stop::Run(Error::Op(format!(
        "cannot write a scratch copy of an extracted text: {e}"
    )))
}

impl<'w> Text<'w> {
    fn new(out: &'w mut dyn Write, left: u64) -> Self {
        Text {
            out: BufWriter::with_capacity(1 << 16, out),
            left,
            written: 0,
            fields: 0,
            empty: true,
            rows: 0,
            notes: Vec::new(),
        }
    }

    fn put(&mut self, s: &str) -> Res<()> {
        let n = s.len() as u64;
        if n > self.left {
            return Err(Stop::Limit(
                "the text is over the max_out_bytes limit".into(),
            ));
        }
        self.left -= n;
        self.written += n;
        self.out.write_all(s.as_bytes()).map_err(write_err)
    }

    /// One line of plain text; a line break inside it becomes a space, so a paragraph
    /// stays one line.
    pub fn line(&mut self, s: &str) -> Res<()> {
        let mut rest = s;
        while let Some(at) = rest.find(['\r', '\n']) {
            self.put(&rest[..at])?;
            self.put(" ")?;
            let two = rest[at..].starts_with("\r\n");
            rest = &rest[at + if two { 2 } else { 1 }..];
        }
        self.put(rest)?;
        self.put("\n")
    }

    /// A `# ...` line among rows: as it is, unless it holds a quote or a line break,
    /// which would not read back as this one line of CSV.
    pub fn heading(&mut self, s: &str) -> Res<()> {
        if s.contains(['"', '\r', '\n']) {
            self.field(s)?;
            self.end_row()
        } else {
            self.put(s)?;
            self.put("\n")
        }
    }

    /// The next field of the current row.
    pub fn field(&mut self, s: &str) -> Res<()> {
        if self.fields > 0 {
            self.put(",")?;
        }
        self.fields += 1;
        self.empty &= s.is_empty();
        if !s.contains([',', '"', '\r', '\n']) {
            return self.put(s);
        }
        self.put("\"")?;
        let mut parts = s.split('"');
        self.put(parts.next().unwrap_or_default())?;
        for p in parts {
            self.put("\"\"")?;
            self.put(p)?;
        }
        self.put("\"")
    }

    /// End the current row. A row of one empty field is written `""`, so it is not read
    /// back as a blank line.
    pub fn end_row(&mut self) -> Res<()> {
        if self.fields == 1 && self.empty {
            self.put("\"\"")?;
        }
        self.fields = 0;
        self.empty = true;
        self.rows += 1;
        if self.rows.is_multiple_of(1024) {
            interrupt::check()?;
        }
        self.put("\n")
    }

    fn finish(mut self) -> Res<u64> {
        self.out.flush().map_err(write_err)?;
        Ok(self.written)
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    pub const LIMITS: Limits = Limits {
        max_out_bytes: 512 << 20,
        max_depth: 3,
        max_members: 50_000,
    };

    /// A new empty folder for one test.
    pub fn folder(name: &str) -> std::path::PathBuf {
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/unit-tmp")
            .join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The text of the file at `path`, or why it is not extracted: `corrupt`,
    /// `encrypted`, `limit` or `other`.
    pub fn text_of(extractor: &str, path: &Path, limits: Limits) -> Result<String, String> {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let mut spill = Spill::new(path.with_extension("spill"));
        let mut out = Vec::new();
        let r = extract(
            extractor,
            path,
            &name,
            &Allowance::new(limits),
            &mut spill,
            &mut out,
        );
        spill.clear();
        match r {
            Ok(notes) => Ok(notes.concat() + &String::from_utf8(out).unwrap()),
            Err(Stop::Corrupt(_)) => Err("corrupt".into()),
            Err(Stop::Encrypted) => Err("encrypted".into()),
            Err(Stop::Limit(_)) => Err("limit".into()),
            Err(e) => Err(format!("other: {e:?}")),
        }
    }

    #[test]
    fn rows_are_written_as_python_writes_csv() {
        let mut out = Vec::new();
        let mut t = Text::new(&mut out, 1000);
        t.heading("# table: a,b").unwrap();
        t.heading("# table: a\"b").unwrap();
        for f in ["x", "a,b", "q\"q", "l\nl", ""] {
            t.field(f).unwrap();
        }
        t.end_row().unwrap();
        t.field("").unwrap();
        t.end_row().unwrap();
        t.end_row().unwrap();
        t.line("a\r\nb\nc").unwrap();
        t.finish().unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "# table: a,b\n\"# table: a\"\"b\"\nx,\"a,b\",\"q\"\"q\",\"l\nl\",\n\"\"\n\na b c\n"
        );
    }

    #[test]
    fn the_text_is_bounded_to_the_byte() {
        let mut out = Vec::new();
        let mut t = Text::new(&mut out, 4);
        t.line("abc").unwrap();
        assert!(matches!(t.line(""), Err(Stop::Limit(_))));
    }
}
