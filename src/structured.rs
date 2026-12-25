//! Field-aware `.csv`, `.json` and `.jsonl` (spec 9.2, chunk C2).
//!
//! CSV is read as a stream, a record at a time, and written as it is read, so only
//! `max_out_bytes` limits it (spec 9.1). JSON and JSONL are parsed whole. The file is
//! parsed, every cell, key, string and number is handed to the shared
//! tokeniser (`Cells`) by itself, and the result is written back in the same format and
//! encoding. An object member whose key and value written together read as a login or
//! credential (F2.3) has its whole value tokenised as one such value, so the output
//! passes verify as written and never needs a correction that would break its format.
//! A key repeated within one object is kept, each with its own value, so such a file is
//! still read field by field. Anything that does not parse cleanly is reported as a
//! reason, and the caller decides what to do with the file instead (spec 9.2). The
//! layout of re-written JSON follows the Python edition's `json.dumps` (two-space
//! indent, or compact for JSONL, non-ASCII as is).

use std::io::{Read, Write};

use crate::encoding::{self, Decoder, Enc};
use crate::json;
use crate::pystr::PyStr;
use crate::scrub::Fail;
use crate::text;

/// Deepest nesting of JSON arrays and objects read field by field.
pub const MAX_DEPTH: usize = 512;
/// Largest JSON or JSONL source read field by field: the whole file is held in memory
/// to parse it. CSV is streamed and has no such limit.
pub const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;
/// Most JSON values and keys read field by field. Each one read is held in memory
/// until the file is written, so a file holding more is not read field by field (as a
/// file over the size limit is not): a small hostile file cannot need gigabytes.
pub const MAX_VALUES: usize = 4 * 1024 * 1024;
/// Most memory one CSV record may take while it is read and tokenised: its text plus
/// two `String`s per field (the field and its tokenised copy). A record over this is
/// not read field by field, so a hostile line of commas cannot need gigabytes.
pub const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;
/// Source bytes read at a time when CSV is streamed.
const READ_CHUNK: usize = 1 << 20;
/// Text the delimiter is chosen from (spec 9.2).
const SNIFF_BYTES: usize = 64 * 1024;
/// The start of a value shown to the login and credential check: those shapes end a
/// value at the first quote, space or line break well before this.
const SHOWN_MAX: usize = 64 * 1024;
const TOO_MANY: &str = "it holds too many values to read field by field";
const TOO_DEEP: &str = "it nests too deep";
const RECORD_TOO_BIG: &str = "a record is over the size read field by field";
const NOT_DECODED: &str = "it does not decode";
/// The reason given for a file over `MAX_SOURCE_BYTES` (JSON and JSONL) or
/// `max_out_bytes`.
pub const TOO_BIG: &str = "it is over the size read field by field";

/// The tokeniser the field-aware reader hands its values to.
pub trait Cells {
    /// A cell, key, string or number, tokenised by itself.
    fn cell(&mut self, s: &str) -> String;
    /// The string `s` directly under the key `key` (already tokenised) of an object, when it
    /// is no login or credential of that key.
    fn cell_under(&mut self, key: &str, s: &str) -> String;
    /// Can a member under this key (already tokenised) read as a login or credential
    /// at all? When not, `member` is not asked.
    fn member_key(&self, key: &str) -> bool;
    /// `shown` is an object member as written (`"key": value...`) and `at` the byte
    /// where its value starts. When verify would read a login or credential in that
    /// value, `value` (the decoded value) becomes one such value and its token is
    /// returned.
    fn member(&mut self, shown: &str, at: usize, value: &str) -> Option<String>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Csv,
    Json,
    Jsonl,
}

/// The structured kind of a file, by its lower-cased ending.
pub fn kind_of(name: &str) -> Option<Kind> {
    let low = crate::names::kind_name(name);
    if low.ends_with(".jsonl") {
        Some(Kind::Jsonl)
    } else if low.ends_with(".json") {
        Some(Kind::Json)
    } else if low.ends_with(".csv") {
        Some(Kind::Csv)
    } else {
        None
    }
}

/// Field-aware scrub of `text` (the decoded file). Returns the output bytes in `enc`,
/// with its byte-order mark, or why the file must be scrubbed as plain text instead.
pub fn scrub(
    kind: Kind,
    text: &str,
    enc: Enc,
    max_out: u64,
    cells: &mut dyn Cells,
) -> Result<Vec<u8>, &'static str> {
    let out = match kind {
        Kind::Csv => return csv_text(text, enc, max_out, cells),
        Kind::Json => json_scrub(text, false, max_out, cells),
        Kind::Jsonl => jsonl_scrub(text, false, max_out, cells),
    }?;
    if out.len() as u64 > max_out {
        return Err(OVER);
    }
    if enc == Enc::Utf8 {
        // the text is the output as it is: no second copy
        return Ok(out.into_bytes());
    }
    let mut bytes = enc.bom().to_vec();
    if encoding::encode(enc, &out, &mut bytes).is_ok() {
        // the limit counts the bytes written, mark included (spec 9.1)
        return if bytes.len() as u64 > max_out {
            Err(OVER)
        } else {
            Ok(bytes)
        };
    }
    // a JSON escape decoded to a character the file's encoding lacks: write every
    // non-ASCII character as an escape instead (the tokens are already handed out,
    // so the cells are rendered again without the tokeniser)
    let tokens_out = out;
    let again = match kind {
        Kind::Json => json_rewrite(&tokens_out, true, max_out),
        _ => jsonl_rewrite(&tokens_out, true, max_out),
    }?;
    let mut bytes = enc.bom().to_vec();
    encoding::encode(enc, &again, &mut bytes).map_err(|_| UNWRITABLE)?;
    if bytes.len() as u64 > max_out {
        return Err(OVER);
    }
    Ok(bytes)
}

/// Is `why` (a reason a file is not read field by field) one of the size limits: the
/// file's size, its output's size, its nesting or the number of its values?
pub fn is_limit(why: &str) -> bool {
    why == TOO_MANY || why == OVER || why == TOO_DEEP || why == TOO_BIG || why == RECORD_TOO_BIG
}

/// Does `text` still read as a valid file of this kind? (A correction pass over a
/// field-aware output must not have broken it.)
pub fn parses(kind: Kind, text: &str) -> bool {
    match kind {
        Kind::Csv => csv_each(text, choose_delimiter(text), &mut |_, _| Ok(())).is_ok(),
        Kind::Json => parse_doc(text).is_ok(),
        Kind::Jsonl => jsonl_lines(text).all(|(line, _)| blank(line) || parse_doc(line).is_ok()),
    }
}

// ------------------------------------------------------------------------------ CSV

/// What the CSV reader hands each record to: its fields and the line ending that
/// closed it.
type OnRecord<'a> = dyn FnMut(&[String], &'static str) -> Result<(), &'static str> + 'a;

#[derive(PartialEq)]
enum CsvState {
    /// At the start of a field.
    Start,
    /// Inside an unquoted field.
    Plain,
    /// Inside quotes.
    Quoted,
    /// Just after a quote inside quotes: a second quote is a literal one.
    AfterQuote,
}

/// Read CSV the way Python's `csv` reader does in its default (non-strict) mode, with
/// `"` as the quote character, except that a quoted field still open at the end of the
/// file is an error. Text is fed in pieces of any size; each record is handed over as
/// soon as it ends, with the line ending that closed it ("" at the end of the file). A
/// blank line is a record with no fields. Only the current record is held, and one
/// over `MAX_RECORD_BYTES` is an error.
struct CsvReader {
    delim: char,
    s: CsvState,
    fields: Vec<String>,
    field: String,
    in_record: bool,
    /// A carriage return was the last character: whether a line feed follows is not
    /// known yet.
    cr: bool,
    /// Memory the current record takes, as `MAX_RECORD_BYTES` counts it.
    size: usize,
}

impl CsvReader {
    fn new(delim: u8) -> Self {
        CsvReader {
            delim: delim as char,
            s: CsvState::Start,
            fields: Vec::new(),
            field: String::new(),
            in_record: false,
            cr: false,
            size: 0,
        }
    }

    fn grow(&mut self, n: usize) -> Result<(), &'static str> {
        self.size += n;
        if self.size > MAX_RECORD_BYTES {
            return Err(RECORD_TOO_BIG);
        }
        Ok(())
    }

    fn push_char(&mut self, c: char) -> Result<(), &'static str> {
        self.grow(c.len_utf8())?;
        self.field.push(c);
        Ok(())
    }

    fn end_field(&mut self) -> Result<(), &'static str> {
        self.grow(2 * std::mem::size_of::<String>())?;
        self.fields.push(std::mem::take(&mut self.field));
        Ok(())
    }

    fn end_record(&mut self, end: &'static str, each: &mut OnRecord) -> Result<(), &'static str> {
        if self.in_record {
            self.end_field()?;
        }
        each(&self.fields, end)?;
        self.fields.clear();
        self.in_record = false;
        self.s = CsvState::Start;
        self.size = 0;
        Ok(())
    }

    fn feed(&mut self, text: &str, each: &mut OnRecord) -> Result<(), &'static str> {
        for c in text.chars() {
            if self.cr {
                self.cr = false;
                if c == '\n' {
                    self.end_record("\r\n", each)?;
                    continue;
                }
                self.end_record("\r", each)?;
            }
            match self.s {
                CsvState::Quoted => {
                    if c == '"' {
                        self.s = CsvState::AfterQuote;
                    } else {
                        self.push_char(c)?;
                    }
                    continue;
                }
                CsvState::AfterQuote if c == '"' => {
                    self.push_char('"')?;
                    self.s = CsvState::Quoted;
                    continue;
                }
                _ => {}
            }
            match c {
                '\r' => self.cr = true,
                '\n' => self.end_record("\n", each)?,
                c if c == self.delim => {
                    self.end_field()?;
                    self.in_record = true;
                    self.s = CsvState::Start;
                }
                '"' if self.s == CsvState::Start => {
                    self.in_record = true;
                    self.s = CsvState::Quoted;
                }
                c => {
                    // a quote inside an unquoted field, or text after a closing quote,
                    // is kept as text (Python's non-strict reading)
                    self.push_char(c)?;
                    self.in_record = true;
                    self.s = CsvState::Plain;
                }
            }
        }
        Ok(())
    }

    fn finish(mut self, each: &mut OnRecord) -> Result<(), &'static str> {
        if self.cr {
            self.cr = false;
            self.end_record("\r", each)?;
        }
        if self.s == CsvState::Quoted {
            return Err("a quoted field is not closed");
        }
        if self.in_record {
            self.end_field()?;
            each(&self.fields, "")?;
        }
        Ok(())
    }
}

/// Read the whole of `text` as CSV (see `CsvReader`).
fn csv_each(text: &str, delim: u8, each: &mut OnRecord) -> Result<(), &'static str> {
    let mut r = CsvReader::new(delim);
    r.feed(text, each)?;
    r.finish(each)
}

/// The number of fields of each record of `text`.
fn csv_widths(text: &str, delim: u8) -> Result<Vec<usize>, &'static str> {
    let mut widths = Vec::new();
    csv_each(text, delim, &mut |f, _| {
        widths.push(f.len());
        Ok(())
    })?;
    Ok(widths)
}

/// Spec 9.2: the delimiter among `,` `;` tab and `|`, from the first 64 KB: the one
/// that splits the most records into the same number of fields as the first record
/// (more than one field), ties in that order with tab before `;` (as Python's
/// sniffer prefers); comma when none does.
pub(crate) fn choose_delimiter(text: &str) -> u8 {
    let sample = &text[..text::floor_boundary(text, SNIFF_BYTES.min(text.len()))];
    let mut best = (0usize, b',');
    for &d in b",\t;|" {
        // a sample cut inside a quoted field: read the records before the cut
        let widths = match csv_widths(sample, d) {
            Ok(r) => r,
            Err(_) => {
                let upto = sample.rfind(['\n', '\r']).unwrap_or(0);
                csv_widths(&sample[..upto], d).unwrap_or_default()
            }
        };
        let mut rows = widths.into_iter().filter(|&w| w > 0);
        let Some(width) = rows.next() else { continue };
        if width < 2 {
            continue;
        }
        let score = 1 + rows.filter(|&w| w == width).count();
        if score > best.0 {
            best = (score, d);
        }
    }
    best.1
}

/// Write one record as Python's `csv.writer` does with minimal quoting: a field is
/// quoted when it holds the delimiter, a quote or a line break; a record of one empty
/// field is written `""` so it is not read back as a blank line.
fn push_record(out: &mut String, fields: &[String], delim: char, end: &str) {
    if fields.len() == 1 && fields[0].is_empty() {
        out.push_str("\"\"");
    } else {
        for (k, f) in fields.iter().enumerate() {
            if k > 0 {
                out.push(delim);
            }
            if f.contains([delim, '"', '\r', '\n']) {
                out.push('"');
                out.push_str(&f.replace('"', "\"\""));
                out.push('"');
            } else {
                out.push_str(f);
            }
        }
    }
    out.push_str(end);
}

/// Tokenises each CSV record and appends it to `out` in the file's encoding (after
/// its byte-order mark), counting the bytes against `max_out_bytes` (spec 9.1).
struct CsvWriter<'c> {
    delim: char,
    enc: Enc,
    max_out: u64,
    written: u64,
    out: Vec<u8>,
    rec: String,
    done: Vec<String>,
    cells: &'c mut dyn Cells,
}

impl<'c> CsvWriter<'c> {
    fn new(delim: u8, enc: Enc, max_out: u64, cells: &'c mut dyn Cells) -> Self {
        let out = enc.bom().to_vec();
        CsvWriter {
            delim: delim as char,
            enc,
            max_out,
            written: out.len() as u64,
            out,
            rec: String::new(),
            done: Vec::new(),
            cells,
        }
    }

    fn record(&mut self, fields: &[String], end: &'static str) -> Result<(), &'static str> {
        self.done.clear();
        for f in fields {
            let t = match self.done.last() {
                Some(prev) => after_keyword(prev, self.delim, f, &mut *self.cells),
                None => None,
            };
            let t = t.unwrap_or_else(|| self.cells.cell(f));
            self.done.push(t);
        }
        self.rec.clear();
        push_record(&mut self.rec, &self.done, self.delim, end);
        let before = self.out.len();
        encoding::encode(self.enc, &self.rec, &mut self.out).map_err(|_| UNWRITABLE)?;
        self.written += (self.out.len() - before) as u64;
        if self.written > self.max_out {
            return Err(OVER);
        }
        Ok(())
    }
}

/// The end of a cell shown to the login and credential check before the next cell:
/// a keyword and its `=` or `:` sit at the very end.
const KEY_TAIL: usize = 1024;

/// When the cell before (already tokenised) ends with a login or credential keyword
/// and its `=` or `:`, and verify would read a value of that kind from the delimiter
/// on once the two are written side by side, the whole cell becomes that value
/// and its token is returned. The output writes a cell without the quotes it no longer
/// needs, so a quoted value with a space would otherwise be read only up to the space
/// (as the JSON member rule, spec 9.2 and feature F2.3).
fn after_keyword(prev: &str, delim: char, cell: &str, cells: &mut dyn Cells) -> Option<String> {
    if cell.is_empty() {
        return None;
    }
    let tail = &prev[text::floor_boundary(prev, prev.len().saturating_sub(KEY_TAIL))..];
    if !cells.member_key(tail) {
        return None;
    }
    let mut shown = String::with_capacity(tail.len() + 1 + cell.len().min(SHOWN_MAX));
    shown.push_str(tail);
    // a value read from the delimiter on (`user=|bob77`) counts too
    let at = shown.len();
    shown.push(delim);
    shown.push_str(&cell[..text::floor_boundary(cell, SHOWN_MAX.min(cell.len()))]);
    cells.member(&shown, at, cell)
}

/// Field-aware scrub of decoded CSV text held whole.
fn csv_text(
    text: &str,
    enc: Enc,
    max_out: u64,
    cells: &mut dyn Cells,
) -> Result<Vec<u8>, &'static str> {
    let delim = choose_delimiter(text);
    let mut w = CsvWriter::new(delim, enc, max_out, cells);
    csv_each(text, delim, &mut |f, end| w.record(f, end))?;
    Ok(w.out)
}

/// Why a streamed CSV read stopped early.
enum Halt {
    /// The file cannot be read field by field, and why.
    Not(&'static str),
    Io(Fail),
}

impl From<&'static str> for Halt {
    fn from(why: &'static str) -> Self {
        Halt::Not(why)
    }
}

/// Read and decode the next piece of `src` into `text`. True at the end of the file.
fn fill(
    src: &mut dyn Read,
    chunk: &mut [u8],
    dec: &mut Decoder,
    text: &mut String,
) -> Result<bool, Halt> {
    let n = loop {
        match src.read(chunk) {
            Ok(n) => break n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Halt::Io(Fail::Read(e))),
        }
    };
    if n == 0 {
        dec.finish().map_err(|_| NOT_DECODED)?;
        return Ok(true);
    }
    dec.decode(&chunk[..n], text).map_err(|_| NOT_DECODED)?;
    Ok(false)
}

/// What `csv_pieces` hands each decoded piece to: the delimiter with the first piece,
/// and the piece.
type OnPiece<'a> = dyn FnMut(Option<u8>, &str) -> Result<(), Halt> + 'a;

/// Decode `src` piece by piece and hand each piece to `feed`; the delimiter, unless it
/// is given, is chosen from the first 64 KB first (spec 9.2).
fn csv_pieces(
    src: &mut dyn Read,
    enc: Enc,
    delim: Option<u8>,
    feed: &mut OnPiece,
) -> Result<(), Halt> {
    let mut dec = Decoder::new(enc);
    let mut chunk = vec![0u8; READ_CHUNK];
    let mut text = String::new();
    let mut eof = false;
    while !eof && text.len() < SNIFF_BYTES {
        eof = fill(src, &mut chunk, &mut dec, &mut text)?;
    }
    feed(
        Some(delim.unwrap_or_else(|| choose_delimiter(&text))),
        &text,
    )?;
    while !eof {
        crate::interrupt::check().map_err(|e| Halt::Io(Fail::Stop(e)))?;
        text.clear();
        eof = fill(src, &mut chunk, &mut dec, &mut text)?;
        feed(None, &text)?;
    }
    Ok(())
}

/// Field-aware scrub of a CSV file read from `src` in `enc`, written to `sink` in the
/// same encoding with its byte-order mark, a record at a time; its delimiter is `delim`,
/// or found from its text. Memory: one record,
/// one read piece and its output. The inner error says why the file cannot be read
/// field by field; `sink` may then hold part of an output, which the caller discards.
pub fn csv_stream(
    src: &mut dyn Read,
    enc: Enc,
    delim: Option<u8>,
    max_out: u64,
    cells: &mut dyn Cells,
    sink: &mut dyn Write,
) -> Result<Result<(), &'static str>, Fail> {
    let mut state: Option<(CsvReader, CsvWriter)> = None;
    let mut cells = Some(cells);
    let r = csv_pieces(src, enc, delim, &mut |delim, text| {
        if let (Some(d), Some(c)) = (delim, cells.take()) {
            state = Some((CsvReader::new(d), CsvWriter::new(d, enc, max_out, c)));
        }
        let Some((reader, w)) = state.as_mut() else {
            return Ok(());
        };
        reader.feed(text, &mut |f, end| w.record(f, end))?;
        sink.write_all(&w.out)
            .map_err(|e| Halt::Io(Fail::Write(e)))?;
        w.out.clear();
        Ok(())
    })
    .and_then(|()| {
        let Some((reader, mut w)) = state.take() else {
            return Ok(());
        };
        reader.finish(&mut |f, end| w.record(f, end))?;
        sink.write_all(&w.out).map_err(|e| Halt::Io(Fail::Write(e)))
    });
    match r {
        Ok(()) => Ok(Ok(())),
        Err(Halt::Not(why)) => Ok(Err(why)),
        Err(Halt::Io(f)) => Err(f),
    }
}

/// Does the CSV file read from `src` in `enc` still read as CSV? (A correction pass
/// over a field-aware output must not have broken it.) Streamed, as `csv_stream` is.
pub fn csv_reads(src: &mut dyn Read, enc: Enc, delim: Option<u8>) -> Result<bool, Fail> {
    let mut reader: Option<CsvReader> = None;
    let r = csv_pieces(src, enc, delim, &mut |delim, text| {
        if let Some(d) = delim {
            reader = Some(CsvReader::new(d));
        }
        match reader.as_mut() {
            Some(rd) => Ok(rd.feed(text, &mut |_, _| Ok(()))?),
            None => Ok(()),
        }
    })
    .and_then(|()| match reader.take() {
        Some(rd) => Ok(rd.finish(&mut |_, _| Ok(()))?),
        None => Ok(()),
    });
    match r {
        Ok(()) => Ok(true),
        Err(Halt::Not(_)) => Ok(false),
        Err(Halt::Io(f)) => Err(f),
    }
}

// ----------------------------------------------------------------------------- JSON

/// A parsed JSON value. Numbers keep the text the Python edition would write for them.
#[derive(Debug, PartialEq)]
pub(crate) enum Node {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Node>),
    Obj(Vec<(String, Node)>),
}

struct Parser<'a> {
    s: &'a [u8],
    text: &'a str,
    i: usize,
    depth: usize,
    nodes: usize,
}

type PResult<T> = Result<T, &'static str>;

const NOT_JSON: &str = "it does not parse";
const OVER: &str = "its output is over the max_out_bytes limit";
const UNWRITABLE: &str = "a value cannot be written back in the file's encoding";

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.s.get(self.i) {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &[u8]) -> bool {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    /// Count one more value or key toward `MAX_VALUES`.
    fn count(&mut self) -> PResult<()> {
        self.nodes += 1;
        if self.nodes > MAX_VALUES {
            return Err(TOO_MANY);
        }
        Ok(())
    }

    fn value(&mut self) -> PResult<Node> {
        self.count()?;
        self.ws();
        match self.s.get(self.i) {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Node::Str),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ if self.eat(b"true") => Ok(Node::Bool(true)),
            _ if self.eat(b"false") => Ok(Node::Bool(false)),
            _ if self.eat(b"null") => Ok(Node::Null),
            _ => Err(NOT_JSON),
        }
    }

    fn enter(&mut self) -> PResult<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(TOO_DEEP);
        }
        self.i += 1;
        Ok(())
    }

    fn object(&mut self) -> PResult<Node> {
        self.enter()?;
        let mut items: Vec<(String, Node)> = Vec::new();
        self.ws();
        if self.eat(b"}") {
            self.depth -= 1;
            return Ok(Node::Obj(items));
        }
        loop {
            self.ws();
            if self.s.get(self.i) != Some(&b'"') {
                return Err(NOT_JSON);
            }
            // a repeated key is kept with its own value (nothing is lost)
            self.count()?;
            let k = self.string()?;
            self.ws();
            if !self.eat(b":") {
                return Err(NOT_JSON);
            }
            let v = self.value()?;
            items.push((k, v));
            self.ws();
            if self.eat(b",") {
                continue;
            }
            if self.eat(b"}") {
                self.depth -= 1;
                return Ok(Node::Obj(items));
            }
            return Err(NOT_JSON);
        }
    }

    fn array(&mut self) -> PResult<Node> {
        self.enter()?;
        let mut items = Vec::new();
        self.ws();
        if self.eat(b"]") {
            self.depth -= 1;
            return Ok(Node::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.ws();
            if self.eat(b",") {
                continue;
            }
            if self.eat(b"]") {
                self.depth -= 1;
                return Ok(Node::Arr(items));
            }
            return Err(NOT_JSON);
        }
    }

    fn hex4(&mut self) -> PResult<u32> {
        let h = self.s.get(self.i..self.i + 4).ok_or(NOT_JSON)?;
        let h = std::str::from_utf8(h).map_err(|_| NOT_JSON)?;
        if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NOT_JSON);
        }
        self.i += 4;
        u32::from_str_radix(h, 16).map_err(|_| NOT_JSON)
    }

    fn string(&mut self) -> PResult<String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while let Some(&b) = self.s.get(self.i) {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.push_str(&self.text[start..self.i]);
            match self.s.get(self.i) {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let e = *self.s.get(self.i).ok_or(NOT_JSON)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // a pair; a lone surrogate cannot be written back
                                if !self.eat(b"\\u") {
                                    return Err("it holds a lone surrogate escape");
                                }
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("it holds a lone surrogate escape");
                                }
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            }
                            out.push(char::from_u32(cp).ok_or("it holds a lone surrogate escape")?);
                        }
                        _ => return Err(NOT_JSON),
                    }
                }
                // a raw control character or the end of the text
                _ => return Err(NOT_JSON),
            }
        }
    }

    /// Python's JSON reader: an integer stays exact; anything with a fraction or an
    /// exponent is a float and is written back as Python writes a float.
    fn number(&mut self) -> PResult<Node> {
        let start = self.i;
        let digits = |p: &mut Self| {
            let s = p.i;
            while let Some(b'0'..=b'9') = p.s.get(p.i) {
                p.i += 1;
            }
            p.i - s
        };
        self.eat(b"-");
        match self.s.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                digits(self);
            }
            _ => return Err(NOT_JSON),
        }
        let mut float = false;
        if self.s.get(self.i) == Some(&b'.') && matches!(self.s.get(self.i + 1), Some(b'0'..=b'9'))
        {
            self.i += 1;
            digits(self);
            float = true;
        }
        if let Some(b'e' | b'E') = self.s.get(self.i) {
            let save = self.i;
            self.i += 1;
            if let Some(b'+' | b'-') = self.s.get(self.i) {
                self.i += 1;
            }
            if digits(self) == 0 {
                self.i = save;
            } else {
                float = true;
            }
        }
        let t = &self.text[start..self.i];
        if !float {
            return Ok(Node::Num(if t == "-0" { "0".into() } else { t.into() }));
        }
        let f: f64 = t.parse().map_err(|_| NOT_JSON)?;
        if !f.is_finite() {
            return Err("it holds a number too large to write back");
        }
        Ok(Node::Num(py_float(f)))
    }
}

/// A float as Python's `repr` writes it: the shortest digits that read back the same,
/// in fixed notation unless the decimal point is more than 16 places to the right or 4
/// or more to the left of the first digit.
pub(crate) fn py_float(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    let e = format!("{f:e}");
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let (sign, mant) = match mant.strip_prefix('-') {
        Some(m) => ("-", m),
        None => ("", mant),
    };
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let point = exp + 1;
    let n = digits.len() as i32;
    let body = if point > 16 || point <= -4 {
        let rest = &digits[1..];
        let frac = if rest.is_empty() {
            String::new()
        } else {
            format!(".{rest}")
        };
        let es = if exp < 0 { '-' } else { '+' };
        format!("{}{frac}e{es}{:02}", &digits[..1], exp.abs())
    } else if point <= 0 {
        format!("0.{}{digits}", "0".repeat((-point) as usize))
    } else if point >= n {
        format!("{digits}{}.0", "0".repeat((point - n) as usize))
    } else {
        let p = point as usize;
        format!("{}.{}", &digits[..p], &digits[p..])
    };
    format!("{sign}{body}")
}

/// One JSON document, with every string decoded.
pub(crate) fn parse_doc(text: &str) -> PResult<Node> {
    let mut p = Parser {
        s: text.as_bytes(),
        text,
        i: 0,
        depth: 0,
        nodes: 0,
    };
    let v = p.value()?;
    p.ws();
    if p.i != p.s.len() {
        return Err(NOT_JSON);
    }
    Ok(v)
}

/// Tokenise every key, string and number in place (keys before their values, in
/// document order), so the document is held once. `compact` is the layout the
/// document is written in (JSONL), which decides what verify reads after a key.
fn scrub_node(n: &mut Node, compact: bool, cells: &mut dyn Cells) {
    match n {
        Node::Str(s) => *s = cells.cell(s),
        Node::Num(t) => {
            let r = cells.cell(t);
            if r != *t {
                *n = Node::Str(r);
            }
        }
        Node::Arr(items) => {
            for v in items {
                scrub_node(v, compact, cells);
            }
        }
        Node::Obj(items) => {
            for (k, v) in items {
                // keys that repeat, or become the same token, are each kept
                *k = cells.cell(k);
                match member_token(k, v, compact, cells) {
                    Some(tok) => with_lead(v, tok, compact, Some(k), cells),
                    None => match v {
                        Node::Arr(xs) if cells.member_key(k) => key_array(k, xs, compact, cells),
                        Node::Str(s) => *s = cells.cell_under(k, s),
                        _ => scrub_node(v, compact, cells),
                    },
                }
            }
        }
        Node::Null | Node::Bool(_) => {}
    }
}

/// The value the member rule judges: the value itself when it is not an array; for an
/// array written compact, its first element, through nested arrays, as chunk C2 built
/// it. Since R32 a value after a key ends before `[`, so verify reads nothing there and
/// the rule is stricter than verify for a number lead. (A string lead starts with a
/// quote after the bracket, which ended the value before R32 too, so it is not judged.)
fn lead(v: &Node, compact: bool) -> &Node {
    match v {
        Node::Arr(items) if compact => items.first().map_or(v, |f| lead(f, compact)),
        _ => v,
    }
}

/// The decoded text of a scalar.
fn scalar_text(v: &Node) -> Option<&str> {
    match v {
        Node::Str(s) => Some(s),
        Node::Num(t) => Some(t),
        Node::Bool(true) => Some("true"),
        Node::Bool(false) => Some("false"),
        Node::Null => Some("null"),
        _ => None,
    }
}

/// When the member `key` (already tokenised) and its value, written together, read as
/// a login or credential, the token for the value's lead as a whole.
fn member_token(key: &str, v: &Node, compact: bool, cells: &mut dyn Cells) -> Option<String> {
    if !cells.member_key(key) {
        return None;
    }
    let lead_node = lead(v, compact);
    let value = scalar_text(lead_node)?;
    if !std::ptr::eq(v, lead_node) && matches!(lead_node, Node::Str(_)) {
        return None;
    }
    // the lead as written, standing where the value would (R32: a `[` before it would
    // end the value there)
    let (shown, at) = member_shown(key, value, matches!(lead_node, Node::Str(_)));
    cells.member(&shown, at, value)
}

/// The member `key: value` as the login and credential check reads it (`"key": "value"`
/// for a string, `"key": 12` for any other scalar), cut to `SHOWN_MAX`, and the byte
/// where its value starts. Verify's decoded view reads a string in an array under such
/// a key the same way (R32c).
pub fn member_shown(key: &str, value: &str, string: bool) -> (String, usize) {
    let mut shown = Vec::new();
    push_str(&mut shown, key, false);
    shown.extend_from_slice(b": ");
    let at = shown.len();
    if string {
        push_str(&mut shown, value, false);
    } else {
        shown.extend_from_slice(value.as_bytes());
    }
    let mut shown = utf8(shown);
    shown.truncate(text::floor_boundary(&shown, SHOWN_MAX.min(shown.len())));
    (shown, at)
}

/// `v` with its lead replaced by the string `tok` and everything else tokenised as
/// usual, in document order. `key` is the member's key while `v` is the array directly
/// under it, whose other elements `key_array` reads.
fn with_lead(v: &mut Node, tok: String, compact: bool, key: Option<&str>, cells: &mut dyn Cells) {
    match v {
        Node::Arr(items) if compact && !items.is_empty() => {
            if let Some((first, rest)) = items.split_first_mut() {
                with_lead(first, tok, compact, None, cells);
                match key {
                    Some(k) => key_array(k, rest, compact, cells),
                    None => {
                        for x in rest {
                            scrub_node(x, compact, cells);
                        }
                    }
                }
            }
        }
        _ => *v = Node::Str(tok),
    }
}

/// The elements of an array directly under a member whose key may read as a login or
/// credential (R32b): the array is structure, and each string directly inside it is
/// judged as a value of that key (`"token": ["abc123", 5]` gives `abc123` a token);
/// anything else, nested arrays and objects included, is tokenised as usual, so the
/// strings in an object are judged by their own keys.
fn key_array(key: &str, items: &mut [Node], compact: bool, cells: &mut dyn Cells) {
    for x in items {
        let tok = match x {
            Node::Str(_) => member_token(key, x, compact, cells),
            _ => None,
        };
        match tok {
            Some(t) => *x = Node::Str(t),
            None => scrub_node(x, compact, cells),
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str, ascii: bool) {
    let _ = json::write_string(out, &PyStr::new(s), ascii);
}

/// Python's `json.dumps(v, ensure_ascii=ascii)`, with `indent=2` when `nl` is given
/// (the line ending to use), compact otherwise.
fn write_node(out: &mut Vec<u8>, n: &Node, nl: Option<&str>, level: usize, ascii: bool) {
    let pad = |out: &mut Vec<u8>, level: usize| {
        if let Some(nl) = nl {
            out.extend_from_slice(nl.as_bytes());
            out.extend(std::iter::repeat_n(b' ', 2 * level));
        }
    };
    let sep: &[u8] = if nl.is_some() { b"," } else { b", " };
    match n {
        Node::Null => out.extend_from_slice(b"null"),
        Node::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Node::Num(t) => out.extend_from_slice(t.as_bytes()),
        Node::Str(s) => push_str(out, s, ascii),
        Node::Arr(items) if items.is_empty() => out.extend_from_slice(b"[]"),
        Node::Obj(items) if items.is_empty() => out.extend_from_slice(b"{}"),
        Node::Arr(items) => {
            out.push(b'[');
            for (k, v) in items.iter().enumerate() {
                if k > 0 {
                    out.extend_from_slice(sep);
                }
                pad(out, level + 1);
                write_node(out, v, nl, level + 1, ascii);
            }
            pad(out, level);
            out.push(b']');
        }
        Node::Obj(items) => {
            out.push(b'{');
            for (k, (key, v)) in items.iter().enumerate() {
                if k > 0 {
                    out.extend_from_slice(sep);
                }
                pad(out, level + 1);
                push_str(out, key, ascii);
                out.extend_from_slice(b": ");
                write_node(out, v, nl, level + 1, ascii);
            }
            pad(out, level);
            out.push(b'}');
        }
    }
}

fn utf8(v: Vec<u8>) -> String {
    // the writer only ever puts valid UTF-8 together
    String::from_utf8(v).unwrap_or_default()
}

/// The line ending of the source's first line, used for the whole re-written document.
fn first_line_end(text: &str) -> &'static str {
    match text.find('\n') {
        Some(i) if i > 0 && text.as_bytes()[i - 1] == b'\r' => "\r\n",
        _ => "\n",
    }
}

/// The length in bytes of a string as `push_str` writes it.
fn str_len(s: &str, ascii: bool) -> u64 {
    2 + s
        .chars()
        .map(|c| match c as u32 {
            0x22 | 0x5C | 0x0A | 0x0D | 0x09 | 0x08 | 0x0C => 2,
            c if c < 0x20 => 6,
            0x20..=0x7E => 1,
            c if ascii && c >= 0x10000 => 12,
            _ if ascii => 6,
            _ => c.len_utf8() as u64,
        })
        .sum::<u64>()
}

/// The length in bytes `write_node` gives `n`, worked out before anything is written,
/// so an output over the limit is refused without being built (deep nesting under an
/// indent can make a small file's output many times its size).
fn node_len(n: &Node, nl: Option<&str>, level: usize, ascii: bool) -> u64 {
    let pad = |level: usize| nl.map_or(0, |nl| (nl.len() + 2 * level) as u64);
    let sep = if nl.is_some() { 1 } else { 2 };
    match n {
        Node::Null => 4,
        Node::Bool(b) => 4 + u64::from(!*b),
        Node::Num(t) => t.len() as u64,
        Node::Str(s) => str_len(s, ascii),
        Node::Arr(items) if items.is_empty() => 2,
        Node::Obj(items) if items.is_empty() => 2,
        Node::Arr(items) => {
            items.iter().fold(2 + pad(level), |acc, v| {
                acc.saturating_add(sep + pad(level + 1) + node_len(v, nl, level + 1, ascii))
            }) - sep
        }
        Node::Obj(items) => {
            items.iter().fold(2 + pad(level), |acc, (k, v)| {
                acc.saturating_add(
                    sep + pad(level + 1)
                        + str_len(k, ascii)
                        + 2
                        + node_len(v, nl, level + 1, ascii),
                )
            }) - sep
        }
    }
}

fn json_doc(n: &Node, nl: &str, ascii: bool, max_out: u64) -> PResult<String> {
    let len = node_len(n, Some(nl), 0, ascii).saturating_add(nl.len() as u64);
    if len > max_out {
        return Err(OVER);
    }
    let mut out = Vec::with_capacity(len as usize);
    write_node(&mut out, n, Some(nl), 0, ascii);
    out.extend_from_slice(nl.as_bytes());
    Ok(utf8(out))
}

fn json_scrub(
    text: &str,
    ascii: bool,
    max_out: u64,
    cells: &mut dyn Cells,
) -> Result<String, &'static str> {
    let mut doc = parse_doc(text)?;
    scrub_node(&mut doc, false, cells);
    json_doc(&doc, first_line_end(text), ascii, max_out)
}

/// Re-write an already scrubbed JSON document (no tokeniser involved).
fn json_rewrite(text: &str, ascii: bool, max_out: u64) -> PResult<String> {
    let doc = parse_doc(text).map_err(|_| UNWRITABLE)?;
    json_doc(&doc, first_line_end(text), ascii, max_out)
}

/// Lines of a JSONL text with their line endings ("" for a last line with none).
fn jsonl_lines(text: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (line, end, next) = match rest.find('\n') {
            Some(i) if i > 0 && rest.as_bytes()[i - 1] == b'\r' => {
                (&rest[..i - 1], "\r\n", &rest[i + 1..])
            }
            Some(i) => (&rest[..i], "\n", &rest[i + 1..]),
            None => (rest, "", ""),
        };
        rest = next;
        Some((line, end))
    })
}

fn blank(line: &str) -> bool {
    line.chars().all(text::is_space)
}

/// Each non-blank line parsed, handed to `f` to change, and written compact, while
/// the output stays within `max_out` (each line's length is known before it is
/// written).
fn jsonl_each(
    text: &str,
    ascii: bool,
    max_out: u64,
    mut f: impl FnMut(Node) -> PResult<Node>,
) -> PResult<String> {
    let mut out = Vec::with_capacity(text.len() + text.len() / 8);
    for (line, end) in jsonl_lines(text) {
        let next = if blank(line) {
            out.extend_from_slice(line.as_bytes());
            None
        } else {
            Some(f(parse_doc(line)?)?)
        };
        let len = next.as_ref().map_or(0, |d| node_len(d, None, 0, ascii));
        if (out.len() as u64)
            .saturating_add(len)
            .saturating_add(end.len() as u64)
            > max_out
        {
            return Err(OVER);
        }
        if let Some(d) = next {
            write_node(&mut out, &d, None, 0, ascii);
        }
        out.extend_from_slice(end.as_bytes());
    }
    Ok(utf8(out))
}

fn jsonl_scrub(
    text: &str,
    ascii: bool,
    max_out: u64,
    cells: &mut dyn Cells,
) -> Result<String, &'static str> {
    jsonl_each(text, ascii, max_out, |mut doc| {
        scrub_node(&mut doc, true, cells);
        Ok(doc)
    })
}

fn jsonl_rewrite(text: &str, ascii: bool, max_out: u64) -> PResult<String> {
    jsonl_each(text, ascii, max_out, Ok).map_err(|e| if e == OVER { OVER } else { UNWRITABLE })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in tokeniser: every "10.x" value and every key named "secret" changes.
    fn tok(s: &str) -> String {
        s.replace("10.1.2.3", "<IP_1>")
            .replace("4111111111111111", "<CC_1>")
    }

    /// The stand-in tokeniser, with a login check that reads a member key `user` and
    /// records every member it was shown.
    #[derive(Default)]
    struct Tok {
        shown: Vec<(String, usize)>,
    }

    impl Cells for Tok {
        fn cell(&mut self, s: &str) -> String {
            tok(s)
        }
        fn cell_under(&mut self, _key: &str, s: &str) -> String {
            tok(s)
        }
        fn member_key(&self, _key: &str) -> bool {
            true
        }
        fn member(&mut self, shown: &str, at: usize, value: &str) -> Option<String> {
            self.shown.push((shown.to_string(), at));
            (&shown[..at] == "\"user\": ").then(|| format!("<LOGIN={value}>"))
        }
    }

    fn run(kind: Kind, text: &str) -> Result<String, &'static str> {
        scrub(kind, text, Enc::Utf8, u64::MAX, &mut Tok::default())
            .map(|b| String::from_utf8(b).unwrap())
    }

    /// The records of a CSV text: fields and line endings.
    fn csv_records(
        text: &str,
        delim: u8,
    ) -> Result<Vec<(Vec<String>, &'static str)>, &'static str> {
        let mut out = Vec::new();
        csv_each(text, delim, &mut |f, end| {
            out.push((f.to_vec(), end));
            Ok(())
        })?;
        Ok(out)
    }

    #[test]
    fn python_float_repr() {
        for (f, want) in [
            (1.1, "1.1"),
            (1e5, "100000.0"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (1.5e-7, "1.5e-07"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (-2.5, "-2.5"),
            (-0.0, "-0.0"),
            (123456789012345678.0, "1.2345678901234568e+17"),
            (0.1, "0.1"),
        ] {
            assert_eq!(py_float(f), want, "{f}");
        }
    }

    #[test]
    fn json_layout_matches_python() {
        let src = r#"{"10.1.2.3": "a", "n": 4111111111111111, "f": 1.10, "e": 1e5, "big": 123456789012345678901234567890, "z": -0, "o": {"t": true, "x": null, "l": [1, "\u0031\u0030.1.2.3"], "u": "caf\u00e9 \t \u0001"}, "e1": {}, "e2": []}"#;
        let out = run(Kind::Json, src).unwrap();
        let want = "{\n  \"<IP_1>\": \"a\",\n  \"n\": \"<CC_1>\",\n  \"f\": 1.1,\n  \"e\": 100000.0,\n  \"big\": 123456789012345678901234567890,\n  \"z\": 0,\n  \"o\": {\n    \"t\": true,\n    \"x\": null,\n    \"l\": [\n      1,\n      \"<IP_1>\"\n    ],\n    \"u\": \"caf\u{e9} \\t \\u0001\"\n  },\n  \"e1\": {},\n  \"e2\": []\n}\n";
        assert_eq!(out, want);
    }

    #[test]
    fn json_falls_back_when_it_must() {
        // a repeated key is kept with its own value, so the file is read field by field
        assert_eq!(
            run(Kind::Json, r#"{"a": "10.1.2.3", "a": 2}"#).unwrap(),
            "{\n  \"a\": \"<IP_1>\",\n  \"a\": 2\n}\n"
        );
        assert_eq!(run(Kind::Json, r#"{"a": 1,"#), Err(NOT_JSON));
        assert_eq!(run(Kind::Json, "[1] x"), Err(NOT_JSON));
        assert_eq!(run(Kind::Json, "NaN"), Err(NOT_JSON));
        assert_eq!(
            run(Kind::Json, "\"\\ud800\""),
            Err("it holds a lone surrogate escape")
        );
        assert_eq!(run(Kind::Json, "\"a\tb\""), Err(NOT_JSON));
        assert_eq!(
            run(Kind::Json, "1e400"),
            Err("it holds a number too large to write back")
        );
        let deep = format!(
            "{}1{}",
            "[".repeat(MAX_DEPTH + 1),
            "]".repeat(MAX_DEPTH + 1)
        );
        assert_eq!(run(Kind::Json, &deep), Err(TOO_DEEP));
        let ok = format!("{}1{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(run(Kind::Json, &ok).is_ok());
        // two keys that become one token are both kept
        assert_eq!(
            run(Kind::Json, r#"{"10.1.2.3": 1, "<IP_1>": 2}"#).unwrap(),
            "{\n  \"<IP_1>\": 1,\n  \"<IP_1>\": 2\n}\n"
        );
    }

    #[test]
    fn json_keeps_crlf_and_escapes_what_cp1252_lacks() {
        assert_eq!(
            run(Kind::Json, "{\"a\": 1}\r\n").unwrap(),
            "{\r\n  \"a\": 1\r\n}\r\n"
        );
        let out = scrub(
            Kind::Json,
            "{\"a\": \"\\u4e2d caf\u{e9}\"}",
            Enc::Cp1252,
            u64::MAX,
            &mut Tok::default(),
        )
        .unwrap();
        assert_eq!(out, b"{\n  \"a\": \"\\u4e2d caf\\u00e9\"\n}\n");
    }

    #[test]
    fn jsonl_is_compact_and_keeps_blank_lines_and_endings() {
        let out = run(
            Kind::Jsonl,
            "{\"a\": \"10.1.2.3\"}\r\n\r\n  \n{\"b\":[1,2],\"c\":{}}",
        )
        .unwrap();
        assert_eq!(
            out,
            "{\"a\": \"<IP_1>\"}\r\n\r\n  \n{\"b\": [1, 2], \"c\": {}}"
        );
        assert!(run(Kind::Jsonl, "{\"a\": 1}\nnot json\n").is_err());
    }

    #[test]
    fn csv_reads_like_python() {
        let r = csv_records(
            "a,\"b,\"\"c\",d\r\n\r\n\"multi\nline\",z\nx\"y,\"p\"q\rlast",
            b',',
        )
        .unwrap();
        let f: Vec<Vec<&str>> = r
            .iter()
            .map(|r| r.0.iter().map(String::as_str).collect())
            .collect();
        assert_eq!(
            f,
            vec![
                vec!["a", "b,\"c", "d"],
                vec![],
                vec!["multi\nline", "z"],
                vec!["x\"y", "pq"],
                vec!["last"]
            ]
        );
        let ends: Vec<&str> = r.iter().map(|r| r.1).collect();
        assert_eq!(ends, vec!["\r\n", "\r\n", "\n", "\r", ""]);
        assert!(csv_records("a,\"open\n", b',').is_err());
        assert_eq!(csv_records(",\n", b',').unwrap()[0].0, vec!["", ""]);
    }

    #[test]
    fn csv_round_trip_keeps_delimiter_quoting_and_endings() {
        let src = "ip,host,note\r\n10.1.2.3,\"h\",\"a, b\"\r\n,\r\n\r\n\"\"\r\n\"x\"\"y\",z\r\n";
        assert_eq!(
            run(Kind::Csv, src).unwrap(),
            "ip,host,note\r\n<IP_1>,h,\"a, b\"\r\n,\r\n\r\n\"\"\r\n\"x\"\"y\",z\r\n"
        );
        assert_eq!(
            run(Kind::Csv, "ip,n\n10.1.2.3,1\n").unwrap(),
            "ip,n\n<IP_1>,1\n"
        );
        for d in [";", "\t", "|"] {
            let src = format!("ip{d}peer{d}n\r\n10.1.2.3{d}10.9.9.9{d}1\r\n");
            let want = format!("ip{d}peer{d}n\r\n<IP_1>{d}10.9.9.9{d}1\r\n");
            assert_eq!(run(Kind::Csv, &src).unwrap(), want, "{d:?}");
        }
        // a single column of addresses is read with commas, one cell per line
        assert_eq!(choose_delimiter("10.0.0.1\n10.0.0.2\n"), b',');
        assert!(parses(Kind::Csv, "a,b\n"));
    }

    #[test]
    fn a_login_or_credential_member_is_tokenised_whole_as_a_string() {
        // a number, and a string holding an escaped quote: the whole decoded value
        let mut t = Tok::default();
        let out = scrub(
            Kind::Json,
            r#"{"user": 1234567, "ip": "\u0031\u0030.1.2.3", "x": 5}"#,
            Enc::Utf8,
            u64::MAX,
            &mut t,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\n  \"user\": \"<LOGIN=1234567>\",\n  \"ip\": \"<IP_1>\",\n  \"x\": 5\n}\n"
        );
        // each member is shown as written, value from `at`
        assert_eq!(t.shown[0], ("\"user\": 1234567".to_string(), 8));
        assert_eq!(t.shown[1], ("\"ip\": \"10.1.2.3\"".to_string(), 6));
        let mut t = Tok::default();
        let out = scrub(
            Kind::Json,
            r#"{"user": "ab\"cd77tail"}"#,
            Enc::Utf8,
            u64::MAX,
            &mut t,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\n  \"user\": \"<LOGIN=ab\\\"cd77tail>\"\n}\n"
        );
        assert_eq!(t.shown[0].0, r#""user": "ab\"cd77tail""#);
    }

    #[test]
    fn a_compact_array_is_shown_up_to_its_first_scalar() {
        // JSONL: the first scalar of a compact array is judged as the value, shown where
        // the value would stand (R32: a `[` ends a value); a string lead is not judged
        let mut t = Tok::default();
        let out = scrub(
            Kind::Jsonl,
            "{\"user\": [[5, 6], 7], \"b\": [\"s\"], \"c\": {\"d\": 1}}\n",
            Enc::Utf8,
            u64::MAX,
            &mut t,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"user\": [[\"<LOGIN=5>\", 6], 7], \"b\": [\"s\"], \"c\": {\"d\": 1}}\n"
        );
        let shown: Vec<&str> = t.shown.iter().map(|x| x.0.as_str()).collect();
        // the string in the array under `b` is shown as a value of that key (R32b)
        assert_eq!(shown, vec!["\"user\": 5", "\"b\": \"s\"", "\"d\": 1"]);
        // indented JSON puts a line break after `[`: nothing after the key to check
        let mut t = Tok::default();
        let out = scrub(Kind::Json, "{\"user\": [5]}", Enc::Utf8, u64::MAX, &mut t).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\n  \"user\": [\n    5\n  ]\n}\n"
        );
        assert!(t.shown.is_empty());
        // true, false and null are shown too (verify reads them as values)
        let mut t = Tok::default();
        run(Kind::Jsonl, "{\"user\": null}").unwrap();
        scrub(Kind::Jsonl, "{\"user\": true}", Enc::Utf8, u64::MAX, &mut t).unwrap();
        assert_eq!(t.shown[0].0, "\"user\": true");
    }

    #[test]
    fn strings_directly_in_an_array_under_a_login_key_are_values_of_that_key() {
        // R32b: the array and any object in it are structure; each string directly in
        // the array is judged as a value of the key, in JSON and JSONL alike; strings
        // in a nested array or an object are not (an object's are judged by its keys)
        for (kind, want) in [
            (
                Kind::Jsonl,
                "{\"user\": [\"<LOGIN=abc123>\", 5, \"<LOGIN=d e>\", [\"n\"], {\"k\": \"v\", \"user\": \"<LOGIN=w>\"}]}\n",
            ),
            (
                Kind::Json,
                "{\n  \"user\": [\n    \"<LOGIN=abc123>\",\n    5,\n    \"<LOGIN=d e>\",\n    [\n      \"n\"\n    ],\n    {\n      \"k\": \"v\",\n      \"user\": \"<LOGIN=w>\"\n    }\n  ]\n}\n",
            ),
        ] {
            let mut t = Tok::default();
            let out = scrub(
                kind,
                "{\"user\": [\"abc123\", 5, \"d e\", [\"n\"], {\"k\": \"v\", \"user\": \"w\"}]}\n",
                Enc::Utf8,
                u64::MAX,
                &mut t,
            )
            .unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), want, "{kind:?}");
        }
        // a number at the head of a compact array is still judged, then the strings
        let mut t = Tok::default();
        let out = scrub(
            Kind::Jsonl,
            "{\"user\": [4417, \"abc\"]}\n",
            Enc::Utf8,
            u64::MAX,
            &mut t,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"user\": [\"<LOGIN=4417>\", \"<LOGIN=abc>\"]}\n"
        );
    }

    #[test]
    fn too_many_values_fall_back_to_plain_text() {
        let json = format!("[{}0]", "0,".repeat(MAX_VALUES));
        assert_eq!(run(Kind::Json, &json), Err(TOO_MANY));
        let json = format!("[{}0]", "0,".repeat(MAX_VALUES - 2));
        assert!(run(Kind::Json, &json).is_ok());
        // CSV holds one record at a time: one record too wide is not read field by
        // field, but any number of narrow records or blank lines is
        let per_field = 2 * std::mem::size_of::<String>();
        let wide = ",".repeat(MAX_RECORD_BYTES / per_field);
        assert_eq!(run(Kind::Csv, &wide), Err(RECORD_TOO_BIG));
        assert!(run(Kind::Csv, &",".repeat(MAX_RECORD_BYTES / per_field - 2)).is_ok());
        let long = format!("a,\"{}\"\n", "x".repeat(MAX_RECORD_BYTES));
        assert_eq!(run(Kind::Csv, &long), Err(RECORD_TOO_BIG));
        assert!(run(Kind::Csv, &",\n".repeat(MAX_VALUES)).is_ok());
        assert!(run(Kind::Csv, &"\n".repeat(MAX_VALUES + 1)).is_ok());
    }

    /// Hands out at most `n` bytes per read, so pieces end anywhere.
    struct Trickle<'a>(&'a [u8], usize);

    impl Read for Trickle<'_> {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let k = self.1.min(b.len()).min(self.0.len());
            b[..k].copy_from_slice(&self.0[..k]);
            self.0 = &self.0[k..];
            Ok(k)
        }
    }

    fn stream(data: &[u8], piece: usize, enc: Enc, max_out: u64) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::new();
        let r = csv_stream(
            &mut Trickle(data, piece),
            enc,
            None,
            max_out,
            &mut Tok::default(),
            &mut out,
        );
        match r {
            Ok(Ok(())) => Ok(out),
            Ok(Err(why)) => Err(why),
            Err(_) => panic!("no I/O error is possible here"),
        }
    }

    #[test]
    fn csv_read_as_a_stream_equals_csv_read_whole() {
        // audit C2-3 issue 3: CSV is streamed, so pieces may end inside a CRLF, a
        // doubled quote, a quoted line break or a multi-byte character
        let text = "ip;note;x\r\n10.1.2.3;\"a;\"\"b\"\"\r\nc\";\u{e9}\u{4e2d}\r\n\r\n\"\";;\r10.1.2.3;\"q\"\n";
        for enc in [
            Enc::Utf8,
            Enc::Utf8Sig,
            Enc::Utf16Le,
            Enc::Utf16Be,
            Enc::Utf32Le,
        ] {
            let mut data = enc.bom().to_vec();
            encoding::encode(enc, text, &mut data).unwrap();
            let whole = scrub(Kind::Csv, text, enc, u64::MAX, &mut Tok::default()).unwrap();
            for piece in [1, 2, 3, 5, 7, 64, 1 << 20] {
                assert_eq!(
                    stream(&data, piece, enc, u64::MAX).unwrap(),
                    whole,
                    "{enc:?} {piece}"
                );
            }
            let mut back = String::new();
            let mut dec = Decoder::new(enc);
            dec.decode(&whole, &mut back).unwrap();
            assert!(
                back.contains("<IP_1>;\"a;\"\"b\"\"\r\nc\";\u{e9}\u{4e2d}\r\n"),
                "{back:?}"
            );
            assert!(matches!(
                csv_reads(&mut Trickle(&whole, 3), enc, None),
                Ok(true)
            ));
        }
        // the limit counts the bytes written, mark included
        let small = "a,b\n".as_bytes();
        assert_eq!(stream(small, 1, Enc::Utf8, 3), Err(OVER));
        assert!(stream(small, 1, Enc::Utf8, 4).is_ok());
        // what does not read is reported, not read in part
        assert_eq!(
            stream(b"a,\"open\n", 2, Enc::Utf8, u64::MAX),
            Err("a quoted field is not closed")
        );
        assert!(matches!(
            csv_reads(&mut &b"a,\"open\n"[..], Enc::Utf8, None),
            Ok(false)
        ));
        assert_eq!(
            stream(b"a,\xff\n", 2, Enc::Utf8, u64::MAX),
            Err(NOT_DECODED)
        );
        assert_eq!(
            stream(b"\xff\xfea", 1, Enc::Utf16Le, u64::MAX),
            Err(NOT_DECODED)
        );
        assert_eq!(stream(b"", 1, Enc::Utf8, u64::MAX).unwrap(), b"");
    }

    #[test]
    fn csv_delimiter_is_chosen_from_the_first_64_kb_of_a_stream() {
        // semicolons for the first 64 KB, then a part that would read best with commas
        let mut text = String::new();
        while text.len() < SNIFF_BYTES {
            text.push_str("a;b;10.1.2.3\n");
        }
        for _ in 0..20_000 {
            text.push_str("x,y,z,w\n");
        }
        let out = stream(text.as_bytes(), 4096, Enc::Utf8, u64::MAX).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("a;b;<IP_1>\n"));
        // a cell holding the other delimiter is not quoted: `;` was chosen
        assert!(out.ends_with("x,y,z,w\n"));
    }

    #[test]
    fn json_in_quoted_csv_cells_is_read_cell_by_cell_at_any_size() {
        // audit C2-3 issue 3: the shape that used to fall back to plain text past
        // 64 MiB is read field by field whatever its size, in bounded pieces
        let row = "1,2026-01-02T03:04:05Z,\"{\"\"ip\"\": \"\"10.1.2.3\"\"}\"\n";
        let rows = 20_000;
        let data = row.repeat(rows);
        let out = stream(data.as_bytes(), 1 << 20, Enc::Utf8, u64::MAX).unwrap();
        let want = "1,2026-01-02T03:04:05Z,\"{\"\"ip\"\": \"\"<IP_1>\"\"}\"\n".repeat(rows);
        assert_eq!(String::from_utf8(out).unwrap(), want);
    }

    #[test]
    fn the_output_length_is_known_before_it_is_written() {
        let doc = parse_doc(
            r#"{"a": [1, -2.5e3, true, false, null, "q\"\\\n\t\u0001\u00e9\u4e2d\ud83d\ude00\u007f"], "e": {}, "f": [], "g": {"h": [[{}]]}}"#,
        )
        .unwrap();
        for nl in [None, Some("\n"), Some("\r\n")] {
            for ascii in [false, true] {
                let mut out = Vec::new();
                write_node(&mut out, &doc, nl, 0, ascii);
                assert_eq!(
                    node_len(&doc, nl, 0, ascii),
                    out.len() as u64,
                    "{nl:?} {ascii}"
                );
            }
        }
        // a document whose indented output is over the limit is refused unbuilt
        let deep = format!("{}1,1{}", "[".repeat(100), "]".repeat(100));
        assert_eq!(
            json_scrub(&deep, false, 1000, &mut Tok::default()),
            Err(OVER)
        );
        assert!(json_scrub(&deep, false, 1_000_000, &mut Tok::default()).is_ok());
        assert_eq!(jsonl_rewrite("[1]\n[2]\n", false, 6), Err(OVER));
        assert_eq!(jsonl_rewrite("[1]\n[2]\n", false, 8).unwrap(), "[1]\n[2]\n");
    }

    #[test]
    fn size_limit_falls_back() {
        assert!(scrub(Kind::Csv, "a,b\n", Enc::Utf8, 2, &mut Tok::default()).is_err());
        // the limit counts encoded bytes: "\"a\"\n" is 4 characters but 10 bytes in UTF-16
        assert!(scrub(Kind::Json, "\"a\"", Enc::Utf16Le, 8, &mut Tok::default()).is_err());
        assert!(scrub(Kind::Json, "\"a\"", Enc::Utf16Le, 10, &mut Tok::default()).is_ok());
    }
}
