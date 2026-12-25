//! Office files to text (spec 9.6): `.docx` and `.pptx` give one line per paragraph,
//! `.xlsx` gives a `# sheet: <name>` line and CSV rows per sheet.
//!
//! The package is read by the archive reader (`archive::read`), so a zip whose structure
//! is ambiguous is refused here exactly as it is there; bytes outside its members, which
//! no Office program writes, are refused too. The parts are found through the package's
//! relationships, never by their usual names. Not written, because spec 9.6 leaves them
//! out: tracked deletions, images, charts, embedded objects, formulas and custom
//! properties.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use roxmltree::{Document, Node, ParsingOptions};

use super::{Allowance, Text};
use crate::archive::Format;
use crate::archive::check::Spill;
use crate::archive::read::{self, Budget, Kind, Member, Res, Src, Stop, Visitor};
use crate::error::Error;
use crate::fsutil::Guarded;
use crate::interrupt;

/// Largest XML part read: a part is held whole while it is parsed.
const MAX_PART: u64 = 128 << 20;
/// Most nodes (elements, texts) of one part, and most attributes, each held in memory.
const MAX_NODES: u32 = 8_000_000;
/// Most attributes of one element, and most namespace prefixes declared in one part:
/// the parser compares each attribute with the others of its element, and looks each
/// element's prefix up among those in scope.
const MAX_ATTRIBUTES: usize = 256;
const MAX_PREFIXES: usize = 256;
/// Most namespace bindings the parser may copy: each element that declares one copies
/// those in scope.
const MAX_BINDINGS: usize = 64 << 20;
/// Most bytes of part names the relationships of one package may spell out: each target
/// takes the folder of its part in front of it, so a short file could name gigabytes.
const MAX_TARGETS: usize = 128 << 20;
/// Last column of a sheet, XFD (spec 9.6).
const MAX_COLUMN: u32 = 16_384;

/// The start of an OLE file: what a password-protected Office file, and an old `.doc`,
/// `.xls` or `.ppt`, is.
const OLE: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";

fn corrupt(why: &str) -> Stop {
    Stop::Corrupt(why.into())
}

fn limit(why: &str) -> Stop {
    Stop::Limit(why.into())
}

pub fn extract(
    path: &Path,
    name: &str,
    allowance: &Allowance,
    spill: &mut Spill,
    out: &mut Text,
) -> Res<()> {
    if let Some(stop) = ole(path)? {
        return Err(stop);
    }
    let (scratch, file) = spill.file().map_err(scratch_err)?;
    let r = read_package(path, allowance, file, &scratch).and_then(|p| {
        let low = crate::names::kind_name(name);
        let root = p.relationships("")?;
        let authors = authors(&p, &root)?;
        // a sheet's text is rows; a document's and slides' is plain lines, where a CSV
        // field's doubled quotes would hide a value
        if low.ends_with(".xlsx") {
            authors.iter().try_for_each(|a| out.heading(a))?;
        } else {
            authors.iter().try_for_each(|a| out.line(a))?;
        }
        let main = only(&root, "/officeDocument")?.ok_or_else(|| corrupt("no main part"))?;
        if low.ends_with(".docx") {
            document(&p, &main, out)
        } else if low.ends_with(".xlsx") {
            workbook(&p, &main, out)
        } else {
            presentation(&p, &main, out)
        }
    });
    let _ = std::fs::remove_file(&scratch);
    r
}

fn scratch_err(e: std::io::Error) -> Stop {
    Stop::Run(Error::Op(format!(
        "cannot use a scratch copy of an Office file: {e}"
    )))
}

/// An OLE file is not a package: password-protected when it holds the stream such a
/// file keeps its package in, else a format this build does not read.
fn ole(path: &Path) -> Res<Option<Stop>> {
    let mark: Vec<u8> = "EncryptedPackage"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut f = File::open(path).map_err(Stop::Source)?;
    let mut buf = Vec::new();
    Read::by_ref(&mut f)
        .take(OLE.len() as u64)
        .read_to_end(&mut buf)
        .map_err(Stop::Source)?;
    if buf != OLE {
        return Ok(None);
    }
    loop {
        interrupt::check()?;
        let n = Read::by_ref(&mut f)
            .take(1 << 20)
            .read_to_end(&mut buf)
            .map_err(Stop::Source)?;
        if buf.windows(mark.len()).any(|w| w == mark) {
            return Ok(Some(Stop::Encrypted));
        }
        if n == 0 {
            return Ok(Some(corrupt("an OLE file, not an Office package")));
        }
        let keep = buf.len().saturating_sub(mark.len());
        buf.drain(..keep);
    }
}

// ------------------------------------------------------------------------ the package

/// The XML parts of a package, in one scratch file. Each part is read at most once
/// (`with_xml`), so what is parsed is never more than what the package holds, whatever
/// its relationships say.
struct Package {
    file: File,
    /// Where each part is, by its name in lower case: part names are compared ignoring
    /// ASCII case.
    parts: HashMap<String, Part>,
    /// The parts read so far, by the same names.
    read: RefCell<HashSet<String>>,
    /// Bytes of targets the relationships read so far have spelled out.
    targets: Cell<usize>,
}

struct Part {
    /// The name as stored.
    name: String,
    start: u64,
    len: u64,
}

fn read_package(path: &Path, allowance: &Allowance, file: Guarded, scratch: &Path) -> Res<Package> {
    let mut v = Parts {
        file,
        end: 0,
        parts: HashMap::new(),
    };
    // the bytes count against the source file's allowance; its parts are not members of
    // an archive the package is in, so they are counted by themselves
    let mut limits = allowance.budget.limits;
    limits.max_out_bytes = allowance.budget.bytes_left();
    let own = Budget::new(limits);
    let r = read::visit(Src::File(path), Format::Zip, b"", &own, &mut v);
    allowance
        .budget
        .spend(limits.max_out_bytes - own.bytes_left());
    r?;
    Ok(Package {
        file: File::open(scratch).map_err(scratch_err)?,
        parts: v.parts,
        read: RefCell::default(),
        targets: Cell::new(0),
    })
}

/// Copies the XML parts of a package into the scratch file.
struct Parts {
    file: Guarded,
    end: u64,
    parts: HashMap<String, Part>,
}

impl Visitor for Parts {
    fn member(&mut self, m: &Member, data: &mut dyn Read) -> Res<()> {
        match m.kind {
            Kind::Dir => return Ok(()),
            Kind::File => {}
            _ => return Err(corrupt("a part that is not a file")),
        }
        let name = String::from_utf8_lossy(&m.name).into_owned();
        let key = name.to_ascii_lowercase();
        if !key.ends_with(".xml") && !key.ends_with(".rels") {
            return Ok(());
        }
        let start = self.end;
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = data.read(&mut buf).map_err(read::stop_of)?;
            if n == 0 {
                break;
            }
            self.file.write_all(&buf[..n]).map_err(scratch_err)?;
            self.end += n as u64;
        }
        let len = self.end - start;
        if self.parts.insert(key, Part { name, start, len }).is_some() {
            return Err(corrupt("two parts of the same name"));
        }
        Ok(())
    }

    fn outside(&mut self, data: &mut dyn Read) -> Res<()> {
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = data.read(&mut buf).map_err(read::stop_of)?;
            if n == 0 {
                return Ok(());
            }
            if buf[..n].iter().any(|&b| b != 0) {
                return Err(corrupt("bytes outside the parts"));
            }
        }
    }
}

/// One relationship of a part: its id, the last step of its type and its target part.
struct Relationship {
    id: String,
    kind: String,
    /// `None` for a target outside the package.
    target: Option<String>,
}

impl Relationship {
    fn part(&self) -> Res<&str> {
        self.target
            .as_deref()
            .ok_or_else(|| corrupt("a part outside the package"))
    }
}

impl Package {
    fn part(&self, name: &str) -> Res<&Part> {
        self.parts
            .get(&name.to_ascii_lowercase())
            .ok_or_else(|| corrupt("a part is missing"))
    }

    /// Hand the XML of part `name` to `f`, with its root element. A part that was read
    /// before is refused: no Office program uses one part in two places it is read for.
    fn with_xml<T>(&self, name: &str, f: impl FnOnce(Node) -> Res<T>) -> Res<T> {
        interrupt::check()?;
        let p = self.part(name)?;
        if !self.read.borrow_mut().insert(name.to_ascii_lowercase()) {
            return Err(corrupt("one part used in two places"));
        }
        if p.len > MAX_PART {
            return Err(limit("an XML part is too large"));
        }
        let mut file = &self.file;
        file.seek(SeekFrom::Start(p.start)).map_err(scratch_err)?;
        let mut bytes = Vec::new();
        file.take(p.len)
            .read_to_end(&mut bytes)
            .map_err(scratch_err)?;
        let text = decode(bytes)?;
        check_markup(&text)?;
        let doc = Document::parse_with_options(
            &text,
            ParsingOptions {
                allow_dtd: false,
                nodes_limit: MAX_NODES,
                ..ParsingOptions::default()
            },
        )
        .map_err(|e| match e {
            roxmltree::Error::NodesLimitReached
            | roxmltree::Error::AttributesLimitReached
            | roxmltree::Error::NamespacesLimitReached => limit("an XML part has too many nodes"),
            _ => corrupt("an XML part cannot be read"),
        })?;
        f(doc.root_element())
    }

    /// The relationships of part `name`, or of the package for an empty name. A part
    /// without a relationships part has none.
    fn relationships(&self, name: &str) -> Res<Vec<Relationship>> {
        let (folder, file) = name.rsplit_once('/').unwrap_or(("", name));
        let rels = if folder.is_empty() {
            format!("_rels/{file}.rels")
        } else {
            format!("{folder}/_rels/{file}.rels")
        };
        if !self.parts.contains_key(&rels.to_ascii_lowercase()) {
            return Ok(Vec::new());
        }
        self.with_xml(&rels, |root| {
            let mut out = Vec::new();
            for r in elements(root, "Relationship") {
                let need = |a| {
                    r.attribute(a)
                        .ok_or_else(|| corrupt("a relationship is incomplete"))
                };
                let kind = need("Type")?;
                let target = match r.attribute("TargetMode") {
                    Some(m) if m.eq_ignore_ascii_case("external") => None,
                    _ => {
                        let t = resolve(folder, need("Target")?)?;
                        self.targets.set(self.targets.get().saturating_add(t.len()));
                        if self.targets.get() > MAX_TARGETS {
                            return Err(limit("the relationships name too much"));
                        }
                        Some(t)
                    }
                };
                out.push(Relationship {
                    id: need("Id")?.to_owned(),
                    kind: kind[kind.rfind('/').unwrap_or(0)..].to_owned(),
                    target,
                });
            }
            Ok(out)
        })
    }
}

/// The part a relationship target names, from the folder of the part that holds it.
fn resolve(folder: &str, target: &str) -> Res<String> {
    let mut parts: Vec<&str> = match target.strip_prefix('/') {
        Some(_) => Vec::new(),
        None => folder.split('/').filter(|p| !p.is_empty()).collect(),
    };
    for p in target.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts
                    .pop()
                    .ok_or_else(|| corrupt("a target outside the package"))?;
            }
            p => parts.push(p),
        }
    }
    Ok(parts.join("/"))
}

/// The one relationship of this kind, if there is any; two would be ambiguous.
fn only(rels: &[Relationship], kind: &str) -> Res<Option<String>> {
    let mut of_kind = rels.iter().filter(|r| r.kind == kind);
    let first = of_kind.next();
    if of_kind.next().is_some() {
        return Err(corrupt("two parts where there can be one"));
    }
    first.map(|r| r.part().map(str::to_owned)).transpose()
}

/// The text of an XML part: UTF-8, or UTF-16 with a byte-order mark, the two encodings
/// a package may use. A part that declares another is refused, never misread.
fn decode(bytes: Vec<u8>) -> Res<String> {
    let bad = || corrupt("an XML part does not decode");
    let wide = |b: &[u8], of: fn([u8; 2]) -> u16| {
        let (pairs, rest) = b.as_chunks::<2>();
        if !rest.is_empty() {
            return Err(bad());
        }
        char::decode_utf16(pairs.iter().map(|p| of(*p)))
            .collect::<Result<String, _>>()
            .map_err(|_| bad())
    };
    let text = match bytes.as_slice() {
        [0xff, 0xfe, rest @ ..] => wide(rest, u16::from_le_bytes)?,
        [0xfe, 0xff, rest @ ..] => wide(rest, u16::from_be_bytes)?,
        [0xef, 0xbb, 0xbf, rest @ ..] => std::str::from_utf8(rest).map_err(|_| bad())?.to_owned(),
        _ => String::from_utf8(bytes).map_err(|_| bad())?,
    };
    if text.starts_with("<?xml")
        && let Some(end) = text.find("?>")
        && let Some(at) = text[..end].find("encoding")
    {
        let mut quoted = text[at..end].splitn(3, ['"', '\'']);
        let named = quoted.nth(1).unwrap_or_default().to_ascii_lowercase();
        if !matches!(named.as_str(), "utf-8" | "utf-16" | "us-ascii") {
            return Err(corrupt("an XML part declares an encoding not read"));
        }
    }
    Ok(text)
}

/// Refuse markup that would make the parser slow or large out of proportion to its
/// size: more attributes on one element, or more namespace prefixes and declarations,
/// than any Office file holds.
fn check_markup(text: &str) -> Res<()> {
    let mut prefixes: Vec<&str> = Vec::new();
    let mut declared = 0usize;
    let mut total = 0usize;
    let mut rest = text;
    while let Some(at) = rest.find('<') {
        rest = &rest[at..];
        let skip = |end: &str| rest.find(end).map_or("", |e| &rest[e + end.len()..]);
        if rest.starts_with("<!--") {
            rest = skip("-->");
            continue;
        }
        if rest.starts_with("<![CDATA[") {
            rest = skip("]]>");
            continue;
        }
        if rest.starts_with("<?") {
            rest = skip("?>");
            continue;
        }
        // one tag: count its `name=` outside quotes
        let mut attributes = 0usize;
        let mut quote = None;
        let mut end = rest.len();
        // where the last word outside quotes starts and ends
        let (mut from, mut to) = (0, 0);
        for (k, b) in rest.bytes().enumerate() {
            match (quote, b) {
                (Some(q), b) if b == q => {
                    quote = None;
                    to = 0;
                }
                (Some(_), _) => {}
                (None, b'"' | b'\'') => quote = Some(b),
                (None, b'>') => {
                    end = k + 1;
                    break;
                }
                (None, b'=') => {
                    attributes += 1;
                    total += 1;
                    let name = &rest[from..to.max(from)];
                    if name == "xmlns" || name.starts_with("xmlns:") {
                        declared += 1;
                        if !prefixes.contains(&name) {
                            prefixes.push(name);
                        }
                    }
                }
                (None, b) if b.is_ascii_whitespace() => {}
                (None, _) => {
                    if to != k {
                        from = k;
                    }
                    to = k + 1;
                }
            }
            if attributes > MAX_ATTRIBUTES || total > MAX_NODES as usize {
                return Err(limit("an XML part has too many attributes"));
            }
        }
        if prefixes.len() > MAX_PREFIXES || declared.saturating_mul(prefixes.len()) > MAX_BINDINGS {
            return Err(limit("an XML part declares too many namespaces"));
        }
        rest = &rest[end..];
    }
    Ok(())
}

// ------------------------------------------------------------------------ XML helpers

/// The child elements of `n` with this local name.
fn elements<'a, 'i>(n: Node<'a, 'i>, name: &'static str) -> impl Iterator<Item = Node<'a, 'i>> {
    n.children()
        .filter(move |c| c.is_element() && c.tag_name().name() == name)
}

/// The text directly inside `n`, whole even when a comment splits it.
fn own_text<'a>(n: Node<'a, '_>) -> Cow<'a, str> {
    let mut texts = n.children().filter(Node::is_text).filter_map(|t| t.text());
    let first = Cow::Borrowed(texts.next().unwrap_or_default());
    texts.fold(first, |all, t| all + t)
}

/// Walk the elements under `root` in document order without recursion: `enter` says
/// whether to go into an element, and `leave` is called at the end of each one entered.
fn walk<'a, 'i>(
    root: Node<'a, 'i>,
    mut enter: impl FnMut(Node<'a, 'i>) -> bool,
    mut leave: impl FnMut(Node<'a, 'i>),
) {
    let mut at = root;
    loop {
        let into = at == root || (at.is_element() && enter(at));
        if into && let Some(c) = at.first_child() {
            at = c;
            continue;
        }
        if into && at != root {
            leave(at);
        }
        loop {
            if at == root {
                return;
            }
            if let Some(s) = at.next_sibling() {
                at = s;
                break;
            }
            let Some(p) = at.parent() else { return };
            at = p;
            if at != root {
                leave(at);
            }
        }
    }
}

/// The text of each paragraph under `root` (`w:p` or `a:p`) in document order, its runs
/// joined (spec 9.6). A paragraph inside another one (a text box) is a line of its own.
fn paragraphs(root: Node) -> Vec<String> {
    let lines = std::cell::RefCell::new(Vec::<String>::new());
    let open = std::cell::RefCell::new(Vec::<usize>::new());
    let add = |s: &str| {
        if let Some(&k) = open.borrow().last() {
            lines.borrow_mut()[k].push_str(s);
        }
    };
    walk(
        root,
        |n| {
            match n.tag_name().name() {
                "p" => {
                    let mut l = lines.borrow_mut();
                    open.borrow_mut().push(l.len());
                    l.push(String::new());
                }
                "t" => {
                    add(&own_text(n));
                    return false;
                }
                // tracked deletions, and formatting, whose tab stops are not text
                "del" | "moveFrom" | "pPr" | "rPr" => return false,
                "tab" | "ptab" => add("\t"),
                "br" | "cr" | "sym" | "symEx" => add(" "),
                "noBreakHyphen" => add("-"),
                // the reading of a word stands apart from the word
                "rt" => add(" "),
                // one of several forms of the same content
                "Choice" | "Fallback" => {
                    let other = n
                        .parent()
                        .is_some_and(|p| p.tag_name().name() == "AlternateContent")
                        && n.prev_sibling_element().is_some();
                    return !other;
                }
                _ => {}
            }
            true
        },
        |n| match n.tag_name().name() {
            "p" => {
                open.borrow_mut().pop();
            }
            "rt" => add(" "),
            _ => {}
        },
    );
    lines.into_inner()
}

/// The text of a shared or inline string: its runs joined, phonetic readings left out.
fn rich_text(n: Node) -> String {
    let mut out = String::new();
    walk(
        n,
        |c| match c.tag_name().name() {
            "t" => {
                out.push_str(&own_text(c));
                false
            }
            "rPh" => false,
            _ => true,
        },
        |_| {},
    );
    unescape(&out).into_owned()
}

/// Decode `_xHHHH_`, the way a spreadsheet writes a character XML cannot hold, so a
/// value written with one is seen whole. One that stands for no character that text
/// may hold stays as it is.
fn unescape(s: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut rest = s;
    let mut from = 0;
    while let Some(at) = rest[from..].find("_x").map(|k| k + from) {
        let code = rest
            .get(at + 2..at + 7)
            .and_then(|h| h.strip_suffix('_'))
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .filter(|&c| c != 0)
            .and_then(char::from_u32);
        match code {
            Some(c) => {
                out.push_str(&rest[..at]);
                out.push(c);
                rest = &rest[at + 7..];
                from = 0;
            }
            None => from = at + 2,
        }
    }
    if rest.len() == s.len() {
        return s.into();
    }
    out.push_str(rest);
    out.into()
}

// ----------------------------------------------------------------------- the documents

/// `# author:` lines for the author and last-modified-by properties.
fn authors(p: &Package, root: &[Relationship]) -> Res<Vec<String>> {
    let mut lines = Vec::new();
    let Some(core) = only(root, "/core-properties")? else {
        return Ok(lines);
    };
    p.with_xml(&core, |x| {
        for n in x.children().filter(Node::is_element) {
            if matches!(n.tag_name().name(), "creator" | "lastModifiedBy") {
                let who = own_text(n);
                let who = who.trim();
                if !who.is_empty() {
                    lines.push(format!("# author: {}", who.replace(['\r', '\n'], " ")));
                }
            }
        }
        Ok(())
    })?;
    Ok(lines)
}

/// Refuse a main part of another kind of document than the file's name says.
fn expect_root(x: Node, name: &str) -> Res<()> {
    if x.tag_name().name() == name {
        Ok(())
    } else {
        Err(corrupt("the main part is not of the file's type"))
    }
}

fn document(p: &Package, main: &str, out: &mut Text) -> Res<()> {
    p.with_xml(main, |x| {
        expect_root(x, "document")?;
        paragraphs(x).iter().try_for_each(|l| out.line(l))
    })?;
    let mut others = Vec::new();
    for r in p.relationships(main)? {
        if matches!(
            r.kind.as_str(),
            "/header" | "/footer" | "/footnotes" | "/endnotes" | "/comments"
        ) {
            others.push(p.part(r.part()?)?.name.clone());
        }
    }
    // sections may share a part, which is then read and written once
    others.sort_unstable();
    others.dedup();
    for name in others {
        let lines = p.with_xml(&name, |x| Ok(paragraphs(x)))?;
        if lines.iter().any(|l| !l.trim().is_empty()) {
            out.line(&format!("# {name}"))?;
            lines.iter().try_for_each(|l| out.line(l))?;
        }
    }
    Ok(())
}

fn presentation(p: &Package, main: &str, out: &mut Text) -> Res<()> {
    p.with_xml(main, |x| expect_root(x, "presentation"))?;
    let mut slides = Vec::new();
    for (k, r) in p
        .relationships(main)?
        .iter()
        .filter(|r| r.kind == "/slide")
        .enumerate()
    {
        let name = p.part(r.part()?)?.name.clone();
        slides.push((slide_number(&name).unwrap_or(k as u64 + 1), name));
    }
    // a slide given twice is refused when it is read again
    slides.sort_unstable();
    if slides.is_empty() {
        return Err(corrupt("no slides"));
    }
    for (number, name) in slides {
        out.line(&format!("# slide {number}"))?;
        p.with_xml(&name, |x| {
            paragraphs(x).iter().try_for_each(|l| out.line(l))
        })?;
        let Some(notes) = only(&p.relationships(&name)?, "/notesSlide")? else {
            continue;
        };
        let mut lines = p.with_xml(&notes, |x| Ok(paragraphs(x)))?;
        lines.retain(|l| !l.is_empty());
        if !lines.is_empty() {
            out.line(&format!("# slide {number} notes"))?;
            lines.iter().try_for_each(|l| out.line(l))?;
        }
    }
    Ok(())
}

/// The number at the end of a slide's part name (`ppt/slides/slide12.xml`).
fn slide_number(name: &str) -> Option<u64> {
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    let digits = stem.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    stem[digits..].parse().ok()
}

fn workbook(p: &Package, main: &str, out: &mut Text) -> Res<()> {
    let rels = p.relationships(main)?;
    let sheets = p.with_xml(main, |x| {
        expect_root(x, "workbook")?;
        let mut sheets = Vec::new();
        for s in elements(x, "sheets").flat_map(|l| elements(l, "sheet")) {
            let id = s
                .attributes()
                .find(|a| a.name() == "id" && a.namespace().is_some())
                .ok_or_else(|| corrupt("a sheet names no part"))?;
            let name = s.attribute("name").unwrap_or_default();
            sheets.push((unescape(name).into_owned(), id.value().to_owned()));
        }
        Ok(sheets)
    })?;
    if sheets.is_empty() {
        return Err(corrupt("no sheets"));
    }
    let shared = match only(&rels, "/sharedStrings")? {
        Some(part) => p.with_xml(&part, |x| Ok(elements(x, "si").map(rich_text).collect()))?,
        None => Vec::new(),
    };
    let mut read = HashSet::new();
    let mut parts = HashMap::new();
    for r in &rels {
        if parts.insert(r.id.as_str(), r).is_some() {
            return Err(corrupt("two relationships of the same id"));
        }
    }
    for (name, id) in sheets {
        // each part is read once, however many sheets name it
        let rel = parts
            .remove(id.as_str())
            .ok_or_else(|| corrupt("a sheet's part cannot be told"))?;
        if rel.target.is_some() && !read.insert(&rel.target) {
            return Err(corrupt("two sheets of the same part"));
        }
        out.heading(&format!("# sheet: {name}"))?;
        // a chart or macro sheet has no cells to write
        if rel.kind == "/worksheet" {
            p.with_xml(rel.part()?, |x| {
                expect_root(x, "worksheet")?;
                elements(x, "sheetData")
                    .flat_map(|d| elements(d, "row"))
                    .try_for_each(|r| row(r, &shared, out))
            })?;
        }
    }
    Ok(())
}

/// Write one row: its cells at their columns, the gaps between them empty.
fn row(r: Node, shared: &[String], out: &mut Text) -> Res<()> {
    let mut cells = Vec::new();
    let mut next = 1;
    for c in elements(r, "c") {
        let col = match c.attribute("r") {
            Some(at) => column(at)?,
            None => next,
        };
        if col > MAX_COLUMN {
            return Err(limit("a cell is past the last column"));
        }
        next = col + 1;
        cells.push((col, cell(c, shared)?));
    }
    cells.sort_by_key(|c| c.0);
    let mut next = 1;
    for (col, text) in &cells {
        if *col < next {
            return Err(corrupt("two cells at one place"));
        }
        for _ in next..*col {
            out.field("")?;
        }
        out.field(text)?;
        next = col + 1;
    }
    out.end_row()
}

/// The column of a cell reference: 28 for `AB12`.
fn column(at: &str) -> Res<u32> {
    let letters = at.bytes().take_while(u8::is_ascii_alphabetic).count();
    let (letters, digits) = at.split_at(letters);
    if letters.is_empty() || digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(corrupt("a cell reference cannot be read"));
    }
    Ok(letters.bytes().fold(0u32, |n, b| {
        n.saturating_mul(26)
            .saturating_add(u32::from(b.to_ascii_uppercase() - b'A') + 1)
    }))
}

/// The value of a cell as stored.
fn cell<'a>(c: Node<'a, '_>, shared: &'a [String]) -> Res<Cow<'a, str>> {
    let value = elements(c, "v").next().map(own_text);
    match (c.attribute("t"), value) {
        (Some("s"), Some(v)) => v
            .trim()
            .parse::<usize>()
            .ok()
            .and_then(|k| shared.get(k))
            .map(|s| s.as_str().into())
            .ok_or_else(|| corrupt("a cell names no shared string")),
        (Some("s"), None) => Ok("".into()),
        (Some("inlineStr"), _) | (_, None) => Ok(rich_text(c).into()),
        (_, Some(v)) => Ok(match unescape(&v) {
            Cow::Borrowed(_) => v,
            Cow::Owned(s) => s.into(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{LIMITS, folder, text_of};
    use super::*;
    use crate::archive::Limits;

    const OD: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const NS: &str = "xmlns:w=\"w\" xmlns:a=\"a\" xmlns:r=\"r\" xmlns:mc=\"mc\" xmlns=\"m\"";

    fn rels(of: &[(&str, &str, &str)]) -> String {
        let one = |(id, kind, target): &(&str, &str, &str)| {
            format!("<Relationship Id=\"{id}\" Type=\"{OD}/{kind}\" Target=\"{target}\"/>")
        };
        format!(
            "<Relationships>{}</Relationships>",
            of.iter().map(one).collect::<String>()
        )
    }

    fn zipped(parts: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, data) in parts {
            w.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn read(test: &str, name: &str, bytes: &[u8], limits: Limits) -> Result<String, String> {
        let p = folder(&format!("office_{test}")).join(name);
        std::fs::write(&p, bytes).unwrap();
        text_of("office", &p, limits)
    }

    fn docx_parts(body: &str) -> Vec<(&'static str, Vec<u8>)> {
        vec![
            (
                "_rels/.rels",
                rels(&[("r1", "officeDocument", "word/document.xml")]).into(),
            ),
            (
                "word/document.xml",
                format!("<w:document {NS}><w:body>{body}</w:body></w:document>").into(),
            ),
        ]
    }

    fn docx(test: &str, body: &str) -> Result<String, String> {
        read(test, "t.docx", &zipped(&docx_parts(body)), LIMITS)
    }

    fn xlsx_parts(sheet: &str, shared: &str) -> Vec<(&'static str, Vec<u8>)> {
        vec![
            (
                "_rels/.rels",
                rels(&[("r1", "officeDocument", "/xl/workbook.xml")]).into(),
            ),
            (
                "xl/workbook.xml",
                format!(
                    "<workbook {NS}><sheets><sheet name=\"S\" r:id=\"s1\"/></sheets></workbook>"
                )
                .into(),
            ),
            (
                "xl/_rels/workbook.xml.rels",
                rels(&[
                    ("s1", "worksheet", "worksheets/sheet1.xml"),
                    ("s2", "sharedStrings", "sharedStrings.xml"),
                ])
                .into(),
            ),
            (
                "xl/worksheets/sheet1.xml",
                format!("<worksheet {NS}><sheetData>{sheet}</sheetData></worksheet>").into(),
            ),
            (
                "xl/sharedStrings.xml",
                format!("<sst {NS}>{shared}</sst>").into(),
            ),
        ]
    }

    fn xlsx(test: &str, sheet: &str, shared: &str) -> Result<String, String> {
        read(test, "t.xlsx", &zipped(&xlsx_parts(sheet, shared)), LIMITS)
    }

    #[test]
    fn runs_are_joined_and_marks_become_what_they_show() {
        let body = "<w:p><w:pPr><w:tabs><w:tab/></w:tabs><w:rPr><w:del/></w:rPr></w:pPr>\
             <w:r><w:t>10.0</w:t></w:r><w:r><w:t>.0.<!-- c -->1</w:t></w:r><w:r><w:tab/><w:t>b</w:t><w:br/><w:t>c</w:t></w:r></w:p>\
             <w:p><w:del><w:r><w:delText>gone</w:delText><w:t>gone</w:t></w:r></w:del><w:ins><w:r><w:t>kept</w:t></w:r></w:ins>\
             <w:moveFrom><w:r><w:t>gone</w:t></w:r></w:moveFrom></w:p>\
             <w:p/><w:p><w:r><w:t>one\ntwo</w:t></w:r></w:p>";
        assert_eq!(
            docx("marks", body).unwrap(),
            "10.0.0.1\tb c\nkept\n\none two\n"
        );
    }

    #[test]
    fn a_text_box_is_lines_of_its_own_and_read_once() {
        let inner = "<w:txbxContent><w:p><w:r><w:t>box</w:t></w:r></w:p></w:txbxContent>";
        let body = format!(
            "<w:p><w:r><w:t>be</w:t></w:r><mc:AlternateContent><mc:Choice>{inner}</mc:Choice>\
             <mc:Fallback>{inner}</mc:Fallback></mc:AlternateContent><w:r><w:t>fore</w:t></w:r></w:p>"
        );
        assert_eq!(docx("box", &body).unwrap(), "before\nbox\n");
    }

    #[test]
    fn a_deep_document_is_walked_without_recursion() {
        let n = 200_000;
        let body = format!(
            "{}<w:p><w:t>x</w:t></w:p>{}",
            "<w:g>".repeat(n),
            "</w:g>".repeat(n)
        );
        assert_eq!(docx("deep", &body).unwrap(), "x\n");
    }

    #[test]
    fn cells_are_read_as_stored() {
        let sheet = "<row><c r=\"C1\" t=\"s\"><v>1</v></c><c><v>2.50</v><f>A1</f></c></row><row/>\
             <row><c r=\"B3\" t=\"inlineStr\"><is><r><t>a,</t></r><rPh><t>no</t></rPh><r><t>\"b</t></r></is></c>\
             <c r=\"A3\" t=\"str\"><v>1_x0030_.0_x0000__x</v></c></row><row><c r=\"A4\" t=\"s\"/></row>";
        let shared = "<si><t>zero</t></si><si><r><t>o</t></r><r><t>ne</t></r></si>";
        assert_eq!(
            xlsx("cells", sheet, shared).unwrap(),
            "# sheet: S\n,,one,2.50\n\n10.0_x0000__x,\"a,\"\"b\"\n\"\"\n"
        );
    }

    #[test]
    fn a_sheet_that_does_not_add_up_is_refused() {
        for (sheet, why) in [
            ("<row><c r=\"XFE1\"><v>1</v></c></row>", "limit"),
            ("<row><c r=\"ZZZZZZZZZZZZ1\"><v>1</v></c></row>", "limit"),
            ("<row><c r=\"XFD1\"/><c><v>1</v></c></row>", "limit"),
            ("<row><c r=\"1\"><v>1</v></c></row>", "corrupt"),
            ("<row><c r=\"A1\"/><c r=\"a1\"/></row>", "corrupt"),
            ("<row><c r=\"A1\" t=\"s\"><v>9</v></c></row>", "corrupt"),
            ("<row><c r=\"A1\" t=\"s\"><v>-1</v></c></row>", "corrupt"),
        ] {
            assert_eq!(xlsx("bad_sheet", sheet, "").unwrap_err(), why, "{sheet}");
        }
        assert!(xlsx("last_column", "<row><c r=\"XFD1\"><v>1</v></c></row>", "").is_ok());
    }

    #[test]
    fn a_small_sheet_cannot_write_without_end() {
        // one long shared string, used again and again
        let sheet = "<row><c t=\"s\"><v>0</v></c></row>".repeat(2000);
        let shared = format!("<si><t>{}</t></si>", "x".repeat(100_000));
        let limits = Limits {
            max_out_bytes: 1 << 20,
            ..LIMITS
        };
        let b = zipped(&xlsx_parts(&sheet, &shared));
        assert_eq!(read("amplify", "t.xlsx", &b, limits).unwrap_err(), "limit");
    }

    #[test]
    fn slides_come_in_number_order_with_their_notes() {
        let slide = |t: &str| {
            format!("<p:sld xmlns:p=\"p\" {NS}><a:p><a:r><a:t>{t}</a:t></a:r></a:p></p:sld>")
        };
        let mut parts = vec![
            (
                "_rels/.rels",
                rels(&[("r1", "officeDocument", "ppt/presentation.xml")]).into_bytes(),
            ),
            ("ppt/presentation.xml", b"<presentation/>".to_vec()),
            (
                "ppt/_rels/presentation.xml.rels",
                rels(&[
                    ("a", "slide", "slides/slide10.xml"),
                    ("b", "slide", "slides/slide2.xml"),
                ])
                .into(),
            ),
            ("ppt/slides/slide10.xml", slide("ten").into()),
            ("ppt/slides/slide2.xml", slide("two").into()),
            // PowerPoint numbers notes by themselves, not by slide
            (
                "ppt/slides/_rels/slide10.xml.rels",
                rels(&[("n", "notesSlide", "../notesSlides/notesSlide1.xml")]).into(),
            ),
            ("ppt/notesSlides/notesSlide1.xml", slide("said").into()),
        ];
        assert_eq!(
            read("slides", "t.pptx", &zipped(&parts), LIMITS).unwrap(),
            "# slide 2\ntwo\n# slide 10\nten\n# slide 10 notes\nsaid\n"
        );
        // the same notes for every slide would be read over and over
        parts.push((
            "ppt/slides/_rels/slide2.xml.rels",
            rels(&[("n", "notesSlide", "../notesSlides/notesSlide1.xml")]).into(),
        ));
        assert_eq!(
            read("slides2", "t.pptx", &zipped(&parts), LIMITS).unwrap_err(),
            "corrupt"
        );
    }

    /// Slides, `n` of whose relationships name the one slide part `slide`.
    fn slides_of_one_part(n: usize, slide: &str, body: &str) -> Vec<u8> {
        let ids: Vec<String> = (0..n).map(|k| format!("r{k}")).collect();
        let of: Vec<_> = ids.iter().map(|i| (i.as_str(), "slide", slide)).collect();
        zipped(&[
            (
                "_rels/.rels",
                rels(&[("r1", "officeDocument", "ppt/presentation.xml")]).into(),
            ),
            ("ppt/presentation.xml", b"<presentation/>".to_vec()),
            ("ppt/_rels/presentation.xml.rels", rels(&of).into()),
            (
                format!("ppt/{slide}").as_str(),
                format!("<sld>{body}</sld>").into(),
            ),
        ])
    }

    #[test]
    fn a_slide_that_is_given_again_and_again_is_refused_after_one_reading() {
        for slide in ["slides/s.xml", "slides/slide1.xml"] {
            let of = |test, n, body: &str| {
                read(test, "t.pptx", &slides_of_one_part(n, slide, body), LIMITS)
            };
            assert_eq!(
                of("slide_once", 1, "<p><t>x</t></p>").unwrap(),
                "# slide 1\nx\n"
            );
            assert_eq!(
                of("slide_twice", 2, "<p><t>x</t></p>").unwrap_err(),
                "corrupt"
            );
            // 100,000 times the time of one reading would take hours
            let started = std::time::Instant::now();
            let body = "<p><r><t></t></r></p>".repeat(60_000);
            assert_eq!(of("slide_often", 100_000, &body).unwrap_err(), "corrupt");
            assert!(started.elapsed() < std::time::Duration::from_secs(30));
        }
    }

    #[test]
    fn a_part_the_document_uses_many_times_is_read_once() {
        let many = |kind: &str, target: &str| {
            let ids: Vec<String> = (0..50_000).map(|k| format!("r{k}")).collect();
            let of: Vec<_> = ids.iter().map(|i| (i.as_str(), kind, target)).collect();
            let mut p = docx_parts("<w:p><w:t>body</w:t></w:p>");
            p.push(("word/_rels/document.xml.rels", rels(&of).into()));
            let filler = "<p><t></t></p>".repeat(60_000);
            p.push((
                "word/other.xml",
                format!("<h><p><t>other</t></p>{filler}</h>").into(),
            ));
            read("often", "t.docx", &zipped(&p), LIMITS)
        };
        let started = std::time::Instant::now();
        for kind in ["header", "footer", "footnotes", "endnotes", "comments"] {
            let text = many(kind, "other.xml").unwrap();
            assert_eq!(text.matches("other\n").count(), 1, "{kind}");
        }
        // the document itself, and its own relationships, as a header
        for target in ["document.xml", "_rels/document.xml.rels", "/_rels/.rels"] {
            assert_eq!(many("header", target).unwrap_err(), "corrupt", "{target}");
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }

    #[test]
    fn a_part_read_for_one_purpose_is_not_read_for_another() {
        // the author's part that is the document, the notes that are their own slide or
        // another one, the shared strings that are the sheet
        let mut p = docx_parts("<w:p><w:t>x</w:t></w:p>");
        p[0].1 = rels(&[
            ("a", "officeDocument", "word/document.xml"),
            ("b", "core-properties", "word/document.xml"),
        ])
        .into();
        assert_eq!(
            read("author", "t.docx", &zipped(&p), LIMITS).unwrap_err(),
            "corrupt"
        );
        for notes in ["slide1.xml", "slide2.xml", "_rels/slide1.xml.rels"] {
            let p = [
                (
                    "_rels/.rels",
                    rels(&[("r1", "officeDocument", "ppt/presentation.xml")]).into(),
                ),
                ("ppt/presentation.xml", b"<presentation/>".to_vec()),
                (
                    "ppt/_rels/presentation.xml.rels",
                    rels(&[
                        ("a", "slide", "slides/slide1.xml"),
                        ("b", "slide", "slides/slide2.xml"),
                    ])
                    .into(),
                ),
                ("ppt/slides/slide1.xml", b"<sld/>".to_vec()),
                ("ppt/slides/slide2.xml", b"<sld/>".to_vec()),
                (
                    "ppt/slides/_rels/slide1.xml.rels",
                    rels(&[("n", "notesSlide", notes)]).into(),
                ),
            ];
            assert_eq!(
                read("own_notes", "t.pptx", &zipped(&p), LIMITS).unwrap_err(),
                "corrupt",
                "{notes}"
            );
        }
        let sheets = |sheets: &str, of: &[(&str, &str, &str)]| {
            let mut p = xlsx_parts("<row><c><v>1</v></c></row>", "<si><t>s</t></si>");
            p[1].1 = format!("<workbook {NS}><sheets>{sheets}</sheets></workbook>").into();
            p[2].1 = rels(of).into();
            read("sheets", "t.xlsx", &zipped(&p), LIMITS)
        };
        let one = "<sheet name=\"S\" r:id=\"a\"/>";
        let two = "<sheet name=\"S\" r:id=\"a\"/><sheet name=\"T\" r:id=\"b\"/>";
        let sheet = "worksheets/sheet1.xml";
        for (what, of) in [
            (two, [("a", "worksheet", sheet), ("b", "worksheet", sheet)]),
            (
                one,
                [
                    ("a", "worksheet", "sharedStrings.xml"),
                    ("b", "sharedStrings", "sharedStrings.xml"),
                ],
            ),
            (
                one,
                [
                    ("b", "sharedStrings", "sharedStrings.xml"),
                    ("c", "sharedStrings", "sharedStrings.xml"),
                ],
            ),
            (
                one,
                [
                    ("a", "worksheet", "workbook.xml"),
                    ("c", "table", "absent.xml"),
                ],
            ),
        ] {
            assert_eq!(sheets(what, &of).unwrap_err(), "corrupt", "{of:?}");
        }
        // styles, tables and the rest are never read, so not refused either
        let of = [
            ("a", "worksheet", sheet),
            ("b", "styles", "absent.xml"),
            ("c", "table", sheet),
            ("d", "theme", sheet),
        ];
        assert_eq!(sheets(one, &of).unwrap(), "# sheet: S\n1\n");
    }

    #[test]
    fn what_relationships_spell_out_is_bounded() {
        // each short target takes the long folder of its part in front of it
        let folder = "f".repeat(60_000);
        let main = format!("{folder}/document.xml");
        let header = "<Relationship Id=\"r\" Type=\"/header\" Target=\"h.xml\"/>";
        let started = std::time::Instant::now();
        for (n, want) in [(100, Ok("x\n")), (1_000_000, Err("limit"))] {
            let p = [
                (
                    "_rels/.rels".to_string(),
                    rels(&[("r1", "officeDocument", &main)]).into_bytes(),
                ),
                (
                    main.clone(),
                    b"<document><p><t>x</t></p></document>".to_vec(),
                ),
                (
                    format!("{folder}/_rels/document.xml.rels"),
                    format!("<Relationships>{}</Relationships>", header.repeat(n)).into(),
                ),
                (format!("{folder}/h.xml"), b"<h/>".to_vec()),
            ];
            let p: Vec<_> = p.iter().map(|(n, d)| (n.as_str(), d.clone())).collect();
            let got = read("long_folder", "t.docx", &zipped(&p), LIMITS);
            assert_eq!(
                got.as_deref().map_err(String::as_str),
                want.map_err(|e: &str| e)
            );
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
    }

    #[test]
    fn a_package_that_is_not_plain_is_refused() {
        let good = docx_parts("<w:p><w:t>x</w:t></w:p>");
        let ok = |test: &str, parts: &[(&str, Vec<u8>)], name: &str| {
            read(test, name, &zipped(parts), LIMITS)
        };
        assert_eq!(ok("plain", &good, "t.docx").unwrap(), "x\n");
        assert_eq!(ok("other_kind", &good, "t.xlsx").unwrap_err(), "corrupt");
        // two parts whose names differ only in case
        let mut twice = good.clone();
        twice.push(("WORD/document.xml", b"<a/>".to_vec()));
        assert_eq!(ok("twice", &twice, "t.docx").unwrap_err(), "corrupt");
        // no relationships, a main part outside, two main parts
        assert_eq!(ok("no_rels", &good[1..], "t.docx").unwrap_err(), "corrupt");
        for r in [
            rels(&[("r", "officeDocument", "../word/document.xml")]),
            rels(&[("r", "officeDocument", "word/absent.xml")]),
            rels(&[
                ("r", "officeDocument", "word/document.xml"),
                ("q", "officeDocument", "word/document.xml"),
            ]),
            rels(&[(
                "r",
                "officeDocument",
                "word/document.xml\" TargetMode=\"External",
            )]),
        ] {
            let mut p = good.clone();
            p[0].1 = r.into();
            assert_eq!(ok("bad_rels", &p, "t.docx").unwrap_err(), "corrupt");
        }
        // a part a relationship names is missing
        let mut gone = good.clone();
        gone.push((
            "word/_rels/document.xml.rels",
            rels(&[("h", "header", "header1.xml")]).into(),
        ));
        assert_eq!(ok("gone", &gone, "t.docx").unwrap_err(), "corrupt");
        // bytes around the package
        let b = zipped(&good);
        for around in [
            [b"junk".as_slice(), &b].concat(),
            [&b, b"junk".as_slice()].concat(),
        ] {
            assert_eq!(
                read("around", "t.docx", &around, LIMITS).unwrap_err(),
                "corrupt"
            );
        }
        assert_eq!(
            read("cut", "t.docx", &b[..b.len() / 2], LIMITS).unwrap_err(),
            "corrupt"
        );
    }

    #[test]
    fn hostile_xml_is_refused_quickly() {
        let started = std::time::Instant::now();
        let main = |x: String| {
            let mut p = docx_parts("");
            p[1].1 = x.into();
            read("hostile", "t.docx", &zipped(&p), LIMITS)
        };
        assert_eq!(
            main("<!DOCTYPE d [<!ENTITY e \"v\">]><document>&e;</document>".into()).unwrap_err(),
            "corrupt"
        );
        let many = |n: usize, f: &dyn Fn(usize) -> String| (0..n).map(f).collect::<String>();
        // attributes compared with each other
        let attributes = many(60_000, &|k| format!(" a{k}=\"\""));
        assert_eq!(
            main(format!("<document{attributes}/>")).unwrap_err(),
            "limit"
        );
        // namespaces copied into each child
        let bindings = many(200, &|k| format!(" xmlns:n{k}=\"u\""));
        let children = "<c xmlns:z=\"u\"/>".repeat(400_000);
        assert_eq!(
            main(format!("<document{bindings}>{children}</document>")).unwrap_err(),
            "limit"
        );
        let nested = many(60, &|k| {
            format!("<c{}>", many(100, &|j| format!(" xmlns:n{k}x{j} = 'u'")))
        });
        assert_eq!(main(format!("<document>{nested}")).unwrap_err(), "limit");
        // more nodes than are held
        assert_eq!(
            main(format!(
                "<document>{}</document>",
                "<c/>".repeat(MAX_NODES as usize)
            ))
            .unwrap_err(),
            "limit"
        );
        // more attributes than are held
        let eight = format!("<c{}/>", many(8, &|k| format!(" a{k}=''")));
        assert_eq!(
            main(format!("<document>{}</document>", eight.repeat(1_000_001))).unwrap_err(),
            "limit"
        );
        // white space, quotes and comments the scan before the parser passes over
        let spaces = " ".repeat(1 << 20);
        assert_eq!(
            main(format!(
                "<!-- ' --><document a = 'x>=\"'{spaces}b='='><![CDATA[<x ' ]]></document>"
            ))
            .unwrap(),
            ""
        );
        // text in many pieces is joined in one pass
        let pieces = "a<!---->".repeat(2_000_000);
        let joined = main(format!("<document><p><t>{pieces}</t></p></document>")).unwrap();
        assert_eq!(joined.len(), 2_000_001);
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }

    #[test]
    fn parts_are_decoded_as_they_declare() {
        let x = "<document><p><t>é</t></p></document>";
        let main = |b: Vec<u8>| {
            let mut p = docx_parts("");
            p[1].1 = b;
            read("decode", "t.docx", &zipped(&p), LIMITS)
        };
        let wide = |x: &str, of: fn(u16) -> [u8; 2]| -> Vec<u8> {
            format!("\u{feff}{x}").encode_utf16().flat_map(of).collect()
        };
        for b in [
            x.into(),
            format!("\u{feff}{x}").into_bytes(),
            format!("<?xml version='1.0' encoding='UTF-8'?>{x}").into(),
            wide(x, u16::to_le_bytes),
            wide(
                &format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?>{x}"),
                u16::to_be_bytes,
            ),
        ] {
            assert_eq!(main(b).unwrap(), "é\n");
        }
        assert_eq!(
            main(format!("<?xml version='1.0' encoding='utf-7'?>{x}").into()).unwrap_err(),
            "corrupt"
        );
        assert_eq!(
            main(b"<document>\xff</document>".to_vec()).unwrap_err(),
            "corrupt"
        );
    }

    #[test]
    fn an_ole_file_is_encrypted_or_unreadable() {
        let name: Vec<u8> = "EncryptedPackage"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        // the name lies across two reads
        let locked = [OLE, &vec![0; (1 << 20) - 10], &name, &[0; 50]].concat();
        assert_eq!(
            read("locked", "t.docx", &locked, LIMITS).unwrap_err(),
            "encrypted"
        );
        let old = [OLE, &[0; 600]].concat();
        assert_eq!(read("old", "t.docx", &old, LIMITS).unwrap_err(), "corrupt");
        assert_eq!(read("none", "t.docx", b"", LIMITS).unwrap_err(), "corrupt");
    }

    #[test]
    fn authors_come_first_and_other_parts_by_name() {
        let mut p = docx_parts("<w:p><w:t>body</w:t></w:p>");
        p[0].1 = rels(&[
            ("r1", "officeDocument", "word/document.xml"),
            ("r2", "core-properties", "docProps/core.xml"),
        ])
        .into();
        p.push((
            "docProps/core.xml",
            b"<c><creator> Ann\nLee </creator><lastModifiedBy></lastModifiedBy></c>".to_vec(),
        ));
        p.push((
            "word/_rels/document.xml.rels",
            rels(&[
                ("a", "header", "header2.xml"),
                ("b", "comments", "comments.xml"),
                ("c", "footer", "blank.xml"),
            ])
            .into(),
        ));
        p.push(("word/header2.xml", b"<h><p><t>top</t></p></h>".to_vec()));
        p.push(("word/comments.xml", b"<h><p><t>said</t></p></h>".to_vec()));
        p.push(("word/blank.xml", b"<h><p><t> </t></p></h>".to_vec()));
        assert_eq!(
            read("parts", "t.docx", &zipped(&p), LIMITS).unwrap(),
            "# author: Ann Lee\nbody\n# word/comments.xml\nsaid\n# word/header2.xml\ntop\n"
        );
    }

    #[test]
    fn text_that_is_not_rows_is_written_as_it_stands() {
        // every place of a document and of slides that is read, holding what CSV would
        // quote; a workbook's author line is CSV
        let odd = "\"x\", y \"\"z\"\"";
        let line = |tag: &str| format!("<{tag}><p><t>{odd}</t></p></{tag}>").into_bytes();
        let core = format!("<c><creator>{odd}</creator><lastModifiedBy>{odd}</lastModifiedBy></c>")
            .into_bytes();
        let core_rel = ("r2", "core-properties", "docProps/core.xml");

        let mut p = docx_parts(&format!("<w:p><w:t>{odd}</w:t></w:p>"));
        p[0].1 = rels(&[("r1", "officeDocument", "word/document.xml"), core_rel]).into();
        p.push(("docProps/core.xml", core.clone()));
        let others = ["header", "footer", "footnotes", "endnotes", "comments"];
        let names: Vec<String> = others.iter().map(|k| format!("{k}.xml")).collect();
        let of: Vec<_> = others
            .iter()
            .zip(&names)
            .map(|(k, n)| (*k, *k, n.as_str()))
            .collect();
        p.push(("word/_rels/document.xml.rels", rels(&of).into()));
        let paths: Vec<String> = names.iter().map(|n| format!("word/{n}")).collect();
        p.extend(paths.iter().map(|n| (n.as_str(), line("x"))));
        let text = read("plain_docx", "t.docx", &zipped(&p), LIMITS).unwrap();
        let own: Vec<&str> = text.lines().filter(|l| !l.starts_with("# word/")).collect();
        let author = format!("# author: {odd}");
        assert_eq!(own[..2], [author.as_str(); 2]);
        assert_eq!(own[2..], [odd; 6]);

        let p = [
            (
                "_rels/.rels",
                rels(&[("r1", "officeDocument", "ppt/presentation.xml"), core_rel]).into(),
            ),
            ("docProps/core.xml", core.clone()),
            ("ppt/presentation.xml", b"<presentation/>".to_vec()),
            (
                "ppt/_rels/presentation.xml.rels",
                rels(&[("a", "slide", "slides/slide1.xml")]).into(),
            ),
            ("ppt/slides/slide1.xml", line("sld")),
            (
                "ppt/slides/_rels/slide1.xml.rels",
                rels(&[("n", "notesSlide", "../notesSlides/notesSlide1.xml")]).into(),
            ),
            ("ppt/notesSlides/notesSlide1.xml", line("notes")),
        ];
        assert_eq!(
            read("plain_pptx", "t.pptx", &zipped(&p), LIMITS).unwrap(),
            format!("{author}\n{author}\n# slide 1\n{odd}\n# slide 1 notes\n{odd}\n")
        );

        let mut p = xlsx_parts("", "");
        p[0].1 = rels(&[("r1", "officeDocument", "/xl/workbook.xml"), core_rel]).into();
        p.push(("docProps/core.xml", core));
        let quoted = "\"# author: \"\"x\"\", y \"\"\"\"z\"\"\"\"\"\n";
        assert_eq!(
            read("plain_xlsx", "t.xlsx", &zipped(&p), LIMITS).unwrap(),
            format!("{quoted}{quoted}# sheet: S\n")
        );
    }

    #[test]
    fn damaged_packages_never_panic() {
        let sheet = "<row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c><c r=\"B1\" t=\"inlineStr\"><is><t>_x0041_é</t></is></c></row>";
        let parts = xlsx_parts(sheet, "<si><t>one</t></si>");
        let whole = zipped(&parts);
        let p = folder("office_damaged").join("t.xlsx");
        // a small generator with a fixed seed
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as usize
        };
        const MARKS: &[u8] = b"<>/\"'=&;:!?-[]x \0\xff_";
        for k in 0..2000 {
            let bytes = if k % 4 == 0 {
                // the zip itself
                let mut b = whole.clone();
                for _ in 0..1 + next() % 4 {
                    let at = next() % b.len();
                    b[at] = next() as u8;
                }
                b
            } else {
                // one part's XML, in a zip that is sound
                let mut parts = parts.clone();
                let n = next() % parts.len();
                let x = &mut parts[n].1;
                for _ in 0..1 + next() % 3 {
                    let at = next() % x.len();
                    x[at] = MARKS[next() % MARKS.len()];
                }
                zipped(&parts)
            };
            std::fs::write(&p, &bytes).unwrap();
            if let Err(e) = text_of("office", &p, LIMITS) {
                assert!(
                    matches!(e.as_str(), "corrupt" | "limit" | "encrypted"),
                    "{e}"
                );
            }
        }
    }
}
