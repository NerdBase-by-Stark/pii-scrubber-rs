//! Record output (spec 8.6, chunk C2): `--out-format csv` and `jsonl` turn a scrubbed
//! text file into one record per line, `{src, n, ts, text}`, at write time.
//!
//! The record file is UTF-8. A trailing newline makes no empty record and one carriage
//! return is dropped from the end of each line. `ts` is copied from the line, never
//! invented: a leading ISO-8601 or syslog stamp, else the first `ts=` field.

use std::io::Write;

use crate::encoding::{Decoder, Enc};
use crate::json;
use crate::pystr::PyStr;
use crate::text::{is_digit, is_space};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Csv,
    Jsonl,
}

impl Format {
    pub fn parse(s: &str) -> Option<Format> {
        match s {
            "csv" => Some(Format::Csv),
            "jsonl" => Some(Format::Jsonl),
            _ => None,
        }
    }

    /// What the output name adds.
    pub fn suffix(self) -> &'static str {
        match self {
            Format::Csv => ".csv",
            Format::Jsonl => ".jsonl",
        }
    }
}

/// A line longer than this is not turned into a record: the file is withheld as
/// `limit` (the same bound as a stream window, spec 8.4).
pub const MAX_LINE: usize = crate::scrub::MAX_WINDOW;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Characters consumed while `pred` holds, between `min` and `max` of them.
fn run(s: &str, pred: impl Fn(char) -> bool, min: usize, max: usize) -> Option<usize> {
    let mut n = 0;
    let mut len = 0;
    for c in s.chars() {
        if n == max || !pred(c) {
            break;
        }
        n += 1;
        len += c.len_utf8();
    }
    (n >= min).then_some(len)
}

/// A sequence of steps over `s`; each step returns the bytes it consumed.
struct Cursor<'a> {
    s: &'a str,
    at: usize,
}

impl Cursor<'_> {
    fn digits(&mut self, n: usize) -> Option<()> {
        self.at += run(&self.s[self.at..], is_digit, n, n)?;
        Some(())
    }
    fn lit(&mut self, l: &str) -> Option<()> {
        self.s[self.at..].starts_with(l).then(|| self.at += l.len())
    }
    fn one_of(&mut self, set: &[char]) -> Option<char> {
        let c = self.s[self.at..]
            .chars()
            .next()
            .filter(|c| set.contains(c))?;
        self.at += c.len_utf8();
        Some(c)
    }
    /// Try `f`; on failure the cursor stays where it was.
    fn opt(&mut self, f: impl FnOnce(&mut Self) -> Option<()>) {
        let save = self.at;
        if f(self).is_none() {
            self.at = save;
        }
    }
}

/// `\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?` at the start.
fn iso(s: &str) -> Option<usize> {
    let mut c = Cursor { s, at: 0 };
    c.digits(4)?;
    c.lit("-")?;
    c.digits(2)?;
    c.lit("-")?;
    c.digits(2)?;
    c.one_of(&['T', ' '])?;
    c.digits(2)?;
    c.lit(":")?;
    c.digits(2)?;
    c.lit(":")?;
    c.digits(2)?;
    c.opt(|c| {
        c.lit(".")?;
        c.at += run(&c.s[c.at..], is_digit, 1, usize::MAX)?;
        Some(())
    });
    c.opt(|c| {
        if c.lit("Z").is_some() {
            return Some(());
        }
        c.one_of(&['+', '-'])?;
        c.digits(2)?;
        c.opt(|c| c.lit(":"));
        c.digits(2)
    });
    Some(c.at)
}

/// `(Jan|...|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}` at the start.
fn syslog(s: &str) -> Option<usize> {
    let m = MONTHS.iter().find(|m| s.starts_with(*m))?;
    let mut c = Cursor { s, at: m.len() };
    c.at += run(&s[c.at..], is_space, 1, usize::MAX)?;
    c.at += run(&s[c.at..], is_digit, 1, 2)?;
    c.at += run(&s[c.at..], is_space, 1, usize::MAX)?;
    c.digits(2)?;
    c.lit(":")?;
    c.digits(2)?;
    c.lit(":")?;
    c.digits(2)?;
    Some(c.at)
}

/// The timestamp of one line, exactly as written, or `None` (spec 8.6).
pub fn ts_of(line: &str) -> Option<&str> {
    let lead = line.len() - line.trim_start_matches(is_space).len();
    let s = &line[lead..];
    if let Some(n) = iso(s).or_else(|| syslog(s)) {
        return Some(&s[..n]);
    }
    // the first `ts=` followed by at least one character that is not space
    let mut from = 0;
    while let Some(i) = line[from..].find("ts=") {
        let v = &line[from + i + 3..];
        let n = v.len() - v.trim_start_matches(|c| !is_space(c)).len();
        if n > 0 {
            let val = &v[..n];
            return (val != "n/a").then_some(val);
        }
        from += i + 3;
    }
    None
}

/// Writes records of one file.
pub struct Writer<W: Write> {
    out: W,
    fmt: Format,
    src: PyStr,
    n: u64,
}

impl<W: Write> Writer<W> {
    pub fn new(mut out: W, fmt: Format, src: PyStr) -> std::io::Result<Self> {
        if fmt == Format::Csv {
            out.write_all(b"src,n,ts,text\r\n")?;
        }
        Ok(Writer {
            out,
            fmt,
            src,
            n: 0,
        })
    }

    /// One line of text, without its line ending.
    fn line(&mut self, line: &str) -> std::io::Result<()> {
        let line = line.strip_suffix('\r').unwrap_or(line);
        self.n += 1;
        let n = self.n;
        self.record("n", Some(n), ts_of(line), line)
    }

    /// One record: `key` names the number (`n` for a line, `packet` for a capture's
    /// packet); a JSON record writes a missing number as `null`, a CSV one as empty.
    fn record(
        &mut self,
        key: &str,
        num: Option<u64>,
        ts: Option<&str>,
        line: &str,
    ) -> std::io::Result<()> {
        let mut rec: Vec<u8> = Vec::with_capacity(line.len() + 64);
        let num = num.map_or_else(String::new, |n| n.to_string());
        match self.fmt {
            Format::Jsonl => {
                rec.extend_from_slice(b"{\"src\": ");
                json::write_string(&mut rec, &self.src, false)?;
                let shown = if num.is_empty() { "null" } else { num.as_str() };
                rec.extend_from_slice(format!(", \"{key}\": {shown}, \"ts\": ").as_bytes());
                match ts {
                    Some(t) => json::write_string(&mut rec, &PyStr::new(t), false)?,
                    None => rec.extend_from_slice(b"null"),
                }
                rec.extend_from_slice(b", \"text\": ");
                json::write_string(&mut rec, &PyStr::new(line), false)?;
                rec.extend_from_slice(b"}\n");
            }
            Format::Csv => {
                let src = self.src.to_escaped_bytes();
                let src = String::from_utf8_lossy(&src);
                let fields = [src.as_ref(), num.as_str(), ts.unwrap_or(""), line];
                for (k, f) in fields.iter().enumerate() {
                    if k > 0 {
                        rec.push(b',');
                    }
                    if f.contains([',', '"', '\r', '\n']) {
                        rec.push(b'"');
                        rec.extend_from_slice(f.replace('"', "\"\"").as_bytes());
                        rec.push(b'"');
                    } else {
                        rec.extend_from_slice(f.as_bytes());
                    }
                }
                rec.extend_from_slice(b"\r\n");
            }
        }
        self.out.write_all(&rec)
    }

    pub fn into_inner(self) -> W {
        self.out
    }
}

/// A record line read back (spec 8.6): `src`, `ts` and `text` with their escapes
/// decoded, and `n` as written.
#[derive(Debug, PartialEq)]
pub struct Line {
    pub src: String,
    pub n: String,
    pub ts: Option<String>,
    pub text: String,
}

/// Read one line of a JSONL record file: `{"src": ..., "n": ..., "ts": ..., "text":
/// ...}` with these four keys in this order, as `Writer` writes them. Any other line
/// gives `None`.
pub fn read_line(line: &str) -> Option<Line> {
    use crate::structured::{Node, parse_doc};
    if !line.starts_with("{\"src\": \"") {
        return None;
    }
    let Ok(Node::Obj(items)) = parse_doc(line) else {
        return None;
    };
    let mut it = items.into_iter();
    let (Some((k1, src)), Some((k2, n)), Some((k3, ts)), Some((k4, text)), None) =
        (it.next(), it.next(), it.next(), it.next(), it.next())
    else {
        return None;
    };
    if (k1.as_str(), k2.as_str(), k3.as_str(), k4.as_str()) != ("src", "n", "ts", "text") {
        return None;
    }
    let ts = match ts {
        Node::Str(t) => Some(t),
        Node::Null => None,
        _ => return None,
    };
    match (src, n, text) {
        (Node::Str(src), Node::Num(n), Node::Str(text)) => Some(Line { src, n, ts, text }),
        _ => None,
    }
}

/// Why a conversion stopped.
pub enum Fail {
    Read(std::io::Error),
    Write(std::io::Error),
    /// A line over `MAX_LINE`, or text that does not decode.
    Limit,
    Stop(crate::error::Error),
}

/// Turn the scrubbed text read from `src` (in encoding `enc`) into records on `out`.
pub fn convert<W: Write>(
    src: &mut dyn std::io::Read,
    enc: Enc,
    out: &mut Writer<W>,
) -> Result<(), Fail> {
    let mut dec = Decoder::new(enc);
    let mut chunk = vec![0u8; 1 << 20];
    let mut buf = String::new();
    loop {
        crate::interrupt::check().map_err(Fail::Stop)?;
        let n = match src.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Fail::Read(e)),
        };
        if n == 0 {
            dec.finish().map_err(|_| Fail::Limit)?;
            if buf.len() > MAX_LINE {
                return Err(Fail::Limit);
            }
            if !buf.is_empty() {
                out.line(&buf).map_err(Fail::Write)?;
            }
            return Ok(());
        }
        dec.decode(&chunk[..n], &mut buf).map_err(|_| Fail::Limit)?;
        let mut start = 0;
        while let Some(i) = buf[start..].find('\n') {
            if i > MAX_LINE {
                return Err(Fail::Limit);
            }
            out.line(&buf[start..start + i]).map_err(Fail::Write)?;
            start += i + 1;
        }
        buf.drain(..start);
        if buf.len() > MAX_LINE {
            return Err(Fail::Limit);
        }
    }
}

/// Turn a capture derivative's scrubbed text (UTF-8) read from `src` into one record
/// per packet on `out` (spec 8.6): `{src, packet, ts, text}`, where `text` is the
/// packet's block from its `# packet N ts=...` header line to the line before the
/// next, and `ts` is the header's time, copied as written (`null` for `n/a`). Lines
/// before the first header (none in a derivative this build writes) form one record
/// with no packet number. A block longer than `MAX_LINE` stops it as `Limit`.
pub fn convert_packets<W: Write>(
    src: &mut dyn std::io::Read,
    out: &mut Writer<W>,
) -> Result<(), Fail> {
    let mut block = Packet::default();
    let mut dec = Decoder::new(Enc::Utf8);
    let mut chunk = vec![0u8; 1 << 20];
    let mut buf = String::new();
    loop {
        crate::interrupt::check().map_err(Fail::Stop)?;
        let n = match src.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Fail::Read(e)),
        };
        if n == 0 {
            dec.finish().map_err(|_| Fail::Limit)?;
            if !buf.is_empty() {
                block.line(&buf, out)?;
            }
            return block.flush(out);
        }
        dec.decode(&chunk[..n], &mut buf).map_err(|_| Fail::Limit)?;
        let mut start = 0;
        while let Some(i) = buf[start..].find('\n') {
            block.line(&buf[start..start + i], out)?;
            start += i + 1;
        }
        buf.drain(..start);
        if buf.len() > MAX_LINE {
            return Err(Fail::Limit);
        }
    }
}

/// The packet block `convert_packets` is gathering.
#[derive(Default)]
struct Packet {
    num: Option<u64>,
    ts: Option<String>,
    text: String,
    started: bool,
}

impl Packet {
    fn line<W: Write>(&mut self, line: &str, out: &mut Writer<W>) -> Result<(), Fail> {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some((num, ts)) = crate::pcap::packet_header(line) {
            self.flush(out)?;
            self.num = Some(num);
            self.ts = ts.map(str::to_string);
        } else if self.started {
            self.text.push('\n');
        }
        self.started = true;
        self.text.push_str(line);
        if self.text.len() > MAX_LINE {
            return Err(Fail::Limit);
        }
        Ok(())
    }

    fn flush<W: Write>(&mut self, out: &mut Writer<W>) -> Result<(), Fail> {
        if self.started {
            out.record("packet", self.num, self.ts.as_deref(), &self.text)
                .map_err(Fail::Write)?;
        }
        *self = Packet::default();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_copied_never_invented() {
        assert_eq!(
            ts_of("2026-01-02T03:04:05.123Z start"),
            Some("2026-01-02T03:04:05.123Z")
        );
        assert_eq!(
            ts_of("  2026-01-02 03:04:05+0100 x"),
            Some("2026-01-02 03:04:05+0100")
        );
        assert_eq!(
            ts_of("2026-01-02T03:04:05+01:00"),
            Some("2026-01-02T03:04:05+01:00")
        );
        assert_eq!(ts_of("Dec 20 10:15:00 host"), Some("Dec 20 10:15:00"));
        assert_eq!(ts_of("Dec  2 10:15:00 host"), Some("Dec  2 10:15:00"));
        assert_eq!(ts_of("no stamp"), None);
        assert_eq!(
            ts_of("# packet 1 ts=1700000000.5 caplen=60"),
            Some("1700000000.5")
        );
        assert_eq!(ts_of("a ts= b ts=12"), Some("12"));
        assert_eq!(ts_of("ts=n/a"), None);
        assert_eq!(ts_of("2026-01-02"), None);
    }

    fn records(fmt: Format, text: &str) -> String {
        let mut w = Writer::new(Vec::new(), fmt, PyStr::new("d.log")).unwrap();
        convert(&mut text.as_bytes(), Enc::Utf8, &mut w)
            .ok()
            .unwrap();
        String::from_utf8(w.into_inner()).unwrap()
    }

    #[test]
    fn a_capture_derivative_gives_one_record_per_packet() {
        // spec 8.6: `{src, packet, ts, text}`, the block from its header line on; `ts`
        // as written in the header, `null` for `n/a`
        let text = "# packet 1 ts=2023-11-14T22:13:20.000000+00:00 caplen=60 origlen=60\n\
                    eth a > b\nip <IP_1> > <IP_2>\n\
                    # packet 2 ts=n/a caplen=16 origlen=16\npayload \"x\"\n";
        let mut w = Writer::new(Vec::new(), Format::Jsonl, PyStr::new("r.pcap")).unwrap();
        convert_packets(&mut text.as_bytes(), &mut w).ok().unwrap();
        let out = String::from_utf8(w.into_inner()).unwrap();
        assert_eq!(
            out,
            "{\"src\": \"r.pcap\", \"packet\": 1, \"ts\": \"2023-11-14T22:13:20.000000+00:00\", \
             \"text\": \"# packet 1 ts=2023-11-14T22:13:20.000000+00:00 caplen=60 origlen=60\\neth a > b\\nip <IP_1> > <IP_2>\"}\n\
             {\"src\": \"r.pcap\", \"packet\": 2, \"ts\": null, \
             \"text\": \"# packet 2 ts=n/a caplen=16 origlen=16\\npayload \\\"x\\\"\"}\n"
        );
        let mut w = Writer::new(Vec::new(), Format::Csv, PyStr::new("r.pcap")).unwrap();
        convert_packets(
            &mut "# packet 7 ts=n/a caplen=1 origlen=1\nx\n".as_bytes(),
            &mut w,
        )
        .ok()
        .unwrap();
        let out = String::from_utf8(w.into_inner()).unwrap();
        assert_eq!(
            out,
            "src,n,ts,text\r\nr.pcap,7,,\"# packet 7 ts=n/a caplen=1 origlen=1\nx\"\r\n"
        );
    }

    #[test]
    fn a_record_line_reads_back_decoded() {
        let out = records(
            Format::Jsonl,
            "User:\t<LOGIN_1> caf\u{e9}\n2024-01-02T03:04:05Z x\n",
        );
        let mut lines = out.lines();
        assert_eq!(
            read_line(lines.next().unwrap()),
            Some(Line {
                src: "d.log".into(),
                n: "1".into(),
                ts: None,
                text: "User:\t<LOGIN_1> caf\u{e9}".into()
            })
        );
        let second = read_line(lines.next().unwrap()).unwrap();
        assert_eq!(second.ts.as_deref(), Some("2024-01-02T03:04:05Z"));
        // anything else is not a record line
        for other in [
            "plain text",
            "{\"src\": \"a\", \"n\": 1, \"ts\": null}",
            "{\"src\": \"a\", \"n\": 1, \"ts\": null, \"text\": \"x\", \"more\": 1}",
            "{\"src\": \"a\", \"n\": \"1\", \"ts\": null, \"text\": \"x\"}",
            "{\"src\": \"a\", \"text\": \"x\", \"n\": 1, \"ts\": null}",
            "{\"src\": \"a\", \"n\": 1, \"ts\": null, \"text\": \"x\"",
        ] {
            assert_eq!(read_line(other), None, "{other}");
        }
    }

    #[test]
    fn one_record_per_line() {
        let text = "2026-01-02T03:04:05Z a \"q\"\r\n\r\nlast, line";
        assert_eq!(
            records(Format::Jsonl, text),
            "{\"src\": \"d.log\", \"n\": 1, \"ts\": \"2026-01-02T03:04:05Z\", \"text\": \"2026-01-02T03:04:05Z a \\\"q\\\"\"}\n\
             {\"src\": \"d.log\", \"n\": 2, \"ts\": null, \"text\": \"\"}\n\
             {\"src\": \"d.log\", \"n\": 3, \"ts\": null, \"text\": \"last, line\"}\n"
        );
        assert_eq!(
            records(Format::Csv, "x\n\"y\"\n"),
            "src,n,ts,text\r\nd.log,1,,x\r\nd.log,2,,\"\"\"y\"\"\"\r\n"
        );
        assert_eq!(records(Format::Csv, ""), "src,n,ts,text\r\n");
    }
}
