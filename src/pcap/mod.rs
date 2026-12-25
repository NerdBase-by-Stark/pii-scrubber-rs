//! The `pcap` extractor (spec 9.3, chunk C3): classic pcap and pcapng files become a
//! text derivative, one block per packet, read packet by packet with flat memory.
//!
//! [`Capture`] is a reader that yields the derivative's text (UTF-8, LF line endings)
//! as the scrubber asks for it, so a capture goes through the same streaming windows,
//! tokeniser and map as a plain text file (spec 9.1) and is never held whole. Only
//! decoded fields and printable runs are written, never raw bytes as hex (I-097).
//! [`dns_names`] marks the names on its `dns ` lines so the engine tokenises each as a
//! hostname whatever its ending (I-105).

mod dissect;
mod fmt;

use std::fs::File;
use std::io::{self, BufReader, Read};

use dissect::Sink;

/// File endings the extractor owns (spec 9.4).
pub const ENDINGS: &[&str] = &[".pcap", ".pcapng", ".cap"];

/// The longest packet read into memory, far above any snapshot length a capture tool
/// uses (262,144 bytes at most). A longer packet is read up to this size, treated as cut
/// short at capture, and the rest is skipped with a note line, so memory stays flat.
const MAX_PACKET: usize = 16 * 1024 * 1024;

/// The most option bytes of an interface block that are read.
const MAX_OPTIONS: usize = 64 * 1024;

/// The most interfaces kept per pcapng section; packets on interfaces past this are read
/// as Ethernet with microsecond times, as for an interface never described.
const MAX_IFACES: usize = 65_536;

/// The text a capture may expand to, besides `max_out_bytes`: this many bytes per byte
/// of the capture. A packet's text is bounded, so this only stops a capture built to
/// expand (DNS names repeated through compression pointers) from filling the disk.
pub const BYTES_PER_INPUT_BYTE: u64 = 8;

/// Returned (inside an I/O error) when the derivative grows past its limit; the file is
/// then withheld with reason `limit` (spec 9.1).
#[derive(Debug)]
pub struct LimitReached;

impl std::fmt::Display for LimitReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the capture's text passed the extraction limit")
    }
}

impl std::error::Error for LimitReached {}

/// Whether an error from reading a [`Capture`] is its limit.
pub fn is_limit(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|x| x.is::<LimitReached>())
}

/// Whether a file name belongs to this extractor (lower-cased ending, spec 9.4).
pub fn owns(name: &str) -> bool {
    let low = name.to_lowercase();
    ENDINGS.iter().any(|e| low.ends_with(e))
}

#[derive(Clone, Copy)]
enum Resolution {
    Pow10(u32),
    Pow2(u32),
}

impl Resolution {
    /// Seconds per tick. Powers of ten are read from their decimal form, so the value
    /// is the nearest double on every platform.
    fn scale(self) -> f64 {
        match self {
            Resolution::Pow10(e) => format!("1e-{e}").parse().unwrap_or(0.0),
            Resolution::Pow2(e) => 2f64.powi(-(e as i32)),
        }
    }
}

enum Format {
    Classic {
        big: bool,
        nanos: bool,
        link: u32,
    },
    Ng {
        big: bool,
        /// Link type and time resolution of each interface in the current section.
        ifaces: Vec<(u32, Resolution)>,
        /// Interfaces the current section declares, counting those past `MAX_IFACES`.
        declared: u64,
        /// The first block's first 12 bytes, read when the file was opened.
        first: Option<[u8; 12]>,
    },
}

/// A capture being turned into text.
pub struct Capture<R: Read> {
    /// The bytes read past the file header when it was checked, then the rest.
    src: io::Chain<io::Cursor<Vec<u8>>, R>,
    /// Bytes of the file not read yet.
    left: u64,
    fmt: Format,
    packets: u64,
    pkt: Vec<u8>,
    out: String,
    pos: usize,
    produced: u64,
    limit: u64,
    done: bool,
    warnings: Vec<String>,
}

/// Opens a capture. `Ok(None)` means the file has no valid capture header, so it is
/// withheld as `extract-failed` (spec 9.3). `max_out_bytes` is the extraction limit.
pub fn open(file: File, max_out_bytes: u64) -> io::Result<Option<Capture<BufReader<File>>>> {
    let size = file.metadata()?.len();
    Capture::new(BufReader::with_capacity(1 << 20, file), size, max_out_bytes)
}

fn u32_of(b: &[u8], big: bool) -> u32 {
    let a = [b[0], b[1], b[2], b[3]];
    if big {
        u32::from_be_bytes(a)
    } else {
        u32::from_le_bytes(a)
    }
}

fn u16_of(b: &[u8], big: bool) -> u16 {
    let a = [b[0], b[1]];
    if big {
        u16::from_be_bytes(a)
    } else {
        u16::from_le_bytes(a)
    }
}

const SHB: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

/// What one step of reading produced.
enum Step {
    More,
    End,
}

impl<R: Read> Capture<R> {
    /// Reads the file header from `src`, which holds `size` bytes.
    pub fn new(mut src: R, size: u64, max_out_bytes: u64) -> io::Result<Option<Self>> {
        let mut head = [0u8; 24];
        let mut got = 0;
        while got < 24 {
            match src.read(&mut head[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let classic = match head[..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] => Some((false, false)),
            [0xa1, 0xb2, 0xc3, 0xd4] => Some((true, false)),
            [0x4d, 0x3c, 0xb2, 0xa1] => Some((false, true)),
            [0xa1, 0xb2, 0x3c, 0x4d] => Some((true, true)),
            _ => None,
        };
        let fmt = if let Some((big, nanos)) = classic {
            if got < 24 {
                return Ok(None);
            }
            Format::Classic {
                big,
                nanos,
                link: u32_of(&head[20..24], big),
            }
        } else if head[..4] == SHB && got >= 12 {
            let big = match head[8..12] {
                [0x1a, 0x2b, 0x3c, 0x4d] => true,
                [0x4d, 0x3c, 0x2b, 0x1a] => false,
                _ => return Ok(None),
            };
            // a section header is at least 28 bytes; a length that runs past the file is
            // a capture cut short, which `step_ng` reports
            let total = u32_of(&head[4..8], big);
            if total < 28 || !total.is_multiple_of(4) {
                return Ok(None);
            }
            let mut first = [0u8; 12];
            first.copy_from_slice(&head[..12]);
            Format::Ng {
                big,
                ifaces: Vec::new(),
                declared: 0,
                first: Some(first),
            }
        } else {
            return Ok(None);
        };
        // what was read past the header (or past a pcapng file's first 12 bytes) is read again
        let used = match fmt {
            Format::Classic { .. } => 24,
            Format::Ng { .. } => 12,
        };
        let extra: Vec<u8> = head[used..got].to_vec();
        Ok(Some(Capture {
            src: io::Cursor::new(extra).chain(src),
            left: size.saturating_sub(used as u64),
            fmt,
            packets: 0,
            pkt: Vec::new(),
            out: String::new(),
            pos: 0,
            produced: 0,
            limit: max_out_bytes.saturating_add(size.saturating_mul(BYTES_PER_INPUT_BYTE)),
            done: false,
            warnings: Vec::new(),
        }))
    }

    /// Warnings for the report (the derivative carries its own warning lines).
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Reads exactly `buf.len()` bytes; `false` when the file ended first (it changed
    /// since its size was read).
    fn take(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        let mut n = 0;
        while n < buf.len() {
            match self.src.read(&mut buf[n..]) {
                Ok(0) => return Ok(false),
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.left = self.left.saturating_sub(buf.len() as u64);
        Ok(true)
    }

    /// Reads `n` bytes of packet data, keeping at most `MAX_PACKET`. `None` when the file
    /// ended first; otherwise whether bytes were skipped.
    fn read_packet(&mut self, n: u64) -> io::Result<Option<bool>> {
        let keep = n.min(MAX_PACKET as u64) as usize;
        let mut pkt = std::mem::take(&mut self.pkt);
        pkt.clear();
        pkt.resize(keep, 0);
        let ok = self.take(&mut pkt)?;
        self.pkt = pkt;
        if !ok {
            return Ok(None);
        }
        let skip = n - keep as u64;
        if skip > 0 && !self.skip(skip)? {
            return Ok(None);
        }
        Ok(Some(skip > 0))
    }

    /// Skips `n` bytes; `false` when the file ended first.
    fn skip(&mut self, n: u64) -> io::Result<bool> {
        let k = io::copy(&mut (&mut self.src).take(n), &mut io::sink())?;
        self.left = self.left.saturating_sub(k);
        Ok(k == n)
    }

    /// Adds a report warning unless the report already has it.
    fn note(&mut self, warning: String) {
        if !self.warnings.contains(&warning) {
            self.warnings.push(warning);
        }
    }

    fn warn(&mut self, report: &str, line: &str) {
        self.warnings.push(report.to_string());
        self.out.push_str(line);
        self.out.push('\n');
    }

    /// The header line of one packet, then its layers. The packet is in `self.pkt`.
    fn emit(&mut self, link: u32, ts: Option<f64>, caplen: u64, origlen: u64, skipped: bool) {
        self.packets += 1;
        let ts = ts.map_or_else(|| "n/a".to_string(), fmt::timestamp);
        let mut s = Sink {
            out: &mut self.out,
            truncated: caplen < origlen || skipped,
        };
        s.line(format_args!(
            "# packet {} ts={ts} caplen={caplen} origlen={origlen}",
            self.packets
        ));
        if skipped {
            s.line(format_args!(
                "# note: packet longer than {MAX_PACKET} bytes; only the first {MAX_PACKET} were read"
            ));
        }
        dissect::packet(link, &self.pkt, &mut s);
        if skipped {
            self.note(format!(
                "packet longer than {MAX_PACKET} bytes; only the first {MAX_PACKET} were read"
            ));
        }
    }

    fn step(&mut self) -> io::Result<Step> {
        match self.fmt {
            Format::Classic { big, nanos, link } => self.step_classic(big, nanos, link),
            Format::Ng { .. } => self.step_ng(),
        }
    }

    fn step_classic(&mut self, big: bool, nanos: bool, link: u32) -> io::Result<Step> {
        const TRUNC: &str = "truncated capture (incomplete final packet)";
        if self.left < 16 {
            if self.left > 0 {
                self.warnings
                    .push("trailing bytes after final packet".to_string());
            }
            return Ok(Step::End);
        }
        let mut h = [0u8; 16];
        if !self.take(&mut h)? {
            self.warn(TRUNC, &format!("# WARNING: {TRUNC}"));
            return Ok(Step::End);
        }
        let sec = u32_of(&h[0..4], big);
        let sub = u32_of(&h[4..8], big);
        let incl = u64::from(u32_of(&h[8..12], big));
        let orig = u64::from(u32_of(&h[12..16], big));
        if incl > self.left {
            self.warn(TRUNC, &format!("# WARNING: {TRUNC}"));
            return Ok(Step::End);
        }
        let Some(skipped) = self.read_packet(incl)? else {
            self.warn(TRUNC, &format!("# WARNING: {TRUNC}"));
            return Ok(Step::End);
        };
        let frac = if nanos {
            f64::from(sub) / 1e9
        } else {
            f64::from(sub) / 1e6
        };
        self.emit(link, Some(f64::from(sec) + frac), incl, orig, skipped);
        Ok(Step::More)
    }

    fn step_ng(&mut self) -> io::Result<Step> {
        const BAD_LEN: &str = "bad/truncated block length";
        const BAD_LEN_LINE: &str = "# WARNING: bad or truncated block length; stopping";
        let Format::Ng { big, first, .. } = &mut self.fmt else {
            return Ok(Step::End);
        };
        let mut big = *big;
        let mut h = [0u8; 12];
        match first.take() {
            Some(f) => h = f,
            None => {
                if self.left < 12 {
                    return Ok(Step::End);
                }
                if !self.take(&mut h)? {
                    self.warn(BAD_LEN, BAD_LEN_LINE);
                    return Ok(Step::End);
                }
            }
        }
        let shb = h[..4] == SHB;
        if shb {
            big = match h[8..12] {
                [0x1a, 0x2b, 0x3c, 0x4d] => true,
                [0x4d, 0x3c, 0x2b, 0x1a] => false,
                _ => {
                    self.warn(
                        "bad section header byte-order magic",
                        "# WARNING: bad SHB byte-order magic; stopping",
                    );
                    return Ok(Step::End);
                }
            };
            if let Format::Ng {
                big: b,
                ifaces,
                declared,
                ..
            } = &mut self.fmt
            {
                *b = big;
                ifaces.clear();
                *declared = 0;
            }
        }
        let btype = u32_of(&h[0..4], big);
        let total = u64::from(u32_of(&h[4..8], big));
        if total < 12 || total % 4 != 0 || total - 12 > self.left {
            self.warn(BAD_LEN, BAD_LEN_LINE);
            return Ok(Step::End);
        }
        let ended = match btype {
            _ if shb => self.end_block(&h, total, 0, big)?,
            1 => self.interface_block(&h, total, big)?,
            6 => self.enhanced_block(&h, total, big)?,
            3 => self.simple_block(&h, total, big)?,
            _ => self.end_block(&h, total, 0, big)?,
        };
        if ended {
            self.warn(BAD_LEN, BAD_LEN_LINE);
            return Ok(Step::End);
        }
        Ok(Step::More)
    }

    /// Skips what is left of a block of `total` bytes, of which the first 12 and then
    /// `read` more were read, and checks that its trailing length matches the leading
    /// one (a mismatch is warned about and reading goes on). `read` leaves at least the
    /// trailing length unread when `total` is over 12; a 12-byte block ends with it.
    /// Returns whether the file ended inside the block.
    fn end_block(&mut self, h: &[u8; 12], total: u64, read: u64, big: bool) -> io::Result<bool> {
        let trailer = if total == 12 {
            u32_of(&h[8..12], big)
        } else {
            let mut t = [0u8; 4];
            if !self.skip(total - 16 - read)? || !self.take(&mut t)? {
                return Ok(true);
            }
            u32_of(&t, big)
        };
        if u64::from(trailer) != total {
            self.note("block trailing length differs from its leading length".to_string());
        }
        Ok(false)
    }

    fn block_error(&mut self, h: &[u8; 12], total: u64, big: bool) -> io::Result<bool> {
        self.out.push_str("# WARNING: block dissection error\n");
        self.end_block(h, total, 0, big)
    }

    /// Warns that a packet names an interface the section does not declare, so it is
    /// read as Ethernet with microsecond times.
    fn undeclared(&mut self) {
        self.note(
            "packet on an interface the capture does not declare; read as Ethernet".to_string(),
        );
    }

    fn declared(&self) -> u64 {
        match &self.fmt {
            Format::Ng { declared, .. } => *declared,
            Format::Classic { .. } => 0,
        }
    }

    /// Returns whether the file ended inside the block.
    fn interface_block(&mut self, h: &[u8; 12], total: u64, big: bool) -> io::Result<bool> {
        if total < 20 {
            return self.block_error(h, total, big);
        }
        let link = u32::from(u16_of(&h[8..10], big));
        let mut snap = [0u8; 4];
        if !self.take(&mut snap)? {
            return Ok(true);
        }
        let opt_len = total - 20;
        let keep = opt_len.min(MAX_OPTIONS as u64) as usize;
        let mut opts = vec![0u8; keep];
        if !self.take(&mut opts)? || self.end_block(h, total, 4 + keep as u64, big)? {
            return Ok(true);
        }
        let res = tsresol(&opts, big);
        let mut full = false;
        if let Format::Ng {
            ifaces, declared, ..
        } = &mut self.fmt
        {
            *declared += 1;
            if ifaces.len() < MAX_IFACES {
                ifaces.push((link, res));
            } else {
                full = true;
            }
        }
        if full {
            self.note(format!(
                "more than {MAX_IFACES} interfaces in one section; packets on the others are read as Ethernet"
            ));
        }
        Ok(false)
    }

    fn iface(&self, id: usize) -> (u32, Resolution) {
        match &self.fmt {
            Format::Ng { ifaces, .. } => {
                ifaces.get(id).copied().unwrap_or((1, Resolution::Pow10(6)))
            }
            Format::Classic { .. } => (1, Resolution::Pow10(6)),
        }
    }

    fn enhanced_block(&mut self, h: &[u8; 12], total: u64, big: bool) -> io::Result<bool> {
        if total < 32 {
            return self.block_error(h, total, big);
        }
        let mut f = [0u8; 16];
        if !self.take(&mut f)? {
            return Ok(true);
        }
        let id = u32_of(&h[8..12], big) as usize;
        let ts64 = (u64::from(u32_of(&f[0..4], big)) << 32) | u64::from(u32_of(&f[4..8], big));
        let avail = total - 32;
        let caplen = u64::from(u32_of(&f[8..12], big)).min(avail);
        let orig = u64::from(u32_of(&f[12..16], big));
        let Some(skipped) = self.read_packet(caplen)? else {
            return Ok(true);
        };
        if self.end_block(h, total, 16 + caplen, big)? {
            return Ok(true);
        }
        if id as u64 >= self.declared() {
            self.undeclared();
        }
        let (link, res) = self.iface(id);
        self.emit(link, Some(ts64 as f64 * res.scale()), caplen, orig, skipped);
        Ok(false)
    }

    fn simple_block(&mut self, h: &[u8; 12], total: u64, big: bool) -> io::Result<bool> {
        if total < 16 {
            return self.block_error(h, total, big);
        }
        let orig = u64::from(u32_of(&h[8..12], big));
        let caplen = orig.min(total - 16);
        let Some(skipped) = self.read_packet(caplen)? else {
            return Ok(true);
        };
        if self.end_block(h, total, caplen, big)? {
            return Ok(true);
        }
        if self.declared() == 0 {
            self.undeclared();
        }
        let (link, _) = self.iface(0);
        self.emit(link, None, caplen, orig, skipped);
        Ok(false)
    }
}

/// The `if_tsresol` option (code 9) of an interface block: microseconds by default.
fn tsresol(opts: &[u8], big: bool) -> Resolution {
    let mut res = Resolution::Pow10(6);
    let mut pos = 0;
    while pos + 4 <= opts.len() {
        let code = u16_of(&opts[pos..], big);
        let len = usize::from(u16_of(&opts[pos + 2..], big));
        pos += 4;
        if code == 0 || pos + len > opts.len() {
            break;
        }
        if code == 9 && len >= 1 {
            let b = opts[pos];
            res = if b & 0x80 != 0 {
                Resolution::Pow2(u32::from(b & 0x7f))
            } else {
                Resolution::Pow10(u32::from(b & 0x7f))
            };
        }
        pos += len + (4 - len % 4) % 4;
    }
    res
}

impl<R: Read> Read for Capture<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.out.len() {
            if self.done {
                return Ok(0);
            }
            self.out.clear();
            self.pos = 0;
            if let Step::End = self.step()? {
                self.done = true;
            }
            self.produced += self.out.len() as u64;
            if self.produced > self.limit {
                self.done = true;
                self.out.clear();
                return Err(io::Error::other(LimitReached));
            }
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out.as_bytes()[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// The packet number and time of a derivative's packet header line
/// (`# packet N ts=<time> ...`), for writing one record per packet (spec 8.6,
/// `--out-format`, chunk C2). The time is `None` when the format carries none (`n/a`).
pub fn packet_header(line: &str) -> Option<(u64, Option<&str>)> {
    let rest = line.strip_prefix("# packet ")?;
    let (n, rest) = rest.split_once(' ')?;
    let n = n
        .parse()
        .ok()
        .filter(|_| n.bytes().all(|b| b.is_ascii_digit()))?;
    let ts = rest.strip_prefix("ts=")?;
    let ts = ts
        .split([' ', '\t', '\n', '\r'])
        .next()
        .filter(|t| !t.is_empty())?;
    Some((n, (ts != "n/a").then_some(ts)))
}

/// The names on the `dns query` and `dns answer` lines of a capture derivative in
/// `text[from..end)`: for each, `found(start, end, line_start)`. A name never holds a
/// space or a line break (see `dissect::dns_name`), so it runs to the next one. The
/// root name `.` is skipped. `from` is the start of the text or a window cut, which the
/// caller keeps out of every line up to its last name, so a line that starts before
/// `from` has no name at or after it.
pub fn dns_names(text: &str, from: usize, end: usize, mut found: impl FnMut(usize, usize, usize)) {
    let b = text.as_bytes();
    let end = end.min(b.len());
    let mut p = if from > 0 && b.get(from - 1) == Some(&b'\n') {
        from
    } else {
        match b[from.min(end)..end].iter().position(|&c| c == b'\n') {
            Some(i) => from + i + 1,
            None => return,
        }
    };
    let field_end = |s: usize| -> usize {
        b[s..end]
            .iter()
            .position(|&c| c == b' ' || c == b'\n')
            .map_or(end, |i| s + i)
    };
    while p < end {
        let line = &b[p..end];
        let name_at = if line.starts_with(b"dns query ") {
            Some((p + 10, false))
        } else if line.starts_with(b"dns answer ") {
            Some((p + 11, true))
        } else {
            None
        };
        if let Some((s, answer)) = name_at {
            let e = field_end(s);
            if e > s && &b[s..e] != b"." {
                found(s, e, p);
            }
            if answer && e < end && b[e] == b' ' {
                let ts = e + 1;
                let te = field_end(ts);
                if matches!(&b[ts..te], b"NS" | b"CNAME" | b"PTR") && te < end && b[te] == b' ' {
                    let s2 = te + 1;
                    let e2 = field_end(s2);
                    if e2 > s2 && &b[s2..e2] != b"." {
                        found(s2, e2, p);
                    }
                }
            }
        }
        match b[p..end].iter().position(|&c| c == b'\n') {
            Some(i) => p += i + 1,
            None => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(data: &[u8]) -> Option<(String, Vec<String>)> {
        let mut c = Capture::new(data, data.len() as u64, 1 << 30).unwrap()?;
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        Some((s, c.warnings().to_vec()))
    }

    fn classic(records: &[(u32, u32, &[u8], u32)], big: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let w32 = |o: &mut Vec<u8>, v: u32| {
            o.extend(if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            })
        };
        w32(&mut out, 0xa1b2c3d4);
        out.extend(if big { [0, 2, 0, 4] } else { [2, 0, 4, 0] });
        w32(&mut out, 0);
        w32(&mut out, 0);
        w32(&mut out, 65535);
        w32(&mut out, 1);
        for &(sec, us, data, orig) in records {
            w32(&mut out, sec);
            w32(&mut out, us);
            w32(&mut out, data.len() as u32);
            w32(&mut out, orig);
            out.extend(data);
        }
        out
    }

    #[test]
    fn no_valid_header_is_refused() {
        assert!(text_of(b"this is not a capture at all, no").is_none());
        assert!(text_of(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0]).is_none());
        assert!(text_of(&[0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 1, 2, 3, 4]).is_none());
        assert!(text_of(b"").is_none());
        // a first pcapng block too short to be a section header, or not a multiple of 4
        for (total, big) in [
            (7u32, false),
            (24, false),
            (30, false),
            (7, true),
            (30, true),
        ] {
            let mut d = vec![0x0a, 0x0d, 0x0d, 0x0a];
            d.extend(if big {
                total.to_be_bytes()
            } else {
                total.to_le_bytes()
            });
            d.extend(if big {
                [0x1a, 0x2b, 0x3c, 0x4d]
            } else {
                [0x4d, 0x3c, 0x2b, 0x1a]
            });
            d.extend([1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
            d.extend(total.to_le_bytes());
            assert!(text_of(&d).is_none(), "first block length {total}");
        }
        // a well-formed length that runs past the file is a capture cut short
        let mut d = vec![
            0x0a, 0x0d, 0x0d, 0x0a, 0xf0, 0xff, 0xff, 0x7f, 0x4d, 0x3c, 0x2b, 0x1a,
        ];
        d.extend([0u8; 16]);
        let (text, w) = text_of(&d).unwrap();
        assert_eq!(text, "# WARNING: bad or truncated block length; stopping\n");
        assert_eq!(w, ["bad/truncated block length"]);
    }

    #[test]
    fn a_cut_capture_keeps_what_was_read() {
        let frame = [0u8; 60];
        let data = classic(&[(1, 2, &frame, 60), (3, 4, &frame, 60)], false);
        let (text, warnings) = text_of(&data[..data.len() - 10]).unwrap();
        assert_eq!(text.matches("# packet ").count(), 1);
        assert!(text.ends_with("# WARNING: truncated capture (incomplete final packet)\n"));
        assert_eq!(warnings, ["truncated capture (incomplete final packet)"]);
        // a record claiming more bytes than the file holds
        let mut data = classic(&[], true);
        data.extend([
            0, 0, 0, 1, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xf0, 0x7f, 0xff, 0xff, 0xf0,
        ]);
        data.extend(b"tail with text");
        let (text, _) = text_of(&data).unwrap();
        assert_eq!(
            text,
            "# WARNING: truncated capture (incomplete final packet)\n"
        );
    }

    #[test]
    fn a_huge_packet_is_read_in_part() {
        let mut frame = vec![0u8; MAX_PACKET + 1000];
        frame[12] = 0x12;
        frame[MAX_PACKET + 10..MAX_PACKET + 30].copy_from_slice(b"beyond the read part");
        let data = classic(&[(1, 0, &frame, frame.len() as u32)], false);
        let (text, w) = text_of(&data).unwrap();
        assert!(text.contains("# note: packet longer than"));
        assert!(!text.contains("beyond"));
        assert_eq!(
            w,
            ["packet longer than 16777216 bytes; only the first 16777216 were read"]
        );
    }

    #[test]
    fn the_limit_stops_the_text() {
        let frame = [0u8; 60];
        let recs: Vec<(u32, u32, &[u8], u32)> = (0..100).map(|i| (i, 0, &frame[..], 60)).collect();
        let data = classic(&recs, false);
        let mut c = Capture::new(&data[..], data.len() as u64, 0)
            .unwrap()
            .unwrap();
        c.limit = 500;
        let mut s = String::new();
        let e = c.read_to_string(&mut s).unwrap_err();
        assert!(is_limit(&e));
    }

    /// A little-endian pcapng block of type `t`; `trailer` replaces the trailing length.
    fn ng_block(d: &mut Vec<u8>, t: u32, body: &[u8], trailer: Option<u32>) {
        let total = (12 + body.len()) as u32;
        d.extend(t.to_le_bytes());
        d.extend(total.to_le_bytes());
        d.extend(body);
        d.extend(trailer.unwrap_or(total).to_le_bytes());
    }

    fn ng_section(d: &mut Vec<u8>) {
        ng_block(
            d,
            0x0a0d0d0a,
            &[
                0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
            None,
        );
    }

    /// An interface block body: link type `link`, no options.
    fn ng_iface(link: u16) -> Vec<u8> {
        let mut b = link.to_le_bytes().to_vec();
        b.extend([0, 0, 0xff, 0xff, 0, 0]);
        b
    }

    /// An enhanced packet block body on interface `id` holding 16 zero bytes.
    fn ng_epb(id: u32) -> Vec<u8> {
        let mut epb = id.to_le_bytes().to_vec();
        let ts: u64 = 1_700_000_000_000_000_123;
        epb.extend(((ts >> 32) as u32).to_le_bytes());
        epb.extend((ts as u32).to_le_bytes());
        epb.extend(16u32.to_le_bytes());
        epb.extend(16u32.to_le_bytes());
        epb.extend([0u8; 16]);
        epb
    }

    #[test]
    fn pcapng_blocks_and_bad_lengths() {
        let mut d = Vec::new();
        let block = |d: &mut Vec<u8>, t: u32, body: &[u8]| ng_block(d, t, body, None);
        ng_section(&mut d);
        // interface: Ethernet, nanoseconds
        block(
            &mut d,
            1,
            &[
                1, 0, 0, 0, 0xff, 0xff, 0, 0, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0,
            ],
        );
        block(&mut d, 0xbad, b"skipped!");
        // a 12-byte block, whose trailing length is its third word
        block(&mut d, 0xbad, b"");
        block(&mut d, 6, &ng_epb(0));
        let mut spb = 16u32.to_le_bytes().to_vec();
        spb.extend([0u8; 16]);
        block(&mut d, 3, &spb);
        let (text, w) = text_of(&d).unwrap();
        assert!(text.contains("# packet 1 ts=2023-11-14T22:13:20+00:00 caplen=16 origlen=16"));
        assert!(text.contains("# packet 2 ts=n/a caplen=16 origlen=16"));
        assert!(w.is_empty(), "{w:?}");
        // a block whose trailing length is wrong: warned about once, and the packets
        // after it are still read
        let mut bad = d.clone();
        ng_block(&mut bad, 6, &ng_epb(0), Some(0xdead_beef));
        ng_block(&mut bad, 0xbad, b"", Some(0xdead_beef));
        block(&mut bad, 6, &ng_epb(0));
        let (text, w) = text_of(&bad).unwrap();
        assert_eq!(text.matches("# packet ").count(), 4);
        assert!(text.contains("# packet 4 ts=2023-11-14T22:13:20+00:00 caplen=16 origlen=16"));
        assert_eq!(w, ["block trailing length differs from its leading length"]);
        // a block whose length runs past the file
        d.extend([6, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let (text, w) = text_of(&d).unwrap();
        assert!(text.ends_with("# WARNING: bad or truncated block length; stopping\n"));
        assert_eq!(w, ["bad/truncated block length"]);
    }

    #[test]
    fn an_enhanced_block_on_an_undeclared_interface_is_read_as_ethernet() {
        let mut d = Vec::new();
        ng_section(&mut d);
        // interface 0 is raw IP; the packet names interface 5
        ng_block(&mut d, 1, &ng_iface(101), None);
        ng_block(&mut d, 6, &ng_epb(5), None);
        ng_block(&mut d, 6, &ng_epb(5), None);
        let (text, w) = text_of(&d).unwrap();
        assert_eq!(text.matches("# packet ").count(), 2);
        assert!(text.contains(" caplen=16 origlen=16\neth "), "{text}");
        assert_eq!(
            w,
            ["packet on an interface the capture does not declare; read as Ethernet"]
        );
        // a packet on the declared interface brings no warning
        let mut d = Vec::new();
        ng_section(&mut d);
        ng_block(&mut d, 1, &ng_iface(1), None);
        ng_block(&mut d, 6, &ng_epb(0), None);
        let (_, w) = text_of(&d).unwrap();
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn a_simple_block_with_no_interface_is_read_as_ethernet() {
        let mut spb = 16u32.to_le_bytes().to_vec();
        spb.extend([0u8; 16]);
        let mut d = Vec::new();
        ng_section(&mut d);
        ng_block(&mut d, 3, &spb, None);
        let (text, w) = text_of(&d).unwrap();
        assert!(text.contains("# packet 1 ts=n/a caplen=16 origlen=16"));
        assert_eq!(
            w,
            ["packet on an interface the capture does not declare; read as Ethernet"]
        );
        // with an interface declared first, no warning
        let mut d2 = Vec::new();
        ng_section(&mut d2);
        ng_block(&mut d2, 1, &ng_iface(1), None);
        ng_block(&mut d2, 3, &spb, None);
        let (_, w) = text_of(&d2).unwrap();
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn interfaces_per_section_are_bounded() {
        let mut d = vec![0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a];
        d.extend([
            1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 28, 0, 0, 0,
        ]);
        for _ in 0..MAX_IFACES + 10 {
            d.extend([1, 0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0]);
        }
        let mut c = Capture::new(&d[..], d.len() as u64, 1 << 30)
            .unwrap()
            .unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        match &c.fmt {
            Format::Ng { ifaces, .. } => assert_eq!(ifaces.len(), MAX_IFACES),
            Format::Classic { .. } => panic!("pcapng expected"),
        }
        assert_eq!(c.warnings().len(), 1);
    }

    #[test]
    fn every_prefix_of_a_capture_is_safe() {
        let frame: Vec<u8> = (0..120u8).collect();
        let data = classic(&[(1, 2, &frame, 200), (3, 4, &frame, 120)], false);
        for n in 0..data.len() {
            let _ = text_of(&data[..n]);
        }
    }

    /// The derivative of a capture full of DNS names with endings the hostname shape
    /// does not know, scrubbed through windows cut at many sizes: the same text and map
    /// every time, and no name left in clear (the `dns` line extents keep cuts out).
    #[test]
    fn dns_names_survive_every_window_cut() {
        use crate::detect::{BUILTINS, Detectors, Options};
        use crate::encoding::Enc;
        use crate::engine::{Engine, KnownSet, Uses};
        use crate::scrub::{End, Mode, Scratch, Source, Window, scrub};
        use crate::vault::Vault;

        let opts = Options {
            enabled: BUILTINS
                .iter()
                .filter(|b| b.3)
                .map(|b| b.0.to_string())
                .collect(),
            keep_wellknown: true,
            keep_syslog_pairs: false,
            extra_tlds: vec![],
            allowlist: std::collections::HashSet::new(),
        };
        let dets = Detectors::new(&opts, vec![], vec![], vec![]);
        let host = dets
            .infos
            .iter()
            .position(|d| d.category == "fqdn")
            .map(|p| p as u16);
        let mut frames: Vec<Vec<u8>> = Vec::new();
        for i in 0..300u32 {
            let q = format!("dev{i}.lab{}.site", i % 7);
            let t = format!("cam{i}.hall");
            let mut m = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
            for n in [q.as_str(), q.as_str()] {
                for l in n.split('.') {
                    m.push(l.len() as u8);
                    m.extend(l.as_bytes());
                }
                m.push(0);
                if m.len() < 40 {
                    m.extend([0, 1, 0, 1]);
                }
            }
            let mut rd = Vec::new();
            for l in t.split('.') {
                rd.push(l.len() as u8);
                rd.extend(l.as_bytes());
            }
            rd.push(0);
            m.extend([0, 5, 0, 1, 0, 0, 1, 44]);
            m.extend((rd.len() as u16).to_be_bytes());
            m.extend(rd);
            let mut f = vec![0u8; 12];
            f.extend([0x08, 0x00, 0x45, 0]);
            f.extend(((28 + m.len()) as u16).to_be_bytes());
            f.extend([
                0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 53, 0x9c, 0x40,
            ]);
            f.extend(((8 + m.len()) as u16).to_be_bytes());
            f.extend([0, 0]);
            f.extend(m);
            frames.push(f);
        }
        let recs: Vec<(u32, u32, &[u8], u32)> = frames
            .iter()
            .map(|f| (1, 0, &f[..], f.len() as u32))
            .collect();
        let data = classic(&recs, false);
        let strip = |win: Window| {
            let known = KnownSet::default();
            let engine = Engine {
                dets: &dets,
                known: vec![&known],
                structured: false,
                dns: host,
            };
            let mut vault = Vault::new();
            let mut out = Vec::new();
            let mut uses = Uses::default();
            let mut scratch = Scratch::default();
            scratch.window = win;
            let open = || -> std::io::Result<Box<dyn Read + '_>> {
                Ok(Box::new(
                    Capture::new(&data[..], data.len() as u64, 1 << 30)?.unwrap(),
                ))
            };
            let end = scrub(
                &engine,
                Source::Open(&open),
                Enc::Utf8,
                Mode::Strip(&mut vault),
                &mut out,
                &mut uses,
                false,
                &mut scratch,
            );
            assert!(matches!(end, Ok(End::Done)));
            let mut map = Vec::new();
            vault.write_decode(&mut map).unwrap();
            (String::from_utf8(out).unwrap(), map)
        };
        let (whole, map) = strip(Window::default());
        assert!(whole.contains("dns query <HOST_1> type=A"));
        assert!(!whole.contains(".site") && !whole.contains(".hall"));
        for block in [64, 100, 257, 1000] {
            let (out, m) = strip(Window {
                block,
                carry: 96,
                max: 1 << 20,
                ..Window::default()
            });
            assert_eq!(out, whole, "block {block}");
            assert_eq!(m, map, "map with block {block}");
        }
    }

    #[test]
    fn packet_headers_are_read() {
        assert_eq!(
            packet_header("# packet 12 ts=2023-11-14T22:13:20+00:00 caplen=1 origlen=1"),
            Some((12, Some("2023-11-14T22:13:20+00:00")))
        );
        assert_eq!(
            packet_header("# packet 3 ts=n/a caplen=1 origlen=1"),
            Some((3, None))
        );
        assert_eq!(packet_header("payload \"# packet 1 ts=x\""), None);
        assert_eq!(packet_header("# packet x ts=y"), None);
    }

    #[test]
    fn dns_names_are_found_on_their_lines() {
        let t = "\n# packet 1 ts=n/a caplen=1 origlen=1\ndns query a.b.acme type=A\npayload \"dns query no.ne type=A\"\ndns answer x.y CNAME z.w\ndns answer . A 10.0.0.1\ndns answer q.r AAAA ::1\n";
        let mut got = Vec::new();
        dns_names(t, 1, t.len(), |s, e, _| got.push(&t[s..e]));
        assert_eq!(got, ["a.b.acme", "x.y", "z.w", "q.r"]);
    }
}
