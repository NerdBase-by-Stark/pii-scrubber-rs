//! One packet to text (spec 9.3): a line per decoded layer and `payload "<text>"` lines
//! for printable runs. Every field is read through bounds-checked accessors, so a
//! short or malformed packet gives warning lines and printable text, never a panic.
//! Raw bytes are never written as hex: only decoded fields and printable runs.

use std::fmt::Write;

use super::fmt;

/// Shortest printable run written as payload text.
const MIN_RUN: usize = 4;
/// Most payload characters written per packet.
const PAYLOAD_CAP: usize = 4096;
/// A DNS name stops growing past this many bytes (RFC 1035), which also bounds the
/// work a compression loop can cause.
const MAX_DNS_NAME: usize = 255;
/// Compression pointers followed per DNS name.
const MAX_DNS_JUMPS: usize = 128;
/// Questions and answers read per DNS message.
const MAX_DNS_QUESTIONS: usize = 64;
const MAX_DNS_ANSWERS: usize = 256;
/// IPv6 extension headers walked per packet (I-145).
const MAX_EXT_HEADERS: usize = 8;

/// Where one packet's lines go.
pub struct Sink<'a> {
    pub out: &'a mut String,
    /// The packet was cut short at capture (`caplen < origlen`): its last printable run
    /// may be a value cut in half, so it is dropped.
    pub truncated: bool,
}

impl Sink<'_> {
    pub fn line(&mut self, a: std::fmt::Arguments) {
        let _ = self.out.write_fmt(a);
        self.out.push('\n');
    }

    fn text(&mut self, s: &str) {
        self.out.push_str(s);
        self.out.push('\n');
    }
}

fn u16_at(d: &[u8], i: usize) -> u16 {
    match d.get(i..i + 2) {
        Some(b) => u16::from_be_bytes([b[0], b[1]]),
        None => 0,
    }
}

fn u32_at(d: &[u8], i: usize) -> u32 {
    match d.get(i..i + 4) {
        Some(b) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        None => 0,
    }
}

fn tail(d: &[u8], from: usize) -> &[u8] {
    d.get(from..).unwrap_or(&[])
}

fn ipv6_text(d: &[u8], at: usize) -> String {
    match d
        .get(at..at + 16)
        .and_then(|b| <&[u8; 16]>::try_from(b).ok())
    {
        Some(b) => fmt::ipv6(b),
        None => "invalid-ipv6".into(),
    }
}

/// Printable ASCII runs of four or more as `payload "..."` lines, at most
/// `PAYLOAD_CAP` characters per packet; a run that would pass the cap is dropped whole,
/// and on a packet cut short at capture the run that reaches its end is dropped.
pub fn strings(data: &[u8], s: &mut Sink) {
    let mut runs = Runs {
        emitted: 0,
        capped: false,
    };
    let mut start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            start.get_or_insert(i);
        } else {
            if let Some(st) = start.take() {
                runs.flush(s, &data[st..i], false);
            }
            if runs.emitted >= PAYLOAD_CAP {
                runs.capped = true;
                break;
            }
        }
    }
    if let Some(st) = start {
        runs.flush(s, &data[st..], true);
    }
    if runs.capped {
        s.line(format_args!(
            "# note: payload strings truncated at {PAYLOAD_CAP} chars"
        ));
    }
}

/// The payload characters written so far in one packet.
struct Runs {
    emitted: usize,
    capped: bool,
}

impl Runs {
    fn flush(&mut self, s: &mut Sink, run: &[u8], last: bool) {
        if run.len() < MIN_RUN || (last && s.truncated) {
            return;
        }
        if self.emitted + run.len() > PAYLOAD_CAP {
            self.capped = true;
            return;
        }
        // printable ASCII only, so the bytes are valid text
        let t = std::str::from_utf8(run).unwrap_or_default();
        s.line(format_args!("payload \"{t}\""));
        self.emitted += run.len();
    }
}

/// One packet by its link type.
pub fn packet(link: u32, d: &[u8], s: &mut Sink) {
    match link {
        1 => ethernet(d, s),
        0 => null_loopback(d, s),
        113 => sll(d, s),
        276 => sll2(d, s),
        101 => raw_ip(d, s),
        228 => ipv4(d, s),
        229 => ipv6(d, s),
        _ => {
            s.line(format_args!("# link unknown type={link} len={}", d.len()));
            strings(d, s);
        }
    }
}

fn ethernet(d: &[u8], s: &mut Sink) {
    if d.len() < 14 {
        s.text("# WARNING: short Ethernet frame");
        strings(d, s);
        return;
    }
    let mut et = u16_at(d, 12);
    let mut off = 14;
    let mut vlans = String::new();
    while matches!(et, 0x8100 | 0x88a8) && off + 4 <= d.len() {
        let _ = write!(vlans, " [vlan {}]", u16_at(d, off) & 0x0fff);
        et = u16_at(d, off + 2);
        off += 4;
    }
    s.line(format_args!(
        "eth {} -> {} type=0x{et:04x}{vlans}",
        fmt::mac(&d[6..12]),
        fmt::mac(&d[0..6])
    ));
    l3(et, &d[off..], s);
}

fn null_loopback(d: &[u8], s: &mut Sink) {
    if d.len() < 4 {
        strings(d, s);
        return;
    }
    let le = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
    let fam = if matches!(le, 2 | 10 | 24 | 28 | 30) {
        le
    } else {
        u32_at(d, 0)
    };
    s.line(format_args!("null family={fam}"));
    match fam {
        2 => ipv4(&d[4..], s),
        10 | 24 | 28 | 30 => ipv6(&d[4..], s),
        _ => strings(&d[4..], s),
    }
}

fn sll(d: &[u8], s: &mut Sink) {
    if d.len() < 16 {
        s.text("# WARNING: short Linux SLL header");
        strings(d, s);
        return;
    }
    let proto = u16_at(d, 14);
    let mut line = format!("sll pkttype={} proto=0x{proto:04x}", u16_at(d, 0));
    if u16_at(d, 4) == 6 {
        let _ = write!(line, " src={}", fmt::mac(&d[6..12]));
    }
    s.text(&line);
    l3(proto, &d[16..], s);
}

fn sll2(d: &[u8], s: &mut Sink) {
    if d.len() < 20 {
        s.text("# WARNING: short Linux SLL2 header");
        strings(d, s);
        return;
    }
    let proto = u16_at(d, 0);
    let mut line = format!("sll2 pkttype={} proto=0x{proto:04x}", d[10]);
    if d[11] == 6 {
        let _ = write!(line, " src={}", fmt::mac(&d[12..18]));
    }
    s.text(&line);
    l3(proto, &d[20..], s);
}

fn raw_ip(d: &[u8], s: &mut Sink) {
    let Some(&first) = d.first() else {
        return;
    };
    match first >> 4 {
        4 => ipv4(d, s),
        6 => ipv6(d, s),
        v => {
            s.line(format_args!("# raw IP unknown version={v}"));
            strings(d, s);
        }
    }
}

fn l3(et: u16, d: &[u8], s: &mut Sink) {
    match et {
        0x0800 => ipv4(d, s),
        0x86dd => ipv6(d, s),
        0x0806 => arp(d, s),
        0x88f7 => ptp(d, s),
        _ => {
            s.line(format_args!("l3 ethertype=0x{et:04x} len={}", d.len()));
            strings(d, s);
        }
    }
}

fn arp(d: &[u8], s: &mut Sink) {
    if d.len() < 28 {
        s.text("# WARNING: short ARP");
        strings(d, s);
        return;
    }
    let (hlen, plen, oper) = (d[4], d[5], u16_at(d, 6));
    if hlen == 6 && plen == 4 {
        s.line(format_args!(
            "arp oper={oper} sender {} {} target {} {}",
            fmt::mac(&d[8..14]),
            fmt::ipv4(&d[14..18]),
            fmt::mac(&d[18..24]),
            fmt::ipv4(&d[24..28])
        ));
    } else {
        s.line(format_args!("arp oper={oper} hlen={hlen} plen={plen}"));
    }
}

fn ipv4(d: &[u8], s: &mut Sink) {
    if d.len() < 20 {
        s.text("# WARNING: short IPv4 header");
        strings(d, s);
        return;
    }
    let ihl = (usize::from(d[0] & 0x0f) * 4).max(20);
    let total = usize::from(u16_at(d, 2));
    let ff = u16_at(d, 6);
    let mf = ff & 0x2000 != 0;
    let frag = usize::from(ff & 0x1fff) * 8;
    let mut line = format!(
        "ipv4 {} -> {} proto={} ttl={}",
        fmt::ipv4(&d[12..16]),
        fmt::ipv4(&d[16..20]),
        d[9],
        d[8]
    );
    if frag > 0 || mf {
        let _ = write!(line, " frag_offset={frag} mf={}", u8::from(mf));
    }
    s.text(&line);
    if frag > 0 {
        s.line(format_args!(
            "# note: IPv4 fragment offset={frag}, L4 not dissected"
        ));
        return;
    }
    if ihl >= d.len() {
        return;
    }
    let end = if (ihl..=d.len()).contains(&total) {
        total
    } else {
        d.len()
    };
    l4(d[9], &d[ihl..end], s);
}

/// IPv6, walking the extension-header chain to the transport header (I-145): hop-by-hop,
/// routing, destination options, authentication and the first fragment, at most
/// `MAX_EXT_HEADERS`, one note line each and never their bytes. An encrypted payload, a
/// later fragment, a bad length or a longer chain stops the walk; the rest is payload text.
fn ipv6(d: &[u8], s: &mut Sink) {
    if d.len() < 40 {
        s.text("# WARNING: short IPv6 header");
        strings(d, s);
        return;
    }
    let plen = usize::from(u16_at(d, 4));
    let nh = d[6];
    s.line(format_args!(
        "ipv6 {} -> {} nexthdr={nh} hoplimit={}",
        ipv6_text(d, 8),
        ipv6_text(d, 24),
        d[7]
    ));
    let end = if plen > 0 && plen <= d.len() - 40 {
        40 + plen
    } else {
        d.len()
    };
    let payload = &d[40..end];
    let mut proto = nh;
    let mut off = 0usize;
    let mut walked = 0usize;
    loop {
        let rest = tail(payload, off);
        match proto {
            0 | 43 | 60 | 51 | 44 => {
                let len = match proto {
                    44 => Some(8),
                    51 => rest.get(1).map(|&l| (usize::from(l) + 2) * 4),
                    _ => rest.get(1).map(|&l| (usize::from(l) + 1) * 8),
                };
                let Some(len) = len.filter(|&l| l <= rest.len() && walked < MAX_EXT_HEADERS) else {
                    strings(rest, s);
                    return;
                };
                walked += 1;
                s.line(format_args!("# note: IPv6 extension header {proto}"));
                if proto == 44 && u16_at(rest, 2) & 0xfff8 != 0 {
                    strings(&rest[8..], s);
                    return;
                }
                proto = rest[0];
                off += len;
            }
            50 => {
                strings(rest, s);
                return;
            }
            _ => break,
        }
    }
    l4(proto, tail(payload, off), s);
}

fn l4(proto: u8, d: &[u8], s: &mut Sink) {
    match proto {
        6 => tcp(d, s),
        17 => udp(d, s),
        1 | 58 => {
            let name = if proto == 1 { "icmp" } else { "icmpv6" };
            if d.len() >= 2 {
                s.line(format_args!("{name} type={} code={}", d[0], d[1]));
                strings(tail(d, 4), s);
            } else {
                strings(d, s);
            }
        }
        _ => {
            s.line(format_args!("l4 proto={proto} len={}", d.len()));
            strings(d, s);
        }
    }
}

fn tcp_flags(f: u8) -> String {
    const NAMES: [&str; 8] = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
    let on: Vec<&str> = (0..8)
        .filter(|b| f & (1 << b) != 0)
        .map(|b| NAMES[b])
        .collect();
    if on.is_empty() {
        "-".into()
    } else {
        on.join(",")
    }
}

fn tcp(d: &[u8], s: &mut Sink) {
    if d.len() < 20 {
        s.text("# WARNING: short TCP header");
        strings(d, s);
        return;
    }
    let (sport, dport) = (u16_at(d, 0), u16_at(d, 2));
    s.line(format_args!(
        "tcp {sport} -> {dport} flags={} len={}",
        tcp_flags(d[13]),
        d.len()
    ));
    let ofs = (usize::from(d[12] >> 4) * 4).max(20);
    let payload = d.get(ofs..).unwrap_or(&[]);
    if sport == 53 || dport == 53 {
        dns(payload, true, s);
    } else {
        strings(payload, s);
    }
}

fn udp(d: &[u8], s: &mut Sink) {
    if d.len() < 8 {
        s.text("# WARNING: short UDP header");
        strings(d, s);
        return;
    }
    let (sport, dport) = (u16_at(d, 0), u16_at(d, 2));
    s.line(format_args!("udp {sport} -> {dport} len={}", u16_at(d, 4)));
    let payload = &d[8..];
    if sport == 53 || dport == 53 {
        dns(payload, false, s);
    } else if matches!(sport, 319 | 320) || matches!(dport, 319 | 320) {
        ptp(payload, s);
    } else {
        strings(payload, s);
    }
}

// ---------------------------------------------------------------- DNS

fn dns_type(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        _ => t.to_string(),
    }
}

/// A DNS name at `off`, and the offset just after it in the record stream. Pointers are
/// followed at most `MAX_DNS_JUMPS` times and the name stops past `MAX_DNS_NAME` bytes,
/// so a loop or a pointer chain ends quickly. A label byte that is not printable ASCII
/// (or is a space) is written as U+FFFD, so a name is always one run of text with no
/// space or line break in it (the engine reads it back as one hostname).
pub fn dns_name(msg: &[u8], off: usize) -> (String, usize) {
    let mut name = String::new();
    let mut pos = off;
    let mut next: Option<usize> = None;
    let (mut jumps, mut len) = (0usize, 0usize);
    let mut first = true;
    while let Some(&l) = msg.get(pos) {
        let l = usize::from(l);
        if l == 0 {
            pos += 1;
            next.get_or_insert(pos);
            break;
        }
        if l & 0xc0 == 0xc0 {
            let Some(&lo) = msg.get(pos + 1) else {
                break;
            };
            next.get_or_insert(pos + 2);
            jumps += 1;
            if jumps > MAX_DNS_JUMPS {
                break;
            }
            pos = ((l & 0x3f) << 8) | usize::from(lo);
            continue;
        }
        pos += 1;
        let Some(label) = msg.get(pos..pos + l) else {
            break;
        };
        if !first {
            name.push('.');
        }
        first = false;
        for &b in label {
            if (0x21..=0x7e).contains(&b) {
                name.push(char::from(b));
            } else {
                name.push('\u{FFFD}');
            }
        }
        pos += l;
        len += l + 1;
        if len > MAX_DNS_NAME {
            break;
        }
    }
    (name, next.unwrap_or(pos))
}

fn shown(name: &str) -> &str {
    if name.is_empty() { "." } else { name }
}

fn dns(payload: &[u8], over_tcp: bool, s: &mut Sink) {
    let msg = if over_tcp && payload.len() >= 2 {
        &payload[2..]
    } else {
        payload
    };
    if msg.len() < 12 {
        strings(payload, s);
        return;
    }
    let qd = usize::from(u16_at(msg, 4));
    let an = usize::from(u16_at(msg, 6));
    let mut off = 12;
    for _ in 0..qd.min(MAX_DNS_QUESTIONS) {
        let (name, o) = dns_name(msg, off);
        if o + 4 > msg.len() {
            return;
        }
        s.line(format_args!(
            "dns query {} type={}",
            shown(&name),
            dns_type(u16_at(msg, o))
        ));
        off = o + 4;
    }
    for _ in 0..an.min(MAX_DNS_ANSWERS) {
        let (name, o) = dns_name(msg, off);
        if o + 10 > msg.len() {
            return;
        }
        let atype = u16_at(msg, o);
        let rdlen = usize::from(u16_at(msg, o + 8));
        let rd = o + 10;
        let rdata = msg.get(rd..rd + rdlen);
        let name = shown(&name);
        match (atype, rdlen, rdata) {
            (1, 4, Some(r)) => s.line(format_args!("dns answer {name} A {}", fmt::ipv4(r))),
            (28, 16, r) => {
                let addr = r.map_or_else(|| "invalid-ipv6".into(), |r| ipv6_text(r, 0));
                s.line(format_args!("dns answer {name} AAAA {addr}"));
            }
            (2 | 5 | 12, _, _) => {
                let (target, _) = dns_name(msg, rd);
                s.line(format_args!(
                    "dns answer {name} {} {}",
                    dns_type(atype),
                    shown(&target)
                ));
            }
            _ => s.line(format_args!("dns answer {name} type={}", dns_type(atype))),
        }
        off = rd + rdlen;
    }
}

// ---------------------------------------------------------------- PTP

/// A clock or grandmaster identity: one derived from a MAC (`ff:fe` or `ff:ff` in the
/// middle) is written as that MAC, so it gets the device's MAC token (I-104); any other
/// is written as eight hex pairs, the clock-identity shape.
fn ptp_identity(label: &str, b: &[u8]) -> String {
    if b.len() >= 8 && matches!(&b[3..5], [0xff, 0xfe] | [0xff, 0xff]) {
        let m = [b[0], b[1], b[2], b[5], b[6], b[7]];
        format!("{label} mac={} eui64", fmt::mac(&m))
    } else {
        format!("{label} {}", fmt::mac(&b[..b.len().min(8)]))
    }
}

/// PTP over UDP 319 and 320 or Ethernet type 0x88F7; version 2, or version 1.
fn ptp(p: &[u8], s: &mut Sink) {
    if p.len() >= 2 && p[1] & 0x0f == 2 {
        ptp_v2(p, s);
    } else if p.len() >= 2 && u16_at(p, 0) == 1 {
        ptp_v1(p, s);
    } else {
        strings(p, s);
    }
}

fn ptp_v2(p: &[u8], s: &mut Sink) {
    if p.len() < 34 {
        strings(p, s);
        return;
    }
    let t = p[0] & 0x0f;
    let name = match t {
        0x0 => "sync".to_string(),
        0x1 => "delay_req".into(),
        0x2 => "pdelay_req".into(),
        0x3 => "pdelay_resp".into(),
        0x8 => "follow_up".into(),
        0x9 => "delay_resp".into(),
        0xa => "pdelay_resp_follow_up".into(),
        0xb => "announce".into(),
        0xc => "signaling".into(),
        0xd => "management".into(),
        _ => format!("type{t}"),
    };
    let mut line = format!(
        "ptp v2 {name} dom={} seq={} {} port={}",
        p[4],
        u16_at(p, 30),
        ptp_identity("clockid", &p[20..28]),
        u16_at(p, 28)
    );
    if t == 0xb && p.len() >= 64 {
        let _ = write!(
            line,
            " prio1={} prio2={} {} steps={} tsrc=0x{:02x} utcoff={}",
            p[47],
            p[52],
            ptp_identity("gm", &p[53..61]),
            u16_at(p, 61),
            p[63],
            u16_at(p, 44) as i16
        );
    } else if matches!(t, 0x0..=0x3 | 0x8 | 0x9) && p.len() >= 44 {
        let secs = (u64::from(u16_at(p, 34)) << 32) | u64::from(u32_at(p, 36));
        let _ = write!(line, " origin_ts={secs}.{:09}", u32_at(p, 40));
    }
    s.text(&line);
}

fn ptp_v1(p: &[u8], s: &mut Sink) {
    if p.len() < 34 {
        strings(p, s);
        return;
    }
    let control = p[32];
    let kind = match control {
        0 => "sync".to_string(),
        1 => "delay_req".into(),
        2 => "follow_up".into(),
        3 => "delay_resp".into(),
        4 => "management".into(),
        c => format!("control{c}"),
    };
    let dom: String = p[4..20]
        .iter()
        .filter(|&&c| (0x20..=0x7e).contains(&c))
        .map(|&c| char::from(c))
        .collect();
    s.line(format_args!(
        "ptp v1 {kind} uuid mac={} seq={} dom={dom}",
        fmt::mac(&p[22..28]),
        u16_at(p, 30)
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(f: impl FnOnce(&mut Sink), truncated: bool) -> String {
        let mut out = String::new();
        let mut s = Sink {
            out: &mut out,
            truncated,
        };
        f(&mut s);
        out
    }

    #[test]
    fn payload_runs_follow_the_rules() {
        let out = run(|s| strings(b"\x00ok\x00word\x01longer text", s), false);
        assert_eq!(out, "payload \"word\"\npayload \"longer text\"\n");
        // the last run of a packet cut at capture is dropped
        let out = run(|s| strings(b"\x00word\x01cut-off-val", s), true);
        assert_eq!(out, "payload \"word\"\n");
        // a run past the cap is dropped whole, a later short one still fits
        let mut d = vec![b'A'; 4000];
        d.push(0);
        d.extend(vec![b'B'; 200]);
        d.push(0);
        d.extend(b"tail");
        let out = run(|s| strings(&d, s), false);
        assert!(out.contains(&"A".repeat(4000)));
        assert!(!out.contains("BBBB"));
        assert!(out.contains("payload \"tail\""));
        assert!(out.ends_with("# note: payload strings truncated at 4096 chars\n"));
    }

    #[test]
    fn dns_loops_and_long_names_end() {
        // a question name that points at itself
        let mut m = vec![0, 7, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend([0xc0, 0x0c, 0, 1, 0, 1]);
        let (name, next) = dns_name(&m, 12);
        assert_eq!((name.as_str(), next), ("", 14));
        // a label then a pointer back to it: the name stops past 255 bytes
        let mut m = vec![0u8; 12];
        m.push(10);
        m.extend(b"abcdefghij");
        m.extend([0xc0, 12]);
        let (name, _) = dns_name(&m, 12);
        assert!(name.len() <= 300 && name.starts_with("abcdefghij.abcdefghij"));
        // bytes that are not printable become U+FFFD, so the name has no space
        let m = [3, b'a', b' ', 0x80, 0];
        assert_eq!(dns_name(&m, 0).0, "a\u{FFFD}\u{FFFD}");
    }

    #[test]
    fn extension_headers_are_walked_and_bounded() {
        let mut ip = vec![0x60, 0, 0, 0, 0, 0, 0, 64];
        ip.extend([0u8; 32]);
        // hop-by-hop then destination options then UDP 53 with a short payload
        let mut ext = vec![60, 0, 1, 4, 0, 0, 0, 0, 17, 0, 1, 4, 0, 0, 0, 0];
        ext.extend([0x9c, 0x45, 0, 53, 0, 8, 0, 0]);
        let mut pkt = ip.clone();
        pkt[4..6].copy_from_slice(&(ext.len() as u16).to_be_bytes());
        pkt.extend(&ext);
        let out = run(|s| ipv6(&pkt, s), false);
        assert_eq!(out.matches("# note: IPv6 extension header").count(), 2);
        assert!(out.contains("udp 40005 -> 53 len=8"));
        // a chain of nine hop-by-hop headers stops after eight
        let mut chain = Vec::new();
        for _ in 0..9 {
            chain.extend([0, 0, 1, 4, 0, 0, 0, 0]);
        }
        let mut pkt = ip.clone();
        pkt[4..6].copy_from_slice(&(chain.len() as u16).to_be_bytes());
        pkt.extend(&chain);
        let out = run(|s| ipv6(&pkt, s), false);
        assert_eq!(out.matches("# note: IPv6 extension header").count(), 8);
        // a later fragment stops the walk and its bytes are only printable text
        let mut frag = vec![17, 0, 0, 8, 0, 0, 0, 1];
        frag.extend(b"\x00printable run\x00");
        let mut pkt = ip;
        pkt[4..6].copy_from_slice(&(frag.len() as u16).to_be_bytes());
        pkt[6] = 44;
        pkt.extend(&frag);
        let out = run(|s| ipv6(&pkt, s), false);
        assert!(out.ends_with("# note: IPv6 extension header 44\npayload \"printable run\"\n"));
    }

    #[test]
    fn malformed_packets_never_panic() {
        // every prefix of a few packets, at every link type
        let mut eth = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x81, 0, 0, 10, 0x08, 0];
        eth.extend([
            0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ]);
        eth.extend([
            0, 53, 0, 53, 0, 20, 0, 0, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0,
        ]);
        for link in [0, 1, 101, 113, 228, 229, 276, 147] {
            for n in 0..eth.len() {
                let _ = run(|s| packet(link, &eth[..n], s), n % 2 == 0);
            }
        }
        let mut ptp = vec![0x0b, 0x02];
        ptp.extend([0u8; 70]);
        for n in 0..ptp.len() {
            let _ = run(|s| l3(0x88f7, &ptp[..n], s), false);
        }
    }
}
