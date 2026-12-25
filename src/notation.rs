//! Every notation of a MAC, IPv4 or IPv6 address in a stretch of text, for the
//! known-value rule (spec 5.4, 5.7 rule 1).
//!
//! A known address must be found in any notation wherever it stands alone, and what
//! stands before it is never a reason to miss it (audit 4 B1: `mac:00:1b:44:11:3a:b7`,
//! where a leftmost search starts at the `ac` of `mac` and never tries the span one
//! pair to the right). So this module reports every span that is a notation, starting
//! at every position: spans that overlap, and spans inside a longer run of address
//! characters, included. Whether a span stands alone is decided later, with the
//! claims, by `engine::select_known`.
//!
//! Every notation is made of hex digits, `:`, `.` and `-` (an IPv6 zone follows a
//! `%`), so the text is first split into runs of those characters; a run too short or
//! without the separator a family needs is passed over at the cost of reading it once.

/// The address a notation names: what all notations of one value share. A zone is
/// compared without regard to ASCII letter case.
#[derive(Clone, Copy, Debug)]
pub enum Addr<'t> {
    Mac([u8; 6]),
    V4([u8; 4]),
    V6([u16; 8], Option<&'t str>),
}

impl PartialEq for Addr<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Addr::Mac(a), Addr::Mac(b)) => a == b,
            (Addr::V4(a), Addr::V4(b)) => a == b,
            (Addr::V6(a, za), Addr::V6(b, zb)) => {
                a == b
                    && match (za, zb) {
                        (None, None) => true,
                        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
                        _ => false,
                    }
            }
            _ => false,
        }
    }
}

impl Addr<'_> {
    /// The family index: 0 MAC, 1 IPv4, 2 IPv6.
    pub fn family(&self) -> usize {
        match self {
            Addr::Mac(_) => 0,
            Addr::V4(_) => 1,
            Addr::V6(..) => 2,
        }
    }

    /// FNV-1a over the family and the address (a zone in lower case).
    pub fn hash(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut put = |b: u8| {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        };
        put(self.family() as u8);
        match self {
            Addr::Mac(m) => m.iter().for_each(|&b| put(b)),
            Addr::V4(o) => o.iter().for_each(|&b| put(b)),
            Addr::V6(g, zone) => {
                g.iter().flat_map(|x| x.to_be_bytes()).for_each(&mut put);
                if let Some(z) = zone {
                    put(b'%');
                    z.bytes().for_each(|b| put(b.to_ascii_lowercase()));
                }
            }
        }
        h
    }
}

/// The address a stored value of family `fam` (0 MAC, 1 IPv4, 2 IPv6) names, by the
/// same parsers the canonical forms of spec 5.4 come from.
pub fn addr_of(fam: usize, value: &str) -> Option<Addr<'_>> {
    match fam {
        0 => {
            let h = crate::canon::mac_hex(value)?;
            let mut m = [0u8; 6];
            for (i, slot) in m.iter_mut().enumerate() {
                *slot = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?;
            }
            Some(Addr::Mac(m))
        }
        1 => crate::canon::parse_ipv4(value).map(Addr::V4),
        2 => crate::canon::parse_ipv6(value).map(|(g, z)| Addr::V6(g, z)),
        _ => None,
    }
}

fn hex_val(c: u8) -> Option<u16> {
    (c as char).to_digit(16).map(|d| d as u16)
}

fn in_class(c: u8) -> bool {
    c.is_ascii_hexdigit() || matches!(c, b':' | b'.' | b'-')
}

fn zone_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Report every span of `text[from..to]` that is a notation of an address of a family
/// switched on in `fams` (MAC, IPv4, IPv6), as `emit(start, end, address)`. IPv6 zones
/// are tried up to `zone_max` characters (0: no zone).
pub fn scan(
    text: &str,
    from: usize,
    to: usize,
    fams: [bool; 3],
    zone_max: usize,
    emit: &mut dyn FnMut(usize, usize, Addr),
) {
    let b = text.as_bytes();
    let mut i = from;
    while i < to {
        if !in_class(b[i]) {
            i += 1;
            continue;
        }
        let rs = i;
        let (mut colon, mut dot) = (false, false);
        while i < to && in_class(b[i]) {
            colon |= b[i] == b':';
            dot |= b[i] == b'.';
            i += 1;
        }
        let re = i;
        let len = re - rs;
        let mac = fams[0] && len >= 12;
        let v4 = fams[1] && dot && len >= 7;
        let v6 = fams[2] && colon && len >= 2;
        if !(mac || v4 || v6) {
            continue;
        }
        for p in rs..re {
            if mac {
                mac_at(b, p, re, emit);
            }
            if v4 && b[p].is_ascii_digit() {
                v4_at(b, p, re, emit);
            }
            if v6 {
                v6_at(text, p, re, to, zone_max, emit);
            }
        }
    }
}

/// Colon or hyphen pairs, dotted quads of hex, or twelve bare hex digits at `p`.
fn mac_at(b: &[u8], p: usize, re: usize, emit: &mut dyn FnMut(usize, usize, Addr)) {
    let pair = |q: usize| Some((hex_val(b[q])? << 4 | hex_val(b[q + 1])?) as u8);
    if p + 17 <= re && matches!(b[p + 2], b':' | b'-') {
        let mut m = [0u8; 6];
        let ok = (0..6).all(|k| {
            let sep_ok = k == 5 || matches!(b[p + 3 * k + 2], b':' | b'-');
            match pair(p + 3 * k) {
                Some(v) if sep_ok => {
                    m[k] = v;
                    true
                }
                _ => false,
            }
        });
        if ok {
            emit(p, p + 17, Addr::Mac(m));
        }
    }
    let bare = |start: usize, n: usize, m: &mut [u8; 6], at: usize| -> bool {
        (0..n / 2).all(|k| match pair(start + 2 * k) {
            Some(v) => {
                m[at + k] = v;
                true
            }
            None => false,
        })
    };
    if p + 14 <= re && b[p + 4] == b'.' && b[p + 9] == b'.' {
        let mut m = [0u8; 6];
        if bare(p, 4, &mut m, 0) && bare(p + 5, 4, &mut m, 2) && bare(p + 10, 4, &mut m, 4) {
            emit(p, p + 14, Addr::Mac(m));
        }
    }
    if p + 12 <= re {
        let mut m = [0u8; 6];
        if bare(p, 12, &mut m, 0) {
            emit(p, p + 12, Addr::Mac(m));
        }
    }
}

/// Decimal digits at `q` (at most `max + 1` read): their count and value.
fn digits(b: &[u8], q: usize, re: usize, max: usize) -> (usize, u32) {
    let mut n = 0;
    let mut v = 0u32;
    while q + n < re && n <= max && b[q + n].is_ascii_digit() {
        v = v * 10 + u32::from(b[q + n] - b'0');
        n += 1;
    }
    (n, v)
}

/// Dotted quads at `p`, leading zeros allowed (spec 4.3); the last octet in each
/// length it can have.
fn v4_at(b: &[u8], p: usize, re: usize, emit: &mut dyn FnMut(usize, usize, Addr)) {
    let mut o = [0u8; 4];
    let mut q = p;
    for slot in o.iter_mut().take(3) {
        let (n, v) = digits(b, q, re, 3);
        if n == 0 || n > 3 || v > 255 || q + n >= re || b[q + n] != b'.' {
            return;
        }
        *slot = v as u8;
        q += n + 1;
    }
    let (run, _) = digits(b, q, re, 2);
    for n in 1..=run.min(3) {
        let (_, v) = digits(b, q, q + n, 3);
        if v <= 255 {
            o[3] = v as u8;
            emit(p, q + n, Addr::V4(o));
        }
    }
}

/// The dotted IPv4 tail of an IPv6 address at `q` in the strict form (no leading
/// zeros), in each length its last octet can have: `(end, first group, second group)`.
fn v4_tail(b: &[u8], q: usize, re: usize, out: &mut Vec<(usize, u16, u16)>) {
    let strict = |q: usize, n: usize| n == 1 || b[q] != b'0';
    let mut o = [0u8; 4];
    let mut at = q;
    for slot in o.iter_mut().take(3) {
        let (n, v) = digits(b, at, re, 3);
        if n == 0 || n > 3 || v > 255 || !strict(at, n) || at + n >= re || b[at + n] != b'.' {
            return;
        }
        *slot = v as u8;
        at += n + 1;
    }
    let (run, _) = digits(b, at, re, 2);
    for n in 1..=run.min(3) {
        let (_, v) = digits(b, at, at + n, 3);
        if v <= 255 && strict(at, n) {
            o[3] = v as u8;
            out.push((
                at + n,
                u16::from_be_bytes([o[0], o[1]]),
                u16::from_be_bytes([o[2], o[3]]),
            ));
        }
    }
}

/// Every IPv6 notation starting at `p` (the grammar of `canon::parse_ipv6`): groups of
/// one to four hex digits, at most one `::`, an optional dotted tail and, for zones up
/// to `zone_max` characters, an optional `%zone`. It walks forward once and reports
/// each place where the text read so far is a whole address.
fn v6_at(
    text: &str,
    p: usize,
    re: usize,
    to: usize,
    zone_max: usize,
    emit: &mut dyn FnMut(usize, usize, Addr),
) {
    let b = text.as_bytes();
    let mut g = [0u16; 8];
    let mut n = 0usize;
    // where `::` stands among the groups, once read
    let mut dc: Option<usize> = None;
    let mut q = p;
    let mut report = |end: usize, g: &[u16; 8], n: usize, dc: Option<usize>| {
        let full = match dc {
            None if n == 8 => *g,
            Some(at) if n <= 7 => {
                let mut f = [0u16; 8];
                f[..at].copy_from_slice(&g[..at]);
                f[8 - (n - at)..].copy_from_slice(&g[at..n]);
                f
            }
            _ => return,
        };
        emit(p, end, Addr::V6(full, None));
        if zone_max > 0 && end < to && b[end] == b'%' {
            let mut z = end + 1;
            while z < to && z - end <= zone_max && zone_char(b[z]) {
                z += 1;
                emit(p, z, Addr::V6(full, Some(&text[end + 1..z])));
            }
        }
    };
    if b[q] == b':' {
        if q + 1 < re && b[q + 1] == b':' {
            dc = Some(0);
            q += 2;
            report(q, &g, n, dc);
        } else {
            return;
        }
    } else if !b[q].is_ascii_hexdigit() {
        return;
    }
    let mut tails = Vec::new();
    loop {
        // a dotted tail ends the address
        let room = if dc.is_some() { 7 } else { 8 };
        if n + 2 <= room && q < re && b[q].is_ascii_digit() {
            tails.clear();
            v4_tail(b, q, re, &mut tails);
            for &(end, hi, lo) in &tails {
                let mut g2 = g;
                g2[n] = hi;
                g2[n + 1] = lo;
                report(end, &g2, n + 2, dc);
            }
        }
        let mut run = 0;
        while q + run < re && run < 5 && b[q + run].is_ascii_hexdigit() {
            run += 1;
        }
        if run == 0 || n == 8 {
            return;
        }
        let mut v = 0u16;
        for k in 0..run.min(4) {
            v = v << 4 | hex_val(b[q + k]).expect("hex digit");
            g[n] = v;
            report(q + k + 1, &g, n + 1, dc);
        }
        if run > 4 {
            return;
        }
        n += 1;
        q += run;
        if q >= re || b[q] != b':' || n == 8 {
            return;
        }
        if q + 1 < re && b[q + 1] == b':' {
            if dc.is_some() {
                return;
            }
            dc = Some(n);
            q += 2;
            report(q, &g, n, dc);
        } else {
            q += 1;
            if q >= re || !b[q].is_ascii_hexdigit() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str, zone_max: usize) -> Vec<(usize, usize, String)> {
        let mut v = Vec::new();
        scan(
            text,
            0,
            text.len(),
            [true, true, true],
            zone_max,
            &mut |s, e, a| v.push((s, e, format!("{a:?}"))),
        );
        v
    }

    fn spans(text: &str) -> Vec<&str> {
        let mut v: Vec<&str> = all(text, 8)
            .into_iter()
            .map(|(s, e, _)| &text[s..e])
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    #[test]
    fn a_notation_after_a_colon_or_inside_a_longer_run_is_found() {
        // audit 4 B1: the leftmost search began at `ac` of `mac`
        assert!(spans("mac:00:1b:44:11:3a:b7").contains(&"00:1b:44:11:3a:b7"));
        assert!(spans("smac:00-1B-44-11-3A-B7").contains(&"00-1B-44-11-3A-B7"));
        assert!(spans("from:fe80::1ff:fe23:4567:890a").contains(&"fe80::1ff:fe23:4567:890a"));
        assert!(spans("addr:2001:DB8:0:0::1").contains(&"2001:DB8:0:0::1"));
        assert!(spans("x::2001:db8::1").contains(&"2001:db8::1"));
        assert!(spans("port 5.010.009.008.007").contains(&"010.009.008.007"));
        assert!(spans("ab:001b.4411.3ab7").contains(&"001b.4411.3ab7"));
        assert!(spans("id:a001b44113ab7").contains(&"001b44113ab7"));
        assert!(spans("v:::ffff:10.9.8.7").contains(&"::ffff:10.9.8.7"));
        assert!(spans("fe80::1%eth0 up").contains(&"fe80::1%eth0"));
    }

    /// Every substring of `text` the reference parser accepts is reported with the
    /// same address, and every report is accepted by it.
    fn agrees_with_the_parsers(text: &str) {
        let got = all(text, 8);
        let b = text.as_bytes();
        for s in 0..text.len() {
            for e in s + 1..=text.len() {
                let sub = &text[s..e];
                let want: Vec<String> = (0..3)
                    .filter_map(|f| {
                        let a = addr_of(f, sub)?;
                        // the four MAC shapes only; IPv6 zones of word characters only
                        let shaped = match f {
                            0 => {
                                let n = sub.len();
                                n == 12
                                    || (n == 14 && b[s + 4] == b'.' && b[s + 9] == b'.')
                                    || (n == 17
                                        && (0..5).all(|k| matches!(b[s + 3 * k + 2], b':' | b'-')))
                            }
                            2 => match sub.split_once('%') {
                                Some((_, z)) => z.len() <= 8 && z.bytes().all(zone_char),
                                None => true,
                            },
                            _ => true,
                        };
                        shaped.then(|| format!("{a:?}"))
                    })
                    .collect();
                let mut have: Vec<String> = got
                    .iter()
                    .filter(|(gs, ge, _)| *gs == s && *ge == e)
                    .map(|x| x.2.clone())
                    .collect();
                have.sort_unstable();
                have.dedup();
                let mut want = want;
                want.sort_unstable();
                assert_eq!(have, want, "{text:?} at {s}..{e} ({sub:?})");
            }
        }
    }

    #[test]
    fn every_notation_the_parsers_accept_is_reported_and_nothing_else() {
        for t in [
            "mac:00:1b:44:11:3a:b7:99 00-1B-44-11-3A-B7.",
            "001b.4411.3ab7 a001b44113ab7f",
            "from:fe80::1ff:fe23:4567:890a::1",
            "2001:db8:0:0:0:0:0:1 2001:DB8::1:2:3:4:5:6",
            "1:2:3:4:5:6:7:8:9 ::ffff:10.9.8.7 ::ffff:010.9.8.7",
            "0:0:0:0:0:ffff:192.168.1.255x",
            "5.010.009.008.007 255.256.1.1 1.2.3.4.5",
            "fe80::1%eth0_1:2 ::1%Z",
            "::: 1::2::3 a:b:c:d:e:f:a:b",
        ] {
            agrees_with_the_parsers(t);
        }
    }

    #[test]
    fn a_seeded_mix_of_address_characters_agrees_with_the_parsers() {
        let alphabet = b"0123456789abcdefABCDEF:::...--%gx_ ";
        let mut seed: u64 = 0x5eed_1234;
        for _ in 0..300 {
            let mut s = String::new();
            for _ in 0..28 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                s.push(alphabet[(seed % alphabet.len() as u64) as usize] as char);
            }
            agrees_with_the_parsers(&s);
        }
    }
}
