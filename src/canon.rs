//! Canonical identity of values (spec 5.4), the well-known exemption (I-008, I-041)
//! and the address arithmetic the structured token style needs (spec 5.8).

use std::borrow::Cow;

/// Four ASCII decimal octets, leading zeros allowed up to three digits.
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v: u32 = p.parse().ok()?;
        *slot = u8::try_from(v).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Strict form, as Python's `ipaddress.IPv4Address` reads it (no leading zeros).
pub fn parse_ipv4_strict(s: &str) -> Option<[u8; 4]> {
    let o = parse_ipv4(s)?;
    if s.split('.').any(|p| p.len() > 1 && p.starts_with('0')) {
        return None;
    }
    Some(o)
}

/// An IPv6 address with an optional `%zone`. Accepts `::`, a dotted IPv4 tail and
/// groups of one to four hex digits.
pub fn parse_ipv6(s: &str) -> Option<([u16; 8], Option<&str>)> {
    let (addr, zone) = match s.split_once('%') {
        Some((a, z)) if !z.is_empty() => (a, Some(z)),
        Some(_) => return None,
        None => (s, None),
    };
    let mut groups: Vec<u16> = Vec::with_capacity(8);
    let (head, tail) = match addr.find("::") {
        Some(i) => (&addr[..i], Some(&addr[i + 2..])),
        None => (addr, None),
    };
    fn parse_part(part: &str, groups: &mut Vec<u16>, allow_v4: bool) -> Option<()> {
        if part.is_empty() {
            return Some(());
        }
        let pieces: Vec<&str> = part.split(':').collect();
        for (i, p) in pieces.iter().enumerate() {
            if allow_v4 && i == pieces.len() - 1 && p.contains('.') {
                let o = parse_ipv4_strict(p)?;
                groups.push(u16::from_be_bytes([o[0], o[1]]));
                groups.push(u16::from_be_bytes([o[2], o[3]]));
                continue;
            }
            if p.is_empty() || p.len() > 4 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            groups.push(u16::from_str_radix(p, 16).ok()?);
        }
        Some(())
    }
    match tail {
        Some(t) => {
            if t.contains("::") {
                return None;
            }
            let mut h = Vec::new();
            parse_part(head, &mut h, false)?;
            let mut tl = Vec::new();
            parse_part(t, &mut tl, true)?;
            if h.len() + tl.len() > 7 {
                return None;
            }
            groups.extend(h);
            groups.extend(std::iter::repeat_n(0, 8 - groups.len() - tl.len()));
            groups.extend(tl);
        }
        None => {
            parse_part(head, &mut groups, true)?;
            if groups.len() != 8 {
                return None;
            }
        }
    }
    let mut out = [0u16; 8];
    out.copy_from_slice(&groups);
    Some((out, zone))
}

/// Lower-case shortest form, written as Python 3.12's `ipaddress` writes it (RFC 5952
/// compression of the first longest run of two or more zero groups, hex throughout).
pub fn format_ipv6(g: &[u16; 8]) -> String {
    let (mut best, mut best_len, mut cur, mut cur_len) = (0usize, 0usize, 0usize, 0usize);
    for (i, &x) in g.iter().enumerate() {
        if x == 0 {
            if cur_len == 0 {
                cur = i;
            }
            cur_len += 1;
            if cur_len > best_len {
                best = cur;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }
    let hex = |s: &[u16]| {
        s.iter()
            .map(|x| format!("{x:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    if best_len > 1 {
        format!("{}::{}", hex(&g[..best]), hex(&g[best + best_len..]))
    } else {
        hex(g)
    }
}

/// Twelve hex digits from a MAC in colon, hyphen, dotted or bare notation.
pub fn mac_hex(s: &str) -> Option<String> {
    let h: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let seps = s
        .chars()
        .filter(|c| !c.is_ascii_hexdigit())
        .all(|c| matches!(c, ':' | '-' | '.'));
    if h.len() == 12 && seps {
        Some(h.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn mac_canonical(s: &str) -> Option<String> {
    let h = mac_hex(s)?;
    let pairs: Vec<&str> = (0..6).map(|i| &h[2 * i..2 * i + 2]).collect();
    Some(pairs.join(":"))
}

/// The canonical form of a value of `category`, or `None` for categories that keep
/// the value exactly as written. Borrowed when the value is already canonical.
pub fn canonical<'a>(category: &str, value: &'a str) -> Option<Cow<'a, str>> {
    let lower_ok = |v: &str| !v.bytes().any(|b| b.is_ascii_uppercase());
    match category {
        "mac" => {
            let colon_form = value.len() == 17
                && lower_ok(value)
                && value.bytes().enumerate().all(|(i, b)| {
                    if i % 3 == 2 {
                        b == b':'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                });
            if colon_form {
                return Some(Cow::Borrowed(value));
            }
            Some(Cow::Owned(
                mac_canonical(value).unwrap_or_else(|| value.to_ascii_lowercase()),
            ))
        }
        "ipv4" => Some(match parse_ipv4(value) {
            Some(_) if !value.split('.').any(|p| p.len() > 1 && p.starts_with('0')) => {
                Cow::Borrowed(value)
            }
            Some(o) => Cow::Owned(format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3])),
            None => Cow::Borrowed(value),
        }),
        "ipv6" => Some(match parse_ipv6(value) {
            Some((g, zone)) => {
                let mut s = format_ipv6(&g);
                if let Some(z) = zone {
                    s.push('%');
                    s.push_str(&z.to_lowercase());
                }
                if s == value {
                    Cow::Borrowed(value)
                } else {
                    Cow::Owned(s)
                }
            }
            None => Cow::Owned(value.to_lowercase()),
        }),
        "uuid" | "ptp_clockid" if lower_ok(value) && value.is_ascii() => Some(Cow::Borrowed(value)),
        "uuid" | "ptp_clockid" => Some(Cow::Owned(value.to_lowercase())),
        // a login is one identity in any letter case (R33); a credential is not
        "email" | "fqdn" | "denylist" | "host" | "login" => Some(crate::text::casefold(value)),
        _ => None,
    }
}

pub fn is_wellknown_ipv4(o: [u8; 4]) -> bool {
    let v = u32::from_be_bytes(o);
    v == 0
        || v == u32::MAX
        || o[0] == 127
        || (o[0] == 224 && o[1] == 0 && o[2] == 0)
        || (u32::from_be_bytes([224, 0, 1, 129])..=u32::from_be_bytes([224, 0, 1, 132]))
            .contains(&v)
}

pub fn is_wellknown_ipv6(g: &[u16; 8]) -> bool {
    let exact: [[u16; 8]; 7] = [
        [0; 8],
        [0, 0, 0, 0, 0, 0, 0, 1],
        [0xff02, 0, 0, 0, 0, 0, 0, 1],
        [0xff02, 0, 0, 0, 0, 0, 0, 2],
        [0xff02, 0, 0, 0, 0, 0, 0, 0xfb],
        [0xff02, 0, 0, 0, 0, 0, 1, 2],
        [0xff02, 0, 0, 0, 0, 0, 0, 0x6b],
    ];
    if exact.contains(g) {
        return true;
    }
    // ff0X::181 at any scope X
    g[0] & 0xfff0 == 0xff00 && g[1..7].iter().all(|&x| x == 0) && g[7] == 0x181
}

pub fn is_wellknown_mac(canon: &str) -> bool {
    if canon.starts_with("33:33:ff:") {
        return false;
    }
    canon == "ff:ff:ff:ff:ff:ff"
        || ["01:00:5e:", "33:33:", "01:1b:19:", "01:80:c2:"]
            .iter()
            .any(|p| canon.starts_with(p))
}

/// The well-known test on the canonical form (I-041). `value` as matched.
pub fn is_wellknown(category: &str, value: &str) -> bool {
    match category {
        "ipv4" => parse_ipv4(value).is_some_and(is_wellknown_ipv4),
        "ipv6" => parse_ipv6(value).is_some_and(|(g, _)| is_wellknown_ipv6(&g)),
        "mac" => mac_canonical(value).is_some_and(|c| is_wellknown_mac(&c)),
        _ => false,
    }
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d` in any spelling of the prefix), F6.1.
pub fn is_ipv4_mapped(g: &[u16; 8]) -> bool {
    g[..5].iter().all(|&x| x == 0) && g[5] == 0xffff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_forms() {
        assert_eq!(
            canonical("mac", "AA-BB-CC-DD-EE-0F").unwrap(),
            "aa:bb:cc:dd:ee:0f"
        );
        assert_eq!(
            canonical("mac", "aabb.ccdd.ee0f").unwrap(),
            "aa:bb:cc:dd:ee:0f"
        );
        assert_eq!(canonical("ipv4", "010.001.002.003").unwrap(), "10.1.2.3");
        assert_eq!(
            canonical("ipv6", "2001:0DB8:0:0:0:0:0:1").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(
            canonical("ipv6", "2001:db8:0:1:0:0:0:1").unwrap(),
            "2001:db8:0:1::1"
        );
        assert_eq!(
            canonical("ipv6", "::ffff:10.0.0.1").unwrap(),
            "::ffff:a00:1"
        );
        assert_eq!(canonical("ipv6", "fe80::1%ETH0").unwrap(), "fe80::1%eth0");
    }

    #[test]
    fn wellknown_on_canonical_form() {
        assert!(is_wellknown("mac", "ffff.ffff.ffff"));
        assert!(is_wellknown("ipv4", "127.000.000.001"));
        assert!(!is_wellknown("mac", "33:33:ff:00:00:01"));
        assert!(is_wellknown("ipv6", "ff05::181"));
        assert!(!is_wellknown("ipv4", "10.0.0.1"));
    }
}
