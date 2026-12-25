//! Text forms written into a capture derivative: addresses, packet times and Python's
//! float notation. The wording follows the Python baseline's output (spec 0.2, 9.3).

use std::fmt::Write;

/// A MAC (or any byte run) as lower-case hex pairs joined by `:`.
pub fn mac(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 3);
    for (i, x) in b.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// Dotted IPv4 from the first four bytes (fewer when fewer are given).
pub fn ipv4(b: &[u8]) -> String {
    let mut s = String::with_capacity(15);
    for (i, x) in b.iter().take(4).enumerate() {
        if i > 0 {
            s.push('.');
        }
        let _ = write!(s, "{x}");
    }
    s
}

/// IPv6 text as the C library's `inet_ntop` writes it on Linux (what Python's
/// `socket.inet_ntop` gives there): the longest run of two or more zero groups becomes
/// `::` (the first when two are as long), and an IPv4-compatible or IPv4-mapped address
/// ends in dotted IPv4.
pub fn ipv6(b: &[u8; 16]) -> String {
    let w: Vec<u16> = (0..8)
        .map(|i| u16::from_be_bytes([b[2 * i], b[2 * i + 1]]))
        .collect();
    // longest run of zero groups
    let (mut best, mut best_len) = (None::<usize>, 0usize);
    let mut i = 0;
    while i < 8 {
        if w[i] == 0 {
            let start = i;
            while i < 8 && w[i] == 0 {
                i += 1;
            }
            if i - start > best_len {
                best = Some(start);
                best_len = i - start;
            }
        } else {
            i += 1;
        }
    }
    if best_len < 2 {
        best = None;
    }
    let mut s = String::with_capacity(39);
    for (i, &word) in w.iter().enumerate() {
        if let Some(base) = best
            && i >= base
            && i < base + best_len
        {
            if i == base {
                s.push(':');
            }
            continue;
        }
        if i != 0 {
            s.push(':');
        }
        if i == 6 && best == Some(0) && (best_len == 6 || (best_len == 5 && w[5] == 0xffff)) {
            s.push_str(&ipv4(&b[12..16]));
            return s;
        }
        let _ = write!(s, "{word:x}");
    }
    if best.is_some_and(|base| base + best_len == 8) {
        s.push(':');
    }
    s
}

/// Seconds from 0001-01-01 to 1970-01-01, and to 10000-01-01.
const MIN_SECS: i64 = -62_135_596_800;
const END_SECS: i64 = 253_402_300_800;

/// A packet time in seconds since 1970 as Python's
/// `datetime.fromtimestamp(t, timezone.utc).isoformat()` writes it: microseconds
/// rounded half to even, left out when zero, `+00:00` at the end. A time outside
/// years 1 to 9999 is written `raw:<seconds>` in Python's float notation.
pub fn timestamp(t: f64) -> String {
    let raw = || format!("raw:{}", py_float(t));
    if !t.is_finite() {
        return raw();
    }
    let mut sec = t.trunc();
    let mut us = (t.fract() * 1e6).round_ties_even();
    if us >= 1e6 {
        us -= 1e6;
        sec += 1.0;
    } else if us < 0.0 {
        us += 1e6;
        sec -= 1.0;
    }
    if !(MIN_SECS as f64..END_SECS as f64).contains(&sec) {
        return raw();
    }
    let secs = sec as i64;
    let us = us as u32;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let mut s = format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        tod / 3600,
        tod / 60 % 60,
        tod % 60
    );
    if us != 0 {
        let _ = write!(s, ".{us:06}");
    }
    s.push_str("+00:00");
    s
}

/// Year, month and day of a day count from 1970-01-01 (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// A float as Python's `repr` writes it: the shortest digits that read back the same,
/// in fixed notation from 1e-4 up to below 1e16 (always with a fraction part), and in
/// exponent notation outside that (`1e+16`, `1.5e-05`).
pub fn py_float(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf" } else { "-inf" }.into();
    }
    if x == 0.0 {
        return if x.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    let e = format!("{:e}", x.abs());
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(|c| c.is_ascii_digit()).collect();
    let decpt = exp + 1;
    let sign = if x < 0.0 { "-" } else { "" };
    if !(-4 < decpt && decpt <= 16) {
        let mut m = digits[..1].to_string();
        if digits.len() > 1 {
            m.push('.');
            m.push_str(&digits[1..]);
        }
        let es = if exp < 0 { '-' } else { '+' };
        return format!("{sign}{m}e{es}{:02}", exp.abs());
    }
    let n = digits.len() as i32;
    let body = if decpt <= 0 {
        format!("0.{}{digits}", "0".repeat((-decpt) as usize))
    } else if decpt >= n {
        format!("{digits}{}.0", "0".repeat((decpt - n) as usize))
    } else {
        let (a, b) = digits.split_at(decpt as usize);
        format!("{a}.{b}")
    };
    format!("{sign}{body}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_follows_inet_ntop() {
        let p = |s: &str| -> [u8; 16] { s.parse::<std::net::Ipv6Addr>().unwrap().octets() };
        assert_eq!(ipv6(&p("::")), "::");
        assert_eq!(ipv6(&p("::1")), "::1");
        assert_eq!(ipv6(&p("2001:db8::1")), "2001:db8::1");
        assert_eq!(ipv6(&p("2001:db8:0:1:0:0:0:1")), "2001:db8:0:1::1");
        assert_eq!(ipv6(&p("2001:0:0:1:0:0:1:1")), "2001::1:0:0:1:1");
        assert_eq!(ipv6(&p("2001:db8:1:1:1:1:0:1")), "2001:db8:1:1:1:1:0:1");
        assert_eq!(ipv6(&p("::ffff:10.1.2.3")), "::ffff:10.1.2.3");
        assert_eq!(ipv6(&p("::10.1.2.3")), "::10.1.2.3");
        assert_eq!(ipv6(&p("fe80::")), "fe80::");
    }

    #[test]
    fn timestamps_match_python() {
        assert_eq!(
            timestamp(1_700_000_000.0 + 123.0 / 1e6),
            "2023-11-14T22:13:20.000123+00:00"
        );
        assert_eq!(timestamp(1_700_000_000.0), "2023-11-14T22:13:20+00:00");
        assert_eq!(timestamp(0.0), "1970-01-01T00:00:00+00:00");
        assert_eq!(timestamp(951_782_400.5), "2000-02-29T00:00:00.500000+00:00");
        assert_eq!(
            timestamp(4_294_967_295.999_999),
            "2106-02-07T06:28:15.999999+00:00"
        );
        // half a microsecond rounds to even
        assert_eq!(timestamp(0.000_000_5), "1970-01-01T00:00:00+00:00");
        assert_eq!(timestamp(253_402_300_799.0), "9999-12-31T23:59:59+00:00");
        assert_eq!(timestamp(253_402_300_800.0), "raw:253402300800.0");
        assert_eq!(
            timestamp(1.8446744073709552e19),
            "raw:1.8446744073709552e+19"
        );
    }

    #[test]
    fn floats_follow_python_repr() {
        assert_eq!(py_float(1e16), "1e+16");
        assert_eq!(py_float(1e15), "1000000000000000.0");
        assert_eq!(py_float(0.0001), "0.0001");
        assert_eq!(py_float(0.00001), "1e-05");
        assert_eq!(py_float(1.5e-7), "1.5e-07");
        assert_eq!(py_float(u64::MAX as f64 * 1e-6), "18446744073709.55");
        assert_eq!(py_float(2.5), "2.5");
        assert_eq!(py_float(123456789012.0), "123456789012.0");
    }
}
