//! File names as the operating system holds them (chunk C7, spec 8.5 and 15).
//!
//! Inside the tool a name part is a byte string. On Unix it is the raw bytes of the
//! name. On Windows a name is UTF-16 and may hold a lone surrogate, as Python's `str`
//! can; it is held as WTF-8 (a lone surrogate in its three-byte form), so every name
//! survives the round trip and two names never share one byte string. The map records
//! such a name with the surrogate itself, as the Python edition on Windows does
//! (`PyStr::from_os_bytes`).
//!
//! Each platform also has its own rule for which names it can hold: a name part
//! that the platform cannot hold is withheld with reason `name` (spec 8.5).

use std::ffi::{OsStr, OsString};

use crate::names::NAME_MAX;

/// The bytes the tool works with for one name part.
#[cfg(unix)]
pub fn to_bytes(s: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().to_vec()
}

/// The name part for the bytes the tool works with.
#[cfg(unix)]
pub fn from_bytes(b: &[u8]) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(b.to_vec())
}

#[cfg(windows)]
pub fn to_bytes(s: &OsStr) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    units_to_bytes(s.encode_wide())
}

#[cfg(windows)]
pub fn from_bytes(b: &[u8]) -> OsString {
    use std::os::windows::ffi::OsStringExt;
    OsString::from_wide(&bytes_to_units(b))
}

#[cfg(not(any(unix, windows)))]
pub fn to_bytes(s: &OsStr) -> Vec<u8> {
    s.to_string_lossy().into_owned().into_bytes()
}

#[cfg(not(any(unix, windows)))]
pub fn from_bytes(b: &[u8]) -> OsString {
    String::from_utf8_lossy(b).into_owned().into()
}

/// True when a name part can be written on this platform: not too long, and (on
/// Windows) not a reserved device name, not ending in a dot or space and holding none
/// of the characters Windows refuses. A part that does not fit is withheld as `name`.
pub fn fits(part: &[u8]) -> bool {
    name_len(part) <= NAME_MAX && legal_here(part)
}

/// True when a restored or rewritten part of an archive member's name is short enough to
/// keep. Such a name is written into an archive, not to this platform's file system, so
/// only its length counts, in bytes on every platform: the archive comes out the same
/// everywhere (spec 15).
pub fn fits_member(part: &[u8]) -> bool {
    part.len() <= NAME_MAX
}

/// The length the file system limits: bytes on Unix, UTF-16 units on Windows.
fn name_len(part: &[u8]) -> usize {
    if cfg!(windows) {
        utf16_len(part)
    } else {
        part.len()
    }
}

fn legal_here(part: &[u8]) -> bool {
    !cfg!(windows) || windows_name_ok(part)
}

/// UTF-16 units of a name held as bytes (`bytes_to_units(part).len()`, counted).
fn utf16_len(part: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < part.len() {
        let step = match crate::pystr::char_at(&part[i..]) {
            Some((c, len)) => {
                n += c.len_utf16();
                len
            }
            None => {
                // a lone surrogate in WTF-8 form, or one escaped byte: one unit each
                n += 1;
                if crate::pystr::surrogate_at(&part[i..]).is_some() {
                    3
                } else {
                    1
                }
            }
        };
        i += step;
    }
    n
}

/// Windows names (the "Naming Files" rules): no control character and none of
/// `< > : " / \ | ? *`, no trailing dot or space, and not a device name such as
/// `CON`, `NUL`, `COM1` or `LPT¹`, with or without an extension.
pub(crate) fn windows_name_ok(part: &[u8]) -> bool {
    if part.is_empty()
        || part.iter().any(|&b| {
            b < 0x20
                || matches!(
                    b,
                    b'<' | b'>' | b':' | b'"' | b'/' | b'\\' | b'|' | b'?' | b'*'
                )
        })
        || matches!(part.last(), Some(b'.' | b' '))
    {
        return false;
    }
    // the device test looks at the name before its first dot, trailing spaces dropped
    let stem = part.split(|&b| b == b'.').next().unwrap_or_default();
    let stem = match stem.iter().rposition(|&b| b != b' ') {
        Some(end) => &stem[..=end],
        None => stem,
    };
    !is_device_name(stem)
}

fn is_device_name(stem: &[u8]) -> bool {
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_slice(),
        b"CON" | b"PRN" | b"AUX" | b"NUL" | b"CONIN$" | b"CONOUT$"
    ) {
        return true;
    }
    let Some(digit) = upper
        .strip_prefix(b"COM")
        .or_else(|| upper.strip_prefix(b"LPT"))
    else {
        return false;
    };
    // a digit 0 to 9, or a superscript one, two or three
    matches!(
        digit,
        [b'0'..=b'9'] | [0xC2, 0xB9] | [0xC2, 0xB2] | [0xC2, 0xB3]
    )
}

/// UTF-16 units to the bytes the tool works with (module note).
#[cfg(any(windows, test))]
fn units_to_bytes(units: impl IntoIterator<Item = u16>) -> Vec<u8> {
    let mut out = Vec::new();
    for r in char::decode_utf16(units) {
        match r {
            Ok(c) => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
            Err(e) => crate::pystr::push_code_point(&mut out, u32::from(e.unpaired_surrogate())),
        }
    }
    out
}

/// The bytes the tool works with back to UTF-16 units: UTF-8 as itself, a lone
/// surrogate in WTF-8 form as that surrogate, and any other byte that is not UTF-8 as
/// U+DC00 plus the byte (Python's `surrogateescape`).
#[cfg(any(windows, test))]
fn bytes_to_units(b: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let rest = &b[i..];
        if let Some((c, len)) = crate::pystr::char_at(rest) {
            let mut buf = [0u16; 2];
            out.extend_from_slice(c.encode_utf16(&mut buf));
            i += len;
        } else if let Some(u) = crate::pystr::surrogate_at(rest) {
            out.push(u);
            i += 3;
        } else {
            out.push(0xDC00 + u16::from(rest[0]));
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_names_refuse_devices_bad_characters_and_trailing_dots() {
        for bad in [
            "CON",
            "con",
            "Con.txt",
            "NUL.tar.gz",
            "aux .log",
            "COM1",
            "lpt9.x",
            "COM0",
            "LPT\u{b9}",
            "com\u{b3}.txt",
            "CONIN$",
            "conout$.log",
            "a:b.log",
            "x?.txt",
            "a*b",
            "a<b",
            "a>b",
            "a|b",
            "a\"b",
            "a\\b",
            "a/b",
            "tab\there",
            "trailing.",
            "trailing ",
            ".",
            "..",
            "",
        ] {
            assert!(
                !windows_name_ok(bad.as_bytes()),
                "{bad:?} should be refused"
            );
        }
        for good in [
            "console.log",
            "CONFIG",
            "COM10",
            "LPT",
            "nul_device.txt",
            "x.CON",
            "aux-1.log",
            "{IP_1}.log",
            "caf\u{e9}.log",
            "folder with spaces",
            ".hidden",
            "COM\u{b4}",
            "na\u{ef}ve caf\u{e9} \u{e5}ngstr\u{f6}m",
        ] {
            assert!(
                windows_name_ok(good.as_bytes()),
                "{good:?} should be allowed"
            );
        }
    }

    #[test]
    fn names_round_trip_through_utf16_with_lone_surrogates() {
        let cases: Vec<Vec<u16>> = vec![
            "plain.log".encode_utf16().collect(),
            "caf\u{e9} \u{1f600}.txt".encode_utf16().collect(),
            vec![0x61, 0xD800, 0x62],
            vec![0xDC80, 0x2E, 0xDCFF],
            vec![0xDFFF, 0xD83D],
            vec![0xD83D, 0xDE00],
        ];
        for units in cases {
            let bytes = units_to_bytes(units.iter().copied());
            assert_eq!(bytes_to_units(&bytes), units, "{units:x?}");
            assert_eq!(utf16_len(&bytes), units.len(), "{units:x?}");
        }
    }

    #[test]
    fn a_lone_surrogate_is_recorded_in_the_map_as_itself() {
        let bytes = units_to_bytes([0x61, 0xD800, 0x62, 0xDCE9]);
        assert_eq!(bytes, b"a\xed\xa0\x80b\xed\xb3\xa9");
        let p = crate::pystr::PyStr::from_os_bytes_as(&bytes, true);
        assert_eq!(
            p.code_points().collect::<Vec<_>>(),
            vec![0x61, 0xD800, 0x62, 0xDCE9]
        );
        // on Linux the same bytes are six escaped bytes, as Python records them there
        assert_eq!(
            crate::pystr::PyStr::from_os_bytes_as(&bytes, false)
                .code_points()
                .count(),
            8
        );
        // three lone escape surrogates whose bytes would spell a letter stay apart
        let units = [0xDCE2, 0xDC82, 0xDCAC];
        let bytes = units_to_bytes(units);
        assert_ne!(bytes, "\u{20ac}".as_bytes());
        assert_eq!(bytes_to_units(&bytes), units);
    }

    #[test]
    fn bytes_that_are_not_utf8_come_back_as_python_escapes() {
        // an original restored from a map written on Linux (`to_escaped_bytes`)
        assert_eq!(
            bytes_to_units(b"x\xff\xe2\x82"),
            vec![0x78, 0xDCFF, 0xDCE2, 0xDC82]
        );
    }

    /// Runs only on Windows (`cargo test` there, or the cross-built test program).
    #[cfg(windows)]
    #[test]
    fn a_name_with_a_lone_surrogate_round_trips_through_the_file_system() {
        use std::os::windows::ffi::OsStringExt;
        let d = std::env::temp_dir().join(format!("piiscrub-c7-name-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let name = OsString::from_wide(&[0x61, 0xD800, 0x2E, 0x6C, 0x6F, 0x67]);
        std::fs::write(d.join(&name), b"x").unwrap();
        let listed = std::fs::read_dir(&d)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .file_name();
        let bytes = to_bytes(&listed);
        assert_eq!(from_bytes(&bytes), name);
        assert_eq!(std::fs::read(d.join(from_bytes(&bytes))).unwrap(), b"x");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_name_with_a_lone_surrogate_is_not_taken_for_one_with_another() {
        // Sol review of C7, finding 3: Windows keeps `a\u{D800}.log` and
        // `a\u{D801}.log` apart, so the output names must not clash either
        use std::os::windows::ffi::OsStringExt;
        let d = std::env::temp_dir().join(format!("piiscrub-c7-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for (unit, data) in [(0xD800u16, b"1"), (0xD801, b"2")] {
            let name = OsString::from_wide(&[0x61, unit, 0x2E, 0x6C, 0x6F, 0x67]);
            std::fs::write(d.join(&name), data).unwrap();
        }
        let mut listed: Vec<Vec<u8>> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| to_bytes(&e.unwrap().file_name()))
            .collect();
        listed.sort();
        assert_eq!(listed.len(), 2, "Windows took the two names for one");
        assert_ne!(
            crate::fsutil::name_key_bytes(&listed[0]),
            crate::fsutil::name_key_bytes(&listed[1])
        );
        let mut names = crate::outtree::Names::default();
        for n in &listed {
            let part = std::slice::from_ref(n);
            let (placed, moved) = names.place(part, part).unwrap();
            assert!(!moved && placed == part, "a name was given .dup");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_length_limit_counts_utf16_units_on_windows() {
        // 100 three-byte letters: 300 bytes but 100 UTF-16 units
        let wide = "\u{4e2d}".repeat(100);
        assert_eq!(utf16_len(wide.as_bytes()), 100);
        assert_eq!(utf16_len("\u{1f600}".as_bytes()), 2);
        assert_eq!(
            name_len(wide.as_bytes()),
            if cfg!(windows) { 100 } else { 300 }
        );
        assert!(fits(&[b'a'; 255]));
        assert!(!fits(&[b'a'; 256]));
    }
}
