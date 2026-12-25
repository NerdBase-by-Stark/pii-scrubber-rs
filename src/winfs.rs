//! Windows file system rules (chunk C7): the sensitive folder locked to the current
//! user with `icacls` (spec 12.3), and paths shown without the `\\?\` prefix that
//! `canonicalize` adds (spec 15).
//!
//! `icacls` is one of the two programs the tool may start (spec 1.2). It is run by its
//! full path under the Windows folder, so a file named `icacls.exe` beside the program
//! or in the working folder is never run in its place.

#[cfg(windows)]
use std::io;
#[cfg(windows)]
use std::path::{Path, PathBuf};

/// The process creation flag that starts a console program without a console window.
/// The window program of C8 has no console, so without it every `icacls` start would
/// flash a console window; for the console programs it changes nothing.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Restrict `path` to the current user, inheritance removed, with the same `icacls`
/// command the Python edition runs: `/inheritance:r /grant:r <user>:(OI)(CI)F` for a
/// folder, so every file created in it inherits the rule. For a file moved into the
/// zone (a quarantined output) the grant is `<user>:F`, because a moved file keeps the
/// access list it had and does not inherit its new folder's.
#[cfg(windows)]
pub fn lock_to_user(path: &Path, folder: bool) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    let user = account(
        std::env::var("USERDOMAIN").ok().as_deref(),
        std::env::var("USERNAME").ok().as_deref(),
    )
    .ok_or_else(|| {
        io::Error::other("the current user's name is not known (USERNAME is not set)")
    })?;
    let windir = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let status = Command::new(windir.join("System32").join("icacls.exe"))
        .arg(arg_path(path))
        .args(icacls_args(&user, folder))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("icacls failed ({status})")))
    }
}

/// The account to grant: `DOMAIN\name` when the domain is known (a local account's
/// domain is the computer's name), so a domain or cloud account is never
/// confused with a local account of the same name; the bare name otherwise.
#[cfg(any(windows, test))]
fn account(domain: Option<&str>, name: Option<&str>) -> Option<String> {
    let name = name.filter(|n| !n.is_empty())?;
    Some(match domain.filter(|d| !d.is_empty()) {
        Some(d) => format!("{d}\\{name}"),
        None => name.to_string(),
    })
}

/// The arguments after the path.
#[cfg(any(windows, test))]
fn icacls_args(user: &str, folder: bool) -> [String; 3] {
    let rights = if folder { "(OI)(CI)F" } else { "F" };
    [
        "/inheritance:r".to_string(),
        "/grant:r".to_string(),
        format!("{user}:{rights}"),
    ]
}

/// The path as `icacls` is given it: in the `\\?\` form when it is too long for the
/// classic limit (a folder path may have at most 247 characters), as it is otherwise.
#[cfg(windows)]
fn arg_path(path: &Path) -> std::ffi::OsString {
    use std::os::windows::ffi::OsStrExt;
    let s = path.as_os_str();
    let backslash = u16::from(b'\\');
    let long = path.is_absolute()
        && s.encode_wide().count() >= 248
        && !s.encode_wide().take(2).eq([backslash; 2]);
    if !long {
        return s.to_os_string();
    }
    let mut out = std::ffi::OsString::from(r"\\?\");
    out.push(s);
    out
}

/// A resolved path as the user would write it: `\\?\C:\x` as `C:\x` and
/// `\\?\UNC\server\share\x` as `\\server\share\x`, when that names the same place.
/// The standard library adds the prefix back by itself where a path is long, so the
/// shorter form is safe to use everywhere.
#[cfg(windows)]
pub fn simplify(p: PathBuf) -> PathBuf {
    match p.to_str().and_then(strip_verbatim) {
        Some(s) => PathBuf::from(s),
        None => p,
    }
}

/// `strip_verbatim(r"\\?\C:\work\src") == Some(r"C:\work\src")`. `None` when the path
/// has no such prefix, or when a part of it would be read differently without it (a
/// device name, a trailing dot or space, a character Windows refuses, `.` or `..`).
#[cfg(any(windows, test))]
fn strip_verbatim(s: &str) -> Option<String> {
    let rest = s.strip_prefix(r"\\?\")?;
    let (head, parts) = if let Some(unc) = rest.strip_prefix(r"UNC\") {
        ("\\\\", unc)
    } else {
        let b = rest.as_bytes();
        if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
            return None;
        }
        match b.get(2) {
            None => return Some(rest.to_string()),
            Some(b'\\') => {}
            Some(_) => return None,
        }
        ("", &rest[3..])
    };
    let root = head.is_empty() && parts.is_empty();
    let ok = root || parts.split('\\').all(plain_part);
    ok.then(|| {
        format!(
            "{head}{tail}",
            tail = if head.is_empty() { rest } else { parts }
        )
    })
}

#[cfg(any(windows, test))]
fn plain_part(part: &str) -> bool {
    part != "." && part != ".." && crate::osname::windows_name_ok(part.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_verbatim_prefix_is_dropped_when_the_path_means_the_same() {
        assert_eq!(
            strip_verbatim(r"\\?\C:\work\src").as_deref(),
            Some(r"C:\work\src")
        );
        assert_eq!(strip_verbatim(r"\\?\C:\").as_deref(), Some(r"C:\"));
        assert_eq!(strip_verbatim(r"\\?\d:").as_deref(), Some(r"d:"));
        assert_eq!(
            strip_verbatim("\\\\?\\C:\\caf\u{e9} folder\\na\u{ef}ve").as_deref(),
            Some("C:\\caf\u{e9} folder\\na\u{ef}ve")
        );
        assert_eq!(
            strip_verbatim(r"\\?\UNC\server\share\dir").as_deref(),
            Some(r"\\server\share\dir")
        );
    }

    #[test]
    fn the_verbatim_prefix_stays_when_a_part_would_change_without_it() {
        for keep in [
            r"\\?\C:\work\trailing.",
            r"\\?\C:\work\trailing \x",
            r"\\?\C:\work\CON",
            r"\\?\C:\work\nul.txt\x",
            r"\\?\C:\a\..\b",
            r"\\?\C:\a\.\b",
            r"\\?\C:\a\\b",
            r"\\?\Volume{0000}\x",
            r"\\?\GLOBALROOT\Device\x",
            r"\\?\UNC\server\\x",
            r"C:\already\plain",
            r"\\server\share",
        ] {
            assert_eq!(strip_verbatim(keep), None, "{keep}");
        }
    }

    #[test]
    fn icacls_gets_the_python_editions_grant() {
        assert_eq!(
            icacls_args("PC\\someone", true),
            ["/inheritance:r", "/grant:r", "PC\\someone:(OI)(CI)F"]
        );
        assert_eq!(icacls_args("someone", false)[2], "someone:F");
    }

    /// Runs only on Windows (`cargo test` there, or the cross-built test program).
    #[cfg(windows)]
    #[test]
    fn a_locked_folder_keeps_no_inherited_rule_and_a_resolved_path_has_no_prefix() {
        let d = std::env::temp_dir().join(format!("piiscrub-c7-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        lock_to_user(&d, true).unwrap();
        std::fs::write(d.join("inside.txt"), b"x").unwrap();
        let windir = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap();
        let out = std::process::Command::new(windir.join("System32").join("icacls.exe"))
            .arg(&d)
            .output()
            .unwrap();
        // icacls marks an inherited rule `(I)`; after the lock the folder has none
        assert!(out.status.success());
        assert!(!String::from_utf8_lossy(&out.stdout).contains("(I)"));
        let resolved = crate::fsutil::resolve(&d).unwrap();
        assert!(!resolved.to_string_lossy().starts_with(r"\\?\"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_account_is_named_with_its_domain_when_known() {
        assert_eq!(
            account(Some("PC"), Some("someone")).as_deref(),
            Some("PC\\someone")
        );
        assert_eq!(account(None, Some("someone")).as_deref(), Some("someone"));
        assert_eq!(
            account(Some(""), Some("someone")).as_deref(),
            Some("someone")
        );
        assert_eq!(account(Some("PC"), None), None);
        assert_eq!(account(Some("PC"), Some("")), None);
    }
}
