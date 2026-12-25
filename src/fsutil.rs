//! File system helpers: private creation (spec 12.2), atomic saves (spec 6.1),
//! path resolution for the containment guards (spec 12.1), and a writer that
//! turns the file-size limit into an ordinary error (spec 13).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// The soft limit of this process on the line `name` of `/proc/self/limits`, which is
/// read so that no unsafe code is needed; `None` where there is no limit or no such file.
fn soft_limit(name: &str) -> Option<u64> {
    let text = fs::read_to_string("/proc/self/limits").ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix(name))?;
    line.split_whitespace().next()?.parse().ok()
}

/// The soft file-size limit of this process, if any: a write that would cross the
/// limit is refused here, before the kernel could raise its signal (spec 13).
fn fsize_limit() -> Option<u64> {
    static LIMIT: OnceLock<Option<u64>> = OnceLock::new();
    *LIMIT.get_or_init(|| soft_limit("Max file size"))
}

/// How many more files this process may open at a time; `None` where the system sets no
/// such limit (Windows). A Linux process that cannot find out has none to spare: the
/// usual reason is that it can open no file.
pub fn files_left() -> Option<u64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    // what is open now counts too, whoever opened it; the listing itself is one more
    let open = fs::read_dir("/proc/self/fd").map_or(u64::MAX, |d| d.count() as u64);
    Some(soft_limit("Max open files").map_or(0, |most| most.saturating_sub(open)))
}

/// A file whose writes stop with an error at the file-size limit.
pub struct Guarded {
    file: File,
    pos: u64,
    limit: Option<u64>,
}

impl Guarded {
    fn new(file: File, pos: u64) -> Self {
        Guarded {
            file,
            pos,
            limit: fsize_limit(),
        }
    }

    pub fn sync(&mut self) -> io::Result<()> {
        self.file.sync_all()
    }
}

/// A repack's writer moves back to fill in sizes (zip); the limit still counts from
/// the position written at.
impl Seek for Guarded {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let p = self.file.seek(pos)?;
        self.pos = p;
        Ok(p)
    }
}

impl Write for Guarded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(limit) = self.limit
            && self.pos + buf.len() as u64 > limit
        {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "file size limit reached",
            ));
        }
        let n = self.file.write(buf)?;
        self.pos += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// The mode an ordinary new file gets (0666 less the process's umask). Read from
/// `/proc/self/status` so no unsafe code is needed; 0644 where that cannot be read.
fn normal_mode() -> u32 {
    static MODE: OnceLock<u32> = OnceLock::new();
    *MODE.get_or_init(|| {
        let umask = fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|t| {
                let line = t.lines().find(|l| l.starts_with("Umask:"))?.to_string();
                u32::from_str_radix(line["Umask:".len()..].trim(), 8).ok()
            })
            .unwrap_or(0o022);
        0o666 & !umask
    })
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_p: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// Make a folder private to the current user: mode 0700 on Unix (spec 12.2); on
/// Windows its access list is the current user's alone, inheritance removed (12.3).
#[cfg(unix)]
fn lock_dir(dir: &Path) -> io::Result<()> {
    set_mode(dir, 0o700)
}

#[cfg(windows)]
fn lock_dir(dir: &Path) -> io::Result<()> {
    crate::winfs::lock_to_user(dir, true)
}

#[cfg(not(any(unix, windows)))]
fn lock_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Make a file that was moved into the sensitive zone private to the current user:
/// 0600 on Unix; on Windows its own access list, because a moved file keeps the one
/// it had and does not inherit its new folder's (spec 12.3).
pub fn private_file(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        crate::winfs::lock_to_user(path, false)
    }
    #[cfg(not(windows))]
    {
        set_mode(path, 0o600)
    }
}

/// Create `dir` (and missing parents) private to the user; an existing folder is made
/// private too. Returns a warning when it could not be made private (spec 7.5, F1.3,
/// 12.3).
pub fn private_dir(dir: &Path) -> io::Result<Option<String>> {
    if !dir.is_dir() {
        let mut b = fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(dir)?;
    }
    Ok(match lock_dir(dir) {
        Ok(()) => None,
        Err(e) => Some(format!(
            "could not make {} private to the current user ({e}); protect it by hand",
            dir.display()
        )),
    })
}

/// Create `dir` (and missing parents) inside a folder already made private with
/// `private_dir`: 0700 on Unix. On Windows the new folders inherit that folder's
/// user-only rule, so `icacls` is not run again for each one.
pub fn private_subdir(dir: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        fs::create_dir_all(dir)
    }
    #[cfg(not(windows))]
    {
        private_dir(dir).map(|_| ())
    }
}

fn open_new(path: &Path, private: bool, append: bool) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create(true);
    if append {
        o.append(true);
    } else {
        o.truncate(true);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    o.open(path)
}

/// Create (truncating) a file; private files are 0600 from the start.
pub fn create(path: &Path, private: bool) -> io::Result<Guarded> {
    let f = open_new(path, private, false)?;
    if private {
        set_mode(path, 0o600)?;
    }
    Ok(Guarded::new(f, 0))
}

/// Open a private file for appending (the vault's manifest log).
pub fn append_private(path: &Path) -> io::Result<Guarded> {
    let f = open_new(path, true, true)?;
    set_mode(path, 0o600)?;
    let pos = f.metadata()?.len();
    Ok(Guarded::new(f, pos))
}

/// Create a temporary file beside `path` that did not exist before (`create_new`, so a
/// file or link already at that name is never opened or followed), 0600 from the
/// start (spec 6.1, R26). A taken name is skipped for the next one.
fn create_temp(path: &Path) -> io::Result<(PathBuf, File)> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    create_temp_named(path, |n| format!(".{name}.part-{}-{n}", std::process::id()))
}

/// As `create_temp`, with the temporary name made by `make` from a sequence number.
fn create_temp_named(path: &Path, make: impl Fn(u64) -> String) -> io::Result<(PathBuf, File)> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let mut tries = 0;
    loop {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_file_name(make(n));
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        match o.open(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 100 => tries += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Write a whole file atomically: a temporary file in the same folder, flushed to disk
/// and renamed over the target. The temporary file is removed on every failure (I-028).
pub fn write_atomic(path: &Path, data: &[u8], private: bool) -> io::Result<()> {
    write_atomic_with(path, private, false, |w| w.write_all(data))
}

/// As `write_atomic`, with the content streamed by `fill`. `durable` flushes the file
/// to disk before the rename, as a map save must (spec 6.1).
pub fn write_atomic_with(
    path: &Path,
    private: bool,
    durable: bool,
    fill: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    let (tmp, f) = create_temp(path)?;
    let res = fill_and_rename(f, &tmp, path, private, durable, fill);
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// As `write_atomic_with`, but the temporary file's name is short and does not grow
/// with the target's (`.pii-<pid>-<n>.part`), so a target name of any legal length can
/// be written. The temporary file is created new, never over an existing file.
pub fn write_atomic_short(
    path: &Path,
    private: bool,
    durable: bool,
    fill: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    let (tmp, f) = create_temp_named(path, |n| format!(".pii-{}-{n}.part", std::process::id()))?;
    let res = fill_and_rename(f, &tmp, path, private, durable, fill);
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Stream `fill` into the temporary file `f` at `tmp`, then rename it over `path`.
/// A file for the target takes the mode an ordinary new file would have; a private
/// one stays 0600. The caller removes `tmp` when this fails.
fn fill_and_rename(
    f: File,
    tmp: &Path,
    path: &Path,
    private: bool,
    durable: bool,
    fill: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    let mut w = io::BufWriter::with_capacity(64 * 1024, Guarded::new(f, 0));
    fill(&mut w)?;
    let mut f = w.into_inner().map_err(|e| e.into_error())?;
    if durable {
        f.sync()?;
    }
    drop(f);
    if !private {
        set_mode(tmp, normal_mode())?;
    }
    fs::rename(tmp, path)
}

/// Move a file into the sensitive zone (a quarantined output, spec 7.3). A rename,
/// or, when the zone is on another drive (common on Windows: the source on `C:`, the
/// target and its staging folder on `D:`), a copy into a new file that is private from
/// the start, flushed to disk, after which the original is removed (audit C7-1, issue
/// 7). A file already at `to` is never opened or replaced by the copy, and a copy that
/// fails is removed again.
pub fn move_into_zone(from: &Path, to: &Path) -> io::Result<()> {
    move_with(from, to, |a, b| fs::rename(a, b))
}

fn move_with(
    from: &Path,
    to: &Path,
    rename: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    match rename(from, to) {
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {}
        done => return done,
    }
    let mut src = File::open(from)?;
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut dst = Guarded::new(o.open(to)?, 0);
    let copied = io::copy(&mut src, &mut dst).and_then(|_| dst.sync());
    drop(dst);
    if let Err(e) = copied {
        let _ = fs::remove_file(to);
        return Err(e);
    }
    // The copy is in place. A staged original that cannot be removed (on Windows another
    // program may hold it open) is made private where it is, and goes with the staging
    // folder, which warns if it cannot be removed either. Failing here instead would end
    // the run after its outputs are published and before the map is saved, and would
    // not remove the file either (Sol review of fix pass 2).
    if fs::remove_file(from).is_err() {
        let _ = private_file(from);
    }
    Ok(())
}

/// True on Windows: names that differ only in letter case name the same file there,
/// and Windows drops a trailing dot or space from a name it is given.
const WINDOWS_NAMES: bool = cfg!(windows);

/// Absolute, `.` and `..` resolved, symlinks resolved for the part that exists
/// (like Python's `Path.resolve()` on a path that may not exist yet). On Windows a
/// part that does not exist yet and that Windows would read as another name (a
/// trailing dot or space, a device name, a refused character) is refused, so the
/// containment guards never compare a name other than the one Windows will create.
pub fn resolve(p: &Path) -> io::Result<PathBuf> {
    resolve_as(p, WINDOWS_NAMES)
}

/// `resolve`, with the Windows rule for parts that do not exist yet on or off, so the
/// rule is tested on every platform.
fn resolve_as(p: &Path, windows_names: bool) -> io::Result<PathBuf> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    let mut norm = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::ParentDir => {
                norm.pop();
            }
            Component::CurDir => {}
            other => norm.push(other.as_os_str()),
        }
    }
    let mut existing = norm.clone();
    let mut rest = Vec::new();
    while !existing.exists() {
        match (existing.file_name(), existing.parent()) {
            (Some(n), Some(parent)) => {
                if windows_names && !crate::osname::windows_name_ok(&crate::osname::to_bytes(n)) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "{:?} is not a name Windows can create as typed \
                             (a trailing dot or space, a device name or a refused character)",
                            n
                        ),
                    ));
                }
                rest.push(n.to_os_string());
                existing = parent.to_path_buf();
            }
            _ => break,
        }
    }
    let mut out = if existing.exists() {
        fs::canonicalize(&existing)?
    } else {
        existing
    };
    // Windows: `canonicalize` gives `\\?\C:\...`; shown and compared as `C:\...`
    #[cfg(windows)]
    {
        out = crate::winfs::simplify(out);
    }
    for n in rest.into_iter().rev() {
        out.push(n);
    }
    Ok(out)
}

/// True when `inner` is `outer` or lies inside it (both resolved). On Windows names
/// are compared without regard to letter case, as Windows compares them.
pub fn is_within(inner: &Path, outer: &Path) -> bool {
    within_as(inner, outer, WINDOWS_NAMES)
}

/// True when `a` and `b` (both resolved) name the same place; on Windows without regard
/// to letter case.
pub fn same_path(a: &Path, b: &Path) -> bool {
    within_as(a, b, WINDOWS_NAMES) && within_as(b, a, WINDOWS_NAMES)
}

/// True when the name part `name` is `expected`; on Windows without regard to letter
/// case (a source folder may hold `_PII`).
pub fn name_is(name: &std::ffi::OsStr, expected: &str) -> bool {
    name_eq(name, std::ffi::OsStr::new(expected), WINDOWS_NAMES)
}

/// `name` without its leading `prefix`; on Windows the prefix is matched without
/// regard to letter case. `None` when `name` does not start with it.
pub fn strip_name_prefix<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    strip_prefix_as(name, prefix, WINDOWS_NAMES)
}

fn within_as(inner: &Path, outer: &Path, fold: bool) -> bool {
    if !fold {
        return inner.starts_with(outer);
    }
    let mut parts = inner.components();
    outer.components().all(|o| {
        parts.next().is_some_and(|i| {
            let (i, o) = (
                i.as_os_str().to_string_lossy(),
                o.as_os_str().to_string_lossy(),
            );
            names_match(&plain_prefix(&i), &plain_prefix(&o))
        })
    })
}

/// A drive or share part without the `\\?\` prefix: `\\?\C:` as `C:` and
/// `\\?\UNC\server\share` as `\\server\share`, so a path that kept the prefix (an
/// existing part `simplify` would not judge safe) still matches one that lost it (audit
/// C7-2, issue 4). Any other part is returned as it is.
fn plain_prefix(part: &str) -> std::borrow::Cow<'_, str> {
    let Some(rest) = part.strip_prefix(r"\\?\") else {
        return part.into();
    };
    if let Some(share) = rest.strip_prefix(r"UNC\") {
        return format!(r"\\{share}").into();
    }
    let b = rest.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return rest.into();
    }
    part.into()
}

/// Two name parts are equal, or (with `fold`) equal character by character without
/// regard to letter case (`chars_match`), as Windows compares names. A part that is not
/// valid Unicode is compared in its lossy form, which can only make more parts equal:
/// the guards then refuse more, never less.
fn name_eq(a: &std::ffi::OsStr, b: &std::ffi::OsStr, fold: bool) -> bool {
    a == b || fold && names_match(&a.to_string_lossy(), &b.to_string_lossy())
}

fn names_match(a: &str, b: &str) -> bool {
    a.chars().count() == b.chars().count()
        && a.chars().zip(b.chars()).all(|(x, y)| chars_match(x, y))
}

fn strip_prefix_as<'a>(name: &'a str, prefix: &str, fold: bool) -> Option<&'a str> {
    if !fold {
        return name.strip_prefix(prefix);
    }
    let mut end = 0;
    for pc in prefix.chars() {
        let nc = name[end..].chars().next()?;
        if !chars_match(nc, pc) {
            return None;
        }
        end += nc.len_utf8();
    }
    Some(&name[end..])
}

/// Could Windows take `a` and `b` for the same letter? Windows upper-cases a name one
/// unit for one unit with its own table. This is wider, so a guard built on it can only
/// refuse more: the one-for-one upper case, or the same full upper case, or the same
/// full lower case (which catches a Greek letter with an iota subscript and its capital,
/// whose full upper case is two letters; audit C7-2, issue 3).
fn chars_match(a: char, b: char) -> bool {
    a == b
        || fold_char(a) == fold_char(b)
        || a.to_uppercase().eq(b.to_uppercase())
        || a.to_lowercase().eq(b.to_lowercase())
}

/// The upper-case form of `c` when it is a single character; `c` itself otherwise.
fn fold_char(c: char) -> char {
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// The key two output paths are compared by when deciding whether they clash (spec
/// 8.5, F9.2: without regard to letter case). On Linux it is the lower-case form, as it
/// always was. On Windows each character is upper-cased one for one (`fold_char`) and
/// then lower-cased, which also
/// joins letters that only Windows takes for one (`s` and the long `ſ`, `σ` and the
/// final `ς`), so two outputs that Windows would write to one file always clash; every
/// pair the lower-case key joins it joins too (checked for every character in a test).
pub fn name_key(path: &str) -> String {
    name_key_as(path, WINDOWS_NAMES)
}

fn name_key_as(path: &str, windows_names: bool) -> String {
    if windows_names {
        path.chars()
            .flat_map(|c| fold_char(c).to_lowercase())
            .collect()
    } else {
        path.to_lowercase()
    }
}

/// `name_key` for a path held as bytes (the parts joined with `/`), without losing
/// any byte: each run of valid UTF-8 is folded as `name_key` folds it, and each byte
/// that is not UTF-8 (on Windows, the three bytes of a lone surrogate, `osname`) goes
/// into the key unchanged. Folded text is always valid UTF-8 and those bytes never
/// are, so two names that differ in an undecodable byte never share a key, and names
/// that are valid UTF-8 get exactly the key `name_key` gives them (Sol review of C7,
/// finding 3).
pub fn name_key_bytes(path: &[u8]) -> Vec<u8> {
    name_key_bytes_as(path, WINDOWS_NAMES)
}

/// `name_key_bytes` with the rule given: `true` compares as Windows does whatever
/// platform the program runs on, for names inside an archive, which may be unpacked
/// anywhere and must come out the same everywhere (spec 15).
pub(crate) fn name_key_bytes_as(path: &[u8], windows_names: bool) -> Vec<u8> {
    let mut key = Vec::with_capacity(path.len());
    for chunk in path.utf8_chunks() {
        key.extend_from_slice(name_key_as(chunk.valid(), windows_names).as_bytes());
        key.extend_from_slice(chunk.invalid());
    }
    key
}

/// The Windows comparison rules, through the helpers that take the rule as an
/// argument, so they run on every platform (audit C7-1, issue 1).
#[cfg(test)]
mod windows_rule_tests {
    use super::*;
    use std::ffi::OsStr;

    fn path(parts: &[&str]) -> PathBuf {
        let mut p = PathBuf::from(std::path::MAIN_SEPARATOR_STR);
        for part in parts {
            p.push(part);
        }
        p
    }

    #[test]
    fn with_windows_rules_a_folder_typed_in_another_case_is_inside() {
        // `strip C:\src C:\work\Out --pii-dir C:\work\out\pii`, `Out` not yet there
        let target = path(&["work", "Out"]);
        let zone = path(&["work", "out", "pii"]);
        assert!(within_as(&zone, &target, true));
        assert!(!within_as(&zone, &target, false));
        assert!(within_as(
            &path(&["WORK", "CAF\u{c9}"]),
            &path(&["work", "caf\u{e9}"]),
            true
        ));
        // a longer name that only starts with the folder's name is not inside it
        assert!(!within_as(
            &path(&["work", "outer"]),
            &path(&["work", "OUT"]),
            true
        ));
        assert!(!within_as(&path(&["work"]), &path(&["work", "out"]), true));
        // the same place, either way round
        let a = path(&["work", "Out"]);
        let b = path(&["WORK", "out"]);
        assert!(within_as(&a, &b, true) && within_as(&b, &a, true));
        assert!(!within_as(&a, &b, false));
    }

    #[test]
    fn with_windows_rules_names_and_prefixes_ignore_case() {
        assert!(name_eq(OsStr::new("_PII"), OsStr::new("_pii"), true));
        assert!(!name_eq(OsStr::new("_PII"), OsStr::new("_pii"), false));
        assert!(!name_eq(OsStr::new("_pii2"), OsStr::new("_pii"), true));
        // a staging folder left by a run that typed the target as `out`
        assert_eq!(
            strip_prefix_as("out.piiscrub-stage-1-2", "Out.piiscrub-stage-", true),
            Some("1-2")
        );
        assert_eq!(
            strip_prefix_as("out.piiscrub-stage-1-2", "Out.piiscrub-stage-", false),
            None
        );
        // a character whose upper case is longer in UTF-8 is matched one for one
        assert_eq!(strip_prefix_as("\u{131}x-9", "I", true), Some("x-9"));
        assert_eq!(strip_prefix_as("ab", "abc", true), None);
        // without the Windows rule nothing changes
        assert_eq!(strip_prefix_as("Out.x", "Out.", false), Some("x"));
    }

    #[test]
    fn with_windows_rules_a_letter_with_an_iota_subscript_matches_its_capital() {
        // audit C7-2, issue 3: the full upper case of U+1F80 and U+1FB3 is two letters,
        // but each has a one-for-one capital (U+1F88, U+1FBC)
        for (small, capital) in [('\u{1f80}', '\u{1f88}'), ('\u{1fb3}', '\u{1fbc}')] {
            let a = format!("w{small}rk");
            let b = format!("W{capital}RK");
            assert!(name_eq(OsStr::new(&a), OsStr::new(&b), true), "{a} {b}");
            assert!(!name_eq(OsStr::new(&a), OsStr::new(&b), false));
            assert_eq!(strip_prefix_as(&format!("{a}.x"), &b, true), Some(".x"));
            assert!(within_as(
                &path(&["data", &a, "pii"]),
                &path(&["DATA", &b]),
                true
            ));
        }
        // still a letter for a letter: `ß` is not `SS`
        assert!(!name_eq(OsStr::new("\u{df}"), OsStr::new("SS"), true));
    }

    #[test]
    fn with_windows_rules_a_path_that_kept_its_verbatim_prefix_matches_one_that_lost_it() {
        // audit C7-2, issue 4: `\\?\C:\work\out\odd.\pii` is inside `C:\work\out`
        let inner = path(&[r"\\?\C:", "work", "out", "odd.", "pii"]);
        let outer = path(&["c:", "work", "Out"]);
        assert!(within_as(&inner, &outer, true));
        assert!(within_as(
            &path(&[r"\\?\UNC\server\share", "out", "pii"]),
            &path(&[r"\\server\share", "out"]),
            true
        ));
        // another drive, another share, or a volume name is not the same place
        assert!(!within_as(&inner, &path(&["D:", "work", "out"]), true));
        assert!(!within_as(
            &path(&[r"\\?\UNC\server\other", "out"]),
            &path(&[r"\\server\share", "out"]),
            true
        ));
        assert!(!within_as(
            &path(&[r"\\?\Volume{0000}", "out"]),
            &path(&["Volume{0000}", "out"]),
            true
        ));
        assert_eq!(plain_prefix("plain"), "plain");
    }

    #[test]
    fn with_windows_rules_outputs_windows_would_write_to_one_file_clash() {
        // `s` and the long `ſ` (U+017F), `σ` and the final `ς`: one file on Windows,
        // but their lower-case forms differ, so the old key let both be written
        for (a, b) in [
            ("\u{17f}.log", "s.log"),
            ("\u{3c2}/x", "\u{3c3}/x"),
            ("a\u{1f80}", "A\u{1f88}"),
        ] {
            assert_eq!(name_key_as(a, true), name_key_as(b, true), "{a} {b}");
        }
        assert_ne!(
            name_key_as("\u{17f}.log", false),
            name_key_as("s.log", false)
        );
        // on Linux the key is the lower-case form, as before
        assert_eq!(name_key_as("Dir/\u{c9}.LOG", false), "dir/\u{e9}.log");
    }

    #[test]
    fn the_byte_key_keeps_every_undecodable_byte_under_both_rules() {
        // Sol review of C7, finding 3: the key used to go through a lossy conversion,
        // so every undecodable byte became U+FFFD and different names clashed
        for windows in [true, false] {
            let key = |b: &[u8]| name_key_bytes_as(b, windows);
            // two lone surrogates (U+D800, U+D801) as `osname` holds them
            assert_ne!(
                key(b"a\xed\xa0\x80.log"),
                key(b"a\xed\xa1\x80.log"),
                "{windows}"
            );
            assert_ne!(key(b"a\xed\xa0\x80"), key(b"a\xed\xa0\x81"), "{windows}");
            // one undecodable byte
            assert_ne!(key(b"a\xff.log"), key(b"a\xfe.log"), "{windows}");
            // and not the replacement character a real name can hold
            assert_ne!(key(b"a\xff"), key("a\u{fffd}".as_bytes()), "{windows}");
            // the case of the text around such a byte is still folded
            assert_eq!(key(b"A\xff"), key(b"a\xff"), "{windows}");
            assert_eq!(key(b"Dir/A\xed\xa0\x80.LOG"), key(b"dir/a\xed\xa0\x80.log"));
            // valid UTF-8 gets exactly the key `name_key` gives it
            for name in ["Dir/\u{c9}.LOG", "\u{17f}.log", "\u{3c2}/x", "plain"] {
                assert_eq!(
                    key(name.as_bytes()),
                    name_key_as(name, windows).into_bytes(),
                    "{name}"
                );
            }
        }
        // the Windows rule still joins what only Windows takes for one letter
        assert_eq!(
            name_key_bytes_as(b"\xc5\xbf\xff", true),
            name_key_bytes_as(b"s\xff", true)
        );
        assert_ne!(
            name_key_bytes_as(b"\xc5\xbf\xff", false),
            name_key_bytes_as(b"s\xff", false)
        );
    }

    #[test]
    fn the_windows_key_joins_every_pair_windows_or_the_old_key_joins() {
        // exhaustive over every character: two letters with the same one-for-one upper
        // case (how Windows compares) or the same lower case (the old key, and the pairs
        // with an iota subscript whose full upper case is two letters) share a key
        use std::collections::HashMap;
        let key = |c: char| name_key_as(&c.to_string(), true);
        let mut by_fold: HashMap<char, String> = HashMap::new();
        let mut by_lower: HashMap<String, String> = HashMap::new();
        for c in (0..=0x10_ffffu32).filter_map(char::from_u32) {
            let k = key(c);
            let first = by_fold.entry(fold_char(c)).or_insert_with(|| k.clone());
            assert_eq!(*first, k, "{:04X}", c as u32);
            let first = by_lower
                .entry(c.to_lowercase().collect())
                .or_insert_with(|| k.clone());
            assert_eq!(*first, k, "{:04X}", c as u32);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/unit-tmp")
            .join(name);
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn an_atomic_save_never_follows_a_link_planted_at_its_temporary_name() {
        // security review finding 1, R26: the old name was `.{name}.part-{pid}`
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("atomic_link");
        let victim = d.join("victim");
        fs::write(&victim, b"keep").unwrap();
        let target = d.join("map.json");
        for planted in [
            format!(".map.json.part-{}", std::process::id()),
            format!(".map.json.part-{}-0", std::process::id()),
        ] {
            std::os::unix::fs::symlink(&victim, d.join(planted)).unwrap();
        }
        write_atomic(&target, b"new", true).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(
            !fs::symlink_metadata(&target)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"new");
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // while it is being written, the temporary file is private
        write_atomic_with(&d.join("open.txt"), false, false, |w| {
            for e in fs::read_dir(&d)? {
                let e = e?;
                if e.file_name()
                    .to_string_lossy()
                    .starts_with(".open.txt.part-")
                {
                    assert_eq!(e.metadata()?.permissions().mode() & 0o777, 0o600);
                }
            }
            w.write_all(b"x")
        })
        .unwrap();
        let mode = fs::metadata(d.join("open.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, normal_mode());
    }

    #[test]
    fn a_file_quarantined_on_another_drive_is_copied_privately_and_the_original_removed() {
        // audit C7-1, issue 7: before, the rename's error ended the run with exit 1
        use std::os::unix::fs::PermissionsExt;
        let left = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/unit-tmp/move_across/held");
        let _ = fs::set_permissions(left, fs::Permissions::from_mode(0o700));
        let d = scratch("move_across");
        let (from, to) = (d.join("staged.log"), d.join("zone.log"));
        fs::write(&from, b"unverified copy").unwrap();
        let other_drive = |_: &Path, _: &Path| -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::CrossesDevices))
        };
        move_with(&from, &to, other_drive).unwrap();
        assert!(!from.exists());
        assert_eq!(fs::read(&to).unwrap(), b"unverified copy");
        assert_eq!(
            fs::metadata(&to).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // a file already at the place is neither opened nor replaced
        fs::write(&from, b"second").unwrap();
        let err = move_with(&from, &to, other_drive).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&to).unwrap(), b"unverified copy");
        assert!(from.exists());
        // any other failure of the rename is returned as it was, and nothing is made
        let to2 = d.join("zone2.log");
        let denied = |_: &Path, _: &Path| -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        let err = move_with(&from, &to2, denied).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(!to2.exists() && from.exists());
        // the ordinary way is a rename
        move_into_zone(&from, &to2).unwrap();
        assert_eq!(fs::read(&to2).unwrap(), b"second");
        // an original that cannot be removed is left private, and the copy stands
        let held = d.join("held");
        fs::create_dir_all(&held).unwrap();
        let from = held.join("staged.log");
        fs::write(&from, b"third").unwrap();
        fs::set_permissions(&from, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&held, fs::Permissions::from_mode(0o500)).unwrap();
        let moved = move_with(&from, &d.join("zone3.log"), other_drive);
        fs::set_permissions(&held, fs::Permissions::from_mode(0o700)).unwrap();
        moved.unwrap();
        assert_eq!(fs::read(d.join("zone3.log")).unwrap(), b"third");
        assert_eq!(
            fs::metadata(&from).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn with_windows_rules_a_new_part_windows_would_rename_is_refused() {
        let d = scratch("resolve_windows_names");
        fs::create_dir_all(d.join("odd.")).unwrap();
        for typed in ["Out.", "Out ", "CON", "nul.txt", "a:b"] {
            let p = d.join(typed).join("pii");
            let err = resolve_as(&p, true).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{typed}");
            assert!(resolve_as(&p, false).is_ok(), "{typed}");
        }
        // a part deeper down is checked too; one that exists already is not
        assert!(resolve_as(&d.join("new").join("trailing."), true).is_err());
        let ok = resolve_as(&d.join("odd.").join("Out"), true).unwrap();
        assert!(ok.ends_with("odd./Out"));
        assert_eq!(
            resolve_as(&d.join("Out").join("pii"), true).unwrap(),
            fs::canonicalize(&d).unwrap().join("Out").join("pii")
        );
    }
}
