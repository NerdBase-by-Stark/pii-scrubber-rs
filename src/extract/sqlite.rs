//! SQLite databases to text (spec 9.7): every user table in name order, a
//! `# table: <name>` line, a header row, then CSV rows. Views, indexes, triggers and
//! schema text are not written; a BLOB is written as its size.
//!
//! The database is opened read-only and immutable, so neither the file nor its folder
//! changes. Its schema is not trusted: a generated column can call SQL functions, so
//! the length of any value, the engine's steps and its memory are all capped.

use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OpenFlags};

use super::{Allowance, Text};
use crate::archive::read::{Res, Stop};
use crate::interrupt;
use crate::structured::py_float;

/// Steps of SQLite's engine one source file may use. A plain table takes a few steps a
/// value, so this is far above what `max_out_bytes` of text needs.
pub const MAX_STEPS: u64 = 1_000_000_000;
/// Time SQLite may use for one source file: a backstop for work within one step.
pub const MAX_TIME: Duration = Duration::from_secs(120);

/// Longest value or row read, so an oversized cell is refused before it is in memory.
const MAX_VALUE: u64 = 64 << 20;
/// Longest value while a generated column calls a function: one row can then make a
/// value of this size for every column, so the columns share `CALL_ROW`.
const CALL_VALUE: usize = 1 << 20;
const CALL_ROW: usize = 64 << 20;
/// Longest value while a generated column calls a function whose work grows with the
/// product of its arguments' lengths, which no step counts.
const SLOW_VALUE: usize = 16 << 10;
const SLOW: &[&str] = &[
    "instr",
    "json_patch",
    "jsonb_patch",
    "ltrim",
    "replace",
    "rtrim",
    "trim",
    "unhex",
];
/// Most memory SQLite may use, for the whole process.
const MAX_HEAP: i64 = 512 << 20;
/// Longest schema text read. Parsed, it stays in memory while the rows are read.
const MAX_SCHEMA: i64 = 4 << 20;
/// Steps between two calls of the progress handler, and the same while a function is
/// called.
const TICK: u32 = 1000;
const CALL_TICK: u32 = 1;

pub fn extract(path: &Path, allowance: &Allowance, out: &mut Text) -> Res<()> {
    // a file that cannot be opened at all stops the run, as for any other source file
    File::open(path).map_err(Stop::Source)?;
    let started = Instant::now();
    let steps = Arc::new(AtomicU64::new(allowance.steps.get()));
    let deadline = started + allowance.time.get();
    let r = open(path, allowance, &steps, deadline)
        .and_then(|mut db| dump(&mut db, allowance, &steps, deadline, out));
    allowance.steps.set(steps.load(Ordering::Relaxed));
    allowance
        .time
        .set(allowance.time.get().saturating_sub(started.elapsed()));
    r
}

/// An error of SQLite as a `Stop`: at one of the caps a limit, else a file that is not
/// a readable database.
fn stop(e: rusqlite::Error) -> Stop {
    if let Err(e) = interrupt::check() {
        return Stop::Run(e);
    }
    match e.sqlite_error_code() {
        Some(ErrorCode::TooBig | ErrorCode::OutOfMemory | ErrorCode::OperationInterrupted) => {
            Stop::Limit("the database needs more than the extraction limits".into())
        }
        Some(ErrorCode::SystemIoFailure) => {
            Stop::Source(std::io::Error::other("the database could not be read"))
        }
        _ => corrupt("not a readable database"),
    }
}

fn corrupt(why: &str) -> Stop {
    Stop::Corrupt(why.into())
}

/// `path` as the URI SQLite opens read-only and immutable: every byte that could mean
/// something in a URI is escaped. On Windows a drive letter needs a slash before it, and
/// the `\\?\` form of a path, which takes no forward slashes, is written the plain way.
fn uri(path: &[u8], windows: bool) -> String {
    let mut u = String::from("file:");
    let mut path = path;
    if windows {
        // an empty authority, so `\\server\share` stays part of the path
        u.push_str("//");
        if let Some(share) = path.strip_prefix(br"\\?\UNC") {
            u.push('/');
            path = share;
        } else if let Some(plain) = path.strip_prefix(br"\\?\") {
            path = plain;
        }
        if path.get(1) == Some(&b':') {
            u.push('/');
        }
    }
    for &b in path {
        match b {
            b'\\' if windows => u.push('/'),
            b'/' | b'-' | b'_' | b'.' | b'~' => u.push(b as char),
            b if b.is_ascii_alphanumeric() => u.push(b as char),
            b => u.push_str(&format!("%{b:02X}")),
        }
    }
    u.push_str("?mode=ro&immutable=1");
    u
}

fn open(
    path: &Path,
    allowance: &Allowance,
    steps: &Arc<AtomicU64>,
    deadline: Instant,
) -> Res<Connection> {
    let full = std::path::absolute(path).map_err(Stop::Source)?;
    let name = uri(&crate::walk::os_bytes(full.as_os_str()), cfg!(windows));
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let mut db = Connection::open_with_flags(name, flags).map_err(stop)?;
    for (option, on) in [
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        // a view listed as a table is then an error
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_CREATE, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_WRITE, false),
    ] {
        db.set_db_config(option, on).map_err(stop)?;
    }
    let longest = allowance.budget.limits.max_out_bytes.min(MAX_VALUE);
    for (limit, most) in [
        (Limit::SQLITE_LIMIT_LENGTH, longest as i32),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 1 << 20),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 100),
        (Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 100),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
    ] {
        db.set_limit(limit, most).map_err(stop)?;
    }
    watch_steps(&mut db, steps, deadline, TICK)?;
    // the settings below do not read the database; the cap on memory is the process's
    // and can only be lowered, which every database does to the same value
    db.execute_batch(&format!(
        "PRAGMA hard_heap_limit={MAX_HEAP}; PRAGMA query_only=ON; PRAGMA mmap_size=0; \
         PRAGMA temp_store=MEMORY; PRAGMA cell_size_check=ON;"
    ))
    .map_err(stop)?;
    Ok(db)
}

/// Call back every `tick` steps to count them, and stop the statement at the step cap,
/// at the deadline or on an interrupt.
fn watch_steps(
    db: &mut Connection,
    steps: &Arc<AtomicU64>,
    deadline: Instant,
    tick: u32,
) -> Res<()> {
    let steps = Arc::clone(steps);
    db.progress_handler(
        tick as i32,
        Some(move || {
            let left = steps.load(Ordering::Relaxed);
            steps.store(left.saturating_sub(tick.into()), Ordering::Relaxed);
            left < tick.into() || Instant::now() >= deadline || interrupt::check().is_err()
        }),
    )
    .map_err(stop)
}

/// The functions a statement calls, as the engine will run it: a generated column's are
/// part of it, though the statement does not show them.
fn functions(db: &Connection, sql: &str) -> Res<Vec<String>> {
    let mut st = db.prepare(&format!("EXPLAIN {sql}")).map_err(stop)?;
    let mut ops = st.query([]).map_err(stop)?;
    let mut names = Vec::new();
    while let Some(op) = ops.next().map_err(stop)? {
        let text = |column| match op.get_ref(column) {
            Ok(ValueRef::Text(b)) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        };
        if text("opcode").ends_with("Func") || text("opcode") == "Function" {
            // `instr(2)`: the name and its number of arguments
            let called = text("p4");
            names.push(called.split('(').next().unwrap_or_default().to_lowercase());
        }
    }
    Ok(names)
}

/// The user tables in name order. The whole schema is read first: it must be of a
/// bounded size, and valid UTF-8 because column names are taken from it as text.
fn tables(db: &Connection) -> Res<Vec<String>> {
    let size: i64 = db
        .query_row(
            "SELECT coalesce(sum(length(CAST(sql AS BLOB))), 0) FROM sqlite_master",
            [],
            |r| r.get(0),
        )
        .map_err(stop)?;
    if size > MAX_SCHEMA {
        return Err(Stop::Limit("the database's schema is too large".into()));
    }
    let mut all = db
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name")
        .map_err(stop)?;
    let mut rows = all.query([]).map_err(stop)?;
    let mut names = Vec::new();
    while let Some(row) = rows.next().map_err(stop)? {
        let mut texts = [""; 4];
        for (k, t) in texts.iter_mut().enumerate() {
            *t = match row.get_ref(k).map_err(stop)? {
                ValueRef::Null if k == 3 => "",
                ValueRef::Text(b) => {
                    std::str::from_utf8(b).map_err(|_| corrupt("a name is not UTF-8"))?
                }
                _ => return Err(corrupt("a schema entry is not text")),
            };
        }
        let [kind, name, ..] = texts;
        let internal = name
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("sqlite_"));
        if kind == "table" && !internal {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

fn dump(
    db: &mut Connection,
    allowance: &Allowance,
    steps: &Arc<AtomicU64>,
    deadline: Instant,
    out: &mut Text,
) -> Res<()> {
    let names = tables(db)?;
    let utf8 = db
        .query_row("PRAGMA encoding", [], |r| r.get::<_, String>(0))
        .map_err(stop)?
        == "UTF-8";
    let longest = db.limit(Limit::SQLITE_LIMIT_LENGTH).map_err(stop)?;
    let mut rows_left = allowance.budget.limits.max_members;
    let mut calling = false;
    let mut nul_texts = 0;
    for (k, name) in names.iter().enumerate() {
        if k > 0 {
            out.end_row()?;
        }
        out.heading(&format!("# table: {name}"))?;
        let sql = format!(
            "SELECT * FROM \"{}\" NOT INDEXED",
            name.replace('"', "\"\"")
        );
        let columns: Vec<String> = {
            let st = db.prepare(&sql).map_err(stop)?;
            st.column_names().map(str::to_owned).collect()
        };
        let called = functions(db, &sql)?;
        let calls = !called.is_empty();
        if calls && !utf8 {
            // a value is converted to UTF-8 as it is read, which must not meet the
            // memory cap, and with functions its size cannot be told in advance
            return Err(Stop::Limit(
                "a UTF-16 database whose columns call functions".into(),
            ));
        }
        if calls || calling {
            let (most, tick) = if calls {
                let slow = called.iter().any(|f| SLOW.contains(&f.as_str()));
                let value = if slow { SLOW_VALUE } else { CALL_VALUE };
                let value = value.min(CALL_ROW / columns.len().max(1));
                (longest.min(value as i32), CALL_TICK)
            } else {
                (longest, TICK)
            };
            db.set_limit(Limit::SQLITE_LIMIT_LENGTH, most)
                .map_err(stop)?;
            watch_steps(db, steps, deadline, tick)?;
            calling = calls;
        }
        for c in &columns {
            out.field(&shown_text(c))?;
        }
        out.end_row()?;
        rows_left = table_rows(db, &sql, columns.len(), rows_left, &mut nul_texts, out)?;
    }
    if nul_texts > 0 {
        out.notes.push(format!(
            "{nul_texts} text value(s) that hold a NUL character were written as their size, as binary data is"
        ));
    }
    Ok(())
}

/// Write the rows of one table; at most `left` of them. Returns how many are left.
fn table_rows(
    db: &Connection,
    sql: &str,
    columns: usize,
    mut left: u64,
    nul_texts: &mut u64,
    out: &mut Text,
) -> Res<u64> {
    let mut st = db.prepare(sql).map_err(stop)?;
    let mut rows = st.query([]).map_err(stop)?;
    while let Some(row) = rows.next().map_err(stop)? {
        left = left
            .checked_sub(1)
            .ok_or_else(|| Stop::Limit("more rows than max_members".into()))?;
        for c in 0..columns {
            match row.get_ref(c).map_err(stop)? {
                ValueRef::Null => out.field("")?,
                ValueRef::Integer(n) => out.field(&n.to_string())?,
                ValueRef::Real(f) => out.field(&real(f))?,
                ValueRef::Text(b) => {
                    let t =
                        std::str::from_utf8(b).map_err(|_| corrupt("a text is not valid UTF-8"))?;
                    let shown = shown_text(t);
                    *nul_texts += u64::from(matches!(shown, std::borrow::Cow::Owned(_)));
                    out.field(&shown)?;
                }
                ValueRef::Blob(b) => out.field(&format!("<blob {} bytes>", b.len()))?,
            }
        }
        out.end_row()?;
    }
    Ok(left)
}

/// A real number as the Python edition writes it.
fn real(f: f64) -> String {
    if f.is_infinite() {
        return if f > 0.0 { "inf" } else { "-inf" }.into();
    }
    py_float(f)
}

/// Text as it is written. A NUL would make the derivative a binary file: NULs at the end
/// (a C string stored with its terminator) are dropped, and a text with one inside is
/// written as its size, like a BLOB: put back without its NULs, a value stored in
/// another encoding would read as spaced-out characters that no detector finds.
fn shown_text(t: &str) -> std::borrow::Cow<'_, str> {
    let t = t.trim_end_matches('\0');
    if t.contains('\0') {
        format!("<text {} bytes with a NUL>", t.len()).into()
    } else {
        t.into()
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{LIMITS, folder, text_of};
    use super::*;
    use crate::archive::Limits;

    /// SQLite's cap on memory is the process's, so tests of large values take turns.
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The text of a database made by `sql` in a folder of its own.
    fn dump_of(test: &str, sql: &str) -> Result<String, String> {
        dump_with(test, LIMITS, |db| db.execute_batch(sql).unwrap())
    }

    fn dump_with(
        test: &str,
        limits: Limits,
        make: impl FnOnce(&Connection),
    ) -> Result<String, String> {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        let p = folder(&format!("sqlite_{test}")).join("t.db");
        let db = Connection::open(&p).unwrap();
        make(&db);
        db.close().unwrap();
        text_of("sqlite", &p, limits)
    }

    #[test]
    fn tables_are_written_in_name_order_as_csv() {
        let got = dump_of(
            "order",
            "CREATE TABLE z (a, \"b,c\", \"say \"\"x\"\"\");
             INSERT INTO z VALUES (1, 2.5, NULL), ('a,b', 'q\"q', x'0001'), (1e300, -0.0, 'é');
             CREATE TABLE \"a \"\"t\" (only);
             INSERT INTO \"a \"\"t\" VALUES (NULL);
             CREATE TABLE \"empty\" (x INTEGER PRIMARY KEY AUTOINCREMENT);
             CREATE VIEW v AS SELECT 'seen' AS s;
             CREATE INDEX i ON z (a);
             CREATE TRIGGER g AFTER INSERT ON z BEGIN SELECT 'seen'; END;",
        )
        .unwrap();
        assert_eq!(
            got,
            "\"# table: a \"\"t\"\nonly\n\"\"\n\n# table: empty\nx\n\n\
             # table: z\na,\"b,c\",\"say \"\"x\"\"\"\n1,2.5,\n\"a,b\",\"q\"\"q\",<blob 2 bytes>\n\
             1e+300,-0.0,é\n"
        );
    }

    #[test]
    fn a_nul_never_reaches_the_text() {
        let got = dump_of(
            "nul",
            "CREATE TABLE t (a, b);
             INSERT INTO t VALUES (CAST(x'616200' AS TEXT), CAST(x'61006263' AS TEXT));",
        )
        .unwrap();
        // the warning comes first
        let (note, text) = got.split_once('#').unwrap();
        assert!(note.starts_with("1 text value(s)"), "{note}");
        assert_eq!(text, " table: t\na,b\nab,<text 4 bytes with a NUL>\n");
    }

    #[test]
    fn a_utf16_database_is_read_and_bad_text_is_refused() {
        let wide = dump_of(
            "utf16",
            "PRAGMA encoding='UTF-16le'; CREATE TABLE tä (a); INSERT INTO tä VALUES ('zoë 😀');",
        );
        assert_eq!(wide.unwrap(), "# table: tä\na\nzoë 😀\n");
        let bad = dump_of(
            "bad_text",
            "CREATE TABLE t (a); INSERT INTO t VALUES (CAST(x'61ff62' AS TEXT));",
        );
        assert_eq!(bad.unwrap_err(), "corrupt");
    }

    #[test]
    fn a_name_that_is_not_utf8_is_refused_without_a_panic() {
        // the names of a hostile schema reach callbacks as text
        let p = folder("sqlite_bad_name").join("t.db");
        let db = Connection::open(&p).unwrap();
        db.execute_batch("CREATE TABLE t (colQ, g AS (abs(colQ))); INSERT INTO t VALUES (1);")
            .unwrap();
        db.close().unwrap();
        let mut b = std::fs::read(&p).unwrap();
        let hits: Vec<usize> = (0..b.len() - 4)
            .filter(|&k| &b[k..k + 4] == b"colQ")
            .collect();
        assert!(!hits.is_empty());
        for k in hits {
            b[k + 3] = 0xff;
        }
        std::fs::write(&p, b).unwrap();
        assert_eq!(text_of("sqlite", &p, LIMITS).unwrap_err(), "corrupt");
    }

    #[test]
    fn a_view_listed_as_a_table_is_refused() {
        let got = dump_with("view", LIMITS, |db| {
            db.execute_batch(
                "CREATE TABLE t (a);
                 CREATE VIEW v AS WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n) SELECT x FROM n;
                 PRAGMA writable_schema=ON;
                 UPDATE sqlite_master SET type='table' WHERE name='v';",
            )
            .unwrap();
        });
        assert_eq!(got.unwrap_err(), "corrupt");
    }

    #[test]
    fn generated_columns_are_written_within_the_limits() {
        let got = dump_of(
            "generated",
            "CREATE TABLE t (a, up AS (upper(a) || '!'), st AS (replace(a, 'x', 'y')) STORED);
             INSERT INTO t (a) VALUES ('xa');
             CREATE TABLE u (b); INSERT INTO u VALUES (zeroblob(3000000));",
        );
        // the lower value limit of the first table does not reach the second
        assert_eq!(
            got.unwrap(),
            "# table: t\na,up,st\nxa,XA!,ya\n\n# table: u\nb\n<blob 3000000 bytes>\n"
        );
    }

    #[test]
    fn a_runaway_generated_column_is_stopped() {
        let started = Instant::now();
        for (k, body) in [
            "printf('%.*c', 400000000, 'x')",
            "hex(zeroblob(400000000))",
            "instr(zeroblob(900000) || a, zeroblob(450000) || x'01')",
            "replace(printf('%.*c', 900000, 'x'), printf('%.*c', 450000, 'x') || 'y', '')",
            "trim(printf('%.*c', 900000, 'x'), printf('%.*c', 450000, 'y'))",
            "unhex(printf('%.*c', 900000, 'x'), printf('%.*c', 450000, 'y') || 'x')",
        ]
        .iter()
        .enumerate()
        {
            let got = dump_of(
                &format!("runaway{k}"),
                &format!(
                    "CREATE TABLE t (a); INSERT INTO t VALUES (1); ALTER TABLE t ADD g AS ({body});"
                ),
            );
            assert_eq!(got.unwrap_err(), "limit", "{body}");
        }
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn many_calls_together_stop_at_the_step_or_time_cap() {
        let p = folder("sqlite_steps").join("t.db");
        let db = Connection::open(&p).unwrap();
        db.execute_batch(
            "CREATE TABLE t (a, g AS (abs(a) + abs(a) + abs(a)));
             WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x < 2000)
             INSERT INTO t (a) SELECT x FROM n;",
        )
        .unwrap();
        db.close().unwrap();
        let run = |a: &Allowance| {
            let mut out = Vec::new();
            let mut text = Text::new(&mut out, 1 << 30);
            extract(&p, a, &mut text)
        };
        let a = Allowance::new(LIMITS);
        run(&a).unwrap();
        assert_eq!(
            functions(&Connection::open(&p).unwrap(), "SELECT * FROM t").unwrap(),
            ["abs"; 3]
        );
        let used = MAX_STEPS - a.steps.get();
        assert!(used > 2000 * 6, "{used} steps");
        // what one database used is gone for the next one of the same source file
        a.steps.set(used + used / 2);
        run(&a).unwrap();
        assert!(matches!(run(&a), Err(Stop::Limit(_))));
        let a = Allowance::new(LIMITS);
        a.time.set(Duration::ZERO);
        assert!(matches!(run(&a), Err(Stop::Limit(_))));
    }

    #[test]
    fn a_utf16_database_that_calls_functions_is_refused() {
        let got = dump_of(
            "utf16_calls",
            "PRAGMA encoding='UTF-16le'; CREATE TABLE t (a, g AS (upper(a)));",
        );
        assert_eq!(got.unwrap_err(), "limit");
    }

    #[test]
    fn rows_bytes_and_schema_are_capped() {
        let ten = "CREATE TABLE a (x); CREATE TABLE b (x);
             INSERT INTO a VALUES (1),(2),(3),(4),(5); INSERT INTO b SELECT * FROM a;";
        let with = |test: &str, rows, bytes| {
            let limits = Limits {
                max_members: rows,
                max_out_bytes: bytes,
                ..LIMITS
            };
            dump_with(test, limits, |db| db.execute_batch(ten).unwrap())
        };
        assert!(with("rows10", 10, 1 << 20).is_ok());
        assert_eq!(with("rows9", 9, 1 << 20).unwrap_err(), "limit");
        assert_eq!(with("bytes", 10, 40).unwrap_err(), "limit");
        let big = dump_with("schema", LIMITS, |db| {
            let columns: Vec<String> = (0..1900)
                .map(|k| format!("c{k}_{}", "n".repeat(400)))
                .collect();
            for t in 0..6 {
                db.execute_batch(&format!("CREATE TABLE t{t} ({})", columns.join(",")))
                    .unwrap();
            }
        });
        assert_eq!(big.unwrap_err(), "limit");
    }

    #[test]
    fn a_long_cell_in_a_utf16_database_is_read_whole() {
        let got = dump_with("utf16_long", LIMITS, |db| {
            db.execute_batch("PRAGMA encoding='UTF-16le'; CREATE TABLE t (a);")
                .unwrap();
            db.execute("INSERT INTO t VALUES (?1)", ["字".repeat(20 << 20)])
                .unwrap();
        });
        assert_eq!(got.unwrap().len(), "# table: t\na\n\n".len() + (60 << 20));
    }

    #[test]
    fn the_file_and_its_folder_do_not_change() {
        let d = folder("sqlite_untouched");
        // characters that mean something in a URI
        let p = d.join("a %41?#&=é.db");
        let db = Connection::open(&p).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE t (a); INSERT INTO t VALUES ('v');
             PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint=0;
             INSERT INTO t VALUES ('only in the side file');",
        )
        .unwrap();
        let list = || {
            let mut l: Vec<_> = std::fs::read_dir(&d)
                .unwrap()
                .map(|e| {
                    let e = e.unwrap();
                    (e.file_name(), std::fs::read(e.path()).unwrap())
                })
                .collect();
            l.sort();
            l
        };
        // the connection stays open, so its side files stand beside the database
        let before = list();
        assert!(
            before
                .iter()
                .any(|(n, b)| n == "a %41?#&=é.db-wal" && !b.is_empty())
        );
        assert_eq!(text_of("sqlite", &p, LIMITS).unwrap(), "# table: t\na\nv\n");
        assert_eq!(list(), before);
        db.close().unwrap();
    }

    #[test]
    fn an_empty_file_has_no_tables_and_other_files_are_refused() {
        let d = folder("sqlite_not");
        let p = d.join("e.db");
        std::fs::write(&p, b"").unwrap();
        assert_eq!(text_of("sqlite", &p, LIMITS).unwrap(), "");
        std::fs::write(&p, b"plain text, not a database").unwrap();
        assert_eq!(text_of("sqlite", &p, LIMITS).unwrap_err(), "corrupt");
        assert!(
            text_of("sqlite", &d.join("absent.db"), LIMITS)
                .unwrap_err()
                .starts_with("other")
        );
    }

    #[test]
    fn a_path_is_escaped_for_the_uri() {
        assert_eq!(
            uri(b"/a b/%41?#\xff.db", false),
            "file:/a%20b/%2541%3F%23%FF.db?mode=ro&immutable=1"
        );
        for (path, want) in [
            (&br"C:\logs\a.db"[..], "file:///C%3A/logs/a.db"),
            (br"\\?\C:\logs\a.db", "file:///C%3A/logs/a.db"),
            (br"\\host\share\a.db", "file:////host/share/a.db"),
            (br"\\?\UNC\host\share\a.db", "file:////host/share/a.db"),
        ] {
            assert_eq!(uri(path, true), format!("{want}?mode=ro&immutable=1"));
        }
    }

    #[test]
    fn damaged_databases_never_panic() {
        let p = folder("sqlite_damaged").join("t.db");
        let db = Connection::open(&p).unwrap();
        db.execute_batch(
            "CREATE TABLE t (a, b, g AS (upper(b))); CREATE TABLE w (k PRIMARY KEY, v) WITHOUT ROWID;
             CREATE VIRTUAL TABLE f USING fts5(x);
             WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x < 300)
             INSERT INTO t (a, b) SELECT x, 'text ' || x FROM n;
             INSERT INTO w SELECT a, b FROM t; INSERT INTO f SELECT b FROM t;",
        )
        .unwrap();
        db.close().unwrap();
        let good = std::fs::read(&p).unwrap();
        assert!(text_of("sqlite", &p, LIMITS).is_ok());
        // a small generator with a fixed seed
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as usize
        };
        for k in 0..600 {
            let mut b = good.clone();
            for _ in 0..1 + next() % 6 {
                // half of the damage goes to the header and the schema page
                let within = if next().is_multiple_of(2) {
                    4096
                } else {
                    b.len()
                };
                b[next() % within] = next() as u8;
            }
            if k % 10 == 0 {
                b.truncate(next() % good.len());
            }
            std::fs::write(&p, &b).unwrap();
            if let Err(e) = text_of("sqlite", &p, LIMITS) {
                assert!(e == "corrupt" || e == "limit", "{e}");
            }
        }
    }
}
