//! The run's outcome when it cannot finish normally, mapped to the exit codes of spec 2.3.

use std::fmt;

#[derive(Debug)]
pub enum Error {
    /// Usage error: exit 2.
    Usage(String),
    /// Operational error (bad path, config, map, I/O): exit 1.
    Op(String),
    /// The vault is locked: exit 3.
    Locked(String),
    /// Ctrl+C or the terminate signal: exit 130.
    Interrupted,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn op(msg: impl Into<String>) -> Self {
        Error::Op(msg.into())
    }

    /// An I/O error, naming what was being done and the file involved (spec 13).
    pub fn io(what: &str, path: &std::path::Path, e: std::io::Error) -> Self {
        Error::Op(format!("{what}: {e} ({})", path.display()))
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Usage(_) => 2,
            Error::Op(_) => 1,
            Error::Locked(_) => 3,
            Error::Interrupted => 130,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(m) | Error::Op(m) | Error::Locked(m) => write!(f, "error: {m}"),
            Error::Interrupted => write!(f, "error: interrupted"),
        }
    }
}
