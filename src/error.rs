use std::fmt;

/// Every failure the engine reports. The variant decides how batch loading classifies it.
#[derive(Debug)]
pub enum Error {
    /// A per-skill load failure with a stable machine-readable code.
    Load { code: String, reason: String },
    /// An upstream or package failure identified by its code.
    Discovery(String),
    /// A deterministic rejection of one pinned commit.
    Pinned { revision: String, code: String, reason: String },
    Install(String),
    UnsafeTree(String),
    Value(String),
    NotFound(String),
    Permission(String),
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn load(code: impl Into<String>, reason: impl Into<String>) -> Self {
        Error::Load { code: code.into(), reason: reason.into() }
    }
    pub fn discovery(code: &str) -> Self {
        Error::Discovery(code.to_string())
    }
    pub fn value(message: impl Into<String>) -> Self {
        Error::Value(message.into())
    }
    /// The discovery code, when this is an upstream or package failure.
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Discovery(code) => Some(code),
            Error::Load { code, .. } | Error::Pinned { code, .. } => Some(code),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Load { reason, .. } | Error::Pinned { reason, .. } => f.write_str(reason),
            Error::Discovery(m)
            | Error::Install(m)
            | Error::UnsafeTree(m)
            | Error::Value(m)
            | Error::NotFound(m)
            | Error::Permission(m) => f.write_str(m),
            Error::Io(e) => e.fmt(f),
            Error::Sqlite(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Sqlite(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Value(e.to_string())
    }
}
