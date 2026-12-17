//! Structured error types for `scopedrift`.

use std::fmt;
use std::path::Path;

/// Result alias using [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by `scopedrift` parsing, verification, and CLI operations.
#[derive(Debug)]
pub enum Error {
    /// Filesystem or stdin/stdout I/O failure.
    Io(std::io::Error),
    /// Filesystem I/O failure associated with a specific file path.
    IoPath {
        /// Operation that failed (e.g. `"reading"` or `"writing"`).
        action: &'static str,
        /// Display form of the file path.
        path: String,
        /// Underlying OS I/O error.
        source: std::io::Error,
    },
    /// Strict RFC 8259 JSON parse error.
    JsonParse {
        /// Human-readable reason for rejection.
        message: String,
        /// 1-based line number where the error occurred.
        line: usize,
        /// 1-based column number where the error occurred.
        column: usize,
    },
    /// Strict TOML parse error.
    TomlParse {
        /// Human-readable reason for rejection.
        message: String,
        /// 1-based line number where the error occurred.
        line: usize,
        /// 1-based column number where the error occurred.
        column: usize,
    },
    /// Invalid tool catalog, format mismatch, duplicate tool, or manifest schema error.
    Schema(String),
    /// Invalid or malformed waiver configuration.
    Waiver(String),
    /// Invalid, corrupted, or tampered lockfile.
    Lockfile(String),
    /// Unsafe Git argument or failed `git` invocation.
    Git(String),
    /// Live MCP probe failure, timeout, or protocol error.
    Probe(String),
    /// Lockfile digest pin mismatch or delegated SSH signature verification failure.
    Signature(String),
    /// CLI usage or argument parsing error.
    Usage(String),
}

impl Error {
    /// Wraps an I/O error that occurred while reading `path`.
    #[must_use]
    pub fn io_read(path: &Path, source: std::io::Error) -> Self {
        Self::IoPath {
            action: "reading",
            path: path.display().to_string(),
            source,
        }
    }

    /// Wraps an I/O error that occurred while writing `path`.
    #[must_use]
    pub fn io_write(path: &Path, source: std::io::Error) -> Self {
        Self::IoPath {
            action: "writing",
            path: path.display().to_string(),
            source,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::IoPath {
                action,
                path,
                source,
            } => write!(f, "I/O error {action} {path}: {source}"),
            Self::JsonParse {
                message,
                line,
                column,
            } => write!(f, "JSON parse error at {line}:{column}: {message}"),
            Self::TomlParse {
                message,
                line,
                column,
            } => write!(f, "TOML parse error at {line}:{column}: {message}"),
            Self::Schema(msg) => write!(f, "catalog schema error: {msg}"),
            Self::Waiver(msg) => write!(f, "waiver error: {msg}"),
            Self::Lockfile(msg) => write!(f, "lockfile error: {msg}"),
            Self::Git(msg) => write!(f, "git error: {msg}"),
            Self::Probe(msg) => write!(f, "MCP probe error: {msg}"),
            Self::Signature(msg) => write!(f, "signature/pin error: {msg}"),
            Self::Usage(msg) => write!(f, "usage error: {msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::IoPath { source, .. } => Some(source),
            Self::JsonParse { .. }
            | Self::TomlParse { .. }
            | Self::Schema(_)
            | Self::Waiver(_)
            | Self::Lockfile(_)
            | Self::Git(_)
            | Self::Probe(_)
            | Self::Signature(_)
            | Self::Usage(_) => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
