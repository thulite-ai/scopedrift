//! Safe `git show <rev>:<path>` invocation for diffing tool catalogs across commits.

use std::path::Path;
use std::process::Command;

use crate::error::{Error, Result};

/// Parses a `<base>..<head>` revision range and strictly validates both ends.
///
/// Rejects empty revisions, three-dot ranges, option-like strings starting with
/// `-`, `..` substrings, colons, whitespace, backslashes, and control characters.
///
/// # Errors
/// Returns [`Error::Git`] if `revspec` is malformed or unsafe.
pub fn parse_rev_range(revspec: &str) -> Result<(String, String)> {
    let Some((base, head)) = revspec.split_once("..") else {
        return Err(Error::Git(format!(
            "invalid revision range `{revspec}` (expected `<base>..<head>`)"
        )));
    };
    if head.starts_with('.') {
        return Err(Error::Git(format!(
            "unsupported three-dot revision range `{revspec}` (use `<base>..<head>`)"
        )));
    }
    validate_git_rev(base)?;
    validate_git_rev(head)?;
    Ok((base.to_owned(), head.to_owned()))
}

/// Validates a single Git revision name before passing it to `git show`.
///
/// # Errors
/// Returns [`Error::Git`] if `rev` is empty, option-like, or contains disallowed
/// characters.
pub fn validate_git_rev(rev: &str) -> Result<()> {
    if rev.is_empty() {
        return Err(Error::Git(String::from("git revision cannot be empty")));
    }
    if rev.starts_with('-') {
        return Err(Error::Git(format!(
            "git revision `{rev}` must not start with `-`"
        )));
    }
    if rev.contains("..") {
        return Err(Error::Git(format!(
            "git revision `{rev}` must not contain `..`"
        )));
    }
    if rev.starts_with('/') || rev.ends_with('/') || rev.contains("//") {
        return Err(Error::Git(format!(
            "git revision `{rev}` contains invalid slash placement"
        )));
    }
    for ch in rev.chars() {
        if ch.is_control()
            || ch.is_whitespace()
            || matches!(ch, ':' | '\\' | '?' | '*' | '[' | '\0')
        {
            return Err(Error::Git(format!(
                "git revision `{rev}` contains disallowed character `{}`",
                ch.escape_default()
            )));
        }
    }
    Ok(())
}

/// Validates a repository-relative path before passing it to `git show <rev>:<path>`.
///
/// Strictly refuses option-like paths starting with `-`, absolute paths,
/// backslashes, control characters, and `.` / `..` path-traversal components.
///
/// # Errors
/// Returns [`Error::Git`] if `path` is empty or unsafe.
pub fn validate_git_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(Error::Git(String::from("git path cannot be empty")));
    }
    if path.starts_with('-') {
        return Err(Error::Git(format!(
            "git path `{path}` must not start with `-`"
        )));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(Error::Git(format!(
            "git path `{path}` must be repository-relative, not absolute"
        )));
    }
    if path.contains('\\') {
        return Err(Error::Git(format!(
            "git path `{path}` must use forward slashes `/`"
        )));
    }
    if path.chars().any(char::is_control) {
        return Err(Error::Git(format!(
            "git path `{path}` contains control characters"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::Git(format!(
                "git path `{path}` contains disallowed path segment `{segment}`"
            )));
        }
    }
    Ok(())
}

/// Reads `<path>` at `<rev>` using `git show --no-textconv --end-of-options <rev>:<path> --`.
///
/// # Errors
/// Returns [`Error::Git`] if `rev` or `path` fails validation, `git` cannot be
/// executed, `git show` exits non-zero, or the blob is not valid UTF-8.
pub fn read_git_blob(repo_dir: Option<&Path>, rev: &str, path: &str) -> Result<String> {
    validate_git_rev(rev)?;
    validate_git_path(path)?;

    let spec = format!("{rev}:{path}");
    let mut cmd = Command::new("git");
    if let Some(dir) = repo_dir {
        cmd.current_dir(dir);
    }
    cmd.args(["show", "--no-textconv", "--end-of-options", &spec, "--"]);

    let output = cmd
        .output()
        .map_err(|err| Error::Git(format!("failed to invoke `git`: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        return Err(Error::Git(format!(
            "`git show {spec}` failed (exit {}): {detail}",
            output
                .status
                .code()
                .map_or_else(|| String::from("signal"), |c| c.to_string())
        )));
    }

    String::from_utf8(output.stdout)
        .map_err(|err| Error::Git(format!("blob `{spec}` is not valid UTF-8: {err}")))
}
