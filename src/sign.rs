//! Lockfile SHA-256 pinning and delegated OpenSSH signature verification.
//!
//! Rather than implementing homemade asymmetric cryptography, `scopedrift`
//! delegates cryptographic signing and verification to `ssh-keygen -Y`, matching
//! standard Git/OpenSSH `allowed_signers` trust anchors and hardware keys.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::error::{Error, Result};
use crate::sha256::{Sha256, is_valid_sha256_hex};

/// Default OpenSSH signature namespace for `scopedrift` lockfiles.
pub const DEFAULT_SSH_NAMESPACE: &str = "scopedrift-lock";

/// Computes the lowercase hex SHA-256 digest of raw bytes (matches `sha256sum`).
#[must_use]
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize_hex()
}

/// Verifies that raw lockfile bytes match an externally anchored SHA-256 digest.
///
/// # Errors
/// Returns [`Error::Usage`] if `expected_hex` is not 64 lowercase hex chars, or
/// [`Error::Signature`] if the computed digest differs.
pub fn verify_lockfile_sha256(lock_bytes: &[u8], expected_hex: &str) -> Result<String> {
    if !is_valid_sha256_hex(expected_hex) {
        return Err(Error::Usage(format!(
            "invalid `--expect-lock-sha256` value `{expected_hex}` (expected 64 lowercase hex chars)"
        )));
    }
    let actual = sha256_bytes_hex(lock_bytes);
    if actual != expected_hex {
        return Err(Error::Signature(format!(
            "lockfile SHA-256 pin mismatch: expected {expected_hex}, actual {actual}"
        )));
    }
    Ok(actual)
}

/// Signs `target_file` using `ssh-keygen -Y sign`, writing `<target_file>.sig`.
///
/// # Errors
/// Returns [`Error::Usage`] on unsafe argument values or [`Error::Signature`]
/// if `ssh-keygen` fails.
pub fn sign_file_ssh(key_path: &Path, namespace: &str, target_file: &Path) -> Result<()> {
    validate_ssh_namespace(namespace)?;
    reject_leading_dash(key_path, "--sign-key")?;
    reject_leading_dash(target_file, "target file")?;

    let out = Command::new("ssh-keygen")
        .arg("-Y")
        .arg("sign")
        .arg("-f")
        .arg(key_path)
        .arg("-n")
        .arg(namespace)
        .arg(target_file)
        .output()
        .map_err(|e| Error::Signature(format!("failed to execute `ssh-keygen`: {e}")))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(Error::Signature(format!(
            "`ssh-keygen -Y sign` failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

/// Verifies `payload` against a detached OpenSSH signature using
/// `ssh-keygen -Y verify` and an `allowed_signers` file.
///
/// # Errors
/// Returns [`Error::Usage`] on invalid parameters or [`Error::Signature`] if
/// verification fails or `ssh-keygen` cannot run.
pub fn verify_bytes_ssh(
    payload: &[u8],
    sig_path: &Path,
    allowed_signers: &Path,
    principal: &str,
    namespace: &str,
) -> Result<()> {
    validate_ssh_namespace(namespace)?;
    validate_principal(principal)?;
    reject_leading_dash(sig_path, "--sig")?;
    reject_leading_dash(allowed_signers, "--allowed-signers")?;

    let mut child = Command::new("ssh-keygen")
        .arg("-Y")
        .arg("verify")
        .arg("-f")
        .arg(allowed_signers)
        .arg("-I")
        .arg(principal)
        .arg("-n")
        .arg(namespace)
        .arg("-s")
        .arg(sig_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Signature(format!("failed to execute `ssh-keygen`: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload)
            .map_err(|e| Error::Signature(format!("failed piping payload to `ssh-keygen`: {e}")))?;
    }

    let out = child
        .wait_with_output()
        .map_err(|e| Error::Signature(format!("failed waiting on `ssh-keygen`: {e}")))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(Error::Signature(format!(
            "`ssh-keygen -Y verify` rejected signature: {detail}"
        )));
    }
    Ok(())
}

fn validate_ssh_namespace(ns: &str) -> Result<()> {
    if ns.is_empty()
        || ns.starts_with('-')
        || !ns
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
    {
        return Err(Error::Usage(format!(
            "invalid SSH signature namespace `{ns}`"
        )));
    }
    Ok(())
}

fn validate_principal(principal: &str) -> Result<()> {
    if principal.is_empty() || principal.starts_with('-') || principal.chars().any(char::is_control)
    {
        return Err(Error::Usage(format!("invalid SSH principal `{principal}`")));
    }
    Ok(())
}

fn reject_leading_dash(path: &Path, label: &str) -> Result<()> {
    if path
        .to_str()
        .is_some_and(|s| s.starts_with('-') || s.chars().any(char::is_control))
    {
        return Err(Error::Usage(format!(
            "unsafe {label} path `{}`",
            path.display()
        )));
    }
    Ok(())
}
