//! Lockfile SHA-256 pinning and delegated OpenSSH signature verification.
//!
//! Rather than implementing homemade asymmetric cryptography, `scopedrift`
//! delegates cryptographic signing and verification to `ssh-keygen -Y`, matching
//! standard Git/OpenSSH `allowed_signers` trust anchors and hardware keys.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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

/// Signs `payload` with `ssh-keygen -Y sign` and returns the armored detached
/// signature.
///
/// The bytes travel over stdin, so the signature covers exactly the buffer the
/// caller hashed, never a file that could change in between.
///
/// # Errors
/// Returns [`Error::Usage`] on unsafe argument values or [`Error::Signature`]
/// if `ssh-keygen` fails.
pub fn sign_bytes_ssh(key_path: &Path, namespace: &str, payload: &[u8]) -> Result<Vec<u8>> {
    validate_ssh_namespace(namespace)?;
    let key_arg = safe_path_arg(key_path, "--sign-key")?;
    let mut command = Command::new("ssh-keygen");
    command
        .args(["-Y", "sign", "-f"])
        .arg(key_arg)
        .args(["-n", namespace]);
    let out = run_with_stdin(command, payload)?;
    if !out.status.success() {
        return Err(Error::Signature(format!(
            "`ssh-keygen -Y sign` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    if !out.stdout.starts_with(b"-----BEGIN SSH SIGNATURE-----") {
        return Err(Error::Signature(String::from(
            "`ssh-keygen -Y sign` returned no signature",
        )));
    }
    Ok(out.stdout)
}

/// Reads `target_file` once, signs those bytes, and writes `<target_file>.sig`.
///
/// # Errors
/// Returns [`Error::Usage`] on unsafe argument values, [`Error::IoPath`] if a file
/// cannot be read or written, or [`Error::Signature`] if `ssh-keygen` fails.
pub fn sign_file_ssh(key_path: &Path, namespace: &str, target_file: &Path) -> Result<()> {
    safe_path_arg(target_file, "target file")?;
    let bytes = std::fs::read(target_file).map_err(|err| Error::io_read(target_file, err))?;
    let signature = sign_bytes_ssh(key_path, namespace, &bytes)?;
    let sig_path = signature_path(target_file);
    std::fs::write(&sig_path, signature).map_err(|err| Error::io_write(&sig_path, err))?;
    Ok(())
}

/// Detached signature path for `file`: the same name with `.sig` appended.
#[must_use]
pub fn signature_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".sig");
    PathBuf::from(name)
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
    let sig_arg = safe_path_arg(sig_path, "--sig")?;
    let signers_arg = safe_path_arg(allowed_signers, "--allowed-signers")?;

    let mut command = Command::new("ssh-keygen");
    command
        .args(["-Y", "verify", "-f"])
        .arg(signers_arg)
        .args(["-I", principal, "-n", namespace, "-s"])
        .arg(sig_arg);
    let out = run_with_stdin(command, payload)?;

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

/// Validates a path and returns it in a form `ssh-keygen` cannot read as an
/// option: absolute, or starting with `./`.
///
/// The check works on raw bytes so a path that is not UTF-8 gets no exemption.
fn safe_path_arg(path: &Path, label: &str) -> Result<PathBuf> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || bytes.starts_with(b"-") || bytes.iter().any(u8::is_ascii_control) {
        return Err(Error::Usage(format!(
            "unsafe {label} path `{}`",
            path.display()
        )));
    }
    Ok(if path.is_absolute() {
        path.to_owned()
    } else {
        Path::new(".").join(path)
    })
}

fn run_with_stdin(mut command: Command, payload: &[u8]) -> Result<Output> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Signature(format!("failed to execute `ssh-keygen`: {e}")))?;
    let piped = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(payload),
        None => Ok(()),
    };
    let out = child
        .wait_with_output()
        .map_err(|e| Error::Signature(format!("failed waiting on `ssh-keygen`: {e}")))?;
    // When `ssh-keygen` quits early its own message explains the broken pipe.
    match piped {
        Err(e) if out.status.success() => Err(Error::Signature(format!(
            "failed piping payload to `ssh-keygen`: {e}"
        ))),
        _ => Ok(out),
    }
}
