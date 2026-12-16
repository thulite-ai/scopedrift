//! Fail-closed waiver allowlist pinned by `(tool, finding_kind, after_sha256, reason)`.

use std::collections::BTreeSet;

use crate::diff::{DiffReport, FindingKind, StaleWaiver};
use crate::error::{Error, Result};
use crate::sha256::is_valid_sha256_hex;
use crate::toml::{TomlTable, TomlValue, parse_toml};

/// A single fail-closed waiver entry.
///
/// Waivers only approve findings whose tool's canonical `after_sha256` exactly
/// matches [`Waiver::after_sha256`]. If `path` is specified, only findings at
/// that exact field path are approved. If the tool mutates again, the hash
/// mismatches and the waiver is automatically refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiver {
    /// Name of the tool being waived.
    pub tool: String,
    /// Exact finding classification being waived.
    pub finding_kind: FindingKind,
    /// Optional exact field path scoping this approval (e.g. `inputSchema.properties.path.maxLength`).
    pub path: Option<String>,
    /// Required 64-char lowercase hex SHA-256 digest of the tool after the change.
    pub after_sha256: String,
    /// Human-provided approval justification (required, non-empty).
    pub reason: String,
}

const ALLOWED_WAIVER_KEYS: [&str; 5] = ["tool", "finding_kind", "path", "after_sha256", "reason"];

/// Parses a TOML waiver file containing `[[waiver]]` entries.
///
/// # Errors
/// Returns [`Error::TomlParse`] or [`Error::Waiver`] if any field is missing,
/// unknown, empty, or contains an invalid finding kind or SHA-256 hex digest.
pub fn parse_waivers(input: &str) -> Result<Vec<Waiver>> {
    let root = parse_toml(input)?;
    for key in root.keys() {
        if key != "waiver" {
            return Err(Error::Waiver(format!(
                "unknown top-level key `{key}` in waiver file (expected `[[waiver]]`)"
            )));
        }
    }

    let Some(val) = root.get("waiver") else {
        return Ok(Vec::new());
    };
    let Some(entries) = val.as_array() else {
        return Err(Error::Waiver(String::from(
            "`waiver` must be an array of tables (`[[waiver]]`)",
        )));
    };

    let mut waivers = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        let Some(table) = entry.as_table() else {
            return Err(Error::Waiver(format!(
                "`[[waiver]]` entry at index {idx} must be a table"
            )));
        };
        waivers.push(parse_waiver_entry(table, idx)?);
    }
    Ok(waivers)
}

fn parse_waiver_entry(table: &TomlTable, idx: usize) -> Result<Waiver> {
    for key in table.keys() {
        if !ALLOWED_WAIVER_KEYS.contains(&key.as_str()) {
            return Err(Error::Waiver(format!(
                "unknown key `{key}` in `[[waiver]]` entry at index {idx}"
            )));
        }
    }

    let tool = required_non_empty_string(table, "tool", idx)?;
    let kind_str = required_non_empty_string(table, "finding_kind", idx)?;
    let finding_kind = FindingKind::parse_name(&kind_str).ok_or_else(|| {
        Error::Waiver(format!(
            "`[[waiver]]` entry {idx} has invalid `finding_kind` `{kind_str}`"
        ))
    })?;
    let after_sha256 = required_non_empty_string(table, "after_sha256", idx)?;
    if !is_valid_sha256_hex(&after_sha256) {
        return Err(Error::Waiver(format!(
            "`[[waiver]]` entry {idx} has invalid `after_sha256` `{after_sha256}` (expected 64 lowercase hex chars)"
        )));
    }
    let reason = required_non_empty_string(table, "reason", idx)?;
    let path = match table.get("path") {
        None => None,
        Some(TomlValue::String(s)) => {
            if s.trim().is_empty() {
                return Err(Error::Waiver(format!(
                    "`[[waiver]]` entry {idx} field `path` cannot be empty"
                )));
            }
            Some(s.clone())
        }
        Some(_) => {
            return Err(Error::Waiver(format!(
                "`[[waiver]]` entry {idx} field `path` must be a string"
            )));
        }
    };

    Ok(Waiver {
        tool,
        finding_kind,
        path,
        after_sha256,
        reason,
    })
}

fn required_non_empty_string(table: &TomlTable, key: &str, idx: usize) -> Result<String> {
    let Some(TomlValue::String(s)) = table.get(key) else {
        return Err(Error::Waiver(format!(
            "`[[waiver]]` entry {idx} missing string field `{key}`"
        )));
    };
    if s.trim().is_empty() {
        return Err(Error::Waiver(format!(
            "`[[waiver]]` entry {idx} field `{key}` cannot be empty"
        )));
    }
    Ok(s.clone())
}

/// Applies fail-closed waivers to `report`.
///
/// Matching findings whose tool's `after_sha256` exactly matches the waiver's
/// `after_sha256` are marked `waived = true`. Waivers matching `(tool, kind)`
/// whose `after_sha256` mismatches are refused and recorded in
/// [`DiffReport::stale_waivers`].
pub fn apply_waivers(report: &mut DiffReport, waivers: &[Waiver]) {
    let mut seen_stale: BTreeSet<(String, FindingKind, String)> = BTreeSet::new();

    for finding in &mut report.findings {
        let mut exact_match: Option<&Waiver> = None;
        let mut mismatched: Vec<&Waiver> = Vec::new();

        for w in waivers {
            let path_ok = w.path.as_deref().is_none_or(|p| p == finding.path);
            if w.tool == finding.tool && w.finding_kind == finding.kind && path_ok {
                if finding.after_sha256.as_deref() == Some(w.after_sha256.as_str()) {
                    exact_match = Some(w);
                    break;
                }
                mismatched.push(w);
            }
        }

        if let Some(matched) = exact_match {
            finding.waived = true;
            finding.waiver_reason = Some(matched.reason.clone());
        } else {
            for w in mismatched {
                let dedup_key = (w.tool.clone(), w.finding_kind, w.after_sha256.clone());
                if seen_stale.insert(dedup_key) {
                    report.stale_waivers.push(StaleWaiver {
                        tool: w.tool.clone(),
                        finding_kind: w.finding_kind,
                        expected_sha256: w.after_sha256.clone(),
                        actual_sha256: finding.after_sha256.clone(),
                        reason: w.reason.clone(),
                    });
                }
            }
        }
    }

    report.stale_waivers.sort_by(|a, b| {
        a.tool
            .cmp(&b.tool)
            .then_with(|| a.finding_kind.cmp(&b.finding_kind))
            .then_with(|| a.expected_sha256.cmp(&b.expected_sha256))
    });
}
