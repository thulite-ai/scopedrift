//! Rug-pull lockfile (`SCOPEDRIFT-LOCK-1`) generation, integrity verification,
//! and structural drift pinpointing.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::diff::{DiffReport, diff_catalogs};
use crate::error::{Error, Result};
use crate::json::{JsonValue, parse_json};
use crate::model::{Catalog, InputFormat, ToolSpec, compute_catalog_digest};
use crate::sha256::is_valid_sha256_hex;
use crate::toml::{TomlTable, TomlValue, format_toml_basic_string, parse_toml};

/// Lockfile schema format identifier.
pub const LOCKFILE_FORMAT: &str = "SCOPEDRIFT-LOCK-1";

/// A pinned tool entry inside a [`Lockfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedTool {
    /// Unique tool name.
    pub name: String,
    /// Canonical SHA-256 digest of [`LockedTool::spec`].
    pub sha256: String,
    /// Canonical tool specification pinned at lock time.
    pub spec: ToolSpec,
}

/// Deterministic `SCOPEDRIFT-LOCK-1` rug-pull lockfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lockfile {
    /// Source catalog format recorded when the lockfile was created.
    pub source_format: InputFormat,
    /// Canonical SHA-256 digest of the entire catalog.
    pub catalog_sha256: String,
    /// Canonical A2A header, bound to the skill digests by `catalog_sha256`.
    pub agent_card: Option<JsonValue>,
    /// Pinned tools keyed by unique name in sorted order.
    pub tools: BTreeMap<String, LockedTool>,
}

const ALLOWED_LOCK_TOP_KEYS: [&str; 5] = [
    "format",
    "source_format",
    "catalog_sha256",
    "agent_card",
    "tool",
];
const ALLOWED_LOCK_TOOL_KEYS: [&str; 3] = ["name", "sha256", "canonical"];

impl Lockfile {
    /// Constructs a deterministic lockfile from a parsed [`Catalog`].
    #[must_use]
    pub fn from_catalog(catalog: &Catalog) -> Self {
        let mut tools = BTreeMap::new();
        for (name, spec) in &catalog.tools {
            tools.insert(
                name.clone(),
                LockedTool {
                    name: name.clone(),
                    sha256: spec.sha256_hex(),
                    spec: spec.clone(),
                },
            );
        }
        Self {
            source_format: catalog.format,
            agent_card: catalog.agent_card.clone(),
            catalog_sha256: catalog.catalog_sha256_hex(),
            tools,
        }
    }

    /// Serializes this lockfile to deterministic `SCOPEDRIFT-LOCK-1` TOML text.
    #[must_use]
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# {LOCKFILE_FORMAT}");
        let _ = writeln!(
            out,
            "format = {}",
            format_toml_basic_string(LOCKFILE_FORMAT)
        );
        let _ = writeln!(
            out,
            "source_format = {}",
            format_toml_basic_string(self.source_format.as_str())
        );
        let _ = writeln!(
            out,
            "catalog_sha256 = {}",
            format_toml_basic_string(&self.catalog_sha256)
        );
        if let Some(card) = &self.agent_card {
            let _ = writeln!(
                out,
                "agent_card = {}",
                format_toml_basic_string(&card.to_canonical_json())
            );
        }
        for locked in self.tools.values() {
            let canonical_json = locked.spec.to_canonical_json();
            out.push('\n');
            out.push_str("[[tool]]\n");
            let _ = writeln!(out, "name = {}", format_toml_basic_string(&locked.name));
            let _ = writeln!(out, "sha256 = {}", format_toml_basic_string(&locked.sha256));
            let _ = writeln!(
                out,
                "canonical = {}",
                format_toml_basic_string(&canonical_json)
            );
        }
        out
    }

    /// Parses and cryptographically verifies the internal integrity of a
    /// `SCOPEDRIFT-LOCK-1` lockfile.
    ///
    /// Fails closed if any per-tool digest or the catalog digest does not match
    /// the embedded canonical specifications.
    ///
    /// # Errors
    /// Returns [`Error::TomlParse`] or [`Error::Lockfile`] on malformed,
    /// unsupported, or tampered lockfiles.
    pub fn parse(input: &str) -> Result<Self> {
        let root = parse_toml(input)?;
        for key in root.keys() {
            if !ALLOWED_LOCK_TOP_KEYS.contains(&key.as_str()) {
                return Err(Error::Lockfile(format!(
                    "unknown top-level key `{key}` in lockfile"
                )));
            }
        }

        let format = required_lock_str(&root, "format")?;
        if format != LOCKFILE_FORMAT {
            return Err(Error::Lockfile(format!(
                "unsupported lockfile format `{format}` (expected `{LOCKFILE_FORMAT}`)"
            )));
        }

        let source_fmt_str = required_lock_str(&root, "source_format")?;
        let source_format = InputFormat::parse_name(source_fmt_str).ok_or_else(|| {
            Error::Lockfile(format!(
                "invalid lockfile `source_format` `{source_fmt_str}`"
            ))
        })?;

        let agent_card = match (source_format, root.get("agent_card")) {
            (InputFormat::A2a, Some(TomlValue::String(raw))) => {
                let card = parse_json(raw)
                    .and_then(crate::a2a::header)
                    .map_err(|err| Error::Lockfile(format!("invalid A2A header: {err}")))?;
                Some(card)
            }
            (InputFormat::A2a, _) | (_, Some(_)) => {
                return Err(Error::Lockfile(String::from(
                    "agent_card missing or inconsistent with source_format",
                )));
            }
            (_, None) => None,
        };
        let catalog_sha256 = required_lock_str(&root, "catalog_sha256")?;
        if !is_valid_sha256_hex(catalog_sha256) {
            return Err(Error::Lockfile(format!(
                "invalid `catalog_sha256` `{catalog_sha256}` in lockfile"
            )));
        }

        let mut tools = BTreeMap::new();
        if let Some(tool_val) = root.get("tool") {
            let Some(entries) = tool_val.as_array() else {
                return Err(Error::Lockfile(String::from(
                    "`tool` in lockfile must be an array of tables (`[[tool]]`)",
                )));
            };
            for (idx, entry) in entries.iter().enumerate() {
                let Some(table) = entry.as_table() else {
                    return Err(Error::Lockfile(format!(
                        "`[[tool]]` entry at index {idx} must be a table"
                    )));
                };
                let locked = parse_locked_tool(table, idx)?;
                if source_format == InputFormat::A2a {
                    crate::a2a::validate_locked_skill(&locked.spec)?;
                }
                if tools.contains_key(&locked.name) {
                    return Err(Error::Lockfile(format!(
                        "duplicate tool `{}` in lockfile",
                        locked.name
                    )));
                }
                tools.insert(locked.name.clone(), locked);
            }
        }

        // Verify whole-catalog digest integrity.
        let recomputed_catalog = compute_catalog_digest(
            tools
                .iter()
                .map(|(name, locked)| (name.as_str(), locked.sha256.as_str())),
        );
        let recomputed_catalog = crate::a2a::bind_card(agent_card.as_ref(), recomputed_catalog);
        if recomputed_catalog != catalog_sha256 {
            return Err(Error::Lockfile(format!(
                "lockfile integrity check failed: `catalog_sha256` mismatch (recorded {catalog_sha256}, computed {recomputed_catalog})"
            )));
        }

        Ok(Self {
            source_format,
            agent_card,
            catalog_sha256: catalog_sha256.to_owned(),
            tools,
        })
    }

    /// Reconstructs the pinned [`Catalog`] from this verified lockfile.
    #[must_use]
    pub fn to_catalog(&self) -> Catalog {
        let tools = self
            .tools
            .iter()
            .map(|(name, locked)| (name.clone(), locked.spec.clone()))
            .collect();
        Catalog {
            format: self.source_format,
            agent_card: self.agent_card.clone(),
            tools,
        }
    }

    /// Verifies `current` against this pinned lockfile and returns a full
    /// structural [`DiffReport`] pinpointing every added, removed, or mutated tool.
    ///
    /// A lockfile pins digests. A tool whose digest moved without any other
    /// finding, such as one with its `anyOf` branches in a new order, gets one
    /// [`ChangedNeutral`](crate::diff::FindingKind::ChangedNeutral) finding.
    #[must_use]
    pub fn verify(&self, current: &Catalog) -> DiffReport {
        let pinned = self.to_catalog();
        let mut report = diff_catalogs(&pinned, current);
        report.name_silent_changes(&pinned, current);
        report
    }
}

fn required_lock_str<'a>(table: &'a TomlTable, key: &str) -> Result<&'a str> {
    table
        .get(key)
        .and_then(TomlValue::as_str)
        .ok_or_else(|| Error::Lockfile(format!("lockfile missing string field `{key}`")))
}

fn parse_locked_tool(table: &TomlTable, idx: usize) -> Result<LockedTool> {
    for key in table.keys() {
        if !ALLOWED_LOCK_TOOL_KEYS.contains(&key.as_str()) {
            return Err(Error::Lockfile(format!(
                "unknown key `{key}` in lockfile `[[tool]]` entry at index {idx}"
            )));
        }
    }

    let name = required_lock_str(table, "name")?;
    if name.trim().is_empty() {
        return Err(Error::Lockfile(format!(
            "lockfile `[[tool]]` entry {idx} has empty `name`"
        )));
    }
    let sha256 = required_lock_str(table, "sha256")?;
    if !is_valid_sha256_hex(sha256) {
        return Err(Error::Lockfile(format!(
            "lockfile tool `{name}` has invalid `sha256` `{sha256}`"
        )));
    }
    let canonical = required_lock_str(table, "canonical")?;
    let spec = ToolSpec::from_canonical_json(canonical).map_err(|e| {
        Error::Lockfile(format!(
            "lockfile tool `{name}` has invalid canonical JSON: {e}"
        ))
    })?;
    if spec.name != name {
        return Err(Error::Lockfile(format!(
            "lockfile tool name mismatch: entry `{name}` vs canonical `{}`",
            spec.name
        )));
    }
    let recomputed = spec.sha256_hex();
    if recomputed != sha256 {
        return Err(Error::Lockfile(format!(
            "lockfile integrity check failed for tool `{name}`: sha256 mismatch (recorded {sha256}, computed {recomputed})"
        )));
    }

    Ok(LockedTool {
        name: name.to_owned(),
        sha256: sha256.to_owned(),
        spec,
    })
}
