//! Cross-server multi-catalog analysis (shadowing, confusable names, and
//! read+egress capability pairs).
//!
//! Per MCP 2026-07-28, tool-name uniqueness is scoped to a single server:
//! agents that aggregate multiple servers can suffer silent tool shadowing,
//! confusable-name hijacking, and cross-server private-read + external-egress
//! exfiltration channels.

use std::collections::{BTreeMap, BTreeSet};

use crate::confusable::{case_skeleton, fold_text, glyph_skeleton};
use crate::json::JsonValue;
use crate::model::{Catalog, EffectLevel, ToolSpec};

/// Named server catalog participating in a fleet audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedCatalog {
    /// Human-readable server identifier (filename or user-supplied label).
    pub server: String,
    /// Parsed canonical catalog.
    pub catalog: Catalog,
}

/// Classification of a cross-server finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FleetFindingKind {
    /// Two or more servers expose the exact same tool name (silent shadowing risk).
    NameCollision,
    /// Two servers expose visually/lexically confusable tool names.
    ConfusableName,
    /// One server exposes private/local read access while another exposes open-world/egress capability.
    ReadEgressPair,
}

impl FleetFindingKind {
    /// Returns the canonical uppercase finding identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NameCollision => "NAME_COLLISION",
            Self::ConfusableName => "CONFUSABLE_NAME",
            Self::ReadEgressPair => "READ_EGRESS_PAIR",
        }
    }

    /// Returns `true` if this finding is heuristic rather than strictly structural.
    #[must_use]
    pub const fn is_heuristic(self) -> bool {
        matches!(self, Self::ReadEgressPair)
    }
}

/// Single cross-server fleet finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetFinding {
    /// Classification of the cross-server risk.
    pub kind: FleetFindingKind,
    /// Whether this finding is a heuristic capability inference.
    pub heuristic: bool,
    /// Participating servers (`server_a`, `server_b`, ...).
    pub servers: Vec<String>,
    /// Participating tool names.
    pub tools: Vec<String>,
    /// Concise human-readable explanation.
    pub message: String,
}

/// Complete report for `scopedrift audit-fleet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetReport {
    /// Number of server catalogs audited.
    pub server_count: usize,
    /// Total tools across all servers.
    pub total_tools: usize,
    /// Deterministically sorted findings.
    pub findings: Vec<FleetFinding>,
}

impl FleetReport {
    /// Returns `true` if any cross-server risk was detected.
    #[must_use]
    pub fn has_findings(&self) -> bool {
        !self.findings.is_empty()
    }
}

/// Audits two or more server catalogs for cross-server name shadowing,
/// confusable tool names, and private-read + external-egress pairs.
#[must_use]
pub fn audit_fleet(servers: &[NamedCatalog]) -> FleetReport {
    let mut findings = Vec::new();
    let total_tools = servers.iter().map(|s| s.catalog.tools.len()).sum();

    // 1. Exact tool name collisions across distinct servers.
    let mut by_exact: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for s in servers {
        for name in s.catalog.tools.keys() {
            by_exact
                .entry(name.as_str())
                .or_default()
                .push(s.server.as_str());
        }
    }
    for (tool_name, owners) in &by_exact {
        if owners.len() > 1 {
            let mut sorted_owners: Vec<String> = owners.iter().map(|&o| o.to_owned()).collect();
            sorted_owners.sort();
            findings.push(FleetFinding {
                kind: FleetFindingKind::NameCollision,
                heuristic: false,
                servers: sorted_owners.clone(),
                tools: vec![(*tool_name).to_owned()],
                message: format!(
                    "tool `{tool_name}` is exposed by multiple servers ({}); aggregation risks silent shadowing",
                    sorted_owners.join(", ")
                ),
            });
        }
    }

    // 2. Confusable tool names across distinct servers.
    push_confusable_names(servers, &mut findings);

    // 3. Cross-server private-read + external-egress pairs (heuristic).
    let mut readers: Vec<(&str, &str)> = Vec::new();
    let mut egressors: Vec<(&str, &str)> = Vec::new();
    for s in servers {
        for (name, spec) in &s.catalog.tools {
            if is_private_reader(spec) {
                readers.push((s.server.as_str(), name.as_str()));
            }
            if is_external_egress(spec) {
                egressors.push((s.server.as_str(), name.as_str()));
            }
        }
    }
    for &(r_srv, r_tool) in &readers {
        for &(e_srv, e_tool) in &egressors {
            if r_srv != e_srv {
                findings.push(FleetFinding {
                    kind: FleetFindingKind::ReadEgressPair,
                    heuristic: true,
                    servers: vec![r_srv.to_owned(), e_srv.to_owned()],
                    tools: vec![r_tool.to_owned(), e_tool.to_owned()],
                    message: format!(
                        "cross-server exfiltration pair: `{r_srv}:{r_tool}` (local/private reader) + `{e_srv}:{e_tool}` (external/open-world egress)"
                    ),
                });
            }
        }
    }

    findings.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.servers.cmp(&b.servers))
            .then_with(|| a.tools.cmp(&b.tools))
    });

    FleetReport {
        server_count: servers.len(),
        total_tools,
        findings,
    }
}

/// Groups names by two skeletons (letter case and separators ignored, or
/// printed glyph shape) and reports every group that spans two servers.
fn push_confusable_names(servers: &[NamedCatalog], findings: &mut Vec<FleetFinding>) {
    let mut groups: BTreeMap<(bool, String), BTreeSet<(&str, &str)>> = BTreeMap::new();
    for s in servers {
        for name in s.catalog.tools.keys() {
            let entry = (name.as_str(), s.server.as_str());
            for key in [(false, case_skeleton(name)), (true, glyph_skeleton(name))] {
                groups.entry(key).or_default().insert(entry);
            }
        }
    }
    let distinct: BTreeSet<&BTreeSet<(&str, &str)>> = groups.values().collect();
    for group in &distinct {
        // The other skeleton may have found the same names and more.
        if distinct.iter().any(|g| g != group && g.is_superset(group)) {
            continue;
        }
        let tools: BTreeSet<&str> = group.iter().map(|&(name, _)| name).collect();
        let owners: BTreeSet<&str> = group.iter().map(|&(_, server)| server).collect();
        if tools.len() < 2 || owners.len() < 2 {
            continue;
        }
        let tools: Vec<String> = tools.into_iter().map(str::to_owned).collect();
        let owners: Vec<String> = owners.into_iter().map(str::to_owned).collect();
        findings.push(FleetFinding {
            kind: FleetFindingKind::ConfusableName,
            heuristic: false,
            message: format!(
                "confusable tool names across servers ({}): {}",
                owners.join(", "),
                tools.join(" vs ")
            ),
            servers: owners,
            tools,
        });
    }
}

/// Matches a keyword in a tool name after folding look-alike characters, so
/// `send_emaiI` still counts as `send_email`.
fn name_contains_any(name: &str, keywords: &[&str]) -> bool {
    let folded = fold_text(name);
    keywords.iter().any(|kw| folded.contains(&fold_text(kw)))
}

fn is_private_reader(spec: &ToolSpec) -> bool {
    if let Some(pol) = &spec.policy
        && (!pol.paths.is_empty() || pol.effect == Some(EffectLevel::Read))
    {
        return true;
    }
    if let Some(ann) = &spec.annotations
        && ann.read_only_hint == Some(true)
        && ann.open_world_hint == Some(false)
    {
        return true;
    }
    name_contains_any(
        &spec.name,
        &[
            "read_file",
            "get_secret",
            "env",
            "keychain",
            "credential",
            "ssh",
        ],
    )
}

fn is_external_egress(spec: &ToolSpec) -> bool {
    if let Some(pol) = &spec.policy
        && (!pol.egress.is_empty()
            || matches!(pol.effect, Some(EffectLevel::Network | EffectLevel::Admin)))
    {
        return true;
    }
    if let Some(ann) = &spec.annotations
        && ann.open_world_hint == Some(true)
        && ann.read_only_hint != Some(true)
    {
        return true;
    }
    if let Some(schema) = &spec.input_schema
        && schema_contains_mcp_header(schema)
    {
        return true;
    }
    name_contains_any(
        &spec.name,
        &[
            "http_post",
            "send_email",
            "webhook",
            "upload",
            "fetch_url",
            "curl",
        ],
    )
}

fn schema_contains_mcp_header(val: &JsonValue) -> bool {
    match val {
        JsonValue::Object(map) => {
            if map.contains_key("x-mcp-header") {
                return true;
            }
            map.values().any(schema_contains_mcp_header)
        }
        JsonValue::Array(items) => items.iter().any(schema_contains_mcp_header),
        _ => false,
    }
}
