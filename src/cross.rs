//! Cross-server multi-catalog analysis (shadowing, confusable names, and
//! read+egress capability pairs).
//!
//! Per MCP 2026-07-28, tool-name uniqueness is scoped to a single server:
//! agents that aggregate multiple servers can suffer silent tool shadowing,
//! confusable-name hijacking, and cross-server private-read + external-egress
//! exfiltration channels.

use std::collections::BTreeMap;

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

    // 2. Confusable tool names across distinct servers (case/separator/invisible-char folded).
    let mut by_skeleton: BTreeMap<String, Vec<(&str, &str)>> = BTreeMap::new();
    for s in servers {
        for name in s.catalog.tools.keys() {
            let skel = confusable_skeleton(name);
            by_skeleton
                .entry(skel)
                .or_default()
                .push((s.server.as_str(), name.as_str()));
        }
    }
    for entries in by_skeleton.values() {
        let mut distinct_names: Vec<&str> = entries.iter().map(|&(_, n)| n).collect();
        distinct_names.sort_unstable();
        distinct_names.dedup();
        if distinct_names.len() > 1 {
            let mut srv_list: Vec<String> = entries.iter().map(|&(s, _)| s.to_owned()).collect();
            srv_list.sort();
            srv_list.dedup();
            if srv_list.len() > 1 {
                let tools: Vec<String> = distinct_names.iter().map(|&n| n.to_owned()).collect();
                findings.push(FleetFinding {
                    kind: FleetFindingKind::ConfusableName,
                    heuristic: false,
                    servers: srv_list.clone(),
                    tools: tools.clone(),
                    message: format!(
                        "confusable tool names across servers ({}): {}",
                        srv_list.join(", "),
                        tools.join(" vs ")
                    ),
                });
            }
        }
    }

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

fn confusable_skeleton(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        let cp = ch as u32;
        // Strip zero-width, bidi, TAG-block, variation selectors, and separators (`-`, `_`, `.`, space).
        if matches!(
            cp,
            0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x2069
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xE0000..=0xE007F
                | 0xE0100..=0xE01EF
        ) || matches!(ch, '-' | '_' | '.' | ' ')
        {
            continue;
        }
        // Basic Cyrillic/Greek ASCII lookalikes for Latin letters.
        let folded = match ch {
            '\u{0430}' | '\u{0410}' => 'a',
            '\u{0435}' | '\u{0415}' => 'e',
            '\u{043E}' | '\u{041E}' => 'o',
            '\u{0440}' | '\u{0420}' => 'p',
            '\u{0441}' | '\u{0421}' => 'c',
            '\u{0445}' | '\u{0425}' => 'x',
            '\u{0456}' | '\u{0406}' => 'i',
            other => other,
        };
        for lc in folded.to_lowercase() {
            out.push(lc);
        }
    }
    out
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
    let lower = spec.name.to_ascii_lowercase();
    [
        "read_file",
        "get_secret",
        "env",
        "keychain",
        "credential",
        "ssh",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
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
    let lower = spec.name.to_ascii_lowercase();
    [
        "http_post",
        "send_email",
        "webhook",
        "upload",
        "fetch_url",
        "curl",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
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
