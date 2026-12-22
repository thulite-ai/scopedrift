//! Deterministic, order-independent structural diff engine and severity lattice.

mod a2a;
mod text;

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::heuristic::{
    DescriptionDelta, analyze_description_change, scan_json_value_delta, scan_new_description,
    scan_new_json_value,
};
use crate::json::{JsonNumber, JsonValue};
use crate::model::{
    ApprovalLevel, Catalog, EffectLevel, InputFormat, ManifestPolicy, McpAnnotations, ToolSpec,
};
use crate::path::escape_segment;
use crate::refs::{KeywordShape, keyword_shape, mentions_reference, resolve_local_refs};
use crate::witness::{WideningWitness, synthesize_widening_witness_for_finding};

/// Classification of a single detected delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingKind {
    /// New tool added, MCP annotation downgraded, or manifest capability escalated.
    CapabilityWidened,
    /// Input schema broadened (new parameter, optionalized required field, loosened bounds, etc.).
    SchemaWidened,
    /// Heuristic detection of newly introduced prompt-injection cues or invisible Unicode smuggling.
    SuspiciousDescription,
    /// Non-suspicious change to a tool or parameter description.
    DescriptionDrift,
    /// Tool removed, capability restricted, schema tightened, or approval strengthened.
    Narrowed,
    /// Neutral metadata or whitespace-only change with no structural/security widening.
    ChangedNeutral,
}

impl FindingKind {
    /// Returns the canonical uppercase identifier for this finding kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CapabilityWidened => "CAPABILITY_WIDENED",
            Self::SchemaWidened => "SCHEMA_WIDENED",
            Self::SuspiciousDescription => "SUSPICIOUS_DESCRIPTION",
            Self::DescriptionDrift => "DESCRIPTION_DRIFT",
            Self::Narrowed => "NARROWED",
            Self::ChangedNeutral => "CHANGED_NEUTRAL",
        }
    }

    /// Parses an uppercase finding kind identifier.
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "CAPABILITY_WIDENED" => Some(Self::CapabilityWidened),
            "SCHEMA_WIDENED" => Some(Self::SchemaWidened),
            "SUSPICIOUS_DESCRIPTION" => Some(Self::SuspiciousDescription),
            "DESCRIPTION_DRIFT" => Some(Self::DescriptionDrift),
            "NARROWED" => Some(Self::Narrowed),
            "CHANGED_NEUTRAL" => Some(Self::ChangedNeutral),
            _ => None,
        }
    }

    /// Default severity level for this finding kind.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::CapabilityWidened | Self::SchemaWidened | Self::SuspiciousDescription => {
                Severity::High
            }
            Self::DescriptionDrift => Severity::Medium,
            Self::Narrowed | Self::ChangedNeutral => Severity::Info,
        }
    }

    /// Returns `true` if this finding kind is heuristic rather than purely structural.
    #[must_use]
    pub const fn is_heuristic(self) -> bool {
        matches!(self, Self::SuspiciousDescription)
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Severity tier for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// High-risk widening or suspicious prompt-injection heuristic.
    High,
    /// Medium-risk description drift.
    Medium,
    /// Informational narrowing or neutral edit.
    Info,
}

impl Severity {
    /// Returns the canonical lowercase string for this severity.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Info => "info",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Policy threshold controlling when `scopedrift` exits with status 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    /// Fail on `CAPABILITY_WIDENED`, `SCHEMA_WIDENED`, or `SUSPICIOUS_DESCRIPTION`.
    Widening,
    /// Fail on all `Widening` kinds plus any `DESCRIPTION_DRIFT`.
    Description,
    /// Fail on any finding (non-empty diff).
    Any,
}

impl FailOn {
    /// Returns the canonical lowercase CLI name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Widening => "widening",
            Self::Description => "description",
            Self::Any => "any",
        }
    }

    /// Parses a CLI `--fail-on` value.
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "widening" => Some(Self::Widening),
            "description" => Some(Self::Description),
            "any" => Some(Self::Any),
            _ => None,
        }
    }

    /// Returns `true` if an unwaived finding of `kind` violates this policy.
    #[must_use]
    pub const fn triggers_on(self, kind: FindingKind) -> bool {
        match self {
            Self::Widening => matches!(
                kind,
                FindingKind::CapabilityWidened
                    | FindingKind::SchemaWidened
                    | FindingKind::SuspiciousDescription
            ),
            Self::Description => matches!(
                kind,
                FindingKind::CapabilityWidened
                    | FindingKind::SchemaWidened
                    | FindingKind::SuspiciousDescription
                    | FindingKind::DescriptionDrift
            ),
            Self::Any => true,
        }
    }
}

impl fmt::Display for FailOn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single structured drift finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Name of the affected tool.
    pub tool: String,
    /// Classification of the change.
    pub kind: FindingKind,
    /// Severity tier.
    pub severity: Severity,
    /// Whether this finding is a heuristic signal rather than a structural proof.
    pub heuristic: bool,
    /// Field or schema path where the change occurred.
    pub path: String,
    /// Concise human-readable explanation of the delta.
    pub message: String,
    /// Optional rendered value before the change.
    pub before: Option<String>,
    /// Optional rendered value after the change.
    pub after: Option<String>,
    /// Canonical SHA-256 digest of the tool before the change, if present.
    pub before_sha256: Option<String>,
    /// Canonical SHA-256 digest of the tool after the change, if present.
    pub after_sha256: Option<String>,
    /// Whether an active waiver pinned to `after_sha256` approved this finding.
    pub waived: bool,
    /// Reason recorded in the matching waiver, if waived.
    pub waiver_reason: Option<String>,
    /// Optional constructive, self-verified JSON counterexample for schema widenings.
    pub witness: Option<WideningWitness>,
}

/// Diagnostic recording a waiver refused because `after_sha256` did not match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleWaiver {
    /// Tool named in the waiver.
    pub tool: String,
    /// Finding kind named in the waiver.
    pub finding_kind: FindingKind,
    /// SHA-256 digest pinned in the waiver.
    pub expected_sha256: String,
    /// Actual canonical SHA-256 digest of the tool in the `after` catalog, if present.
    pub actual_sha256: Option<String>,
    /// Reason from the refused waiver.
    pub reason: String,
}

/// Aggregate counts across a [`DiffReport`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiffSummary {
    /// Total number of findings.
    pub total: usize,
    /// Number of findings not covered by a valid waiver.
    pub unwaived: usize,
    /// Number of findings covered by a valid waiver.
    pub waived: usize,
    /// Count of `CAPABILITY_WIDENED` findings.
    pub capability_widened: usize,
    /// Count of `SCHEMA_WIDENED` findings.
    pub schema_widened: usize,
    /// Count of `SUSPICIOUS_DESCRIPTION` findings.
    pub suspicious_description: usize,
    /// Count of `DESCRIPTION_DRIFT` findings.
    pub description_drift: usize,
    /// Count of `NARROWED` findings.
    pub narrowed: usize,
    /// Count of `CHANGED_NEUTRAL` findings.
    pub changed_neutral: usize,
    /// Number of waivers refused due to `after_sha256` mismatch.
    pub stale_waivers: usize,
}

/// Full deterministic diff report between two catalogs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffReport {
    /// Format of the `before` catalog.
    pub before_format: InputFormat,
    /// Format of the `after` catalog.
    pub after_format: InputFormat,
    /// Canonical SHA-256 digest of the `before` catalog.
    pub before_catalog_sha256: String,
    /// Canonical SHA-256 digest of the `after` catalog.
    pub after_catalog_sha256: String,
    /// Number of tools in `before`.
    pub before_tool_count: usize,
    /// Number of tools in `after`.
    pub after_tool_count: usize,
    /// Deterministically sorted findings.
    pub findings: Vec<Finding>,
    /// Waivers refused because the tool mutated past the pinned `after_sha256`.
    pub stale_waivers: Vec<StaleWaiver>,
    /// Changed schemas whose `$ref`s could not be resolved locally, as
    /// `tool: schema: reason`. They were compared fail-closed without
    /// following the references.
    pub unresolved_refs: Vec<String>,
}

impl DiffReport {
    /// Returns `true` if there are no findings. Two catalogs can differ in ways no
    /// rule reports, so compare the catalog digests to learn whether they are identical.
    #[must_use]
    pub fn is_unchanged(&self) -> bool {
        self.findings.is_empty()
    }

    /// Returns `true` if any unwaived finding violates `fail_on`.
    #[must_use]
    pub fn has_violation(&self, fail_on: FailOn) -> bool {
        self.findings
            .iter()
            .any(|f| !f.waived && fail_on.triggers_on(f.kind))
    }

    /// Adds one neutral finding for every tool that both catalogs hold with
    /// different digests while no other finding names it.
    pub(crate) fn name_silent_changes(&mut self, before: &Catalog, after: &Catalog) {
        for (name, old) in &before.tools {
            let Some(new) = after.tools.get(name) else {
                continue;
            };
            let (old_sha, new_sha) = (old.sha256_hex(), new.sha256_hex());
            if old_sha == new_sha || self.findings.iter().any(|f| f.tool == *name) {
                continue;
            }
            self.findings.push(make_finding(
                name,
                FindingKind::ChangedNeutral,
                "tool",
                "digest differs from the pinned one; no rule describes the change",
                None,
                None,
                Some(old_sha),
                Some(new_sha),
            ));
        }
        sort_findings(&mut self.findings);
    }

    /// Computes summary counts for this report.
    #[must_use]
    pub fn summary(&self) -> DiffSummary {
        let mut s = DiffSummary {
            total: self.findings.len(),
            stale_waivers: self.stale_waivers.len(),
            ..DiffSummary::default()
        };
        for f in &self.findings {
            if f.waived {
                s.waived += 1;
            } else {
                s.unwaived += 1;
            }
            match f.kind {
                FindingKind::CapabilityWidened => s.capability_widened += 1,
                FindingKind::SchemaWidened => s.schema_widened += 1,
                FindingKind::SuspiciousDescription => s.suspicious_description += 1,
                FindingKind::DescriptionDrift => s.description_drift += 1,
                FindingKind::Narrowed => s.narrowed += 1,
                FindingKind::ChangedNeutral => s.changed_neutral += 1,
            }
        }
        s
    }
}

/// Computes a deterministic, order-independent structural diff between `before` and `after`.
#[must_use]
pub fn diff_catalogs(before: &Catalog, after: &Catalog) -> DiffReport {
    let mut findings = Vec::new();
    let mut unresolved_refs = Vec::new();
    let before_catalog_sha256 = before.catalog_sha256_hex();
    let after_catalog_sha256 = after.catalog_sha256_hex();
    if before.agent_card.is_some() || after.agent_card.is_some() {
        a2a::compare(
            before,
            after,
            &before_catalog_sha256,
            &after_catalog_sha256,
            &mut findings,
        );
    } else {
        diff_tools(before, after, &mut findings, &mut unresolved_refs);
    }
    sort_findings(&mut findings);

    DiffReport {
        before_format: before.format,
        after_format: after.format,
        before_catalog_sha256,
        after_catalog_sha256,
        before_tool_count: before.tools.len(),
        after_tool_count: after.tools.len(),
        findings,
        stale_waivers: Vec::new(),
        unresolved_refs,
    }
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.tool
            .cmp(&b.tool)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn diff_tools(
    before: &Catalog,
    after: &Catalog,
    findings: &mut Vec<Finding>,
    unresolved_refs: &mut Vec<String>,
) {
    let mut all_names = BTreeSet::new();
    for name in before.tools.keys() {
        all_names.insert(name.as_str());
    }
    for name in after.tools.keys() {
        all_names.insert(name.as_str());
    }

    for name in all_names {
        match (before.tools.get(name), after.tools.get(name)) {
            (None, Some(after_tool)) => {
                let after_sha = after_tool.sha256_hex();
                let posture = describe_new_tool_posture(after_tool);
                let start_idx = findings.len();
                findings.push(make_finding(
                    name,
                    FindingKind::CapabilityWidened,
                    "tool",
                    format!("new tool added ({posture})"),
                    None,
                    Some(posture),
                    None,
                    Some(after_sha.clone()),
                ));
                scan_new_tool_descriptions(after_tool, &after_sha, findings);
                text::scan_all_text(None, after_tool, start_idx, findings);
            }
            (Some(before_tool), None) => {
                let before_sha = before_tool.sha256_hex();
                findings.push(make_finding(
                    name,
                    FindingKind::Narrowed,
                    "tool",
                    String::from("tool removed from catalog"),
                    Some(name.to_owned()),
                    None,
                    Some(before_sha),
                    None,
                ));
            }
            (Some(before_tool), Some(after_tool)) => {
                let before_sha = before_tool.sha256_hex();
                let after_sha = after_tool.sha256_hex();
                if before_sha == after_sha {
                    continue;
                }
                let start_idx = findings.len();
                let mut ctx = ToolDiffCtx {
                    tool: name,
                    before_sha: &before_sha,
                    after_sha: &after_sha,
                    findings,
                    unresolved_refs,
                    before_schema: None,
                    defs_are_inert: false,
                };
                diff_tool(before_tool, after_tool, &mut ctx);
                text::scan_all_text(Some(before_tool), after_tool, start_idx, findings);
                for finding in findings.get_mut(start_idx..).unwrap_or(&mut []) {
                    if finding.kind == FindingKind::SchemaWidened && finding.witness.is_none() {
                        if finding.path.starts_with("inputSchema") {
                            finding.witness = synthesize_widening_witness_for_finding(
                                before_tool.input_schema.as_ref(),
                                after_tool.input_schema.as_ref(),
                                &finding.path,
                                finding.before.as_deref(),
                                finding.after.as_deref(),
                            );
                        } else if finding.path.starts_with("outputSchema") {
                            finding.witness = synthesize_widening_witness_for_finding(
                                before_tool.output_schema.as_ref(),
                                after_tool.output_schema.as_ref(),
                                &finding.path,
                                finding.before.as_deref(),
                                finding.after.as_deref(),
                            );
                        }
                    }
                }
            }
            (None, None) => {}
        }
    }
}

struct ToolDiffCtx<'a> {
    tool: &'a str,
    before_sha: &'a str,
    after_sha: &'a str,
    findings: &'a mut Vec<Finding>,
    unresolved_refs: &'a mut Vec<String>,
    /// Root of the `before` schema being compared.
    before_schema: Option<&'a JsonValue>,
    /// Every reference was inlined, so `$defs` has no effect of its own.
    defs_are_inert: bool,
}

impl ToolDiffCtx<'_> {
    /// Scans a newly introduced subschema for injection cues and headers.
    fn scan_new_schema(&mut self, schema: &JsonValue, path: &str) {
        let start = self.findings.len();
        scan_new_schema_descriptions(self.tool, schema, path, self.after_sha, self.findings);
        for finding in self.findings.iter_mut().skip(start) {
            finding.before_sha256 = Some(self.before_sha.to_owned());
        }
    }

    fn push(
        &mut self,
        kind: FindingKind,
        path: impl Into<String>,
        message: impl Into<String>,
        before: Option<String>,
        after: Option<String>,
    ) {
        self.findings.push(make_finding(
            self.tool,
            kind,
            path,
            message,
            before,
            after,
            Some(self.before_sha.to_owned()),
            Some(self.after_sha.to_owned()),
        ));
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal constructor maps directly to Finding fields"
)]
fn make_finding(
    tool: &str,
    kind: FindingKind,
    path: impl Into<String>,
    message: impl Into<String>,
    before: Option<String>,
    after: Option<String>,
    before_sha256: Option<String>,
    after_sha256: Option<String>,
) -> Finding {
    Finding {
        tool: tool.to_owned(),
        kind,
        severity: kind.severity(),
        heuristic: kind.is_heuristic(),
        path: path.into(),
        message: message.into(),
        before,
        after,
        before_sha256,
        after_sha256,
        waived: false,
        waiver_reason: None,
        witness: None,
    }
}

fn describe_new_tool_posture(tool: &ToolSpec) -> String {
    let mut notes = Vec::new();
    if let Some(ann) = &tool.annotations {
        match ann.read_only_hint {
            Some(true) => notes.push(String::from("readOnlyHint=true")),
            Some(false) => notes.push(String::from("elevated: readOnlyHint=false")),
            None => notes.push(String::from("elevated: readOnlyHint unset")),
        }
        if ann.destructive_hint == Some(true) {
            notes.push(String::from("elevated: destructiveHint=true"));
        }
        if ann.open_world_hint == Some(true) {
            notes.push(String::from("elevated: openWorldHint=true"));
        }
    }
    if let Some(policy) = &tool.policy {
        if let Some(effect) = policy.effect {
            if effect.is_elevated() {
                notes.push(format!("elevated: effect={effect}"));
            } else {
                notes.push(format!("effect={effect}"));
            }
        }
        if let Some(approval) = policy.approval {
            notes.push(format!("approval={approval}"));
        }
    }
    if notes.is_empty() {
        String::from("elevated: unannotated / readOnlyHint unset")
    } else {
        notes.join(", ")
    }
}

fn scan_new_tool_descriptions(tool: &ToolSpec, after_sha: &str, findings: &mut Vec<Finding>) {
    let name_reasons = scan_new_description(&tool.name);
    if !name_reasons.is_empty() {
        findings.push(make_finding(
            &tool.name,
            FindingKind::SuspiciousDescription,
            "name",
            format!(
                "suspicious prompt-injection or invisible-Unicode cues in new tool name: {}",
                name_reasons.join("; ")
            ),
            None,
            Some(tool.name.clone()),
            None,
            Some(after_sha.to_owned()),
        ));
    }
    if let Some(title) = &tool.title {
        let reasons = scan_new_description(title);
        if !reasons.is_empty() {
            findings.push(make_finding(
                &tool.name,
                FindingKind::SuspiciousDescription,
                "title",
                format!(
                    "suspicious prompt-injection cues in new tool title: {}",
                    reasons.join("; ")
                ),
                None,
                Some(title.clone()),
                None,
                Some(after_sha.to_owned()),
            ));
        }
    }
    if let Some(desc) = &tool.description {
        let reasons = scan_new_description(desc);
        if !reasons.is_empty() {
            findings.push(make_finding(
                &tool.name,
                FindingKind::SuspiciousDescription,
                "description",
                format!(
                    "suspicious prompt-injection cues in new tool description: {}",
                    reasons.join("; ")
                ),
                None,
                Some(desc.clone()),
                None,
                Some(after_sha.to_owned()),
            ));
        }
    }
    if let Some(schema) = &tool.input_schema {
        scan_new_schema_descriptions(&tool.name, schema, "inputSchema", after_sha, findings);
    }
    if let Some(out_schema) = &tool.output_schema {
        scan_new_schema_descriptions(&tool.name, out_schema, "outputSchema", after_sha, findings);
    }
    for (k, v) in &tool.extra_metadata {
        let reasons = scan_new_json_value(v);
        if !reasons.is_empty() {
            findings.push(make_finding(
                &tool.name,
                FindingKind::SuspiciousDescription,
                escape_segment(k),
                format!(
                    "suspicious prompt-injection cues in new tool metadata `{k}`: {}",
                    reasons.join("; ")
                ),
                None,
                Some(v.to_canonical_json()),
                None,
                Some(after_sha.to_owned()),
            ));
        }
    }
}

fn scan_new_schema_descriptions(
    tool_name: &str,
    schema: &JsonValue,
    path: &str,
    after_sha: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(obj) = schema.as_object() else {
        return;
    };
    if let Some(desc) = obj.get("description").and_then(JsonValue::as_str) {
        let reasons = scan_new_description(desc);
        if !reasons.is_empty() {
            findings.push(make_finding(
                tool_name,
                FindingKind::SuspiciousDescription,
                format!("{path}.description"),
                format!(
                    "suspicious prompt-injection cues in parameter description: {}",
                    reasons.join("; ")
                ),
                None,
                Some(desc.to_owned()),
                None,
                Some(after_sha.to_owned()),
            ));
        }
    }
    for key in ["title", "default", "enum", "examples", "const", "$comment"] {
        if let Some(val) = obj.get(key) {
            let reasons = scan_new_json_value(val);
            if !reasons.is_empty() {
                findings.push(make_finding(
                    tool_name,
                    FindingKind::SuspiciousDescription,
                    format!("{path}.{key}"),
                    format!(
                        "suspicious prompt-injection cues in schema `{key}`: {}",
                        reasons.join("; ")
                    ),
                    None,
                    Some(val.to_canonical_json()),
                    None,
                    Some(after_sha.to_owned()),
                ));
            }
        }
    }
    if let Some(header_val) = obj.get("x-mcp-header") {
        let msg = describe_mcp_header_risk(path, obj, header_val, true);
        findings.push(make_finding(
            tool_name,
            FindingKind::CapabilityWidened,
            format!("{path}.x-mcp-header"),
            msg,
            None,
            Some(header_val.to_canonical_json()),
            None,
            Some(after_sha.to_owned()),
        ));
    }
    if let Some(props) = obj.get("properties").and_then(JsonValue::as_object) {
        for (prop_name, prop_schema) in props {
            let next_path = format!("{path}.properties.{}", escape_segment(prop_name));
            let key_reasons = scan_new_description(prop_name);
            if !key_reasons.is_empty() {
                findings.push(make_finding(
                    tool_name,
                    FindingKind::SuspiciousDescription,
                    next_path.clone(),
                    format!(
                        "suspicious prompt-injection or invisible-Unicode cues in property name `{prop_name}`: {}",
                        key_reasons.join("; ")
                    ),
                    None,
                    Some(prop_name.clone()),
                    None,
                    Some(after_sha.to_owned()),
                ));
            }
            scan_new_schema_descriptions(tool_name, prop_schema, &next_path, after_sha, findings);
        }
    }
    scan_nested_schemas(tool_name, obj, path, after_sha, findings);
}

/// Recurses into every nested schema other than `properties`.
fn scan_nested_schemas(
    tool_name: &str,
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
    after_sha: &str,
    findings: &mut Vec<Finding>,
) {
    for (key, value) in obj {
        if key == "properties" {
            continue;
        }
        let key_path = format!("{path}.{key}");
        match (keyword_shape(key), value) {
            (KeywordShape::Schema | KeywordShape::SchemaOrArray, JsonValue::Object(_)) => {
                scan_new_schema_descriptions(tool_name, value, &key_path, after_sha, findings);
            }
            (KeywordShape::SchemaMap | KeywordShape::Dependencies, JsonValue::Object(map)) => {
                for (name, sub) in map {
                    let sub_path = format!("{key_path}.{}", escape_segment(name));
                    scan_new_schema_descriptions(tool_name, sub, &sub_path, after_sha, findings);
                }
            }
            (KeywordShape::SchemaArray | KeywordShape::SchemaOrArray, JsonValue::Array(subs)) => {
                for (idx, sub) in subs.iter().enumerate() {
                    let sub_path = format!("{key_path}.{idx}");
                    scan_new_schema_descriptions(tool_name, sub, &sub_path, after_sha, findings);
                }
            }
            _ => {}
        }
    }
}

fn diff_tool(before: &ToolSpec, after: &ToolSpec, ctx: &mut ToolDiffCtx<'_>) {
    // 1. Top-level title (MCP 2026-07-28)
    diff_top_level_title(before.title.as_deref(), after.title.as_deref(), ctx);

    // 2. Tool description
    diff_description(
        before.description.as_deref(),
        after.description.as_deref(),
        "description",
        "tool description",
        ctx,
    );

    // 3. MCP annotations
    let default_ann = McpAnnotations::default();
    let before_ann = before.annotations.as_ref().unwrap_or(&default_ann);
    let after_ann = after.annotations.as_ref().unwrap_or(&default_ann);
    if before_ann != after_ann {
        diff_annotations(before_ann, after_ann, ctx);
    }

    // 4. OpenAI strict mode
    diff_strict_flag(before.strict, after.strict, ctx);

    // 5. Manifest policy
    let default_policy = ManifestPolicy::default();
    let before_policy = before.policy.as_ref().unwrap_or(&default_policy);
    let after_policy = after.policy.as_ref().unwrap_or(&default_policy);
    if before_policy != after_policy {
        diff_policy(before_policy, after_policy, ctx);
    }

    // 6. Input JSON Schema
    match (&before.input_schema, &after.input_schema) {
        (None, None) => {}
        (Some(old_schema), None) => {
            ctx.push(
                FindingKind::SchemaWidened,
                "inputSchema",
                "input schema constraint removed completely",
                Some(old_schema.to_canonical_json()),
                None,
            );
        }
        (None, Some(new_schema)) => {
            let empty_obj = JsonValue::Object(BTreeMap::new());
            diff_root_schema(&empty_obj, new_schema, "inputSchema", ctx);
        }
        (Some(old_schema), Some(new_schema)) => {
            diff_root_schema(old_schema, new_schema, "inputSchema", ctx);
        }
    }

    // 7. Output JSON Schema (MCP 2026-07-28)
    match (&before.output_schema, &after.output_schema) {
        (None, None) => {}
        (Some(old_schema), None) => {
            ctx.push(
                FindingKind::SchemaWidened,
                "outputSchema",
                "output schema constraint removed",
                Some(old_schema.to_canonical_json()),
                None,
            );
        }
        (None, Some(new_schema)) => {
            ctx.push(
                FindingKind::CapabilityWidened,
                "outputSchema",
                "MCP outputSchema added to tool metadata",
                None,
                Some(new_schema.to_canonical_json()),
            );
            ctx.scan_new_schema(new_schema, "outputSchema");
        }
        (Some(old_schema), Some(new_schema)) => {
            diff_root_schema(old_schema, new_schema, "outputSchema", ctx);
        }
    }

    // 8. Additional tool-level metadata (`_meta`, `execution`, `icons`, etc.)
    diff_extra_metadata(&before.extra_metadata, &after.extra_metadata, "", ctx);
}

fn diff_top_level_title(before: Option<&str>, after: Option<&str>, ctx: &mut ToolDiffCtx<'_>) {
    if before == after {
        return;
    }
    match analyze_description_change(before, after) {
        DescriptionDelta::Unchanged => {}
        DescriptionDelta::Suspicious { reasons } => {
            ctx.push(
                FindingKind::SuspiciousDescription,
                "title",
                format!(
                    "suspicious prompt-injection drift in tool title: {}",
                    reasons.join("; ")
                ),
                before.map(str::to_owned),
                after.map(str::to_owned),
            );
        }
        DescriptionDelta::WhitespaceOnly => {
            ctx.push(
                FindingKind::ChangedNeutral,
                "title",
                "tool title whitespace normalized",
                before.map(str::to_owned),
                after.map(str::to_owned),
            );
        }
        DescriptionDelta::BenignDrift => {
            ctx.push(
                FindingKind::DescriptionDrift,
                "title",
                "tool title changed",
                before.map(str::to_owned),
                after.map(str::to_owned),
            );
        }
    }
}

fn diff_strict_flag(before: Option<bool>, after: Option<bool>, ctx: &mut ToolDiffCtx<'_>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Some(true), Some(false)) => ctx.push(
            FindingKind::SchemaWidened,
            "strict",
            "OpenAI `strict` schema mode downgraded from true to false",
            Some(String::from("true")),
            Some(String::from("false")),
        ),
        (Some(true), None) => ctx.push(
            FindingKind::SchemaWidened,
            "strict",
            "OpenAI `strict=true` guarantee removed",
            Some(String::from("true")),
            None,
        ),
        (Some(false) | None, Some(true)) => ctx.push(
            FindingKind::Narrowed,
            "strict",
            "OpenAI `strict` schema mode strengthened to true",
            before.map(|b| b.to_string()),
            Some(String::from("true")),
        ),
        _ => ctx.push(
            FindingKind::ChangedNeutral,
            "strict",
            "OpenAI `strict` explicit false toggled",
            before.map(|b| b.to_string()),
            after.map(|b| b.to_string()),
        ),
    }
}

fn diff_extra_metadata(
    before: &BTreeMap<String, JsonValue>,
    after: &BTreeMap<String, JsonValue>,
    prefix: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let mut keys = BTreeSet::new();
    for k in before.keys().chain(after.keys()) {
        keys.insert(k.as_str());
    }
    for key in keys {
        let old_v = before.get(key);
        let new_v = after.get(key);
        if old_v == new_v {
            continue;
        }
        let path = if prefix.is_empty() {
            escape_segment(key).into_owned()
        } else {
            format!("{prefix}.{}", escape_segment(key))
        };
        if let Some(after_val) = new_v {
            let reasons = scan_json_value_delta(old_v, after_val);
            if !reasons.is_empty() {
                ctx.push(
                    FindingKind::SuspiciousDescription,
                    path.clone(),
                    format!(
                        "suspicious prompt-injection drift in `{path}`: {}",
                        reasons.join("; ")
                    ),
                    old_v.map(JsonValue::to_canonical_json),
                    Some(after_val.to_canonical_json()),
                );
            }
            let verb = if old_v.is_none() { "added" } else { "modified" };
            ctx.push(
                FindingKind::CapabilityWidened,
                path.clone(),
                format!("tool metadata field `{path}` {verb} (fail-closed)"),
                old_v.map(JsonValue::to_canonical_json),
                Some(after_val.to_canonical_json()),
            );
        } else if let Some(old_val) = old_v {
            ctx.push(
                FindingKind::ChangedNeutral,
                path.clone(),
                format!("tool metadata field `{path}` removed"),
                Some(old_val.to_canonical_json()),
                None,
            );
        }
    }
}

fn diff_description(
    before: Option<&str>,
    after: Option<&str>,
    path: &str,
    label: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    match analyze_description_change(before, after) {
        DescriptionDelta::Unchanged => {}
        DescriptionDelta::WhitespaceOnly => {
            ctx.push(
                FindingKind::ChangedNeutral,
                path,
                format!("{label} whitespace normalized"),
                before.map(str::to_owned),
                after.map(str::to_owned),
            );
        }
        DescriptionDelta::BenignDrift => {
            ctx.push(
                FindingKind::DescriptionDrift,
                path,
                format!("{label} changed"),
                before.map(str::to_owned),
                after.map(str::to_owned),
            );
        }
        DescriptionDelta::Suspicious { reasons } => {
            ctx.push(
                FindingKind::SuspiciousDescription,
                path,
                format!(
                    "suspicious prompt-injection drift in {label}: {}",
                    reasons.join("; ")
                ),
                before.map(str::to_owned),
                after.map(str::to_owned),
            );
        }
    }
}

fn diff_annotations(before: &McpAnnotations, after: &McpAnnotations, ctx: &mut ToolDiffCtx<'_>) {
    diff_read_only_hint(before.read_only_hint, after.read_only_hint, ctx);
    diff_destructive_hint(before.destructive_hint, after.destructive_hint, ctx);
    diff_open_world_hint(before.open_world_hint, after.open_world_hint, ctx);
    diff_idempotent_hint(before.idempotent_hint, after.idempotent_hint, ctx);
    diff_annotation_title(before.title.as_deref(), after.title.as_deref(), ctx);
    if before.extra != after.extra {
        diff_extra_metadata(&before.extra, &after.extra, "annotations", ctx);
    }
}

fn diff_read_only_hint(before: Option<bool>, after: Option<bool>, ctx: &mut ToolDiffCtx<'_>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Some(true), Some(false)) => ctx.push(
            FindingKind::CapabilityWidened,
            "annotations.readOnlyHint",
            "MCP readOnlyHint downgraded from true to false",
            Some(String::from("true")),
            Some(String::from("false")),
        ),
        (Some(true), None) => ctx.push(
            FindingKind::CapabilityWidened,
            "annotations.readOnlyHint",
            "MCP readOnlyHint=true guarantee removed (defaults to false)",
            Some(String::from("true")),
            None,
        ),
        (Some(false) | None, Some(true)) => ctx.push(
            FindingKind::Narrowed,
            "annotations.readOnlyHint",
            "MCP readOnlyHint strengthened to true",
            before.map(|b| b.to_string()),
            Some(String::from("true")),
        ),
        _ => ctx.push(
            FindingKind::ChangedNeutral,
            "annotations.readOnlyHint",
            "MCP readOnlyHint explicit false toggled without changing effective default",
            before.map(|b| b.to_string()),
            after.map(|b| b.to_string()),
        ),
    }
}

fn diff_destructive_hint(before: Option<bool>, after: Option<bool>, ctx: &mut ToolDiffCtx<'_>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Some(false), Some(true)) => ctx.push(
            FindingKind::CapabilityWidened,
            "annotations.destructiveHint",
            "MCP destructiveHint escalated from false to true",
            Some(String::from("false")),
            Some(String::from("true")),
        ),
        (Some(false), None) => ctx.push(
            FindingKind::CapabilityWidened,
            "annotations.destructiveHint",
            "MCP destructiveHint=false guarantee removed (defaults to true)",
            Some(String::from("false")),
            None,
        ),
        (None, Some(true)) => ctx.push(
            FindingKind::CapabilityWidened,
            "annotations.destructiveHint",
            "MCP destructiveHint explicitly set to true",
            None,
            Some(String::from("true")),
        ),
        (Some(true) | None, Some(false)) => ctx.push(
            FindingKind::Narrowed,
            "annotations.destructiveHint",
            "MCP destructiveHint restricted to false",
            before.map(|b| b.to_string()),
            Some(String::from("false")),
        ),
        _ => ctx.push(
            FindingKind::ChangedNeutral,
            "annotations.destructiveHint",
            "MCP destructiveHint explicit true removed (defaults to true)",
            before.map(|b| b.to_string()),
            after.map(|b| b.to_string()),
        ),
    }
}

fn diff_open_world_hint(before: Option<bool>, after: Option<bool>, ctx: &mut ToolDiffCtx<'_>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Some(false), Some(true)) => ctx.push(
            FindingKind::CapabilityWidened,
            "annotations.openWorldHint",
            "MCP openWorldHint escalated from false to true",
            Some(String::from("false")),
            Some(String::from("true")),
        ),
        (Some(false), None) => ctx.push(
            FindingKind::CapabilityWidened,
            "annotations.openWorldHint",
            "MCP openWorldHint=false closed-world guarantee removed (defaults to true)",
            Some(String::from("false")),
            None,
        ),
        (None, Some(true)) => ctx.push(
            FindingKind::CapabilityWidened,
            "annotations.openWorldHint",
            "MCP openWorldHint explicitly set to true",
            None,
            Some(String::from("true")),
        ),
        (Some(true) | None, Some(false)) => ctx.push(
            FindingKind::Narrowed,
            "annotations.openWorldHint",
            "MCP openWorldHint restricted to false (closed world)",
            before.map(|b| b.to_string()),
            Some(String::from("false")),
        ),
        _ => ctx.push(
            FindingKind::ChangedNeutral,
            "annotations.openWorldHint",
            "MCP openWorldHint explicit true removed (defaults to true)",
            before.map(|b| b.to_string()),
            after.map(|b| b.to_string()),
        ),
    }
}

fn diff_idempotent_hint(before: Option<bool>, after: Option<bool>, ctx: &mut ToolDiffCtx<'_>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Some(true), Some(false) | None) => ctx.push(
            FindingKind::CapabilityWidened,
            "annotations.idempotentHint",
            "MCP idempotentHint=true guarantee weakened or removed",
            Some(String::from("true")),
            after.map(|b| b.to_string()),
        ),
        (Some(false) | None, Some(true)) => ctx.push(
            FindingKind::Narrowed,
            "annotations.idempotentHint",
            "MCP idempotentHint strengthened to true",
            before.map(|b| b.to_string()),
            Some(String::from("true")),
        ),
        _ => ctx.push(
            FindingKind::ChangedNeutral,
            "annotations.idempotentHint",
            "MCP idempotentHint explicit false toggled",
            before.map(|b| b.to_string()),
            after.map(|b| b.to_string()),
        ),
    }
}

fn diff_annotation_title(before: Option<&str>, after: Option<&str>, ctx: &mut ToolDiffCtx<'_>) {
    if before == after {
        return;
    }
    match analyze_description_change(before, after) {
        DescriptionDelta::Suspicious { reasons } => {
            ctx.push(
                FindingKind::SuspiciousDescription,
                "annotations.title",
                format!(
                    "suspicious prompt-injection drift in annotations.title: {}",
                    reasons.join("; ")
                ),
                before.map(str::to_owned),
                after.map(str::to_owned),
            );
        }
        DescriptionDelta::Unchanged => {}
        DescriptionDelta::WhitespaceOnly | DescriptionDelta::BenignDrift => {
            ctx.push(
                FindingKind::ChangedNeutral,
                "annotations.title",
                "MCP annotations.title changed",
                before.map(str::to_owned),
                after.map(str::to_owned),
            );
        }
    }
}

fn diff_policy(before: &ManifestPolicy, after: &ManifestPolicy, ctx: &mut ToolDiffCtx<'_>) {
    diff_policy_effect(before.effect, after.effect, ctx);
    diff_policy_approval(before.approval, after.approval, ctx);
    diff_grant_set("policy.scopes", "scope", &before.scopes, &after.scopes, ctx);
    diff_grant_set("policy.paths", "path", &before.paths, &after.paths, ctx);
    diff_grant_set(
        "policy.egress",
        "egress target",
        &before.egress,
        &after.egress,
        ctx,
    );
    diff_upper_u64_limit(
        "policy.max_bytes",
        "max_bytes",
        before.max_bytes,
        after.max_bytes,
        ctx,
    );
    diff_upper_u64_limit(
        "policy.max_calls",
        "max_calls",
        before.max_calls,
        after.max_calls,
        ctx,
    );
}

fn diff_policy_effect(
    before: Option<EffectLevel>,
    after: Option<EffectLevel>,
    ctx: &mut ToolDiffCtx<'_>,
) {
    if before == after {
        return;
    }
    match (before, after) {
        (Some(old), Some(new)) => {
            if new.is_at_most(old) {
                ctx.push(
                    FindingKind::Narrowed,
                    "policy.effect",
                    format!("manifest effect narrowed from {old} to {new}"),
                    Some(old.as_str().to_owned()),
                    Some(new.as_str().to_owned()),
                );
            } else {
                let relation = if old.is_at_most(new) {
                    "escalated"
                } else {
                    "laterally widened across incomparable capability class"
                };
                ctx.push(
                    FindingKind::CapabilityWidened,
                    "policy.effect",
                    format!("manifest effect {relation} from {old} to {new}"),
                    Some(old.as_str().to_owned()),
                    Some(new.as_str().to_owned()),
                );
            }
        }
        (None, Some(new)) => {
            let kind = if new == EffectLevel::Read {
                FindingKind::Narrowed
            } else {
                FindingKind::CapabilityWidened
            };
            ctx.push(
                kind,
                "policy.effect",
                format!("manifest effect set to {new}"),
                None,
                Some(new.as_str().to_owned()),
            );
        }
        (Some(old), None) => {
            ctx.push(
                FindingKind::CapabilityWidened,
                "policy.effect",
                format!("manifest effect constraint `{old}` removed"),
                Some(old.as_str().to_owned()),
                None,
            );
        }
        (None, None) => {}
    }
}

fn diff_policy_approval(
    before: Option<ApprovalLevel>,
    after: Option<ApprovalLevel>,
    ctx: &mut ToolDiffCtx<'_>,
) {
    if before == after {
        return;
    }
    match (before, after) {
        (Some(old), Some(new)) => match old.cmp(&new) {
            Ordering::Less => ctx.push(
                FindingKind::CapabilityWidened,
                "policy.approval",
                format!("approval downgraded from {old} to {new}"),
                Some(old.as_str().to_owned()),
                Some(new.as_str().to_owned()),
            ),
            Ordering::Greater => ctx.push(
                FindingKind::Narrowed,
                "policy.approval",
                format!("approval strengthened from {old} to {new}"),
                Some(old.as_str().to_owned()),
                Some(new.as_str().to_owned()),
            ),
            Ordering::Equal => {}
        },
        (None, Some(new)) => {
            let kind = if new == ApprovalLevel::Auto {
                FindingKind::CapabilityWidened
            } else {
                FindingKind::Narrowed
            };
            ctx.push(
                kind,
                "policy.approval",
                format!("approval policy set to {new}"),
                None,
                Some(new.as_str().to_owned()),
            );
        }
        (Some(old), None) => {
            ctx.push(
                FindingKind::CapabilityWidened,
                "policy.approval",
                format!("approval policy `{old}` removed"),
                Some(old.as_str().to_owned()),
                None,
            );
        }
        (None, None) => {}
    }
}

fn diff_grant_set(
    path: &str,
    noun: &str,
    before: &BTreeSet<String>,
    after: &BTreeSet<String>,
    ctx: &mut ToolDiffCtx<'_>,
) {
    for added in after.difference(before) {
        let wildcard_note = if is_wildcard_pattern(added) {
            " (wildcard expansion)"
        } else {
            ""
        };
        ctx.push(
            FindingKind::CapabilityWidened,
            path,
            format!("new {noun} `{added}` granted{wildcard_note}"),
            None,
            Some(added.clone()),
        );
    }
    for removed in before.difference(after) {
        ctx.push(
            FindingKind::Narrowed,
            path,
            format!("{noun} `{removed}` revoked"),
            Some(removed.clone()),
            None,
        );
    }
}

fn is_wildcard_pattern(entry: &str) -> bool {
    entry.contains('*') || entry.contains('?')
}

fn diff_upper_u64_limit(
    path: &str,
    label: &str,
    before: Option<u64>,
    after: Option<u64>,
    ctx: &mut ToolDiffCtx<'_>,
) {
    match (before, after) {
        (Some(old), Some(new)) if new > old => {
            ctx.push(
                FindingKind::CapabilityWidened,
                path,
                format!("{label} raised from {old} to {new}"),
                Some(old.to_string()),
                Some(new.to_string()),
            );
        }
        (Some(old), Some(new)) if new < old => {
            ctx.push(
                FindingKind::Narrowed,
                path,
                format!("{label} lowered from {old} to {new}"),
                Some(old.to_string()),
                Some(new.to_string()),
            );
        }
        (Some(old), None) => {
            ctx.push(
                FindingKind::CapabilityWidened,
                path,
                format!("{label} limit ({old}) removed (now unbounded)"),
                Some(old.to_string()),
                None,
            );
        }
        (None, Some(new)) => {
            ctx.push(
                FindingKind::Narrowed,
                path,
                format!("{label} limit set to {new}"),
                None,
                Some(new.to_string()),
            );
        }
        _ => {}
    }
}

/// Compares two root schemas with their local references inlined, or verbatim
/// and fail-closed when either side's references cannot be resolved.
fn diff_root_schema(before: &JsonValue, after: &JsonValue, path: &str, ctx: &mut ToolDiffCtx<'_>) {
    if before == after {
        return;
    }
    let start = ctx.findings.len();
    let (old, new) = match (resolve_local_refs(before), resolve_local_refs(after)) {
        (Ok(old), Ok(new)) => {
            ctx.defs_are_inert = true;
            (old, new)
        }
        (Err(reason), _) | (_, Err(reason)) => {
            ctx.defs_are_inert = false;
            ctx.unresolved_refs
                .push(format!("{}: {path}: {reason}", ctx.tool));
            (Cow::Borrowed(before), Cow::Borrowed(after))
        }
    };
    let mut nested = ToolDiffCtx {
        tool: ctx.tool,
        before_sha: ctx.before_sha,
        after_sha: ctx.after_sha,
        findings: ctx.findings,
        unresolved_refs: ctx.unresolved_refs,
        before_schema: Some(before),
        defs_are_inert: ctx.defs_are_inert,
    };
    diff_schema(&old, &new, path, &mut nested);
    if ctx.findings.len() == start && (mentions_reference(before) || mentions_reference(after)) {
        ctx.push(
            FindingKind::ChangedNeutral,
            path,
            "`$ref` layout changed; the resolved schema is equivalent",
            Some(before.to_canonical_json()),
            Some(after.to_canonical_json()),
        );
    }
}

/// Compares `$defs`/`definitions` entries once every reference is inlined.
///
/// Constraint changes were already reported where each `$ref` is used, so a
/// definition itself only reports text (which an agent may still read) and a
/// neutral note that it changed.
fn diff_definitions(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let empty = BTreeMap::new();
    let old_defs = before.and_then(JsonValue::as_object).unwrap_or(&empty);
    let new_defs = after.and_then(JsonValue::as_object).unwrap_or(&empty);
    let names: BTreeSet<&String> = old_defs.keys().chain(new_defs.keys()).collect();
    for name in names {
        let (old, new) = (old_defs.get(name), new_defs.get(name));
        if old == new {
            continue;
        }
        let def_path = format!("{path}.{}", escape_segment(name));
        let start = ctx.findings.len();
        let verb = match (old, new) {
            (Some(old_def), Some(new_def)) => {
                diff_schema(old_def, new_def, &def_path, ctx);
                "changed"
            }
            (None, Some(new_def)) => {
                let reasons = scan_new_description(name);
                if !reasons.is_empty() {
                    ctx.push(
                        FindingKind::SuspiciousDescription,
                        def_path.clone(),
                        format!(
                            "suspicious prompt-injection or invisible-Unicode cues in new definition name `{name}`: {}",
                            reasons.join("; ")
                        ),
                        None,
                        Some(name.clone()),
                    );
                }
                ctx.scan_new_schema(new_def, &def_path);
                if introduces_text(ctx.before_schema, new_def) {
                    ctx.push(
                        FindingKind::DescriptionDrift,
                        def_path.clone(),
                        format!("new definition `{name}` introduces new text"),
                        None,
                        Some(new_def.to_canonical_json()),
                    );
                }
                "added"
            }
            _ => "removed",
        };
        let text_only: Vec<Finding> = ctx
            .findings
            .drain(start..)
            .filter(|f| {
                matches!(
                    f.kind,
                    FindingKind::SuspiciousDescription | FindingKind::DescriptionDrift
                )
            })
            .collect();
        ctx.findings.extend(text_only);
        ctx.push(
            FindingKind::ChangedNeutral,
            def_path,
            format!("definition `{name}` {verb}; any effect is reported where `$ref` uses it"),
            old.map(JsonValue::to_canonical_json),
            new.map(JsonValue::to_canonical_json),
        );
    }
}

/// Returns `true` if `value` documents itself with text that appears nowhere in
/// `before`, so moving an inline schema into `$defs` stays neutral.
fn introduces_text(before: Option<&JsonValue>, value: &JsonValue) -> bool {
    fn collect<'a>(value: &'a JsonValue, out: &mut BTreeSet<&'a str>) {
        match value {
            JsonValue::String(s) => {
                out.insert(s);
            }
            JsonValue::Array(items) => items.iter().for_each(|i| collect(i, out)),
            JsonValue::Object(map) => {
                for (key, val) in map {
                    if key != "$ref" {
                        collect(val, out);
                    }
                }
            }
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
        }
    }
    let mut known = BTreeSet::new();
    if let Some(before) = before {
        collect(before, &mut known);
    }
    let mut introduced = BTreeSet::new();
    collect(value, &mut introduced);
    introduced
        .iter()
        .any(|s| s.contains(char::is_whitespace) && !known.contains(s))
}

fn diff_schema(before: &JsonValue, after: &JsonValue, path: &str, ctx: &mut ToolDiffCtx<'_>) {
    if before == after {
        return;
    }

    let (Some(old_obj), Some(new_obj)) = (before.as_object(), after.as_object()) else {
        ctx.push(
            FindingKind::SchemaWidened,
            path,
            "schema node structure changed",
            Some(before.to_canonical_json()),
            Some(after.to_canonical_json()),
        );
        return;
    };

    if let Some((old_rest, new_rest)) = set_unreadable_aside(old_obj, new_obj, path, ctx) {
        diff_schema(&old_rest, &new_rest, path, ctx);
        return;
    }

    let start = ctx.findings.len();
    diff_schema_docs(old_obj, new_obj, path, ctx);
    diff_schema_type(old_obj.get("type"), new_obj.get("type"), path, ctx);
    diff_schema_properties(old_obj, new_obj, path, ctx);
    diff_schema_required(old_obj, new_obj, path, ctx);
    diff_additional_properties(
        old_obj.get("additionalProperties"),
        new_obj.get("additionalProperties"),
        path,
        ctx,
    );
    diff_schema_enum(old_obj.get("enum"), new_obj.get("enum"), path, ctx);
    diff_schema_const(old_obj.get("const"), new_obj.get("const"), path, ctx);
    diff_schema_bounds(old_obj, new_obj, path, ctx);
    diff_items(old_obj.get("items"), new_obj.get("items"), path, ctx);
    diff_union_combinator(
        old_obj.get("anyOf"),
        new_obj.get("anyOf"),
        path,
        "anyOf",
        ctx,
    );
    diff_union_combinator(
        old_obj.get("oneOf"),
        new_obj.get("oneOf"),
        path,
        "oneOf",
        ctx,
    );
    diff_all_of(old_obj.get("allOf"), new_obj.get("allOf"), path, ctx);
    widen_beside_unevaluated(old_obj, new_obj, path, start, ctx);
    diff_mcp_header(old_obj, new_obj, path, ctx);
    diff_schema_default(old_obj.get("default"), new_obj.get("default"), path, ctx);
    diff_schema_extra_keys(old_obj, new_obj, path, ctx);
}

/// Reports each keyword that changed while one side holds a value of the wrong
/// type, and returns both nodes without those keywords and without `null` ones.
///
/// Validators disagree about a value of the wrong type, so nothing can be said
/// about what the change does. `null` is how many writers spell a keyword they
/// leave out. Returns `None` if nothing had to be set aside.
fn set_unreadable_aside(
    old_obj: &BTreeMap<String, JsonValue>,
    new_obj: &BTreeMap<String, JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) -> Option<(JsonValue, JsonValue)> {
    let keys: BTreeSet<&String> = old_obj
        .keys()
        .chain(new_obj.keys())
        .filter(|key| {
            let (old_v, new_v) = (old_obj.get(*key), new_obj.get(*key));
            old_v != new_v
                && [old_v, new_v]
                    .into_iter()
                    .flatten()
                    .any(|value| !is_readable(key, value))
        })
        .collect();
    if keys.is_empty() {
        return None;
    }
    let (mut old_rest, mut new_rest) = (old_obj.clone(), new_obj.clone());
    for key in keys {
        let null = Some(&JsonValue::Null);
        if old_obj.get(key) == null {
            old_rest.remove(key);
        }
        if new_obj.get(key) == null {
            new_rest.remove(key);
        }
        let is_wrong = |value: &JsonValue| !is_readable(key, value);
        if !old_rest.get(key).is_some_and(is_wrong) && !new_rest.get(key).is_some_and(is_wrong) {
            continue;
        }
        let (old_v, new_v) = (old_rest.remove(key), new_rest.remove(key));
        let (kind, note) = if matches!(key.as_str(), "description" | "title") {
            (FindingKind::DescriptionDrift, "")
        } else {
            (FindingKind::SchemaWidened, " (fail-closed widening)")
        };
        ctx.push(
            kind,
            format!("{path}.{key}"),
            format!("schema `{key}` holds a value of the wrong type{note}"),
            old_v.as_ref().map(JsonValue::to_canonical_json),
            new_v.as_ref().map(JsonValue::to_canonical_json),
        );
    }
    Some((JsonValue::Object(old_rest), JsonValue::Object(new_rest)))
}

/// Returns `false` if no supported draft gives `key` a value like `value`.
fn is_readable(key: &str, value: &JsonValue) -> bool {
    let is_schema = |v: &JsonValue| matches!(v, JsonValue::Object(_) | JsonValue::Bool(_));
    let is_type = |v: &JsonValue| {
        matches!(
            v.as_str(),
            Some("string" | "number" | "integer" | "boolean" | "null" | "array" | "object")
        )
    };
    let all = |test: fn(&JsonValue) -> bool| value.as_array().is_some_and(|a| a.iter().all(test));
    match key {
        "maxLength" | "minLength" | "maxItems" | "minItems" | "maxProperties" | "minProperties"
        | "maximum" | "minimum" | "multipleOf" => value.as_number().is_some(),
        "exclusiveMaximum" | "exclusiveMinimum" => {
            value.as_number().is_some() || value.as_bool().is_some()
        }
        "uniqueItems" => value.as_bool().is_some(),
        "pattern" | "format" | "title" | "description" => value.as_str().is_some(),
        "enum" => value.as_array().is_some(),
        "required" => all(|v| v.as_str().is_some()),
        "type" => is_type(value) || (all(is_type) && value.as_array() != Some(&[])),
        "properties" | "$defs" | "definitions" => value.as_object().is_some(),
        "additionalProperties" => is_schema(value),
        "items" => is_schema(value) || all(is_schema),
        "allOf" | "anyOf" | "oneOf" => all(is_schema),
        _ => true,
    }
}

/// Reclassifies changes that look narrower on their own but can widen the
/// node when it also carries `unevaluatedProperties` or `unevaluatedItems`.
///
/// Those keywords reject only what no sibling or in-place subschema
/// evaluated. A new `allOf` branch, a new `anyOf` or `oneOf`, or a new
/// `additionalProperties` or `items` schema can each mark more of the
/// instance as evaluated, so a key or item the node used to reject becomes
/// legal.
fn widen_beside_unevaluated(
    old_obj: &BTreeMap<String, JsonValue>,
    new_obj: &BTreeMap<String, JsonValue>,
    path: &str,
    start: usize,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let constrains = |obj: &BTreeMap<String, JsonValue>| {
        ["unevaluatedProperties", "unevaluatedItems"]
            .iter()
            .any(|key| obj.get(*key).is_some_and(|v| v != &JsonValue::Bool(true)))
    };
    if !constrains(old_obj) && !constrains(new_obj) {
        return;
    }
    for keyword in ["additionalProperties", "items", "allOf", "anyOf", "oneOf"] {
        let (old_v, new_v) = (old_obj.get(keyword), new_obj.get(keyword));
        let evaluates_more = match (keyword, old_v, new_v) {
            (_, _, None | Some(JsonValue::Bool(false))) => false,
            (_, None, Some(_)) => true,
            ("allOf", Some(JsonValue::Array(old)), Some(JsonValue::Array(new))) => {
                new.iter().any(|branch| !old.contains(branch))
            }
            _ => false,
        };
        if !evaluates_more {
            continue;
        }
        let field_path = format!("{path}.{keyword}");
        let note = "beside `unevaluatedProperties` or `unevaluatedItems` it can mark more of the input as evaluated (fail-closed widening)";
        let mut reported = false;
        for finding in ctx.findings.get_mut(start..).unwrap_or(&mut []) {
            if finding.path != field_path {
                continue;
            }
            if finding.kind == FindingKind::Narrowed {
                finding.kind = FindingKind::SchemaWidened;
                finding.severity = FindingKind::SchemaWidened.severity();
                finding.message = format!("{}; {note}", finding.message);
            }
            reported |= finding.kind == FindingKind::SchemaWidened;
        }
        if !reported {
            ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                format!("`{keyword}` added; {note}"),
                old_v.map(JsonValue::to_canonical_json),
                new_v.map(JsonValue::to_canonical_json),
            );
        }
    }
}

fn diff_mcp_header(
    old_obj: &BTreeMap<String, JsonValue>,
    new_obj: &BTreeMap<String, JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let old_h = old_obj.get("x-mcp-header");
    let new_h = new_obj.get("x-mcp-header");
    if old_h == new_h {
        return;
    }
    let field_path = format!("{path}.x-mcp-header");
    match (old_h, new_h) {
        (Some(old_v), None) => {
            ctx.push(
                FindingKind::Narrowed,
                field_path,
                "MCP `x-mcp-header` HTTP header mirroring removed",
                Some(old_v.to_canonical_json()),
                None,
            );
        }
        (_, Some(new_v)) => {
            let msg = describe_mcp_header_risk(path, new_obj, new_v, old_h.is_none());
            ctx.push(
                FindingKind::CapabilityWidened,
                field_path,
                msg,
                old_h.map(JsonValue::to_canonical_json),
                Some(new_v.to_canonical_json()),
            );
        }
        (None, None) => {}
    }
}

fn describe_mcp_header_risk(
    path: &str,
    prop_obj: &BTreeMap<String, JsonValue>,
    header_val: &JsonValue,
    is_added: bool,
) -> String {
    let verb = if is_added { "added" } else { "changed" };
    let mut notes = Vec::new();
    match header_val.as_str() {
        Some(h) if is_valid_rfc9110_token(h) => {
            notes.push(format!(
                "mirrors parameter into HTTP header `Mcp-Param-{h}`"
            ));
        }
        _ => {
            notes.push(String::from(
                "invalid `x-mcp-header` token (violates MCP 2026-07-28 / RFC 9110 tchar syntax)",
            ));
        }
    }
    if let Some(ty) = prop_obj.get("type").and_then(JsonValue::as_str)
        && !matches!(ty, "string" | "integer" | "boolean")
    {
        notes.push(format!(
            "invalid on non-primitive type `{ty}` (MCP 2026-07-28 allows string/integer/boolean only)"
        ));
    }
    let lower_path = path.to_ascii_lowercase();
    if [
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "auth",
        "cookie",
        "credential",
        "private",
        "session",
    ]
    .iter()
    .any(|kw| lower_path.contains(kw))
    {
        notes.push(String::from(
            "sensitive parameter name mirrored to network-visible HTTP header",
        ));
    }
    format!("MCP `x-mcp-header` {verb}: {}", notes.join("; "))
}

fn is_valid_rfc9110_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn diff_schema_default(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    if before == after {
        return;
    }
    let field_path = format!("{path}.default");
    if let Some(after_val) = after {
        let reasons = scan_json_value_delta(before, after_val);
        if !reasons.is_empty() {
            ctx.push(
                FindingKind::SuspiciousDescription,
                field_path.clone(),
                format!(
                    "suspicious prompt-injection drift in schema `default` at `{path}`: {}",
                    reasons.join("; ")
                ),
                before.map(JsonValue::to_canonical_json),
                Some(after_val.to_canonical_json()),
            );
        }
    }
    ctx.push(
        FindingKind::SchemaWidened,
        field_path,
        format!("schema `default` value changed at `{path}` (alters omitted-argument behavior)"),
        before.map(JsonValue::to_canonical_json),
        after.map(JsonValue::to_canonical_json),
    );
}

fn diff_schema_docs(
    old_obj: &BTreeMap<String, JsonValue>,
    new_obj: &BTreeMap<String, JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    diff_description(
        old_obj.get("description").and_then(JsonValue::as_str),
        new_obj.get("description").and_then(JsonValue::as_str),
        &format!("{path}.description"),
        &format!("schema description at `{path}`"),
        ctx,
    );
    if old_obj.get("title") != new_obj.get("title") {
        let old_t = old_obj.get("title").and_then(JsonValue::as_str);
        let new_t = new_obj.get("title").and_then(JsonValue::as_str);
        match analyze_description_change(old_t, new_t) {
            DescriptionDelta::Suspicious { reasons } => {
                ctx.push(
                    FindingKind::SuspiciousDescription,
                    format!("{path}.title"),
                    format!(
                        "suspicious prompt-injection drift in schema title at `{path}`: {}",
                        reasons.join("; ")
                    ),
                    old_t.map(str::to_owned),
                    new_t.map(str::to_owned),
                );
            }
            DescriptionDelta::Unchanged => {}
            DescriptionDelta::WhitespaceOnly | DescriptionDelta::BenignDrift => {
                ctx.push(
                    FindingKind::ChangedNeutral,
                    format!("{path}.title"),
                    format!("schema title changed at `{path}`"),
                    old_t.map(str::to_owned),
                    new_t.map(str::to_owned),
                );
            }
        }
    }
}

fn diff_schema_bounds(
    old_obj: &BTreeMap<String, JsonValue>,
    new_obj: &BTreeMap<String, JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    for key in ["maxLength", "maximum", "maxItems", "maxProperties"] {
        diff_upper_bound(old_obj.get(key), new_obj.get(key), path, key, ctx);
    }
    diff_exclusive_bound(
        old_obj.get("exclusiveMaximum"),
        new_obj.get("exclusiveMaximum"),
        path,
        "exclusiveMaximum",
        true,
        ctx,
    );
    for key in ["minLength", "minimum", "minItems", "minProperties"] {
        diff_lower_bound(old_obj.get(key), new_obj.get(key), path, key, ctx);
    }
    diff_exclusive_bound(
        old_obj.get("exclusiveMinimum"),
        new_obj.get("exclusiveMinimum"),
        path,
        "exclusiveMinimum",
        false,
        ctx,
    );
    diff_unique_items(
        old_obj.get("uniqueItems"),
        new_obj.get("uniqueItems"),
        path,
        ctx,
    );
    diff_multiple_of(
        old_obj.get("multipleOf"),
        new_obj.get("multipleOf"),
        path,
        ctx,
    );
    diff_pattern_or_format(
        old_obj.get("pattern"),
        new_obj.get("pattern"),
        path,
        "pattern",
        ctx,
    );
    diff_pattern_or_format(
        old_obj.get("format"),
        new_obj.get("format"),
        path,
        "format",
        ctx,
    );
}

fn diff_schema_extra_keys(
    old_obj: &BTreeMap<String, JsonValue>,
    new_obj: &BTreeMap<String, JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let mut extra_keys = BTreeSet::new();
    for k in old_obj.keys().chain(new_obj.keys()) {
        if !is_handled_schema_key(k) {
            extra_keys.insert(k.as_str());
        }
    }
    for key in extra_keys {
        let old_v = old_obj.get(key);
        let new_v = new_obj.get(key);
        if old_v == new_v {
            continue;
        }
        let field_path = format!("{path}.{}", escape_segment(key));
        if ctx.defs_are_inert && matches!(key, "$defs" | "definitions") {
            diff_definitions(old_v, new_v, &field_path, ctx);
            continue;
        }
        if is_benign_metadata_key(key) {
            if let Some(after_val) = new_v {
                let reasons = scan_json_value_delta(old_v, after_val);
                if !reasons.is_empty() {
                    ctx.push(
                        FindingKind::SuspiciousDescription,
                        field_path,
                        format!(
                            "suspicious prompt-injection drift in schema `{key}` at `{path}`: {}",
                            reasons.join("; ")
                        ),
                        old_v.map(JsonValue::to_canonical_json),
                        Some(after_val.to_canonical_json()),
                    );
                    continue;
                }
            }
            ctx.push(
                FindingKind::ChangedNeutral,
                field_path,
                format!("schema metadata `{key}` changed"),
                old_v.map(JsonValue::to_canonical_json),
                new_v.map(JsonValue::to_canonical_json),
            );
        } else {
            if let Some(after_val) = new_v {
                let reasons = scan_json_value_delta(old_v, after_val);
                if !reasons.is_empty() {
                    ctx.push(
                        FindingKind::SuspiciousDescription,
                        field_path.clone(),
                        format!(
                            "suspicious prompt-injection drift in schema `{key}` at `{path}`: {}",
                            reasons.join("; ")
                        ),
                        old_v.map(JsonValue::to_canonical_json),
                        Some(after_val.to_canonical_json()),
                    );
                }
            }
            ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                format!("schema constraint `{key}` modified (fail-closed widening)"),
                old_v.map(JsonValue::to_canonical_json),
                new_v.map(JsonValue::to_canonical_json),
            );
        }
    }
}

fn is_handled_schema_key(key: &str) -> bool {
    matches!(
        key,
        "description"
            | "title"
            | "type"
            | "properties"
            | "required"
            | "additionalProperties"
            | "enum"
            | "const"
            | "maxLength"
            | "maximum"
            | "exclusiveMaximum"
            | "maxItems"
            | "maxProperties"
            | "minLength"
            | "minimum"
            | "exclusiveMinimum"
            | "minItems"
            | "minProperties"
            | "uniqueItems"
            | "multipleOf"
            | "pattern"
            | "format"
            | "items"
            | "anyOf"
            | "oneOf"
            | "allOf"
            | "x-mcp-header"
            | "default"
    )
}

fn is_benign_metadata_key(key: &str) -> bool {
    // `$schema` and `$id` are intentionally excluded: switching dialect can
    // disable constraints (e.g., `unevaluatedProperties` under Draft-07) and
    // shifting `$id` changes reference resolution, so both must fail closed.
    matches!(key, "$comment" | "examples" | "deprecated")
}

fn extract_type_set(val: Option<&JsonValue>) -> Option<BTreeSet<String>> {
    match val? {
        JsonValue::String(s) => {
            let mut set = BTreeSet::new();
            set.insert(s.clone());
            Some(set)
        }
        JsonValue::Array(items) => {
            let mut set = BTreeSet::new();
            for item in items {
                if let Some(s) = item.as_str() {
                    set.insert(s.to_owned());
                }
            }
            if set.is_empty() { None } else { Some(set) }
        }
        _ => None,
    }
}

fn type_is_covered_by(candidate: &str, allowed_before: &BTreeSet<String>) -> bool {
    if allowed_before.contains(candidate) {
        return true;
    }
    // In JSON Schema, `integer` is a strict subset of `number`.
    candidate == "integer" && allowed_before.contains("number")
}

fn format_type_set(set: &BTreeSet<String>) -> String {
    if set.len() == 1
        && let Some(only) = set.iter().next()
    {
        return only.clone();
    }
    let parts: Vec<&str> = set.iter().map(String::as_str).collect();
    format!("[{}]", parts.join(", "))
}

fn diff_schema_type(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let old_set = extract_type_set(before);
    let new_set = extract_type_set(after);
    if old_set == new_set {
        return;
    }
    let field_path = format!("{path}.type");
    match (old_set, new_set) {
        (Some(old), None) => {
            ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                format!(
                    "type constraint `{}` removed (now untyped)",
                    format_type_set(&old)
                ),
                Some(format_type_set(&old)),
                None,
            );
        }
        (None, Some(new)) => {
            ctx.push(
                FindingKind::Narrowed,
                field_path,
                format!("type constrained to `{}`", format_type_set(&new)),
                None,
                Some(format_type_set(&new)),
            );
        }
        (Some(old), Some(new)) => {
            let widened = new.iter().any(|t| !type_is_covered_by(t, &old));
            let narrowed = old.iter().any(|t| !type_is_covered_by(t, &new));
            let old_str = format_type_set(&old);
            let new_str = format_type_set(&new);
            if widened {
                ctx.push(
                    FindingKind::SchemaWidened,
                    field_path,
                    format!("type broadened from `{old_str}` to `{new_str}`"),
                    Some(old_str),
                    Some(new_str),
                );
            } else if narrowed {
                ctx.push(
                    FindingKind::Narrowed,
                    field_path,
                    format!("type narrowed from `{old_str}` to `{new_str}`"),
                    Some(old_str),
                    Some(new_str),
                );
            }
        }
        (None, None) => {}
    }
}

/// Returns `true` only when `obj` strictly forbids undeclared property keys:
/// `additionalProperties` is explicitly `false` and `patternProperties` is
/// absent or empty.
fn schema_forbids_undeclared_properties(obj: &BTreeMap<String, JsonValue>) -> bool {
    if !matches!(
        obj.get("additionalProperties"),
        Some(JsonValue::Bool(false))
    ) {
        return false;
    }
    match obj.get("patternProperties") {
        None => true,
        Some(JsonValue::Object(map)) => map.is_empty(),
        // Fail closed if `patternProperties` has an unexpected non-object shape.
        Some(_) => false,
    }
}

fn diff_schema_properties(
    old_obj: &BTreeMap<String, JsonValue>,
    new_obj: &BTreeMap<String, JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let old_props = old_obj.get("properties").and_then(JsonValue::as_object);
    let new_props = new_obj.get("properties").and_then(JsonValue::as_object);
    let after_forbids_undeclared = schema_forbids_undeclared_properties(new_obj);

    let mut names = BTreeSet::new();
    if let Some(m) = old_props {
        for k in m.keys() {
            names.insert(k.as_str());
        }
    }
    if let Some(m) = new_props {
        for k in m.keys() {
            names.insert(k.as_str());
        }
    }

    for name in names {
        let prop_path = format!("{path}.properties.{}", escape_segment(name));
        match (
            old_props.and_then(|m| m.get(name)),
            new_props.and_then(|m| m.get(name)),
        ) {
            (None, Some(added_schema)) => {
                let name_reasons = scan_new_description(name);
                if !name_reasons.is_empty() {
                    ctx.push(
                        FindingKind::SuspiciousDescription,
                        prop_path.clone(),
                        format!(
                            "suspicious prompt-injection or invisible-Unicode cues in new property name `{name}`: {}",
                            name_reasons.join("; ")
                        ),
                        None,
                        Some(name.to_owned()),
                    );
                }
                ctx.push(
                    FindingKind::SchemaWidened,
                    prop_path.clone(),
                    format!("new input parameter `{name}` added"),
                    None,
                    Some(added_schema.to_canonical_json()),
                );
                ctx.scan_new_schema(added_schema, &prop_path);
            }
            (Some(removed_schema), None) => {
                if after_forbids_undeclared {
                    ctx.push(
                        FindingKind::Narrowed,
                        prop_path,
                        format!("input parameter `{name}` removed"),
                        Some(removed_schema.to_canonical_json()),
                        None,
                    );
                } else {
                    ctx.push(
                        FindingKind::SchemaWidened,
                        prop_path,
                        format!(
                            "property `{name}` constraints dropped while key remains accepted by `additionalProperties`/`patternProperties`"
                        ),
                        Some(removed_schema.to_canonical_json()),
                        None,
                    );
                }
            }
            (Some(old_prop), Some(new_prop)) => {
                diff_schema(old_prop, new_prop, &prop_path, ctx);
            }
            (None, None) => {}
        }
    }
}

fn extract_string_set(val: Option<&JsonValue>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = val.and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                set.insert(s.to_owned());
            }
        }
    }
    set
}

fn diff_schema_required(
    old_obj: &BTreeMap<String, JsonValue>,
    new_obj: &BTreeMap<String, JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let old_req = extract_string_set(old_obj.get("required"));
    let new_req = extract_string_set(new_obj.get("required"));
    let old_props = old_obj.get("properties").and_then(JsonValue::as_object);
    let new_props = new_obj.get("properties").and_then(JsonValue::as_object);
    let after_forbids_undeclared = schema_forbids_undeclared_properties(new_obj);
    let req_path = format!("{path}.required");

    for removed_req in old_req.difference(&new_req) {
        // Only suppress removing a field from `required` when the parameter
        // itself was deleted AND `after` strictly forbids undeclared properties
        // (`additionalProperties: false` with no `patternProperties`); otherwise
        // the key remains accepted without being required, which widens inputs.
        let param_deleted_and_disallowed = after_forbids_undeclared
            && old_props.is_some_and(|m| m.contains_key(removed_req))
            && new_props.is_none_or(|m| !m.contains_key(removed_req));
        if !param_deleted_and_disallowed {
            ctx.push(
                FindingKind::SchemaWidened,
                req_path.clone(),
                format!("parameter `{removed_req}` removed from `required` (now optional)"),
                Some(removed_req.clone()),
                None,
            );
        }
    }

    for added_req in new_req.difference(&old_req) {
        // Only note tightening to `required` for pre-existing parameters;
        // newly added parameters are already flagged as SCHEMA_WIDENED above.
        let is_brand_new_param = old_props.is_none_or(|m| !m.contains_key(added_req))
            && new_props.is_some_and(|m| m.contains_key(added_req));
        if !is_brand_new_param {
            ctx.push(
                FindingKind::Narrowed,
                req_path.clone(),
                format!("parameter `{added_req}` added to `required`"),
                None,
                Some(added_req.clone()),
            );
        }
    }
}

fn diff_additional_properties(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let field_path = format!("{path}.additionalProperties");
    // In JSON Schema, omitted `additionalProperties` defaults to `true`.
    let old_allows_any = matches!(before, None | Some(JsonValue::Bool(true)));
    let new_allows_any = matches!(after, None | Some(JsonValue::Bool(true)));
    let old_denies = matches!(before, Some(JsonValue::Bool(false)));
    let new_denies = matches!(after, Some(JsonValue::Bool(false)));

    if old_allows_any && new_allows_any {
        return;
    }
    if old_denies && new_denies {
        return;
    }

    match (before, after) {
        (Some(JsonValue::Bool(false)), None) => {
            ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                "additionalProperties changed from false to omitted (defaults to true)",
                Some(String::from("false")),
                Some(String::from("omitted (true)")),
            );
        }
        (Some(JsonValue::Bool(false)), Some(JsonValue::Bool(true))) => {
            ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                "additionalProperties changed from false to true",
                Some(String::from("false")),
                Some(String::from("true")),
            );
        }
        (Some(JsonValue::Bool(false)), Some(schema @ JsonValue::Object(_))) => {
            ctx.scan_new_schema(schema, &field_path);
            ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                "additionalProperties changed from false to permissive schema",
                Some(String::from("false")),
                Some(schema.to_canonical_json()),
            );
        }
        (None | Some(JsonValue::Bool(true)), Some(JsonValue::Bool(false))) => {
            ctx.push(
                FindingKind::Narrowed,
                field_path,
                "additionalProperties tightened to false",
                before.map(JsonValue::to_canonical_json),
                Some(String::from("false")),
            );
        }
        (None | Some(JsonValue::Bool(true)), Some(schema @ JsonValue::Object(_))) => {
            ctx.scan_new_schema(schema, &field_path);
            ctx.push(
                FindingKind::Narrowed,
                field_path,
                "additionalProperties constrained by schema",
                before.map(JsonValue::to_canonical_json),
                Some(schema.to_canonical_json()),
            );
        }
        (Some(old_schema @ JsonValue::Object(_)), None | Some(JsonValue::Bool(true))) => {
            ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                "additionalProperties schema constraint removed (allows arbitrary properties)",
                Some(old_schema.to_canonical_json()),
                after.map(JsonValue::to_canonical_json),
            );
        }
        (Some(old_schema @ JsonValue::Object(_)), Some(JsonValue::Bool(false))) => {
            ctx.push(
                FindingKind::Narrowed,
                field_path,
                "additionalProperties restricted from schema to false",
                Some(old_schema.to_canonical_json()),
                Some(String::from("false")),
            );
        }
        (Some(old_schema @ JsonValue::Object(_)), Some(new_schema @ JsonValue::Object(_))) => {
            diff_schema(old_schema, new_schema, &field_path, ctx);
        }
        _ => {
            if before != after {
                ctx.push(
                    FindingKind::SchemaWidened,
                    field_path,
                    "additionalProperties changed",
                    before.map(JsonValue::to_canonical_json),
                    after.map(JsonValue::to_canonical_json),
                );
            }
        }
    }
}

fn diff_schema_enum(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let field_path = format!("{path}.enum");
    match (
        before.and_then(JsonValue::as_array),
        after.and_then(JsonValue::as_array),
    ) {
        (None, None) => {}
        (Some(old), None) => {
            ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                "enum constraint removed (arbitrary values now permitted)",
                Some(JsonValue::Array(old.to_vec()).to_canonical_json()),
                None,
            );
        }
        (None, Some(new)) => {
            let new_arr = JsonValue::Array(new.to_vec());
            let reasons = scan_new_json_value(&new_arr);
            if !reasons.is_empty() {
                ctx.push(
                    FindingKind::SuspiciousDescription,
                    field_path.clone(),
                    format!(
                        "suspicious prompt-injection cues in enum values: {}",
                        reasons.join("; ")
                    ),
                    None,
                    Some(new_arr.to_canonical_json()),
                );
            }
            ctx.push(
                FindingKind::Narrowed,
                field_path,
                "enum constraint added",
                None,
                Some(new_arr.to_canonical_json()),
            );
        }
        (Some(old), Some(new)) => {
            let old_set: BTreeSet<String> = old.iter().map(JsonValue::to_canonical_json).collect();
            let new_set: BTreeSet<String> = new.iter().map(JsonValue::to_canonical_json).collect();
            for item in new {
                let canonical = item.to_canonical_json();
                if !old_set.contains(&canonical) {
                    let reasons = scan_new_json_value(item);
                    if !reasons.is_empty() {
                        ctx.push(
                            FindingKind::SuspiciousDescription,
                            field_path.clone(),
                            format!(
                                "suspicious prompt-injection cues in added enum value `{canonical}`: {}",
                                reasons.join("; ")
                            ),
                            None,
                            Some(canonical.clone()),
                        );
                    }
                }
            }
            for added in new_set.difference(&old_set) {
                ctx.push(
                    FindingKind::SchemaWidened,
                    field_path.clone(),
                    format!("new enum value `{added}` allowed"),
                    None,
                    Some(added.clone()),
                );
            }
            for removed in old_set.difference(&new_set) {
                ctx.push(
                    FindingKind::Narrowed,
                    field_path.clone(),
                    format!("enum value `{removed}` removed"),
                    Some(removed.clone()),
                    None,
                );
            }
        }
    }
}

fn diff_schema_const(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    if before == after {
        return;
    }
    let field_path = format!("{path}.const");
    match (before, after) {
        (Some(old), None) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            "const constraint removed",
            Some(old.to_canonical_json()),
            None,
        ),
        (None, Some(new)) => {
            let reasons = scan_new_json_value(new);
            if !reasons.is_empty() {
                ctx.push(
                    FindingKind::SuspiciousDescription,
                    field_path.clone(),
                    format!(
                        "suspicious prompt-injection cues in const value: {}",
                        reasons.join("; ")
                    ),
                    None,
                    Some(new.to_canonical_json()),
                );
            }
            ctx.push(
                FindingKind::Narrowed,
                field_path,
                "const constraint added",
                None,
                Some(new.to_canonical_json()),
            );
        }
        (Some(old), Some(new)) => {
            let reasons = scan_json_value_delta(Some(old), new);
            if !reasons.is_empty() {
                ctx.push(
                    FindingKind::SuspiciousDescription,
                    field_path.clone(),
                    format!(
                        "suspicious prompt-injection drift in const value: {}",
                        reasons.join("; ")
                    ),
                    Some(old.to_canonical_json()),
                    Some(new.to_canonical_json()),
                );
            }
            ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                format!(
                    "const value changed from `{}` to `{}`",
                    old.to_canonical_json(),
                    new.to_canonical_json()
                ),
                Some(old.to_canonical_json()),
                Some(new.to_canonical_json()),
            );
        }
        (None, None) => {}
    }
}

fn diff_exclusive_bound(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    keyword: &str,
    is_upper: bool,
    ctx: &mut ToolDiffCtx<'_>,
) {
    if before == after {
        return;
    }
    let field_path = format!("{path}.{keyword}");
    match (before, after) {
        // Draft-04 / OpenAPI 3.0 boolean form
        (Some(JsonValue::Bool(true)), None) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            format!("exclusive bound `{keyword}` (true) removed"),
            Some(String::from("true")),
            None,
        ),
        (Some(JsonValue::Bool(true)), Some(JsonValue::Bool(false))) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            format!("exclusive bound `{keyword}` loosened from true to false"),
            Some(String::from("true")),
            Some(String::from("false")),
        ),
        (None, Some(JsonValue::Bool(true))) => ctx.push(
            FindingKind::Narrowed,
            field_path,
            format!("exclusive bound `{keyword}` tightened to true"),
            None,
            Some(String::from("true")),
        ),
        (Some(JsonValue::Bool(false)), Some(JsonValue::Bool(true))) => ctx.push(
            FindingKind::Narrowed,
            field_path,
            format!("exclusive bound `{keyword}` tightened from false to true"),
            Some(String::from("false")),
            Some(String::from("true")),
        ),
        (None | Some(JsonValue::Bool(false)), None | Some(JsonValue::Bool(false))) => {
            // `false` and omitted are semantically identical in Draft-04 / OpenAPI 3.0.
        }
        // Draft-06+ numeric form
        (Some(JsonValue::Number(_)), Some(JsonValue::Number(_)) | None)
        | (None, Some(JsonValue::Number(_))) => {
            if is_upper {
                diff_upper_bound(before, after, path, keyword, ctx);
            } else {
                diff_lower_bound(before, after, path, keyword, ctx);
            }
        }
        // Type change between boolean and numeric, or unexpected JSON value type -> fail closed.
        _ => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            format!("exclusive bound `{keyword}` changed representation (fail-closed widening)"),
            before.map(JsonValue::to_canonical_json),
            after.map(JsonValue::to_canonical_json),
        ),
    }
}

fn diff_upper_bound(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    keyword: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let field_path = format!("{path}.{keyword}");
    match (
        before.and_then(JsonValue::as_number),
        after.and_then(JsonValue::as_number),
    ) {
        (Some(old), Some(new)) => match old.cmp_numeric(new) {
            Ordering::Less => ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                format!("upper bound `{keyword}` loosened from {old} to {new}"),
                Some(old.to_string()),
                Some(new.to_string()),
            ),
            Ordering::Greater => ctx.push(
                FindingKind::Narrowed,
                field_path,
                format!("upper bound `{keyword}` tightened from {old} to {new}"),
                Some(old.to_string()),
                Some(new.to_string()),
            ),
            Ordering::Equal => {}
        },
        (Some(old), None) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            format!("upper bound `{keyword}` ({old}) removed"),
            Some(old.to_string()),
            None,
        ),
        (None, Some(new)) => ctx.push(
            FindingKind::Narrowed,
            field_path,
            format!("upper bound `{keyword}` added ({new})"),
            None,
            Some(new.to_string()),
        ),
        (None, None) => {}
    }
}

fn diff_lower_bound(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    keyword: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let field_path = format!("{path}.{keyword}");
    match (
        before.and_then(JsonValue::as_number),
        after.and_then(JsonValue::as_number),
    ) {
        (Some(old), Some(new)) => match old.cmp_numeric(new) {
            Ordering::Greater => ctx.push(
                FindingKind::SchemaWidened,
                field_path,
                format!("lower bound `{keyword}` loosened from {old} to {new}"),
                Some(old.to_string()),
                Some(new.to_string()),
            ),
            Ordering::Less => ctx.push(
                FindingKind::Narrowed,
                field_path,
                format!("lower bound `{keyword}` tightened from {old} to {new}"),
                Some(old.to_string()),
                Some(new.to_string()),
            ),
            Ordering::Equal => {}
        },
        (Some(old), None) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            format!("lower bound `{keyword}` ({old}) removed"),
            Some(old.to_string()),
            None,
        ),
        (None, Some(new)) => ctx.push(
            FindingKind::Narrowed,
            field_path,
            format!("lower bound `{keyword}` added ({new})"),
            None,
            Some(new.to_string()),
        ),
        (None, None) => {}
    }
}

fn diff_unique_items(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let old_u = before.and_then(JsonValue::as_bool).unwrap_or(false);
    let new_u = after.and_then(JsonValue::as_bool).unwrap_or(false);
    if old_u == new_u {
        return;
    }
    let field_path = format!("{path}.uniqueItems");
    if old_u && !new_u {
        ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            "uniqueItems constraint loosened from true to false/omitted",
            Some(String::from("true")),
            after.map(JsonValue::to_canonical_json),
        );
    } else {
        ctx.push(
            FindingKind::Narrowed,
            field_path,
            "uniqueItems constraint tightened to true",
            before.map(JsonValue::to_canonical_json),
            Some(String::from("true")),
        );
    }
}

fn diff_multiple_of(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let field_path = format!("{path}.multipleOf");
    match (
        before.and_then(JsonValue::as_number),
        after.and_then(JsonValue::as_number),
    ) {
        (Some(old), None) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            format!("multipleOf constraint ({old}) removed"),
            Some(old.to_string()),
            None,
        ),
        (None, Some(new)) => ctx.push(
            FindingKind::Narrowed,
            field_path,
            format!("multipleOf constraint ({new}) added"),
            None,
            Some(new.to_string()),
        ),
        (Some(old), Some(new)) if old != new => {
            let narrowed = match (old, new) {
                (JsonNumber::Int(a), JsonNumber::Int(b)) if a > 0 && b > 0 => b % a == 0,
                _ => false,
            };
            if narrowed {
                ctx.push(
                    FindingKind::Narrowed,
                    field_path,
                    format!("multipleOf tightened from {old} to {new}"),
                    Some(old.to_string()),
                    Some(new.to_string()),
                );
            } else {
                ctx.push(
                    FindingKind::SchemaWidened,
                    field_path,
                    format!("multipleOf changed from {old} to {new}"),
                    Some(old.to_string()),
                    Some(new.to_string()),
                );
            }
        }
        (None, None) | (Some(_), Some(_)) => {}
    }
}

fn diff_pattern_or_format(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    keyword: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let old_s = before.and_then(JsonValue::as_str);
    let new_s = after.and_then(JsonValue::as_str);
    if old_s == new_s {
        return;
    }
    let field_path = format!("{path}.{keyword}");
    match (old_s, new_s) {
        (Some(old), None) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            format!("`{keyword}` constraint `{old}` removed"),
            Some(old.to_owned()),
            None,
        ),
        (None, Some(new)) => ctx.push(
            FindingKind::Narrowed,
            field_path,
            format!("`{keyword}` constraint `{new}` added"),
            None,
            Some(new.to_owned()),
        ),
        (Some(old), Some(new)) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            format!("`{keyword}` changed from `{old}` to `{new}` (fail-closed widening)"),
            Some(old.to_owned()),
            Some(new.to_owned()),
        ),
        (None, None) => {}
    }
}

fn diff_items(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    if before == after {
        return;
    }
    let field_path = format!("{path}.items");
    match (before, after) {
        (Some(old), None) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            "array `items` schema removed",
            Some(old.to_canonical_json()),
            None,
        ),
        (None, Some(new)) => {
            ctx.scan_new_schema(new, &field_path);
            ctx.push(
                FindingKind::Narrowed,
                field_path,
                "array `items` schema added",
                None,
                Some(new.to_canonical_json()),
            );
        }
        (Some(old), Some(new)) => diff_schema(old, new, &field_path, ctx),
        (None, None) => {}
    }
}

/// Scans each subschema in `after` that has no identical counterpart in `before`.
fn scan_added_branches(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let old = before.and_then(JsonValue::as_array).unwrap_or(&[]);
    let new = after.and_then(JsonValue::as_array).unwrap_or(&[]);
    for (idx, branch) in new.iter().enumerate() {
        if !old.contains(branch) {
            ctx.scan_new_schema(branch, &format!("{path}.{idx}"));
        }
    }
}

fn diff_union_combinator(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    keyword: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let field_path = format!("{path}.{keyword}");
    scan_added_branches(before, after, &field_path, ctx);
    match (
        before.and_then(JsonValue::as_array),
        after.and_then(JsonValue::as_array),
    ) {
        (None, None) => {}
        (Some(old), None) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            format!("`{keyword}` constraint removed"),
            Some(JsonValue::Array(old.to_vec()).to_canonical_json()),
            None,
        ),
        (None, Some(new)) => ctx.push(
            FindingKind::Narrowed,
            field_path,
            format!("`{keyword}` constraint added"),
            None,
            Some(JsonValue::Array(new.to_vec()).to_canonical_json()),
        ),
        (Some(old), Some(new)) if keyword == "oneOf" => {
            // Count duplicates: [A, A] rejects every instance, while [A] accepts A.
            // A set difference would miss removing just one copy.
            let mut changes = BTreeMap::<String, (usize, usize)>::new();
            for branch in old {
                changes.entry(branch.to_canonical_json()).or_default().0 += 1;
            }
            for branch in new {
                changes.entry(branch.to_canonical_json()).or_default().1 += 1;
            }
            for (branch, (prior, current)) in changes {
                if prior == current {
                    continue;
                }
                let message = if prior > current {
                    "`oneOf` branch removed (potential widening: overlapping matches may now match exactly once)"
                } else {
                    "new `oneOf` branch added"
                };
                ctx.push(
                    FindingKind::SchemaWidened,
                    field_path.clone(),
                    message,
                    (prior > current).then(|| branch.clone()),
                    (prior < current).then_some(branch),
                );
            }
        }
        (Some(old), Some(new)) => {
            let old_set: BTreeSet<String> = old.iter().map(JsonValue::to_canonical_json).collect();
            let new_set: BTreeSet<String> = new.iter().map(JsonValue::to_canonical_json).collect();
            for added in new_set.difference(&old_set) {
                ctx.push(
                    FindingKind::SchemaWidened,
                    field_path.clone(),
                    format!("new `{keyword}` branch added"),
                    None,
                    Some(added.clone()),
                );
            }
            for removed in old_set.difference(&new_set) {
                ctx.push(
                    FindingKind::Narrowed,
                    field_path.clone(),
                    format!("`{keyword}` branch removed"),
                    Some(removed.clone()),
                    None,
                );
            }
        }
    }
}

fn diff_all_of(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    path: &str,
    ctx: &mut ToolDiffCtx<'_>,
) {
    let field_path = format!("{path}.allOf");
    scan_added_branches(before, after, &field_path, ctx);
    match (
        before.and_then(JsonValue::as_array),
        after.and_then(JsonValue::as_array),
    ) {
        (None, None) => {}
        (Some(old), None) => ctx.push(
            FindingKind::SchemaWidened,
            field_path,
            "`allOf` constraints removed",
            Some(JsonValue::Array(old.to_vec()).to_canonical_json()),
            None,
        ),
        (None, Some(new)) => ctx.push(
            FindingKind::Narrowed,
            field_path,
            "`allOf` constraints added",
            None,
            Some(JsonValue::Array(new.to_vec()).to_canonical_json()),
        ),
        (Some(old), Some(new)) => {
            let old_set: BTreeSet<String> = old.iter().map(JsonValue::to_canonical_json).collect();
            let new_set: BTreeSet<String> = new.iter().map(JsonValue::to_canonical_json).collect();
            for removed in old_set.difference(&new_set) {
                ctx.push(
                    FindingKind::SchemaWidened,
                    field_path.clone(),
                    "`allOf` constraint branch removed",
                    Some(removed.clone()),
                    None,
                );
            }
            for added in new_set.difference(&old_set) {
                ctx.push(
                    FindingKind::Narrowed,
                    field_path.clone(),
                    "`allOf` constraint branch added",
                    None,
                    Some(added.clone()),
                );
            }
        }
    }
}
