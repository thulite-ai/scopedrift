//! Human-readable terminal reports, Schema-1 JSON, SARIF 2.1.0, and
//! `thulite-evidence-v1` envelope rendering.

use std::fmt::Write as _;

use crate::cross::{FleetFinding, FleetReport};
use crate::diff::{DiffReport, FailOn, Finding, FindingKind, Severity, StaleWaiver};
use crate::json::write_json_string;
use crate::lockfile::{LOCKFILE_FORMAT, Lockfile};
use crate::probe::ProbeReport;
use crate::sign::sha256_bytes_hex;
use crate::witness::{WideningWitness, WitnessStatus};

/// Crate version embedded in JSON, SARIF, and evidence reports.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Machine-readable non-claims emitted in every `thulite-evidence-v1` envelope.
pub const SCOPEDRIFT_NON_CLAIMS: [&str; 4] = [
    "does_not_verify_server_runtime_behavior_or_source_code",
    "description_and_metadata_injection_checks_are_heuristics_not_semantic_proof",
    "regex_pattern_and_format_language_containment_is_undecided_and_fails_closed",
    "unkeyed_lockfile_digests_require_external_sha256_pin_or_ssh_signature_for_provenance",
];

/// Renders a human-readable summary and finding list for a [`DiffReport`].
#[must_use]
pub fn render_diff_human(command: &str, report: &DiffReport, fail_on: FailOn) -> String {
    render_diff_human_with_explain(command, report, fail_on, false)
}

/// Renders a human-readable summary and finding list, optionally printing
/// constructive widening witnesses (`explain = true`).
#[must_use]
pub fn render_diff_human_with_explain(
    command: &str,
    report: &DiffReport,
    fail_on: FailOn,
    explain: bool,
) -> String {
    let mut out = String::new();
    let summary = report.summary();
    let violated = report.has_violation(fail_on);
    let status = if report.is_unchanged() {
        "UNCHANGED"
    } else if violated {
        "FAIL"
    } else {
        "PASS"
    };

    let _ = writeln!(
        out,
        "scopedrift {}: {status} (policy: --fail-on {fail_on})",
        sanitize_terminal(command)
    );
    let _ = writeln!(
        out,
        "  before: {} ({} tools) sha256={}",
        report.before_format, report.before_tool_count, report.before_catalog_sha256
    );
    let _ = writeln!(
        out,
        "  after:  {} ({} tools) sha256={}",
        report.after_format, report.after_tool_count, report.after_catalog_sha256
    );

    if report.findings.is_empty() {
        out.push_str("\nNo drift detected.\n");
        return out;
    }

    let _ = writeln!(
        out,
        "  summary: total={} unwaived={} waived={} (capability_widened={}, schema_widened={}, suspicious_description={}, description_drift={}, narrowed={}, changed_neutral={})",
        summary.total,
        summary.unwaived,
        summary.waived,
        summary.capability_widened,
        summary.schema_widened,
        summary.suspicious_description,
        summary.description_drift,
        summary.narrowed,
        summary.changed_neutral
    );
    out.push('\n');

    for finding in &report.findings {
        write_human_finding(&mut out, finding, explain);
    }

    if !report.stale_waivers.is_empty() {
        out.push_str("\nRefused waivers (after_sha256 mismatch):\n");
        for stale in &report.stale_waivers {
            let actual = stale.actual_sha256.as_deref().unwrap_or("<removed>");
            let _ = writeln!(
                out,
                "  - [REFUSED] {} ({}): expected after_sha256={}, actual={} (reason: {})",
                sanitize_terminal(&stale.tool),
                stale.finding_kind,
                sanitize_terminal(&stale.expected_sha256),
                sanitize_terminal(actual),
                sanitize_terminal(&stale.reason)
            );
        }
    }

    out
}

fn write_human_finding(out: &mut String, f: &Finding, explain: bool) {
    let heuristic_tag = if f.heuristic { " [heuristic]" } else { "" };
    let waived_tag = if f.waived { " [WAIVED]" } else { "" };
    let _ = writeln!(
        out,
        "[{kind}] ({sev}){heuristic_tag}{waived_tag} {tool} @ {field_path}: {msg}",
        kind = f.kind,
        sev = f.severity,
        tool = sanitize_terminal(&f.tool),
        field_path = sanitize_terminal(&f.path),
        msg = sanitize_terminal(&f.message)
    );
    if explain && let Some(w) = &f.witness {
        write_human_witness(out, w);
    }
    if let Some(reason) = &f.waiver_reason {
        let _ = writeln!(out, "  waiver: {}", sanitize_terminal(reason));
    }
    if let Some(sha) = &f.after_sha256
        && !f.waived
        && matches!(
            f.kind,
            FindingKind::CapabilityWidened
                | FindingKind::SchemaWidened
                | FindingKind::SuspiciousDescription
        )
    {
        let _ = writeln!(out, "  after_sha256: {}", sanitize_terminal(sha));
    }
}

fn write_human_witness(out: &mut String, w: &WideningWitness) {
    match w.status {
        WitnessStatus::Verified => {
            if let Some(example) = &w.example_json {
                let compact = compact_display_json(example, 160);
                let _ = writeln!(
                    out,
                    "  witness (verified): {}  <- REJECTED by before, ACCEPTED by after",
                    sanitize_terminal(&compact)
                );
            }
            let _ = writeln!(out, "  evidence: {}", sanitize_terminal(&w.explanation));
        }
        WitnessStatus::Undecided => {
            let _ = writeln!(
                out,
                "  witness (undecided): {}",
                sanitize_terminal(&w.explanation)
            );
        }
    }
}

fn compact_display_json(raw: &str, max_chars: usize) -> String {
    let count = raw.chars().count();
    if count <= max_chars {
        return raw.to_owned();
    }
    let prefix: String = raw.chars().take(max_chars).collect();
    format!("{prefix}... ({count} chars total)")
}

/// Escapes ASCII control characters (`< 0x20` and `0x7F`, including `\x1B` ANSI
/// ESC) and C1 control characters (`U+0080..=U+009F`) so hostile tool names,
/// paths, descriptions, or values cannot inject ANSI escape sequences or forge
/// terminal log lines.
fn sanitize_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7F => {
                let _ = write!(out, "\\x{:02X}", c as u32);
            }
            c if (0x80..=0x9F).contains(&(c as u32)) => {
                let _ = write!(out, "\\u{{{:04X}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Renders a deterministic Schema-1 JSON report for `diff`, `verify`, or `git`.
#[must_use]
pub fn render_diff_json(command: &str, report: &DiffReport, fail_on: FailOn) -> String {
    let summary = report.summary();
    let status = if report.is_unchanged() {
        "unchanged"
    } else if report.has_violation(fail_on) {
        "fail"
    } else {
        "pass"
    };

    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema_version\": 1,\n");
    out.push_str("  \"tool\": \"scopedrift\",\n");
    write_kv_str(&mut out, 2, "version", VERSION, true);
    write_kv_str(&mut out, 2, "command", command, true);
    write_kv_str(&mut out, 2, "status", status, true);
    write_kv_str(&mut out, 2, "fail_on", fail_on.as_str(), true);

    out.push_str("  \"before\": {\n");
    write_kv_str(&mut out, 4, "format", report.before_format.as_str(), true);
    write_kv_str(
        &mut out,
        4,
        "catalog_sha256",
        &report.before_catalog_sha256,
        true,
    );
    let _ = writeln!(out, "    \"tool_count\": {}", report.before_tool_count);
    out.push_str("  },\n");

    out.push_str("  \"after\": {\n");
    write_kv_str(&mut out, 4, "format", report.after_format.as_str(), true);
    write_kv_str(
        &mut out,
        4,
        "catalog_sha256",
        &report.after_catalog_sha256,
        true,
    );
    let _ = writeln!(out, "    \"tool_count\": {}", report.after_tool_count);
    out.push_str("  },\n");

    out.push_str("  \"summary\": {\n");
    let _ = writeln!(out, "    \"total\": {},", summary.total);
    let _ = writeln!(out, "    \"unwaived\": {},", summary.unwaived);
    let _ = writeln!(out, "    \"waived\": {},", summary.waived);
    let _ = writeln!(
        out,
        "    \"capability_widened\": {},",
        summary.capability_widened
    );
    let _ = writeln!(out, "    \"schema_widened\": {},", summary.schema_widened);
    let _ = writeln!(
        out,
        "    \"suspicious_description\": {},",
        summary.suspicious_description
    );
    let _ = writeln!(
        out,
        "    \"description_drift\": {},",
        summary.description_drift
    );
    let _ = writeln!(out, "    \"narrowed\": {},", summary.narrowed);
    let _ = writeln!(out, "    \"changed_neutral\": {},", summary.changed_neutral);
    let _ = writeln!(out, "    \"stale_waivers\": {}", summary.stale_waivers);
    out.push_str("  },\n");

    out.push_str("  \"findings\": [");
    if report.findings.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (idx, finding) in report.findings.iter().enumerate() {
            write_json_finding(&mut out, finding, idx + 1 < report.findings.len());
        }
        out.push_str("  ],\n");
    }

    out.push_str("  \"stale_waivers\": [");
    if report.stale_waivers.is_empty() {
        out.push_str("]\n");
    } else {
        out.push('\n');
        for (idx, stale) in report.stale_waivers.iter().enumerate() {
            write_json_stale_waiver(&mut out, stale, idx + 1 < report.stale_waivers.len());
        }
        out.push_str("  ]\n");
    }

    out.push_str("}\n");
    out
}

fn write_json_finding(out: &mut String, f: &Finding, comma: bool) {
    out.push_str("    {\n");
    write_kv_str(out, 6, "tool", &f.tool, true);
    write_kv_str(out, 6, "kind", f.kind.as_str(), true);
    write_kv_str(out, 6, "severity", f.severity.as_str(), true);
    let _ = writeln!(out, "      \"heuristic\": {},", f.heuristic);
    write_kv_str(out, 6, "path", &f.path, true);
    write_kv_str(out, 6, "message", &f.message, true);
    write_kv_opt_str(out, 6, "before", f.before.as_deref(), true);
    write_kv_opt_str(out, 6, "after", f.after.as_deref(), true);
    write_kv_opt_str(out, 6, "before_sha256", f.before_sha256.as_deref(), true);
    write_kv_opt_str(out, 6, "after_sha256", f.after_sha256.as_deref(), true);
    let _ = writeln!(out, "      \"waived\": {},", f.waived);
    write_kv_opt_str(
        out,
        6,
        "waiver_reason",
        f.waiver_reason.as_deref(),
        f.witness.is_some(),
    );
    if let Some(w) = &f.witness {
        out.push_str("      \"witness\": {\n");
        write_kv_str(out, 8, "status", w.status.as_str(), true);
        write_kv_opt_str(out, 8, "example", w.example_json.as_deref(), true);
        write_kv_str(out, 8, "explanation", &w.explanation, false);
        out.push_str("      }\n");
    }
    if comma {
        out.push_str("    },\n");
    } else {
        out.push_str("    }\n");
    }
}

fn write_json_stale_waiver(out: &mut String, s: &StaleWaiver, comma: bool) {
    out.push_str("    {\n");
    write_kv_str(out, 6, "tool", &s.tool, true);
    write_kv_str(out, 6, "finding_kind", s.finding_kind.as_str(), true);
    write_kv_str(out, 6, "expected_sha256", &s.expected_sha256, true);
    write_kv_opt_str(out, 6, "actual_sha256", s.actual_sha256.as_deref(), true);
    write_kv_str(out, 6, "reason", &s.reason, false);
    if comma {
        out.push_str("    },\n");
    } else {
        out.push_str("    }\n");
    }
}

/// Renders a SARIF 2.1.0 document for a completed diff/verify/git report.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "SARIF 2.1.0 serializer emits rules, invocation metadata, and results linearly"
)]
pub fn render_diff_sarif(
    command: &str,
    report: &DiffReport,
    fail_on: FailOn,
    artifact_uri: Option<&str>,
) -> String {
    let uri = artifact_uri.unwrap_or("tools.json");
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    out.push_str("  \"version\": \"2.1.0\",\n");
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    out.push_str("      \"tool\": {\n");
    out.push_str("        \"driver\": {\n");
    out.push_str("          \"name\": \"scopedrift\",\n");
    write_kv_str(&mut out, 10, "version", VERSION, true);
    out.push_str("          \"informationUri\": \"https://github.com/thulite-ai/scopedrift\",\n");
    out.push_str("          \"rules\": [\n");
    let rules = [
        (
            "CAPABILITY_WIDENED",
            "Tool capability, annotation, or metadata widened",
        ),
        ("SCHEMA_WIDENED", "Tool JSON Schema loosened or widened"),
        (
            "SUSPICIOUS_DESCRIPTION",
            "Heuristic prompt-injection or invisible-Unicode smuggling cue",
        ),
        ("DESCRIPTION_DRIFT", "Tool description changed"),
        ("NARROWED", "Tool capability or schema narrowed"),
        ("CHANGED_NEUTRAL", "Neutral metadata change"),
    ];
    for (idx, (id, desc)) in rules.iter().enumerate() {
        out.push_str("            {\n");
        write_kv_str(&mut out, 14, "id", id, true);
        out.push_str("              \"shortDescription\": {\n");
        write_kv_str(&mut out, 16, "text", desc, false);
        out.push_str("              }\n");
        if idx + 1 < rules.len() {
            out.push_str("            },\n");
        } else {
            out.push_str("            }\n");
        }
    }
    out.push_str("          ]\n");
    out.push_str("        }\n");
    out.push_str("      },\n");
    out.push_str("      \"invocations\": [\n");
    out.push_str("        {\n");
    write_kv_str(
        &mut out,
        10,
        "commandLine",
        &format!("scopedrift {command}"),
        true,
    );
    out.push_str("          \"executionSuccessful\": true\n");
    out.push_str("        }\n");
    out.push_str("      ],\n");

    let active_findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| !f.waived && fail_on.triggers_on(f.kind))
        .collect();
    out.push_str("      \"results\": [");
    if active_findings.is_empty() {
        out.push_str("]\n");
    } else {
        out.push('\n');
        for (idx, f) in active_findings.iter().enumerate() {
            let level = match f.severity {
                Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Info => "note",
            };
            let mut text = format!("{} @ {}: {}", f.tool, f.path, f.message);
            if let Some(w) = &f.witness
                && let Some(ex) = &w.example_json
            {
                let _ = write!(
                    text,
                    " | verified witness: {}",
                    compact_display_json(ex, 160)
                );
            }
            out.push_str("        {\n");
            write_kv_str(&mut out, 10, "ruleId", f.kind.as_str(), true);
            write_kv_str(&mut out, 10, "level", level, true);
            out.push_str("          \"message\": {\n");
            write_kv_str(&mut out, 12, "text", &text, false);
            out.push_str("          },\n");
            out.push_str("          \"locations\": [\n");
            out.push_str("            {\n");
            out.push_str("              \"physicalLocation\": {\n");
            out.push_str("                \"artifactLocation\": {\n");
            write_kv_str(&mut out, 18, "uri", uri, false);
            out.push_str("                }\n");
            out.push_str("              }\n");
            out.push_str("            }\n");
            out.push_str("          ]\n");
            if idx + 1 < active_findings.len() {
                out.push_str("        },\n");
            } else {
                out.push_str("        }\n");
            }
        }
        out.push_str("      ]\n");
    }
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Renders a SARIF 2.1.0 document for an inconclusive / exit-2 error so CI
/// code-scanning never misinterprets an incomplete inspection as zero alerts.
#[must_use]
pub fn render_error_sarif(command: &str, error_message: &str) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    out.push_str("  \"version\": \"2.1.0\",\n");
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    out.push_str("      \"tool\": {\n");
    out.push_str("        \"driver\": {\n");
    out.push_str("          \"name\": \"scopedrift\",\n");
    write_kv_str(&mut out, 10, "version", VERSION, false);
    out.push_str("        }\n");
    out.push_str("      },\n");
    out.push_str("      \"invocations\": [\n");
    out.push_str("        {\n");
    write_kv_str(
        &mut out,
        10,
        "commandLine",
        &format!("scopedrift {command}"),
        true,
    );
    out.push_str("          \"executionSuccessful\": false,\n");
    out.push_str("          \"toolExecutionNotifications\": [\n");
    out.push_str("            {\n");
    out.push_str("              \"level\": \"error\",\n");
    out.push_str("              \"message\": {\n");
    write_kv_str(&mut out, 16, "text", error_message, false);
    out.push_str("              }\n");
    out.push_str("            }\n");
    out.push_str("          ]\n");
    out.push_str("        }\n");
    out.push_str("      ],\n");
    out.push_str("      \"results\": []\n");
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Renders a shared `thulite-evidence-v1` JSON envelope separating `outcome`
/// from `complete` and carrying explicit machine-readable `claims` & `non_claims`.
#[must_use]
pub fn render_evidence_v1(
    command: &str,
    report: &DiffReport,
    fail_on: FailOn,
    exit_code: u8,
) -> String {
    let outcome = if report.has_violation(fail_on) {
        "fail"
    } else {
        "pass"
    };
    let report_json = render_diff_json(command, report, fail_on);
    let report_digest = sha256_bytes_hex(report_json.as_bytes());
    let summary = report.summary();

    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema\": \"thulite-evidence-v1\",\n");
    out.push_str("  \"tool\": \"scopedrift\",\n");
    write_kv_str(&mut out, 2, "version", VERSION, true);
    write_kv_str(&mut out, 2, "command", command, true);
    write_kv_str(
        &mut out,
        2,
        "claim",
        "declared_tool_contract_structural_diff",
        true,
    );
    write_kv_str(&mut out, 2, "outcome", outcome, true);
    out.push_str("  \"complete\": true,\n");
    let _ = writeln!(out, "  \"exit_code\": {exit_code},");
    out.push_str("  \"subject\": {\n");
    out.push_str("    \"algorithm\": \"sha256\",\n");
    write_kv_str(
        &mut out,
        4,
        "before_catalog_digest",
        &report.before_catalog_sha256,
        true,
    );
    write_kv_str(
        &mut out,
        4,
        "after_catalog_digest",
        &report.after_catalog_sha256,
        false,
    );
    out.push_str("  },\n");
    out.push_str("  \"policy\": {\n");
    write_kv_str(&mut out, 4, "fail_on", fail_on.as_str(), false);
    out.push_str("  },\n");
    let _ = writeln!(out, "  \"findings\": {},", summary.total);
    let _ = writeln!(out, "  \"unwaived\": {},", summary.unwaived);
    write_kv_str(&mut out, 2, "report_digest", &report_digest, true);
    write_str_array(
        &mut out,
        2,
        "claims",
        &[
            "order_independent_canonical_json_schema_comparison",
            "verified_widening_witnesses_checked_against_both_before_and_after_schemas",
            "incomplete_paginated_mcp_responses_with_nextCursor_rejected_fail_closed",
        ],
        true,
    );
    write_str_array(&mut out, 2, "non_claims", &SCOPEDRIFT_NON_CLAIMS, false);
    out.push_str("}\n");
    out
}

/// Renders an inconclusive `thulite-evidence-v1` envelope when exit `2` occurs.
#[must_use]
pub fn render_error_evidence_v1(command: &str, error_message: &str) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema\": \"thulite-evidence-v1\",\n");
    out.push_str("  \"tool\": \"scopedrift\",\n");
    write_kv_str(&mut out, 2, "version", VERSION, true);
    write_kv_str(&mut out, 2, "command", command, true);
    write_kv_str(
        &mut out,
        2,
        "claim",
        "declared_tool_contract_structural_diff",
        true,
    );
    out.push_str("  \"outcome\": \"inconclusive\",\n");
    out.push_str("  \"complete\": false,\n");
    out.push_str("  \"exit_code\": 2,\n");
    write_kv_str(&mut out, 2, "error", error_message, true);
    write_str_array(&mut out, 2, "claims", &[], true);
    write_str_array(&mut out, 2, "non_claims", &SCOPEDRIFT_NON_CLAIMS, false);
    out.push_str("}\n");
    out
}

/// Renders a human-readable report for `scopedrift probe`.
#[must_use]
pub fn render_probe_human(report: &ProbeReport, explain: bool) -> String {
    let mut out = String::new();
    let status = if report.has_equivocation() {
        "EQUIVOCATION_DETECTED"
    } else {
        "CONSISTENT"
    };
    let _ = writeln!(
        out,
        "scopedrift probe: {status} ({} capture(s), {} tool(s) in baseline, {} page(s))",
        report.captures.len(),
        report.baseline.catalog.tools.len(),
        report.baseline.pages_fetched
    );
    if let Some(name) = &report.baseline.server_name {
        let ver = report
            .baseline
            .server_version
            .as_deref()
            .unwrap_or("unknown");
        let _ = writeln!(
            out,
            "  server: {} ({})",
            sanitize_terminal(name),
            sanitize_terminal(ver)
        );
    }
    let _ = writeln!(
        out,
        "  baseline ({} #{}): sha256={}",
        sanitize_terminal(&report.baseline.client.label()),
        report.baseline.pass,
        report.baseline.catalog.catalog_sha256_hex()
    );
    if report.divergences.is_empty() {
        out.push_str(
            "\nAll observed client identities and repetitions returned identical tool catalogs.\n",
        );
        out.push_str("Note: a server may still fingerprint probe timing or environment.\n");
        return out;
    }
    for div in &report.divergences {
        let _ = writeln!(
            out,
            "\n--- Divergence observed for {} ---",
            sanitize_terminal(&div.observation_label)
        );
        if div.instructions_changed {
            let _ = writeln!(
                out,
                "[CAPABILITY_WIDENED] (high) server @ initialize.instructions: server instructions differed across views"
            );
        }
        if !div.diff.is_unchanged() {
            out.push_str(&render_diff_human_with_explain(
                "probe",
                &div.diff,
                FailOn::Any,
                explain,
            ));
        }
    }
    out
}

/// Renders a deterministic JSON report for `scopedrift probe --json`.
#[must_use]
pub fn render_probe_json(report: &ProbeReport) -> String {
    let status = if report.has_equivocation() {
        "equivocation"
    } else {
        "consistent"
    };
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema_version\": 1,\n");
    out.push_str("  \"tool\": \"scopedrift\",\n");
    write_kv_str(&mut out, 2, "version", VERSION, true);
    write_kv_str(&mut out, 2, "command", "probe", true);
    write_kv_str(&mut out, 2, "status", status, true);
    let _ = writeln!(out, "  \"capture_count\": {},", report.captures.len());
    let _ = writeln!(out, "  \"divergence_count\": {},", report.divergences.len());
    write_kv_str(
        &mut out,
        2,
        "baseline_catalog_sha256",
        &report.baseline.catalog.catalog_sha256_hex(),
        true,
    );
    let _ = writeln!(
        out,
        "  \"baseline_pages_fetched\": {},",
        report.baseline.pages_fetched
    );
    let _ = writeln!(
        out,
        "  \"baseline_tool_count\": {},",
        report.baseline.catalog.tools.len()
    );
    out.push_str("  \"captures\": [\n");
    for (idx, cap) in report.captures.iter().enumerate() {
        out.push_str("    {\n");
        write_kv_str(&mut out, 6, "client", &cap.client.label(), true);
        let _ = writeln!(out, "      \"pass\": {},", cap.pass);
        let _ = writeln!(out, "      \"pages_fetched\": {},", cap.pages_fetched);
        let _ = writeln!(out, "      \"tool_count\": {},", cap.catalog.tools.len());
        write_kv_str(
            &mut out,
            6,
            "catalog_sha256",
            &cap.catalog.catalog_sha256_hex(),
            false,
        );
        if idx + 1 < report.captures.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    out.push_str("  ],\n");
    out.push_str("  \"divergences\": [");
    if report.divergences.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (idx, div) in report.divergences.iter().enumerate() {
            out.push_str("    {\n");
            write_kv_str(&mut out, 6, "observation", &div.observation_label, true);
            let _ = writeln!(
                out,
                "      \"instructions_changed\": {},",
                div.instructions_changed
            );
            let _ = writeln!(out, "      \"finding_count\": {}", div.diff.findings.len());
            if idx + 1 < report.divergences.len() {
                out.push_str("    },\n");
            } else {
                out.push_str("    }\n");
            }
        }
        out.push_str("  ],\n");
    }
    out.push_str("  \"non_claims\": [\n");
    out.push_str("    \"consistency is checked only across the observed client identities and repetitions; a server can still fingerprint probes by timing, environment, or transport behavior\"\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Renders a human-readable report for `scopedrift audit-fleet`.
#[must_use]
pub fn render_fleet_human(report: &FleetReport) -> String {
    let mut out = String::new();
    let status = if report.has_findings() {
        "FAIL"
    } else {
        "PASS"
    };
    let _ = writeln!(
        out,
        "scopedrift audit-fleet: {status} ({} servers, {} tools, {} finding(s))",
        report.server_count,
        report.total_tools,
        report.findings.len()
    );
    if report.findings.is_empty() {
        out.push_str("\nNo cross-server collisions, confusables, or read+egress pairs detected.\n");
        return out;
    }
    out.push('\n');
    for f in &report.findings {
        let tag = if f.heuristic { " [heuristic]" } else { "" };
        let _ = writeln!(
            out,
            "[{}]{tag} {}",
            f.kind.as_str(),
            sanitize_terminal(&f.message)
        );
    }
    out
}

/// Renders a deterministic JSON report for `scopedrift audit-fleet --json`.
#[must_use]
pub fn render_fleet_json(report: &FleetReport) -> String {
    let status = if report.has_findings() {
        "fail"
    } else {
        "pass"
    };
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema_version\": 1,\n");
    out.push_str("  \"tool\": \"scopedrift\",\n");
    write_kv_str(&mut out, 2, "version", VERSION, true);
    write_kv_str(&mut out, 2, "command", "audit-fleet", true);
    write_kv_str(&mut out, 2, "status", status, true);
    let _ = writeln!(out, "  \"server_count\": {},", report.server_count);
    let _ = writeln!(out, "  \"total_tools\": {},", report.total_tools);
    out.push_str("  \"findings\": [");
    if report.findings.is_empty() {
        out.push_str("]\n");
    } else {
        out.push('\n');
        for (idx, f) in report.findings.iter().enumerate() {
            write_fleet_json_finding(&mut out, f, idx + 1 < report.findings.len());
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

fn write_fleet_json_finding(out: &mut String, f: &FleetFinding, comma: bool) {
    out.push_str("    {\n");
    write_kv_str(out, 6, "kind", f.kind.as_str(), true);
    let _ = writeln!(out, "      \"heuristic\": {},", f.heuristic);
    let srvs: Vec<&str> = f.servers.iter().map(String::as_str).collect();
    write_str_array(out, 6, "servers", &srvs, true);
    let tools: Vec<&str> = f.tools.iter().map(String::as_str).collect();
    write_str_array(out, 6, "tools", &tools, true);
    write_kv_str(out, 6, "message", &f.message, false);
    if comma {
        out.push_str("    },\n");
    } else {
        out.push_str("    }\n");
    }
}

/// Renders a deterministic Schema-1 JSON summary for `scopedrift lock --json`.
#[must_use]
pub fn render_lock_json(lockfile: &Lockfile) -> String {
    let lockfile_sha256 = sha256_bytes_hex(lockfile.to_toml().as_bytes());
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema_version\": 1,\n");
    out.push_str("  \"tool\": \"scopedrift\",\n");
    write_kv_str(&mut out, 2, "version", VERSION, true);
    write_kv_str(&mut out, 2, "command", "lock", true);
    write_kv_str(&mut out, 2, "format", LOCKFILE_FORMAT, true);
    write_kv_str(
        &mut out,
        2,
        "source_format",
        lockfile.source_format.as_str(),
        true,
    );
    write_kv_str(
        &mut out,
        2,
        "catalog_sha256",
        &lockfile.catalog_sha256,
        true,
    );
    write_kv_str(&mut out, 2, "lockfile_sha256", &lockfile_sha256, true);
    let _ = writeln!(out, "  \"tool_count\": {},", lockfile.tools.len());
    out.push_str("  \"tools\": [");
    if lockfile.tools.is_empty() {
        out.push_str("]\n");
    } else {
        out.push('\n');
        let total = lockfile.tools.len();
        for (idx, locked) in lockfile.tools.values().enumerate() {
            out.push_str("    {\n");
            write_kv_str(&mut out, 6, "name", &locked.name, true);
            write_kv_str(&mut out, 6, "sha256", &locked.sha256, false);
            if idx + 1 < total {
                out.push_str("    },\n");
            } else {
                out.push_str("    }\n");
            }
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

fn write_kv_str(out: &mut String, indent: usize, key: &str, val: &str, comma: bool) {
    for _ in 0..indent {
        out.push(' ');
    }
    write_json_string(key, out);
    out.push_str(": ");
    write_json_string(val, out);
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn write_kv_opt_str(out: &mut String, indent: usize, key: &str, val: Option<&str>, comma: bool) {
    for _ in 0..indent {
        out.push(' ');
    }
    write_json_string(key, out);
    out.push_str(": ");
    match val {
        Some(s) => write_json_string(s, out),
        None => out.push_str("null"),
    }
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn write_str_array(out: &mut String, indent: usize, key: &str, items: &[&str], comma: bool) {
    for _ in 0..indent {
        out.push(' ');
    }
    write_json_string(key, out);
    out.push_str(": [");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_string(item, out);
    }
    out.push(']');
    if comma {
        out.push(',');
    }
    out.push('\n');
}
