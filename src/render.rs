//! Human-readable terminal reports and deterministic Schema-1 JSON rendering.

use std::fmt::Write as _;

use crate::diff::{DiffReport, FailOn, Finding, StaleWaiver};
use crate::json::write_json_string;
use crate::lockfile::{LOCKFILE_FORMAT, Lockfile};

/// Crate version embedded in JSON reports.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Renders a human-readable summary and finding list for a [`DiffReport`].
#[must_use]
pub fn render_diff_human(command: &str, report: &DiffReport, fail_on: FailOn) -> String {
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
        write_human_finding(&mut out, finding);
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

fn write_human_finding(out: &mut String, f: &Finding) {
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
    if let Some(reason) = &f.waiver_reason {
        let _ = writeln!(out, "  waiver: {}", sanitize_terminal(reason));
    }
    if let Some(sha) = &f.after_sha256
        && !f.waived
        && matches!(
            f.kind,
            crate::diff::FindingKind::CapabilityWidened
                | crate::diff::FindingKind::SchemaWidened
                | crate::diff::FindingKind::SuspiciousDescription
        )
    {
        let _ = writeln!(out, "  after_sha256: {}", sanitize_terminal(sha));
    }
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
    write_kv_opt_str(out, 6, "waiver_reason", f.waiver_reason.as_deref(), false);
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

/// Renders a deterministic Schema-1 JSON summary for `scopedrift lock --json`.
#[must_use]
pub fn render_lock_json(lockfile: &Lockfile) -> String {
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
