//! Human-readable terminal reports, Schema-1 JSON and SARIF 2.1.0 rendering.

use std::fmt::Write as _;

use crate::cross::{FleetFinding, FleetReport};
use crate::diff::{DiffReport, FailOn, Finding, FindingKind, Severity, StaleWaiver};
use crate::json::{
    JsonValue, is_display_hazard, parse_json, starts_log_command, write_json_string_visible,
};
use crate::lockfile::{LOCKFILE_FORMAT, Lockfile};
use crate::model::InputFormat;
use crate::probe::{EquivocationDelta, PROBE_NON_CLAIMS, ProbeReport};
use crate::sign::sha256_bytes_hex;
use crate::witness::{WideningWitness, WitnessStatus};

/// Crate version embedded in JSON, SARIF, and evidence reports.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum string character length rendered verbatim inside a human-readable
/// witness JSON preview before compacting with an explicit length annotation.
const MAX_DISPLAY_STR_CHARS: usize = 64;
/// Maximum array element count rendered verbatim inside a human-readable
/// witness JSON preview.
const MAX_DISPLAY_ARRAY_ITEMS: usize = 8;
/// Maximum object key count rendered verbatim inside a human-readable witness
/// JSON preview.
const MAX_DISPLAY_OBJECT_KEYS: usize = 16;
/// Maximum description length rendered verbatim before focusing on the changed
/// excerpt in human-readable text diffs.
const MAX_DISPLAY_DESC_CHARS: usize = 200;

/// Returns `true` when ANSI color should be emitted for a stream whose TTY
/// status is `is_tty`, honoring `NO_COLOR`, `CLICOLOR=0`, and `TERM=dumb`.
#[must_use]
pub fn should_use_color(is_tty: bool) -> bool {
    if !is_tty {
        return false;
    }
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if std::env::var_os("CLICOLOR").is_some_and(|v| v == "0") {
        return false;
    }
    if std::env::var_os("TERM").is_some_and(|v| v == "dumb") {
        return false;
    }
    true
}

/// Formats a sanitized CLI error line for stderr, optionally with ANSI styling.
#[must_use]
pub fn render_error_line(message: &str, color: bool) -> String {
    let text = sanitize_terminal(message);
    if color {
        format!("\x1b[1;31mscopedrift: ERROR\x1b[0m {text}")
    } else {
        format!("scopedrift: {text}")
    }
}

struct Palette {
    color: bool,
}

impl Palette {
    const fn new(color: bool) -> Self {
        Self { color }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    fn red_bold(&self, text: &str) -> String {
        self.paint("1;31", text)
    }

    fn green_bold(&self, text: &str) -> String {
        self.paint("1;32", text)
    }

    fn yellow_bold(&self, text: &str) -> String {
        self.paint("1;33", text)
    }

    fn cyan_bold(&self, text: &str) -> String {
        self.paint("1;36", text)
    }

    fn red(&self, text: &str) -> String {
        self.paint("31", text)
    }

    fn green(&self, text: &str) -> String {
        self.paint("32", text)
    }

    fn yellow(&self, text: &str) -> String {
        self.paint("33", text)
    }

    fn cyan(&self, text: &str) -> String {
        self.paint("36", text)
    }
}

/// Renders a human-readable summary and finding list for a [`DiffReport`],
/// including core verified widening witnesses without ANSI color.
#[must_use]
pub fn render_diff_human(command: &str, report: &DiffReport, fail_on: FailOn) -> String {
    render_diff_human_styled(command, report, fail_on, false, false)
}

/// Renders a human-readable summary and finding list without ANSI color,
/// optionally printing deeper witness evidence and undecided diagnostics
/// (`explain = true`).
#[must_use]
pub fn render_diff_human_with_explain(
    command: &str,
    report: &DiffReport,
    fail_on: FailOn,
    explain: bool,
) -> String {
    render_diff_human_styled(command, report, fail_on, explain, false)
}

/// Renders a human-readable summary and finding list for a [`DiffReport`] with
/// optional `--explain` detail and optional TTY ANSI styling.
#[must_use]
pub fn render_diff_human_styled(
    command: &str,
    report: &DiffReport,
    fail_on: FailOn,
    explain: bool,
    color: bool,
) -> String {
    let mut out = String::new();
    let pal = Palette::new(color);
    let violated = report.has_violation(fail_on);
    let status_styled = if report.is_unchanged() && command != "check-attenuation" {
        pal.green_bold("UNCHANGED")
    } else if violated {
        pal.red_bold("FAIL")
    } else {
        pal.green_bold("PASS")
    };

    let (left, right) = if command == "check-attenuation" {
        let _ = writeln!(out, "scopedrift check-attenuation: {status_styled}");
        ("parent", "child")
    } else {
        let _ = writeln!(
            out,
            "scopedrift {}: {status_styled} {}",
            sanitize_terminal(command),
            pal.dim(&format!("(policy: --fail-on {fail_on})"))
        );
        ("before", "after")
    };
    write_diff_body(&mut out, report, left, right, explain, &pal);
    out
}

fn format_count(count: usize, fmt: InputFormat) -> String {
    let (singular, plural) = if fmt == InputFormat::A2a {
        ("skill", "skills")
    } else {
        ("tool", "tools")
    };
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

fn write_diff_body(
    out: &mut String,
    report: &DiffReport,
    left_label: &str,
    right_label: &str,
    explain: bool,
    pal: &Palette,
) {
    let summary = report.summary();
    let left_key = format!("{left_label}:");
    let right_key = format!("{right_label}:");
    let width = left_key.len().max(right_key.len());
    let _ = writeln!(
        out,
        "  {left_key:<width$} {} ({}) {}",
        report.before_format,
        format_count(report.before_tool_count, report.before_format),
        pal.dim(&format!("sha256={}", report.before_catalog_sha256))
    );
    let _ = writeln!(
        out,
        "  {right_key:<width$} {} ({}) {}",
        report.after_format,
        format_count(report.after_tool_count, report.after_format),
        pal.dim(&format!("sha256={}", report.after_catalog_sha256))
    );

    if report.findings.is_empty() {
        out.push_str("\nNo drift detected.");
        if report.before_catalog_sha256 != report.after_catalog_sha256 {
            out.push_str(
                " The digests differ, but only in ways that change no rule, such as the order of `anyOf` branches.",
            );
        }
        out.push('\n');
        return;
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

    let is_a2a =
        report.before_format == InputFormat::A2a || report.after_format == InputFormat::A2a;
    write_grouped_findings(out, &report.findings, is_a2a, explain, pal);

    if !report.stale_waivers.is_empty() {
        out.push_str("\nRefused waivers (after_sha256 mismatch):\n");
        for stale in &report.stale_waivers {
            let actual = stale.actual_sha256.as_deref().unwrap_or("<removed>");
            let _ = writeln!(
                out,
                "  - {} {} ({}): expected after_sha256={}, actual={} (reason: {})",
                pal.red_bold("[REFUSED]"),
                sanitize_terminal(&stale.tool),
                stale.finding_kind,
                sanitize_terminal(&stale.expected_sha256),
                sanitize_terminal(actual),
                sanitize_terminal(&stale.reason)
            );
        }
    }
}

fn write_grouped_findings(
    out: &mut String,
    findings: &[Finding],
    is_a2a: bool,
    explain: bool,
    pal: &Palette,
) {
    let mut idx = 0usize;
    while let Some(first) = findings.get(idx) {
        let tool = first.tool.as_str();
        let mut end = idx + 1;
        while findings.get(end).is_some_and(|f| f.tool == tool) {
            end += 1;
        }
        let group = findings.get(idx..end).unwrap_or(&[]);
        out.push('\n');
        write_tool_header(out, tool, group, is_a2a, pal);
        for finding in group {
            write_human_finding(out, finding, explain, pal);
        }
        idx = end;
    }
}

fn write_tool_header(out: &mut String, tool: &str, group: &[Finding], is_a2a: bool, pal: &Palette) {
    let entity = if is_a2a {
        if tool == "@agent" { "agent" } else { "skill" }
    } else {
        "tool"
    };
    let clean_tool = sanitize_terminal(tool);
    let after_sha = group.iter().find_map(|f| f.after_sha256.as_deref());
    if let Some(sha) = after_sha {
        let meta = format!("(after_sha256: {})", sanitize_terminal(sha));
        let _ = writeln!(out, "{entity} {} {}", pal.bold(&clean_tool), pal.dim(&meta));
    } else if group
        .iter()
        .all(|f| f.kind == FindingKind::Narrowed && f.path == "tool")
    {
        let _ = writeln!(
            out,
            "{entity} {} {}",
            pal.bold(&clean_tool),
            pal.dim("(removed)")
        );
    } else {
        let _ = writeln!(out, "{entity} {}", pal.bold(&clean_tool));
    }
}

fn write_human_finding(out: &mut String, f: &Finding, explain: bool, pal: &Palette) {
    let kind_bracket = format!("[{}]", f.kind);
    let sev_paren = format!("({})", f.severity);
    let (kind_str, sev_str) = if f.waived {
        (pal.dim(&kind_bracket), pal.dim(&sev_paren))
    } else {
        match f.severity {
            Severity::High => (pal.red_bold(&kind_bracket), pal.red(&sev_paren)),
            Severity::Medium => (pal.yellow_bold(&kind_bracket), pal.yellow(&sev_paren)),
            Severity::Info => (pal.cyan(&kind_bracket), pal.dim(&sev_paren)),
        }
    };
    let heuristic_tag = if f.heuristic {
        format!(" {}", pal.yellow("[heuristic]"))
    } else {
        String::new()
    };
    let waived_tag = if f.waived {
        format!(" {}", pal.green("[WAIVED]"))
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "  {kind_str} {sev_str}{heuristic_tag}{waived_tag} {field_path}: {msg}",
        field_path = sanitize_terminal(&f.path),
        msg = sanitize_terminal(&f.message)
    );
    if f.kind == FindingKind::DescriptionDrift
        || (explain && f.kind == FindingKind::SuspiciousDescription)
    {
        write_text_diff(out, f.before.as_deref(), f.after.as_deref(), pal);
    }
    if let Some(w) = &f.witness {
        write_human_witness(out, w, explain, pal);
    }
    if let Some(reason) = &f.waiver_reason {
        let _ = writeln!(out, "    waiver: {}", sanitize_terminal(reason));
    }
}

fn write_text_diff(out: &mut String, before: Option<&str>, after: Option<&str>, pal: &Palette) {
    match (before, after) {
        (Some(old), Some(new)) => {
            let (old_excerpt, new_excerpt) = diff_excerpts(old, new);
            let old_line = format!("- {}", sanitize_terminal(&old_excerpt));
            let new_line = format!("+ {}", sanitize_terminal(&new_excerpt));
            let _ = writeln!(out, "    {}", pal.red(&old_line));
            let _ = writeln!(out, "    {}", pal.green(&new_line));
        }
        (Some(old), None) => {
            let old_line = format!("- {}", sanitize_terminal(&clamp_excerpt(old)));
            let _ = writeln!(out, "    {}", pal.red(&old_line));
        }
        (None, Some(new)) => {
            let new_line = format!("+ {}", sanitize_terminal(&clamp_excerpt(new)));
            let _ = writeln!(out, "    {}", pal.green(&new_line));
        }
        (None, None) => {}
    }
}

fn clamp_excerpt(text: &str) -> String {
    let count = text.chars().count();
    if count <= MAX_DISPLAY_DESC_CHARS {
        return text.to_owned();
    }
    let head: String = text.chars().take(MAX_DISPLAY_DESC_CHARS).collect();
    format!("{head}... ({count} chars)")
}

fn diff_excerpts(old: &str, new: &str) -> (String, String) {
    let old_chars: Vec<char> = old.chars().collect();
    let new_chars: Vec<char> = new.chars().collect();
    if old_chars.len() <= MAX_DISPLAY_DESC_CHARS && new_chars.len() <= MAX_DISPLAY_DESC_CHARS {
        return (old.to_owned(), new.to_owned());
    }
    let prefix = old_chars
        .iter()
        .zip(&new_chars)
        .take_while(|(a, b)| a == b)
        .count();
    let old_rem = old_chars.len().saturating_sub(prefix);
    let new_rem = new_chars.len().saturating_sub(prefix);
    let suffix = old_chars
        .iter()
        .rev()
        .zip(new_chars.iter().rev())
        .take(old_rem.min(new_rem))
        .take_while(|(a, b)| a == b)
        .count();

    (
        slice_window(&old_chars, prefix, old_chars.len().saturating_sub(suffix)),
        slice_window(&new_chars, prefix, new_chars.len().saturating_sub(suffix)),
    )
}

fn slice_window(chars: &[char], change_start: usize, change_end: usize) -> String {
    const CONTEXT: usize = 24;
    const MAX_CORE: usize = 160;

    let win_start = change_start.saturating_sub(CONTEXT);
    let core_end = change_end.min(change_start.saturating_add(MAX_CORE));
    let win_end = core_end.saturating_add(CONTEXT).min(chars.len());
    let mut out = String::new();
    if win_start > 0 {
        out.push_str("...");
    }
    if let Some(slice) = chars.get(win_start..win_end) {
        out.extend(slice);
    }
    if win_end < chars.len() {
        out.push_str("...");
    }
    out
}

fn write_human_witness(out: &mut String, w: &WideningWitness, explain: bool, pal: &Palette) {
    match w.status {
        WitnessStatus::Verified => {
            if let Some(example) = &w.example_json {
                let compact = compact_display_json(example);
                let _ = writeln!(
                    out,
                    "    {} {}  {}",
                    pal.cyan_bold("witness (verified):"),
                    pal.cyan(&sanitize_terminal(&compact)),
                    pal.dim("<- REJECTED by before, ACCEPTED by after")
                );
            }
            if explain {
                let _ = writeln!(
                    out,
                    "    {}",
                    pal.dim(&format!("evidence: {}", sanitize_terminal(&w.explanation)))
                );
            }
        }
        WitnessStatus::Undecided => {
            if explain {
                let _ = writeln!(
                    out,
                    "    {} {}",
                    pal.yellow("witness (undecided):"),
                    sanitize_terminal(&w.explanation)
                );
            }
        }
    }
}

/// Formats a canonical witness JSON string for terminal and SARIF display
/// without ever truncating mid-JSON.
///
/// String values longer than 64 characters are replaced inside valid JSON with
/// a concise preview and explicit length annotation (for example,
/// `"aaaaaaaaaaaa... (257x 'a')"`), and oversized arrays/objects are similarly
/// summarized while keeping syntactically valid JSON structure.
#[must_use]
pub fn compact_display_json(raw: &str) -> String {
    let Ok(value) = parse_json(raw) else {
        return sanitize_terminal(raw);
    };
    let mut out = String::new();
    write_compact_json_value(&mut out, &value);
    out
}

fn write_compact_json_value(out: &mut String, value: &JsonValue) {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {
            out.push_str(&value.to_canonical_json());
        }
        JsonValue::String(s) => {
            let count = s.chars().count();
            if count <= MAX_DISPLAY_STR_CHARS {
                write_json_string_visible(s, out);
            } else if let Some(first) = s.chars().next()
                && s.chars().all(|c| c == first)
                && first.is_ascii_graphic()
                && !matches!(first, '"' | '\'' | '\\')
            {
                let preview: String = std::iter::repeat_n(first, 12).collect();
                let summary = format!("{preview}... ({count}x '{first}')");
                write_json_string_visible(&summary, out);
            } else {
                let preview: String = s.chars().take(32).collect();
                let summary = format!("{preview}... ({count} chars)");
                write_json_string_visible(&summary, out);
            }
        }
        JsonValue::Array(items) => {
            out.push('[');
            if items.len() <= MAX_DISPLAY_ARRAY_ITEMS {
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_compact_json_value(out, item);
                }
            } else {
                let all_same = items
                    .first()
                    .is_some_and(|first| items.iter().all(|other| other == first));
                let keep = if all_same { 2 } else { 3 };
                for (idx, item) in items.iter().take(keep).enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_compact_json_value(out, item);
                }
                out.push(',');
                let note = if all_same {
                    format!("... ({} identical items)", items.len())
                } else {
                    format!("... ({} items total)", items.len())
                };
                write_json_string_visible(&note, out);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            if map.len() <= MAX_DISPLAY_OBJECT_KEYS {
                for (idx, (k, v)) in map.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_json_string_visible(k, out);
                    out.push(':');
                    write_compact_json_value(out, v);
                }
            } else {
                for (idx, (k, v)) in map.iter().take(8).enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_json_string_visible(k, out);
                    out.push(':');
                    write_compact_json_value(out, v);
                }
                out.push(',');
                write_json_string_visible("...", out);
                out.push(':');
                let note = format!("({} keys total)", map.len());
                write_json_string_visible(&note, out);
            }
            out.push('}');
        }
    }
}

/// Escapes ASCII control characters (`< 0x20` and `0x7F`, including `\x1B` ANSI
/// ESC), C1 control characters (`U+0080..=U+009F`), and bidi or invisible
/// characters so hostile tool names, paths, descriptions, or values cannot
/// inject ANSI escape sequences, forge terminal log lines, or reorder text.
/// Also escapes the start of a command that a CI runner reads in its log, such
/// as `##[error]`, or `::error::` with nothing visible before it.
#[must_use]
pub fn sanitize_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut first = true;
    for (at, ch) in text.char_indices() {
        let rest = &text[at..];
        let command = starts_log_command(rest) || (first && rest.starts_with("::"));
        first &= !ch.is_ascii_graphic();
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if command || (c as u32) < 0x20 || c as u32 == 0x7F => {
                let _ = write!(out, "\\x{:02X}", c as u32);
            }
            c if is_display_hazard(c) => {
                let _ = write!(out, "\\u{{{:04X}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Renders a deterministic Schema-1 JSON report for catalog comparisons.
#[must_use]
pub fn render_diff_json(command: &str, report: &DiffReport, fail_on: FailOn) -> String {
    let summary = report.summary();
    let status = if report.is_unchanged() && command != "check-attenuation" {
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

/// A path as a URI reference, so that a space, `#` or `%` in a name keeps its
/// meaning. A double slash at the start must not name a host.
fn path_uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for (at, byte) in path.bytes().enumerate() {
        if byte.is_ascii_alphanumeric()
            || b"-_.~".contains(&byte)
            || (byte == b'/' && !(at == 0 && path.starts_with("//")))
        {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Renders a SARIF 2.1.0 document for a completed catalog comparison.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "SARIF 2.1.0 serializer emits rules, invocation metadata, and results linearly"
)]
pub fn render_diff_sarif(
    command: &str,
    report: &DiffReport,
    fail_on: FailOn,
    artifact_path: Option<&str>,
) -> String {
    let uri = path_uri(artifact_path.unwrap_or("tools.json"));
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
                let _ = write!(text, " | verified witness: {}", compact_display_json(ex));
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
            write_kv_str(&mut out, 18, "uri", &uri, false);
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

/// Renders a human-readable report for `scopedrift probe` without ANSI color.
#[must_use]
pub fn render_probe_human(report: &ProbeReport, explain: bool) -> String {
    render_probe_human_styled(report, explain, false)
}

/// `1 run`, `2 runs`, `2 matches`, `2 entries`.
pub(crate) fn counted(n: impl std::fmt::Display, what: &str) -> String {
    let n = n.to_string();
    if n == "1" {
        return format!("1 {what}");
    }
    let (stem, end) = match what.strip_suffix('y') {
        Some(stem) => (stem, "ies"),
        None if what.ends_with(['s', 'h', 'x']) => (what, "es"),
        None => (what, "s"),
    };
    format!("{n} {stem}{end}")
}

/// Renders a human-readable report for `scopedrift probe`, collapsing identical
/// repeated divergences and labeling each side by client identity.
#[must_use]
pub fn render_probe_human_styled(report: &ProbeReport, explain: bool, color: bool) -> String {
    let mut out = String::new();
    let pal = Palette::new(color);
    let status = if report.has_equivocation() {
        pal.red_bold("EQUIVOCATION_DETECTED")
    } else {
        pal.green_bold("CONSISTENT")
    };
    let _ = writeln!(
        out,
        "scopedrift probe: {status} ({}, {} in baseline, {})",
        counted(report.captures.len(), "capture"),
        format_count(
            report.baseline.catalog.tools.len(),
            report.baseline.catalog.format
        ),
        counted(report.baseline.pages_fetched, "page")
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
    let baseline_label = format!(
        "{} #{}",
        sanitize_terminal(&report.baseline.client.label()),
        report.baseline.pass
    );
    let _ = writeln!(
        out,
        "  baseline ({baseline_label}): {}",
        pal.dim(&format!(
            "sha256={}",
            report.baseline.catalog.catalog_sha256_hex()
        ))
    );
    if report.divergences.is_empty() {
        out.push_str(
            "\nAll observed client identities and repetitions returned identical tool catalogs.\n",
        );
        out.push_str(
            "Note: a server may still recognize the probe by timing, environment, its `initialize` \
             request, or unanswered callbacks such as `roots/list`.\n",
        );
        return out;
    }

    for (rep, labels) in collapse_probe_divergences(&report.divergences) {
        let observed_label = format_observation_group(&labels);
        let _ = writeln!(
            out,
            "\n{}",
            pal.bold(&format!(
                "--- Divergence: {baseline_label} vs {observed_label} ---"
            ))
        );
        if rep.instructions_changed {
            let _ = writeln!(
                out,
                "  {} {} server @ initialize.instructions: server instructions differed across views",
                pal.red_bold("[CAPABILITY_WIDENED]"),
                pal.red("(high)")
            );
            write_text_diff(
                &mut out,
                rep.baseline_instructions.as_deref(),
                rep.observed_instructions.as_deref(),
                &pal,
            );
        }
        if !rep.diff.is_unchanged() {
            write_diff_body(
                &mut out,
                &rep.diff,
                &baseline_label,
                &observed_label,
                explain,
                &pal,
            );
        }
    }
    out
}

/// Groups identical repeated probe divergences in first-seen order so repeated
/// passes (`#1`, `#2`) with the exact same diff are printed once.
fn collapse_probe_divergences(
    divergences: &[EquivocationDelta],
) -> Vec<(&EquivocationDelta, Vec<&str>)> {
    let mut groups: Vec<(&EquivocationDelta, Vec<&str>)> = Vec::new();
    for div in divergences {
        if let Some((_, labels)) = groups.iter_mut().find(|(rep, _)| {
            rep.diff.after_catalog_sha256 == div.diff.after_catalog_sha256
                && rep.instructions_changed == div.instructions_changed
                && rep.observed_instructions == div.observed_instructions
        }) {
            labels.push(div.observation_label.as_str());
        } else {
            groups.push((div, vec![div.observation_label.as_str()]));
        }
    }
    groups
}

/// Collapses `["claude-desktop@1.0 #1", "claude-desktop@1.0 #2"]` into
/// `"claude-desktop@1.0 (#1, #2)"` while preserving single-pass labels as
/// `"claude-desktop@1.0 #1"`.
fn format_observation_group(labels: &[&str]) -> String {
    let mut by_client: Vec<(&str, Vec<&str>)> = Vec::new();
    for &raw in labels {
        let (client, pass) = match raw.rsplit_once(" #") {
            Some((c, p)) => (c, Some(p)),
            None => (raw, None),
        };
        if let Some((_, passes)) = by_client.iter_mut().find(|(c, _)| *c == client) {
            if let Some(p) = pass {
                passes.push(p);
            }
        } else {
            by_client.push((client, pass.into_iter().collect()));
        }
    }
    let parts: Vec<String> = by_client
        .into_iter()
        .map(|(client, passes)| {
            let clean = sanitize_terminal(client);
            match passes.as_slice() {
                [] => clean,
                [single] => format!("{clean} #{}", sanitize_terminal(single)),
                many => {
                    let joined: Vec<String> = many
                        .iter()
                        .map(|p| format!("#{}", sanitize_terminal(p)))
                        .collect();
                    format!("{clean} ({})", joined.join(", "))
                }
            }
        })
        .collect();
    parts.join(", ")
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
    write_kv_str(&mut out, 2, "transport", report.transport, true);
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
    write_str_array(&mut out, 2, "non_claims", &PROBE_NON_CLAIMS, false);
    out.push_str("}\n");
    out
}

/// Renders a human-readable report for `scopedrift audit-fleet` without ANSI color.
#[must_use]
pub fn render_fleet_human(report: &FleetReport) -> String {
    render_fleet_human_styled(report, false)
}

/// Renders a human-readable report for `scopedrift audit-fleet` with optional
/// TTY ANSI styling.
#[must_use]
pub fn render_fleet_human_styled(report: &FleetReport, color: bool) -> String {
    let mut out = String::new();
    let pal = Palette::new(color);
    let status = if report.has_findings() {
        pal.red_bold("FAIL")
    } else {
        pal.green_bold("PASS")
    };
    let _ = writeln!(
        out,
        "scopedrift audit-fleet: {status} ({}, {}, {})",
        counted(report.server_count, "server"),
        counted(report.total_tools, "tool"),
        counted(report.findings.len(), "finding")
    );
    if report.findings.is_empty() {
        out.push_str("\nNo cross-server collisions, confusables, or read+egress pairs detected.\n");
        return out;
    }
    out.push('\n');
    for f in &report.findings {
        let badge = format!("[{}]", f.kind.as_str());
        let styled_badge = if f.heuristic {
            pal.yellow_bold(&badge)
        } else {
            pal.red_bold(&badge)
        };
        let tag = if f.heuristic {
            format!(" {}", pal.yellow("[heuristic]"))
        } else {
            String::new()
        };
        let _ = writeln!(out, "{styled_badge}{tag} {}", sanitize_terminal(&f.message));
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
    write_json_string_visible(key, out);
    out.push_str(": ");
    write_json_string_visible(val, out);
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn write_kv_opt_str(out: &mut String, indent: usize, key: &str, val: Option<&str>, comma: bool) {
    for _ in 0..indent {
        out.push(' ');
    }
    write_json_string_visible(key, out);
    out.push_str(": ");
    match val {
        Some(s) => write_json_string_visible(s, out),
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
    write_json_string_visible(key, out);
    out.push_str(": [");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_string_visible(item, out);
    }
    out.push(']');
    if comma {
        out.push(',');
    }
    out.push('\n');
}
