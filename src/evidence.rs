//! Canonical `thulite-evidence-v1` receipts.
//!
//! Every receipt is one JSON object with exactly eleven top-level keys, in this
//! order: `schema`, `tool`, `tool_version`, `command`, `outcome`, `complete`,
//! `exit_code`, `subjects`, `claims`, `non_claims`, `details`. Tool-specific
//! data lives only under `details`. Output holds no clock, host or environment
//! data, so identical inputs give byte-identical receipts.

use crate::cross::FleetReport;
use crate::diff::{DiffReport, FailOn, Finding};
use crate::json::{JsonNumber, JsonValue, write_json_string_visible};
use crate::probe::{PROBE_NON_CLAIMS, ProbeReport};
use crate::render::{VERSION, counted, render_diff_json};
use crate::sign::sha256_bytes_hex;
use crate::witness::WitnessStatus;

/// Schema identifier of every receipt.
pub const EVIDENCE_SCHEMA: &str = "thulite-evidence-v1";

/// Limits stated in every receipt.
pub const SCOPEDRIFT_NON_CLAIMS: [&str; 7] = [
    "does_not_verify_server_runtime_behavior_or_source_code",
    "description_and_metadata_injection_checks_are_heuristics_not_semantic_proof",
    "lookalike_folding_uses_a_curated_table_not_the_full_unicode_confusables_set",
    "regex_pattern_and_format_language_containment_is_undecided_and_fails_closed",
    "external_schema_references_are_never_fetched_or_verified",
    "unkeyed_lockfile_digests_require_external_sha256_pin_or_ssh_signature_for_provenance",
    "this_receipt_is_unsigned_and_does_not_establish_who_produced_it",
];

/// Digest-bound input or output of a run.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Subject {
    /// What the bytes were used as, e.g. `before_catalog`.
    pub role: String,
    /// Path or label the bytes came from.
    pub name: String,
    /// Lowercase hex SHA-256 of the raw bytes.
    pub sha256: String,
}

impl Subject {
    /// Binds `bytes` under `role` and `name`.
    #[must_use]
    pub fn of_bytes(role: &str, name: &str, bytes: &[u8]) -> Self {
        Self {
            role: role.to_owned(),
            name: name.to_owned(),
            sha256: sha256_bytes_hex(bytes),
        }
    }
}

/// Verdict of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The gating policy held.
    Pass,
    /// The gating policy was violated.
    Fail,
    /// The run ended without a verdict.
    Unknown,
    /// Inspection without a gate.
    Info,
}

impl Outcome {
    /// Returns the canonical lowercase value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
            Self::Info => "info",
        }
    }
}

/// One `thulite-evidence-v1` receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    command: String,
    outcome: Outcome,
    complete: bool,
    exit_code: u8,
    subjects: Vec<Subject>,
    claims: Vec<String>,
    non_claims: Vec<&'static str>,
    details: Vec<(&'static str, JsonValue)>,
}

impl Evidence {
    /// Receipt for a finished `diff`, `check-attenuation`, `verify` or `git` comparison.
    #[must_use]
    pub fn for_diff(command: &str, report: &DiffReport, fail_on: FailOn) -> Self {
        let summary = report.summary();
        let violations = report
            .findings
            .iter()
            .filter(|f| !f.waived && fail_on.triggers_on(f.kind))
            .count();
        let verified = report
            .findings
            .iter()
            .filter_map(|f| f.witness.as_ref())
            .filter(|w| w.status == WitnessStatus::Verified)
            .count();

        let claims = diff_claims(command, fail_on, violations, verified);
        let side = |format: &str, digest: &str, tools: usize| {
            object(vec![
                ("catalog_sha256", text(digest)),
                ("format", text(format)),
                ("tool_count", count(tools)),
            ])
        };
        let report_json = render_diff_json(command, report, fail_on);
        Self {
            command: command.to_owned(),
            outcome: if violations == 0 {
                Outcome::Pass
            } else {
                Outcome::Fail
            },
            complete: report.unresolved_refs.is_empty(),
            exit_code: u8::from(violations != 0),
            subjects: Vec::new(),
            claims,
            non_claims: comparison_non_claims(command),
            details: vec![
                (
                    "before",
                    side(
                        report.before_format.as_str(),
                        &report.before_catalog_sha256,
                        report.before_tool_count,
                    ),
                ),
                (
                    "after",
                    side(
                        report.after_format.as_str(),
                        &report.after_catalog_sha256,
                        report.after_tool_count,
                    ),
                ),
                ("fail_on", text(fail_on.as_str())),
                (
                    "summary",
                    object(vec![
                        ("total", count(summary.total)),
                        ("unwaived", count(summary.unwaived)),
                        ("waived", count(summary.waived)),
                        ("stale_waivers", count(summary.stale_waivers)),
                        ("capability_widened", count(summary.capability_widened)),
                        ("schema_widened", count(summary.schema_widened)),
                        (
                            "suspicious_description",
                            count(summary.suspicious_description),
                        ),
                        ("description_drift", count(summary.description_drift)),
                        ("narrowed", count(summary.narrowed)),
                        ("changed_neutral", count(summary.changed_neutral)),
                    ]),
                ),
                (
                    "findings",
                    JsonValue::Array(report.findings.iter().map(finding_details).collect()),
                ),
                (
                    "unresolved_refs",
                    JsonValue::Array(report.unresolved_refs.iter().map(|r| text(r)).collect()),
                ),
                (
                    "json_report_sha256",
                    text(&sha256_bytes_hex(report_json.as_bytes())),
                ),
            ],
        }
    }

    /// Receipt for a finished `probe`.
    ///
    /// A single capture has nothing to compare and is `info`; several captures
    /// gate on equivocation.
    #[must_use]
    pub fn for_probe(report: &ProbeReport) -> Self {
        let views = report.captures.len();
        let (outcome, claim) = if report.has_equivocation() {
            (
                Outcome::Fail,
                format!(
                    "{} of {views} captures differ from the first capture",
                    report.divergences.len()
                ),
            )
        } else if views > 1 {
            (
                Outcome::Pass,
                format!("all {views} captures returned the same tool catalog and instructions"),
            )
        } else {
            (
                Outcome::Info,
                String::from("one tool catalog was captured; nothing was compared"),
            )
        };
        let captures = report
            .captures
            .iter()
            .map(|cap| {
                object(vec![
                    ("client", text(&cap.client.label())),
                    ("pass", count(cap.pass)),
                    ("pages_fetched", count(cap.pages_fetched)),
                    ("tool_count", count(cap.catalog.tools.len())),
                    ("catalog_sha256", text(&cap.catalog.catalog_sha256_hex())),
                ])
            })
            .collect();
        let divergences = report
            .divergences
            .iter()
            .map(|div| {
                object(vec![
                    ("observation", text(&div.observation_label)),
                    (
                        "instructions_changed",
                        JsonValue::Bool(div.instructions_changed),
                    ),
                    (
                        "findings",
                        JsonValue::Array(div.diff.findings.iter().map(finding_details).collect()),
                    ),
                ])
            })
            .collect();
        Self {
            command: String::from("probe"),
            outcome,
            complete: true,
            exit_code: u8::from(outcome == Outcome::Fail),
            subjects: report
                .captures
                .iter()
                .map(|cap| {
                    Subject::of_bytes(
                        "captured_catalog",
                        &format!("{} #{}", cap.client.label(), cap.pass),
                        cap.merged_tools_json.to_canonical_json().as_bytes(),
                    )
                })
                .collect(),
            claims: vec![
                claim,
                String::from("every capture followed `tools/list` pagination to its end"),
            ],
            non_claims: probe_non_claims(),
            details: vec![
                ("transport", text(report.transport)),
                ("target", text(&report.target)),
                ("captures", JsonValue::Array(captures)),
                ("divergences", JsonValue::Array(divergences)),
            ],
        }
    }

    /// Receipt for a finished `audit-fleet`.
    #[must_use]
    pub fn for_fleet(report: &FleetReport) -> Self {
        let failed = report.has_findings();
        let findings = report
            .findings
            .iter()
            .map(|f| {
                let list = |items: &[String]| {
                    JsonValue::Array(items.iter().map(|item| text(item)).collect())
                };
                object(vec![
                    ("kind", text(f.kind.as_str())),
                    ("heuristic", JsonValue::Bool(f.heuristic)),
                    ("servers", list(&f.servers)),
                    ("tools", list(&f.tools)),
                    ("message", text(&f.message)),
                ])
            })
            .collect();
        Self {
            command: String::from("audit-fleet"),
            outcome: if failed { Outcome::Fail } else { Outcome::Pass },
            complete: true,
            exit_code: u8::from(failed),
            subjects: Vec::new(),
            claims: vec![if failed {
                format!(
                    "{} detected",
                    counted(report.findings.len(), "cross-server finding")
                )
            } else {
                String::from(
                    "no cross-server name collision, look-alike name, or read and egress pair detected",
                )
            }],
            non_claims: SCOPEDRIFT_NON_CLAIMS.to_vec(),
            details: vec![
                ("server_count", count(report.server_count)),
                ("total_tools", count(report.total_tools)),
                ("findings", JsonValue::Array(findings)),
            ],
        }
    }

    /// Receipt for a run that ended in an error (exit `2`) without a verdict.
    #[must_use]
    pub fn for_error(command: &str, error_message: &str) -> Self {
        Self {
            command: command.to_owned(),
            outcome: Outcome::Unknown,
            complete: false,
            exit_code: 2,
            subjects: Vec::new(),
            claims: Vec::new(),
            non_claims: if command == "probe" {
                probe_non_claims()
            } else {
                comparison_non_claims(command)
            },
            details: vec![("error", text(error_message))],
        }
    }

    /// Adds digest-bound subjects.
    #[must_use]
    pub fn with_subjects(mut self, subjects: impl IntoIterator<Item = Subject>) -> Self {
        self.subjects.extend(subjects);
        self
    }

    /// Adds one entry under `details`.
    #[must_use]
    pub fn with_detail(mut self, key: &'static str, value: JsonValue) -> Self {
        self.details.push((key, value));
        self
    }

    /// Process exit status this receipt records.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.exit_code
    }

    /// Serializes the receipt with its eleven keys in canonical order.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut subjects = self.subjects.clone();
        subjects.sort();
        subjects.dedup();
        let subjects = subjects
            .iter()
            .map(|s| {
                object(vec![
                    ("role", text(&s.role)),
                    ("name", text(&s.name)),
                    ("sha256", text(&s.sha256)),
                ])
            })
            .collect();
        let fields = [
            ("schema", text(EVIDENCE_SCHEMA)),
            ("tool", text("scopedrift")),
            ("tool_version", text(VERSION)),
            ("command", text(&self.command)),
            ("outcome", text(self.outcome.as_str())),
            ("complete", JsonValue::Bool(self.complete)),
            ("exit_code", count(usize::from(self.exit_code))),
            ("subjects", JsonValue::Array(subjects)),
            (
                "claims",
                JsonValue::Array(self.claims.iter().map(|c| text(c)).collect()),
            ),
            (
                "non_claims",
                JsonValue::Array(self.non_claims.iter().map(|c| text(c)).collect()),
            ),
            ("details", object(self.details.clone())),
        ];
        let mut out = String::from("{\n");
        for (idx, (key, value)) in fields.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            out.push_str("  ");
            write_json_string_visible(key, &mut out);
            out.push_str(": ");
            write_pretty(value, 2, &mut out);
        }
        out.push_str("\n}\n");
        out
    }
}

/// What a finished comparison established, in the order a reader needs it.
fn diff_claims(command: &str, fail_on: FailOn, violations: usize, verified: usize) -> Vec<String> {
    let mut claims = vec![if violations == 0 {
        format!("no unwaived finding violates the fail-on policy `{fail_on}`")
    } else {
        format!(
            "the fail-on policy `{fail_on}` refuses {}",
            counted(violations, "unwaived finding")
        )
    }];
    claims.push(String::from(
        "both catalogs parsed completely with no pending pagination cursor",
    ));
    if verified > 0 {
        claims.push(format!(
            "{} rejected by the before schema and accepted by the after schema",
            counted(verified, "widening witness")
        ));
    }
    if command == "check-attenuation" {
        claims.push(String::from(
            "compared the child's declared capabilities against the parent without waivers",
        ));
    }
    claims
}

fn comparison_non_claims(command: &str) -> Vec<&'static str> {
    let mut limits = SCOPEDRIFT_NON_CLAIMS.to_vec();
    if command == "check-attenuation" {
        limits.extend([
            "structural_comparison_does_not_prove_general_json_schema_containment",
            "does_not_authenticate_the_delegation_or_enforce_it_at_runtime",
        ]);
    }
    limits
}

fn probe_non_claims() -> Vec<&'static str> {
    SCOPEDRIFT_NON_CLAIMS
        .into_iter()
        .chain(PROBE_NON_CLAIMS)
        .collect()
}

fn finding_details(f: &Finding) -> JsonValue {
    let mut fields = vec![
        ("tool", text(&f.tool)),
        ("kind", text(f.kind.as_str())),
        ("severity", text(f.severity.as_str())),
        ("path", text(&f.path)),
        ("message", text(&f.message)),
        ("heuristic", JsonValue::Bool(f.heuristic)),
        ("waived", JsonValue::Bool(f.waived)),
    ];
    if let Some(witness) = &f.witness {
        let mut inner = vec![
            ("status", text(witness.status.as_str())),
            ("explanation", text(&witness.explanation)),
        ];
        if let Some(example) = &witness.example_json {
            inner.push(("example", text(example)));
        }
        fields.push(("witness", object(inner)));
    }
    object(fields)
}

fn text(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}

fn count(value: usize) -> JsonValue {
    i128::try_from(value).map_or(JsonValue::Null, |n| JsonValue::Number(JsonNumber::Int(n)))
}

fn object(entries: Vec<(&'static str, JsonValue)>) -> JsonValue {
    JsonValue::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn write_pretty(value: &JsonValue, indent: usize, out: &mut String) {
    let newline = |out: &mut String, width: usize| {
        out.push('\n');
        out.extend(std::iter::repeat_n(' ', width));
    };
    match value {
        JsonValue::Array(items) if !items.is_empty() => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                newline(out, indent + 2);
                write_pretty(item, indent + 2, out);
            }
            newline(out, indent);
            out.push(']');
        }
        JsonValue::Object(map) if !map.is_empty() => {
            out.push('{');
            for (idx, (key, item)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                newline(out, indent + 2);
                write_json_string_visible(key, out);
                out.push_str(": ");
                write_pretty(item, indent + 2, out);
            }
            newline(out, indent);
            out.push('}');
        }
        JsonValue::String(s) => write_json_string_visible(s, out),
        other => other.write_canonical(out),
    }
}
