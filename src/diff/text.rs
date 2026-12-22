//! Reads every new text of a tool, wherever it stands.
//!
//! The rules in the parent module look where a definition normally keeps its
//! text. A client hands the whole definition to the model, so text in a
//! `pattern`, below an unknown name or in a value of the wrong type arrives
//! there too.

use std::collections::BTreeSet;

use super::{Finding, FindingKind, make_finding};
use crate::confusable::is_invisible;
use crate::heuristic::{scan_json_value_delta, scan_new_description};
use crate::json::JsonValue;
use crate::model::ToolSpec;
use crate::path::escape_segment;

/// Adds a finding for each suspicious text that is new in `after`.
///
/// Text that `before` holds anywhere was already reviewed. Text at or below the
/// path of a suspicious finding since `start` is already reported.
pub(super) fn scan_all_text(
    before: Option<&ToolSpec>,
    after: &ToolSpec,
    start: usize,
    findings: &mut Vec<Finding>,
) {
    let old = before.map(ToolSpec::to_canonical_json_value);
    let new = after.to_canonical_json_value();
    let mut scan = Scan {
        known: BTreeSet::new(),
        hits: Vec::new(),
    };
    if let Some(old) = &old {
        collect_text(old, &mut scan.known);
    }
    for (key, value) in new.as_object().into_iter().flatten() {
        let old = old.as_ref().and_then(|tool| tool.get(key));
        match key.as_str() {
            // A manifest policy is written by its user and has rules of its own.
            "name" | "policy" => {}
            "extra" => {
                for (name, value) in value.as_object().into_iter().flatten() {
                    let path = escape_segment(name).into_owned();
                    scan.name(name, &path);
                    scan.value(old.and_then(|map| map.get(name)), value, name, &path);
                }
            }
            _ => scan.value(old, value, key, key),
        }
    }

    let covered: BTreeSet<String> = findings
        .iter()
        .skip(start)
        .filter(|f| f.kind == FindingKind::SuspiciousDescription)
        .map(|f| f.path.clone())
        .collect();
    let before_sha = before.map(ToolSpec::sha256_hex);
    let after_sha = after.sha256_hex();
    for hit in scan.hits {
        if is_covered(&covered, &hit.path) {
            continue;
        }
        findings.push(make_finding(
            &after.name,
            FindingKind::SuspiciousDescription,
            hit.path,
            format!(
                "suspicious prompt-injection cues in new text: {}",
                hit.reasons.join("; ")
            ),
            None,
            Some(hit.text),
            before_sha.clone(),
            Some(after_sha.clone()),
        ));
    }
}

/// Returns `true` if `covered` holds `path` or one of its parents.
fn is_covered(covered: &BTreeSet<String>, path: &str) -> bool {
    covered.contains(path)
        || path
            .match_indices('.')
            .any(|(dot, _)| path.get(..dot).is_some_and(|up| covered.contains(up)))
}

struct Hit {
    path: String,
    reasons: Vec<String>,
    text: String,
}

struct Scan<'a> {
    /// Every text and name of the previous definition.
    known: BTreeSet<&'a str>,
    hits: Vec<Hit>,
}

impl Scan<'_> {
    fn value(&mut self, before: Option<&JsonValue>, after: &JsonValue, key: &str, path: &str) {
        if before == Some(after) {
            return;
        }
        match after {
            JsonValue::String(text) => {
                if !self.known.contains(text.as_str()) && could_instruct(text) {
                    self.add(scan_json_value_delta(before, after), text, path);
                }
            }
            JsonValue::Array(items) => self.array(before, items, key, path),
            JsonValue::Object(map) => {
                for (name, value) in map {
                    let below = format!("{path}.{}", escape_segment(name));
                    self.name(name, &below);
                    self.value(before.and_then(|old| old.get(name)), value, name, &below);
                }
            }
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
        }
    }

    /// Reads the texts of an array as one, so a sentence split over several of
    /// them is seen. `required` and `type` hold sorted names, which only ever
    /// form a sentence by accident.
    fn array(&mut self, before: Option<&JsonValue>, items: &[JsonValue], key: &str, path: &str) {
        let old = before.and_then(JsonValue::as_array).unwrap_or(&[]);
        let texts: Vec<&str> = items.iter().filter_map(JsonValue::as_str).collect();
        if matches!(key, "required" | "type") {
            for text in &texts {
                self.name(text, path);
            }
        } else if texts.iter().any(|text| !self.known.contains(text)) {
            let strings = |values: &[JsonValue]| {
                JsonValue::Array(
                    values
                        .iter()
                        .filter(|v| v.as_str().is_some())
                        .cloned()
                        .collect(),
                )
            };
            let joined = texts.join("\n");
            if could_instruct(&joined) {
                let reasons = scan_json_value_delta(Some(&strings(old)), &strings(items));
                self.add(reasons, &joined, path);
            }
        }
        for (idx, item) in items.iter().enumerate() {
            if item.as_str().is_none() && !old.contains(item) {
                self.value(old.get(idx), item, "", &format!("{path}.{idx}"));
            }
        }
    }

    fn name(&mut self, name: &str, path: &str) {
        if !self.known.contains(name) && could_instruct(name) {
            self.add(scan_new_description(name), name, path);
        }
    }

    fn add(&mut self, reasons: Vec<String>, text: &str, path: &str) {
        if !reasons.is_empty() {
            self.hits.push(Hit {
                path: path.to_owned(),
                reasons,
                text: text.to_owned(),
            });
        }
    }
}

/// A single word such as `base64` in a `format` tells a model nothing to do,
/// unless something in it is hidden.
fn could_instruct(text: &str) -> bool {
    text.split_whitespace().nth(1).is_some() || text.chars().any(is_invisible)
}

fn collect_text<'a>(value: &'a JsonValue, out: &mut BTreeSet<&'a str>) {
    match value {
        JsonValue::String(text) => {
            out.insert(text);
        }
        JsonValue::Array(items) => items.iter().for_each(|item| collect_text(item, out)),
        JsonValue::Object(map) => {
            for (name, value) in map {
                out.insert(name);
                collect_text(value, out);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
    }
}
