//! Constructive, self-verified JSON Schema widening witnesses.
//!
//! For elementary `SCHEMA_WIDENED` deltas, this module synthesizes a concrete
//! JSON argument object that is accepted by the `after` schema and rejected by
//! the `before` schema, and self-checks that candidate with an internal
//! fail-closed validator before marking it [`WitnessStatus::Verified`].

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{JsonNumber, JsonValue};
use crate::path::split_path;
use crate::refs::{Dialect, resolve_local_refs};

/// Maximum length of a synthesized witness string to avoid excessive allocations.
const MAX_WITNESS_STR_LEN: usize = 4096;
/// Maximum item/property count synthesized in a witness container.
const MAX_WITNESS_COLLECTION_LEN: usize = 64;
/// Maximum recursion depth for schema validation and synthesis.
const MAX_SCHEMA_DEPTH: usize = 32;

/// Verification outcome for a synthesized widening witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessStatus {
    /// Concrete JSON input verified as rejected by `before` and accepted by `after`.
    Verified,
    /// Static containment or witness synthesis could not be verified definitively.
    Undecided,
}

impl WitnessStatus {
    /// Returns the canonical lowercase status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Undecided => "undecided",
        }
    }
}

/// Concrete counterexample demonstrating a schema widening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WideningWitness {
    /// Whether the witness passed self-validation against both schemas.
    pub status: WitnessStatus,
    /// Canonical JSON representation of the newly legal input, when verified.
    pub example_json: Option<String>,
    /// Concise human-readable explanation of why this input became newly legal.
    pub explanation: String,
}

/// Key used for a synthesized property that no schema declares.
const UNDECLARED_KEY: &str = "__scopedrift_undeclared";

/// Attempts to synthesize and self-verify a concrete JSON input rejected by
/// `before_root` and accepted by `after_root` for a `SCHEMA_WIDENED` finding at
/// `finding_path` (with segments escaped as in [`crate::path`]).
///
/// Local `#/...` references are inlined first. If any reference in either
/// schema cannot be resolved the witness is undecided, even for values that
/// never reach it: validators may reject such a schema as a whole.
#[must_use]
pub fn synthesize_widening_witness(
    before_root: Option<&JsonValue>,
    after_root: Option<&JsonValue>,
    finding_path: &str,
) -> Option<WideningWitness> {
    synthesize_widening_witness_for_finding(before_root, after_root, finding_path, None, None)
}

/// Internal entry point that also accepts the finding's `before`/`after`
/// value hints (for example, which `required` parameter was dropped or which
/// `enum` value was added when several change in one diff).
#[must_use]
pub(crate) fn synthesize_widening_witness_for_finding(
    before_root: Option<&JsonValue>,
    after_root: Option<&JsonValue>,
    finding_path: &str,
    before_hint: Option<&str>,
    after_hint: Option<&str>,
) -> Option<WideningWitness> {
    let segments = split_path(finding_path)?;
    let (root_segment, rest) = segments.split_first()?;
    if root_segment != "inputSchema" && root_segment != "outputSchema" {
        return None;
    }

    let empty = JsonValue::Object(BTreeMap::new());
    let (before_schema, after_schema) = match (
        resolve_local_refs(before_root.unwrap_or(&empty)),
        resolve_local_refs(after_root.unwrap_or(&empty)),
    ) {
        (Ok(before), Ok(after)) => (before, after),
        (Err(reason), _) | (_, Err(reason)) => {
            return Some(undecided(&format!("references not resolved: {reason}")));
        }
    };

    let target = parse_target(rest);
    if matches!(target.keyword.as_str(), "pattern" | "format") && !target.is_property {
        return Some(undecided(
            "regex/format language containment is not decided statically",
        ));
    }

    let before_loosened = if rest.is_empty() {
        None
    } else {
        loosen_single_constraint(
            &before_schema,
            &after_schema,
            &target,
            before_hint,
            after_hint,
        )
    };

    let candidates = if rest.is_empty() {
        // Whole schema removed or root replaced: try one value of each JSON type.
        sample_values()
            .into_iter()
            .map(|value| {
                (
                    value,
                    String::from("schema constraint removed; arbitrary input now accepted"),
                )
            })
            .collect()
    } else {
        generate_local_candidates(
            navigate_schema(&before_schema, &target.steps),
            navigate_schema(&after_schema, &target.steps),
            &target,
            before_hint,
            after_hint,
        )
    };
    for (local_val, explanation) in candidates {
        if let Some(root_val) = embed_in_root(
            Some(&before_schema),
            &after_schema,
            &target.steps,
            local_val,
        ) && let Some(w) = verify_candidate(
            &before_schema,
            &after_schema,
            before_loosened.as_ref(),
            &root_val,
            &explanation,
        ) {
            return Some(w);
        }
    }

    Some(undecided(
        "schema widening could not be verified with an elementary counterexample",
    ))
}

fn undecided(msg: &str) -> WideningWitness {
    WideningWitness {
        status: WitnessStatus::Undecided,
        example_json: None,
        explanation: msg.to_owned(),
    }
}

fn sample_values() -> [JsonValue; 6] {
    [
        JsonValue::Object(BTreeMap::new()),
        JsonValue::String(String::from("any")),
        JsonValue::Number(JsonNumber::Int(0)),
        JsonValue::Bool(true),
        JsonValue::Null,
        JsonValue::Array(Vec::new()),
    ]
}

/// Accepts a candidate only if both verdicts are definite (`before` rejects and
/// `after` accepts) and, when an isolated `before` schema with only the target
/// constraint loosened is constructible, that loosened schema accepts it too.
///
/// The schemas must already have their references inlined.
fn verify_candidate(
    before_schema: &JsonValue,
    after_schema: &JsonValue,
    before_loosened: Option<&JsonValue>,
    candidate: &JsonValue,
    explanation: &str,
) -> Option<WideningWitness> {
    let before_ok = validate_inlined(candidate, before_schema)?;
    let after_ok = validate_inlined(candidate, after_schema)?;
    if before_ok || !after_ok {
        return None;
    }
    if let Some(loosened) = before_loosened
        && validate_inlined(candidate, loosened) != Some(true)
    {
        return None;
    }
    Some(WideningWitness {
        status: WitnessStatus::Verified,
        example_json: Some(candidate.to_canonical_json()),
        explanation: explanation.to_owned(),
    })
}

/// Constructs a copy of `before_schema` with only the single constraint named
/// by `target` loosened to match `after_schema`. Returns `None` when the
/// single-constraint schema cannot be constructed cleanly.
fn as_object_mut(val: &mut JsonValue) -> Option<&mut SchemaObject> {
    match val {
        JsonValue::Object(map) => Some(map),
        _ => None,
    }
}

fn loosen_single_constraint(
    before_schema: &JsonValue,
    after_schema: &JsonValue,
    target: &Target,
    before_hint: Option<&str>,
    after_hint: Option<&str>,
) -> Option<JsonValue> {
    let mut cloned = before_schema.clone();
    let before_node = navigate_schema_mut(&mut cloned, &target.steps)?;
    let before_obj = as_object_mut(before_node)?;
    let after_node = navigate_schema(after_schema, &target.steps);

    if target.is_property {
        let after_prop = after_node
            .and_then(|n| n.get("properties"))
            .and_then(|p| p.get(&target.keyword));
        match after_prop {
            Some(prop_schema) => {
                let props = as_object_mut(
                    before_obj
                        .entry(String::from("properties"))
                        .or_insert_with(|| JsonValue::Object(BTreeMap::new())),
                )?;
                props.insert(target.keyword.clone(), prop_schema.clone());
            }
            None => {
                if let Some(JsonValue::Object(props)) = before_obj.get_mut("properties") {
                    props.remove(&target.keyword);
                }
            }
        }
        return Some(cloned);
    }

    let keyword = target.keyword.as_str();
    match keyword {
        "required" => {
            let mut remaining = extract_required_set(Some(before_obj));
            if let Some(dropped) = before_hint {
                remaining.remove(dropped);
            } else {
                let after_req = extract_required_set(after_node.and_then(JsonValue::as_object));
                remaining.retain(|k| after_req.contains(k));
            }
            if remaining.is_empty() {
                before_obj.remove("required");
            } else {
                before_obj.insert(
                    String::from("required"),
                    JsonValue::Array(remaining.into_iter().map(JsonValue::String).collect()),
                );
            }
            Some(cloned)
        }
        "enum" => {
            if let Some(added_canon) = after_hint
                && let Some(JsonValue::Array(after_items)) = after_node.and_then(|n| n.get("enum"))
                && let Some(added_val) = after_items
                    .iter()
                    .find(|v| v.to_canonical_json() == added_canon)
                && let Some(JsonValue::Array(before_items)) = before_obj.get_mut("enum")
            {
                before_items.push(added_val.clone());
                return Some(cloned);
            }
            replace_or_remove_keyword(before_obj, after_node, keyword).then_some(cloned)
        }
        "maxLength"
        | "minLength"
        | "maximum"
        | "exclusiveMaximum"
        | "minimum"
        | "exclusiveMinimum"
        | "maxItems"
        | "minItems"
        | "uniqueItems"
        | "additionalProperties"
        | "maxProperties"
        | "minProperties"
        | "multipleOf"
        | "items"
        | "const"
        | "type"
        | "oneOf"
        | "anyOf"
        | "allOf" => replace_or_remove_keyword(before_obj, after_node, keyword).then_some(cloned),
        _ => None,
    }
}

fn replace_or_remove_keyword(
    before_obj: &mut SchemaObject,
    after_node: Option<&JsonValue>,
    keyword: &str,
) -> bool {
    match after_node {
        Some(JsonValue::Object(after_obj)) => {
            if let Some(val) = after_obj.get(keyword) {
                before_obj.insert(keyword.to_owned(), val.clone());
            } else {
                before_obj.remove(keyword);
            }
            true
        }
        Some(JsonValue::Bool(true)) => {
            before_obj.remove(keyword);
            true
        }
        _ => false,
    }
}

fn navigate_schema_mut<'a>(root: &'a mut JsonValue, steps: &[Step]) -> Option<&'a mut JsonValue> {
    let mut cur = root;
    for step in steps {
        cur = match step {
            Step::Property(name) => {
                as_object_mut(as_object_mut(cur)?.get_mut("properties")?)?.get_mut(name)?
            }
            Step::Items => as_object_mut(cur)?.get_mut("items")?,
            Step::AdditionalProperties => as_object_mut(cur)?.get_mut("additionalProperties")?,
        };
    }
    Some(cur)
}

/// One step from a schema to a subschema that applies to part of the instance.
enum Step {
    Property(String),
    Items,
    AdditionalProperties,
}

struct Target {
    steps: Vec<Step>,
    /// Changed keyword, or the property name when `is_property` is set.
    keyword: String,
    /// The finding names a whole property rather than a keyword.
    is_property: bool,
}

/// Splits `properties.<k1>.items.properties.<k2>.<keyword>` into steps and the
/// changed keyword.
fn parse_target(segments: &[String]) -> Target {
    let mut steps = Vec::new();
    let mut rest = segments;
    loop {
        match rest {
            [marker, name] if marker == "properties" => {
                return Target {
                    steps,
                    keyword: name.clone(),
                    is_property: true,
                };
            }
            [marker, name, tail @ ..] if marker == "properties" => {
                steps.push(Step::Property(name.clone()));
                rest = tail;
            }
            [marker, tail @ ..] if marker == "items" && !tail.is_empty() => {
                steps.push(Step::Items);
                rest = tail;
            }
            [marker, tail @ ..] if marker == "additionalProperties" && !tail.is_empty() => {
                steps.push(Step::AdditionalProperties);
                rest = tail;
            }
            _ => {
                return Target {
                    steps,
                    keyword: rest.last().cloned().unwrap_or_default(),
                    is_property: false,
                };
            }
        }
    }
}

fn navigate_schema<'a>(root: &'a JsonValue, steps: &[Step]) -> Option<&'a JsonValue> {
    let mut cur = root;
    for step in steps {
        cur = match step {
            Step::Property(name) => cur.get("properties")?.get(name)?,
            Step::Items => cur.get("items")?,
            Step::AdditionalProperties => cur.get("additionalProperties")?,
        };
    }
    Some(cur)
}

fn embed_in_root(
    before: Option<&JsonValue>,
    after: &JsonValue,
    steps: &[Step],
    leaf_val: JsonValue,
) -> Option<JsonValue> {
    let Some((first, rest)) = steps.split_first() else {
        return Some(leaf_val);
    };
    let before_child = before.and_then(|b| navigate_schema(b, std::slice::from_ref(first)));
    let after_child = navigate_schema(after, std::slice::from_ref(first))?;
    let nested = embed_in_root(before_child, after_child, rest, leaf_val)?;
    let mut base = synthesize_seed_value(before, after, 0)?;
    match (first, &mut base) {
        (Step::Property(name), JsonValue::Object(map)) => {
            map.insert(name.clone(), nested);
        }
        (Step::AdditionalProperties, JsonValue::Object(map)) => {
            map.insert(String::from(UNDECLARED_KEY), nested);
        }
        (Step::Items, JsonValue::Array(items)) => match items.first_mut() {
            Some(slot) => *slot = nested,
            None => items.push(nested),
        },
        _ => return None,
    }
    Some(base)
}

#[allow(
    clippy::too_many_lines,
    reason = "dispatches candidate witness generation across all supported JSON Schema keywords"
)]
fn generate_local_candidates(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    target: &Target,
    before_hint: Option<&str>,
    after_hint: Option<&str>,
) -> Vec<(JsonValue, String)> {
    let mut out = Vec::new();
    let old_obj = before.and_then(JsonValue::as_object);
    let new_obj = after.and_then(JsonValue::as_object);
    if target.is_property {
        return property_candidates(before, after, &target.keyword);
    }
    let keyword = target.keyword.as_str();

    match keyword {
        "maxLength" => {
            if let Some(old_max) = old_obj.and_then(|o| o.get("maxLength")).and_then(as_usize) {
                let target_len = old_max.saturating_add(1);
                if target_len <= MAX_WITNESS_STR_LEN {
                    out.push((
                        JsonValue::String("a".repeat(target_len)),
                        format!("first newly legal length: {target_len} chars (previous maxLength={old_max})"),
                    ));
                }
            }
        }
        "minLength" => {
            let new_min = new_obj
                .and_then(|o| o.get("minLength"))
                .and_then(as_usize)
                .unwrap_or(0);
            if new_min <= MAX_WITNESS_STR_LEN {
                out.push((
                    JsonValue::String("a".repeat(new_min)),
                    format!("newly legal shorter string of length {new_min}"),
                ));
            }
        }
        "maximum" | "exclusiveMaximum" => {
            if let Some(old_max) = old_obj
                .and_then(|o| o.get("maximum").or_else(|| o.get("exclusiveMaximum")))
                .and_then(as_i128)
            {
                let old_is_excl = old_obj
                    .and_then(|o| o.get("exclusiveMaximum"))
                    .is_some_and(|v| matches!(v, JsonValue::Bool(true) | JsonValue::Number(_)));
                let cand = if old_is_excl {
                    old_max
                } else {
                    old_max.saturating_add(1)
                };
                out.push((
                    JsonValue::Number(JsonNumber::Int(cand)),
                    format!("newly legal value {cand} exceeds previous upper bound"),
                ));
            }
        }
        "minimum" | "exclusiveMinimum" => {
            if let Some(old_min) = old_obj
                .and_then(|o| o.get("minimum").or_else(|| o.get("exclusiveMinimum")))
                .and_then(as_i128)
            {
                let old_is_excl = old_obj
                    .and_then(|o| o.get("exclusiveMinimum"))
                    .is_some_and(|v| matches!(v, JsonValue::Bool(true) | JsonValue::Number(_)));
                let cand = if old_is_excl {
                    old_min
                } else {
                    old_min.saturating_sub(1)
                };
                out.push((
                    JsonValue::Number(JsonNumber::Int(cand)),
                    format!("newly legal value {cand} below previous lower bound"),
                ));
            }
        }
        "maxItems" => {
            if let Some(old_max) = old_obj.and_then(|o| o.get("maxItems")).and_then(as_usize) {
                let target = old_max.saturating_add(1);
                if target <= MAX_WITNESS_COLLECTION_LEN
                    && let Some(arr) = synthesize_array_of_len(before, after, target)
                {
                    out.push((
                        arr,
                        format!(
                            "newly legal array of {target} items (previous maxItems={old_max})"
                        ),
                    ));
                }
            }
        }
        "minItems" => {
            let new_min = new_obj
                .and_then(|o| o.get("minItems"))
                .and_then(as_usize)
                .unwrap_or(0);
            if new_min <= MAX_WITNESS_COLLECTION_LEN
                && let Some(arr) = synthesize_array_of_len(before, after, new_min)
            {
                out.push((arr, format!("newly legal shorter array of {new_min} items")));
            }
        }
        "uniqueItems" => {
            let before_item = old_obj.and_then(|o| o.get("items"));
            let after_item = new_obj.and_then(|o| o.get("items"));
            if let Some(item) = after_item
                .and_then(|s| synthesize_seed_value(before_item, s, 1))
                .or(Some(JsonValue::String(String::from("dup"))))
            {
                let old_min = old_obj
                    .and_then(|o| o.get("minItems"))
                    .and_then(as_usize)
                    .unwrap_or(2);
                let new_min = new_obj
                    .and_then(|o| o.get("minItems"))
                    .and_then(as_usize)
                    .unwrap_or(2);
                let min_items = old_min.max(new_min).clamp(2, MAX_WITNESS_COLLECTION_LEN);
                let arr = vec![item; min_items];
                out.push((
                    JsonValue::Array(arr),
                    String::from("duplicate array elements now accepted"),
                ));
            }
        }
        "additionalProperties" => {
            if let Some(mut base) = after.and_then(|s| synthesize_seed_value(before, s, 0))
                && let JsonValue::Object(ref mut map) = base
            {
                let extra_key = String::from(UNDECLARED_KEY);
                let extra_val = new_obj
                    .and_then(|o| o.get("additionalProperties"))
                    .and_then(|v| match v {
                        JsonValue::Object(_) => synthesize_valid_value(v, 1),
                        _ => Some(JsonValue::Bool(true)),
                    })
                    .unwrap_or(JsonValue::Bool(true));
                map.insert(extra_key, extra_val);
                out.push((
                    base,
                    String::from("undeclared extra property is now accepted"),
                ));
            }
        }
        "required" => {
            let old_req = extract_required_set(old_obj);
            let new_req = extract_required_set(new_obj);
            let dropped_list: Vec<&str> = match before_hint {
                Some(hint) if old_req.contains(hint) && !new_req.contains(hint) => vec![hint],
                _ => old_req.difference(&new_req).map(String::as_str).collect(),
            };
            for dropped in dropped_list {
                if let Some(mut base) = after.and_then(|s| synthesize_seed_value(before, s, 0))
                    && let JsonValue::Object(ref mut map) = base
                {
                    map.remove(dropped);
                    out.push((
                        base,
                        format!("omitting previously required property `{dropped}` is now legal"),
                    ));
                }
            }
        }
        "maxProperties" => {
            if let Some(old_max) = old_obj
                .and_then(|o| o.get("maxProperties"))
                .and_then(as_usize)
                && old_max < MAX_WITNESS_COLLECTION_LEN
                && let Some(JsonValue::Object(mut map)) =
                    after.and_then(|s| synthesize_seed_value(before, s, 0))
            {
                fill_object_to_len(&mut map, old_max + 1, old_obj, new_obj, 0);
                out.push((
                    JsonValue::Object(map),
                    format!("newly legal object with more than {old_max} properties"),
                ));
            }
        }
        "minProperties" => {
            let new_min = new_obj
                .and_then(|o| o.get("minProperties"))
                .and_then(as_usize)
                .unwrap_or(0);
            if new_min <= MAX_WITNESS_COLLECTION_LEN
                && let Some(JsonValue::Object(mut map)) =
                    after.and_then(|s| synthesize_seed_value(before, s, 0))
            {
                // Shrink non-required keys down to `new_min` if `before` required extra filler.
                let keep = extract_required_set(old_obj)
                    .union(&extract_required_set(new_obj))
                    .cloned()
                    .collect::<BTreeSet<_>>();
                let removable: Vec<String> =
                    map.keys().filter(|k| !keep.contains(*k)).cloned().collect();
                for k in removable {
                    if map.len() <= new_min {
                        break;
                    }
                    map.remove(&k);
                }
                out.push((
                    JsonValue::Object(map),
                    format!(
                        "newly legal object with fewer properties (new minProperties={new_min})"
                    ),
                ));
            }
        }
        "multipleOf" => {
            for n in [1, 2, 3, 5, 7] {
                out.push((
                    JsonValue::Number(JsonNumber::Int(n)),
                    format!("newly legal value {n} is not a multiple of the previous divisor"),
                ));
            }
        }
        "items" => {
            for value in sample_values() {
                out.push((
                    JsonValue::Array(vec![value]),
                    String::from("array element of a previously rejected type is now accepted"),
                ));
            }
        }
        "enum" => {
            if let Some(JsonValue::Array(new_items)) = new_obj.and_then(|o| o.get("enum")) {
                let old_set: BTreeSet<String> = old_obj
                    .and_then(|o| o.get("enum"))
                    .and_then(JsonValue::as_array)
                    .map(|arr| arr.iter().map(JsonValue::to_canonical_json).collect())
                    .unwrap_or_default();
                if let Some(target_canon) = after_hint
                    && let Some(item) = new_items
                        .iter()
                        .find(|item| item.to_canonical_json() == target_canon)
                    && !old_set.contains(target_canon)
                {
                    out.push((
                        item.clone(),
                        format!("newly allowed enum value {target_canon}"),
                    ));
                } else {
                    for item in new_items {
                        let canon = item.to_canonical_json();
                        if !old_set.contains(&canon) {
                            out.push((item.clone(), format!("newly allowed enum value {canon}")));
                        }
                    }
                }
            } else {
                // `enum` constraint was removed completely: pick a fresh value not in old enum.
                for cand in [
                    JsonValue::String(String::from("__scopedrift_unlisted")),
                    JsonValue::Number(JsonNumber::Int(999_999)),
                    JsonValue::Bool(true),
                ] {
                    out.push((
                        cand,
                        String::from("unlisted value now accepted after `enum` removal"),
                    ));
                }
            }
        }
        "const" => {
            if let Some(value) = new_obj.and_then(|obj| obj.get("const")) {
                out.push((
                    value.clone(),
                    String::from("the new constant is now accepted"),
                ));
            }
            for cand in [
                JsonValue::String(String::from("__scopedrift_other")),
                JsonValue::Number(JsonNumber::Int(999_999)),
                JsonValue::Bool(false),
            ] {
                out.push((
                    cand,
                    String::from("non-constant value now accepted after `const` change"),
                ));
            }
        }
        "type" => {
            let candidates = [
                ("string", JsonValue::String(String::from("x"))),
                ("integer", JsonValue::Number(JsonNumber::Int(0))),
                ("number", JsonValue::Number(JsonNumber::Float(1.5))),
                ("boolean", JsonValue::Bool(true)),
                ("null", JsonValue::Null),
                ("array", JsonValue::Array(Vec::new())),
                ("object", JsonValue::Object(BTreeMap::new())),
            ];
            for (ty, val) in candidates {
                out.push((val, format!("newly permitted JSON type `{ty}`")));
            }
        }
        "oneOf" => {
            // A removed branch may supply the only useful candidate (e.g.
            // a particular constant inside a surviving string branch).
            for value in one_of_candidates(before, after) {
                out.push((
                    value,
                    String::from("input accepted after the `oneOf` branch change"),
                ));
            }
        }
        "anyOf" | "allOf" => {
            if let Some(branches) = new_obj
                .and_then(|o| o.get(keyword))
                .and_then(JsonValue::as_array)
            {
                for branch in branches {
                    if let Some(val) = synthesize_valid_value(branch, 1) {
                        out.push((
                            val,
                            format!("input satisfies newly widened `{keyword}` schema"),
                        ));
                    }
                }
            }
            if let Some(val) = after.and_then(|s| synthesize_seed_value(before, s, 0)) {
                out.push((val, format!("input accepted after `{keyword}` relaxation")));
            }
        }
        _ => {
            if let Some(val) = after.and_then(|s| synthesize_seed_value(before, s, 0)) {
                out.push((val, format!("input accepted after `{keyword}` relaxation")));
            }
        }
    }

    out
}

/// Probe each side, including non-first enum values and intersections of
/// required object keys. Keep the search bounded. Only the caller's two
/// full-schema verdicts can turn a probe into a verified witness.
fn one_of_candidates(before: Option<&JsonValue>, after: Option<&JsonValue>) -> Vec<JsonValue> {
    let mut probes = Vec::from(sample_values());
    for schema in [after, before].into_iter().flatten() {
        if let Some(value) = synthesize_valid_value(schema, 0) {
            probes.push(value);
        }
        let branches = schema
            .get("oneOf")
            .and_then(JsonValue::as_array)
            .unwrap_or_default();
        for branch in branches.iter().take(MAX_WITNESS_COLLECTION_LEN) {
            if let Some(value) = synthesize_valid_value(branch, 1) {
                probes.push(value);
            }
            // The enclosing schema may supply the type for a bounds-only branch.
            if let Some(obj) = branch.as_object()
                && ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"]
                    .iter()
                    .any(|key| obj.contains_key(*key))
            {
                probes.push(JsonValue::Number(JsonNumber::Int(integer_in_bounds(obj))));
            }
        }
        probes.extend(
            branches
                .iter()
                .filter_map(|branch| branch.get("enum"))
                .filter_map(JsonValue::as_array)
                .flatten()
                .take(MAX_WITNESS_COLLECTION_LEN)
                .cloned(),
        );
    }
    let mut combined = BTreeMap::new();
    for fields in probes.iter().filter_map(JsonValue::as_object) {
        if combined.len() + fields.len() > MAX_WITNESS_COLLECTION_LEN {
            break;
        }
        combined.extend(fields.clone());
    }
    if !combined.is_empty() {
        probes.push(JsonValue::Object(combined));
    }
    probes
}

/// Candidates for a property that was added, or whose constraints were dropped
/// while its key stayed legal.
fn property_candidates(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    name: &str,
) -> Vec<(JsonValue, String)> {
    let Some(JsonValue::Object(base)) = after.and_then(|s| synthesize_seed_value(before, s, 0))
    else {
        return Vec::new();
    };
    let declared = after
        .and_then(|s| s.get("properties"))
        .and_then(|p| p.get(name));
    let (values, reason) = match declared {
        Some(schema) => (
            synthesize_valid_value(schema, 1).into_iter().collect(),
            format!("newly added property `{name}` is now accepted"),
        ),
        None => (
            sample_values().to_vec(),
            format!("property `{name}` is no longer constrained"),
        ),
    };
    values
        .into_iter()
        .map(|value| {
            let mut map = base.clone();
            map.insert(name.to_owned(), value);
            (JsonValue::Object(map), reason.clone())
        })
        .collect()
}

fn extract_required_set(obj: Option<&BTreeMap<String, JsonValue>>) -> BTreeSet<String> {
    obj.and_then(|o| o.get("required"))
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn synthesize_array_of_len(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    len: usize,
) -> Option<JsonValue> {
    let before_item = before
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("items"));
    let item_schema = after
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("items"));
    let unique = after
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("uniqueItems"))
        == Some(&JsonValue::Bool(true))
        || before
            .and_then(JsonValue::as_object)
            .and_then(|o| o.get("uniqueItems"))
            == Some(&JsonValue::Bool(true));
    let mut items = Vec::with_capacity(len);
    for idx in 0..len {
        let val = if unique {
            match item_schema.and_then(|s| s.as_object()?.get("type")?.as_str()) {
                Some("integer" | "number") => {
                    JsonValue::Number(JsonNumber::Int(i128::try_from(idx).ok()?))
                }
                _ => JsonValue::String(format!("item_{idx}")),
            }
        } else if let Some(is) = item_schema {
            synthesize_seed_value(before_item, is, 1)?
        } else {
            JsonValue::Number(JsonNumber::Int(i128::try_from(idx).ok()?))
        };
        items.push(val);
    }
    Some(JsonValue::Array(items))
}

fn primary_type_of(obj: &SchemaObject) -> Option<&str> {
    match obj.get("type") {
        Some(JsonValue::String(s)) => Some(s.as_str()),
        Some(JsonValue::Array(arr)) => arr.first().and_then(JsonValue::as_str),
        _ => {
            if obj.contains_key("properties")
                || obj.contains_key("required")
                || obj.contains_key("additionalProperties")
                || obj.contains_key("minProperties")
                || obj.contains_key("maxProperties")
            {
                Some("object")
            } else if obj.contains_key("items") {
                Some("array")
            } else {
                Some("string")
            }
        }
    }
}

/// Synthesizes a baseline value intended to satisfy all *unchanged* constraints
/// of `before` while remaining accepted by `after`.
///
/// For objects, this seeds keys from `before`'s `required` list (in addition to
/// `after`'s `required` list) so that sibling widenings (like `enum`,
/// `maxLength`, or `additionalProperties`) are never rejected by `before` merely
/// because another property was dropped from `required` in the same diff.
fn synthesize_seed_value(
    before: Option<&JsonValue>,
    after: &JsonValue,
    depth: usize,
) -> Option<JsonValue> {
    if depth > MAX_SCHEMA_DEPTH {
        return None;
    }
    let Some(before_schema) = before else {
        return synthesize_valid_value(after, depth);
    };
    if let Some(after_obj) = after.as_object()
        && primary_type_of(after_obj) == Some("object")
        && after_obj.get("const").is_none()
        && after_obj.get("enum").is_none()
    {
        let before_obj = before_schema.as_object();
        let before_req = extract_required_set(before_obj);
        let after_req = extract_required_set(Some(after_obj));
        let before_props = before_obj
            .and_then(|o| o.get("properties"))
            .and_then(JsonValue::as_object);
        let after_props = after_obj.get("properties").and_then(JsonValue::as_object);
        let after_forbids_extra =
            after_obj.get("additionalProperties") == Some(&JsonValue::Bool(false));

        let mut keys = after_req;
        for key in before_req {
            let allowed_in_after =
                !after_forbids_extra || after_props.is_some_and(|p| p.contains_key(&key));
            if allowed_in_after {
                keys.insert(key);
            }
        }

        let mut map = BTreeMap::new();
        for key in keys {
            let b_prop = before_props.and_then(|p| p.get(&key));
            let a_prop = after_props.and_then(|p| p.get(&key)).or_else(|| {
                after_obj
                    .get("additionalProperties")
                    .filter(|v| v.as_object().is_some())
            });
            let val = match (b_prop, a_prop) {
                (b, Some(a)) => synthesize_seed_value(b, a, depth + 1),
                (Some(b), None) => synthesize_valid_value(b, depth + 1),
                (None, None) => Some(JsonValue::String(String::from("x"))),
            }
            .unwrap_or_else(|| JsonValue::String(String::from("x")));
            map.insert(key, val);
        }

        let b_min = before_obj
            .and_then(|o| o.get("minProperties"))
            .and_then(as_usize)
            .unwrap_or(0);
        let a_min = after_obj
            .get("minProperties")
            .and_then(as_usize)
            .unwrap_or(0);
        let min_props = b_min.max(a_min);
        if min_props <= MAX_WITNESS_COLLECTION_LEN && map.len() < min_props {
            fill_object_to_len(&mut map, min_props, before_obj, Some(after_obj), depth);
        }
        return Some(JsonValue::Object(map));
    }

    // Non-object schemas: prefer a value that satisfies both `before` and `after`.
    if let Some(v) = synthesize_valid_value(before_schema, depth)
        && validate_inlined(&v, after) == Some(true)
    {
        return Some(v);
    }
    if let Some(v) = synthesize_valid_value(after, depth)
        && validate_inlined(&v, before_schema) == Some(true)
    {
        return Some(v);
    }
    if let Some(JsonValue::Array(items)) = before_schema.get("enum") {
        for item in items.iter().take(MAX_WITNESS_COLLECTION_LEN) {
            if validate_inlined(item, after) == Some(true)
                && validate_inlined(item, before_schema) == Some(true)
            {
                return Some(item.clone());
            }
        }
    }
    synthesize_valid_value(after, depth)
}

/// Adds properties to `map` until it has at least `target_len` entries,
/// preferring keys already declared in `before`/`after` so `additionalProperties: false`
/// is not violated unnecessarily.
fn fill_object_to_len(
    map: &mut BTreeMap<String, JsonValue>,
    target_len: usize,
    before_obj: Option<&SchemaObject>,
    after_obj: Option<&SchemaObject>,
    depth: usize,
) {
    let before_props = before_obj
        .and_then(|o| o.get("properties"))
        .and_then(JsonValue::as_object);
    let after_props = after_obj
        .and_then(|o| o.get("properties"))
        .and_then(JsonValue::as_object);
    let after_forbids_extra =
        after_obj.and_then(|o| o.get("additionalProperties")) == Some(&JsonValue::Bool(false));

    if let Some(props) = before_props {
        for (k, b_sub) in props {
            if map.len() >= target_len {
                return;
            }
            if map.contains_key(k) {
                continue;
            }
            if after_forbids_extra && after_props.is_none_or(|p| !p.contains_key(k)) {
                continue;
            }
            let val = match after_props.and_then(|p| p.get(k)) {
                Some(a_sub) => synthesize_seed_value(Some(b_sub), a_sub, depth + 1),
                None => synthesize_valid_value(b_sub, depth + 1),
            };
            if let Some(val) = val {
                map.insert(k.clone(), val);
            }
        }
    }
    let mut idx = 0usize;
    while map.len() < target_len {
        let k = format!("p{idx}");
        idx += 1;
        map.entry(k).or_insert(JsonValue::Bool(true));
    }
}

fn synthesize_valid_value(schema: &JsonValue, depth: usize) -> Option<JsonValue> {
    if depth > MAX_SCHEMA_DEPTH {
        return None;
    }
    if schema == &JsonValue::Bool(true) {
        return Some(JsonValue::Bool(true));
    }
    let obj = schema.as_object()?;
    if let Some(c) = obj.get("const") {
        return Some(c.clone());
    }
    if let Some(JsonValue::Array(items)) = obj.get("enum")
        && let Some(first) = items.first()
    {
        return Some(first.clone());
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        let branches = obj.get(key).and_then(JsonValue::as_array).unwrap_or(&[]);
        for branch in branches {
            if let Some(v) = synthesize_valid_value(branch, depth + 1)
                && validate_inlined(&v, schema) == Some(true)
            {
                return Some(v);
            }
        }
    }

    match primary_type_of(obj) {
        Some("object") => {
            let mut map = BTreeMap::new();
            let req = extract_required_set(Some(obj));
            let props = obj.get("properties").and_then(JsonValue::as_object);
            for key in req {
                let val = props
                    .and_then(|p| p.get(&key))
                    .and_then(|s| synthesize_valid_value(s, depth + 1))
                    .unwrap_or_else(|| JsonValue::String(String::from("x")));
                map.insert(key, val);
            }
            if let Some(min_props) = obj.get("minProperties").and_then(as_usize)
                && min_props <= MAX_WITNESS_COLLECTION_LEN
                && map.len() < min_props
            {
                fill_object_to_len(&mut map, min_props, Some(obj), Some(obj), depth);
            }
            Some(JsonValue::Object(map))
        }
        Some("string") => {
            let min_len = obj.get("minLength").and_then(as_usize).unwrap_or(1);
            let max_len = obj
                .get("maxLength")
                .and_then(as_usize)
                .unwrap_or(MAX_WITNESS_STR_LEN);
            let len = min_len.min(max_len).min(MAX_WITNESS_STR_LEN);
            Some(JsonValue::String("a".repeat(len)))
        }
        Some("integer" | "number") => {
            Some(JsonValue::Number(JsonNumber::Int(integer_in_bounds(obj))))
        }
        Some("boolean") => Some(JsonValue::Bool(true)),
        Some("array") => {
            let min_items = obj.get("minItems").and_then(as_usize).unwrap_or(0);
            if min_items > MAX_WITNESS_COLLECTION_LEN {
                return None;
            }
            synthesize_array_of_len(None, Some(schema), min_items)
        }
        _ => Some(JsonValue::Null),
    }
}

/// Picks an integer inside the declared integer bounds, closest to zero from
/// below when only an upper bound exists.
fn integer_in_bounds(obj: &SchemaObject) -> i128 {
    let exclusive = |key: &str| obj.get(key) == Some(&JsonValue::Bool(true));
    let lower = match (
        obj.get("minimum").and_then(as_i128),
        obj.get("exclusiveMinimum").and_then(as_i128),
    ) {
        (Some(min), _) if exclusive("exclusiveMinimum") => Some(min.saturating_add(1)),
        (Some(min), _) => Some(min),
        (None, excl) => excl.map(|n| n.saturating_add(1)),
    };
    let upper = match (
        obj.get("maximum").and_then(as_i128),
        obj.get("exclusiveMaximum").and_then(as_i128),
    ) {
        (Some(max), _) if exclusive("exclusiveMaximum") => Some(max.saturating_sub(1)),
        (Some(max), _) => Some(max),
        (None, excl) => excl.map(|n| n.saturating_sub(1)),
    };
    lower.unwrap_or_else(|| upper.map_or(0, |max| max.min(0)))
}

/// Fail-closed JSON Schema validator over an explicit allow-list of keywords.
///
/// Returns `Some(true)` if `value` is definitely accepted, `Some(false)` if
/// definitely rejected, or `None` when any schema object that applies to
/// `value` carries a keyword this module does not implement, a modeled keyword
/// with a malformed value, or a reference that cannot be resolved locally.
///
/// `depth` is the nesting already consumed against the recursion limit; pass
/// `0` for a root schema.
#[must_use]
pub fn validate_value(value: &JsonValue, schema: &JsonValue, depth: usize) -> Option<bool> {
    let inlined = resolve_local_refs(schema).ok()?;
    Validator {
        dialect: Dialect::of(schema),
    }
    .check(value, &inlined, depth, true)
}

/// Validates against a schema whose references were already inlined; a
/// remaining `$ref` is an unmodeled keyword and leaves its node undecided.
fn validate_inlined(value: &JsonValue, schema: &JsonValue) -> Option<bool> {
    Validator {
        dialect: Dialect::of(schema),
    }
    .check(value, schema, 0, true)
}

type SchemaObject = BTreeMap<String, JsonValue>;

struct Validator {
    dialect: Dialect,
}

impl Validator {
    /// The allow-list. Returns `true` only if this module implements `key`
    /// exactly and `val` is well-formed for it.
    fn models(&self, key: &str, val: &JsonValue, is_root: bool) -> bool {
        let is_schema = |v: &JsonValue| matches!(v, JsonValue::Object(_) | JsonValue::Bool(_));
        match key {
            // Annotations and containers: no effect on validity once
            // references are inlined.
            "title" | "description" | "default" | "examples" | "deprecated" | "readOnly"
            | "writeOnly" | "$comment" | "x-mcp-header" | "$defs" | "definitions" => true,
            "$id" => is_root,
            "$schema" => is_root && self.dialect != Dialect::Unknown,
            "type" => match val {
                JsonValue::String(name) => is_type_name(name),
                JsonValue::Array(names) => {
                    !names.is_empty() && names.iter().all(|n| n.as_str().is_some_and(is_type_name))
                }
                _ => false,
            },
            "enum" => val.as_array().is_some(),
            // Draft 4 has no `const`.
            "const" => self.dialect != Dialect::Draft4,
            "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties"
            | "maxProperties" => as_usize(val).is_some(),
            "minimum" | "maximum" => val.as_number().is_some(),
            "exclusiveMinimum" | "exclusiveMaximum" => match val {
                // The boolean form is Draft 4 / OpenAPI 3.0; the numeric form is
                // Draft 6 and later.
                JsonValue::Bool(_) => {
                    matches!(self.dialect, Dialect::Draft4 | Dialect::Unspecified)
                }
                JsonValue::Number(_) => self.dialect != Dialect::Draft4,
                _ => false,
            },
            "multipleOf" => {
                matches!(val, JsonValue::Number(n) if n.cmp_numeric(JsonNumber::Int(0)).is_gt())
            }
            "uniqueItems" => val.as_bool().is_some(),
            "required" => val
                .as_array()
                .is_some_and(|names| names.iter().all(|n| n.as_str().is_some())),
            "properties" => val.as_object().is_some(),
            "items" | "additionalProperties" => is_schema(val),
            "allOf" | "anyOf" | "oneOf" => val
                .as_array()
                .is_some_and(|subs| !subs.is_empty() && subs.iter().all(is_schema)),
            _ => false,
        }
    }

    fn check(
        &self,
        value: &JsonValue,
        schema: &JsonValue,
        depth: usize,
        is_root: bool,
    ) -> Option<bool> {
        if depth > MAX_SCHEMA_DEPTH {
            return None;
        }
        if let JsonValue::Bool(verdict) = schema {
            return Some(*verdict);
        }
        let obj = schema.as_object()?;
        if !obj.iter().all(|(key, val)| self.models(key, val, is_root)) {
            return None;
        }

        if let Some(type_val) = obj.get("type")
            && !matches_type(value, type_val)?
        {
            return Some(false);
        }
        if let Some(const_val) = obj.get("const")
            && value != const_val
        {
            return Some(false);
        }
        if let Some(allowed) = obj.get("enum").and_then(JsonValue::as_array)
            && !allowed.contains(value)
        {
            return Some(false);
        }

        let shape_ok = match value {
            JsonValue::String(s) => within(s.chars().count(), obj, "minLength", "maxLength"),
            JsonValue::Number(num) => validate_numeric_bounds(*num, obj)?,
            JsonValue::Array(items) => self.check_array(items, obj, depth)?,
            JsonValue::Object(map) => self.check_object(map, obj, depth)?,
            JsonValue::Null | JsonValue::Bool(_) => true,
        };
        if !shape_ok {
            return Some(false);
        }
        self.check_combinators(value, obj, depth)
    }

    fn check_array(&self, items: &[JsonValue], obj: &SchemaObject, depth: usize) -> Option<bool> {
        if !within(items.len(), obj, "minItems", "maxItems") {
            return Some(false);
        }
        if obj.get("uniqueItems") == Some(&JsonValue::Bool(true)) {
            let mut seen = BTreeSet::new();
            if !items.iter().all(|i| seen.insert(i.to_canonical_json())) {
                return Some(false);
            }
        }
        if let Some(item_schema) = obj.get("items") {
            for item in items {
                if !self.check(item, item_schema, depth + 1, false)? {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    fn check_object(
        &self,
        map: &BTreeMap<String, JsonValue>,
        obj: &SchemaObject,
        depth: usize,
    ) -> Option<bool> {
        if !within(map.len(), obj, "minProperties", "maxProperties") {
            return Some(false);
        }
        if extract_required_set(Some(obj))
            .iter()
            .any(|key| !map.contains_key(key))
        {
            return Some(false);
        }
        let props = obj.get("properties");
        for (key, val) in map {
            let applicable = props
                .and_then(|p| p.get(key))
                .or_else(|| obj.get("additionalProperties"));
            if let Some(sub) = applicable
                && !self.check(val, sub, depth + 1, false)?
            {
                return Some(false);
            }
        }
        Some(true)
    }

    fn check_combinators(
        &self,
        value: &JsonValue,
        obj: &SchemaObject,
        depth: usize,
    ) -> Option<bool> {
        let branches = |key: &str| obj.get(key).and_then(JsonValue::as_array);
        for sub in branches("allOf").unwrap_or(&[]) {
            if !self.check(value, sub, depth + 1, false)? {
                return Some(false);
            }
        }
        if let Some(any_of) = branches("anyOf") {
            let verdicts: Vec<Option<bool>> = any_of
                .iter()
                .map(|sub| self.check(value, sub, depth + 1, false))
                .collect();
            if !verdicts.contains(&Some(true)) {
                return if verdicts.contains(&None) {
                    None
                } else {
                    Some(false)
                };
            }
        }
        if let Some(one_of) = branches("oneOf") {
            let mut count = 0usize;
            for sub in one_of {
                if self.check(value, sub, depth + 1, false)? {
                    count += 1;
                }
            }
            if count != 1 {
                return Some(false);
            }
        }
        Some(true)
    }
}

fn is_type_name(name: &str) -> bool {
    matches!(
        name,
        "null" | "boolean" | "string" | "array" | "object" | "integer" | "number"
    )
}

/// Checks a length against inclusive bounds already known to be well-formed.
fn within(len: usize, obj: &SchemaObject, min_key: &str, max_key: &str) -> bool {
    obj.get(min_key)
        .and_then(as_usize)
        .is_none_or(|min| len >= min)
        && obj
            .get(max_key)
            .and_then(as_usize)
            .is_none_or(|max| len <= max)
}

fn matches_type(value: &JsonValue, type_val: &JsonValue) -> Option<bool> {
    let names: Vec<&str> = match type_val {
        JsonValue::String(name) => vec![name.as_str()],
        JsonValue::Array(names) => names.iter().filter_map(JsonValue::as_str).collect(),
        _ => return None,
    };
    let actual = match value {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "boolean",
        JsonValue::String(_) => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
        JsonValue::Number(_) => "number",
    };
    if names.contains(&actual) {
        return Some(true);
    }
    match value {
        JsonValue::Number(number) if names.contains(&"integer") => match number {
            JsonNumber::Int(_) => Some(true),
            // Beyond 2^53 a float may stand for a whole number.
            JsonNumber::Float(f) if f.fract() == 0.0 => None,
            JsonNumber::Float(_) => Some(false),
        },
        _ => Some(false),
    }
}

fn validate_numeric_bounds(num: JsonNumber, obj: &SchemaObject) -> Option<bool> {
    let compare = |key: &str| {
        obj.get(key)
            .and_then(JsonValue::as_number)
            .map(|bound| num.cmp_numeric(bound))
    };
    let exclusive = |key: &str| obj.get(key) == Some(&JsonValue::Bool(true));
    let below = compare("minimum")
        .is_some_and(|o| o.is_lt() || (o.is_eq() && exclusive("exclusiveMinimum")))
        || compare("exclusiveMinimum").is_some_and(std::cmp::Ordering::is_le);
    let above = compare("maximum")
        .is_some_and(|o| o.is_gt() || (o.is_eq() && exclusive("exclusiveMaximum")))
        || compare("exclusiveMaximum").is_some_and(std::cmp::Ordering::is_ge);
    if below || above {
        return Some(false);
    }
    match (num, obj.get("multipleOf")) {
        (_, None) => Some(true),
        (JsonNumber::Int(v), Some(JsonValue::Number(JsonNumber::Int(m)))) => Some(v % m == 0),
        // Decimal divisibility is not decided in binary floating point.
        _ => None,
    }
}

fn as_usize(v: &JsonValue) -> Option<usize> {
    match v {
        JsonValue::Number(JsonNumber::Int(i)) => usize::try_from(*i).ok(),
        _ => None,
    }
}

fn as_i128(v: &JsonValue) -> Option<i128> {
    match v {
        JsonValue::Number(JsonNumber::Int(i)) => Some(*i),
        _ => None,
    }
}
