//! Constructive, self-verified JSON Schema widening witnesses.
//!
//! For elementary `SCHEMA_WIDENED` deltas, this module synthesizes a concrete
//! JSON argument object that is accepted by the `after` schema and rejected by
//! the `before` schema, and self-checks that candidate with an internal
//! fail-closed validator before marking it [`WitnessStatus::Verified`].

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{JsonNumber, JsonValue};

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

/// Attempts to synthesize and self-verify a concrete JSON input rejected by
/// `before_root` and accepted by `after_root` for a `SCHEMA_WIDENED` finding at
/// `finding_path`.
#[must_use]
pub fn synthesize_widening_witness(
    before_root: Option<&JsonValue>,
    after_root: Option<&JsonValue>,
    finding_path: &str,
) -> Option<WideningWitness> {
    let relative = finding_path
        .strip_prefix("inputSchema")
        .or_else(|| finding_path.strip_prefix("outputSchema"))?;

    if relative.ends_with(".pattern") || relative.ends_with(".format") {
        return Some(WideningWitness {
            status: WitnessStatus::Undecided,
            example_json: None,
            explanation: String::from(
                "regex/format language containment is not decided statically",
            ),
        });
    }

    let empty = JsonValue::Object(BTreeMap::new());
    let before_schema = before_root.unwrap_or(&empty);
    let after_schema = after_root.unwrap_or(&empty);

    if relative.is_empty() {
        // Whole schema removed or root replaced: try common primitive / empty object witnesses.
        let candidates = [
            JsonValue::Object(BTreeMap::new()),
            JsonValue::String(String::from("any")),
            JsonValue::Number(JsonNumber::Int(0)),
            JsonValue::Bool(true),
            JsonValue::Null,
        ];
        for cand in candidates {
            if let Some(w) = verify_candidate(
                before_schema,
                after_schema,
                &cand,
                "schema constraint removed; arbitrary input now accepted",
            ) {
                return Some(w);
            }
        }
        return Some(undecided(
            "could not verify a concrete counterexample statically",
        ));
    }

    let rel_trimmed = relative.strip_prefix('.').unwrap_or(relative);
    let segments: Vec<&str> = rel_trimmed.split('.').collect();
    if segments.is_empty() {
        return None;
    }

    // Parse path of the form `properties.<k1>.properties.<k2>...<keyword>`
    let (prop_chain, keyword) = split_property_chain(&segments);

    let before_node = navigate_schema(before_schema, &prop_chain);
    let after_node = navigate_schema(after_schema, &prop_chain);

    let local_candidates = generate_local_candidates(before_node, after_node, keyword);
    for (local_val, explanation) in local_candidates {
        if let Some(root_val) = embed_in_root(after_schema, &prop_chain, local_val)
            && let Some(w) = verify_candidate(before_schema, after_schema, &root_val, &explanation)
        {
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

fn verify_candidate(
    before_schema: &JsonValue,
    after_schema: &JsonValue,
    candidate: &JsonValue,
    explanation: &str,
) -> Option<WideningWitness> {
    let before_ok = validate_value(candidate, before_schema, 0)?;
    let after_ok = validate_value(candidate, after_schema, 0)?;
    if !before_ok && after_ok {
        Some(WideningWitness {
            status: WitnessStatus::Verified,
            example_json: Some(candidate.to_canonical_json()),
            explanation: explanation.to_owned(),
        })
    } else {
        None
    }
}

fn split_property_chain<'a>(segments: &[&'a str]) -> (Vec<&'a str>, &'a str) {
    let mut chain = Vec::new();
    let mut idx = 0;
    while idx + 1 < segments.len() {
        if segments.get(idx) == Some(&"properties")
            && let Some(&prop) = segments.get(idx + 1)
        {
            // If `properties.<name>` is the entire tail (new property added),
            // stop with keyword = prop and keep `properties` marker via parent.
            if idx + 2 == segments.len() {
                return (chain, "properties_add");
            }
            chain.push(prop);
            idx += 2;
            continue;
        }
        break;
    }
    let keyword = segments.last().copied().unwrap_or("");
    (chain, keyword)
}

fn navigate_schema<'a>(root: &'a JsonValue, prop_chain: &[&str]) -> Option<&'a JsonValue> {
    let mut cur = root;
    for &prop in prop_chain {
        cur = cur.as_object()?.get("properties")?.as_object()?.get(prop)?;
    }
    Some(cur)
}

fn embed_in_root(
    after_root: &JsonValue,
    prop_chain: &[&str],
    leaf_val: JsonValue,
) -> Option<JsonValue> {
    if prop_chain.is_empty() {
        return Some(leaf_val);
    }
    let Some(&first) = prop_chain.first() else {
        return Some(leaf_val);
    };
    let rest = prop_chain.get(1..).unwrap_or(&[]);
    let mut obj_val = synthesize_valid_value(after_root, 0)?;
    let JsonValue::Object(ref mut map) = obj_val else {
        return None;
    };
    let child_schema = after_root
        .as_object()
        .and_then(|o| o.get("properties"))
        .and_then(JsonValue::as_object)
        .and_then(|p| p.get(first));
    let nested = if rest.is_empty() {
        leaf_val
    } else {
        embed_in_root(child_schema?, rest, leaf_val)?
    };
    map.insert(first.to_owned(), nested);
    Some(obj_val)
}

#[allow(
    clippy::too_many_lines,
    reason = "dispatches candidate witness generation across all supported JSON Schema keywords"
)]
fn generate_local_candidates(
    before: Option<&JsonValue>,
    after: Option<&JsonValue>,
    keyword: &str,
) -> Vec<(JsonValue, String)> {
    let mut out = Vec::new();
    let old_obj = before.and_then(JsonValue::as_object);
    let new_obj = after.and_then(JsonValue::as_object);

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
                    && let Some(arr) = synthesize_array_of_len(after, target)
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
                && let Some(arr) = synthesize_array_of_len(after, new_min)
            {
                out.push((arr, format!("newly legal shorter array of {new_min} items")));
            }
        }
        "uniqueItems" => {
            if let Some(item) = after
                .and_then(JsonValue::as_object)
                .and_then(|o| o.get("items"))
                .and_then(|s| synthesize_valid_value(s, 1))
                .or(Some(JsonValue::String(String::from("dup"))))
            {
                let min_items = new_obj
                    .and_then(|o| o.get("minItems"))
                    .and_then(as_usize)
                    .unwrap_or(2)
                    .clamp(2, MAX_WITNESS_COLLECTION_LEN);
                let arr = vec![item; min_items];
                out.push((
                    JsonValue::Array(arr),
                    String::from("duplicate array elements now accepted"),
                ));
            }
        }
        "additionalProperties" => {
            if let Some(mut base) = after.and_then(|s| synthesize_valid_value(s, 0))
                && let JsonValue::Object(ref mut map) = base
            {
                let extra_key = String::from("__scopedrift_undeclared");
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
            for dropped in old_req.difference(&new_req) {
                if let Some(mut base) = after.and_then(|s| synthesize_valid_value(s, 0))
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
        "properties_add" => {
            let old_props = old_obj
                .and_then(|o| o.get("properties"))
                .and_then(JsonValue::as_object);
            let new_props = new_obj
                .and_then(|o| o.get("properties"))
                .and_then(JsonValue::as_object);
            if let Some(np) = new_props {
                for (k, prop_schema) in np {
                    let is_new = old_props.is_none_or(|op| !op.contains_key(k));
                    if is_new
                        && let Some(mut base) = after.and_then(|s| synthesize_valid_value(s, 0))
                        && let JsonValue::Object(ref mut map) = base
                        && let Some(val) = synthesize_valid_value(prop_schema, 1)
                    {
                        map.insert(k.clone(), val);
                        out.push((base, format!("newly added property `{k}` is now accepted")));
                    }
                }
            }
        }
        "enum" => {
            if let Some(JsonValue::Array(new_items)) = new_obj.and_then(|o| o.get("enum")) {
                let old_set: BTreeSet<String> = old_obj
                    .and_then(|o| o.get("enum"))
                    .and_then(JsonValue::as_array)
                    .map(|arr| arr.iter().map(JsonValue::to_canonical_json).collect())
                    .unwrap_or_default();
                for item in new_items {
                    if !old_set.contains(&item.to_canonical_json()) {
                        out.push((
                            item.clone(),
                            format!("newly allowed enum value {}", item.to_canonical_json()),
                        ));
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
        "anyOf" | "oneOf" | "allOf" => {
            if let Some(branches) = new_obj
                .and_then(|o| o.get("anyOf").or_else(|| o.get("oneOf")))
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
            if let Some(val) = after.and_then(|s| synthesize_valid_value(s, 0)) {
                out.push((val, format!("input accepted after `{keyword}` relaxation")));
            }
        }
        _ => {
            if let Some(val) = after.and_then(|s| synthesize_valid_value(s, 0)) {
                out.push((val, format!("input accepted after `{keyword}` relaxation")));
            }
        }
    }

    out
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

fn synthesize_array_of_len(schema: Option<&JsonValue>, len: usize) -> Option<JsonValue> {
    let item_schema = schema
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("items"));
    let unique = schema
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
            synthesize_valid_value(is, 1)?
        } else {
            JsonValue::Number(JsonNumber::Int(i128::try_from(idx).ok()?))
        };
        items.push(val);
    }
    Some(JsonValue::Array(items))
}

fn synthesize_valid_value(schema: &JsonValue, depth: usize) -> Option<JsonValue> {
    if depth > MAX_SCHEMA_DEPTH {
        return None;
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
    if let Some(JsonValue::Array(branches)) = obj.get("anyOf").or_else(|| obj.get("oneOf")) {
        for b in branches {
            if let Some(v) = synthesize_valid_value(b, depth + 1)
                && validate_value(&v, schema, depth) == Some(true)
            {
                return Some(v);
            }
        }
    }

    let primary_type = match obj.get("type") {
        Some(JsonValue::String(s)) => Some(s.as_str()),
        Some(JsonValue::Array(arr)) => arr.first().and_then(JsonValue::as_str),
        _ => {
            if obj.contains_key("properties") || obj.contains_key("required") {
                Some("object")
            } else if obj.contains_key("items") {
                Some("array")
            } else {
                Some("string")
            }
        }
    };

    match primary_type {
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
            {
                let mut idx = 0usize;
                while map.len() < min_props {
                    let k = format!("p{idx}");
                    idx += 1;
                    map.entry(k).or_insert(JsonValue::Bool(true));
                }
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
            let min = obj
                .get("minimum")
                .and_then(as_i128)
                .or_else(|| {
                    obj.get("exclusiveMinimum")
                        .and_then(as_i128)
                        .map(|n| n.saturating_add(1))
                })
                .unwrap_or(0);
            Some(JsonValue::Number(JsonNumber::Int(min)))
        }
        Some("boolean") => Some(JsonValue::Bool(true)),
        Some("array") => {
            let min_items = obj.get("minItems").and_then(as_usize).unwrap_or(0);
            if min_items > MAX_WITNESS_COLLECTION_LEN {
                return None;
            }
            synthesize_array_of_len(Some(schema), min_items)
        }
        _ => Some(JsonValue::Null),
    }
}

/// Fail-closed JSON Schema validator over the supported elementary subset.
///
/// Returns `Some(true)` if `value` is definitely accepted, `Some(false)` if
/// definitely rejected, or `None` if the schema uses keywords whose semantics
/// are not decided statically (e.g. `pattern`, `format`, `$ref`, `not`).
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "fail-closed JSON Schema subset validator checks keywords in specification order"
)]
pub fn validate_value(value: &JsonValue, schema: &JsonValue, depth: usize) -> Option<bool> {
    if depth > MAX_SCHEMA_DEPTH {
        return None;
    }
    let obj = schema.as_object()?;

    // Fail closed on unmodeled validation keywords.
    for key in obj.keys() {
        if matches!(
            key.as_str(),
            "pattern"
                | "format"
                | "patternProperties"
                | "$ref"
                | "$dynamicRef"
                | "not"
                | "if"
                | "then"
                | "else"
                | "dependentRequired"
                | "dependentSchemas"
                | "unevaluatedProperties"
                | "unevaluatedItems"
                | "contains"
                | "propertyNames"
        ) {
            return None;
        }
    }

    if let Some(type_val) = obj.get("type")
        && !matches_type(value, type_val)?
    {
        return Some(false);
    }

    if let Some(const_val) = obj.get("const")
        && value.to_canonical_json() != const_val.to_canonical_json()
    {
        return Some(false);
    }

    if let Some(JsonValue::Array(enum_vals)) = obj.get("enum") {
        let cand = value.to_canonical_json();
        if !enum_vals.iter().any(|e| e.to_canonical_json() == cand) {
            return Some(false);
        }
    }

    if let JsonValue::String(s) = value {
        let len = s.chars().count();
        if let Some(min) = obj.get("minLength").and_then(as_usize)
            && len < min
        {
            return Some(false);
        }
        if let Some(max) = obj.get("maxLength").and_then(as_usize)
            && len > max
        {
            return Some(false);
        }
    }

    if let JsonValue::Number(num) = value
        && !validate_numeric_bounds(num, obj)?
    {
        return Some(false);
    }

    if let JsonValue::Array(arr) = value {
        if let Some(min) = obj.get("minItems").and_then(as_usize)
            && arr.len() < min
        {
            return Some(false);
        }
        if let Some(max) = obj.get("maxItems").and_then(as_usize)
            && arr.len() > max
        {
            return Some(false);
        }
        if obj.get("uniqueItems") == Some(&JsonValue::Bool(true)) {
            let mut seen = BTreeSet::new();
            for item in arr {
                if !seen.insert(item.to_canonical_json()) {
                    return Some(false);
                }
            }
        }
        if let Some(item_schema) = obj.get("items") {
            if item_schema.as_object().is_some() {
                for item in arr {
                    if !validate_value(item, item_schema, depth + 1)? {
                        return Some(false);
                    }
                }
            } else {
                return None;
            }
        }
    }

    if let JsonValue::Object(map) = value {
        if let Some(min) = obj.get("minProperties").and_then(as_usize)
            && map.len() < min
        {
            return Some(false);
        }
        if let Some(max) = obj.get("maxProperties").and_then(as_usize)
            && map.len() > max
        {
            return Some(false);
        }
        if let Some(JsonValue::Array(req)) = obj.get("required") {
            for r in req {
                let key = r.as_str()?;
                if !map.contains_key(key) {
                    return Some(false);
                }
            }
        }
        let props = obj.get("properties").and_then(JsonValue::as_object);
        let addl = obj.get("additionalProperties");
        for (k, v) in map {
            if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                if !validate_value(v, prop_schema, depth + 1)? {
                    return Some(false);
                }
            } else if let Some(addl_val) = addl {
                match addl_val {
                    JsonValue::Bool(false) => return Some(false),
                    JsonValue::Bool(true) => {}
                    JsonValue::Object(_) => {
                        if !validate_value(v, addl_val, depth + 1)? {
                            return Some(false);
                        }
                    }
                    _ => return None,
                }
            }
        }
    }

    if let Some(JsonValue::Array(all_of)) = obj.get("allOf") {
        for sub in all_of {
            if !validate_value(value, sub, depth + 1)? {
                return Some(false);
            }
        }
    }
    if let Some(JsonValue::Array(any_of)) = obj.get("anyOf") {
        let mut matched = false;
        let mut had_unknown = false;
        for sub in any_of {
            match validate_value(value, sub, depth + 1) {
                Some(true) => {
                    matched = true;
                    break;
                }
                Some(false) => {}
                None => had_unknown = true,
            }
        }
        if !matched {
            return if had_unknown { None } else { Some(false) };
        }
    }
    if let Some(JsonValue::Array(one_of)) = obj.get("oneOf") {
        let mut count = 0usize;
        for sub in one_of {
            if validate_value(value, sub, depth + 1)? {
                count += 1;
            }
        }
        if count != 1 {
            return Some(false);
        }
    }

    Some(true)
}

fn matches_type(value: &JsonValue, type_val: &JsonValue) -> Option<bool> {
    let matches_one = |t: &str| match t {
        "null" => matches!(value, JsonValue::Null),
        "boolean" => matches!(value, JsonValue::Bool(_)),
        "string" => matches!(value, JsonValue::String(_)),
        "array" => matches!(value, JsonValue::Array(_)),
        "object" => matches!(value, JsonValue::Object(_)),
        "integer" => matches!(value, JsonValue::Number(JsonNumber::Int(_))),
        "number" => matches!(value, JsonValue::Number(_)),
        _ => false,
    };
    match type_val {
        JsonValue::String(t) => Some(matches_one(t)),
        JsonValue::Array(arr) => {
            for item in arr {
                let s = item.as_str()?;
                if matches_one(s) {
                    return Some(true);
                }
            }
            Some(false)
        }
        _ => None,
    }
}

fn validate_numeric_bounds(num: &JsonNumber, obj: &BTreeMap<String, JsonValue>) -> Option<bool> {
    let val = number_to_f64(num)?;
    if let Some(min_v) = obj.get("minimum") {
        let min = json_number_f64(min_v)?;
        let excl = obj.get("exclusiveMinimum") == Some(&JsonValue::Bool(true));
        if (excl && val <= min) || (!excl && val < min) {
            return Some(false);
        }
    }
    if let Some(max_v) = obj.get("maximum") {
        let max = json_number_f64(max_v)?;
        let excl = obj.get("exclusiveMaximum") == Some(&JsonValue::Bool(true));
        if (excl && val >= max) || (!excl && val > max) {
            return Some(false);
        }
    }
    if let Some(excl_min) = obj.get("exclusiveMinimum")
        && let JsonValue::Number(n) = excl_min
    {
        let bound = number_to_f64(n)?;
        if val <= bound {
            return Some(false);
        }
    }
    if let Some(excl_max) = obj.get("exclusiveMaximum")
        && let JsonValue::Number(n) = excl_max
    {
        let bound = number_to_f64(n)?;
        if val >= bound {
            return Some(false);
        }
    }
    if let Some(mult) = obj.get("multipleOf") {
        match (num, mult) {
            (JsonNumber::Int(v), JsonValue::Number(JsonNumber::Int(m))) if *m > 0 => {
                if v % m != 0 {
                    return Some(false);
                }
            }
            _ => return None,
        }
    }
    Some(true)
}

#[allow(
    clippy::cast_precision_loss,
    reason = "bounds validation only compares finite JSON numbers for witness self-check"
)]
fn number_to_f64(n: &JsonNumber) -> Option<f64> {
    match n {
        JsonNumber::Int(i) => Some(*i as f64),
        JsonNumber::Float(f) => f.is_finite().then_some(*f),
    }
}

fn json_number_f64(v: &JsonValue) -> Option<f64> {
    match v {
        JsonValue::Number(n) => number_to_f64(n),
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
