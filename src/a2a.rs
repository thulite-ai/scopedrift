//! A2A Agent Cards. Keep the routing and authorization contract even if the
//! agent has no skills. Skill IDs share the existing per-tool digest machinery.

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::json::JsonValue;
use crate::model::{Catalog, InputFormat, ToolSpec};
use crate::sha256::Sha256;

type Fields = BTreeMap<String, JsonValue>;

pub(crate) const FLAGS: [&str; 3] = ["streaming", "pushNotifications", "stateTransitionHistory"];

/// Domain-separate cards while preserving every pre-A2A catalog digest.
pub(crate) fn bind_card(card: Option<&JsonValue>, tools_digest: String) -> String {
    let Some(card) = card else {
        return tools_digest;
    };
    let mut hash = Sha256::new();
    hash.update(b"scopedrift-a2a-v1\n");
    hash.update(card.to_canonical_json().as_bytes());
    hash.update(b"\n");
    hash.update(tools_digest.as_bytes());
    hash.finalize_hex()
}

fn invalid(key: &str, expected: &str) -> Error {
    Error::Schema(format!("A2A `{key}` must be {expected}"))
}

fn required_text<'a>(fields: &'a Fields, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid(key, "a nonempty string"))
}

fn check_strings(fields: &Fields, keys: &[&str]) -> Result<()> {
    for key in keys {
        if fields.get(*key).is_some_and(|v| v.as_str().is_none()) {
            return Err(invalid(key, "a string"));
        }
    }
    Ok(())
}

fn strings(fields: &mut Fields, key: &str, unordered: bool) -> Result<()> {
    let Some(value) = fields.get_mut(key) else {
        return Ok(());
    };
    normalize_strings(value, key, unordered)
}

fn normalize_strings(value: &mut JsonValue, key: &str, unordered: bool) -> Result<()> {
    let JsonValue::Array(items) = value else {
        return Err(invalid(key, "an array of strings"));
    };
    if items.iter().any(|v| v.as_str().is_none()) {
        return Err(invalid(key, "an array of strings"));
    }
    if unordered {
        items.sort_unstable_by(|a, b| a.as_str().cmp(&b.as_str()));
        items.dedup();
    }
    Ok(())
}

fn object_mut<'a>(fields: &'a mut Fields, key: &str) -> Result<Option<&'a mut Fields>> {
    match fields.get_mut(key) {
        None => Ok(None),
        Some(JsonValue::Object(map)) => Ok(Some(map)),
        _ => Err(invalid(key, "an object")),
    }
}

fn reject_tool_fields(fields: &Fields) -> Result<()> {
    if [
        "tools",
        "result",
        "jsonrpc",
        "function",
        "inputSchema",
        "input_schema",
        "outputSchema",
        "annotations",
        "skills",
    ]
    .iter()
    .any(|key| fields.contains_key(*key))
        || fields.get("type").and_then(JsonValue::as_str) == Some("function")
    {
        return Err(Error::Schema(String::from(
            "ambiguous A2A and tool definition",
        )));
    }
    Ok(())
}

fn normalize_security(fields: &mut Fields) -> Result<()> {
    if let Some(auth) = object_mut(fields, "authentication")? {
        strings(auth, "schemes", true)?;
        check_strings(auth, &["credentials"])?;
    }
    if let Some(schemes) = object_mut(fields, "securitySchemes")? {
        for scheme in schemes.values() {
            let obj = scheme
                .as_object()
                .ok_or_else(|| invalid("securitySchemes", "a map of objects"))?;
            check_strings(obj, &["type", "scheme"])?;
        }
    }
    if let Some(value) = fields.get_mut("security") {
        let JsonValue::Array(options) = value else {
            return Err(invalid("security", "an array of requirements"));
        };
        for option in &mut *options {
            let JsonValue::Object(requirements) = option else {
                return Err(invalid("security", "an array of objects"));
            };
            for (name, scopes) in requirements {
                normalize_strings(scopes, name, true)?;
            }
        }
        options.sort_by_cached_key(JsonValue::to_canonical_json);
        options.dedup();
    }
    Ok(())
}

/// Validate the same card fields for a snapshot and its lockfile.
pub(crate) fn header(value: JsonValue) -> Result<JsonValue> {
    let JsonValue::Object(mut fields) = value else {
        return Err(invalid("agent", "an object"));
    };
    reject_tool_fields(&fields)?;
    required_text(&fields, "name")?;
    required_text(&fields, "url")?;
    check_strings(&fields, &["description", "version", "documentationUrl"])?;
    if let Some(provider) = object_mut(&mut fields, "provider")? {
        check_strings(provider, &["organization", "url"])?;
    }
    if let Some(caps) = object_mut(&mut fields, "capabilities")? {
        for key in FLAGS {
            if caps.get(key).is_some_and(|v| v.as_bool().is_none()) {
                return Err(invalid(key, "a boolean"));
            }
        }
        if let Some(extensions) = caps.get_mut("extensions") {
            let JsonValue::Array(items) = extensions else {
                return Err(invalid("extensions", "an array"));
            };
            for extension in &*items {
                match extension {
                    JsonValue::Object(ext) => {
                        required_text(ext, "uri")?;
                        check_strings(ext, &["description"])?;
                        if ext.get("required").is_some_and(|v| v.as_bool().is_none()) {
                            return Err(invalid("extensions.required", "a boolean"));
                        }
                    }
                    JsonValue::String(uri) if !uri.trim().is_empty() => {}
                    _ => {
                        return Err(invalid(
                            "extensions",
                            "an array of extension objects or URIs",
                        ));
                    }
                }
            }
            items.sort_by_cached_key(JsonValue::to_canonical_json);
        }
    }
    normalize_security(&mut fields)?;
    strings(&mut fields, "defaultInputModes", true)?;
    strings(&mut fields, "defaultOutputModes", true)?;
    Ok(JsonValue::Object(fields))
}

fn skill(value: JsonValue) -> Result<ToolSpec> {
    let JsonValue::Object(mut fields) = value else {
        return Err(invalid("skills", "an array of objects"));
    };
    reject_tool_fields(&fields)?;
    let name = required_text(&fields, "id")?.to_owned();
    fields.remove("id");
    check_strings(&fields, &["name", "description"])?;
    for key in ["tags", "inputModes", "outputModes"] {
        strings(&mut fields, key, true)?;
    }
    // Example order can affect the prompt seen by an agent.
    strings(&mut fields, "examples", false)?;
    normalize_security(&mut fields)?;
    let mut take = |key: &str| {
        fields
            .remove(key)
            .and_then(|v| v.as_str().map(str::to_owned))
    };
    Ok(ToolSpec {
        name,
        title: take("name"),
        description: take("description"),
        input_schema: None,
        output_schema: None,
        strict: None,
        annotations: None,
        policy: None,
        extra_metadata: fields,
    })
}

pub(crate) fn skill_fields(spec: &ToolSpec) -> Fields {
    let mut fields = spec.extra_metadata.clone();
    for (key, text) in [("name", &spec.title), ("description", &spec.description)] {
        if let Some(text) = text {
            fields.insert(key.to_owned(), JsonValue::String(text.clone()));
        }
    }
    fields
}

/// Lock entries must describe a skill that could have come from the card
/// parser. Reject fields that would otherwise be ignored when comparing skills.
pub(crate) fn validate_locked_skill(spec: &ToolSpec) -> Result<()> {
    let mut fields = skill_fields(spec);
    fields.insert(String::from("id"), JsonValue::String(spec.name.clone()));
    if skill(JsonValue::Object(fields)).as_ref().ok() != Some(spec) {
        return Err(Error::Lockfile(format!(
            "invalid A2A skill `{}`",
            spec.name
        )));
    }
    Ok(())
}

pub(crate) fn parse(value: JsonValue) -> Result<Catalog> {
    let JsonValue::Object(mut fields) = value else {
        return Err(invalid("agent", "an object"));
    };
    let Some(JsonValue::Array(skills)) = fields.remove("skills") else {
        return Err(invalid("skills", "an array of objects"));
    };
    let agent_card = Some(header(JsonValue::Object(fields))?);
    let mut tools = BTreeMap::new();
    for entry in skills {
        let spec = skill(entry)?;
        if let Some(previous) = tools.insert(spec.name.clone(), spec) {
            return Err(Error::Schema(format!(
                "duplicate A2A skill ID `{}`",
                previous.name
            )));
        }
    }
    Ok(Catalog {
        format: InputFormat::A2a,
        agent_card,
        tools,
    })
}
