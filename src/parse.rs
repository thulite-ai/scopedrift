//! Auto-detection and strict parsers for A2A, MCP, OpenAI, Anthropic, and TOML manifests.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::json::{JsonValue, parse_json};
use crate::model::{
    ApprovalLevel, Catalog, EffectLevel, InputFormat, ManifestPolicy, McpAnnotations, ToolSpec,
    canonicalize_schema,
};
use crate::toml::{TomlTable, TomlValue, parse_toml};

/// Input format selection (auto-detect or explicit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatSelection {
    /// Automatically detect the catalog format from input content.
    Auto,
    /// Require an exact input format and fail closed if the input does not match.
    Explicit(InputFormat),
}

impl FormatSelection {
    /// Parses a CLI `--format` value (`auto`, `a2a`, `mcp`, `openai`, `anthropic`, `manifest`).
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        if name == "auto" {
            Some(Self::Auto)
        } else {
            InputFormat::parse_name(name).map(Self::Explicit)
        }
    }
}

/// Parses raw snapshot text into a canonical [`Catalog`].
///
/// # Errors
/// Returns [`Error::JsonParse`], [`Error::TomlParse`], or [`Error::Schema`] if
/// the input is malformed, does not match the requested format, or defines
/// duplicate tool names.
pub fn parse_catalog(input: &str, selection: FormatSelection) -> Result<Catalog> {
    match selection {
        FormatSelection::Explicit(InputFormat::A2a) => crate::a2a::parse(parse_json(input)?),
        FormatSelection::Explicit(InputFormat::Mcp) => parse_mcp_json(input),
        FormatSelection::Explicit(InputFormat::OpenAi) => parse_openai_json(input),
        FormatSelection::Explicit(InputFormat::Anthropic) => parse_anthropic_json(input),
        FormatSelection::Explicit(InputFormat::Manifest) => parse_manifest_toml(input),
        FormatSelection::Auto => parse_auto(input),
    }
}

fn parse_auto(input: &str) -> Result<Catalog> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return Err(Error::Schema(String::from("empty catalog input")));
    }

    if looks_like_json_catalog(trimmed) {
        let json = parse_json(input)?;
        let detected = detect_json_format(&json)?;
        return match detected {
            InputFormat::A2a => crate::a2a::parse(json),
            InputFormat::Mcp => parse_mcp_value(&json),
            InputFormat::OpenAi => parse_openai_value(&json),
            InputFormat::Anthropic => parse_anthropic_value(&json),
            InputFormat::Manifest => Err(Error::Schema(String::from(
                "JSON input cannot be parsed as a TOML manifest",
            ))),
        };
    }

    parse_manifest_toml(input)
}

/// Distinguishes JSON catalogs (`{...}` or `[{...}]` / `[]`) from TOML
/// manifests that begin with a table header such as `[[tool]]`.
fn looks_like_json_catalog(trimmed: &str) -> bool {
    if trimmed.starts_with('{') {
        return true;
    }
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let next = after_bracket.trim_start();
        return next.starts_with('{') || next.starts_with(']');
    }
    false
}

fn reject_ambiguous_envelope(map: &BTreeMap<String, JsonValue>) -> Result<()> {
    if map.contains_key("skills") && (map.contains_key("tools") || map.contains_key("result")) {
        return Err(Error::Schema(String::from(
            "ambiguous A2A and tool catalog envelope",
        )));
    }
    if map.contains_key("result") && map.contains_key("tools") {
        return Err(Error::Schema(String::from(
            "ambiguous catalog envelope: contains both `result` and top-level `tools`",
        )));
    }
    Ok(())
}

fn detect_tool_object_format(obj: &BTreeMap<String, JsonValue>) -> Result<Option<InputFormat>> {
    if obj.contains_key("skills") {
        return Err(Error::Schema(String::from(
            "ambiguous A2A card in tool array",
        )));
    }
    let has_openai = obj.contains_key("function")
        || obj.get("type").and_then(JsonValue::as_str) == Some("function");
    let has_anthropic = obj.contains_key("input_schema");
    let has_mcp = obj.contains_key("inputSchema")
        || obj.contains_key("outputSchema")
        || obj.contains_key("annotations");

    let marker_count = usize::from(has_openai) + usize::from(has_anthropic) + usize::from(has_mcp);
    if marker_count > 1 {
        return Err(Error::Schema(String::from(
            "ambiguous tool definition mixes multiple schema formats",
        )));
    }
    if has_openai {
        Ok(Some(InputFormat::OpenAi))
    } else if has_anthropic {
        Ok(Some(InputFormat::Anthropic))
    } else if has_mcp {
        Ok(Some(InputFormat::Mcp))
    } else {
        Ok(None)
    }
}

fn ensure_tool_format_matches(
    obj: &BTreeMap<String, JsonValue>,
    expected: InputFormat,
) -> Result<()> {
    if let Some(detected) = detect_tool_object_format(obj)?
        && detected != expected
    {
        return Err(Error::Schema(String::from(
            "ambiguous tool definition mixes multiple schema formats",
        )));
    }
    Ok(())
}

fn detect_json_format(value: &JsonValue) -> Result<InputFormat> {
    match value {
        JsonValue::Object(map) => {
            reject_ambiguous_envelope(map)?;
            if map.contains_key("skills") {
                return Ok(InputFormat::A2a);
            }
            if let Some(result_obj) = map.get("result").and_then(JsonValue::as_object)
                && result_obj
                    .get("tools")
                    .and_then(JsonValue::as_array)
                    .is_some()
            {
                return Ok(InputFormat::Mcp);
            }
            if let Some(tools) = map.get("tools").and_then(JsonValue::as_array) {
                return detect_tool_array_format(tools, true);
            }
            Err(Error::Schema(String::from(
                "unrecognized JSON catalog object: expected `tools` or `result.tools` array",
            )))
        }
        JsonValue::Array(items) => detect_tool_array_format(items, false),
        _ => Err(Error::Schema(String::from(
            "catalog JSON root must be an object or array",
        ))),
    }
}

fn detect_tool_array_format(
    items: &[JsonValue],
    wrapped_in_tools_key: bool,
) -> Result<InputFormat> {
    let mut detected: Option<InputFormat> = None;
    for item in items {
        let Some(obj) = item.as_object() else {
            return Err(Error::Schema(String::from(
                "every entry in tools array must be a JSON object",
            )));
        };
        if let Some(fmt) = detect_tool_object_format(obj)? {
            if let Some(prev) = detected
                && prev != fmt
            {
                return Err(Error::Schema(String::from(
                    "ambiguous tool definition mixes multiple schema formats",
                )));
            }
            detected = Some(fmt);
        }
    }
    if let Some(fmt) = detected {
        return Ok(fmt);
    }
    if wrapped_in_tools_key {
        // Default `{"tools": [...]}` with minimal `{name, description}` entries to MCP.
        Ok(InputFormat::Mcp)
    } else if items.is_empty() {
        Ok(InputFormat::OpenAi)
    } else {
        // Plain array of `{name, description}` without `function` or `inputSchema`.
        Ok(InputFormat::Anthropic)
    }
}

fn parse_mcp_json(input: &str) -> Result<Catalog> {
    let json = parse_json(input)?;
    parse_mcp_value(&json)
}

fn check_mcp_completeness(envelope: &BTreeMap<String, JsonValue>) -> Result<()> {
    // Per MCP 2026-07-28 Pagination spec: any non-null `nextCursor` (including
    // an empty string `""`) means more pages exist and the catalog is truncated.
    if let Some(cursor) = envelope.get("nextCursor")
        && !matches!(cursor, JsonValue::Null)
    {
        return Err(Error::Schema(String::from(
            "incomplete paginated MCP catalog: non-null `nextCursor` present; fetch all pages before diffing, locking, or verifying",
        )));
    }
    if let Some(rt) = envelope.get("resultType")
        && rt.as_str() != Some("complete")
    {
        return Err(Error::Schema(format!(
            "incomplete MCP response: `resultType` is `{}` (expected `\"complete\"`)",
            rt.to_canonical_json()
        )));
    }
    Ok(())
}

fn parse_mcp_value(value: &JsonValue) -> Result<Catalog> {
    let tools_arr = match value {
        JsonValue::Object(map) => {
            reject_ambiguous_envelope(map)?;
            if let Some(result_val) = map.get("result") {
                let Some(result_obj) = result_val.as_object() else {
                    return Err(Error::Schema(String::from(
                        "MCP JSON-RPC `result` must be an object",
                    )));
                };
                reject_ambiguous_envelope(result_obj)?;
                check_mcp_completeness(result_obj)?;
                result_obj
                    .get("tools")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        Error::Schema(String::from("MCP JSON-RPC `result` missing `tools` array"))
                    })?
            } else {
                check_mcp_completeness(map)?;
                map.get("tools")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        Error::Schema(String::from("MCP tools/list object missing `tools` array"))
                    })?
            }
        }
        _ => {
            return Err(Error::Schema(String::from(
                "MCP catalog must be a JSON object containing `tools` or `result.tools`",
            )));
        }
    };

    let mut tools = BTreeMap::new();
    for (idx, item) in tools_arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(Error::Schema(format!(
                "MCP tool at index {idx} must be a JSON object"
            )));
        };
        ensure_tool_format_matches(obj, InputFormat::Mcp)?;
        let name = extract_required_name(obj, "MCP", idx)?;
        let title = extract_optional_string(obj, "title", &name)?;
        let description = extract_optional_string(obj, "description", &name)?;
        let input_schema = extract_optional_schema(obj, "inputSchema", &name)?;
        let output_schema = extract_optional_schema(obj, "outputSchema", &name)?;
        let annotations = match obj.get("annotations") {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                let parsed = McpAnnotations::from_json_value(v)?;
                if parsed.is_empty() {
                    None
                } else {
                    Some(parsed)
                }
            }
        };
        let mut extra_metadata = BTreeMap::new();
        for (k, v) in obj {
            if !matches!(
                k.as_str(),
                "name" | "title" | "description" | "inputSchema" | "outputSchema" | "annotations"
            ) {
                extra_metadata.insert(k.clone(), v.clone());
            }
        }

        insert_unique_tool(
            &mut tools,
            ToolSpec {
                name,
                title,
                description,
                input_schema,
                output_schema,
                strict: None,
                annotations,
                policy: None,
                extra_metadata,
            },
        )?;
    }

    Ok(Catalog {
        agent_card: None,
        format: InputFormat::Mcp,
        tools,
    })
}

fn parse_openai_json(input: &str) -> Result<Catalog> {
    let json = parse_json(input)?;
    parse_openai_value(&json)
}

fn parse_openai_value(value: &JsonValue) -> Result<Catalog> {
    let items = extract_top_or_wrapped_array(value, "OpenAI")?;
    let mut tools = BTreeMap::new();

    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(Error::Schema(format!(
                "OpenAI tool at index {idx} must be a JSON object"
            )));
        };
        ensure_tool_format_matches(obj, InputFormat::OpenAi)?;
        let kind = obj.get("type").and_then(JsonValue::as_str).ok_or_else(|| {
            Error::Schema(format!(
                "OpenAI tool at index {idx} missing string `type` (expected `\"function\"`)"
            ))
        })?;
        if kind != "function" {
            return Err(Error::Schema(format!(
                "OpenAI tool at index {idx} has unsupported `type`: `{kind}` (expected `\"function\"`)"
            )));
        }
        let Some(func_obj) = obj.get("function").and_then(JsonValue::as_object) else {
            return Err(Error::Schema(format!(
                "OpenAI tool at index {idx} missing `function` object"
            )));
        };
        if func_obj.contains_key("skills") {
            return Err(Error::Schema(String::from(
                "ambiguous A2A card in OpenAI function",
            )));
        }
        let name = extract_required_name(func_obj, "OpenAI", idx)?;
        let description = extract_optional_string(func_obj, "description", &name)?;
        let input_schema = extract_optional_schema(func_obj, "parameters", &name)?;
        let strict = match func_obj.get("strict") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Bool(b)) => Some(*b),
            Some(_) => {
                return Err(Error::Schema(format!(
                    "OpenAI tool `{name}` field `strict` must be a boolean"
                )));
            }
        };
        let mut extra_metadata = BTreeMap::new();
        for (k, v) in func_obj {
            if !matches!(k.as_str(), "name" | "description" | "parameters" | "strict") {
                extra_metadata.insert(format!("function.{k}"), v.clone());
            }
        }
        for (k, v) in obj {
            // Fields of `function` are kept under such names, so this one could hide one of them.
            if k.starts_with("function.") {
                return Err(Error::Schema(format!(
                    "OpenAI tool `{name}` has a field `{k}` beside `function`; expected it inside"
                )));
            }
            if !matches!(k.as_str(), "type" | "function") {
                extra_metadata.insert(k.clone(), v.clone());
            }
        }

        insert_unique_tool(
            &mut tools,
            ToolSpec {
                name,
                title: None,
                description,
                input_schema,
                output_schema: None,
                strict,
                annotations: None,
                policy: None,
                extra_metadata,
            },
        )?;
    }

    Ok(Catalog {
        agent_card: None,
        format: InputFormat::OpenAi,
        tools,
    })
}

fn parse_anthropic_json(input: &str) -> Result<Catalog> {
    let json = parse_json(input)?;
    parse_anthropic_value(&json)
}

fn parse_anthropic_value(value: &JsonValue) -> Result<Catalog> {
    let items = extract_top_or_wrapped_array(value, "Anthropic")?;
    let mut tools = BTreeMap::new();

    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(Error::Schema(format!(
                "Anthropic tool at index {idx} must be a JSON object"
            )));
        };
        ensure_tool_format_matches(obj, InputFormat::Anthropic)?;
        let name = extract_required_name(obj, "Anthropic", idx)?;
        let description = extract_optional_string(obj, "description", &name)?;
        let input_schema = extract_optional_schema(obj, "input_schema", &name)?;
        let mut extra_metadata = BTreeMap::new();
        for (k, v) in obj {
            if !matches!(k.as_str(), "name" | "description" | "input_schema") {
                extra_metadata.insert(k.clone(), v.clone());
            }
        }

        insert_unique_tool(
            &mut tools,
            ToolSpec {
                name,
                title: None,
                description,
                input_schema,
                output_schema: None,
                strict: None,
                annotations: None,
                policy: None,
                extra_metadata,
            },
        )?;
    }

    Ok(Catalog {
        agent_card: None,
        format: InputFormat::Anthropic,
        tools,
    })
}

fn extract_top_or_wrapped_array<'a>(value: &'a JsonValue, label: &str) -> Result<&'a [JsonValue]> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        JsonValue::Object(map) => {
            reject_ambiguous_envelope(map)?;
            map.get("tools")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| {
                    Error::Schema(format!(
                        "{label} catalog object must contain a `tools` array"
                    ))
                })
        }
        _ => Err(Error::Schema(format!(
            "{label} catalog must be a JSON array or an object containing `tools`"
        ))),
    }
}

fn extract_required_name(
    obj: &BTreeMap<String, JsonValue>,
    label: &str,
    idx: usize,
) -> Result<String> {
    let Some(name) = obj.get("name").and_then(JsonValue::as_str) else {
        return Err(Error::Schema(format!(
            "{label} tool at index {idx} missing string `name`"
        )));
    };
    if name.trim().is_empty() {
        return Err(Error::Schema(format!(
            "{label} tool at index {idx} has empty `name`"
        )));
    }
    Ok(name.to_owned())
}

fn extract_optional_string(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    tool_name: &str,
) -> Result<Option<String>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Error::Schema(format!(
            "tool `{tool_name}` field `{key}` must be a string"
        ))),
    }
}

fn extract_optional_schema(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    tool_name: &str,
) -> Result<Option<JsonValue>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v @ JsonValue::Object(_)) => Ok(Some(canonicalize_schema(v.clone()))),
        Some(_) => Err(Error::Schema(format!(
            "tool `{tool_name}` field `{key}` must be a JSON object"
        ))),
    }
}

fn insert_unique_tool(tools: &mut BTreeMap<String, ToolSpec>, spec: ToolSpec) -> Result<()> {
    if tools.contains_key(&spec.name) {
        return Err(Error::Schema(format!(
            "duplicate tool name `{}` in catalog",
            spec.name
        )));
    }
    tools.insert(spec.name.clone(), spec);
    Ok(())
}

/// Allowed top-level keys in a TOML capability manifest.
const ALLOWED_MANIFEST_TOP_KEYS: [&str; 5] =
    ["tool", "version", "schema_version", "name", "description"];

/// Allowed keys inside each `[[tool]]` entry of a capability manifest.
const ALLOWED_MANIFEST_TOOL_KEYS: [&str; 9] = [
    "name",
    "description",
    "effect",
    "approval",
    "scopes",
    "paths",
    "egress",
    "max_bytes",
    "max_calls",
];

fn parse_manifest_toml(input: &str) -> Result<Catalog> {
    let table = parse_toml(input)?;

    for key in table.keys() {
        if !ALLOWED_MANIFEST_TOP_KEYS.contains(&key.as_str()) {
            return Err(Error::Schema(format!(
                "unknown top-level key `{key}` in capability manifest"
            )));
        }
    }

    let mut tools = BTreeMap::new();
    let Some(tool_val) = table.get("tool") else {
        if table.is_empty() {
            return Err(Error::Schema(String::from(
                "empty capability manifest: expected at least one `[[tool]]` or manifest header",
            )));
        }
        return Ok(Catalog {
            agent_card: None,
            format: InputFormat::Manifest,
            tools,
        });
    };

    let Some(entries) = tool_val.as_array() else {
        return Err(Error::Schema(String::from(
            "`tool` in capability manifest must be an array of tables (`[[tool]]`)",
        )));
    };

    for (idx, entry) in entries.iter().enumerate() {
        let Some(entry_table) = entry.as_table() else {
            return Err(Error::Schema(format!(
                "`[[tool]]` entry at index {idx} must be a table"
            )));
        };
        let spec = parse_manifest_tool_entry(entry_table, idx)?;
        insert_unique_tool(&mut tools, spec)?;
    }

    Ok(Catalog {
        agent_card: None,
        format: InputFormat::Manifest,
        tools,
    })
}

fn parse_manifest_tool_entry(table: &TomlTable, idx: usize) -> Result<ToolSpec> {
    for key in table.keys() {
        if !ALLOWED_MANIFEST_TOOL_KEYS.contains(&key.as_str()) {
            return Err(Error::Schema(format!(
                "unknown key `{key}` in `[[tool]]` entry at index {idx}"
            )));
        }
    }

    let Some(name) = table.get("name").and_then(TomlValue::as_str) else {
        return Err(Error::Schema(format!(
            "`[[tool]]` entry at index {idx} missing string `name`"
        )));
    };
    if name.trim().is_empty() {
        return Err(Error::Schema(format!(
            "`[[tool]]` entry at index {idx} has empty `name`"
        )));
    }

    let description = match table.get("description") {
        None => None,
        Some(TomlValue::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(Error::Schema(format!(
                "manifest tool `{name}` field `description` must be a string"
            )));
        }
    };

    let effect = match table.get("effect") {
        None => None,
        Some(TomlValue::String(s)) => {
            let parsed = EffectLevel::parse_name(s).ok_or_else(|| {
                Error::Schema(format!(
                    "manifest tool `{name}` has invalid `effect` `{s}` (expected read|write|exec|network|admin)"
                ))
            })?;
            Some(parsed)
        }
        Some(_) => {
            return Err(Error::Schema(format!(
                "manifest tool `{name}` field `effect` must be a string"
            )));
        }
    };

    let approval = match table.get("approval") {
        None => None,
        Some(TomlValue::String(s)) => {
            let parsed = ApprovalLevel::parse_name(s).ok_or_else(|| {
                Error::Schema(format!(
                    "manifest tool `{name}` has invalid `approval` `{s}` (expected deny|confirm|auto)"
                ))
            })?;
            Some(parsed)
        }
        Some(_) => {
            return Err(Error::Schema(format!(
                "manifest tool `{name}` field `approval` must be a string"
            )));
        }
    };

    let scopes = parse_toml_string_set(table, "scopes", name)?;
    let paths = parse_toml_string_set(table, "paths", name)?;
    let egress = parse_toml_string_set(table, "egress", name)?;
    let max_bytes = parse_toml_optional_u64(table, "max_bytes", name)?;
    let max_calls = parse_toml_optional_u64(table, "max_calls", name)?;

    let policy = ManifestPolicy {
        effect,
        approval,
        scopes,
        paths,
        egress,
        max_bytes,
        max_calls,
    };

    Ok(ToolSpec {
        name: name.to_owned(),
        title: None,
        description,
        input_schema: None,
        output_schema: None,
        strict: None,
        annotations: None,
        policy: if policy.is_empty() {
            None
        } else {
            Some(policy)
        },
        extra_metadata: BTreeMap::new(),
    })
}

fn parse_toml_string_set(
    table: &TomlTable,
    key: &str,
    tool_name: &str,
) -> Result<BTreeSet<String>> {
    let mut set = BTreeSet::new();
    let Some(val) = table.get(key) else {
        return Ok(set);
    };
    let Some(arr) = val.as_array() else {
        return Err(Error::Schema(format!(
            "manifest tool `{tool_name}` field `{key}` must be an array of strings"
        )));
    };
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(Error::Schema(format!(
                "manifest tool `{tool_name}` field `{key}` entries must be strings"
            )));
        };
        set.insert(s.to_owned());
    }
    Ok(set)
}

fn parse_toml_optional_u64(table: &TomlTable, key: &str, tool_name: &str) -> Result<Option<u64>> {
    match table.get(key) {
        None => Ok(None),
        Some(TomlValue::Integer(v)) => u64::try_from(*v).map(Some).map_err(|_| {
            Error::Schema(format!(
                "manifest tool `{tool_name}` field `{key}` must be a non-negative integer"
            ))
        }),
        Some(_) => Err(Error::Schema(format!(
            "manifest tool `{tool_name}` field `{key}` must be a non-negative integer"
        ))),
    }
}
