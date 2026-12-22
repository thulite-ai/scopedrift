//! Canonical data model for tool catalogs, MCP annotations, and capability manifests.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::error::{Error, Result};
use crate::json::{JsonNumber, JsonValue, parse_json};
use crate::refs::{KeywordShape, keyword_shape};
use crate::sha256::Sha256;

/// Supported catalog input formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InputFormat {
    /// Agent-to-Agent (A2A) Agent Card JSON.
    A2a,
    /// Model Context Protocol `tools/list` JSON (plain or JSON-RPC response).
    Mcp,
    /// OpenAI function-calling tool definitions JSON.
    OpenAi,
    /// Anthropic tool definitions JSON.
    Anthropic,
    /// Declarative TOML capability/policy manifest.
    Manifest,
}

impl InputFormat {
    /// Returns the canonical lowercase identifier for this format.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A2a => "a2a",
            Self::Mcp => "mcp",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Manifest => "manifest",
        }
    }

    /// Parses a format name (`a2a`, `mcp`, `openai`, `anthropic`, `manifest`).
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "a2a" => Some(Self::A2a),
            "mcp" => Some(Self::Mcp),
            "openai" => Some(Self::OpenAi),
            "anthropic" => Some(Self::Anthropic),
            "manifest" => Some(Self::Manifest),
            _ => None,
        }
    }
}

impl fmt::Display for InputFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Capability effect lattice for manifest policies.
///
/// Ordered as a bounded partial-order lattice:
///
/// ```text
///         admin
///        /     \
///      exec   network
///        \     /
///         write
///           |
///         read
/// ```
///
/// Moving from `exec` to `network` (or vice versa) introduces an incomparable
/// capability class and is treated as a capability widening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EffectLevel {
    /// Read-only access with no side effects.
    Read,
    /// Local state modification without arbitrary process execution or egress.
    Write,
    /// Process or command execution capability.
    Exec,
    /// Outbound or external network capability.
    Network,
    /// Full administrative authority (dominates all lower effects).
    Admin,
}

impl EffectLevel {
    /// Returns the canonical lowercase string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Exec => "exec",
            Self::Network => "network",
            Self::Admin => "admin",
        }
    }

    /// Parses an effect level name.
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            "exec" => Some(Self::Exec),
            "network" => Some(Self::Network),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Returns `true` if `self` is dominated by (less than or equal to) `other`
    /// in the capability effect lattice.
    #[must_use]
    pub const fn is_at_most(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::Read, _)
                | (
                    Self::Write,
                    Self::Write | Self::Exec | Self::Network | Self::Admin
                )
                | (Self::Exec, Self::Exec | Self::Admin)
                | (Self::Network, Self::Network | Self::Admin)
                | (Self::Admin, Self::Admin)
        )
    }

    /// Returns `true` if this effect level is above `read`.
    #[must_use]
    pub const fn is_elevated(self) -> bool {
        !matches!(self, Self::Read)
    }
}

impl fmt::Display for EffectLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Human-approval policy level in a capability manifest.
///
/// Ordered from strictest (`Deny`) to most permissive (`Auto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ApprovalLevel {
    /// Tool execution is denied.
    Deny,
    /// Tool execution requires explicit human confirmation.
    Confirm,
    /// Tool executes automatically without confirmation.
    Auto,
}

impl ApprovalLevel {
    /// Returns the canonical lowercase string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Confirm => "confirm",
            Self::Auto => "auto",
        }
    }

    /// Parses an approval level name.
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "deny" => Some(Self::Deny),
            "confirm" => Some(Self::Confirm),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

impl fmt::Display for ApprovalLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// MCP `ToolAnnotations` hints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpAnnotations {
    /// Optional human-readable display title.
    pub title: Option<String>,
    /// Hint indicating the tool does not modify its environment.
    pub read_only_hint: Option<bool>,
    /// Hint indicating the tool may perform destructive updates.
    pub destructive_hint: Option<bool>,
    /// Hint indicating repeated calls with identical args have no extra effect.
    pub idempotent_hint: Option<bool>,
    /// Hint indicating the tool interacts with external/open-world entities.
    pub open_world_hint: Option<bool>,
    /// Additional unmodeled annotation keys preserved fail-closed.
    pub extra: BTreeMap<String, JsonValue>,
}

impl McpAnnotations {
    /// Returns `true` if no annotation fields are populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.read_only_hint.is_none()
            && self.destructive_hint.is_none()
            && self.idempotent_hint.is_none()
            && self.open_world_hint.is_none()
            && self.extra.is_empty()
    }

    /// Converts annotations to a canonical [`JsonValue::Object`].
    #[must_use]
    pub fn to_canonical_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        if let Some(title) = &self.title {
            map.insert(String::from("title"), JsonValue::String(title.clone()));
        }
        if let Some(v) = self.read_only_hint {
            map.insert(String::from("readOnlyHint"), JsonValue::Bool(v));
        }
        if let Some(v) = self.destructive_hint {
            map.insert(String::from("destructiveHint"), JsonValue::Bool(v));
        }
        if let Some(v) = self.idempotent_hint {
            map.insert(String::from("idempotentHint"), JsonValue::Bool(v));
        }
        if let Some(v) = self.open_world_hint {
            map.insert(String::from("openWorldHint"), JsonValue::Bool(v));
        }
        for (k, v) in &self.extra {
            map.insert(k.clone(), v.clone());
        }
        JsonValue::Object(map)
    }

    /// Parses annotations from a JSON object value.
    ///
    /// # Errors
    /// Returns [`Error::Schema`] if `value` is not an object or any known hint
    /// has an unexpected JSON type.
    pub fn from_json_value(value: &JsonValue) -> Result<Self> {
        let Some(obj) = value.as_object() else {
            return Err(Error::Schema(String::from(
                "MCP `annotations` must be a JSON object",
            )));
        };
        let mut ann = Self::default();
        if let Some(v) = obj.get("title")
            && !matches!(v, JsonValue::Null)
        {
            let Some(s) = v.as_str() else {
                return Err(Error::Schema(String::from(
                    "MCP `annotations.title` must be a string",
                )));
            };
            ann.title = Some(s.to_owned());
        }
        ann.read_only_hint = parse_optional_bool(obj, "readOnlyHint")?;
        ann.destructive_hint = parse_optional_bool(obj, "destructiveHint")?;
        ann.idempotent_hint = parse_optional_bool(obj, "idempotentHint")?;
        ann.open_world_hint = parse_optional_bool(obj, "openWorldHint")?;
        for (k, v) in obj {
            if !matches!(
                k.as_str(),
                "title" | "readOnlyHint" | "destructiveHint" | "idempotentHint" | "openWorldHint"
            ) {
                ann.extra.insert(k.clone(), v.clone());
            }
        }
        Ok(ann)
    }
}

fn parse_optional_bool(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<bool>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(Error::Schema(format!(
            "MCP `annotations.{key}` must be a boolean"
        ))),
    }
}

/// Declarative capability/policy manifest metadata for a tool.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestPolicy {
    /// Capability effect tier.
    pub effect: Option<EffectLevel>,
    /// Execution approval policy.
    pub approval: Option<ApprovalLevel>,
    /// Granted authorization scopes (deduplicated, sorted).
    pub scopes: BTreeSet<String>,
    /// Permitted filesystem path patterns (deduplicated, sorted).
    pub paths: BTreeSet<String>,
    /// Permitted outbound network egress targets/patterns (deduplicated, sorted).
    pub egress: BTreeSet<String>,
    /// Optional byte limit per invocation.
    pub max_bytes: Option<u64>,
    /// Optional call-count limit.
    pub max_calls: Option<u64>,
}

impl ManifestPolicy {
    /// Returns `true` if no policy fields are populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.effect.is_none()
            && self.approval.is_none()
            && self.scopes.is_empty()
            && self.paths.is_empty()
            && self.egress.is_empty()
            && self.max_bytes.is_none()
            && self.max_calls.is_none()
    }

    /// Converts the policy into a canonical [`JsonValue::Object`].
    #[must_use]
    pub fn to_canonical_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        if let Some(effect) = self.effect {
            map.insert(
                String::from("effect"),
                JsonValue::String(effect.as_str().to_owned()),
            );
        }
        if let Some(approval) = self.approval {
            map.insert(
                String::from("approval"),
                JsonValue::String(approval.as_str().to_owned()),
            );
        }
        if !self.scopes.is_empty() {
            map.insert(
                String::from("scopes"),
                JsonValue::Array(self.scopes.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        if !self.paths.is_empty() {
            map.insert(
                String::from("paths"),
                JsonValue::Array(self.paths.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        if !self.egress.is_empty() {
            map.insert(
                String::from("egress"),
                JsonValue::Array(self.egress.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        if let Some(max_bytes) = self.max_bytes {
            map.insert(
                String::from("max_bytes"),
                JsonValue::Number(JsonNumber::Int(i128::from(max_bytes))),
            );
        }
        if let Some(max_calls) = self.max_calls {
            map.insert(
                String::from("max_calls"),
                JsonValue::Number(JsonNumber::Int(i128::from(max_calls))),
            );
        }
        JsonValue::Object(map)
    }

    /// Reconstructs a [`ManifestPolicy`] from a canonical JSON object.
    ///
    /// # Errors
    /// Returns [`Error::Schema`] if fields have invalid types or values.
    pub fn from_json_value(value: &JsonValue) -> Result<Self> {
        let Some(obj) = value.as_object() else {
            return Err(Error::Schema(String::from(
                "canonical `policy` must be a JSON object",
            )));
        };
        let mut policy = Self::default();
        if let Some(v) = obj.get("effect") {
            let s = v
                .as_str()
                .ok_or_else(|| Error::Schema(String::from("`policy.effect` must be a string")))?;
            policy.effect =
                Some(EffectLevel::parse_name(s).ok_or_else(|| {
                    Error::Schema(format!("invalid `policy.effect` value `{s}`"))
                })?);
        }
        if let Some(v) = obj.get("approval") {
            let s = v
                .as_str()
                .ok_or_else(|| Error::Schema(String::from("`policy.approval` must be a string")))?;
            policy.approval =
                Some(ApprovalLevel::parse_name(s).ok_or_else(|| {
                    Error::Schema(format!("invalid `policy.approval` value `{s}`"))
                })?);
        }
        policy.scopes = parse_json_string_set(obj, "scopes")?;
        policy.paths = parse_json_string_set(obj, "paths")?;
        policy.egress = parse_json_string_set(obj, "egress")?;
        policy.max_bytes = parse_json_optional_u64(obj, "max_bytes")?;
        policy.max_calls = parse_json_optional_u64(obj, "max_calls")?;
        Ok(policy)
    }
}

fn parse_json_string_set(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<BTreeSet<String>> {
    let mut set = BTreeSet::new();
    let Some(val) = obj.get(key) else {
        return Ok(set);
    };
    let Some(arr) = val.as_array() else {
        return Err(Error::Schema(format!(
            "`policy.{key}` must be an array of strings"
        )));
    };
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(Error::Schema(format!(
                "`policy.{key}` entries must be strings"
            )));
        };
        set.insert(s.to_owned());
    }
    Ok(set)
}

fn parse_json_optional_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<u64>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| Error::Schema(format!("`policy.{key}` must be a non-negative integer"))),
        Some(_) => Err(Error::Schema(format!(
            "`policy.{key}` must be a non-negative integer"
        ))),
    }
}

/// Canonical, format-normalized definition of a single tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSpec {
    /// Unique tool name within its catalog.
    pub name: String,
    /// Optional top-level human-readable tool title (MCP 2026-07-28 `title`).
    pub title: Option<String>,
    /// Optional natural-language tool description.
    pub description: Option<String>,
    /// Optional canonicalized JSON Schema for tool input parameters.
    pub input_schema: Option<JsonValue>,
    /// Optional canonicalized JSON Schema for structured tool output (MCP `outputSchema`).
    pub output_schema: Option<JsonValue>,
    /// Optional OpenAI strict-mode schema flag (`function.strict`).
    pub strict: Option<bool>,
    /// Optional MCP tool annotations.
    pub annotations: Option<McpAnnotations>,
    /// Optional capability manifest policy.
    pub policy: Option<ManifestPolicy>,
    /// Additional tool-level fields preserved fail-closed (`_meta`, `execution`, `icons`, etc.).
    pub extra_metadata: BTreeMap<String, JsonValue>,
}

impl ToolSpec {
    /// Converts this tool definition into a canonical, key-sorted [`JsonValue::Object`].
    #[must_use]
    pub fn to_canonical_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(String::from("name"), JsonValue::String(self.name.clone()));
        if let Some(title) = &self.title {
            map.insert(String::from("title"), JsonValue::String(title.clone()));
        }
        if let Some(desc) = &self.description {
            map.insert(String::from("description"), JsonValue::String(desc.clone()));
        }
        if let Some(schema) = &self.input_schema {
            map.insert(
                String::from("inputSchema"),
                canonicalize_schema(schema.clone()),
            );
        }
        if let Some(out_schema) = &self.output_schema {
            map.insert(
                String::from("outputSchema"),
                canonicalize_schema(out_schema.clone()),
            );
        }
        if let Some(strict) = self.strict {
            map.insert(String::from("strict"), JsonValue::Bool(strict));
        }
        if let Some(ann) = &self.annotations
            && !ann.is_empty()
        {
            map.insert(String::from("annotations"), ann.to_canonical_json_value());
        }
        if let Some(policy) = &self.policy
            && !policy.is_empty()
        {
            map.insert(String::from("policy"), policy.to_canonical_json_value());
        }
        if !self.extra_metadata.is_empty() {
            map.insert(
                String::from("extra"),
                JsonValue::Object(self.extra_metadata.clone()),
            );
        }
        JsonValue::Object(map)
    }

    /// Serializes this tool into compact, deterministic canonical JSON.
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        self.to_canonical_json_value().to_canonical_json()
    }

    /// Parses a tool back from its canonical JSON representation (used for lockfiles).
    ///
    /// # Errors
    /// Returns [`Error::JsonParse`] or [`Error::Schema`] if the canonical JSON is invalid.
    #[allow(
        clippy::too_many_lines,
        reason = "canonical tool JSON parsing validates all MCP/OpenAI fields sequentially"
    )]
    pub fn from_canonical_json(input: &str) -> Result<Self> {
        let value = parse_json(input)?;
        let Some(obj) = value.as_object() else {
            return Err(Error::Schema(String::from(
                "canonical tool entry must be a JSON object",
            )));
        };
        let Some(name) = obj.get("name").and_then(JsonValue::as_str) else {
            return Err(Error::Schema(String::from(
                "canonical tool entry missing string `name`",
            )));
        };
        if name.is_empty() {
            return Err(Error::Schema(String::from(
                "canonical tool `name` cannot be empty",
            )));
        }
        let title = match obj.get("title") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(Error::Schema(String::from(
                    "canonical tool `title` must be a string",
                )));
            }
        };
        let description = match obj.get("description") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(Error::Schema(String::from(
                    "canonical tool `description` must be a string",
                )));
            }
        };
        let input_schema = match obj.get("inputSchema") {
            None | Some(JsonValue::Null) => None,
            Some(v @ JsonValue::Object(_)) => Some(canonicalize_schema(v.clone())),
            Some(_) => {
                return Err(Error::Schema(String::from(
                    "canonical tool `inputSchema` must be a JSON object",
                )));
            }
        };
        let output_schema = match obj.get("outputSchema") {
            None | Some(JsonValue::Null) => None,
            Some(v @ JsonValue::Object(_)) => Some(canonicalize_schema(v.clone())),
            Some(_) => {
                return Err(Error::Schema(String::from(
                    "canonical tool `outputSchema` must be a JSON object",
                )));
            }
        };
        let strict = match obj.get("strict") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Bool(b)) => Some(*b),
            Some(_) => {
                return Err(Error::Schema(String::from(
                    "canonical tool `strict` must be a boolean",
                )));
            }
        };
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
        let policy = match obj.get("policy") {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                let parsed = ManifestPolicy::from_json_value(v)?;
                if parsed.is_empty() {
                    None
                } else {
                    Some(parsed)
                }
            }
        };
        let extra_metadata = match obj.get("extra") {
            None | Some(JsonValue::Null) => BTreeMap::new(),
            Some(JsonValue::Object(map)) => map.clone(),
            Some(_) => {
                return Err(Error::Schema(String::from(
                    "canonical tool `extra` must be a JSON object",
                )));
            }
        };
        Ok(Self {
            name: name.to_owned(),
            title,
            description,
            input_schema,
            output_schema,
            strict,
            annotations,
            policy,
            extra_metadata,
        })
    }

    /// Computes the canonical, key-order-independent SHA-256 digest of this tool.
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        let canonical = self.to_canonical_json();
        let mut hasher = Sha256::new();
        hasher.update(canonical.as_bytes());
        hasher.finalize_hex()
    }
}

/// Canonicalized collection of tools parsed from a snapshot or manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    /// Detected or explicitly selected source format.
    pub format: InputFormat,
    /// Card-wide A2A fields, including defaults inherited by skills.
    pub agent_card: Option<JsonValue>,
    /// Tools keyed by unique tool name (A2A skill ID) in lexicographic order.
    pub tools: BTreeMap<String, ToolSpec>,
}

impl Catalog {
    /// Computes the canonical, order-independent SHA-256 digest for the entire catalog.
    #[must_use]
    pub fn catalog_sha256_hex(&self) -> String {
        let digests: Vec<(&str, String)> = self
            .tools
            .iter()
            .map(|(name, tool)| (name.as_str(), tool.sha256_hex()))
            .collect();
        let tools = compute_catalog_digest(digests.iter().map(|(n, d)| (*n, d.as_str())));
        crate::a2a::bind_card(self.agent_card.as_ref(), tools)
    }
}

/// Computes the canonical catalog SHA-256 digest from sorted `(name, sha256)` pairs.
#[must_use]
pub fn compute_catalog_digest<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut sorted: Vec<(&str, &str)> = entries.into_iter().collect();
    sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let mut hasher = Sha256::new();
    hasher.update(b"scopedrift-catalog-v1\n");
    for (name, digest) in sorted {
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(digest.as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize_hex()
}

/// Canonicalizes a JSON Schema value so semantically order-independent fields
/// (`required`, `enum`, union `type` arrays, object keys) are normalized.
///
/// Everything that is no schema is kept verbatim, such as `const`, `default`, the
/// members of `enum` and the value of an unknown keyword: array order inside it is
/// significant.
#[must_use]
pub fn canonicalize_schema(value: JsonValue) -> JsonValue {
    match value {
        JsonValue::Object(map) => JsonValue::Object(
            map.into_iter()
                .map(|(key, val)| {
                    let normalized = canonicalize_keyword(&key, val);
                    (key, normalized)
                })
                .collect(),
        ),
        other => other,
    }
}

fn canonicalize_keyword(key: &str, value: JsonValue) -> JsonValue {
    use KeywordShape::{Dependencies, Schema, SchemaArray, SchemaMap, SchemaOrArray};
    match (keyword_shape(key), value) {
        (_, JsonValue::Array(items))
            if matches!(key, "required" | "type") && items.iter().all(|x| x.as_str().is_some()) =>
        {
            let set: BTreeSet<String> = items
                .into_iter()
                .filter_map(|item| match item {
                    JsonValue::String(s) => Some(s),
                    _ => None,
                })
                .collect();
            JsonValue::Array(set.into_iter().map(JsonValue::String).collect())
        }
        (_, JsonValue::Array(items)) if key == "enum" => {
            let keyed: BTreeMap<String, JsonValue> = items
                .into_iter()
                .map(|item| (item.to_canonical_json(), item))
                .collect();
            JsonValue::Array(keyed.into_values().collect())
        }
        (Schema | SchemaOrArray, sub @ JsonValue::Object(_)) => canonicalize_schema(sub),
        (SchemaArray | SchemaOrArray, JsonValue::Array(items)) => {
            JsonValue::Array(items.into_iter().map(canonicalize_schema).collect())
        }
        // These map names chosen by the author to schemas, so a property that
        // happens to be called `enum` or `const` is still a schema.
        (SchemaMap | Dependencies, JsonValue::Object(map)) => JsonValue::Object(
            map.into_iter()
                .map(|(name, sub)| (name, canonicalize_schema(sub)))
                .collect(),
        ),
        (_, data) => data,
    }
}
