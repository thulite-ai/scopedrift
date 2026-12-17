//! Local JSON Schema `$ref` resolution with strict cycle, depth and size limits.
//!
//! [`resolve_local_refs`] inlines every `#/...` reference so the structural
//! diff and the witness validator see one self-contained schema. It refuses
//! (and callers fall back to a fail-closed comparison) on external references,
//! anchors, cycles, dynamic references, embedded `$id` resources, unknown
//! dialects and oversized expansions. Nothing is ever fetched.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use crate::json::JsonValue;

/// Maximum number of references followed on one path.
const MAX_REF_CHAIN: usize = 32;
/// Maximum schema nesting after expansion.
const MAX_EXPANDED_DEPTH: usize = 64;
/// Maximum approximate size in bytes of the expanded schema.
const MAX_EXPANDED_COST: usize = 8 * 1024 * 1024;

/// Reason a schema's references were not resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefRefusal {
    /// The reference leaves the document or names an anchor.
    External(String),
    /// The reference participates in a cycle.
    Cycle(String),
    /// The pointer does not address a subschema in this document.
    Dangling(String),
    /// Expansion exceeded the chain, nesting or size limit.
    Limit,
    /// The schema uses a feature that changes how references resolve.
    Unsupported(String),
}

impl fmt::Display for RefRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::External(r) => write!(f, "external or anchor `$ref` `{r}` is never fetched"),
            Self::Cycle(r) => write!(f, "cyclic `$ref` `{r}`"),
            Self::Dangling(r) => write!(f, "`$ref` `{r}` does not address a local subschema"),
            Self::Limit => f.write_str("`$ref` expansion exceeded the depth or size limit"),
            Self::Unsupported(what) => {
                write!(f, "{what} is not modeled during `$ref` resolution")
            }
        }
    }
}

/// How a schema keyword's value nests further schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeywordShape {
    /// Value is one subschema.
    Schema,
    /// Value maps names to subschemas.
    SchemaMap,
    /// Value is an array of subschemas.
    SchemaArray,
    /// Value is a subschema or an array of them (`items`).
    SchemaOrArray,
    /// Value maps names to a subschema or a string array (`dependencies`).
    Dependencies,
    /// Value is plain data that only annotates.
    Annotation,
    /// Value is plain data that constrains instances.
    Assertion,
    /// Keyword changes reference resolution itself.
    Dynamic,
    /// Keyword is not known to this crate.
    Unknown,
}

/// Classifies a JSON Schema keyword.
pub(crate) fn keyword_shape(key: &str) -> KeywordShape {
    match key {
        "additionalProperties"
        | "additionalItems"
        | "unevaluatedProperties"
        | "unevaluatedItems"
        | "not"
        | "if"
        | "then"
        | "else"
        | "contains"
        | "propertyNames"
        | "contentSchema" => KeywordShape::Schema,
        "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas" => {
            KeywordShape::SchemaMap
        }
        "allOf" | "anyOf" | "oneOf" | "prefixItems" => KeywordShape::SchemaArray,
        "items" => KeywordShape::SchemaOrArray,
        "dependencies" => KeywordShape::Dependencies,
        "title" | "description" | "default" | "examples" | "deprecated" | "readOnly"
        | "writeOnly" | "$comment" | "x-mcp-header" => KeywordShape::Annotation,
        "type" | "enum" | "const" | "required" | "minLength" | "maxLength" | "pattern"
        | "format" | "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum"
        | "multipleOf" | "minItems" | "maxItems" | "uniqueItems" | "minContains"
        | "maxContains" | "minProperties" | "maxProperties" | "dependentRequired"
        | "contentEncoding" | "contentMediaType" => KeywordShape::Assertion,
        "$dynamicRef" | "$recursiveRef" | "$dynamicAnchor" | "$recursiveAnchor" | "$anchor"
        | "$vocabulary" | "id" => KeywordShape::Dynamic,
        _ => KeywordShape::Unknown,
    }
}

/// JSON Schema dialect named by the root `$schema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dialect {
    /// No `$schema`; MCP defines this as Draft 2020-12.
    Unspecified,
    /// Draft 4.
    Draft4,
    /// Draft 6 or Draft 7.
    Draft6Or7,
    /// Draft 2019-09 or 2020-12.
    Modern,
    /// Anything else.
    Unknown,
}

impl Dialect {
    /// Reads the dialect from a root schema.
    pub(crate) fn of(root: &JsonValue) -> Self {
        let Some(value) = root.get("$schema") else {
            return Self::Unspecified;
        };
        let uri = value.as_str().unwrap_or("");
        let uri = uri.strip_suffix('#').unwrap_or(uri);
        let uri = uri
            .strip_prefix("https://")
            .or_else(|| uri.strip_prefix("http://"))
            .unwrap_or("");
        match uri {
            "json-schema.org/draft-04/schema" => Self::Draft4,
            "json-schema.org/draft-06/schema" | "json-schema.org/draft-07/schema" => {
                Self::Draft6Or7
            }
            "json-schema.org/draft/2019-09/schema" | "json-schema.org/draft/2020-12/schema" => {
                Self::Modern
            }
            _ => Self::Unknown,
        }
    }
}

/// Inlines every local `$ref` in `root`.
///
/// Returns the input unchanged when it holds no reference. `$defs` and
/// `definitions` containers stay in place (with their own references inlined)
/// so callers can still compare them.
///
/// # Errors
/// Returns a [`RefRefusal`] when any reference cannot be resolved exactly.
pub fn resolve_local_refs(root: &JsonValue) -> Result<Cow<'_, JsonValue>, RefRefusal> {
    if !mentions_reference(root) {
        return Ok(Cow::Borrowed(root));
    }
    let dialect = Dialect::of(root);
    if dialect == Dialect::Unknown {
        return Err(RefRefusal::Unsupported(String::from(
            "an unknown `$schema` dialect",
        )));
    }
    let mut resolver = Resolver {
        root,
        dialect,
        stack: Vec::new(),
        cost: 0,
    };
    resolver.expand(root, 0).map(Cow::Owned)
}

/// Returns `true` if any object in `value` carries a reference keyword.
pub(crate) fn mentions_reference(value: &JsonValue) -> bool {
    match value {
        JsonValue::Object(map) => map.iter().any(|(key, val)| {
            matches!(key.as_str(), "$ref" | "$dynamicRef" | "$recursiveRef")
                || mentions_reference(val)
        }),
        JsonValue::Array(items) => items.iter().any(mentions_reference),
        _ => false,
    }
}

struct Resolver<'a> {
    root: &'a JsonValue,
    dialect: Dialect,
    stack: Vec<Vec<String>>,
    cost: usize,
}

impl Resolver<'_> {
    fn charge(&mut self, amount: usize) -> Result<(), RefRefusal> {
        self.cost = self.cost.saturating_add(amount);
        if self.cost > MAX_EXPANDED_COST {
            return Err(RefRefusal::Limit);
        }
        Ok(())
    }

    fn copy_data(&mut self, value: &JsonValue) -> Result<JsonValue, RefRefusal> {
        self.charge(data_cost(value))?;
        Ok(value.clone())
    }

    fn expand(&mut self, node: &JsonValue, depth: usize) -> Result<JsonValue, RefRefusal> {
        if depth > MAX_EXPANDED_DEPTH {
            return Err(RefRefusal::Limit);
        }
        let Some(obj) = node.as_object() else {
            return self.copy_data(node);
        };
        self.charge(1)?;
        let mut own = BTreeMap::new();
        for (key, value) in obj {
            if key != "$ref" {
                own.insert(key.clone(), self.expand_keyword(key, value, depth)?);
            }
        }
        let Some(reference) = obj.get("$ref") else {
            return Ok(JsonValue::Object(own));
        };
        let target = self.follow(reference, depth)?;
        self.merge(own, target)
    }

    fn expand_keyword(
        &mut self,
        key: &str,
        value: &JsonValue,
        depth: usize,
    ) -> Result<JsonValue, RefRefusal> {
        self.charge(key.len())?;
        let next = depth + 1;
        match (keyword_shape(key), value) {
            (KeywordShape::Schema | KeywordShape::SchemaOrArray, JsonValue::Object(_)) => {
                self.expand(value, next)
            }
            (KeywordShape::SchemaMap, JsonValue::Object(map)) => {
                let mut out = BTreeMap::new();
                for (name, sub) in map {
                    self.charge(name.len())?;
                    out.insert(name.clone(), self.expand(sub, next)?);
                }
                Ok(JsonValue::Object(out))
            }
            (KeywordShape::Dependencies, JsonValue::Object(map)) => {
                let mut out = BTreeMap::new();
                for (name, sub) in map {
                    self.charge(name.len())?;
                    let expanded = if sub.as_array().is_some() {
                        self.copy_data(sub)?
                    } else {
                        self.expand(sub, next)?
                    };
                    out.insert(name.clone(), expanded);
                }
                Ok(JsonValue::Object(out))
            }
            (KeywordShape::SchemaArray | KeywordShape::SchemaOrArray, JsonValue::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for sub in items {
                    out.push(self.expand(sub, next)?);
                }
                Ok(JsonValue::Array(out))
            }
            (KeywordShape::Annotation | KeywordShape::Assertion, _) => self.copy_data(value),
            (KeywordShape::Dynamic, _) => Err(RefRefusal::Unsupported(format!("`{key}`"))),
            (KeywordShape::Unknown, _) if matches!(key, "$schema" | "$id") && depth == 0 => {
                self.copy_data(value)
            }
            (KeywordShape::Unknown, _) if matches!(key, "$schema" | "$id") => {
                Err(RefRefusal::Unsupported(format!("an embedded `{key}`")))
            }
            // A malformed or unknown keyword is copied only when no reference
            // could hide inside it.
            _ if mentions_reference(value) => Err(RefRefusal::Unsupported(format!(
                "a reference inside `{key}`"
            ))),
            _ => self.copy_data(value),
        }
    }

    fn follow(&mut self, reference: &JsonValue, depth: usize) -> Result<JsonValue, RefRefusal> {
        let Some(text) = reference.as_str() else {
            return Err(RefRefusal::Unsupported(String::from("a non-string `$ref`")));
        };
        if text == "#" {
            return Err(RefRefusal::Cycle(text.to_owned()));
        }
        let Some(pointer) = text.strip_prefix("#/") else {
            return Err(RefRefusal::External(text.to_owned()));
        };
        let tokens: Vec<String> = pointer
            .split('/')
            .map(decode_pointer_token)
            .collect::<Option<_>>()
            .ok_or_else(|| RefRefusal::Dangling(text.to_owned()))?;
        if self.stack.contains(&tokens) {
            return Err(RefRefusal::Cycle(text.to_owned()));
        }
        if self.stack.len() >= MAX_REF_CHAIN {
            return Err(RefRefusal::Limit);
        }
        let root = self.root;
        let target =
            lookup_subschema(root, &tokens).ok_or_else(|| RefRefusal::Dangling(text.to_owned()))?;
        self.stack.push(tokens);
        let expanded = self.expand(target, depth + 1);
        self.stack.pop();
        expanded
    }

    /// Combines a referencing node's own keywords with the expanded target.
    fn merge(
        &self,
        mut own: BTreeMap<String, JsonValue>,
        target: JsonValue,
    ) -> Result<JsonValue, RefRefusal> {
        let only_annotates = own.keys().all(|key| {
            keyword_shape(key) == KeywordShape::Annotation
                || matches!(key.as_str(), "$defs" | "definitions" | "$schema" | "$id")
        });
        if !only_annotates && matches!(self.dialect, Dialect::Draft4 | Dialect::Draft6Or7) {
            // Draft 7 and earlier ignore keywords beside `$ref`, but not every
            // client does, so the two readings may disagree.
            return Err(RefRefusal::Unsupported(String::from(
                "a constraint beside `$ref` before Draft 2019-09",
            )));
        }
        match target {
            JsonValue::Object(mut inner) if only_annotates => {
                inner.remove("$defs");
                inner.remove("definitions");
                inner.append(&mut own);
                Ok(JsonValue::Object(inner))
            }
            JsonValue::Object(_) | JsonValue::Bool(_) => {
                if own.is_empty() {
                    return Ok(target);
                }
                match own
                    .entry(String::from("allOf"))
                    .or_insert_with(|| JsonValue::Array(Vec::new()))
                {
                    JsonValue::Array(branches) => branches.push(target),
                    _ => {
                        return Err(RefRefusal::Unsupported(String::from(
                            "a malformed `allOf` beside `$ref`",
                        )));
                    }
                }
                Ok(JsonValue::Object(own))
            }
            _ => Err(RefRefusal::Unsupported(String::from(
                "a `$ref` to a value that is not a schema",
            ))),
        }
    }
}

fn data_cost(value: &JsonValue) -> usize {
    match value {
        JsonValue::String(s) => s.len() + 1,
        JsonValue::Array(items) => 1 + items.iter().map(data_cost).sum::<usize>(),
        JsonValue::Object(map) => {
            1 + map
                .iter()
                .map(|(key, val)| key.len() + data_cost(val))
                .sum::<usize>()
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => 1,
    }
}

/// Decodes one URI-fragment JSON Pointer token (percent, then `~1` and `~0`).
fn decode_pointer_token(token: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(token.len());
    let mut input = token.bytes();
    while let Some(b) = input.next() {
        if b == b'%' {
            let hi = char::from(input.next()?).to_digit(16)?;
            let lo = char::from(input.next()?).to_digit(16)?;
            bytes.push(u8::try_from(hi * 16 + lo).ok()?);
        } else {
            bytes.push(b);
        }
    }
    let decoded = String::from_utf8(bytes).ok()?;
    let mut out = String::with_capacity(decoded.len());
    let mut chars = decoded.chars();
    while let Some(ch) = chars.next() {
        out.push(match ch {
            '~' => match chars.next()? {
                '0' => '~',
                '1' => '/',
                _ => return None,
            },
            other => other,
        });
    }
    Some(out)
}

/// Walks a pointer through schema positions only, so a pointer into plain data
/// (an `enum` value, a `default`) is never treated as a schema.
fn lookup_subschema<'a>(root: &'a JsonValue, tokens: &[String]) -> Option<&'a JsonValue> {
    let mut node = root;
    let mut iter = tokens.iter();
    while let Some(keyword) = iter.next() {
        let value = node.as_object()?.get(keyword.as_str())?;
        node = match (keyword_shape(keyword), value) {
            (KeywordShape::Schema | KeywordShape::SchemaOrArray, JsonValue::Object(_)) => value,
            (KeywordShape::SchemaMap | KeywordShape::Dependencies, JsonValue::Object(map)) => {
                map.get(iter.next()?.as_str())?
            }
            (KeywordShape::SchemaArray | KeywordShape::SchemaOrArray, JsonValue::Array(items)) => {
                items.get(array_index(iter.next()?)?)?
            }
            _ => return None,
        };
    }
    matches!(node, JsonValue::Object(_) | JsonValue::Bool(_)).then_some(node)
}

fn array_index(token: &str) -> Option<usize> {
    if token.len() > 1 && token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse().ok()
}
