//! Compare a card as one contract. Even a skill's effective modes can depend
//! on the header, so approvals bind the whole card digest.

use std::collections::{BTreeMap, BTreeSet};

use super::{Finding, FindingKind, make_finding};
use crate::a2a::{FLAGS, skill_fields};
use crate::heuristic::{scan_json_value_delta, scan_new_description};
use crate::json::JsonValue;
use crate::model::{Catalog, ToolSpec};
use crate::path::escape_segment;

use FindingKind::{
    CapabilityWidened, ChangedNeutral, DescriptionDrift, Narrowed, SuspiciousDescription,
};

type Fields = BTreeMap<String, JsonValue>;

struct Changes<'a> {
    tool: &'a str,
    prefix: String,
    before_sha: &'a str,
    after_sha: &'a str,
    findings: &'a mut Vec<Finding>,
}

impl Changes<'_> {
    fn push(
        &mut self,
        kind: FindingKind,
        key: &str,
        message: &str,
        old: Option<&JsonValue>,
        new: Option<&JsonValue>,
    ) {
        let path = if key.is_empty() {
            self.prefix.clone()
        } else if self.prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{key}", self.prefix)
        };
        self.findings.push(make_finding(
            self.tool,
            kind,
            path,
            message,
            old.map(JsonValue::to_canonical_json),
            new.map(JsonValue::to_canonical_json),
            Some(self.before_sha.to_owned()),
            Some(self.after_sha.to_owned()),
        ));
    }

    fn scan(&mut self, key: &str, old: Option<&JsonValue>, new: Option<&JsonValue>) -> bool {
        let Some(value) = new else { return false };
        let reasons = scan_json_value_delta(old, value);
        if reasons.is_empty() {
            return false;
        }
        self.push(
            SuspiciousDescription,
            key,
            &format!("suspicious A2A text: {}", reasons.join("; ")),
            None,
            None,
        );
        true
    }

    fn field(&mut self, key: &str, old: Option<&JsonValue>, new: Option<&JsonValue>) {
        if old == new {
            return;
        }
        let path = escape_segment(key);
        if matches!(key, "authentication" | "securitySchemes" | "security") {
            self.auth(key, old, new);
            return;
        }
        let suspicious = self.scan(&path, old, new);
        let (kind, message) = match key {
            "description" | "name" | "tags" | "examples" => {
                if suspicious {
                    return;
                }
                (DescriptionDrift, "A2A descriptive text changed")
            }
            "version" | "documentationUrl" | "provider" => (ChangedNeutral, "A2A metadata changed"),
            "url" => (
                CapabilityWidened,
                "A2A endpoint URL changed (routing target changed)",
            ),
            "defaultInputModes" | "defaultOutputModes" => modes(old, new),
            _ => (
                CapabilityWidened,
                "unmodeled A2A field changed (fail-closed)",
            ),
        };
        self.push(kind, &path, message, old, new);
    }

    fn auth(&mut self, key: &str, old: Option<&JsonValue>, new: Option<&JsonValue>) {
        // Never copy legacy credential values into reports.
        let (kind, message) = if old == new {
            (
                ChangedNeutral,
                "equivalent A2A authentication declaration changed",
            )
        } else if auth_strengthened(key, old, new) {
            (Narrowed, "A2A authentication requirements strengthened")
        } else {
            (
                CapabilityWidened,
                "A2A authentication removed, weakened or changed without a proven restriction",
            )
        };
        self.push(kind, key, message, None, None);
    }

    fn capabilities(&mut self, old: Option<&JsonValue>, new: Option<&JsonValue>) {
        let empty = Fields::new();
        let left = old.and_then(JsonValue::as_object).unwrap_or(&empty);
        let right = new.and_then(JsonValue::as_object).unwrap_or(&empty);
        if left == right {
            self.push(
                ChangedNeutral,
                "capabilities",
                "empty capabilities object changed",
                old,
                new,
            );
        }
        for key in keys(left, right) {
            let (a, b) = (left.get(key), right.get(key));
            if a == b {
                continue;
            }
            let path = format!("capabilities.{}", escape_segment(key));
            self.scan(&path, a, b);
            let (kind, message) = if FLAGS.contains(&key) {
                match (
                    a.and_then(JsonValue::as_bool).unwrap_or(false),
                    b.and_then(JsonValue::as_bool).unwrap_or(false),
                ) {
                    (false, true) => (CapabilityWidened, "A2A capability enabled"),
                    (true, false) => (Narrowed, "A2A capability disabled"),
                    _ => (ChangedNeutral, "disabled capability declaration changed"),
                }
            } else if key == "extensions" {
                match set_change(a, b) {
                    CapabilityWidened => (CapabilityWidened, "A2A extension added or modified"),
                    Narrowed => (Narrowed, "A2A extension removed"),
                    _ => (ChangedNeutral, "extension declaration changed"),
                }
            } else {
                (
                    CapabilityWidened,
                    "unmodeled A2A capability changed (fail-closed)",
                )
            };
            self.push(kind, &path, message, a, b);
        }
    }
}

fn keys<'a>(left: &'a Fields, right: &'a Fields) -> BTreeSet<&'a str> {
    left.keys()
        .chain(right.keys())
        .map(String::as_str)
        .collect()
}

fn entries(value: Option<&JsonValue>) -> &[JsonValue] {
    value.and_then(JsonValue::as_array).unwrap_or_default()
}

fn set_change(old: Option<&JsonValue>, new: Option<&JsonValue>) -> FindingKind {
    let canonical = |v| {
        entries(v)
            .iter()
            .map(JsonValue::to_canonical_json)
            .collect::<BTreeSet<_>>()
    };
    let (before, after) = (canonical(old), canonical(new));
    if !after.is_subset(&before) {
        CapabilityWidened
    } else if before == after {
        ChangedNeutral
    } else {
        Narrowed
    }
}

fn modes(old: Option<&JsonValue>, new: Option<&JsonValue>) -> (FindingKind, &'static str) {
    if old.is_some() && new.is_none() {
        return (
            CapabilityWidened,
            "A2A mode restriction removed without a declared default",
        );
    }
    match set_change(old, new) {
        CapabilityWidened => (CapabilityWidened, "A2A modes expanded"),
        Narrowed => (Narrowed, "A2A modes restricted"),
        _ => (ChangedNeutral, "equivalent A2A mode declaration changed"),
    }
}

fn authenticated(name: &str) -> bool {
    !matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "" | "none" | "anonymous" | "unauthenticated" | "noauth" | "null"
    )
}

// Alternatives are OR, the scheme names inside each alternative are AND.
// A new alternative must imply at least one previous alternative, scopes included.
fn implies(new: &Fields, old: &Fields) -> bool {
    old.iter().all(|(scheme, scopes)| {
        new.get(scheme).is_some_and(|required| {
            entries(Some(scopes))
                .iter()
                .all(|scope| entries(Some(required)).contains(scope))
        })
    })
}

fn auth_strengthened(key: &str, old: Option<&JsonValue>, new: Option<&JsonValue>) -> bool {
    let Some(new) = new else { return false };
    match key {
        "security" => {
            let options = entries(Some(new));
            !options.is_empty()
                && options.iter().all(|option| {
                    let Some(req) = option.as_object() else {
                        return false;
                    };
                    !req.is_empty()
                        && req.keys().all(|name| authenticated(name))
                        && (entries(old).is_empty()
                            || entries(old)
                                .iter()
                                .filter_map(JsonValue::as_object)
                                .any(|prev| implies(req, prev)))
                })
        }
        "authentication" => {
            let schemes = entries(new.get("schemes"));
            old.is_none_or(|auth| {
                auth.as_object().is_some_and(Fields::is_empty)
                    || auth
                        .get("schemes")
                        .is_some_and(|values| entries(Some(values)).is_empty())
            }) && !schemes.is_empty()
                && schemes
                    .iter()
                    .all(|s| s.as_str().is_some_and(authenticated))
        }
        "securitySchemes" => {
            old.is_none_or(|v| v.as_object().is_some_and(Fields::is_empty))
                && new.as_object().is_some_and(|schemes| {
                    !schemes.is_empty()
                        && schemes.iter().all(|(name, scheme)| {
                            authenticated(name)
                                && scheme
                                    .get("type")
                                    .and_then(JsonValue::as_str)
                                    .is_some_and(authenticated)
                                && scheme
                                    .get("scheme")
                                    .is_none_or(|s| s.as_str().is_some_and(authenticated))
                        })
                })
        }
        _ => false,
    }
}

fn compare_skill(
    ctx: &mut Changes<'_>,
    old: Option<&ToolSpec>,
    new: Option<&ToolSpec>,
    left: &Fields,
    right: &Fields,
) {
    let Some(new) = new else {
        ctx.push(Narrowed, "", "A2A skill removed", None, None);
        return;
    };
    let after = skill_fields(new);
    let Some(old) = old else {
        ctx.push(CapabilityWidened, "", "new A2A skill added", None, None);
        let reasons = scan_new_description(&new.name);
        if !reasons.is_empty() {
            ctx.push(SuspiciousDescription, "id", &reasons.join("; "), None, None);
        }
        for (key, value) in &after {
            if !matches!(
                key.as_str(),
                "authentication" | "securitySchemes" | "security"
            ) {
                ctx.scan(&escape_segment(key), None, Some(value));
            }
        }
        return;
    };
    let before = skill_fields(old);
    for key in keys(&before, &after) {
        let (a, b) = (before.get(key), after.get(key));
        if a == b {
            continue;
        }
        if matches!(key, "inputModes" | "outputModes") {
            let default = if key == "inputModes" {
                "defaultInputModes"
            } else {
                "defaultOutputModes"
            };
            let (kind, message) = modes(
                a.or_else(|| left.get(default)),
                b.or_else(|| right.get(default)),
            );
            ctx.push(kind, key, message, a, b);
        } else if key == "security" {
            ctx.auth(
                key,
                a.or_else(|| left.get(key)),
                b.or_else(|| right.get(key)),
            );
        } else {
            ctx.field(key, a, b);
        }
    }
}

pub(super) fn compare(
    before: &Catalog,
    after: &Catalog,
    before_sha: &str,
    after_sha: &str,
    findings: &mut Vec<Finding>,
) {
    let mut ctx = Changes {
        tool: "@agent",
        prefix: String::new(),
        before_sha,
        after_sha,
        findings,
    };
    let (Some(left), Some(right)) = (
        before.agent_card.as_ref().and_then(JsonValue::as_object),
        after.agent_card.as_ref().and_then(JsonValue::as_object),
    ) else {
        ctx.push(
            CapabilityWidened,
            "format",
            "A2A contract replaced with a different catalog format",
            None,
            None,
        );
        return;
    };
    for key in keys(left, right) {
        let (a, b) = (left.get(key), right.get(key));
        if key == "capabilities" && a != b {
            ctx.capabilities(a, b);
        } else {
            ctx.field(key, a, b);
        }
    }
    let ids: BTreeSet<_> = before.tools.keys().chain(after.tools.keys()).collect();
    for id in ids {
        let (a, b) = (before.tools.get(id), after.tools.get(id));
        if a != b {
            ctx.tool = id;
            ctx.prefix = format!("skills.{}", escape_segment(id));
            compare_skill(&mut ctx, a, b, left, right);
        }
    }
}
