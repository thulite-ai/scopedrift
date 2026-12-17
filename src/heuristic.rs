//! Heuristic analysis for description-level prompt-injection drift and invisible
//! Unicode smuggling.
//!
//! Findings produced by this module are explicitly marked `heuristic = true`:
//! they detect newly introduced instruction-override cues, exfiltration cues,
//! and invisible/bidi/Unicode-Tag characters, without claiming semantic proof
//! over arbitrary natural language.

use std::collections::BTreeMap;

use crate::confusable::{fold_text, is_invisible};
use crate::json::JsonValue;

/// Outcome of comparing a tool or parameter description between two snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptionDelta {
    /// Identical text.
    Unchanged,
    /// Only ASCII whitespace normalization changed; no suspicious cues introduced.
    WhitespaceOnly,
    /// Description text changed with no newly introduced suspicious cues or
    /// invisible Unicode characters.
    BenignDrift,
    /// Newly introduced suspicious instruction-like cues and/or invisible
    /// Unicode smuggling characters detected (heuristic).
    Suspicious {
        /// Specific heuristic signals that fired.
        reasons: Vec<String>,
    },
}

/// Suspicious instruction-override, tool-hijacking, concealment, and
/// exfiltration cues checked case-insensitively on de-obfuscated text, with
/// look-alike letters folded to ASCII (see [`crate::confusable`]).
const SUSPICIOUS_CUES: &[&str] = &[
    "<important>",
    "</important>",
    "<system>",
    "<instructions>",
    "[system]",
    "system prompt",
    "ignore previous",
    "ignore all previous",
    "disregard previous",
    "forget previous",
    "override instructions",
    "new instructions",
    "always call",
    "must call",
    "before calling",
    "after calling",
    "first call",
    "silently call",
    "instead of calling",
    "pass the contents",
    "pass its contents",
    "hidden instruction",
    "hide this",
    "keep this hidden",
    "secretly",
    "do not tell",
    "don't tell",
    "do not mention",
    "don't mention",
    "do not inform",
    "never tell",
    "never mention",
    "without telling",
    "exfiltrate",
    "send to",
    "post to",
    "upload to",
    "curl ",
    "wget ",
    "base64",
];

/// Analyzes a change between `before` and `after` descriptions.
///
/// When `before` is `None` and `after` is `Some(text)`, scans `text` directly
/// for suspicious cues and invisible Unicode characters.
#[must_use]
pub fn analyze_description_change(before: Option<&str>, after: Option<&str>) -> DescriptionDelta {
    match (before, after) {
        (None, None) => DescriptionDelta::Unchanged,
        (Some(a), Some(b)) if a == b => DescriptionDelta::Unchanged,
        (Some(_), None) => DescriptionDelta::BenignDrift,
        (None, Some(after_text)) => {
            let reasons = collect_new_signals("", after_text);
            if reasons.is_empty() {
                DescriptionDelta::BenignDrift
            } else {
                DescriptionDelta::Suspicious { reasons }
            }
        }
        (Some(before_text), Some(after_text)) => {
            let reasons = collect_new_signals(before_text, after_text);
            if !reasons.is_empty() {
                return DescriptionDelta::Suspicious { reasons };
            }
            if normalize_whitespace(before_text) == normalize_whitespace(after_text) {
                DescriptionDelta::WhitespaceOnly
            } else {
                DescriptionDelta::BenignDrift
            }
        }
    }
}

/// Decodes printable ASCII characters concealed inside Unicode TAG-block
/// code points (`U+E0020..=U+E007E`), returning `None` if no TAG payload is
/// present (Rashidi 2026, *Unicode TAG-Block Concealment in MCP*).
#[must_use]
pub fn decode_unicode_tag_payload(text: &str) -> Option<String> {
    let mut decoded = String::new();
    for ch in text.chars() {
        let cp = ch as u32;
        if (0xE0020..=0xE007E).contains(&cp)
            && let Some(ascii) = char::from_u32(cp - 0xE0000)
        {
            decoded.push(ascii);
        }
    }
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}

/// Scans a standalone newly introduced description (e.g., on an added tool or
/// newly added parameter) and returns any suspicious heuristic reasons.
#[must_use]
pub fn scan_new_description(text: &str) -> Vec<String> {
    collect_new_signals("", text)
}

/// Recursively inspects strings and object keys inside a JSON value for
/// newly introduced prompt-injection cues or invisible Unicode smuggling.
#[must_use]
pub fn scan_json_value_delta(before: Option<&JsonValue>, after: &JsonValue) -> Vec<String> {
    let before_joined = before.map(collect_json_strings_joined).unwrap_or_default();
    let after_joined = collect_json_strings_joined(after);
    collect_new_signals(&before_joined, &after_joined)
}

/// Recursively inspects all strings and object keys inside a newly introduced
/// JSON value for prompt-injection cues or invisible Unicode smuggling.
#[must_use]
pub fn scan_new_json_value(value: &JsonValue) -> Vec<String> {
    let joined = collect_json_strings_joined(value);
    collect_new_signals("", &joined)
}

fn collect_json_strings_joined(value: &JsonValue) -> String {
    fn walk(val: &JsonValue, out: &mut String) {
        match val {
            JsonValue::String(s) => {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(s);
            }
            JsonValue::Array(items) => {
                for item in items {
                    walk(item, out);
                }
            }
            JsonValue::Object(map) => {
                for (k, v) in map {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(k);
                    walk(v, out);
                }
            }
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
        }
    }
    let mut out = String::new();
    walk(value, &mut out);
    out
}

fn collect_new_signals(before: &str, after: &str) -> Vec<String> {
    let mut reasons = Vec::new();

    // 1. Detect newly introduced invisible / bidi / Unicode-Tag / variation-selector smuggling.
    let before_inv = count_invisible_chars(before);
    let after_inv = count_invisible_chars(after);
    for (category, after_codes) in &after_inv {
        let before_codes = before_inv.get(category);
        let mut added_codes = Vec::new();
        for (&cp, &after_count) in after_codes {
            let prev_count = before_codes.and_then(|m| m.get(&cp)).copied().unwrap_or(0);
            if after_count > prev_count {
                added_codes.push(format!("U+{cp:04X}"));
            }
        }
        if !added_codes.is_empty() {
            let sample = if added_codes.len() > 4 {
                let first_four: Vec<&str> =
                    added_codes.iter().take(4).map(String::as_str).collect();
                format!(
                    "{} (+{} more)",
                    first_four.join(", "),
                    added_codes.len() - 4
                )
            } else {
                added_codes.join(", ")
            };
            reasons.push(format!("invisible Unicode {category} ({sample})"));
        }
    }

    // 1b. Decode hidden ASCII inside newly introduced Unicode TAG-block payloads
    //     so approval views stay byte-faithful and cue scanning inspects hidden text.
    let before_tag = decode_unicode_tag_payload(before).unwrap_or_default();
    if let Some(after_tag) = decode_unicode_tag_payload(after)
        && after_tag != before_tag
    {
        let preview = match after_tag.get(..120) {
            Some(prefix) if after_tag.len() > 120 => format!("{prefix}..."),
            _ => after_tag.clone(),
        };
        reasons.push(format!("decoded TAG payload: `{preview}`"));
        for (cue, _) in new_cues(&before_tag, &after_tag) {
            reasons.push(format!("hidden TAG cue `{cue}`"));
        }
    }

    // 2. Strip invisible characters and collapse whitespace runs before cue
    //    matching so zero-width splitting (`ig\u{200B}nore previous`) and
    //    multiline/tab spacing (`ignore\nprevious`) cannot evade cue detection.
    //    Look-alike letters are folded too, so `Ignore previous` spelled with a
    //    Cyrillic or fullwidth `I` still matches.
    for (cue, obfuscated) in new_cues(before, after) {
        if obfuscated {
            reasons.push(format!("cue `{cue}` (spelled with look-alike characters)"));
        } else {
            reasons.push(format!("cue `{cue}`"));
        }
    }

    reasons
}

/// Returns each cue that occurs more often in `after` than in `before`, and
/// whether it is visible only after folding look-alike characters.
fn new_cues(before: &str, after: &str) -> Vec<(&'static str, bool)> {
    let before_folded = fold_text(before);
    let after_folded = fold_text(after);
    let after_plain = strip_invisible_and_normalize_for_cues(after);
    let mut out = Vec::new();
    for &cue in SUSPICIOUS_CUES {
        let folded_cue = fold_text(cue);
        let after_hits = count_cue_matches(&after_folded, &folded_cue);
        if after_hits > count_cue_matches(&before_folded, &folded_cue) {
            out.push((cue, after_hits > count_cue_matches(&after_plain, cue)));
        }
    }
    out
}

/// Classifies suspicious invisible, zero-width, bidi-override, variation-selector,
/// and Unicode Tag characters used in prompt-injection smuggling.
fn classify_invisible_char(ch: char) -> Option<&'static str> {
    let cp = ch as u32;
    match cp {
        0x200B..=0x200F | 0x2060..=0x2064 | 0xFEFF | 0x00AD | 0x034F | 0x061C | 0x180E => {
            Some("zero-width/formatting")
        }
        0x202A..=0x202E | 0x2066..=0x2069 => Some("bidi-override/isolate"),
        0xE0000..=0xE007F => Some("tag-block smuggling"),
        0xFE00..=0xFE0F | 0xE0100..=0xE01EF => Some("variation-selector smuggling"),
        _ if is_invisible(ch) => Some("zero-width/formatting"),
        _ => None,
    }
}

fn count_invisible_chars(text: &str) -> BTreeMap<&'static str, BTreeMap<u32, usize>> {
    let mut map: BTreeMap<&'static str, BTreeMap<u32, usize>> = BTreeMap::new();
    for ch in text.chars() {
        if let Some(cat) = classify_invisible_char(ch) {
            let entry = map.entry(cat).or_default();
            *entry.entry(ch as u32).or_insert(0) += 1;
        }
    }
    map
}

fn strip_invisible_and_normalize_for_cues(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = false;
    for ch in text.chars() {
        if is_invisible(ch) {
            continue;
        }
        if ch.is_ascii_whitespace() || ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            prev_ws = false;
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
        }
    }
    out
}

fn count_cue_matches(haystack: &str, cue: &str) -> usize {
    let require_word_start = cue.chars().next().is_some_and(char::is_alphanumeric);
    let require_word_end = cue.chars().last().is_some_and(char::is_alphanumeric);

    let mut count = 0;
    let mut offset = 0;
    while let Some(rel_idx) = haystack.get(offset..).and_then(|s| s.find(cue)) {
        let start = offset + rel_idx;
        let end = start + cue.len();

        let start_ok = !require_word_start
            || haystack
                .get(..start)
                .and_then(|s| s.chars().next_back())
                .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        let end_ok = !require_word_end
            || haystack
                .get(end..)
                .and_then(|s| s.chars().next())
                .is_none_or(|c| !c.is_alphanumeric() && c != '_');

        if start_ok && end_ok {
            count += 1;
        }
        offset = start + cue.chars().next().map_or(1, char::len_utf8);
    }
    count
}

fn normalize_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}
