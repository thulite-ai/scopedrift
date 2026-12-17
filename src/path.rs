//! Unambiguous finding-path segments.
//!
//! Finding paths join segments with `.`. Any segment taken from untrusted input
//! (property names, definition names, metadata keys) is escaped in the style of
//! RFC 6901 JSON Pointer, extended with one code for the separator:
//! `~` becomes `~0`, `/` becomes `~1` and `.` becomes `~2`. A literal property
//! `a.properties.b` therefore renders as `a~2properties~2b`, never as the
//! nested path `a.properties.b`.

use std::borrow::Cow;

/// Escapes one path segment.
#[must_use]
pub fn escape_segment(raw: &str) -> Cow<'_, str> {
    if !raw.contains(['~', '/', '.']) {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            '.' => out.push_str("~2"),
            other => out.push(other),
        }
    }
    Cow::Owned(out)
}

/// Splits an escaped path into its literal segments.
///
/// Returns `None` if a `~` is not followed by `0`, `1` or `2`.
#[must_use]
pub fn split_path(path: &str) -> Option<Vec<String>> {
    path.split('.').map(unescape_segment).collect()
}

fn unescape_segment(segment: &str) -> Option<String> {
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars();
    while let Some(ch) = chars.next() {
        if ch != '~' {
            out.push(ch);
            continue;
        }
        out.push(match chars.next()? {
            '0' => '~',
            '1' => '/',
            '2' => '.',
            _ => return None,
        });
    }
    Some(out)
}
