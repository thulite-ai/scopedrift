//! Strict, fuzz-hardened RFC 8259 JSON parser and canonical serializer.
//!
//! Security properties:
//! - Rejects duplicate object keys (checked *after* Unicode escape decoding to
//!   prevent parser-differential key smuggling such as `"a"` vs `"\u0061"`).
//! - Enforces a strict recursion depth limit ([`MAX_JSON_DEPTH`]) to prevent
//!   stack-overflow denial of service on deeply nested inputs.
//! - Rejects lone UTF-16 surrogates, unescaped control characters, trailing
//!   commas, leading zeros, `NaN`/`Infinity`, and trailing tokens.
//! - Keeps the exact value of every number and rejects one it cannot hold.
//! - Stores object members in a [`BTreeMap`] so canonical serialization is
//!   key-order-independent and deterministic.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use crate::confusable::is_invisible;
use crate::error::{Error, Result};

/// Default maximum nesting depth for arrays and objects.
pub const MAX_JSON_DEPTH: usize = 64;

/// A canonical JSON number (exact integer or finite floating-point value).
#[derive(Debug, Clone, Copy)]
pub enum JsonNumber {
    /// Exact signed 128-bit integer.
    Int(i128),
    /// Finite non-integer IEEE 754 double-precision float (never `NaN`, infinite, or `-0.0`).
    Float(f64),
}

impl JsonNumber {
    /// Constructs a canonical `JsonNumber` from a finite `f64`, collapsing
    /// exact integers (including `-0.0`) into [`JsonNumber::Int`].
    #[must_use]
    pub fn from_f64(value: f64) -> Option<Self> {
        if !value.is_finite() {
            return None;
        }
        if value == 0.0 {
            return Some(Self::Int(0));
        }
        // Check if value is an exact integer representable within safe f64 integer range.
        if value.fract() == 0.0
            && (-9_007_199_254_740_992.0..=9_007_199_254_740_992.0).contains(&value)
        {
            #[allow(
                clippy::cast_possible_truncation,
                reason = "value is finite, has zero fractional part, and is within exact f64 integer bounds"
            )]
            return Some(Self::Int(value as i128));
        }
        Some(Self::Float(value))
    }

    /// Returns the number as an `i64` if it is an exact integer in range.
    #[must_use]
    pub fn as_i64(self) -> Option<i64> {
        match self {
            Self::Int(v) => i64::try_from(v).ok(),
            Self::Float(_) => None,
        }
    }

    /// Returns the number as a `u64` if it is an exact non-negative integer in range.
    #[must_use]
    pub fn as_u64(self) -> Option<u64> {
        match self {
            Self::Int(v) => u64::try_from(v).ok(),
            Self::Float(_) => None,
        }
    }

    /// Returns the number as `f64` (may lose precision for very large integers).
    #[must_use]
    #[allow(
        clippy::cast_precision_loss,
        reason = "f64 conversion is explicitly documented as approximate for very large integers"
    )]
    pub fn as_f64(self) -> f64 {
        match self {
            Self::Int(v) => v as f64,
            Self::Float(v) => v,
        }
    }

    /// Compares two JSON numbers numerically.
    #[must_use]
    pub fn cmp_numeric(self, other: Self) -> Ordering {
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => a.cmp(&b),
            (Self::Float(a), Self::Float(b)) => a.total_cmp(&b),
            (Self::Int(a), Self::Float(b)) => compare_int_float(a, b),
            (Self::Float(a), Self::Int(b)) => compare_int_float(b, a).reverse(),
        }
    }
}

/// The digits and the power of ten of a JSON number, without its sign and without zeros at
/// either end: `-12.50e3` gives `125` and `2`. `None` when the power is beyond `i64`.
fn decimal(raw: &str) -> Option<(String, i64)> {
    let raw = raw.trim_start_matches('-');
    let (mantissa, power) = raw.split_once(['e', 'E']).unwrap_or((raw, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all = format!("{whole}{fraction}");
    let digits = all.trim_end_matches('0');
    if digits.is_empty() {
        return Some((String::new(), 0));
    }
    let zeros = i64::try_from(all.len() - digits.len()).ok()?;
    let power = power
        .parse::<i64>()
        .ok()?
        .checked_add(zeros)?
        .checked_sub(i64::try_from(fraction.len()).ok()?)?;
    Some((digits.trim_start_matches('0').to_owned(), power))
}

fn compare_int_float(int_val: i128, float_val: f64) -> Ordering {
    // Compare using floor/ceil when float_val is within i128 range; floats outside
    // i128 range (magnitude >= 2^127) are strictly greater/less than any i128.
    let floor = float_val.floor();
    if floor >= 170_141_183_460_469_231_731_687_303_715_884_105_728.0 {
        return Ordering::Less;
    }
    if floor < -170_141_183_460_469_231_731_687_303_715_884_105_728.0 {
        return Ordering::Greater;
    }
    #[allow(
        clippy::cast_possible_truncation,
        reason = "floor is finite and range-checked to fit in i128"
    )]
    let floor_int = floor as i128;
    match int_val.cmp(&floor_int) {
        Ordering::Less => Ordering::Less,
        Ordering::Greater => Ordering::Greater,
        Ordering::Equal => {
            if float_val.fract() == 0.0 {
                Ordering::Equal
            } else {
                // floor_int < float_val < floor_int + 1
                Ordering::Less
            }
        }
    }
}

impl PartialEq for JsonNumber {
    fn eq(&self, other: &Self) -> bool {
        self.cmp_numeric(*other) == Ordering::Equal
    }
}

impl Eq for JsonNumber {}

impl fmt::Display for JsonNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(v) => write!(f, "{v}"),
            Self::Float(v) => {
                // Normalize -0.0 just in case.
                let normalized = if *v == 0.0 { 0.0 } else { *v };
                write!(f, "{normalized}")
            }
        }
    }
}

/// A parsed JSON value with deterministically ordered object keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean (`true` or `false`).
    Bool(bool),
    /// JSON number.
    Number(JsonNumber),
    /// JSON string.
    String(String),
    /// JSON array.
    Array(Vec<JsonValue>),
    /// JSON object with keys sorted lexicographically.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Returns the inner map if this value is a JSON object.
    #[must_use]
    pub const fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Returns the inner slice if this value is a JSON array.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Returns the inner `&str` if this value is a JSON string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// Returns the inner `bool` if this value is a JSON boolean.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the inner [`JsonNumber`] if this value is a JSON number.
    #[must_use]
    pub const fn as_number(&self) -> Option<JsonNumber> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    /// Looks up a field on a JSON object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        self.as_object().and_then(|map| map.get(key))
    }

    /// Serializes this value into compact, key-sorted canonical JSON.
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out
    }

    /// Writes compact, key-sorted canonical JSON into `out`.
    pub fn write_canonical(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => {
                let _ = write!(out, "{n}");
            }
            Self::String(s) => write_json_string(s, out),
            Self::Array(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (idx, (key, val)) in map.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_json_string(key, out);
                    out.push(':');
                    val.write_canonical(out);
                }
                out.push('}');
            }
        }
    }
}

/// Appends a quoted and RFC 8259-escaped JSON string literal to `out`.
pub fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Returns `true` for characters that can hide or reorder displayed text: `DEL`,
/// C1 controls, line and paragraph separators, bidi controls and every
/// [`is_invisible`] character.
#[must_use]
pub const fn is_display_hazard(ch: char) -> bool {
    matches!(ch as u32, 0x7F..=0x9F | 0x2028 | 0x2029) || is_invisible(ch)
}

/// True if `rest` starts a command that a CI runner obeys anywhere in a log
/// line, such as `##[error]` or `##vso[`. Characters that are not ASCII do not
/// count, since a runner may skip invisible ones.
pub(crate) fn starts_log_command(rest: &str) -> bool {
    rest.strip_prefix('#').is_some_and(|rest| {
        let mut chars = rest.chars().filter(char::is_ascii);
        chars.next() == Some('#') && chars.find(|c| !c.is_ascii_alphabetic()) == Some('[')
    })
}

/// Like [`write_json_string`], but also escapes every [`is_display_hazard`]
/// character so a report cannot be visually reordered or hide text, and the
/// start of a command in a CI log.
///
/// The result parses to the same string. Digests always use
/// [`write_json_string`].
pub fn write_json_string_visible(s: &str, out: &mut String) {
    let mut plain = String::with_capacity(s.len() + 2);
    write_json_string(s, &mut plain);
    out.push_str(&visible_json(&plain));
}

/// Writes a finished JSON document so that a terminal or a CI log can show it
/// safely.
///
/// Every [`is_display_hazard`] character becomes a `\u` escape, and so does the
/// `#` that starts a command such as `##[error]`. In valid JSON such a character
/// can only stand inside a string, so the result parses to the same value. Its
/// bytes differ, so a digest needs the original text.
#[must_use]
pub fn visible_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for (at, ch) in json.char_indices() {
        if is_display_hazard(ch) || starts_log_command(&json[at..]) {
            for unit in ch.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parses a JSON document strictly with the default depth limit ([`MAX_JSON_DEPTH`]).
///
/// # Errors
/// Returns [`Error::JsonParse`] on malformed syntax, duplicate object keys,
/// lone UTF-16 surrogates, trailing data, a number with more digits than a 64-bit float can hold, or
/// excessive nesting depth.
pub fn parse_json(input: &str) -> Result<JsonValue> {
    parse_json_with_max_depth(input, MAX_JSON_DEPTH)
}

/// Parses a JSON document strictly with a caller-specified maximum nesting depth.
///
/// # Errors
/// Returns [`Error::JsonParse`] on malformed syntax, duplicate object keys,
/// lone UTF-16 surrogates, trailing data, or nesting depth exceeding `max_depth`.
pub fn parse_json_with_max_depth(input: &str, max_depth: usize) -> Result<JsonValue> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        src: input,
        pos: 0,
        line: 1,
        column: 1,
        max_depth,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(parser.err("unexpected trailing characters after JSON root value"));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
    line: usize,
    column: usize,
    max_depth: usize,
}

impl Parser<'_> {
    fn err(&self, message: impl Into<String>) -> Error {
        Error::JsonParse {
            message: message.into(),
            line: self.line,
            column: self.column,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn advance_byte(&mut self) -> Option<u8> {
        let byte = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if byte == b'\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                let _ = self.advance_byte();
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue> {
        self.skip_ws();
        let Some(byte) = self.peek() else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match byte {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal("true", JsonValue::Bool(true)),
            b'f' => self.parse_literal("false", JsonValue::Bool(false)),
            b'n' => self.parse_literal("null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            _ => Err(self.err(format!(
                "unexpected character '{}'",
                self.current_char_display()
            ))),
        }
    }

    fn current_char_display(&self) -> String {
        self.src
            .get(self.pos..)
            .and_then(|rest| rest.chars().next())
            .map_or_else(|| "<eof>".to_owned(), |c| c.escape_default().to_string())
    }

    fn parse_literal(&mut self, expected: &str, value: JsonValue) -> Result<JsonValue> {
        let expected_bytes = expected.as_bytes();
        let Some(slice) = self.bytes.get(self.pos..self.pos + expected_bytes.len()) else {
            return Err(self.err(format!("expected `{expected}`")));
        };
        if slice != expected_bytes {
            return Err(self.err(format!("expected `{expected}`")));
        }
        for _ in 0..expected_bytes.len() {
            let _ = self.advance_byte();
        }
        Ok(value)
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue> {
        if depth >= self.max_depth {
            return Err(self.err(format!(
                "maximum JSON nesting depth ({}) exceeded",
                self.max_depth
            )));
        }
        let _ = self.advance_byte(); // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            let _ = self.advance_byte();
            return Ok(JsonValue::Object(map));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected string key in JSON object"));
            }
            let key_line = self.line;
            let key_col = self.column;
            let key = self.parse_string()?;

            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected `:` after JSON object key"));
            }
            let _ = self.advance_byte();

            let value = self.parse_value(depth + 1)?;
            if map.contains_key(&key) {
                return Err(Error::JsonParse {
                    message: format!("duplicate object key `{key}`"),
                    line: key_line,
                    column: key_col,
                });
            }
            map.insert(key, value);

            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    let _ = self.advance_byte();
                }
                Some(b'}') => {
                    let _ = self.advance_byte();
                    break;
                }
                _ => return Err(self.err("expected `,` or `}` in JSON object")),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue> {
        if depth >= self.max_depth {
            return Err(self.err(format!(
                "maximum JSON nesting depth ({}) exceeded",
                self.max_depth
            )));
        }
        let _ = self.advance_byte(); // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            let _ = self.advance_byte();
            return Ok(JsonValue::Array(items));
        }

        loop {
            let value = self.parse_value(depth + 1)?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    let _ = self.advance_byte();
                }
                Some(b']') => {
                    let _ = self.advance_byte();
                    break;
                }
                _ => return Err(self.err("expected `,` or `]` in JSON array")),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String> {
        let _ = self.advance_byte(); // opening '"'
        let mut out = String::new();

        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    let _ = self.advance_byte();
                    return Ok(out);
                }
                b'\\' => {
                    let _ = self.advance_byte();
                    let Some(esc) = self.advance_byte() else {
                        return Err(self.err("unterminated escape sequence in string"));
                    };
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate: must be followed immediately by \uXXXX low surrogate.
                                if self.advance_byte() != Some(b'\\')
                                    || self.advance_byte() != Some(b'u')
                                {
                                    return Err(self
                                        .err("lone high UTF-16 surrogate in JSON string escape"));
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err(
                                        "invalid low UTF-16 surrogate following high surrogate",
                                    ));
                                }
                                let combined = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let Some(ch) = char::from_u32(combined) else {
                                    return Err(self.err("invalid Unicode scalar value"));
                                };
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(
                                    self.err("lone low UTF-16 surrogate in JSON string escape")
                                );
                            } else {
                                let Some(ch) = char::from_u32(u32::from(code)) else {
                                    return Err(self.err("invalid Unicode scalar value"));
                                };
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("invalid escape sequence in JSON string")),
                    }
                }
                0x00..=0x1F => {
                    return Err(self.err("unescaped control character in JSON string"));
                }
                _ => {
                    // Valid UTF-8 scalar from self.src.
                    let Some(ch) = self.src.get(self.pos..).and_then(|s| s.chars().next()) else {
                        return Err(self.err("unexpected end of UTF-8 string"));
                    };
                    out.push(ch);
                    self.pos += ch.len_utf8();
                    self.column += 1;
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let Some(b) = self.advance_byte() else {
                return Err(self.err("truncated \\uXXXX escape in JSON string"));
            };
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(self.err("invalid hex digit in \\uXXXX escape")),
            };
            value = (value << 4) | digit;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<JsonNumber> {
        let start = self.pos;

        if self.peek() == Some(b'-') {
            let _ = self.advance_byte();
        }

        match self.peek() {
            Some(b'0') => {
                let _ = self.advance_byte();
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zeros are not allowed in JSON numbers"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    let _ = self.advance_byte();
                }
            }
            _ => return Err(self.err("expected digit in JSON number")),
        }

        if self.peek() == Some(b'.') {
            let _ = self.advance_byte();
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point in JSON number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                let _ = self.advance_byte();
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            let _ = self.advance_byte();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                let _ = self.advance_byte();
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in JSON number exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                let _ = self.advance_byte();
            }
        }

        let Some(raw) = self.src.get(start..self.pos) else {
            return Err(self.err("invalid JSON number slice"));
        };

        let exact = decimal(raw);
        if let Some((digits, power)) = &exact
            && let Ok(zeros @ 0..=38) = usize::try_from(*power)
        {
            let sign = if raw.starts_with('-') { "-" } else { "" };
            let whole = format!("{sign}0{digits}{}", "0".repeat(zeros));
            if let Ok(int_val) = whole.parse::<i128>() {
                return Ok(JsonNumber::Int(int_val));
            }
        }

        let parsed = raw
            .parse::<f64>()
            .map_err(|_| self.err(format!("invalid JSON number `{raw}`")))?;
        let number = JsonNumber::from_f64(parsed)
            .ok_or_else(|| self.err(format!("non-finite JSON number `{raw}`")))?;
        // Two numbers that share one float would look the same in every comparison.
        if decimal(&number.to_string()) != exact {
            return Err(self.err(format!(
                "number `{raw}` has more digits than a 64-bit float can hold"
            )));
        }
        Ok(number)
    }
}
