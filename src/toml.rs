//! Strict minimal TOML parser for capability manifests, waivers, and lockfiles.
//!
//! Security properties:
//! - Rejects duplicate keys in any table or inline table.
//! - Rejects duplicate explicit `[table]` headers and conflicting table types.
//! - Enforces a strict recursion depth limit ([`MAX_TOML_DEPTH`]).
//! - Fails closed on unknown escape sequences, invalid integers, or trailing tokens.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Error, Result};

/// Maximum nesting depth for TOML arrays and inline tables.
pub const MAX_TOML_DEPTH: usize = 32;

/// A TOML table mapping keys to values in deterministic lexicographic order.
pub type TomlTable = BTreeMap<String, TomlValue>;

/// A parsed TOML value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlValue {
    /// UTF-8 string value.
    String(String),
    /// Signed 64-bit integer value.
    Integer(i64),
    /// Boolean value.
    Bool(bool),
    /// Ordered array of values (including `[[array_of_tables]]`).
    Array(Vec<TomlValue>),
    /// Nested table.
    Table(TomlTable),
}

impl TomlValue {
    /// Returns the inner string if this value is [`TomlValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// Returns the inner integer if this value is [`TomlValue::Integer`].
    #[must_use]
    pub const fn as_integer(&self) -> Option<i64> {
        match self {
            Self::Integer(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the inner bool if this value is [`TomlValue::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the inner array slice if this value is [`TomlValue::Array`].
    #[must_use]
    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Returns the inner table if this value is [`TomlValue::Table`].
    #[must_use]
    pub const fn as_table(&self) -> Option<&TomlTable> {
        match self {
            Self::Table(map) => Some(map),
            _ => None,
        }
    }
}

/// Formats `s` as a TOML basic string (`"..."`) with all special and control
/// characters safely escaped.
#[must_use]
pub fn format_toml_basic_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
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
            c if (c as u32) < 0x20 || c == '\u{007F}' => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parses a TOML document strictly.
///
/// # Errors
/// Returns [`Error::TomlParse`] on syntax errors, duplicate keys/tables, or
/// excessive nesting depth.
pub fn parse_toml(input: &str) -> Result<TomlTable> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    refuse_lone_carriage_return(input)?;
    let mut parser = TomlParser {
        bytes: input.as_bytes(),
        src: input,
        pos: 0,
        line: 1,
        column: 1,
        root: TomlTable::new(),
        current_path: Vec::new(),
        defined_tables: BTreeSet::new(),
        array_tables: BTreeSet::new(),
    };
    parser.parse_document()?;
    Ok(parser.root)
}

/// TOML ends a line with `\n` or `\r\n`. An editor can show a carriage return
/// on its own as a line break that this reader would not see.
fn refuse_lone_carriage_return(input: &str) -> Result<()> {
    for (idx, line) in input.split_inclusive('\n').enumerate() {
        let line = line.strip_suffix("\r\n").unwrap_or(line);
        if let Some(pos) = line.find('\r') {
            return Err(Error::TomlParse {
                message: String::from("bare carriage return is not allowed in TOML"),
                line: idx + 1,
                column: pos + 1,
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum PathSegment {
    Key(String),
    ArrayLast(String),
}

struct TomlParser<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
    line: usize,
    column: usize,
    root: TomlTable,
    current_path: Vec<PathSegment>,
    defined_tables: BTreeSet<Vec<String>>,
    array_tables: BTreeSet<Vec<String>>,
}

impl TomlParser<'_> {
    fn err(&self, message: impl Into<String>) -> Error {
        Error::TomlParse {
            message: message.into(),
            line: self.line,
            column: self.column,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_n(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn advance_byte(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(b)
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            let _ = self.advance_byte();
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<()> {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => {
                    let _ = self.advance_byte();
                }
                Some(b'#') => {
                    self.skip_comment()?;
                }
                _ => return Ok(()),
            }
        }
    }

    fn skip_comment(&mut self) -> Result<()> {
        let _ = self.advance_byte(); // '#'
        while let Some(b) = self.peek() {
            if b == b'\n' {
                break;
            }
            if b == b'\r' && self.peek_n(1) == Some(b'\n') {
                break;
            }
            if (b < 0x20 && b != b'\t') || b == 0x7F {
                return Err(self.err("control character is not allowed in TOML comment"));
            }
            let _ = self.advance_byte();
        }
        Ok(())
    }

    /// Leaves a comment or line break for `skip_ws_and_comments`.
    fn expect_line_end(&mut self) -> Result<()> {
        self.skip_inline_ws();
        match self.peek() {
            None | Some(b'\r' | b'\n' | b'#') => Ok(()),
            Some(_) => Err(self.err("unexpected trailing token on line")),
        }
    }

    fn parse_document(&mut self) -> Result<()> {
        loop {
            self.skip_ws_and_comments()?;
            let Some(b) = self.peek() else {
                break;
            };
            if b == b'[' {
                self.parse_table_header()?;
            } else {
                let keys = self.parse_dotted_key()?;
                self.skip_inline_ws();
                if self.peek() != Some(b'=') {
                    return Err(self.err("expected `=` after key"));
                }
                let _ = self.advance_byte();
                self.skip_inline_ws();
                let value = self.parse_value(0)?;
                self.expect_line_end()?;
                self.insert_into_current(&keys, value)?;
            }
        }
        Ok(())
    }

    fn parse_table_header(&mut self) -> Result<()> {
        let is_array = self.peek_n(1) == Some(b'[');
        let _ = self.advance_byte(); // '['
        if is_array {
            let _ = self.advance_byte(); // second '['
        }
        self.skip_inline_ws();
        let keys = self.parse_dotted_key()?;
        self.skip_inline_ws();
        if self.peek() != Some(b']') {
            return Err(self.err("expected `]` to close table header"));
        }
        let _ = self.advance_byte();
        if is_array {
            if self.peek() != Some(b']') {
                return Err(self.err("expected `]]` to close array-of-tables header"));
            }
            let _ = self.advance_byte();
        }
        self.expect_line_end()?;

        if is_array {
            self.open_array_table(&keys)
        } else {
            self.open_standard_table(&keys)
        }
    }

    fn open_standard_table(&mut self, keys: &[String]) -> Result<()> {
        if self.defined_tables.contains(keys) {
            return Err(self.err(format!("duplicate table `[{}]`", keys.join("."))));
        }
        if self.array_tables.contains(keys) {
            return Err(self.err(format!(
                "cannot define standard table `[{}]` with same name as array of tables",
                keys.join(".")
            )));
        }

        let mut path_segments = Vec::with_capacity(keys.len());
        let mut cursor = &mut self.root;
        for (idx, key) in keys.iter().enumerate() {
            let is_last = idx + 1 == keys.len();
            if is_last {
                match cursor.get_mut(key) {
                    Some(TomlValue::Table(_)) => {
                        // Previously implicitly created super-table; now explicitly defined.
                    }
                    Some(_) => {
                        return Err(self.err(format!(
                            "table `[{}]` conflicts with existing non-table key",
                            keys.join(".")
                        )));
                    }
                    None => {
                        cursor.insert(key.clone(), TomlValue::Table(TomlTable::new()));
                    }
                }
                path_segments.push(PathSegment::Key(key.clone()));
                break;
            }

            if !cursor.contains_key(key) {
                cursor.insert(key.clone(), TomlValue::Table(TomlTable::new()));
            }
            match cursor.get_mut(key) {
                Some(TomlValue::Table(next)) => {
                    path_segments.push(PathSegment::Key(key.clone()));
                    cursor = next;
                }
                Some(TomlValue::Array(arr)) => {
                    if let Some(TomlValue::Table(last)) = arr.last_mut() {
                        path_segments.push(PathSegment::ArrayLast(key.clone()));
                        cursor = last;
                    } else {
                        return Err(
                            self.err(format!("key `{key}` is an array, not an array of tables"))
                        );
                    }
                }
                _ => {
                    return Err(self.err(format!("key `{key}` is not a table")));
                }
            }
        }

        self.defined_tables.insert(keys.to_vec());
        self.current_path = path_segments;
        Ok(())
    }

    fn open_array_table(&mut self, keys: &[String]) -> Result<()> {
        if self.defined_tables.contains(keys) {
            return Err(self.err(format!(
                "cannot define array of tables `[[{}]]` over standard table",
                keys.join(".")
            )));
        }

        let mut path_segments = Vec::with_capacity(keys.len());
        let mut cursor = &mut self.root;
        for (idx, key) in keys.iter().enumerate() {
            let is_last = idx + 1 == keys.len();
            if is_last {
                match cursor.get_mut(key) {
                    Some(TomlValue::Array(arr)) => {
                        arr.push(TomlValue::Table(TomlTable::new()));
                    }
                    Some(_) => {
                        return Err(self.err(format!(
                            "array of tables `[[{}]]` conflicts with existing key",
                            keys.join(".")
                        )));
                    }
                    None => {
                        cursor.insert(
                            key.clone(),
                            TomlValue::Array(vec![TomlValue::Table(TomlTable::new())]),
                        );
                    }
                }
                path_segments.push(PathSegment::ArrayLast(key.clone()));
                break;
            }

            if !cursor.contains_key(key) {
                cursor.insert(key.clone(), TomlValue::Table(TomlTable::new()));
            }
            match cursor.get_mut(key) {
                Some(TomlValue::Table(next)) => {
                    path_segments.push(PathSegment::Key(key.clone()));
                    cursor = next;
                }
                Some(TomlValue::Array(arr)) => {
                    if let Some(TomlValue::Table(last)) = arr.last_mut() {
                        path_segments.push(PathSegment::ArrayLast(key.clone()));
                        cursor = last;
                    } else {
                        return Err(self.err(format!("key `{key}` is not an array of tables")));
                    }
                }
                _ => {
                    return Err(self.err(format!("key `{key}` is not a table")));
                }
            }
        }

        self.array_tables.insert(keys.to_vec());
        self.current_path = path_segments;
        Ok(())
    }

    fn insert_into_current(&mut self, keys: &[String], value: TomlValue) -> Result<()> {
        let mut cursor = &mut self.root;
        for seg in &self.current_path {
            match seg {
                PathSegment::Key(k) => {
                    let Some(TomlValue::Table(next)) = cursor.get_mut(k) else {
                        return Err(self.err(format!("internal path error navigating `{k}`")));
                    };
                    cursor = next;
                }
                PathSegment::ArrayLast(k) => {
                    let Some(TomlValue::Array(arr)) = cursor.get_mut(k) else {
                        return Err(self.err(format!("internal path error navigating `[[{k}]]`")));
                    };
                    let Some(TomlValue::Table(last)) = arr.last_mut() else {
                        return Err(self.err(format!("empty array table `[[{k}]]`")));
                    };
                    cursor = last;
                }
            }
        }
        insert_dotted(cursor, keys, value, self.line, self.column)
    }

    fn parse_dotted_key(&mut self) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        loop {
            self.skip_inline_ws();
            let key = self.parse_single_key()?;
            keys.push(key);
            self.skip_inline_ws();
            if self.peek() == Some(b'.') {
                let _ = self.advance_byte();
            } else {
                break;
            }
        }
        Ok(keys)
    }

    fn parse_single_key(&mut self) -> Result<String> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(false),
            Some(b'\'') => self.parse_literal_string(false),
            Some(b) if is_bare_key_byte(b) => {
                let start = self.pos;
                while self.peek().is_some_and(is_bare_key_byte) {
                    let _ = self.advance_byte();
                }
                self.src
                    .get(start..self.pos)
                    .map(str::to_owned)
                    .ok_or_else(|| self.err("invalid bare key slice"))
            }
            _ => Err(self.err("expected TOML key")),
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<TomlValue> {
        if depth >= MAX_TOML_DEPTH {
            return Err(self.err(format!(
                "maximum TOML nesting depth ({MAX_TOML_DEPTH}) exceeded"
            )));
        }
        match self.peek() {
            Some(b'"') => {
                if self.peek_n(1) == Some(b'"') && self.peek_n(2) == Some(b'"') {
                    self.parse_basic_string(true).map(TomlValue::String)
                } else {
                    self.parse_basic_string(false).map(TomlValue::String)
                }
            }
            Some(b'\'') => {
                if self.peek_n(1) == Some(b'\'') && self.peek_n(2) == Some(b'\'') {
                    self.parse_literal_string(true).map(TomlValue::String)
                } else {
                    self.parse_literal_string(false).map(TomlValue::String)
                }
            }
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_inline_table(depth + 1),
            Some(b't') => self.parse_keyword("true", TomlValue::Bool(true)),
            Some(b'f') => self.parse_keyword("false", TomlValue::Bool(false)),
            Some(b'+' | b'-' | b'0'..=b'9') => self.parse_integer().map(TomlValue::Integer),
            _ => Err(self.err("unexpected token while parsing TOML value")),
        }
    }

    fn parse_keyword(&mut self, kw: &str, val: TomlValue) -> Result<TomlValue> {
        let kw_bytes = kw.as_bytes();
        let Some(slice) = self.bytes.get(self.pos..self.pos + kw_bytes.len()) else {
            return Err(self.err(format!("expected `{kw}`")));
        };
        if slice != kw_bytes {
            return Err(self.err(format!("expected `{kw}`")));
        }
        // Ensure keyword is not a prefix of a longer bare token.
        if let Some(next) = self.bytes.get(self.pos + kw_bytes.len()).copied()
            && is_bare_key_byte(next)
        {
            return Err(self.err(format!("unexpected identifier starting with `{kw}`")));
        }
        for _ in 0..kw_bytes.len() {
            let _ = self.advance_byte();
        }
        Ok(val)
    }

    fn parse_basic_string(&mut self, multiline: bool) -> Result<String> {
        let _ = self.advance_byte(); // '"'
        if multiline {
            let _ = self.advance_byte();
            let _ = self.advance_byte();
            // Trim a single immediate newline after opening """.
            if self.peek() == Some(b'\r') && self.peek_n(1) == Some(b'\n') {
                let _ = self.advance_byte();
                let _ = self.advance_byte();
            } else if self.peek() == Some(b'\n') {
                let _ = self.advance_byte();
            }
        }

        let mut out = String::new();
        while let Some(b) = self.peek() {
            if multiline {
                if b == b'"' && self.peek_n(1) == Some(b'"') && self.peek_n(2) == Some(b'"') {
                    let _ = self.advance_byte();
                    let _ = self.advance_byte();
                    let _ = self.advance_byte();
                    return Ok(out);
                }
            } else if b == b'"' {
                let _ = self.advance_byte();
                return Ok(out);
            } else if b == b'\n' || b == b'\r' {
                return Err(self.err("newline is not allowed in single-line TOML string"));
            }

            if b == b'\\' {
                let _ = self.advance_byte();
                let Some(esc) = self.advance_byte() else {
                    return Err(self.err("unterminated escape sequence in TOML string"));
                };
                match esc {
                    b'b' => out.push('\u{0008}'),
                    b't' => out.push('\t'),
                    b'n' => out.push('\n'),
                    b'f' => out.push('\u{000C}'),
                    b'r' => out.push('\r'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'u' => {
                        let ch = self.parse_unicode_escape(4)?;
                        out.push(ch);
                    }
                    b'U' => {
                        let ch = self.parse_unicode_escape(8)?;
                        out.push(ch);
                    }
                    b' ' | b'\t' | b'\r' | b'\n' if multiline => {
                        // Line-ending backslash trims whitespace and newlines.
                        if esc == b' ' || esc == b'\t' {
                            while matches!(self.peek(), Some(b' ' | b'\t')) {
                                let _ = self.advance_byte();
                            }
                            if self.peek() == Some(b'\r') && self.peek_n(1) == Some(b'\n') {
                                let _ = self.advance_byte();
                                let _ = self.advance_byte();
                            } else if self.peek() == Some(b'\n') {
                                let _ = self.advance_byte();
                            } else {
                                return Err(self.err(
                                    "invalid line-ending backslash escape in multiline string",
                                ));
                            }
                        } else if esc == b'\r' && self.peek() == Some(b'\n') {
                            let _ = self.advance_byte();
                        }
                        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                            let _ = self.advance_byte();
                        }
                    }
                    _ => return Err(self.err("invalid escape sequence in TOML string")),
                }
            } else if (b < 0x20 && b != b'\t' && (!multiline || (b != b'\n' && b != b'\r')))
                || b == 0x7F
            {
                return Err(self.err("unescaped control character in TOML string"));
            } else {
                let Some(ch) = self.src.get(self.pos..).and_then(|s| s.chars().next()) else {
                    return Err(self.err("unexpected end of UTF-8 TOML string"));
                };
                out.push(ch);
                self.pos += ch.len_utf8();
                if ch == '\n' {
                    self.line += 1;
                    self.column = 1;
                } else {
                    self.column += 1;
                }
            }
        }
        Err(self.err("unterminated TOML basic string"))
    }

    fn parse_literal_string(&mut self, multiline: bool) -> Result<String> {
        let _ = self.advance_byte(); // '\''
        if multiline {
            let _ = self.advance_byte();
            let _ = self.advance_byte();
            if self.peek() == Some(b'\r') && self.peek_n(1) == Some(b'\n') {
                let _ = self.advance_byte();
                let _ = self.advance_byte();
            } else if self.peek() == Some(b'\n') {
                let _ = self.advance_byte();
            }
        }

        let mut out = String::new();
        while let Some(b) = self.peek() {
            if multiline {
                if b == b'\'' && self.peek_n(1) == Some(b'\'') && self.peek_n(2) == Some(b'\'') {
                    let _ = self.advance_byte();
                    let _ = self.advance_byte();
                    let _ = self.advance_byte();
                    return Ok(out);
                }
            } else if b == b'\'' {
                let _ = self.advance_byte();
                return Ok(out);
            } else if b == b'\n' || b == b'\r' {
                return Err(self.err("newline is not allowed in single-line literal string"));
            }

            if (b < 0x20 && b != b'\t' && (!multiline || (b != b'\n' && b != b'\r'))) || b == 0x7F {
                return Err(self.err("control character is not allowed in literal string"));
            }
            let Some(ch) = self.src.get(self.pos..).and_then(|s| s.chars().next()) else {
                return Err(self.err("unexpected end of literal string"));
            };
            out.push(ch);
            self.pos += ch.len_utf8();
            if ch == '\n' {
                self.line += 1;
                self.column = 1;
            } else {
                self.column += 1;
            }
        }
        Err(self.err("unterminated TOML literal string"))
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<char> {
        let mut code: u32 = 0;
        for _ in 0..digits {
            let Some(b) = self.advance_byte() else {
                return Err(self.err("truncated Unicode escape in TOML string"));
            };
            let d = match b {
                b'0'..=b'9' => u32::from(b - b'0'),
                b'a'..=b'f' => u32::from(b - b'a' + 10),
                b'A'..=b'F' => u32::from(b - b'A' + 10),
                _ => return Err(self.err("invalid hex digit in TOML Unicode escape")),
            };
            code = (code << 4) | d;
        }
        char::from_u32(code).ok_or_else(|| self.err("invalid Unicode scalar value in TOML escape"))
    }

    fn parse_integer(&mut self) -> Result<i64> {
        let start = self.pos;
        if matches!(self.peek(), Some(b'+' | b'-')) {
            let _ = self.advance_byte();
        }
        let digit_start = self.pos;
        let mut prev_underscore = false;
        while let Some(b) = self.peek() {
            match b {
                b'0'..=b'9' => {
                    prev_underscore = false;
                    let _ = self.advance_byte();
                }
                b'_' => {
                    if self.pos == digit_start || prev_underscore {
                        return Err(self.err("invalid underscore placement in TOML integer"));
                    }
                    prev_underscore = true;
                    let _ = self.advance_byte();
                }
                _ => break,
            }
        }
        if self.pos == digit_start || prev_underscore {
            return Err(self.err("invalid TOML integer literal"));
        }
        let Some(raw) = self.src.get(start..self.pos) else {
            return Err(self.err("invalid TOML integer slice"));
        };
        let digits_part = self.src.get(digit_start..self.pos).unwrap_or("");
        if digits_part.starts_with('0') && digits_part.len() > 1 {
            return Err(self.err("leading zeros are not allowed in TOML integers"));
        }
        let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
        cleaned
            .parse::<i64>()
            .map_err(|_| self.err(format!("TOML integer out of range: `{raw}`")))
    }

    fn parse_array(&mut self, depth: usize) -> Result<TomlValue> {
        let _ = self.advance_byte(); // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                let _ = self.advance_byte();
                break;
            }
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    let _ = self.advance_byte();
                }
                Some(b']') => {
                    let _ = self.advance_byte();
                    break;
                }
                _ => return Err(self.err("expected `,` or `]` in TOML array")),
            }
        }
        Ok(TomlValue::Array(items))
    }

    fn parse_inline_table(&mut self, depth: usize) -> Result<TomlValue> {
        let _ = self.advance_byte(); // '{'
        let mut table = TomlTable::new();
        self.skip_inline_ws();
        if self.peek() == Some(b'}') {
            let _ = self.advance_byte();
            return Ok(TomlValue::Table(table));
        }

        loop {
            self.skip_inline_ws();
            let keys = self.parse_dotted_key()?;
            self.skip_inline_ws();
            if self.peek() != Some(b'=') {
                return Err(self.err("expected `=` in TOML inline table"));
            }
            let _ = self.advance_byte();
            self.skip_inline_ws();
            let val = self.parse_value(depth)?;
            insert_dotted(&mut table, &keys, val, self.line, self.column)?;
            self.skip_inline_ws();
            match self.peek() {
                Some(b',') => {
                    let _ = self.advance_byte();
                }
                Some(b'}') => {
                    let _ = self.advance_byte();
                    break;
                }
                _ => return Err(self.err("expected `,` or `}` in TOML inline table")),
            }
        }
        Ok(TomlValue::Table(table))
    }
}

const fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn insert_dotted(
    mut table: &mut TomlTable,
    keys: &[String],
    value: TomlValue,
    line: usize,
    column: usize,
) -> Result<()> {
    let Some((last, parents)) = keys.split_last() else {
        return Err(Error::TomlParse {
            message: String::from("empty key path"),
            line,
            column,
        });
    };
    for parent in parents {
        if !table.contains_key(parent) {
            table.insert(parent.clone(), TomlValue::Table(TomlTable::new()));
        }
        match table.get_mut(parent) {
            Some(TomlValue::Table(next)) => table = next,
            _ => {
                return Err(Error::TomlParse {
                    message: format!("key `{parent}` is already defined as a non-table"),
                    line,
                    column,
                });
            }
        }
    }
    if table.contains_key(last) {
        return Err(Error::TomlParse {
            message: format!("duplicate key `{}`", keys.join(".")),
            line,
            column,
        });
    }
    table.insert(last.clone(), value);
    Ok(())
}
