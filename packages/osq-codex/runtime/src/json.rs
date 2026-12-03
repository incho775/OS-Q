//! Strict JSON for the closed OS-Q protocols.
//!
//! Stricter than RFC 8259 where the protocols need it: duplicate object keys,
//! lone surrogates, NaN/Infinity, and nesting deeper than `MAX_DEPTH` are
//! errors. Numbers keep their source text so integers are never coerced.
//! Output is compact, key-sorted, and ASCII-only.

use std::collections::BTreeMap;

pub const MAX_DEPTH: usize = 128;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonError {
    Syntax,
    Duplicate,
    Trailing,
}

impl Value {
    pub fn int(value: i64) -> Value {
        Value::Number(value.to_string())
    }

    pub fn str(value: &str) -> Value {
        Value::String(value.to_string())
    }

    pub fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
        Value::Object(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Integer value; `1.0`, `1e0`, and booleans are not integers.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Number(text) if !text.contains(['.', 'e', 'E']) => text.parse().ok(),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object().and_then(|map| map.get(key))
    }

    /// Compact, key-sorted, ASCII-only text.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Number(text) => out.push_str(text),
            Value::String(text) => write_string(text, out),
            Value::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Value::Object(map) => {
                out.push('{');
                for (index, (key, item)) in map.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_string(key, out);
                    out.push(':');
                    item.write(out);
                }
                out.push('}');
            }
        }
    }
}

/// Encoded size in bytes of one character inside a JSON string.
pub fn escaped_len(character: char) -> usize {
    match character {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        ' '..='~' => 1,
        _ => 6 * character.len_utf16(),
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(character),
            _ => {
                let mut units = [0u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// Parse exactly one value: no leading or trailing bytes, not even whitespace.
pub fn parse(text: &str) -> Result<Value, JsonError> {
    let mut parser = Parser { bytes: text.as_bytes(), position: 0 };
    let value = parser.value(0)?;
    if parser.position != parser.bytes.len() {
        return Err(JsonError::Trailing);
    }
    Ok(value)
}

/// Parse one value, allowing JSON whitespace around it.
pub fn parse_padded(text: &str) -> Result<Value, JsonError> {
    parse(text.trim_matches([' ', '\t', '\n', '\r']))
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.position += 1;
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, JsonError> {
        if self.bytes[self.position..].starts_with(word.as_bytes()) {
            self.position += word.len();
            Ok(value)
        } else {
            Err(JsonError::Syntax)
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError::Syntax);
        }
        match self.peek().ok_or(JsonError::Syntax)? {
            b'n' => self.literal("null", Value::Null),
            b't' => self.literal("true", Value::Bool(true)),
            b'f' => self.literal("false", Value::Bool(false)),
            b'"' => self.string().map(Value::String),
            b'[' => self.array(depth),
            b'{' => self.object(depth),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(JsonError::Syntax),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.position += 1;
        let mut items = Vec::new();
        self.whitespace();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.whitespace();
            items.push(self.value(depth + 1)?);
            self.whitespace();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.position += 1;
        let mut map = BTreeMap::new();
        self.whitespace();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.whitespace();
            if self.peek() != Some(b'"') {
                return Err(JsonError::Syntax);
            }
            let key = self.string()?;
            self.whitespace();
            if self.peek() != Some(b':') {
                return Err(JsonError::Syntax);
            }
            self.position += 1;
            self.whitespace();
            let value = self.value(depth + 1)?;
            if map.insert(key, value).is_some() {
                return Err(JsonError::Duplicate);
            }
            self.whitespace();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.position;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.position += 1;
        }
        self.position - start
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        match self.peek() {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(JsonError::Syntax),
        }
        if self.peek() == Some(b'.') {
            self.position += 1;
            if self.digits() == 0 {
                return Err(JsonError::Syntax);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.position += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.position += 1;
            }
            if self.digits() == 0 {
                return Err(JsonError::Syntax);
            }
        }
        // The slice is ASCII digits and punctuation only.
        Ok(Value::Number(String::from_utf8_lossy(&self.bytes[start..self.position]).into_owned()))
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let digits = self.bytes.get(self.position..self.position + 4).ok_or(JsonError::Syntax)?;
        let text = std::str::from_utf8(digits).map_err(|_| JsonError::Syntax)?;
        if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(JsonError::Syntax);
        }
        self.position += 4;
        u32::from_str_radix(text, 16).map_err(|_| JsonError::Syntax)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.position += 1;
        let mut out = Vec::new();
        loop {
            let byte = self.peek().ok_or(JsonError::Syntax)?;
            self.position += 1;
            match byte {
                b'"' => break,
                0..=0x1f => return Err(JsonError::Syntax),
                b'\\' => {
                    let escape = self.peek().ok_or(JsonError::Syntax)?;
                    self.position += 1;
                    let character = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut code = self.hex4()?;
                            if (0xd800..0xdc00).contains(&code) {
                                if !self.bytes[self.position..].starts_with(b"\\u") {
                                    return Err(JsonError::Syntax);
                                }
                                self.position += 2;
                                let low = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&low) {
                                    return Err(JsonError::Syntax);
                                }
                                code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                            }
                            // Rejects a lone low surrogate.
                            char::from_u32(code).ok_or(JsonError::Syntax)?
                        }
                        _ => return Err(JsonError::Syntax),
                    };
                    out.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
                }
                _ => out.push(byte),
            }
        }
        // Input was valid UTF-8 and only whole characters were copied or appended.
        String::from_utf8(out).map_err(|_| JsonError::Syntax)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_sorted_ascii() {
        let value = parse(r#"{"b":[1,-2.5e3,true,null],"a":"x\n\u00e9\ud83d\ude00/"}"#).unwrap();
        assert_eq!(value.encode(), r#"{"a":"x\n\u00e9\ud83d\ude00/","b":[1,-2.5e3,true,null]}"#);
        assert_eq!(value.get("a").unwrap().as_str(), Some("x\né😀/"));
        assert_eq!(escaped_len('😀'), 12);
        assert_eq!(escaped_len('\u{7f}'), 6);
        assert_eq!(Value::str("\u{7f}\u{1}").encode(), r#""\u007f\u0001""#);
    }

    #[test]
    fn integers_are_not_coerced() {
        assert_eq!(parse("1").unwrap().as_i64(), Some(1));
        for text in ["1.0", "1e0", "true", "\"1\""] {
            assert_eq!(parse(text).unwrap().as_i64(), None, "{text}");
        }
    }

    #[test]
    fn hostile_input_is_rejected() {
        let deep = format!("{}0{}", "[".repeat(1100), "]".repeat(1100));
        for text in [
            "", " 1", "1.", "-", "nul", "NaN", "Infinity", "[1,]", "{\"a\":1,}", "{a:1}",
            "\"\\ud800\"", "\"\\udc00\"", "\"\\ud800\\u0041\"", "\"\\x41\"", "\"\u{1}\"", "\"open",
            deep.as_str(),
        ] {
            assert_eq!(parse(text), Err(JsonError::Syntax), "{text:.20}");
        }
        assert_eq!(parse("1 "), Err(JsonError::Trailing));
        assert_eq!(parse("01"), Err(JsonError::Trailing));
        assert_eq!(parse("{}{}"), Err(JsonError::Trailing));
        assert_eq!(parse(r#"{"a":1,"a":2}"#), Err(JsonError::Duplicate));
        assert_eq!(parse(r#"{"x":{"a":1,"a":2}}"#), Err(JsonError::Duplicate));
        assert_eq!(parse_padded(" {\"a\": [ ] }\r\n").unwrap().encode(), r#"{"a":[]}"#);
    }
}
