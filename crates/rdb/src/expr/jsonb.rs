//! Zero-dependency pure-Rust JSON parser and PostgreSQL `->` / `->>` extractor for `JSONB`.

use contracts::rdb::{RdbError, RdbResult, RdbValue};

#[derive(Clone, Debug)]
enum JsonVal {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn to_json_string(&self) -> String {
        match self {
            Self::Null => "null".into(),
            Self::Bool(b) => if *b { "true" } else { "false" }.into(),
            Self::Number(n) => n.clone(),
            Self::Str(s) => format!("\"{}\"", escape_json(s)),
            Self::Array(items) => {
                let parts: Vec<String> = items.iter().map(Self::to_json_string).collect();
                format!("[{}]", parts.join(","))
            }
            Self::Object(pairs) => {
                let parts: Vec<String> = pairs
                    .iter()
                    .map(|(k, v)| format!("\"{}\":{}", escape_json(k), v.to_json_string()))
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }

    fn to_text(&self) -> Option<String> {
        match self {
            Self::Null => None,
            Self::Bool(b) => Some(if *b { "true" } else { "false" }.into()),
            Self::Number(n) => Some(n.clone()),
            Self::Str(s) => Some(s.clone()),
            Self::Array(_) | Self::Object(_) => Some(self.to_json_string()),
        }
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Validate a JSONB text representation and return canonical JSON text.
pub fn validate_jsonb(raw: &str) -> RdbResult<String> {
    let parsed = parse_json(raw)?;
    Ok(parsed.to_json_string())
}

/// Evaluate PostgreSQL JSONB `lhs -> key` (`as_text = false`) or `lhs ->> key` (`as_text = true`).
pub fn eval_jsonb_arrow(lhs: &RdbValue, rhs: &RdbValue, as_text: bool) -> RdbResult<RdbValue> {
    if lhs.is_null() || rhs.is_null() {
        return Ok(RdbValue::Null);
    }
    let raw = match lhs {
        RdbValue::Jsonb(s) | RdbValue::Text(s) => s.as_str(),
        _ => {
            return Err(RdbError::datatype_mismatch(
                "left operand of ->/->> must be jsonb",
            ));
        }
    };
    let root = parse_json(raw)?;
    let selected = match (&root, rhs) {
        (JsonVal::Object(pairs), RdbValue::Text(key)) => pairs
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone()),
        (JsonVal::Array(items), RdbValue::Int2(i)) => index_array(items, *i as i64),
        (JsonVal::Array(items), RdbValue::Int4(i)) => index_array(items, *i as i64),
        (JsonVal::Array(items), RdbValue::Int8(i)) => index_array(items, *i),
        _ => None,
    };
    let Some(val) = selected else {
        return Ok(RdbValue::Null);
    };
    if as_text {
        Ok(match val.to_text() {
            Some(s) => RdbValue::Text(s),
            None => RdbValue::Null,
        })
    } else {
        Ok(RdbValue::Jsonb(val.to_json_string()))
    }
}

fn index_array(items: &[JsonVal], idx: i64) -> Option<JsonVal> {
    let resolved = if idx < 0 {
        items.len().checked_sub(idx.unsigned_abs() as usize)?
    } else {
        idx as usize
    };
    items.get(resolved).cloned()
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(src: &str) -> RdbResult<JsonVal> {
    let mut p = JsonParser {
        src,
        bytes: src.as_bytes(),
        pos: 0,
    };
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(RdbError::invalid_text_rep("trailing characters in jsonb"));
    }
    Ok(v)
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> RdbResult<JsonVal> {
        if depth > 64 {
            return Err(RdbError::invalid_text_rep("jsonb nesting depth exceeded"));
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err(RdbError::invalid_text_rep("unexpected end of jsonb"));
        }
        match self.bytes[self.pos] {
            b'"' => Ok(JsonVal::Str(self.parse_string()?)),
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => Ok(JsonVal::Number(self.parse_number()?)),
            _ => Err(RdbError::invalid_text_rep("invalid jsonb token")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> RdbResult<JsonVal> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(RdbError::invalid_text_rep("invalid jsonb literal"))
        }
    }

    fn parse_string(&mut self) -> RdbResult<String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(RdbError::invalid_text_rep("expected jsonb string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| RdbError::invalid_text_rep("unterminated jsonb escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    _ => return Err(RdbError::invalid_text_rep("unsupported jsonb escape")),
                }
            } else {
                let ch = self.src[self.pos..].chars().next().unwrap_or('\0');
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(RdbError::invalid_text_rep("unterminated jsonb string"))
    }

    fn parse_number(&mut self) -> RdbResult<String> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.bytes.len()
            && (self.bytes[self.pos] == b'e' || self.bytes[self.pos] == b'E')
        {
            self.pos += 1;
            if self.pos < self.bytes.len()
                && (self.bytes[self.pos] == b'+' || self.bytes[self.pos] == b'-')
            {
                self.pos += 1;
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let raw = &self.src[start..self.pos];
        if raw.parse::<f64>().is_err() {
            return Err(RdbError::invalid_text_rep(format!(
                "invalid jsonb number '{raw}'"
            )));
        }
        Ok(raw.to_owned())
    }

    fn parse_array(&mut self, depth: usize) -> RdbResult<JsonVal> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(RdbError::invalid_text_rep("expected ',' or ']' in jsonb")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> RdbResult<JsonVal> {
        self.pos += 1;
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(pairs));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(RdbError::invalid_text_rep("expected ':' in jsonb object"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            pairs.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(pairs));
                }
                _ => return Err(RdbError::invalid_text_rep("expected ',' or '}' in jsonb")),
            }
        }
    }
}
