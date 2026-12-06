//! Zero-dependency bounded YAML/JSON manifest parser for `gamja authz apply`.

use model::{Error, Result};
use serde_json::{Map, Number, Value};

const MAX_YAML_BYTES: usize = contracts::validation::MAX_CONFIG_BYTES;
const MAX_YAML_LINES: usize = 4_096;
const MAX_YAML_DEPTH: usize = 32;

/// Parse either JSON or a bounded safe YAML subset into a JSON [`Value`].
pub fn parse_json_or_yaml(raw: &str) -> Result<Value> {
    if raw.len() > MAX_YAML_BYTES {
        return Err(Error::InvalidArgument(
            "manifest exceeds maximum 256 KiB size".into(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidArgument("empty manifest document".into()));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|e| Error::invalid_input("invalid manifest JSON", e));
    }
    parse_yaml(raw)
}

#[derive(Clone, Debug)]
struct YamlLine<'a> {
    indent: usize,
    text: &'a str,
}

fn parse_yaml(raw: &str) -> Result<Value> {
    let mut lines = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if idx >= MAX_YAML_LINES {
            return Err(Error::InvalidArgument(
                "YAML manifest exceeds maximum line count".into(),
            ));
        }
        let stripped = strip_yaml_comment(line);
        let trimmed_end = stripped.trim_end();
        let trimmed = trimmed_end.trim_start_matches(' ');
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = trimmed_end.len() - trimmed.len();
        if trimmed.starts_with('\t') {
            return Err(Error::InvalidArgument(
                "YAML indentation must use spaces, not tabs".into(),
            ));
        }
        lines.push(YamlLine {
            indent,
            text: trimmed,
        });
    }
    if lines.is_empty() {
        return Err(Error::InvalidArgument("empty YAML manifest".into()));
    }
    let mut pos = 0usize;
    let min_indent = lines[0].indent;
    let val = parse_node(&lines, &mut pos, min_indent, 0)?;
    if pos < lines.len() {
        return Err(Error::InvalidArgument(
            "unexpected trailing YAML lines".into(),
        ));
    }
    Ok(val)
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn parse_node(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    expected_indent: usize,
    depth: usize,
) -> Result<Value> {
    if depth >= MAX_YAML_DEPTH {
        return Err(Error::InvalidArgument(
            "YAML nesting exceeds max depth".into(),
        ));
    }
    let Some(cur) = lines.get(*pos) else {
        return Ok(Value::Null);
    };
    if is_seq_item(cur.text) {
        parse_seq(lines, pos, expected_indent, depth)
    } else if split_mapping_key(cur.text).is_some() {
        parse_map(lines, pos, expected_indent, depth)
    } else {
        *pos += 1;
        parse_scalar(cur.text)
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn parse_seq(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    seq_indent: usize,
    depth: usize,
) -> Result<Value> {
    let mut items = Vec::new();
    while let Some(cur) = lines.get(*pos) {
        if cur.indent != seq_indent || !is_seq_item(cur.text) {
            break;
        }
        let rest = cur.text.strip_prefix('-').unwrap_or("").trim_start();
        *pos += 1;
        if rest.is_empty() {
            let next_val = match lines.get(*pos) {
                Some(next) if next.indent > seq_indent => {
                    parse_node(lines, pos, next.indent, depth + 1)?
                }
                _ => Value::Null,
            };
            items.push(next_val);
        } else if let Some((k, v)) = split_mapping_key(rest) {
            let item_indent = seq_indent + 2;
            let mut map = Map::new();
            let first_val = if v.is_empty() {
                match lines.get(*pos) {
                    Some(next) if next.indent > item_indent => {
                        parse_node(lines, pos, next.indent, depth + 1)?
                    }
                    _ => Value::Null,
                }
            } else {
                parse_scalar(v)?
            };
            map.insert(k, first_val);
            while let Some(next) = lines.get(*pos) {
                if next.indent != item_indent || is_seq_item(next.text) {
                    break;
                }
                let Some((nk, nv)) = split_mapping_key(next.text) else {
                    break;
                };
                *pos += 1;
                let nval = if nv.is_empty() {
                    match lines.get(*pos) {
                        Some(child) if child.indent > item_indent => {
                            parse_node(lines, pos, child.indent, depth + 1)?
                        }
                        _ => Value::Null,
                    }
                } else {
                    parse_scalar(nv)?
                };
                map.insert(nk, nval);
            }
            items.push(Value::Object(map));
        } else {
            items.push(parse_scalar(rest)?);
        }
    }
    Ok(Value::Array(items))
}

fn parse_map(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    map_indent: usize,
    depth: usize,
) -> Result<Value> {
    let mut map = Map::new();
    while let Some(cur) = lines.get(*pos) {
        if cur.indent != map_indent || is_seq_item(cur.text) {
            break;
        }
        let Some((k, v)) = split_mapping_key(cur.text) else {
            return Err(Error::InvalidArgument(
                "expected YAML mapping 'key: value'".into(),
            ));
        };
        *pos += 1;
        let val = if v == "|" || v == ">" {
            parse_block_scalar(lines, pos, map_indent)?
        } else if v.is_empty() {
            match lines.get(*pos) {
                Some(next) if next.indent > map_indent => {
                    parse_node(lines, pos, next.indent, depth + 1)?
                }
                _ => Value::Null,
            }
        } else {
            parse_scalar(v)?
        };
        map.insert(k, val);
    }
    Ok(Value::Object(map))
}

fn parse_block_scalar(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    parent_indent: usize,
) -> Result<Value> {
    let Some(first) = lines.get(*pos) else {
        return Ok(Value::String(String::new()));
    };
    if first.indent <= parent_indent {
        return Ok(Value::String(String::new()));
    }
    let base_indent = first.indent;
    let mut parts = Vec::new();
    while let Some(cur) = lines.get(*pos) {
        if cur.indent < base_indent {
            break;
        }
        let extra = " ".repeat(cur.indent - base_indent);
        parts.push(format!("{extra}{}", cur.text));
        *pos += 1;
    }
    Ok(Value::String(parts.join("\n")))
}

fn split_mapping_key(text: &str) -> Option<(String, &str)> {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                let after = text.get(i + 1..)?;
                if after.is_empty() || after.starts_with(' ') {
                    let raw_key = unquote(text[..i].trim());
                    return (!raw_key.is_empty()).then_some((raw_key, after.trim()));
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        serde_json::from_str::<String>(s).unwrap_or_else(|_| s[1..s.len() - 1].to_owned())
    } else if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("''", "'")
    } else {
        s.to_owned()
    }
}

fn parse_scalar(raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return serde_json::from_str(trimmed)
            .map_err(|e| Error::invalid_input("invalid inline YAML collection", e));
    }
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        return Ok(Value::String(unquote(trimmed)));
    }
    match trimmed {
        "null" | "~" => Ok(Value::Null),
        "true" => Ok(Value::Bool(true)),
        "false" => Ok(Value::Bool(false)),
        _ => {
            if let Ok(n) = trimmed.parse::<i64>() {
                Ok(Value::Number(Number::from(n)))
            } else if let Ok(u) = trimmed.parse::<u64>() {
                Ok(Value::Number(Number::from(u)))
            } else {
                Ok(Value::String(trimmed.to_owned()))
            }
        }
    }
}
