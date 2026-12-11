//! Bounded YAML-subset/JSON parser and deterministic YAML emission for declarative documents.

use crate::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde_json::{Map, Number, Value};

const MAX_YAML_LINES: usize = 8_192;
const MAX_YAML_DEPTH: usize = 32;
/// YAML 1.2.2 §8.2.2 limits implicit mapping keys to 1024 Unicode characters.
const MAX_IMPLICIT_KEY_CHARS: usize = 1024;
/// libyaml-based consumers enforce the 1024-unit implicit key limit in UTF-8 bytes.
/// The emitter switches to explicit `? key` form above this byte cutoff so emitted
/// YAML remains accepted by both YAML 1.2.2 and libyaml parsers.
const MAX_EMITTED_IMPLICIT_KEY_BYTES: usize = 1024;

/// Parse either JSON or standard declarative YAML into [`serde_json::Value`].
pub fn parse_json_or_yaml(raw: &str) -> Result<Value> {
    if raw.len() > MAX_CONFIG_BYTES {
        return Err(Error::InvalidArgument(
            "manifest exceeds maximum 256 KiB size".into(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidArgument("empty authz manifest".into()));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|e| Error::InvalidArgument(format!("invalid JSON manifest: {e}").into()));
    }
    let lines = preprocess_lines(trimmed)?;
    if lines.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let (val, next) = parse_block(&lines, 0, lines[0].indent, 0)?;
    if next < lines.len() {
        return Err(Error::InvalidArgument(
            "unexpected trailing YAML content".into(),
        ));
    }
    Ok(val)
}

#[derive(Clone, Debug)]
struct YamlLine {
    indent: usize,
    text: String,
}

fn preprocess_lines(raw: &str) -> Result<Vec<YamlLine>> {
    let mut out = Vec::new();
    for raw_line in raw.lines() {
        if out.len() >= MAX_YAML_LINES {
            return Err(Error::InvalidArgument(
                "YAML manifest exceeds line limit".into(),
            ));
        }
        let no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let stripped = strip_unquoted_comment(no_cr);
        let trimmed_end = stripped.trim_end();
        if trimmed_end.trim().is_empty()
            || trimmed_end.trim() == "---"
            || trimmed_end.trim() == "..."
        {
            continue;
        }
        let indent = trimmed_end.bytes().take_while(|&b| b == b' ').count();
        if trimmed_end[..indent].contains('\t') {
            return Err(Error::InvalidArgument(
                "YAML indentation cannot contain tabs".into(),
            ));
        }
        out.push(YamlLine {
            indent,
            text: trimmed_end[indent..].to_owned(),
        });
    }
    Ok(out)
}

fn strip_unquoted_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
        } else if !in_double && b == b'\'' {
            in_single = !in_single;
        } else if !in_single
            && !in_double
            && b == b'#'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            return &line[..i];
        }
    }
    line
}

fn parse_block(
    lines: &[YamlLine],
    start: usize,
    base_indent: usize,
    depth: usize,
) -> Result<(Value, usize)> {
    if depth > MAX_YAML_DEPTH {
        return Err(Error::InvalidArgument(
            "YAML nesting exceeds depth limit".into(),
        ));
    }
    if start >= lines.len() {
        return Ok((Value::Null, start));
    }
    if is_seq_item(&lines[start].text) {
        parse_sequence(lines, start, base_indent, depth)
    } else {
        parse_mapping(lines, start, base_indent, depth)
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn parse_sequence(
    lines: &[YamlLine],
    mut idx: usize,
    base_indent: usize,
    depth: usize,
) -> Result<(Value, usize)> {
    let mut items = Vec::new();
    while idx < lines.len() && lines[idx].indent == base_indent && is_seq_item(&lines[idx].text) {
        let rest = lines[idx].text.strip_prefix('-').unwrap_or("").trim_start();
        if rest.is_empty() {
            idx += 1;
            if idx < lines.len() && lines[idx].indent > base_indent {
                let child_indent = lines[idx].indent;
                let (val, next_idx) = parse_block(lines, idx, child_indent, depth + 1)?;
                items.push(val);
                idx = next_idx;
            } else {
                items.push(Value::Null);
            }
        } else if let Some((k, v_opt)) = split_key_value(rest)? {
            let item_indent = base_indent + 2;
            let mut map = Map::new();
            let (first_val, mut next_idx) =
                parse_key_rhs(lines, idx, item_indent, v_opt, depth + 1)?;
            map.insert(k, first_val);
            while next_idx < lines.len()
                && lines[next_idx].indent >= item_indent
                && !is_seq_item(&lines[next_idx].text)
            {
                let (sub_k, sub_v_opt) = split_key_value(&lines[next_idx].text)?
                    .ok_or_else(|| Error::InvalidArgument("expected YAML mapping key".into()))?;
                let (sub_val, after_sub) = parse_key_rhs(
                    lines,
                    next_idx,
                    lines[next_idx].indent,
                    sub_v_opt,
                    depth + 1,
                )?;
                map.insert(sub_k, sub_val);
                next_idx = after_sub;
            }
            items.push(Value::Object(map));
            idx = next_idx;
        } else {
            items.push(parse_scalar_or_flow(rest)?);
            idx += 1;
        }
    }
    Ok((Value::Array(items), idx))
}

fn parse_mapping(
    lines: &[YamlLine],
    mut idx: usize,
    base_indent: usize,
    depth: usize,
) -> Result<(Value, usize)> {
    let mut map = Map::new();
    while idx < lines.len() && lines[idx].indent == base_indent && !is_seq_item(&lines[idx].text) {
        if let Some(rest) = lines[idx].text.strip_prefix("? ") {
            let key = parse_quoted_explicit_key(rest.trim())?;
            let next = idx + 1;
            if next < lines.len() && lines[next].indent > base_indent {
                return Err(Error::InvalidArgument(
                    "unsupported multiline YAML explicit mapping key".into(),
                ));
            }
            if next < lines.len()
                && lines[next].indent == base_indent
                && (lines[next].text == ":" || lines[next].text.starts_with(": "))
            {
                let after = lines[next].text.strip_prefix(':').unwrap_or("").trim();
                let val_opt = (!after.is_empty()).then_some(after);
                let (val, after_val) = parse_key_rhs(lines, next, base_indent, val_opt, depth + 1)?;
                map.insert(key, val);
                idx = after_val;
            } else {
                map.insert(key, Value::Null);
                idx = next;
            }
        } else {
            let (key, val_opt) = split_key_value(&lines[idx].text)?
                .ok_or_else(|| Error::InvalidArgument("expected YAML 'key: value' entry".into()))?;
            let (val, next_idx) = parse_key_rhs(lines, idx, base_indent, val_opt, depth + 1)?;
            map.insert(key, val);
            idx = next_idx;
        }
    }
    Ok((Value::Object(map), idx))
}

fn parse_key_rhs(
    lines: &[YamlLine],
    idx: usize,
    base_indent: usize,
    rhs: Option<&str>,
    depth: usize,
) -> Result<(Value, usize)> {
    match rhs {
        Some("|" | ">") => {
            let fold = rhs == Some(">");
            let mut next = idx + 1;
            if next >= lines.len() || lines[next].indent <= base_indent {
                return Ok((Value::String(String::new()), next));
            }
            let block_indent = lines[next].indent;
            let mut parts = Vec::new();
            while next < lines.len() && lines[next].indent >= block_indent {
                let extra = " ".repeat(lines[next].indent - block_indent);
                parts.push(format!("{extra}{}", lines[next].text));
                next += 1;
            }
            let joined = if fold {
                parts.join(" ")
            } else {
                parts.join("\n")
            };
            Ok((Value::String(joined), next))
        }
        Some(scalar) => Ok((parse_scalar_or_flow(scalar)?, idx + 1)),
        None => {
            let next = idx + 1;
            if next < lines.len() && lines[next].indent > base_indent {
                parse_block(lines, next, lines[next].indent, depth)
            } else if next < lines.len()
                && lines[next].indent == base_indent
                && is_seq_item(&lines[next].text)
            {
                parse_sequence(lines, next, base_indent, depth)
            } else {
                Ok((Value::Null, next))
            }
        }
    }
}

fn split_key_value(line: &str) -> Result<Option<(String, Option<&str>)>> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
        } else if !in_double && b == b'\'' {
            in_single = !in_single;
        } else if !in_single && !in_double && b == b':' {
            let after = &line[i + 1..];
            if after.is_empty() || after.starts_with(' ') {
                let raw_key = line[..i].trim();
                if raw_key.chars().count() > MAX_IMPLICIT_KEY_CHARS {
                    return Err(Error::InvalidArgument(
                        "YAML implicit mapping key exceeds 1024 characters".into(),
                    ));
                }
                let Some(key) = unquote_key(raw_key) else {
                    return Ok(None);
                };
                let rhs = after.trim();
                return Ok(Some((key, (!rhs.is_empty()).then_some(rhs))));
            }
        }
    }
    Ok(None)
}

fn parse_quoted_explicit_key(raw: &str) -> Result<String> {
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        unquote_str(raw)
    } else {
        Err(Error::InvalidArgument(
            "unsupported YAML explicit mapping key".into(),
        ))
    }
}

fn unquote_key(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
    {
        unquote_str(raw).ok()
    } else {
        Some(raw.to_owned())
    }
}

fn unquote_str(raw: &str) -> Result<String> {
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        serde_json::from_str::<String>(raw)
            .map_err(|_| Error::InvalidArgument("invalid quoted YAML string".into()))
    } else if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        Ok(raw[1..raw.len() - 1].replace("''", "'"))
    } else {
        Ok(raw.to_owned())
    }
}

fn parse_scalar_or_flow(raw: &str) -> Result<Value> {
    let t = raw.trim();
    if (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']')) {
        return serde_json::from_str(t).map_err(|e| {
            Error::InvalidArgument(format!("invalid inline JSON/YAML value: {e}").into())
        });
    }
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        return Ok(Value::String(unquote_str(t)?));
    }
    match t {
        "null" | "~" => Ok(Value::Null),
        "true" => Ok(Value::Bool(true)),
        "false" => Ok(Value::Bool(false)),
        _ => {
            if let Ok(i) = t.parse::<i64>() {
                return Ok(Value::Number(Number::from(i)));
            }
            if let Ok(u) = t.parse::<u64>() {
                return Ok(Value::Number(Number::from(u)));
            }
            if let Ok(f) = t.parse::<f64>()
                && f.is_finite()
                && let Some(num) = Number::from_f64(f)
            {
                return Ok(Value::Number(num));
            }
            Ok(Value::String(t.to_owned()))
        }
    }
}

/// Emit a deterministic block-style YAML document. Quoting strings with the
/// JSON escape grammar prevents YAML implicit typing (including YAML 1.1
/// booleans and timestamps). Empty collections retain their exact type.
pub fn emit_yaml(value: &Value) -> String {
    let mut out = String::new();
    emit_node(value, 0, &mut out);
    out
}

fn is_block(value: &Value) -> bool {
    matches!(value, Value::Object(map) if !map.is_empty())
        || matches!(value, Value::Array(items) if !items.is_empty())
}

fn emit_node(value: &Value, indent: usize, out: &mut String) {
    let padding = " ".repeat(indent);
    match value {
        Value::Object(map) if !map.is_empty() => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort_unstable();
            let mut encoded_key = String::new();
            for key in keys {
                encoded_key.clear();
                emit_quoted(key, &mut encoded_key);
                if encoded_key.len() > MAX_EMITTED_IMPLICIT_KEY_BYTES {
                    out.push_str(&padding);
                    out.push_str("? ");
                    out.push_str(&encoded_key);
                    out.push('\n');
                    out.push_str(&padding);
                    out.push(':');
                } else {
                    out.push_str(&padding);
                    out.push_str(&encoded_key);
                    out.push(':');
                }
                emit_after_indicator(&map[key], indent, out);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for item in items {
                out.push_str(&padding);
                out.push('-');
                emit_after_indicator(item, indent, out);
            }
        }
        _ => {
            out.push_str(&padding);
            emit_scalar(value, out);
            out.push('\n');
        }
    }
}

fn emit_after_indicator(value: &Value, indent: usize, out: &mut String) {
    if is_block(value) {
        out.push('\n');
        emit_node(value, indent + 2, out);
    } else {
        out.push(' ');
        emit_scalar(value, out);
        out.push('\n');
    }
}

fn emit_scalar(value: &Value, out: &mut String) {
    if let Value::String(text) = value {
        emit_quoted(text, out);
    } else {
        out.push_str(&value.to_string());
    }
}

fn emit_quoted(text: &str, out: &mut String) {
    // JSON double-quoted syntax is a subset of YAML. Escape the additional
    // Unicode controls and separators that YAML would reject or fold.
    for ch in Value::String(text.to_owned()).to_string().chars() {
        if matches!(
            ch,
            '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}'
        ) {
            out.push_str(&format!("\\u{:04x}", u32::from(ch)));
        } else {
            out.push(ch);
        }
    }
}

#[cfg(test)]
mod emitter_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn emits_sorted_blocks_and_preserves_ambiguous_scalars() {
        let one = json!({
            "yes": "yes",
            "a: #": ["true", {"null": "line\n\"quoted\""}, null, [], {}],
            "number": "123",
        });
        let mut other = Map::new();
        other.insert("number".into(), one["number"].clone());
        other.insert("yes".into(), one["yes"].clone());
        other.insert("a: #".into(), one["a: #"].clone());
        let expected = concat!(
            "\"a: #\":\n",
            "  - \"true\"\n",
            "  -\n",
            "    \"null\": \"line\\n\\\"quoted\\\"\"\n",
            "  - null\n",
            "  - []\n",
            "  - {}\n",
            "\"number\": \"123\"\n",
            "\"yes\": \"yes\"\n",
        );
        assert_eq!(emit_yaml(&one), expected);
        assert_eq!(emit_yaml(&Value::Object(other)), expected);
        assert_eq!(parse_json_or_yaml(expected).unwrap(), one);
        assert_eq!(parse_with_independent_yaml_consumer(expected).unwrap(), one);
        let unicode = json!({"line": "a\u{85}b\u{2028}c\u{2029}d\u{7f}"});
        let emitted_unicode = emit_yaml(&unicode);
        assert_eq!(
            emitted_unicode,
            "\"line\": \"a\\u0085b\\u2028c\\u2029d\\u007f\"\n"
        );
        assert_eq!(parse_json_or_yaml(&emitted_unicode).unwrap(), unicode);
        assert_eq!(
            parse_with_independent_yaml_consumer(&emitted_unicode).unwrap(),
            unicode
        );
    }

    #[test]
    fn emits_explicit_keys_above_yaml_implicit_key_limit() {
        let exact_implicit = "a".repeat(MAX_IMPLICIT_KEY_CHARS - 2);
        let over_by_one = "b".repeat(MAX_IMPLICIT_KEY_CHARS - 1);
        // 171 ASCII control chars encode as `\u0001` (6 bytes each) + 2 quotes = 1028 > 1024.
        let heavily_escaped = "\u{0001}".repeat(171);
        // 340 3-byte UTF-8 chars + 2 quotes = 1022 UTF-8 bytes <= 1024 (stays implicit).
        let multibyte_implicit = "한".repeat(340);
        // 341 3-byte UTF-8 chars + 2 quotes = 1025 UTF-8 bytes > 1024, but only 343 Unicode
        // chars <= 1024: emitter uses explicit form for libyaml compatibility while the
        // shared parser keeps accepting implicit form per YAML 1.2.2 §8.2.2.
        let multibyte_over_bytes = "한".repeat(341);
        // 1022 multi-byte chars + 2 quotes = 1024 Unicode chars (exact parser char limit).
        let multibyte_exact_chars = "한".repeat(MAX_IMPLICIT_KEY_CHARS - 2);
        // 1023 multi-byte chars + 2 quotes = 1025 Unicode chars (exceeds both limits).
        let multibyte_explicit = "한".repeat(MAX_IMPLICIT_KEY_CHARS - 1);

        let mut nested = Map::new();
        nested.insert(over_by_one.clone(), json!({"inner": [1, {"k": "v"}]}));
        nested.insert(exact_implicit.clone(), json!("at-limit"));
        nested.insert(heavily_escaped.clone(), json!([]));
        nested.insert(multibyte_implicit.clone(), json!({}));
        nested.insert(multibyte_over_bytes.clone(), json!("over-bytes"));
        nested.insert(multibyte_explicit.clone(), json!(null));
        let doc = json!({
            "nested": Value::Object(nested),
            "seq": [{ over_by_one.clone(): "in-seq" }],
        });

        let yaml = emit_yaml(&doc);
        // Boundary: <=1024 encoded UTF-8 bytes stays implicit; >1024 becomes explicit.
        assert!(yaml.contains(&format!("  \"{exact_implicit}\": \"at-limit\"\n")));
        assert!(yaml.contains(&format!("  ? \"{over_by_one}\"\n  :\n    \"inner\":\n")));
        assert!(yaml.contains(&format!("  \"{multibyte_implicit}\": {{}}\n")));
        assert!(yaml.contains(&format!(
            "  ? \"{multibyte_over_bytes}\"\n  : \"over-bytes\"\n"
        )));
        assert!(yaml.contains(&format!("  ? \"{multibyte_explicit}\"\n  : null\n")));
        let escaped_key = format!("\"{}\"", "\\u0001".repeat(171));
        assert!(yaml.contains(&format!("  ? {escaped_key}\n  : []\n")));
        assert!(yaml.contains(&format!("    ? \"{over_by_one}\"\n    : \"in-seq\"\n")));

        // Deterministic ordering and round-trip through our YAML parser.
        assert_eq!(parse_json_or_yaml(&yaml).unwrap(), doc);

        // Parser enforces YAML 1.2.2's 1024-character limit: >1024 chars is rejected.
        for over_chars_key in [&over_by_one, &multibyte_explicit] {
            let invalid_implicit = format!("\"{over_chars_key}\": \"v\"\n");
            assert!(parse_json_or_yaml(&invalid_implicit).is_err());
            assert!(parse_with_independent_yaml_consumer(&invalid_implicit).is_err());
        }

        // Parser accepts valid <=1024-character multibyte implicit keys even above 1024 UTF-8 bytes,
        // while the emitted explicit form is accepted by the independent libyaml consumer.
        let multibyte_doc = json!({ multibyte_over_bytes.clone(): "over-bytes" });
        let multibyte_implicit_yaml = format!("\"{multibyte_over_bytes}\": \"over-bytes\"\n");
        assert_eq!(
            parse_json_or_yaml(&multibyte_implicit_yaml).unwrap(),
            multibyte_doc
        );
        let multibyte_emitted = emit_yaml(&multibyte_doc);
        assert_eq!(
            multibyte_emitted,
            format!("? \"{multibyte_over_bytes}\"\n: \"over-bytes\"\n")
        );
        assert_eq!(
            parse_with_independent_yaml_consumer(&multibyte_emitted)
                .expect("independent YAML consumer rejected emitted explicit multibyte key"),
            multibyte_doc
        );
        let exact_chars_yaml = format!("\"{multibyte_exact_chars}\": \"at-char-limit\"\n");
        assert_eq!(
            parse_json_or_yaml(&exact_chars_yaml).unwrap(),
            json!({ multibyte_exact_chars: "at-char-limit" })
        );

        // AuthzManifest::parse accepts the 341x"한" implicit key inside an inline policy mapping.
        let manifest_yaml = format!(
            concat!(
                "roles:\n",
                "  - name: runner\n",
                "    trust_policy:\n",
                "      Version: \"2012-10-17\"\n",
                "      Statement:\n",
                "        - Effect: Allow\n",
                "          Principal: \"*\"\n",
                "          Action: \"sts:AssumeRole\"\n",
                "    inline_policy:\n",
                "      Version: \"2012-10-17\"\n",
                "      Statement:\n",
                "        - Effect: Allow\n",
                "          Action: \"{action}\"\n",
                "          Resource: \"arn:gamja:s3:::bucket/*\"\n",
                "          Condition:\n",
                "            StringEquals:\n",
                "              \"{key}\": \"ok\"\n",
            ),
            action = crate::iam_actions::s3::GET_OBJECT,
            key = multibyte_over_bytes
        );
        let manifest = crate::authz::AuthzManifest::parse(&manifest_yaml)
            .expect("AuthzManifest::parse rejected valid multibyte implicit key");
        assert_eq!(manifest.roles.len(), 1);
        let Some(crate::authz::PolicyDocInput::Object(inline_policy)) =
            &manifest.roles[0].inline_policy
        else {
            panic!("expected inline_policy object");
        };
        assert_eq!(
            inline_policy["Statement"][0]["Condition"]["StringEquals"][&multibyte_over_bytes],
            json!("ok")
        );

        // Independent in-repo YAML parser must accept the boundary fixture and match `doc`.
        let parsed = parse_with_independent_yaml_consumer(&yaml)
            .expect("independent YAML consumer rejected emitted YAML");
        assert_eq!(parsed, doc);
    }

    #[test]
    fn rejects_unsupported_explicit_keys_and_trailing_content() {
        let block_scalar_key = concat!("? |\n", "  multiline_key\n", ": value\n", "sibling: 1\n",);
        assert!(parse_json_or_yaml(block_scalar_key).is_err());

        let indented_continuation = concat!(
            "? \"quoted_key\"\n",
            "  continuation\n",
            ": value\n",
            "sibling: 1\n",
        );
        assert!(parse_json_or_yaml(indented_continuation).is_err());

        let unquoted_explicit_key = concat!("? bare_key\n", ": value\n", "sibling: 1\n",);
        assert!(parse_json_or_yaml(unquoted_explicit_key).is_err());

        let trailing_indented = concat!("a: 1\n", "  stray: 2\n",);
        assert!(parse_json_or_yaml(trailing_indented).is_err());
    }

    fn parse_with_independent_yaml_consumer(
        yaml: &str,
    ) -> std::result::Result<Value, serde_yaml_ng::Error> {
        serde_yaml_ng::from_str(yaml)
    }
}
