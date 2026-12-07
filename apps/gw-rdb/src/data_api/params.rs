//! Named `:param` -> positional `$N` SQL rewriter for AWS RDS Data API.

use super::{error::DataApiError, types::SqlParameter};
use contracts::rdb::RdbValue;
use std::collections::HashMap;

/// Rewrite `:name` named parameters in `sql` into `$1, $2, ...` while ignoring `::type` casts,
/// string literals, quoted identifiers, dollar quotes, and comments.
///
/// Returns `(rewritten_sql, ordered_param_names)`.
pub fn rewrite_named_sql(sql: &str) -> (String, Vec<String>) {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 16);
    let mut name_to_idx: HashMap<String, usize> = HashMap::new();
    let mut ordered_names: Vec<String> = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                let end = skip_quoted(bytes, i, b'\'');
                out.push_str(&sql[i..end]);
                i = end;
            }
            b'"' => {
                let end = skip_quoted(bytes, i, b'"');
                out.push_str(&sql[i..end]);
                i = end;
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                let end = skip_line_comment(bytes, i + 2);
                out.push_str(&sql[i..end]);
                i = end;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let end = skip_block_comment(bytes, i + 2);
                out.push_str(&sql[i..end]);
                i = end;
            }
            b':' => {
                // Skip PostgreSQL `::type` casts and `:=` assignments.
                if bytes.get(i + 1) == Some(&b':') || bytes.get(i + 1) == Some(&b'=') {
                    out.push_str(&sql[i..i + 2]);
                    i += 2;
                    continue;
                }
                let start = i + 1;
                if start < bytes.len()
                    && (bytes[start].is_ascii_alphabetic() || bytes[start] == b'_')
                {
                    let mut end = start + 1;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    let name = &sql[start..end];
                    let idx = if let Some(&existing) = name_to_idx.get(name) {
                        existing
                    } else {
                        let next_idx = ordered_names.len() + 1;
                        name_to_idx.insert(name.to_owned(), next_idx);
                        ordered_names.push(name.to_owned());
                        next_idx
                    };
                    out.push('$');
                    out.push_str(&idx.to_string());
                    i = end;
                } else {
                    out.push(':');
                    i += 1;
                }
            }
            _ => {
                let ch = sql[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    (out, ordered_names)
}

/// Bind a single AWS `SqlParameter` list to positional `Vec<RdbValue>` matching `ordered_names`.
///
/// If `ordered_names` is empty (e.g. caller passed `$1, $2` directly), binds parameters in order.
pub fn bind_parameters(
    ordered_names: &[String],
    params: &[SqlParameter],
) -> Result<Vec<RdbValue>, DataApiError> {
    if ordered_names.is_empty() {
        return params
            .iter()
            .map(|p| p.value.to_rdb(p.type_hint.as_deref()))
            .collect();
    }
    let by_name: HashMap<&str, &SqlParameter> =
        params.iter().map(|p| (p.name.as_str(), p)).collect();
    let mut out = Vec::with_capacity(ordered_names.len());
    for name in ordered_names {
        let param = by_name
            .get(name.as_str())
            .ok_or_else(|| DataApiError::bad_request(format!("missing SQL parameter ':{name}'")))?;
        out.push(param.value.to_rdb(param.type_hint.as_deref())?);
    }
    Ok(out)
}

fn skip_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 1usize;
    while i + 1 < bytes.len() && depth > 0 {
        if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i.min(bytes.len())
}
