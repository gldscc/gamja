//! SQL identifier quoting, typed keyset predicate builders, unique-key validation,
//! and opaque cursor codec for [`super::RdbBrowser`].

use crate::data_source::{CollectionSchema, DataSourceError, ItemKey, Value};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64_URL};
use std::collections::{HashMap, HashSet};

pub(crate) fn quote_ident(ident: &str) -> Result<String, DataSourceError> {
    if ident.is_empty() || ident.contains('\0') {
        return Err(DataSourceError::InvalidArgument(
            "SQL identifier must be non-empty and contain no NUL bytes".into(),
        ));
    }
    Ok(format!("\"{}\"", ident.replace('"', "\"\"")))
}

/// Normalize a SQL column `data_type` by lowercasing, trimming, and stripping optional
/// parenthesized precision/scale modifiers (e.g. `timestamp(6) with time zone` ->
/// `timestamp with time zone`, `numeric(10, 2)` -> `numeric`).
fn normalize_sql_type(data_type: &str) -> String {
    let mut out = String::with_capacity(data_type.len());
    let mut depth = 0u32;
    for ch in data_type.trim().chars() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch.to_ascii_lowercase()),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Return the canonical SQL cast type for columns that `gw-rdb` serializes as strings
/// across the AWS RDS Data API wire (`uuid`, `timestamp`, `timestamptz`, `numeric`, `jsonb`).
pub(crate) fn sql_cast_target(data_type: &str) -> Option<&'static str> {
    match normalize_sql_type(data_type).as_str() {
        "uuid" => Some("uuid"),
        "timestamp" | "timestamp without time zone" => Some("timestamp"),
        "timestamptz" | "timestamp with time zone" => Some("timestamptz"),
        "numeric" | "decimal" => Some("numeric"),
        "json" | "jsonb" => Some("jsonb"),
        _ => None,
    }
}

/// Return the AWS RDS Data API `typeHint` for string-serialized SQL types.
pub(crate) fn type_hint_for_sql_type(data_type: &str) -> Option<String> {
    match normalize_sql_type(data_type).as_str() {
        "uuid" => Some("UUID".to_owned()),
        "timestamp"
        | "timestamp without time zone"
        | "timestamptz"
        | "timestamp with time zone" => Some("TIMESTAMP".to_owned()),
        "numeric" | "decimal" => Some("DECIMAL".to_owned()),
        "json" | "jsonb" => Some("JSON".to_owned()),
        _ => None,
    }
}

/// Format a named parameter placeholder, wrapping string-serialized SQL types in an explicit
/// `CAST(:name AS <type>)` so the engine preserves the column's SQL type for index/PK seeking.
pub(crate) fn typed_param_expr(param_name: &str, data_type: &str) -> String {
    match sql_cast_target(data_type) {
        Some(target) => format!("CAST(:{param_name} AS {target})"),
        None => format!(":{param_name}"),
    }
}

/// Resolve each primary-key column in `schema.key_fields` to `(column_name, data_type)`.
pub(crate) fn resolve_key_columns(
    schema: &CollectionSchema,
) -> Result<Vec<(&str, &str)>, DataSourceError> {
    schema
        .key_fields
        .iter()
        .map(|pk| {
            let field = schema
                .fields
                .iter()
                .find(|f| f.name == *pk)
                .ok_or_else(|| DataSourceError::Backend {
                    message: format!("primary key column '{pk}' missing from table schema"),
                    request_id: None,
                })?;
            Ok((field.name.as_str(), field.data_type.as_str()))
        })
        .collect()
}

/// Validate that `key` supplies the table's complete unique primary key with each key column
/// provided exactly once and non-null, returning `(column_name, data_type, value)` in PK order.
pub(crate) fn validate_unique_item_key<'a>(
    schema: &'a CollectionSchema,
    key: &'a ItemKey,
) -> Result<Vec<(&'a str, &'a str, &'a Value)>, DataSourceError> {
    if schema.key_fields.is_empty() {
        return Err(DataSourceError::InvalidArgument(format!(
            "table '{}' has no primary key for point lookup",
            schema.collection.id
        )));
    }
    let pk_cols = resolve_key_columns(schema)?;
    let pk_set: HashSet<&str> = pk_cols.iter().map(|(name, _)| *name).collect();

    let mut provided: HashMap<&str, &Value> = HashMap::with_capacity(key.values.len());
    for (col, val) in &key.values {
        if !pk_set.contains(col.as_str()) {
            return Err(DataSourceError::InvalidArgument(format!(
                "column '{col}' is not part of the primary key"
            )));
        }
        if provided.insert(col.as_str(), val).is_some() {
            return Err(DataSourceError::InvalidArgument(format!(
                "duplicate primary key column '{col}'"
            )));
        }
    }

    let mut ordered = Vec::with_capacity(pk_cols.len());
    for (pk_name, data_type) in pk_cols {
        let Some(&val) = provided.get(pk_name) else {
            return Err(DataSourceError::InvalidArgument(format!(
                "missing primary key column '{pk_name}'"
            )));
        };
        if val.is_null() {
            return Err(DataSourceError::InvalidArgument(format!(
                "primary key column '{pk_name}' must not be NULL"
            )));
        }
        ordered.push((pk_name, data_type, val));
    }
    Ok(ordered)
}

pub(crate) fn build_keyset_predicate(key_cols: &[(&str, &str)]) -> Result<String, DataSourceError> {
    if key_cols.len() == 1 {
        let (col, data_type) = key_cols[0];
        return Ok(format!(
            " WHERE {} > {}",
            quote_ident(col)?,
            typed_param_expr("pk0", data_type)
        ));
    }
    let lhs = key_cols
        .iter()
        .map(|(col, _)| quote_ident(col))
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let rhs = key_cols
        .iter()
        .enumerate()
        .map(|(i, (_, data_type))| typed_param_expr(&format!("pk{i}"), data_type))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(" WHERE ({lhs}) > ({rhs})"))
}

pub(crate) fn encode_cursor(values: &[Value]) -> Result<String, DataSourceError> {
    let raw = serde_json::to_vec(values).map_err(|e| {
        DataSourceError::InvalidArgument(format!("failed to encode keyset cursor: {e}"))
    })?;
    Ok(B64_URL.encode(raw))
}

pub(crate) fn decode_cursor(
    cursor: &str,
    expected_len: usize,
) -> Result<Vec<Value>, DataSourceError> {
    let bytes = B64_URL
        .decode(cursor)
        .map_err(|_| DataSourceError::InvalidArgument("invalid keyset cursor encoding".into()))?;
    let vals: Vec<Value> = serde_json::from_slice(&bytes)
        .map_err(|_| DataSourceError::InvalidArgument("invalid keyset cursor payload".into()))?;
    if vals.len() != expected_len {
        return Err(DataSourceError::InvalidArgument(format!(
            "keyset cursor has {} values, expected {expected_len}",
            vals.len()
        )));
    }
    Ok(vals)
}

/// Format a standalone rollback failure (when the SQL statement itself succeeded),
/// preserving error classification and `request_id`.
pub(crate) fn format_rollback_failure(err: DataSourceError) -> DataSourceError {
    match err {
        DataSourceError::AccessDenied {
            message,
            request_id,
        } => DataSourceError::AccessDenied {
            message: format!("read-only transaction rollback failed: {message}"),
            request_id,
        },
        DataSourceError::UnsupportedAuthMethod { message } => {
            DataSourceError::UnsupportedAuthMethod {
                message: format!("read-only transaction rollback failed: {message}"),
            }
        }
        DataSourceError::Timeout {
            message,
            request_id,
        } => DataSourceError::Timeout {
            message: format!("read-only transaction rollback failed: {message}"),
            request_id,
        },
        DataSourceError::Backend {
            message,
            request_id,
        } => DataSourceError::Backend {
            message: format!("read-only transaction rollback failed: {message}"),
            request_id,
        },
        other => DataSourceError::Backend {
            request_id: other.request_id().map(str::to_owned),
            message: format!("read-only transaction rollback failed: {other}"),
        },
    }
}

/// Attach a rollback failure (including its request ID when available) onto a failed
/// statement error so neither the query failure nor the leaked-transaction cleanup failure is lost.
pub(crate) fn attach_rollback_failure(
    exec_err: DataSourceError,
    rb_err: DataSourceError,
) -> DataSourceError {
    let rb_req_id = rb_err.request_id().map(str::to_owned);
    let rb_raw_msg = match &rb_err {
        DataSourceError::AccessDenied { message, .. }
        | DataSourceError::UnsupportedAuthMethod { message }
        | DataSourceError::ReadOnlyViolation { message, .. }
        | DataSourceError::Timeout { message, .. }
        | DataSourceError::PagingUnavailable { message }
        | DataSourceError::InvalidArgument(message)
        | DataSourceError::NotFound(message)
        | DataSourceError::Backend { message, .. } => message.as_str(),
    };
    let rb_suffix = match &rb_req_id {
        Some(id) => {
            format!("transaction rollback also failed: {rb_raw_msg} (Rollback Request ID: {id})")
        }
        None => format!("transaction rollback also failed: {rb_raw_msg}"),
    };

    match exec_err {
        DataSourceError::AccessDenied {
            message,
            request_id,
        } => DataSourceError::AccessDenied {
            message: format!("{message}; {rb_suffix}"),
            request_id: request_id.or(rb_req_id),
        },
        DataSourceError::UnsupportedAuthMethod { message } => {
            DataSourceError::UnsupportedAuthMethod {
                message: format!("{message}; {rb_suffix}"),
            }
        }
        DataSourceError::ReadOnlyViolation {
            message,
            request_id,
        } => DataSourceError::ReadOnlyViolation {
            message: format!("{message}; {rb_suffix}"),
            request_id: request_id.or(rb_req_id),
        },
        DataSourceError::Timeout {
            message,
            request_id,
        } => DataSourceError::Timeout {
            message: format!("{message}; {rb_suffix}"),
            request_id: request_id.or(rb_req_id),
        },
        DataSourceError::PagingUnavailable { message } => DataSourceError::PagingUnavailable {
            message: format!("{message}; {rb_suffix}"),
        },
        DataSourceError::InvalidArgument(message) => {
            DataSourceError::InvalidArgument(format!("{message}; {rb_suffix}"))
        }
        DataSourceError::NotFound(message) => {
            DataSourceError::NotFound(format!("{message}; {rb_suffix}"))
        }
        DataSourceError::Backend {
            message,
            request_id,
        } => DataSourceError::Backend {
            message: format!("{message}; {rb_suffix}"),
            request_id: request_id.or(rb_req_id),
        },
    }
}
