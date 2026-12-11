//! SQL identifier quoting, keyset predicate builders, and opaque cursor codec for [`super::RdbBrowser`].

use crate::data_source::{DataSourceError, Value};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64_URL};

pub(crate) fn quote_ident(ident: &str) -> Result<String, DataSourceError> {
    if ident.is_empty() || ident.contains('\0') {
        return Err(DataSourceError::InvalidArgument(
            "SQL identifier must be non-empty and contain no NUL bytes".into(),
        ));
    }
    Ok(format!("\"{}\"", ident.replace('"', "\"\"")))
}

pub(crate) fn build_keyset_predicate(key_fields: &[String]) -> Result<String, DataSourceError> {
    if key_fields.len() == 1 {
        return Ok(format!(" WHERE {} > :pk0", quote_ident(&key_fields[0])?));
    }
    let lhs = key_fields
        .iter()
        .map(|k| quote_ident(k))
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let rhs = (0..key_fields.len())
        .map(|i| format!(":pk{i}"))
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
