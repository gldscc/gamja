use super::*;
use serde_json::Value;
pub(super) fn capture(
    scopes: &[String],
    extra: &BTreeMap<String, Value>,
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut out = BTreeMap::new();
    for scope in scopes {
        if matches!(scope.as_str(), "groups" | "roles" | "sub") {
            continue;
        }
        if scope == "email" && extra.get("email_verified") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(value) = lookup(extra, scope) else {
            continue;
        };
        let values: Vec<_> = match value {
            Value::Array(values) => values.iter().filter_map(scalar).collect(),
            value => scalar(value).into_iter().collect(),
        };
        if values.len() > 64 || values.iter().any(|s| s.is_empty() || s.len() > 256) {
            return Err(Error::Unauthorized);
        }
        out.insert(scope.clone(), values);
    }
    Ok(out)
}
fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Bool(v) => Some(v.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
fn lookup<'a>(extra: &'a BTreeMap<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(value) = extra.get(path) {
        return Some(value);
    }
    let mut parts = path.split('.');
    let mut value = extra.get(parts.next()?)?;
    for part in parts {
        value = value.get(part)?;
    }
    Some(value)
}
