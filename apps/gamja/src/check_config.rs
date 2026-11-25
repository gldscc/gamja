//! Lightweight pure-TOML + `GAMJA_CONFIG__*` schema validator for `gamja native check-config`.
//!
//! Preserves zero-device-open render-only deploy validation (`.config/checks/deploy.py` and
//! `dev/helm/tests/check.py`) without pulling any embedded protocol/web server crates into `gamja`.

use ipnet::IpNet;
use model::{Error, Result};
use std::{
    collections::BTreeSet,
    env,
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::Path,
};
use toml::Value;
use url::Url;

const MAX_CONFIG_BYTES: usize = 256 * 1024;
const ENV_PREFIX: &str = "GAMJA_CONFIG__";

pub fn check_file(path: &Path) -> Result<()> {
    let mut file = File::open(path)?;
    let mut raw = Vec::new();
    file.by_ref()
        .take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_CONFIG_BYTES {
        return Err(Error::InvalidArgument(
            "native configuration file exceeds 256 KiB limit",
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| Error::InvalidArgument("native configuration must be UTF-8"))?;
    let mut doc: Value =
        toml::from_str(text).map_err(|_| Error::InvalidArgument("invalid TOML configuration"))?;
    apply_env_overrides(&mut doc, env::vars())?;
    validate_document(&doc)
}

pub fn check_env() -> Result<()> {
    let mut doc = Value::Table(toml::map::Map::new());
    apply_env_overrides(&mut doc, env::vars())?;
    validate_document(&doc)
}

fn apply_env_overrides(
    doc: &mut Value,
    vars: impl Iterator<Item = (String, String)>,
) -> Result<()> {
    let mut entries: Vec<(String, String)> =
        vars.filter(|(k, _)| k.starts_with(ENV_PREFIX)).collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (key, raw_value) in entries {
        let suffix = &key[ENV_PREFIX.len()..];
        let parts: Vec<String> = suffix
            .split("__")
            .filter(|part| !part.is_empty())
            .map(|part| part.to_ascii_lowercase())
            .collect();
        if parts.is_empty() {
            return Err(Error::InvalidArgument("empty GAMJA_CONFIG__ override key"));
        }
        let parsed = parse_override_value(&raw_value)?;
        insert_nested(doc, &parts, parsed)?;
    }
    Ok(())
}

fn parse_override_value(raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Value::String(String::new()));
    }
    if trimmed == "true" {
        return Ok(Value::Boolean(true));
    }
    if trimmed == "false" {
        return Ok(Value::Boolean(false));
    }
    if let Ok(int_val) = trimmed.parse::<i64>() {
        return Ok(Value::Integer(int_val));
    }
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let json_val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|_| Error::InvalidArgument("invalid JSON value in GAMJA_CONFIG__ override"))?;
        return json_to_toml(json_val);
    }
    Ok(Value::String(raw.to_owned()))
}

fn json_to_toml(val: serde_json::Value) -> Result<Value> {
    match val {
        serde_json::Value::Null => Err(Error::InvalidArgument(
            "null is not valid in TOML configuration override",
        )),
        serde_json::Value::Bool(b) => Ok(Value::Boolean(b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Integer(i))
            } else if let Some(u) = n.as_u64().and_then(|u| i64::try_from(u).ok()) {
                Ok(Value::Integer(u))
            } else if let Some(f) = n.as_f64() {
                Ok(Value::Float(f))
            } else {
                Err(Error::InvalidArgument(
                    "numeric overflow in config override",
                ))
            }
        }
        serde_json::Value::String(s) => Ok(Value::String(s)),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_toml(item)?);
            }
            Ok(Value::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut table = toml::map::Map::new();
            for (k, v) in map {
                if !v.is_null() {
                    table.insert(k, json_to_toml(v)?);
                }
            }
            Ok(Value::Table(table))
        }
    }
}

fn insert_nested(root: &mut Value, path: &[String], value: Value) -> Result<()> {
    let mut cur = root;
    for segment in &path[..path.len() - 1] {
        let table = cur.as_table_mut().ok_or(Error::InvalidArgument(
            "config override collides with non-table",
        ))?;
        cur = table
            .entry(segment.clone())
            .or_insert_with(|| Value::Table(toml::map::Map::new()));
    }
    let leaf = cur.as_table_mut().ok_or(Error::InvalidArgument(
        "config override parent is not a table",
    ))?;
    leaf.insert(path[path.len() - 1].clone(), value);
    Ok(())
}

fn validate_document(doc: &Value) -> Result<()> {
    let table = doc
        .as_table()
        .ok_or(Error::InvalidArgument("configuration root must be a table"))?;

    // Devices: 1..=32 distinct non-empty paths.
    let devices = table
        .get("devices")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidArgument("devices list is required"))?;
    if devices.is_empty() || devices.len() > 32 {
        return Err(Error::InvalidArgument(
            "devices must contain between 1 and 32 entries",
        ));
    }
    let mut seen_devices = BTreeSet::new();
    for item in devices {
        let path = item
            .as_str()
            .ok_or(Error::InvalidArgument("device path must be a string"))?;
        if path.is_empty() || !seen_devices.insert(path) {
            return Err(Error::InvalidArgument(
                "device paths must be non-empty and distinct",
            ));
        }
    }

    // Optional limits validation.
    if let Some(limits) = table.get("limits").and_then(Value::as_table) {
        for key in [
            "memory_bytes",
            "max_transfer_bytes",
            "max_write_waiters",
            "max_io_concurrency",
        ] {
            if let Some(val) = limits.get(key) {
                let n = val
                    .as_integer()
                    .ok_or(Error::InvalidArgument("limits field must be an integer"))?;
                if n <= 0 {
                    return Err(Error::InvalidArgument("limits field must be positive"));
                }
            }
        }
    }

    // Optional health bind validation.
    if let Some(health) = table.get("health").and_then(Value::as_table)
        && let Some(bind) = health.get("bind").and_then(Value::as_str)
    {
        bind.parse::<SocketAddr>()
            .map_err(|_| Error::InvalidArgument("invalid health.bind socket address"))?;
    }

    // Optional auth section validation.
    if let Some(auth) = table.get("auth").and_then(Value::as_table) {
        if let Some(bind) = auth.get("bind").and_then(Value::as_str) {
            bind.parse::<SocketAddr>()
                .map_err(|_| Error::InvalidArgument("invalid auth.bind socket address"))?;
        }
        if let Some(origin) = auth.get("public_origin").and_then(Value::as_str) {
            let parsed = Url::parse(origin)
                .map_err(|_| Error::InvalidArgument("invalid auth.public_origin URL"))?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(Error::InvalidArgument(
                    "auth.public_origin must be an http or https origin",
                ));
            }
        }
        if let Some(ips) = auth.get("trusted_proxy_ips").and_then(Value::as_array) {
            for ip in ips {
                let s = ip
                    .as_str()
                    .ok_or(Error::InvalidArgument("trusted_proxy_ips must be strings"))?;
                s.parse::<IpAddr>()
                    .map_err(|_| Error::InvalidArgument("invalid IP in trusted_proxy_ips"))?;
            }
        }
        if let Some(cidrs) = auth.get("trusted_proxy_cidrs").and_then(Value::as_array) {
            for cidr in cidrs {
                let s = cidr.as_str().ok_or(Error::InvalidArgument(
                    "trusted_proxy_cidrs must be strings",
                ))?;
                s.parse::<IpNet>()
                    .map_err(|_| Error::InvalidArgument("invalid CIDR in trusted_proxy_cidrs"))?;
            }
        }
    }

    // Optional s3 / nfs / registry / block bind checks.
    for section in ["s3", "nfs", "registry", "block"] {
        if let Some(sub) = table.get(section).and_then(Value::as_table)
            && let Some(bind) = sub.get("bind").and_then(Value::as_str)
        {
            bind.parse::<SocketAddr>()
                .map_err(|_| Error::InvalidArgument("invalid service bind socket address"))?;
        }
    }

    Ok(())
}
