//! Compose YAML inspection, directory discovery, and env-interpolation resolution (SSOT).

use super::{
    spec::{DEFAULT_PROJECT_NAME, OptionalService, ServiceSpec, StackProfile},
    state::EnvFile,
};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Read each service's `GAMJA_JOIN_TOKEN: ${<ENV_KEY>:-}` variable name directly from the
/// active `deploy/docker/compose*.yaml` files (SSOT).
pub fn resolve_service_token_env_keys(
    compose_dir: &Path,
    profile: StackProfile,
) -> Result<BTreeMap<String, String>> {
    let mut keys = BTreeMap::new();
    for file in profile.compose_files() {
        let raw = model::fs::read_text(&compose_dir.join(file), MAX_CONFIG_BYTES)?;
        extract_compose_service_env(&raw, "GAMJA_JOIN_TOKEN:", &mut |svc, val| {
            if let Some(var) = extract_compose_env_var(val) {
                keys.insert(svc.to_owned(), var.to_owned());
            }
        });
    }
    Ok(keys)
}

/// Resolve each workload's effective `GAMJA_NODE_ID` directly from the active Compose YAML files
/// evaluated against the authoritative `<state-dir>/.env` file (SSOT), validating every node ID.
pub fn resolve_service_node_ids(
    compose_dir: &Path,
    profile: StackProfile,
    workloads: &[ServiceSpec],
    env_file: &EnvFile,
) -> Result<BTreeMap<String, String>> {
    let mut raw_exprs = BTreeMap::new();
    for file in profile.compose_files() {
        let raw = model::fs::read_text(&compose_dir.join(file), MAX_CONFIG_BYTES)?;
        extract_compose_service_env(&raw, "GAMJA_NODE_ID:", &mut |svc, val| {
            raw_exprs.insert(svc.to_owned(), val.to_owned());
        });
    }
    let mut resolved = BTreeMap::new();
    for svc in workloads {
        let node_id = match raw_exprs.get(svc.service) {
            Some(expr) => eval_compose_env_expr(expr, env_file),
            None => svc.node_id.to_owned(),
        };
        pki::validate_node_id(&node_id).map_err(|_| {
            Error::InvalidArgument(
                format!(
                    "invalid effective GAMJA_NODE_ID `{node_id}` for service `{}`",
                    svc.service
                )
                .into(),
            )
        })?;
        resolved.insert(svc.service.to_owned(), node_id);
    }
    Ok(resolved)
}

/// Verify that every `--with` service is actually defined in `<compose_dir>/compose.yaml`.
pub fn validate_with_services(compose_dir: &Path, with: &[OptionalService]) -> Result<()> {
    if with.is_empty() {
        return Ok(());
    }
    let compose_path = compose_dir.join("compose.yaml");
    let raw = model::fs::read_text(&compose_path, MAX_CONFIG_BYTES)?;
    for &extra in with {
        let svc = extra.service_spec().service;
        if !compose_yaml_defines_service(&raw, svc) {
            if extra == OptionalService::Kvstore {
                return Err(Error::InvalidArgument(
                    "optional service `kvstore` (gamja-gw-kvstore) is not yet defined in deploy/docker/compose.yaml (tracked by #701); remove `kvstore` from --with until #701 lands".into(),
                ));
            }
            return Err(Error::InvalidArgument(
                format!(
                    "optional service `{}` ({svc}) is not defined in {}",
                    extra.compose_profile(),
                    compose_path.display()
                )
                .into(),
            ));
        }
    }
    Ok(())
}

/// Return true if `compose.yaml` defines `service` under its top-level `services:` mapping.
pub fn compose_yaml_defines_service(yaml: &str, service: &str) -> bool {
    let mut in_services = false;
    let target = format!("{service}:");
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_services = trimmed == "services:";
            continue;
        }
        if in_services
            && let Some(after_indent) = line.strip_prefix("  ")
            && !after_indent.starts_with(' ')
            && after_indent.trim_end() == target
        {
            return true;
        }
    }
    false
}

/// Parse the top-level `name:` field from `compose.yaml`, falling back to `gamja-msa`.
pub fn compose_project_name(compose_dir: &Path) -> String {
    let compose_path = compose_dir.join("compose.yaml");
    let Ok(raw) = model::fs::read_text(&compose_path, MAX_CONFIG_BYTES) else {
        return DEFAULT_PROJECT_NAME.to_owned();
    };
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("name:") {
            let name = rest.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                return name.to_owned();
            }
        }
    }
    DEFAULT_PROJECT_NAME.to_owned()
}

/// Locate the `deploy/docker` directory containing `compose.yaml`.
pub fn discover_compose_dir(explicit: Option<&Path>, saved: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return validate_compose_dir(dir);
    }
    if let Ok(env_dir) = std::env::var("GAMJA_COMPOSE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return validate_compose_dir(Path::new(trimmed));
        }
    }
    if let Some(dir) = saved
        && dir.join("compose.yaml").is_file()
    {
        return Ok(dir.to_path_buf());
    }
    if let Ok(cwd) = std::env::current_dir()
        && let Some(found) = search_ancestors_for_compose(&cwd)
    {
        return Ok(found);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
        && let Some(found) = search_ancestors_for_compose(parent)
    {
        return Ok(found);
    }
    Err(Error::InvalidArgument(
        "could not locate deploy/docker/compose.yaml (run inside the gamja repository or pass --compose-dir <dir>)"
            .into(),
    ))
}

fn extract_compose_service_env(yaml: &str, env_prefix: &str, on_match: &mut dyn FnMut(&str, &str)) {
    let mut in_services = false;
    let mut current_service: Option<&str> = None;
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_services = trimmed == "services:";
            current_service = None;
            continue;
        }
        if !in_services {
            continue;
        }
        if let Some(after_two) = line.strip_prefix("  ")
            && !after_two.starts_with(' ')
            && let Some(svc) = after_two.trim_end().strip_suffix(':')
        {
            current_service = Some(svc);
            continue;
        }
        if let Some(svc) = current_service
            && let Some(rest) = trimmed.strip_prefix(env_prefix)
        {
            on_match(svc, rest.trim());
        }
    }
}

fn eval_compose_env_expr(expr: &str, env_file: &EnvFile) -> String {
    let unquoted = expr.trim().trim_matches('"').trim_matches('\'');
    let Some(inner) = unquoted
        .strip_prefix("${")
        .and_then(|s| s.strip_suffix('}'))
    else {
        return unquoted.to_owned();
    };
    if let Some((var, default)) = inner.split_once(":-") {
        match env_file.get(var.trim()) {
            Some(v) if !v.is_empty() => v.to_owned(),
            _ => default.to_owned(),
        }
    } else if let Some((var, default)) = inner.split_once('-') {
        match env_file.get(var.trim()) {
            Some(v) => v.to_owned(),
            None => default.to_owned(),
        }
    } else {
        env_file.get(inner.trim()).unwrap_or_default().to_owned()
    }
}

fn extract_compose_env_var(expr: &str) -> Option<&str> {
    let inner = expr
        .trim_matches('"')
        .trim_matches('\'')
        .strip_prefix("${")?
        .strip_suffix('}')?;
    let name = inner
        .split_once(":-")
        .or_else(|| inner.split_once('-'))
        .map_or(inner, |(k, _)| k)
        .trim();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some(name)
}

fn validate_compose_dir(dir: &Path) -> Result<PathBuf> {
    let compose = dir.join("compose.yaml");
    if !compose.is_file() {
        return Err(Error::InvalidArgument(
            format!("compose directory missing compose.yaml: {}", dir.display()).into(),
        ));
    }
    Ok(dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf()))
}

fn search_ancestors_for_compose(start: &Path) -> Option<PathBuf> {
    for ancestor in start.ancestors() {
        if ancestor.join("compose.yaml").is_file() && ancestor.join(".env.example").is_file() {
            return Some(
                ancestor
                    .canonicalize()
                    .unwrap_or_else(|_| ancestor.to_path_buf()),
            );
        }
        let nested = ancestor.join("deploy/docker");
        if nested.join("compose.yaml").is_file() {
            return Some(nested.canonicalize().unwrap_or(nested));
        }
    }
    None
}
