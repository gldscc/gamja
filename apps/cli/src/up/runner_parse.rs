//! Pure parsers and subprocess environment sanitization helpers for [`super::runner`].

use super::{pki_check::CommittedPkiBundle, runner::ContainerStatus, state::redact_join_tokens};
use contracts::controller::IssuedJoinToken;
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsStr,
    process::{Command, Output},
};
use zeroize::Zeroizing;

pub(crate) const PKI_PROBE_SEP: &str = "---GAMJA-PKI-SEP---";
const GENERATION_PREFIX: &str = "gen-";
const GENERATION_DIGITS: usize = 20;

/// Return true if a parent environment variable must be stripped before spawning `docker` so
/// `<state-dir>/.env` remains the single authoritative source for Compose interpolation.
pub(crate) fn is_stripped_docker_env_key(key: &str) -> bool {
    key.starts_with("GAMJA_") || key.starts_with("COMPOSE_")
}

/// Strip inherited `GAMJA_*` and `COMPOSE_*` variables from a `docker` command while keeping
/// Docker daemon connection variables (`DOCKER_*`, `PATH`, `HOME`, etc.) intact.
pub(crate) fn sanitize_docker_env(cmd: &mut Command) {
    sanitize_docker_env_keys(cmd, env::vars_os().map(|(k, _)| k));
}

pub(crate) fn sanitize_docker_env_keys<I, K>(cmd: &mut Command, keys: I)
where
    I: IntoIterator<Item = K>,
    K: AsRef<OsStr>,
{
    for key in keys {
        let key_ref = key.as_ref();
        if let Some(name) = key_ref.to_str()
            && is_stripped_docker_env_key(name)
        {
            cmd.env_remove(key_ref);
        }
    }
}

/// Parse `IssuedJoinToken` JSON output from `gamja-controller join-token issue` without ever
/// including the token string in error messages.
pub fn parse_issued_join_token(raw: &str) -> Result<Zeroizing<String>> {
    let issued: IssuedJoinToken = serde_json::from_str(raw).map_err(|err| {
        Error::backend_message(format!(
            "invalid JSON from gamja-controller join-token issue: {}",
            redact_join_tokens(&err.to_string())
        ))
    })?;
    let token = Zeroizing::new(issued.token);
    pki::JoinToken::parse(&token).map_err(|_| {
        Error::backend_message("controller returned malformed join token".to_owned())
    })?;
    Ok(token)
}

/// Parse both NDJSON (Compose v2.21+) and JSON array (older Compose v2) outputs from
/// `docker compose ps --all --format json`.
pub fn parse_compose_ps_json(raw: &str) -> Result<Vec<ContainerStatus>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let values: Vec<serde_json::Value> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|err| {
            Error::backend_message(format!("invalid docker compose ps JSON array: {err}"))
        })?
    } else {
        let mut items = Vec::new();
        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let val: serde_json::Value = serde_json::from_str(line).map_err(|err| {
                Error::backend_message(format!("invalid docker compose ps NDJSON line: {err}"))
            })?;
            items.push(val);
        }
        items
    };

    let mut statuses = Vec::with_capacity(values.len());
    for item in values {
        let service = json_str(&item, "Service").unwrap_or_default();
        if service.is_empty() {
            continue;
        }
        statuses.push(ContainerStatus {
            service,
            state: json_str(&item, "State").unwrap_or_default(),
            health: json_str(&item, "Health").unwrap_or_default(),
            status: json_str(&item, "Status").unwrap_or_default(),
        });
    }
    Ok(statuses)
}

pub(crate) fn parse_volume_ls_output(raw: &str) -> BTreeMap<String, String> {
    let mut volumes = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((logical, docker_name)) = trimmed.split_once('\t') {
            let logical = logical.trim();
            let docker_name = docker_name.trim();
            if !logical.is_empty() && !docker_name.is_empty() {
                volumes.insert(logical.to_owned(), docker_name.to_owned());
            }
        }
    }
    volumes
}

pub(crate) fn parse_pki_bundle_probe_output(raw: &str) -> Option<CommittedPkiBundle> {
    let mut parts = raw.split(PKI_PROBE_SEP);
    let gen_part = parts.next()?.trim();
    let ca_part = parts.next()?.trim();
    let cert_part = parts.next()?.trim();
    let key_part = parts.next()?.trim();
    if parts.next().is_some() {
        return None;
    }
    let generation = parse_generation_name(gen_part)?;
    if ca_part.is_empty() || cert_part.is_empty() || key_part.is_empty() {
        return None;
    }
    Some(CommittedPkiBundle {
        generation,
        ca_pem: format!("{ca_part}\n").into_bytes(),
        cert_pem: format!("{cert_part}\n").into_bytes(),
        key_pem: Zeroizing::new(format!("{key_part}\n").into_bytes()),
    })
}

fn parse_generation_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(GENERATION_PREFIX)?;
    if digits.len() != GENERATION_DIGITS || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|g| *g != 0)
}

pub(crate) fn is_compose_v2_version(raw: &str) -> bool {
    let trimmed = raw.trim().trim_start_matches('v');
    let major = trimmed
        .split('.')
        .next()
        .and_then(|part| part.parse::<u64>().ok());
    matches!(major, Some(v) if v >= 2)
}

fn json_str(val: &serde_json::Value, key: &str) -> Option<String> {
    val.get(key).and_then(|v| v.as_str()).map(str::to_owned)
}

pub(crate) fn summarize_failure(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stderr_trimmed = stderr.trim();
    if !stderr_trimmed.is_empty() {
        return redact_join_tokens(stderr_trimmed);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stdout_trimmed = stdout.trim();
    if !stdout_trimmed.is_empty() {
        return redact_join_tokens(stdout_trimmed);
    }
    format!("exit status {}", out.status)
}
