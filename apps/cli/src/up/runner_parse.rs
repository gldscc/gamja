//! Pure parsers and subprocess environment sanitization helpers for [`super::runner`].

use super::{
    pki_check::PkiVerification,
    runner::{ContainerStatus, ProjectContainer, ProjectVolume, VolumeInitState},
    spec::ServiceSpec,
    state::redact_sensitive_output,
    volume_probe::VolumeProbeReport,
};
use contracts::controller::IssuedJoinToken;
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsStr,
    process::{Command, Output},
};
use zeroize::Zeroizing;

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

/// Extract only the identities needed by bootstrap from Compose's rendered project.
pub(crate) fn parse_compose_node_ids(
    raw: Zeroizing<Vec<u8>>,
    workloads: &[ServiceSpec],
) -> Result<BTreeMap<String, String>> {
    #[derive(serde::Deserialize)]
    struct Project {
        services: BTreeMap<String, Service>,
    }

    #[derive(serde::Deserialize)]
    struct Service {
        environment: Option<Identity>,
    }

    #[derive(serde::Deserialize)]
    struct Identity {
        #[serde(rename = "GAMJA_NODE_ID")]
        node_id: Option<String>,
    }

    let project: Project = serde_json::from_slice(&raw)
        .map_err(|_| Error::backend_message("invalid JSON from docker compose config"))?;
    workloads
        .iter()
        .map(|workload| {
            let node_id = project
                .services
                .get(workload.service)
                .and_then(|service| service.environment.as_ref())
                .and_then(|env| env.node_id.as_ref())
                .filter(|id| pki::validate_node_id(id).is_ok())
                .ok_or_else(|| {
                    Error::InvalidArgument(
                        format!(
                            "missing or invalid effective GAMJA_NODE_ID for service `{}`",
                            workload.service
                        )
                        .into(),
                    )
                })?;
            Ok((workload.service.to_owned(), node_id.to_string()))
        })
        .collect()
}

/// Parse `IssuedJoinToken` JSON output from `gamja-controller join-token issue` without ever
/// including the token string in error messages.
pub fn parse_issued_join_token(raw: &str) -> Result<Zeroizing<String>> {
    let issued: IssuedJoinToken = serde_json::from_str(raw).map_err(|err| {
        Error::backend_message(format!(
            "invalid JSON from gamja-controller join-token issue: {}",
            redact_sensitive_output(&err.to_string())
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

pub(crate) fn parse_volume_ls_output(raw: &str) -> Vec<ProjectVolume> {
    let mut volumes = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.trim().is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let logical = parts.next().unwrap_or_default().trim();
        let docker_name = parts.next().unwrap_or_default().trim();
        let owner_raw = parts.next().unwrap_or_default().trim();
        if docker_name.is_empty() {
            continue;
        }
        let owner_id = if owner_raw.is_empty() || owner_raw == "<no value>" {
            None
        } else {
            Some(owner_raw.to_owned())
        };
        volumes.push(ProjectVolume {
            logical: logical.to_owned(),
            docker_name: docker_name.to_owned(),
            owner_id,
        });
    }
    volumes
}

pub(crate) fn parse_container_ls_output(raw: &str) -> Vec<ProjectContainer> {
    let mut containers = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.trim().is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let name = parts.next().unwrap_or_default().trim();
        let service = parts.next().unwrap_or_default().trim();
        let owner_raw = parts.next().unwrap_or_default().trim();
        if name.is_empty() {
            continue;
        }
        let owner_id = if owner_raw.is_empty() || owner_raw == "<no value>" {
            None
        } else {
            Some(owner_raw.to_owned())
        };
        containers.push(ProjectContainer {
            name: name.to_owned(),
            service: service.to_owned(),
            owner_id,
        });
    }
    containers
}

pub(crate) fn parse_volume_probe_report(raw: &str) -> Result<VolumeInitState> {
    let report: VolumeProbeReport = serde_json::from_str(raw.trim()).map_err(|err| {
        Error::backend_message(format!(
            "invalid volume probe JSON output: {}",
            redact_sensitive_output(&err.to_string())
        ))
    })?;
    report.into_state()
}

pub(crate) fn parse_pki_verification_output(raw: &str) -> Result<PkiVerification> {
    serde_json::from_str(raw.trim()).map_err(|err| {
        Error::backend_message(format!(
            "invalid PKI probe JSON output: {}",
            redact_sensitive_output(&err.to_string())
        ))
    })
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
        return redact_sensitive_output(stderr_trimmed);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stdout_trimmed = stdout.trim();
    if !stdout_trimmed.is_empty() {
        return redact_sensitive_output(stdout_trimmed);
    }
    format!("exit status {}", out.status)
}
