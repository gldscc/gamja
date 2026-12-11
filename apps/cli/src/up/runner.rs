//! Docker Engine and Compose v2 command adapter for `gamja up` / `gamja down` / `gamja status`.
//!
//! All subprocess stdout/stderr is captured (never inherited) and scrubbed via
//! [`super::state::redact_join_tokens`] before surfacing any error so join tokens can never
//! leak to stdout, stderr, or logs.

use super::{
    spec::{OptionalService, StackProfile},
    state::redact_join_tokens,
};
use contracts::controller::{IssuedJoinToken, JoinTokenSummary, PeerRole};
use model::{Error, Result};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    path::PathBuf,
    process::{Command, Output},
};
use zeroize::Zeroizing;

/// Resolved Compose invocation parameters shared across runner calls.
#[derive(Clone, Debug)]
pub struct ComposeContext {
    pub compose_dir: PathBuf,
    pub env_file: PathBuf,
    pub project: String,
    pub profile: StackProfile,
    pub with: Vec<OptionalService>,
}

/// Container status parsed from `docker compose ps --all --format json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContainerStatus {
    pub service: String,
    pub state: String,
    pub health: String,
    pub status: String,
}

impl ContainerStatus {
    pub fn is_running_healthy(&self) -> bool {
        self.state.eq_ignore_ascii_case("running") && self.health.eq_ignore_ascii_case("healthy")
    }
}

/// Parameters for issuing a single-use join token via `gamja-controller join-token issue`.
#[derive(Clone, Copy, Debug)]
pub struct JoinTokenIssueParams<'a> {
    pub controller_service: &'a str,
    pub seeds: &'a str,
    pub pki_dir: &'a str,
    pub role: PeerRole,
    pub node_id: &'a str,
    pub ttl_secs: u64,
    pub max_uses: u32,
}

/// Dependency-inverted Compose execution port (mocked in deterministic unit tests).
pub trait ComposeRunner {
    fn check_docker(&self) -> Result<()>;
    fn list_project_volumes(&self, project: &str) -> Result<BTreeSet<String>>;
    fn compose_ps(&self, ctx: &ComposeContext) -> Result<Vec<ContainerStatus>>;
    fn compose_run_init(&self, ctx: &ComposeContext, init_service: &str) -> Result<()>;
    fn compose_up_wait(
        &self,
        ctx: &ComposeContext,
        services: &[&str],
        timeout_secs: u64,
    ) -> Result<()>;
    fn exec_join_token_list(
        &self,
        ctx: &ComposeContext,
        controller_service: &str,
        seeds: &str,
        pki_dir: &str,
    ) -> Result<Vec<JoinTokenSummary>>;
    fn exec_join_token_issue(
        &self,
        ctx: &ComposeContext,
        params: &JoinTokenIssueParams<'_>,
    ) -> Result<Zeroizing<String>>;
    fn compose_down(
        &self,
        ctx: &ComposeContext,
        all_profiles: &[&str],
        volumes: bool,
    ) -> Result<()>;
}

/// Production runner backed by the local `docker` CLI and Compose v2 plugin.
#[derive(Clone, Copy, Debug, Default)]
pub struct DockerComposeRunner;

impl DockerComposeRunner {
    fn run_docker(&self, args: &[String], cwd: Option<&PathBuf>) -> Result<Output> {
        let mut cmd = Command::new("docker");
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        cmd.args(args);
        cmd.output().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                Error::backend_message(
                    "Docker Engine CLI (`docker`) not found on PATH; install Docker Engine with Compose v2",
                )
            } else {
                Error::backend_message(format!("failed to execute docker: {err}"))
            }
        })
    }

    fn base_compose_args(ctx: &ComposeContext, extra_profiles: &[&str]) -> Vec<String> {
        let mut args = vec![
            "compose".to_owned(),
            "-p".to_owned(),
            ctx.project.clone(),
            "--env-file".to_owned(),
            ctx.env_file.to_string_lossy().into_owned(),
        ];
        for file in ctx.profile.compose_files() {
            args.push("-f".to_owned());
            args.push(ctx.compose_dir.join(file).to_string_lossy().into_owned());
        }
        let mut seen = BTreeSet::new();
        for &opt in &ctx.with {
            let p = opt.compose_profile();
            if seen.insert(p) {
                args.push("--profile".to_owned());
                args.push(p.to_owned());
            }
        }
        for &p in extra_profiles {
            if seen.insert(p) {
                args.push("--profile".to_owned());
                args.push(p.to_owned());
            }
        }
        args
    }
}

impl ComposeRunner for DockerComposeRunner {
    fn check_docker(&self) -> Result<()> {
        let info = self.run_docker(
            &[
                "info".to_owned(),
                "--format".to_owned(),
                "{{.ServerVersion}}".to_owned(),
            ],
            None,
        )?;
        if !info.status.success() {
            let detail = summarize_failure(&info);
            return Err(Error::backend_message(format!(
                "Docker Engine is not reachable (is the Docker daemon running?): {detail}"
            )));
        }

        let compose = self.run_docker(
            &[
                "compose".to_owned(),
                "version".to_owned(),
                "--short".to_owned(),
            ],
            None,
        )?;
        if !compose.status.success() {
            let detail = summarize_failure(&compose);
            return Err(Error::backend_message(format!(
                "Docker Compose v2 (`docker compose`) is not available: {detail}"
            )));
        }
        let version = String::from_utf8_lossy(&compose.stdout);
        if !is_compose_v2_version(&version) {
            return Err(Error::backend_message(format!(
                "Docker Compose v2 is required (got `{}`)",
                version.trim()
            )));
        }
        Ok(())
    }

    fn list_project_volumes(&self, project: &str) -> Result<BTreeSet<String>> {
        let out = self.run_docker(
            &[
                "volume".to_owned(),
                "ls".to_owned(),
                "--filter".to_owned(),
                format!("label=com.docker.compose.project={project}"),
                "--format".to_owned(),
                "{{.Label \"com.docker.compose.volume\"}}".to_owned(),
            ],
            None,
        )?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to inspect Docker volumes: {}",
                summarize_failure(&out)
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let volumes = stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        Ok(volumes)
    }

    fn compose_ps(&self, ctx: &ComposeContext) -> Result<Vec<ContainerStatus>> {
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "ps".to_owned(),
            "--all".to_owned(),
            "--format".to_owned(),
            "json".to_owned(),
        ]);
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "docker compose ps failed: {}",
                summarize_failure(&out)
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_compose_ps_json(&stdout)
    }

    fn compose_run_init(&self, ctx: &ComposeContext, init_service: &str) -> Result<()> {
        let mut args = Self::base_compose_args(ctx, &["init"]);
        args.extend(["run".to_owned(), "--rm".to_owned(), init_service.to_owned()]);
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "initializer `{init_service}` failed: {}",
                summarize_failure(&out)
            )));
        }
        Ok(())
    }

    fn compose_up_wait(
        &self,
        ctx: &ComposeContext,
        services: &[&str],
        timeout_secs: u64,
    ) -> Result<()> {
        if services.is_empty() {
            return Ok(());
        }
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "up".to_owned(),
            "-d".to_owned(),
            "--no-deps".to_owned(),
            "--wait".to_owned(),
            "--wait-timeout".to_owned(),
            timeout_secs.to_string(),
        ]);
        args.extend(services.iter().map(|s| (*s).to_owned()));
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "docker compose up failed for [{}]: {}",
                services.join(", "),
                summarize_failure(&out)
            )));
        }
        Ok(())
    }

    fn exec_join_token_list(
        &self,
        ctx: &ComposeContext,
        controller_service: &str,
        seeds: &str,
        pki_dir: &str,
    ) -> Result<Vec<JoinTokenSummary>> {
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "exec".to_owned(),
            "-T".to_owned(),
            controller_service.to_owned(),
            "/usr/local/bin/gamja-controller".to_owned(),
            "join-token".to_owned(),
            "list".to_owned(),
            seeds.to_owned(),
            pki_dir.to_owned(),
        ]);
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to list controller join tokens: {}",
                summarize_failure(&out)
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        serde_json::from_str(&stdout).map_err(|err| {
            Error::backend_message(format!(
                "invalid JSON from gamja-controller join-token list: {}",
                redact_join_tokens(&err.to_string())
            ))
        })
    }

    fn exec_join_token_issue(
        &self,
        ctx: &ComposeContext,
        params: &JoinTokenIssueParams<'_>,
    ) -> Result<Zeroizing<String>> {
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "exec".to_owned(),
            "-T".to_owned(),
            params.controller_service.to_owned(),
            "/usr/local/bin/gamja-controller".to_owned(),
            "join-token".to_owned(),
            "issue".to_owned(),
            params.seeds.to_owned(),
            params.pki_dir.to_owned(),
            params.role.as_str().to_owned(),
            params.node_id.to_owned(),
            params.ttl_secs.to_string(),
            params.max_uses.to_string(),
        ]);
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to issue join token for `{}` ({}): {}",
                params.node_id,
                params.role.as_str(),
                summarize_failure(&out)
            )));
        }
        let stdout = Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned());
        parse_issued_join_token(&stdout)
    }

    fn compose_down(
        &self,
        ctx: &ComposeContext,
        all_profiles: &[&str],
        volumes: bool,
    ) -> Result<()> {
        let mut args = Self::base_compose_args(ctx, all_profiles);
        args.push("down".to_owned());
        if volumes {
            args.push("--volumes".to_owned());
        }
        args.push("--remove-orphans".to_owned());
        let out = self.run_docker(&args, Some(&ctx.compose_dir))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "docker compose down failed: {}",
                summarize_failure(&out)
            )));
        }
        Ok(())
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

fn summarize_failure(out: &Output) -> String {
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
