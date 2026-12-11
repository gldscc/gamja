//! Local Docker Compose bootstrap (`gamja up`, `gamja down`, `gamja status`).
//!
//! Wraps the canonical `deploy/docker/compose*.yaml` definitions with automatic join-token
//! issuance (`gamja-controller join-token issue`, TTL 900s, single use), idempotent restarts,
//! and strict token secrecy.

mod args;
mod bootstrap;
mod compose_yaml;
mod direct_tls;
mod down_status;
mod pki_check;
mod runner;
mod runner_parse;
mod spec;
mod state;
#[cfg(test)]
mod tests;

use crate::output::OutputFormat;
use args::{DOWN_USAGE, STATUS_USAGE, UP_USAGE, parse_down_args, parse_status_args, parse_up_args};
pub use args::{DownArgs, StatusArgs, UpArgs};
use bootstrap::{EnrollmentState, check_workload_enrollment, ensure_initialized_targets};
pub use down_status::{execute_down, execute_status};
use model::{Error, Result};
use pki::cert_pem_sha256_pin;
use runner::{
    ComposeContext, ComposeRunner, ContainerStatus, DEFAULT_CLI_IMAGE, DEFAULT_CONTROLLER_IMAGE,
    DockerComposeRunner, JoinTokenIssueParams,
};
use serde::Serialize;
use spec::{
    CONTROLLER_PKI_DIR_IN_CONTAINER, JOIN_TOKEN_MAX_USES, JOIN_TOKEN_TTL_SECS, OptionalService,
    ServiceSpec, StackProfile, compose_project_name, discover_compose_dir, enabled_workloads,
    resolve_service_token_env_keys, validate_with_services,
};
use state::{
    ENV_FILE_NAME, EnvFile, StackEndpoints, StackState, default_state_dir, derive_endpoints,
    has_local_state_dir, prepare_state_env,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
};

/// Output summary printed by `gamja up` (zero tokens or secret passwords).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UpSummary {
    pub profile: String,
    pub project: String,
    pub state_dir: PathBuf,
    pub user_console_url: String,
    pub admin_console_url: String,
    pub s3_endpoint: String,
    pub admin_login_user: String,
    pub admin_password_file: PathBuf,
    pub started_services: Vec<String>,
    pub tokens_issued_count: usize,
    pub all_healthy: bool,
}

/// Output summary printed by `gamja down`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DownSummary {
    pub profile: String,
    pub project: String,
    pub state_dir: PathBuf,
    pub stopped: bool,
    pub volumes_removed: bool,
    pub state_purged: bool,
    pub env_preserved: bool,
}

/// Output summary printed by local `gamja status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LocalStatusSummary {
    pub mode: &'static str,
    pub profile: String,
    pub project: String,
    pub state_dir: PathBuf,
    pub all_healthy: bool,
    pub healthy_count: usize,
    pub expected_count: usize,
    pub user_console_url: String,
    pub admin_console_url: String,
    pub s3_endpoint: String,
    pub admin_password_file: PathBuf,
    pub services: Vec<ServiceHealthRow>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceHealthRow {
    pub service: String,
    pub state: String,
    pub health: String,
    pub status: String,
}

/// Return true if the default local state directory already has a bootstrapped stack.
pub fn has_default_local_state() -> bool {
    has_local_state_dir(&default_state_dir())
}

pub fn run_up(args: &[OsString], format: OutputFormat) -> Result<()> {
    let Some(parsed) = parse_up_args(args)? else {
        println!("{UP_USAGE}");
        return Ok(());
    };
    let summary = execute_up(&DockerComposeRunner, &parsed)?;
    format.present(&summary)
}

pub fn run_down(args: &[OsString], format: OutputFormat) -> Result<()> {
    let Some(parsed) = parse_down_args(args)? else {
        println!("{DOWN_USAGE}");
        return Ok(());
    };
    let summary = execute_down(&DockerComposeRunner, &parsed)?;
    format.present(&summary)
}

pub fn run_status(args: &[OsString], format: OutputFormat) -> Result<()> {
    let Some(parsed) = parse_status_args(args)? else {
        println!("{STATUS_USAGE}");
        return Ok(());
    };
    let summary = execute_status(&DockerComposeRunner, &parsed)?;
    format.present(&summary)
}

pub fn execute_up(runner: &dyn ComposeRunner, args: &UpArgs) -> Result<UpSummary> {
    // 1. Check Docker Engine and Compose v2.
    runner.check_docker()?;

    let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
    let saved = StackState::load(&state_dir)?;

    // Reject incompatible profile/project/compose-dir transitions BEFORE mutating any state file.
    let (profile, compose_dir, project) = if let Some(existing) = saved.as_ref() {
        if let Some(requested_profile) = args.profile
            && requested_profile != existing.profile
        {
            return Err(Error::Conflict(
                format!(
                    "state directory `{}` is already initialized for profile `{}` and cannot be switched to `{}`; use a separate `--dir` or run `gamja down --volumes --purge` first",
                    state_dir.display(),
                    existing.profile.as_str(),
                    requested_profile.as_str(),
                )
                .into(),
            ));
        }
        if let Some(requested_project) = args.project.as_deref()
            && requested_project != existing.project
        {
            return Err(Error::Conflict(
                format!(
                    "state directory `{}` owns Compose project `{}` and cannot target `{}`; pass matching `--project` or use a separate `--dir`",
                    state_dir.display(),
                    existing.project,
                    requested_project,
                )
                .into(),
            ));
        }
        let compose_dir = discover_compose_dir(
            args.compose_dir.as_deref(),
            Some(existing.compose_dir.as_path()),
        )?;
        if args.compose_dir.is_some() && !paths_match(&compose_dir, &existing.compose_dir) {
            return Err(Error::Conflict(
                format!(
                    "state directory `{}` is bound to compose directory `{}` and cannot switch to `{}`",
                    state_dir.display(),
                    existing.compose_dir.display(),
                    compose_dir.display(),
                )
                .into(),
            ));
        }
        (existing.profile, compose_dir, existing.project.clone())
    } else {
        let profile = args.profile.unwrap_or(StackProfile::Default);
        let compose_dir = discover_compose_dir(args.compose_dir.as_deref(), None)?;
        let project = args
            .project
            .clone()
            .unwrap_or_else(|| compose_project_name(&compose_dir));

        // Refuse to adopt pre-existing Docker Compose resources from an unowned state directory.
        let existing_volumes = runner.list_project_volumes(&project)?;
        let env_path = state_dir.join(ENV_FILE_NAME);
        let probe_env = if env_path.is_file() {
            env_path
        } else {
            compose_dir.join(".env.example")
        };
        let probe_ctx = ComposeContext {
            compose_dir: compose_dir.clone(),
            env_file: probe_env,
            project: project.clone(),
            profile,
            with: args.with.clone(),
            cli_image: DEFAULT_CLI_IMAGE.to_owned(),
            controller_image: DEFAULT_CONTROLLER_IMAGE.to_owned(),
        };
        let existing_containers = runner.compose_ps(&probe_ctx)?;
        if !existing_volumes.is_empty() || !existing_containers.is_empty() {
            return Err(Error::Conflict(
                format!(
                    "Docker Compose project `{project}` already has existing containers or volumes, but state directory `{}` has no `state.json` claiming ownership; pass the owning `--dir`, select a distinct `--project`, or remove the existing project first",
                    state_dir.display(),
                )
                .into(),
            ));
        }
        (profile, compose_dir, project)
    };

    let with = merge_with_services(saved.as_ref().map(|s| s.with.as_slice()), &args.with);
    validate_with_services(&compose_dir, &with)?;

    let workloads = enabled_workloads(profile, &with);

    // 2. Validate node IDs + direct TLS tree, then write or reuse <state-dir>/.env (0600) +
    //    admin credentials + .gitignore in git trees.
    let mut prepared = prepare_state_env(&state_dir, &compose_dir, profile, &with, &workloads)?;
    let abs_state_dir = prepared
        .env_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or(state_dir);

    let stack_state = StackState {
        profile,
        with: with.clone(),
        compose_dir: compose_dir.clone(),
        project: project.clone(),
    };
    stack_state.save(&abs_state_dir)?;

    let ctx = ComposeContext {
        compose_dir,
        env_file: prepared.env_path.clone(),
        project: project.clone(),
        profile,
        with,
        cli_image: resolve_cli_image(&prepared.env_file),
        controller_image: resolve_controller_image(&prepared.env_file),
    };

    let mut started_services = Vec::new();
    let mut tokens_issued_count = 0usize;

    let ps_by_service = index_ps(runner.compose_ps(&ctx)?);
    let mut existing_volumes = runner.list_project_volumes(&project)?;

    // Verify initialized state across every required init target (including all 3 HA controller
    // volumes), safely recovering genuinely empty/uninitialized targets and refusing to overwrite
    // partial or existing storage.
    ensure_initialized_targets(runner, &ctx, profile, &mut existing_volumes)?;

    // 3. Start controller(s) if not already running and healthy, and wait for health.
    let controllers_to_start: Vec<&str> = profile
        .controller_services()
        .iter()
        .copied()
        .filter(|svc| {
            !ps_by_service
                .get(*svc)
                .is_some_and(ContainerStatus::is_running_healthy)
        })
        .collect();
    if !controllers_to_start.is_empty() {
        runner.compose_up_wait(&ctx, &controllers_to_start, args.timeout_secs)?;
        started_services.extend(controllers_to_start.iter().map(|s| (*s).to_owned()));
    }

    // 4. Identify stopped/missing workloads; issue join tokens ONLY when the service lacks valid
    //    committed PKI bound to the active cluster CA, role, and effective node_id.
    let workloads_to_start: Vec<ServiceSpec> = workloads
        .iter()
        .copied()
        .filter(|svc| {
            !ps_by_service
                .get(svc.service)
                .is_some_and(ContainerStatus::is_running_healthy)
        })
        .collect();

    if !workloads_to_start.is_empty() {
        if profile.has_controller() {
            let controller_svc = profile.controller_exec_service().ok_or_else(|| {
                Error::backend_message("controller profile missing exec service".to_owned())
            })?;
            let seeds = profile.controller_seeds().ok_or_else(|| {
                Error::backend_message("controller profile missing seeds URL".to_owned())
            })?;

            existing_volumes = runner.list_project_volumes(&project)?;
            let controller_ca_pem = runner.read_controller_ca_pem(
                &ctx,
                controller_svc,
                CONTROLLER_PKI_DIR_IN_CONTAINER,
            )?;
            let cluster_ca_pin = cert_pem_sha256_pin(&controller_ca_pem).map_err(|_| {
                Error::backend_message("active controller CA certificate PEM is invalid".to_owned())
            })?;

            let token_keys = resolve_service_token_env_keys(&ctx.compose_dir, profile)?;
            let mut env_dirty = false;
            for svc in &workloads_to_start {
                let effective_node_id = prepared
                    .effective_node_ids
                    .get(svc.service)
                    .map(String::as_str)
                    .unwrap_or(svc.node_id);
                if matches!(
                    check_workload_enrollment(
                        runner,
                        &ctx,
                        svc,
                        effective_node_id,
                        &existing_volumes,
                        &cluster_ca_pin,
                    )?,
                    EnrollmentState::NeedsEnrollment
                ) {
                    let env_key = token_keys.get(svc.service).ok_or_else(|| {
                        Error::backend_message(format!(
                            "compose files missing GAMJA_JOIN_TOKEN env interpolation for `{}`",
                            svc.service
                        ))
                    })?;
                    let token = runner.exec_join_token_issue(
                        &ctx,
                        &JoinTokenIssueParams {
                            controller_service: controller_svc,
                            seeds,
                            pki_dir: CONTROLLER_PKI_DIR_IN_CONTAINER,
                            role: svc.role,
                            node_id: effective_node_id,
                            ttl_secs: JOIN_TOKEN_TTL_SECS,
                            max_uses: JOIN_TOKEN_MAX_USES,
                        },
                    )?;
                    env_dirty |= prepared.env_file.set(env_key, &token);
                    tokens_issued_count += 1;
                }
            }
            if env_dirty {
                prepared.env_file.write_atomic(&prepared.env_path)?;
            }
        }

        // 5. Start only the services that are not already running & healthy, and wait for health.
        let names: Vec<&str> = workloads_to_start.iter().map(|s| s.service).collect();
        runner.compose_up_wait(&ctx, &names, args.timeout_secs)?;
        started_services.extend(names.iter().map(|s| (*s).to_owned()));
    }

    // 6. Derive endpoints (file path only for admin password, never the secret) and return summary.
    let endpoints: StackEndpoints = derive_endpoints(&prepared.env_file, &prepared.admin_pw_path);
    Ok(UpSummary {
        profile: profile.as_str().to_owned(),
        project,
        state_dir: abs_state_dir,
        user_console_url: endpoints.user_console_url,
        admin_console_url: endpoints.admin_console_url,
        s3_endpoint: endpoints.s3_endpoint,
        admin_login_user: endpoints.admin_login_user,
        admin_password_file: endpoints.admin_password_file,
        started_services,
        tokens_issued_count,
        all_healthy: true,
    })
}

pub(crate) fn resolve_cli_image(env_file: &EnvFile) -> String {
    env_file
        .get("GAMJA_CLI_IMAGE")
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_CLI_IMAGE)
        .to_owned()
}

pub(crate) fn resolve_controller_image(env_file: &EnvFile) -> String {
    env_file
        .get("GAMJA_CONTROLLER_IMAGE")
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_CONTROLLER_IMAGE)
        .to_owned()
}

pub(crate) fn paths_match(a: &Path, b: &Path) -> bool {
    let ca = a.canonicalize().unwrap_or_else(|_| a.to_path_buf());
    let cb = b.canonicalize().unwrap_or_else(|_| b.to_path_buf());
    ca == cb
}

pub(crate) fn index_ps(items: Vec<ContainerStatus>) -> BTreeMap<String, ContainerStatus> {
    items
        .into_iter()
        .map(|item| (item.service.clone(), item))
        .collect()
}

fn merge_with_services(
    saved: Option<&[OptionalService]>,
    explicit: &[OptionalService],
) -> Vec<OptionalService> {
    let mut set = BTreeSet::new();
    let mut out = Vec::new();
    if let Some(prev) = saved {
        for &s in prev {
            if set.insert(s) {
                out.push(s);
            }
        }
    }
    for &s in explicit {
        if set.insert(s) {
            out.push(s);
        }
    }
    out
}
