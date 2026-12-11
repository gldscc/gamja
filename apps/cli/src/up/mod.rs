//! Local Docker Compose bootstrap (`gamja up`, `gamja down`, `gamja status`).
//!
//! Wraps the canonical `deploy/docker/compose*.yaml` definitions with automatic join-token
//! issuance (`gamja-controller join-token issue`, TTL 900s, single use), idempotent restarts,
//! and strict token secrecy.

mod args;
mod runner;
mod spec;
mod state;
#[cfg(test)]
mod tests;

use crate::output::OutputFormat;
use args::{DOWN_USAGE, STATUS_USAGE, UP_USAGE, parse_down_args, parse_status_args, parse_up_args};
pub use args::{DownArgs, StatusArgs, UpArgs};
use contracts::controller::JoinTokenSummary;
use model::{Error, Result};
use runner::{
    ComposeContext, ComposeRunner, ContainerStatus, DockerComposeRunner, JoinTokenIssueParams,
};
use serde::Serialize;
use spec::{
    CONTROLLER_PKI_DIR_IN_CONTAINER, JOIN_TOKEN_MAX_USES, JOIN_TOKEN_TTL_SECS, OptionalService,
    ServiceSpec, StackProfile, compose_project_name, compose_yaml_defines_service,
    discover_compose_dir, enabled_workloads, resolve_service_token_env_keys,
    validate_with_services,
};
use state::{
    ENV_FILE_NAME, EnvFile, StackEndpoints, StackState, default_state_dir, derive_endpoints,
    has_local_state_dir, prepare_state_env, purge_state_dir,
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
    let profile = args
        .profile
        .or_else(|| saved.as_ref().map(|s| s.profile))
        .unwrap_or(StackProfile::Default);
    let with = merge_with_services(saved.as_ref().map(|s| s.with.as_slice()), &args.with);
    let compose_dir = discover_compose_dir(
        args.compose_dir.as_deref(),
        saved.as_ref().map(|s| s.compose_dir.as_path()),
    )?;
    validate_with_services(&compose_dir, &with)?;

    let project = args
        .project
        .clone()
        .or_else(|| saved.as_ref().map(|s| s.project.clone()))
        .unwrap_or_else(|| compose_project_name(&compose_dir));

    let workloads = enabled_workloads(profile, &with);

    // 2. Write or reuse <state-dir>/.env (0600) + admin credentials + .gitignore in git trees.
    let (mut env_file, env_path, admin_pw_path) =
        prepare_state_env(&state_dir, &compose_dir, profile, &with, &workloads)?;
    let abs_state_dir = env_path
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
        env_file: env_path.clone(),
        project: project.clone(),
        profile,
        with,
    };

    let mut started_services = Vec::new();
    let mut tokens_issued_count = 0usize;

    let ps_by_service = index_ps(runner.compose_ps(&ctx)?);
    let existing_volumes = runner.list_project_volumes(&project)?;

    // Run one-off storage/controller initializers only for volumes that do not exist yet.
    let any_controller_running = profile.controller_services().iter().any(|svc| {
        ps_by_service
            .get(*svc)
            .is_some_and(ContainerStatus::is_running_healthy)
    });
    if !any_controller_running {
        for init in profile.init_targets() {
            if !existing_volumes.contains(init.volume) {
                runner.compose_run_init(&ctx, init.service)?;
            }
        }
    }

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

    // 4. Identify stopped/missing workloads; issue join tokens ONLY for unenrolled services.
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
            let token_list = runner.exec_join_token_list(
                &ctx,
                controller_svc,
                seeds,
                CONTROLLER_PKI_DIR_IN_CONTAINER,
            )?;

            let token_keys = resolve_service_token_env_keys(&ctx.compose_dir, profile)?;
            let mut env_dirty = false;
            for svc in &workloads_to_start {
                if !is_service_enrolled(svc, &existing_volumes, &token_list) {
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
                            node_id: svc.node_id,
                            ttl_secs: JOIN_TOKEN_TTL_SECS,
                            max_uses: JOIN_TOKEN_MAX_USES,
                        },
                    )?;
                    env_dirty |= env_file.set(env_key, &token);
                    tokens_issued_count += 1;
                }
            }
            if env_dirty {
                env_file.write_atomic(&env_path)?;
            }
        }

        // 5. Start only the services that are not already running & healthy, and wait for health.
        let names: Vec<&str> = workloads_to_start.iter().map(|s| s.service).collect();
        runner.compose_up_wait(&ctx, &names, args.timeout_secs)?;
        started_services.extend(names.iter().map(|s| (*s).to_owned()));
    }

    // 6. Derive endpoints (file path only for admin password, never the secret) and return summary.
    let endpoints: StackEndpoints = derive_endpoints(&env_file, &admin_pw_path);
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

pub fn execute_down(runner: &dyn ComposeRunner, args: &DownArgs) -> Result<DownSummary> {
    runner.check_docker()?;

    let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
    let abs_state_dir = state_dir
        .canonicalize()
        .unwrap_or_else(|_| state_dir.clone());
    let saved = StackState::load(&abs_state_dir)?;
    let profile = args
        .profile
        .or_else(|| saved.as_ref().map(|s| s.profile))
        .unwrap_or(StackProfile::Default);
    let with = saved.as_ref().map(|s| s.with.clone()).unwrap_or_default();
    let compose_dir = discover_compose_dir(
        args.compose_dir.as_deref(),
        saved.as_ref().map(|s| s.compose_dir.as_path()),
    )?;
    let project = args
        .project
        .clone()
        .or_else(|| saved.as_ref().map(|s| s.project.clone()))
        .unwrap_or_else(|| compose_project_name(&compose_dir));

    let env_path = abs_state_dir.join(ENV_FILE_NAME);
    let env_for_compose = if env_path.is_file() {
        env_path.clone()
    } else {
        compose_dir.join(".env.example")
    };

    let ctx = ComposeContext {
        compose_dir: compose_dir.clone(),
        env_file: env_for_compose,
        project: project.clone(),
        profile,
        with,
    };

    let down_profiles = all_defined_down_profiles(&compose_dir);
    runner.compose_down(&ctx, &down_profiles, args.volumes)?;

    let state_purged = if args.purge {
        purge_state_dir(&abs_state_dir)?;
        true
    } else {
        false
    };
    let env_preserved = env_path.is_file();

    Ok(DownSummary {
        profile: profile.as_str().to_owned(),
        project,
        state_dir: abs_state_dir,
        stopped: true,
        volumes_removed: args.volumes,
        state_purged,
        env_preserved,
    })
}

pub fn execute_status(runner: &dyn ComposeRunner, args: &StatusArgs) -> Result<LocalStatusSummary> {
    runner.check_docker()?;

    let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
    let abs_state_dir = state_dir
        .canonicalize()
        .unwrap_or_else(|_| state_dir.clone());
    let saved = StackState::load(&abs_state_dir)?;
    let profile = saved
        .as_ref()
        .map(|s| s.profile)
        .unwrap_or(StackProfile::Default);
    let with = saved.as_ref().map(|s| s.with.clone()).unwrap_or_default();
    let compose_dir = discover_compose_dir(
        args.compose_dir.as_deref(),
        saved.as_ref().map(|s| s.compose_dir.as_path()),
    )?;
    let project = args
        .project
        .clone()
        .or_else(|| saved.as_ref().map(|s| s.project.clone()))
        .unwrap_or_else(|| compose_project_name(&compose_dir));

    let env_path = abs_state_dir.join(ENV_FILE_NAME);
    let env_file = EnvFile::load(&env_path)?.unwrap_or_default();
    let env_for_compose = if env_path.is_file() {
        env_path
    } else {
        compose_dir.join(".env.example")
    };

    let ctx = ComposeContext {
        compose_dir,
        env_file: env_for_compose,
        project: project.clone(),
        profile,
        with: with.clone(),
    };

    let ps_by_service = index_ps(runner.compose_ps(&ctx)?);
    let mut expected_services: Vec<&str> = profile.controller_services().to_vec();
    for svc in enabled_workloads(profile, &with) {
        expected_services.push(svc.service);
    }

    let mut rows = Vec::with_capacity(expected_services.len());
    let mut healthy_count = 0usize;
    for svc in &expected_services {
        match ps_by_service.get(*svc) {
            Some(st) => {
                if st.is_running_healthy() {
                    healthy_count += 1;
                }
                rows.push(ServiceHealthRow {
                    service: st.service.clone(),
                    state: st.state.clone(),
                    health: st.health.clone(),
                    status: st.status.clone(),
                });
            }
            None => {
                rows.push(ServiceHealthRow {
                    service: (*svc).to_owned(),
                    state: "not_created".to_owned(),
                    health: "none".to_owned(),
                    status: "not created".to_owned(),
                });
            }
        }
    }

    let admin_pw_path = env_file
        .get("GAMJA_BOOTSTRAP_PASSWORD_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| abs_state_dir.join("secrets/admin-password"));
    let endpoints = derive_endpoints(&env_file, &admin_pw_path);
    let expected_count = expected_services.len();

    Ok(LocalStatusSummary {
        mode: "local",
        profile: profile.as_str().to_owned(),
        project,
        state_dir: abs_state_dir,
        all_healthy: expected_count > 0 && healthy_count == expected_count,
        healthy_count,
        expected_count,
        user_console_url: endpoints.user_console_url,
        admin_console_url: endpoints.admin_console_url,
        s3_endpoint: endpoints.s3_endpoint,
        admin_password_file: endpoints.admin_password_file,
        services: rows,
    })
}

fn is_service_enrolled(
    svc: &ServiceSpec,
    existing_volumes: &BTreeSet<String>,
    token_list: &[JoinTokenSummary],
) -> bool {
    if !existing_volumes.contains(svc.pki_volume) {
        return false;
    }
    token_list.iter().any(|tok| {
        tok.role == svc.role && tok.node_hint.as_deref() == Some(svc.node_id) && tok.used_count > 0
    })
}

fn index_ps(items: Vec<ContainerStatus>) -> BTreeMap<String, ContainerStatus> {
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

fn all_defined_down_profiles(compose_dir: &Path) -> Vec<&'static str> {
    let mut profiles = vec!["init"];
    let compose_raw = model::fs::read_text(
        &compose_dir.join("compose.yaml"),
        contracts::validation::MAX_CONFIG_BYTES,
    )
    .unwrap_or_default();
    for &opt in OptionalService::ALL {
        if compose_yaml_defines_service(&compose_raw, opt.service_spec().service) {
            profiles.push(opt.compose_profile());
        }
    }
    profiles
}
