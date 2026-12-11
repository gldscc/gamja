//! `gamja down` and local `gamja status` lifecycle executors.

use super::{
    DownArgs, DownSummary, LocalStatusSummary, ServiceHealthRow, StatusArgs, index_ps, paths_match,
    resolve_cli_image, resolve_controller_image,
    runner::{ComposeContext, ComposeRunner},
    spec::{
        OptionalService, compose_yaml_defines_service, discover_compose_dir, enabled_workloads,
    },
    state::{
        ENV_FILE_NAME, EnvFile, StackState, default_state_dir, derive_endpoints,
        has_id_vault_recovery_risk, purge_state_dir, resolve_admin_password_path,
    },
};
use model::{Error, Result};
use std::path::Path;

pub fn execute_down(runner: &dyn ComposeRunner, args: &DownArgs) -> Result<DownSummary> {
    runner.check_docker()?;

    let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
    let abs_state_dir = state_dir
        .canonicalize()
        .unwrap_or_else(|_| state_dir.clone());
    let saved = StackState::load(&abs_state_dir)?.ok_or_else(|| {
        Error::InvalidArgument(
            format!(
                "no managed Gamja stack found in `{}` (missing `state.json`); refusing to run `gamja down` against an unowned state directory",
                abs_state_dir.display(),
            )
            .into(),
        )
    })?;

    if let Some(requested_profile) = args.profile
        && requested_profile != saved.profile
    {
        return Err(Error::Conflict(
            format!(
                "state directory `{}` owns profile `{}` and cannot run `gamja down --profile {}`",
                abs_state_dir.display(),
                saved.profile.as_str(),
                requested_profile.as_str(),
            )
            .into(),
        ));
    }
    if let Some(requested_project) = args.project.as_deref()
        && requested_project != saved.project
    {
        return Err(Error::Conflict(
            format!(
                "state directory `{}` owns Compose project `{}` and cannot run `gamja down --project {}`",
                abs_state_dir.display(),
                saved.project,
                requested_project,
            )
            .into(),
        ));
    }
    let compose_dir = discover_compose_dir(
        args.compose_dir.as_deref(),
        Some(saved.compose_dir.as_path()),
    )?;
    if args.compose_dir.is_some() && !paths_match(&compose_dir, &saved.compose_dir) {
        return Err(Error::Conflict(
            format!(
                "state directory `{}` is bound to compose directory `{}` and cannot target `{}`",
                abs_state_dir.display(),
                saved.compose_dir.display(),
                compose_dir.display(),
            )
            .into(),
        ));
    }

    let env_path = abs_state_dir.join(ENV_FILE_NAME);
    let env_file = EnvFile::load(&env_path)?.unwrap_or_default();

    // Refuse `down --purge` without `--volumes` when retaining volumes would orphan encrypted
    // `id-vault` data by deleting `GAMJA_ID_VAULT_UNSEAL_KEY` from `.env`.
    if args.purge && !args.volumes {
        let existing_volumes = runner.list_project_volumes(&saved.project)?;
        if has_id_vault_recovery_risk(&saved, &env_file, &existing_volumes) {
            return Err(Error::Conflict(
                "refusing `gamja down --purge` without `--volumes` because deleting `.env` would destroy `GAMJA_ID_VAULT_UNSEAL_KEY` needed to unseal retained `id-vault` data; omit `--purge` to preserve `.env` alongside retained volumes, or pass `--volumes --purge` to remove both"
                    .into(),
            ));
        }
    }

    let env_for_compose = if env_path.is_file() {
        env_path.clone()
    } else {
        compose_dir.join(".env.example")
    };

    let ctx = ComposeContext {
        compose_dir: compose_dir.clone(),
        env_file: env_for_compose,
        project: saved.project.clone(),
        profile: saved.profile,
        with: saved.with.clone(),
        cli_image: resolve_cli_image(&env_file),
        controller_image: resolve_controller_image(&env_file),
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
        profile: saved.profile.as_str().to_owned(),
        project: saved.project,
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
    let saved = StackState::load(&abs_state_dir)?.ok_or_else(|| {
        Error::InvalidArgument(
            format!(
                "no local Gamja stack found in `{}` (missing `state.json`); run `gamja up` first",
                abs_state_dir.display(),
            )
            .into(),
        )
    })?;
    if let Some(requested_project) = args.project.as_deref()
        && requested_project != saved.project
    {
        return Err(Error::Conflict(
            format!(
                "state directory `{}` owns Compose project `{}` and cannot query `{}`",
                abs_state_dir.display(),
                saved.project,
                requested_project,
            )
            .into(),
        ));
    }
    let compose_dir = discover_compose_dir(
        args.compose_dir.as_deref(),
        Some(saved.compose_dir.as_path()),
    )?;
    if args.compose_dir.is_some() && !paths_match(&compose_dir, &saved.compose_dir) {
        return Err(Error::Conflict(
            format!(
                "state directory `{}` is bound to compose directory `{}` and cannot query `{}`",
                abs_state_dir.display(),
                saved.compose_dir.display(),
                compose_dir.display(),
            )
            .into(),
        ));
    }

    let profile = saved.profile;
    let with = saved.with;
    let project = saved.project;

    let env_path = abs_state_dir.join(ENV_FILE_NAME);
    let env_file = EnvFile::load(&env_path)?.unwrap_or_default();
    let env_for_compose = if env_path.is_file() {
        env_path
    } else {
        compose_dir.join(".env.example")
    };

    let ctx = ComposeContext {
        compose_dir: compose_dir.clone(),
        env_file: env_for_compose,
        project: project.clone(),
        profile,
        with: with.clone(),
        cli_image: resolve_cli_image(&env_file),
        controller_image: resolve_controller_image(&env_file),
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

    let default_pw_path = abs_state_dir.join("secrets/admin-password");
    let admin_pw_path = resolve_admin_password_path(&env_file, &compose_dir, &default_pw_path);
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
