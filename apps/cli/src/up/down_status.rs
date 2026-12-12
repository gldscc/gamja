//! `gamja down` and local `gamja status` lifecycle executors.

use super::{
    DownArgs, DownSummary, LocalStatusSummary, ServiceHealthRow, StatusArgs, index_ps,
    resolve_cli_image,
    runner::{ComposeContext, ComposeRunner},
    spec::{
        OptionalService, compose_yaml_defines_service, enabled_workloads,
        resolve_existing_compose_dir,
    },
    state::{
        ENV_FILE_NAME, EnvFile, StackState, canonicalize_best_effort, compose_env_path,
        default_state_dir, derive_endpoints, lock_state_dir, owned_override_path, purge_state_dir,
        resolve_admin_password_path,
    },
    verify_project_ownership,
};
use model::{Error, Result};
use std::path::Path;

pub fn execute_down(runner: &dyn ComposeRunner, args: &DownArgs) -> Result<DownSummary> {
    runner.check_docker()?;

    let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
    let abs_state_dir = canonicalize_best_effort(&state_dir);
    let _state_guard = lock_state_dir(&abs_state_dir)?;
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
    let compose_dir = resolve_existing_compose_dir(
        args.compose_dir.as_deref(),
        &saved.compose_dir,
        &abs_state_dir,
    )?;

    let project_guard = runner.lock_project(&saved.project)?;
    verify_saved_state(&abs_state_dir, &saved)?;

    // Verify live Docker resource ownership BEFORE any mutation or purge.
    let inventory = verify_project_ownership(
        runner,
        &saved.project,
        Some(&saved.owner_id),
        &abs_state_dir,
    )?;

    // Refuse `down --purge` without `--volumes` whenever ANY persistent volume is retained:
    // deleting `state.json` and `.env` would strand ordinary volumes (breaking future `up`/`down`
    // ownership checks) as well as destroy `GAMJA_ID_VAULT_UNSEAL_KEY` for `id-vault`.
    if args.purge && !args.volumes && !inventory.volumes.is_empty() {
        let vol_names: Vec<&str> = inventory
            .volumes
            .iter()
            .map(|v| {
                if v.logical.is_empty() {
                    v.docker_name.as_str()
                } else {
                    v.logical.as_str()
                }
            })
            .collect();
        return Err(Error::Conflict(
            format!(
                "refusing `gamja down --purge` without `--volumes` while persistent project volumes [{}] are still retained: purging `state.json` and `.env` would strand those volumes and any recovery credentials (such as `GAMJA_ID_VAULT_UNSEAL_KEY`); omit `--purge` to keep ownership state alongside retained volumes, or pass `--volumes --purge` to remove both",
                vol_names.join(", "),
            )
            .into(),
        ));
    }

    let env_path = abs_state_dir.join(ENV_FILE_NAME);
    let env_file = EnvFile::load(&env_path)?.unwrap_or_default();
    let env_for_compose = compose_env_path(&abs_state_dir, &compose_dir)?;
    let owner_override_file = owned_override_path(&abs_state_dir, &saved)?;

    let ctx = ComposeContext {
        compose_dir: compose_dir.clone(),
        env_file: env_for_compose,
        project: saved.project.clone(),
        profile: saved.profile,
        with: saved.with.clone(),
        cli_image: resolve_cli_image(&env_file),
        owner_override_file,
        project_lock: Some(project_guard.into()),
    };

    let down_profiles = all_defined_down_profiles(&compose_dir);
    runner.compose_down(&ctx, &down_profiles, args.volumes)?;

    let state_purged = if args.purge {
        purge_state_dir(&abs_state_dir, &saved)?;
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

fn verify_saved_state(state_dir: &Path, saved: &StackState) -> Result<()> {
    if StackState::load(state_dir)?.as_ref() != Some(saved) {
        return Err(Error::Conflict(
            "local stack state changed during project acquisition".into(),
        ));
    }
    Ok(())
}

pub fn execute_status(runner: &dyn ComposeRunner, args: &StatusArgs) -> Result<LocalStatusSummary> {
    runner.check_docker()?;

    let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
    let abs_state_dir = canonicalize_best_effort(&state_dir);
    let _state_guard = lock_state_dir(&abs_state_dir)?;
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
    let compose_dir = resolve_existing_compose_dir(
        args.compose_dir.as_deref(),
        &saved.compose_dir,
        &abs_state_dir,
    )?;

    let project_guard = runner.lock_project(&saved.project)?;
    verify_saved_state(&abs_state_dir, &saved)?;

    // Verify live Docker resource ownership BEFORE reporting status.
    verify_project_ownership(
        runner,
        &saved.project,
        Some(&saved.owner_id),
        &abs_state_dir,
    )?;

    let owner_override_file = owned_override_path(&abs_state_dir, &saved)?;
    let profile = saved.profile;
    let with = saved.with;
    let project = saved.project;

    let env_path = abs_state_dir.join(ENV_FILE_NAME);
    let env_file = EnvFile::load(&env_path)?.unwrap_or_default();
    let env_for_compose = compose_env_path(&abs_state_dir, &compose_dir)?;

    let ctx = ComposeContext {
        compose_dir: compose_dir.clone(),
        env_file: env_for_compose,
        project: project.clone(),
        profile,
        with: with.clone(),
        cli_image: resolve_cli_image(&env_file),
        owner_override_file,
        project_lock: Some(project_guard.into()),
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
