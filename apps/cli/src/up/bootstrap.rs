//! Init-volume readiness verification and workload PKI enrollment checks for `gamja up`.

use super::{
    pki_check::PkiVerification,
    runner::{ComposeContext, ComposeRunner, ProjectVolume, VolumeInitState},
    spec::{InitSpec, InitTargetKind, ServiceSpec, StackProfile},
};
use model::{Error, Result, crypto::ct_eq_32};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentState {
    Enrolled,
    NeedsEnrollment,
}

pub(crate) fn index_project_volumes(volumes: &[ProjectVolume]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for v in volumes {
        if !v.logical.is_empty() && !v.docker_name.is_empty() {
            map.insert(v.logical.clone(), v.docker_name.clone());
        }
    }
    map
}

pub(crate) fn check_workload_enrollment(
    runner: &dyn ComposeRunner,
    ctx: &ComposeContext,
    svc: &ServiceSpec,
    effective_node_id: &str,
    existing_volumes: &BTreeMap<String, String>,
    cluster_ca_pin: &[u8; 32],
) -> Result<EnrollmentState> {
    let Some(docker_vol) = existing_volumes.get(svc.pki_volume) else {
        return Ok(EnrollmentState::NeedsEnrollment);
    };
    match runner.verify_workload_pki(ctx, docker_vol, cluster_ca_pin, svc.role, effective_node_id)?
    {
        PkiVerification::Valid => Ok(EnrollmentState::Enrolled),
        PkiVerification::Unusable(_) => Ok(EnrollmentState::NeedsEnrollment),
        PkiVerification::Mismatched(reason) => Err(Error::Conflict(
            format!(
                "PKI volume `{}` for service `{}` contains committed credentials that cannot be used by this cluster ({reason}); run `gamja down --volumes` before re-bootstrapping",
                svc.pki_volume, svc.service,
            )
            .into(),
        )),
    }
}

pub(crate) fn ensure_initialized_targets(
    runner: &dyn ComposeRunner,
    ctx: &ComposeContext,
    profile: StackProfile,
    existing_volumes: &mut BTreeMap<String, String>,
) -> Result<()> {
    for init in profile.init_targets() {
        ensure_single_init_target(runner, ctx, init, existing_volumes)?;
    }
    Ok(())
}

struct InspectedVolume {
    logical: &'static str,
    docker: Option<String>,
    state: Option<VolumeInitState>,
}

fn ensure_single_init_target(
    runner: &dyn ComposeRunner,
    ctx: &ComposeContext,
    init: &InitSpec,
    existing_volumes: &mut BTreeMap<String, String>,
) -> Result<()> {
    let inspected = inspect_init_volumes(runner, ctx, init, existing_volumes)?;

    let all_initialized = inspected
        .iter()
        .all(|v| matches!(v.state, Some(VolumeInitState::Initialized { .. })));
    if all_initialized {
        verify_controller_ca_consistency(init, &inspected)?;
        return Ok(());
    }

    let all_clean_to_init = inspected.iter().all(|v| match v.state {
        None | Some(VolumeInitState::Empty) => true,
        Some(VolumeInitState::EmptyStorageStub) => init.kind == InitTargetKind::Storage,
        _ => false,
    });
    if all_clean_to_init {
        for v in &inspected {
            if matches!(v.state, Some(VolumeInitState::EmptyStorageStub))
                && let Some(vol) = v.docker.as_deref()
            {
                runner.remove_empty_storage_stub(ctx, vol)?;
            }
        }
        runner.compose_run_init(ctx, init.service)?;
        *existing_volumes = index_project_volumes(&runner.list_project_volumes(&ctx.project)?);

        let post = inspect_init_volumes(runner, ctx, init, existing_volumes)?;
        let post_ok = post
            .iter()
            .all(|v| matches!(v.state, Some(VolumeInitState::Initialized { .. })));
        if !post_ok {
            let details = summarize_init_states(&post);
            return Err(Error::backend_message(format!(
                "initializer `{}` exited successfully but required volumes are still not initialized: {details}",
                init.service,
            )));
        }
        verify_controller_ca_consistency(init, &post)?;
        return Ok(());
    }

    let details = summarize_init_states(&inspected);
    Err(Error::Conflict(
        format!(
            "initializer `{}` found partially initialized or inconsistent volumes ({details}); refusing to overwrite existing storage or controller state — inspect volumes or run `gamja down --volumes` to start clean",
            init.service,
        )
        .into(),
    ))
}

fn inspect_init_volumes(
    runner: &dyn ComposeRunner,
    ctx: &ComposeContext,
    init: &InitSpec,
    existing_volumes: &BTreeMap<String, String>,
) -> Result<Vec<InspectedVolume>> {
    let mut out = Vec::with_capacity(init.volumes.len());
    for &vol in init.volumes {
        match existing_volumes.get(vol) {
            Some(docker_vol) => {
                let state = runner.inspect_volume_init(ctx, docker_vol, init.kind)?;
                out.push(InspectedVolume {
                    logical: vol,
                    docker: Some(docker_vol.clone()),
                    state: Some(state),
                });
            }
            None => out.push(InspectedVolume {
                logical: vol,
                docker: None,
                state: None,
            }),
        }
    }
    Ok(out)
}

fn verify_controller_ca_consistency(init: &InitSpec, inspected: &[InspectedVolume]) -> Result<()> {
    if init.kind != InitTargetKind::Controller || inspected.len() <= 1 {
        return Ok(());
    }
    let mut expected_pin: Option<[u8; 32]> = None;
    for v in inspected {
        let Some(VolumeInitState::Initialized { ca_pin: Some(pin) }) = &v.state else {
            return Err(Error::Conflict(
                format!(
                    "controller volume `{}` is missing a verifiable CA pin",
                    v.logical
                )
                .into(),
            ));
        };
        if let Some(prev) = expected_pin {
            if !ct_eq_32(&prev, pin) {
                return Err(Error::Conflict(
                    format!(
                        "HA controller volume `{}` belongs to a different cluster CA than peer controller volumes; refusing to start split-brain controllers",
                        v.logical
                    )
                    .into(),
                ));
            }
        } else {
            expected_pin = Some(*pin);
        }
    }
    Ok(())
}

fn summarize_init_states(inspected: &[InspectedVolume]) -> String {
    inspected
        .iter()
        .map(|v| match &v.state {
            None => format!("{}=missing", v.logical),
            Some(VolumeInitState::Empty) => format!("{}=empty", v.logical),
            Some(VolumeInitState::EmptyStorageStub) => format!("{}=empty_stub", v.logical),
            Some(VolumeInitState::Initialized { .. }) => format!("{}=initialized", v.logical),
            Some(VolumeInitState::PartialOrCorrupt(reason)) => {
                format!("{}=partial_or_corrupt({reason})", v.logical)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}
