//! Native owner startup, routing and shutdown. No implicit formatting.
mod backend;
mod catalog;
mod config;
mod console;
pub mod control;
mod health;
mod lifecycle;
mod nfs_exports;
mod object_gateway;
mod offline_ops;
mod operation;
mod shutdown;
mod startup;

use crate::backend::nfs::Export;
pub use config::Settings;
use contracts::routing::ShardId;
pub use control::{ControlReply, ControlRequest, control};
pub use control::{ObjectBucketEnrollment, ObjectRouteChange, ObjectRouteExpectation};
pub(crate) use lifecycle::ApprovalWorkers;
use model::{DatasetId, Error, Result};
pub use offline_ops::{
    activate_object_owner_transfer, authorize_object_owner_transfer, freeze_object_owner,
    inspect_devices, inspect_stripes, move_files_pool, operation_status, plan_placement,
    plan_quorum, plan_stripe, prepare_object_owner_copy, rebase_object_owner_copy,
    transfer_object_owner, verify_object_owner_transfer,
};
pub(crate) use offline_ops::{
    move_files_pool_checked, provision_files_pool, reject_offline_object_mutation,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
    time::Duration,
};

pub(super) struct OwnerPools {
    pub(super) primary: pool::approval::Owner,
    pub(super) block: Option<pool::approval::Owner>,
    pub(super) nfs: Option<pool::approval::Owner>,
    pub(super) objects: BTreeMap<ShardId, pool::approval::Owner>,
}

pub fn run(configuration: &Path, handoff: Option<nfs::HandoffToken>) -> Result<()> {
    let settings = Settings::read(configuration)?;
    run_settings(settings, handoff, Some(configuration.canonicalize()?))
}

pub fn run_env(handoff: Option<nfs::HandoffToken>) -> Result<()> {
    run_settings(Settings::from_env()?, handoff, None)
}

fn run_settings(
    mut settings: Settings,
    mut handoff: Option<nfs::HandoffToken>,
    configuration: Option<std::path::PathBuf>,
) -> Result<()> {
    if handoff.is_some() && settings.nfs.is_none() {
        return Err(Error::InvalidArgument(
            "NFS handoff token requires an NFS export",
        ));
    }
    control::prepare_directory(&settings.control_socket)?;
    console::recover_members(&settings)?;
    let node_limits = settings.limits()?;
    let plan = settings.pool_plan(&node_limits)?;
    let pool = pool::approval::Owner::open_for_serving(
        &console::members(&settings)?,
        settings.approval_directory.as_deref(),
        plan.files,
    )?;
    config::object_routing::ensure_unfrozen(pool.pool())?;
    let block_pool = plan
        .block
        .map(|block| {
            pool::approval::Owner::open_for_serving(
                block.devices,
                block.approval_directory,
                block.limits,
            )
        })
        .transpose()?;
    let nfs_pool = plan
        .nfs
        .map(|files| {
            pool::approval::Owner::open_for_serving(
                files.devices,
                files.approval_directory,
                files.limits,
            )
        })
        .transpose()?;
    let mut identities = BTreeSet::from([pool.id()]);
    for owner in block_pool.iter().chain(nfs_pool.iter()) {
        if !identities.insert(owner.id()) {
            return Err(Error::Conflict(
                "embedded Pools must have distinct identities".into(),
            ));
        }
    }
    if let Some(owner) = &block_pool {
        nfs_exports::placement::ensure_unbound_target(owner.pool())?;
    }
    let mut object_pools = BTreeMap::new();
    for (shard, allocation) in plan.objects {
        let owner = pool::approval::Owner::open_for_serving(
            allocation.devices,
            allocation.approval_directory,
            allocation.limits,
        )?;
        config::object_routing::ensure_unfrozen(owner.pool())?;
        nfs_exports::placement::ensure_unbound_target(owner.pool())?;
        if !identities.insert(owner.id()) {
            return Err(Error::Conflict(
                "embedded Pools must have distinct identities".into(),
            ));
        }
        settings
            .object_routing
            .as_ref()
            .expect("embedded S3 placement")
            .validate_embedded_filesystems(owner.pool())?;
        object_pools.insert(shard, owner);
    }
    object_gateway::restore(&mut settings, pool.pool())?;
    if let Some(owner) = &nfs_pool {
        let nfs = settings.nfs.as_ref().expect("configured Files placement");
        let dataset = DatasetId(nfs.dataset);
        catalog::Catalog::validate_root_dataset(pool.pool(), dataset)?;
        if !nfs.create && !owner.contains_filesystem(dataset)? {
            return Err(Error::NotFound);
        }
        for participant in [&pool, owner] {
            if !participant
                .user_objects()
                .list_objects(dataset, "", None, 1)?
                .objects
                .is_empty()
            {
                return Err(Error::Conflict(
                    "Files Pool dataset already contains ordinary S3 objects".into(),
                ));
            }
        }
    }
    nfs_exports::placement::bind(
        pool.pool(),
        nfs_pool.as_ref().map(pool::approval::Owner::pool),
        settings
            .nfs
            .as_ref()
            .map(|config| DatasetId(config.dataset)),
    )?;
    operation::recover_journal(&settings, pool.pool())?;
    if operation::read(&settings.control_socket)?
        .is_some_and(|r| r.group != control::hex(&pool.id()))
    {
        return Err(Error::Conflict("operation journal group mismatch".into()));
    }
    let files_owner = nfs_pool.as_ref().unwrap_or(&pool);
    let files = if let Some(nfs) = &settings.nfs {
        let files = files_owner.filesystem(DatasetId(nfs.dataset), nfs.create)?;
        files.suspend_reclamation();
        if nfs.root_mode.is_some() || nfs.root_uid.is_some() || nfs.root_gid.is_some() {
            files
                .setattr(
                    files.root(),
                    &filesystem::model::SetAttributes {
                        mode: nfs.root_mode,
                        uid: nfs.root_uid,
                        gid: nfs.root_gid,
                        ..Default::default()
                    },
                )
                .map_err(|e| Error::Backend(Box::new(e)))?;
        }
        Some(files)
    } else {
        None
    };
    if handoff.is_none()
        && operation::read(&settings.control_socket)?.is_some()
        && let Some(token) = control::load_handoff(&settings.control_socket)?
    {
        let nfs = settings
            .nfs
            .as_ref()
            .ok_or(Error::InvalidArgument("saved handoff requires NFS"))?;
        if nfs::pending_handoff(
            files_owner.protocol_records(&format!("nfs-{}", nfs.dataset))?,
            &token,
        )
        .map_err(|e| Error::Backend(Box::new(e)))?
        {
            handoff = Some(token);
        } else {
            std::fs::remove_file(control::handoff_path(&settings.control_socket))?;
        }
    }
    if handoff.is_none()
        && operation::read(&settings.control_socket)?
            .is_some_and(|r| matches!(r.phase.as_str(), "draining" | "copying" | "restarting"))
        && let (Some(nfs), Some(files)) = (&settings.nfs, &files)
    {
        let export = Export::new(files.clone()).map_err(|e| Error::Backend(Box::new(e)))?;
        let export_id = nfs::FileSystem::export_id(&export);
        handoff = nfs::frozen_handoff(
            files_owner.protocol_records(&format!("nfs-{}", nfs.dataset))?,
            export_id,
        )
        .map_err(|e| Error::Backend(Box::new(e)))?;
    }
    let mut auth_config = settings.auth.build(pool.pool())?;
    auth_config.s3_endpoint = settings.s3_origin();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(settings.max_blocking_workers)
        .build()?;
    let result = runtime.block_on(serve(
        &settings,
        OwnerPools {
            primary: pool,
            block: block_pool,
            nfs: nfs_pool,
            objects: object_pools,
        },
        node_limits,
        files,
        handoff,
        auth_config,
    ));
    runtime.shutdown_timeout(Duration::from_secs(30));
    if result? {
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new(std::env::current_exe()?);
        command.args(["native", "serve"]);
        if let Some(path) = configuration {
            command.arg(path);
        }
        return Err(command.exec().into());
    }
    Ok(())
}

async fn serve(
    settings: &Settings,
    pools: OwnerPools,
    node_limits: volume::Limits,
    files: Option<Arc<pool::Files>>,
    handoff: Option<nfs::HandoffToken>,
    auth_config: auth::Config,
) -> Result<bool> {
    let daemon = startup::start(settings, pools, node_limits, files, handoff, auth_config).await?;
    shutdown::run_and_drain(settings, daemon).await
}
