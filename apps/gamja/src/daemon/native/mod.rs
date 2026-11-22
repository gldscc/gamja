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
mod operation;
use crate::backend::nfs::Export;
pub use config::Settings;
use contracts::routing::ShardId;
pub use control::{ControlReply, ControlRequest, control};
pub use control::{ObjectBucketEnrollment, ObjectRouteChange, ObjectRouteExpectation};
use model::{DatasetId, Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

pub fn operation_status(socket: &Path) -> Result<String> {
    serde_json::to_string(&operation::read(socket)?).map_err(|e| Error::Backend(Box::new(e)))
}
pub fn inspect_devices(configuration: &Path) -> Result<String> {
    console::inspect_members(&Settings::check(configuration)?)
}
pub fn plan_placement(inventory: &Path) -> Result<String> {
    placement::plan_json(inventory)
}

pub fn move_files_pool(current: &Path, candidate: &Path) -> Result<()> {
    move_files_pool_checked(current, candidate, None, None)
}

pub(crate) fn verify_move_backing(
    stores: [&pool::Pool; 2],
    expected: [&BTreeSet<String>; 2],
) -> Result<()> {
    let [source, target] = stores;
    placement::verify_store_backings(
        expected,
        [
            source.raw_store().stable_backing_ids()?,
            target.raw_store().stable_backing_ids()?,
        ],
    )
}

pub(crate) fn provision_files_pool(
    configuration: &Path,
    dataset: DatasetId,
    expected: [u8; 16],
) -> Result<()> {
    let settings = Settings::read(configuration)?;
    let export = settings.nfs.as_ref().ok_or(Error::InvalidArgument(
        "planned Files owner has no root export",
    ))?;
    if export.dataset != dataset.0 || !export.create || settings.storage.journaled_file_writes {
        return Err(Error::InvalidArgument(
            "planned Files owner requires a new independent COW export",
        ));
    }
    let plan = settings.pool_plan(&settings.limits()?)?;
    let allocation = plan.nfs.ok_or(Error::InvalidArgument(
        "planned Files owner needs an independent Pool",
    ))?;
    let primary = pool::Pool::open(&settings.member_devices()?, plan.files)?;
    let owner = pool::Pool::open(allocation.devices, allocation.limits)?;
    if owner.id() != expected || primary.id() == owner.id() {
        return Err(Error::Conflict(
            "Files config does not match the planned independent Pool".into(),
        ));
    }
    catalog::Catalog::validate_root_dataset(&primary, dataset)?;
    nfs_exports::placement::bind(&primary, Some(&owner), Some(dataset))?;
    owner.filesystem(dataset, true)?;
    Ok(())
}

pub(crate) fn move_files_pool_checked(
    current: &Path,
    candidate: &Path,
    expected: Option<(DatasetId, placement::PublishedOwner)>,
    backing: Option<[&BTreeSet<String>; 2]>,
) -> Result<()> {
    let current = Settings::read(current)?;
    let candidate = Settings::read(candidate)?;
    let dataset = DatasetId(
        current
            .nfs
            .as_ref()
            .ok_or(Error::InvalidArgument("source has no NFS export"))?
            .dataset,
    );
    if candidate.nfs.as_ref().map(|nfs| nfs.dataset) != Some(dataset.0)
        || candidate.storage.journaled_file_writes
        || current.control_socket != candidate.control_socket
    {
        return Err(Error::InvalidArgument(
            "Files move requires the same cold COW export and control socket",
        ));
    }
    let primary_devices = current.member_devices()?;
    if primary_devices != candidate.member_devices()? {
        return Err(Error::InvalidArgument(
            "Files move requires the same primary Pool",
        ));
    }
    if control::load_handoff(&current.control_socket)?.is_some() {
        return Err(Error::Conflict(
            "complete the pending NFS handoff before a cold move".into(),
        ));
    }
    let old = current.pool_plan(&current.limits()?)?;
    let new = candidate.pool_plan(&candidate.limits()?)?;
    let source = old.nfs.ok_or(Error::InvalidArgument(
        "source has no independent Files Pool",
    ))?;
    let target = new.nfs.ok_or(Error::InvalidArgument(
        "candidate has no independent Files Pool",
    ))?;
    let primary = pool::Pool::open(&primary_devices, old.files)?;
    let source = pool::Pool::open(source.devices, source.limits)?;
    let target = pool::Pool::open(target.devices, target.limits)?;
    if expected.is_some_and(|(id, owner)| {
        id != dataset || owner.source != source.id() || owner.destination != target.id()
    }) {
        return Err(Error::Conflict(
            "Files move does not match the planned dataset or Pools".into(),
        ));
    }
    if let Some(backing) = backing {
        verify_move_backing([&source, &target], backing)?;
    }
    nfs_exports::placement::move_owner(
        &primary,
        &source,
        &target,
        dataset,
        expected.map(|(_, owner)| owner),
    )
}
pub(crate) fn files_journal_target(
    settings: &Settings,
    dataset: Option<DatasetId>,
) -> Result<(Vec<std::path::PathBuf>, volume::Limits)> {
    let limits = settings.limits()?;
    let members = settings.member_devices()?;
    let plan = settings.pool_plan(&limits)?;
    let primary = pool::Pool::open_for_inspection(&members, plan.files.clone())?;
    let Some(target) = plan.nfs else {
        nfs_exports::placement::bind(
            &primary,
            None,
            settings
                .nfs
                .as_ref()
                .map(|config| DatasetId(config.dataset)),
        )?;
        return Ok((members, plan.files));
    };
    let root = DatasetId(
        settings
            .nfs
            .as_ref()
            .expect("configured Files placement")
            .dataset,
    );
    if dataset.is_some_and(|dataset| dataset != root) {
        return Err(Error::InvalidArgument(
            "Files journal dataset differs from NFS placement",
        ));
    }
    let owner = pool::Pool::open_for_inspection(target.devices, target.limits.clone())?;
    nfs_exports::placement::verify(&primary, &owner, root)?;
    Ok((target.devices.to_vec(), target.limits))
}

pub fn run(configuration: &Path, handoff: Option<nfs::HandoffToken>) -> Result<()> {
    let settings = Settings::read(configuration)?;
    run_settings(settings, handoff, Some(configuration.canonicalize()?))
}
pub fn run_env(handoff: Option<nfs::HandoffToken>) -> Result<()> {
    run_settings(Settings::from_env()?, handoff, None)
}

pub fn freeze_object_owner(configuration: &Path, expected_epoch: u64) -> Result<String> {
    let settings = Settings::read(configuration)?;
    let placement = dedicated_object_owner(&settings, expected_epoch)?;
    let pool = pool::Pool::open(&settings.member_devices()?, settings.limits()?)?;
    let receipt = config::object_routing::freeze_source(placement, &pool, expected_epoch)?;
    serde_json::to_string(&receipt).map_err(|error| Error::Backend(Box::new(error)))
}

pub fn prepare_object_owner_copy(
    configuration: &Path,
    expected_epoch: u64,
    destination: &Path,
) -> Result<String> {
    let settings = Settings::read(configuration)?;
    let placement = dedicated_object_owner(&settings, expected_epoch)?;
    let source =
        pool::Pool::open_for_object_owner_copy(&settings.member_devices()?, settings.limits()?)?;
    let freeze = config::object_routing::source_freeze_receipt(placement, &source, expected_epoch)?;
    let mut prepared = None;
    source.prepare_object_owner_copy(destination, |copy| {
        config::object_routing::verify_owner_copy_payloads(placement, copy)?;
        prepared = Some(config::object_routing::mark_prepared_copy(&freeze, copy)?);
        Ok(())
    })?;
    let prepared =
        prepared.ok_or_else(|| Error::Corruption("owner copy was not verified".into()))?;
    serde_json::to_string(&prepared).map_err(|error| Error::Backend(Box::new(error)))
}

fn dedicated_object_owner(
    settings: &Settings,
    expected_epoch: u64,
) -> Result<&config::object_routing::Settings> {
    let placement = settings
        .object_routing
        .as_ref()
        .ok_or(Error::InvalidArgument(
            "operation requires a configured S3 object owner",
        ))?;
    if settings.s3.is_some()
        || settings.nfs.is_some()
        || settings.block.is_some()
        || settings.registry.is_some()
    {
        return Err(Error::InvalidArgument(
            "operation requires a dedicated S3 object owner",
        ));
    }
    if expected_epoch != placement.epoch {
        return Err(Error::InvalidArgument(
            "expected owner epoch differs from the configuration",
        ));
    }
    Ok(placement)
}

pub fn transfer_object_owner(source: &Path, destination: &Path) -> Result<String> {
    let source = Settings::read(source)?;
    let destination = Settings::read(destination)?;
    let (prior, pool) = open_transfer_owner(&source)?;
    let (next, copy) = open_transfer_owner(&destination)?;
    let receipt = config::object_routing::transfer(prior, &pool, next, &copy)?;
    serde_json::to_string(&receipt).map_err(|error| Error::Backend(Box::new(error)))
}

pub fn authorize_object_owner_transfer(
    config: &Path,
    prepared: &Path,
    next_epoch: u64,
    signing_key: &Path,
) -> Result<String> {
    let settings = Settings::read(config)?;
    let (routing, pool) = open_transfer_owner(&settings)?;
    let authorization =
        config::object_routing::authorize(routing, &pool, prepared, next_epoch, signing_key)?;
    serde_json::to_string(&authorization).map_err(|error| Error::Backend(Box::new(error)))
}

pub fn activate_object_owner_transfer(config: &Path, authorization: &Path) -> Result<String> {
    let settings = Settings::read(config)?;
    let (routing, pool) = open_transfer_owner(&settings)?;
    let receipt = config::object_routing::activate(routing, &pool, authorization)?;
    serde_json::to_string(&receipt).map_err(|error| Error::Backend(Box::new(error)))
}

pub fn verify_object_owner_transfer(
    config: &Path,
    dataset: u64,
    shard: u32,
    authorization: &Path,
    public_key: &Path,
) -> Result<String> {
    let settings = Settings::check(config)?;
    let receipt = config::object_routing::verify_remote(
        &settings,
        dataset,
        shard,
        authorization,
        public_key,
    )?;
    serde_json::to_string(&receipt).map_err(|error| Error::Backend(Box::new(error)))
}

pub fn rebase_object_owner_copy(config: &Path) -> Result<()> {
    let settings = Settings::read(config)?;
    let epoch = settings
        .object_routing
        .as_ref()
        .map_or(0, |routing| routing.epoch);
    let routing = dedicated_object_owner(&settings, epoch)?;
    pool::Pool::rebase_object_owner_copy(&settings.member_devices()?, settings.limits()?, |copy| {
        config::object_routing::verify_rebased_copy(routing, copy)
    })
}

fn open_transfer_owner(
    settings: &Settings,
) -> Result<(&config::object_routing::Settings, pool::Pool)> {
    let epoch = settings
        .object_routing
        .as_ref()
        .map_or(0, |routing| routing.epoch);
    let routing = dedicated_object_owner(settings, epoch)?;
    let pool = pool::Pool::open_for_object_owner_transfer(
        &settings.member_devices()?,
        settings.limits()?,
    )?;
    Ok((routing, pool))
}

pub(crate) fn reject_offline_object_mutation(pool: &pool::Pool) -> Result<()> {
    config::object_routing::reject_offline_object_mutation(pool)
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
    let mut pool = pool::Pool::open(&console::members(&settings)?, plan.files)?;
    config::object_routing::ensure_unfrozen(&pool)?;
    let block_pool = plan
        .block
        .map(|block| pool::Pool::open(block.devices, block.limits))
        .transpose()?;
    let nfs_pool = plan
        .nfs
        .map(|files| pool::Pool::open(files.devices, files.limits))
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
        nfs_exports::placement::ensure_unbound_target(owner)?;
    }
    let mut object_pools = BTreeMap::new();
    for (shard, allocation) in plan.objects {
        let owner = pool::Pool::open(allocation.devices, allocation.limits)?;
        config::object_routing::ensure_unfrozen(&owner)?;
        nfs_exports::placement::ensure_unbound_target(&owner)?;
        if !identities.insert(owner.id()) {
            return Err(Error::Conflict(
                "embedded Pools must have distinct identities".into(),
            ));
        }
        settings
            .object_routing
            .as_ref()
            .expect("embedded S3 placement")
            .validate_embedded_filesystems(&owner)?;
        object_pools.insert(shard, owner);
    }
    object_gateway::restore(&mut settings, &pool)?;
    let object_journal = settings.storage.journaled_puts
        || pool.has_object_journal()
        || object_pools.values().any(pool::Pool::has_object_journal);
    if (object_journal || settings.storage.journaled_file_writes)
        && settings
            .s3
            .as_ref()
            .is_some_and(|s3| s3.storage_workers >= settings.max_blocking_workers)
    {
        return Err(Error::InvalidArgument(
            "Native journals need one blocking slot for checkpoint progress",
        ));
    }
    if let Some(owner) = &nfs_pool {
        let nfs = settings.nfs.as_ref().expect("configured Files placement");
        let dataset = DatasetId(nfs.dataset);
        catalog::Catalog::validate_root_dataset(&pool, dataset)?;
        if !nfs.create && !owner.contains_filesystem(dataset)? {
            return Err(Error::NotFound);
        }
        if settings.storage.journaled_file_writes {
            owner.validate_files_journal_for(dataset)?;
        }
    }
    nfs_exports::placement::bind(
        &pool,
        nfs_pool.as_ref(),
        settings
            .nfs
            .as_ref()
            .map(|config| DatasetId(config.dataset)),
    )?;
    if settings.storage.journaled_file_writes && settings.storage.reuse_files_overwrite_payload {
        nfs_pool
            .as_ref()
            .unwrap_or(&pool)
            .enable_files_overwrite_payload_reuse()?;
    }
    if settings.storage.journaled_puts {
        pool.enable_object_journal()?;
        for owner in object_pools.values_mut() {
            owner.enable_object_journal()?;
        }
    }
    if settings.storage.inline_s3_reuse_descriptors {
        pool.enable_object_inline_reuse()?;
        for owner in object_pools.values() {
            owner.enable_object_inline_reuse()?;
        }
    }
    operation::recover_journal(&settings, &pool)?;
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
    let mut auth_config = settings.auth.build(&pool)?;
    auth_config.s3_endpoint = settings.s3_origin();
    let mut builder = if settings.s3.is_some() && object_journal {
        // CPU-only preparation can run on both network threads. Request and storage
        // admission still use the configured semaphores and the same blocking pool.
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(2);
        builder
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    let runtime = builder
        .enable_all()
        .max_blocking_threads(settings.max_blocking_workers)
        .build()?;
    let result = runtime.block_on(serve(
        &settings,
        pool,
        block_pool,
        nfs_pool,
        object_pools,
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
    pool: pool::Pool,
    block_pool: Option<pool::Pool>,
    nfs_pool: Option<pool::Pool>,
    object_pools: BTreeMap<ShardId, pool::Pool>,
    node_limits: volume::Limits,
    files: Option<Arc<pool::Files>>,
    handoff: Option<nfs::HandoffToken>,
    mut auth_config: auth::Config,
) -> Result<bool> {
    let pool = Arc::new(pool);
    let nfs_pool = nfs_pool.map(Arc::new);
    let files_owner = nfs_pool.as_ref().unwrap_or(&pool);
    let object_pools: BTreeMap<_, _> = object_pools
        .into_iter()
        .map(|(shard, owner)| (shard, Arc::new(owner)))
        .collect();
    let owners = || {
        std::iter::once(pool.as_ref())
            .chain(block_pool.as_ref())
            .chain(nfs_pool.iter().map(Arc::as_ref))
            .chain(object_pools.values().map(Arc::as_ref))
    };
    if let Some(block) = &block_pool {
        block.raw_store().limit_journal_slots(1, 0)?;
    }
    if settings.storage.journal_wait_ms != 0
        || block_pool.is_some()
        || nfs_pool.is_some()
        || !object_pools.is_empty()
    {
        let admission = pool.raw_store().create_node_journal_admission(
            node_limits.max_write_waiters,
            Duration::from_millis(settings.storage.journal_wait_ms),
        )?;
        for owner in owners() {
            owner
                .raw_store()
                .attach_node_journal_admission(admission.clone())?;
        }
    }
    let credits = if settings.storage.coordinated_io {
        for owner in owners() {
            let store = owner.raw_store();
            store.enable_device_queue_with_limits(&node_limits)?;
            store.enable_commit_queue()?;
        }
        Some(contracts::admission::Credits::new(
            settings.max_blocking_workers,
            node_limits.memory_bytes,
            node_limits.max_transfer_bytes,
            [
                settings.block.is_some(),
                settings.s3.is_some(),
                settings.nfs.is_some(),
            ],
        )?)
    } else {
        None
    };
    let catalog = catalog::Catalog::open(pool.clone(), settings, files.clone())?;
    auth_config.containers = Some(catalog.clone());
    for (records, parts) in [
        ("s3-state", "s3-parts"),
        ("web-multipart", "web-multipart-parts"),
    ] {
        catalog.register_uploads(s3::multipart::web::activity(s3::PersistentState {
            records: pool.protocol_records(records)?,
            parts: pool.tenant_protocol_objects(parts)?,
        })?)?;
    }
    let health = if let Some(config) = &settings.health {
        let server = health::Server::bind(config.bind, Arc::downgrade(&pool.raw_store())).await?;
        eprintln!("Process probes listening on {}", server.local_addr());
        Some(server)
    } else {
        None
    };
    let (commands, mut incoming) = tokio::sync::mpsc::channel(4);
    let console = console::attach(
        &mut auth_config,
        &pool,
        &settings.console,
        commands.clone(),
        settings.nfs.is_some(),
        settings.control_socket.clone(),
    )
    .await?;
    let local_objects = (settings.s3.is_some() || settings.object_routing.is_some())
        .then(|| pool.user_objects_with_threshold(settings.storage.small_object_threshold_bytes))
        .transpose()?;
    let embedded_objects = object_pools
        .iter()
        .map(|(shard, owner)| {
            Ok((
                *shard,
                owner.user_objects_with_threshold(settings.storage.small_object_threshold_bytes)?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let routed_objects = match (&settings.object_routing, &local_objects) {
        (Some(placement), Some(local)) => {
            placement.build_routes_with_embedded(settings, &pool, local, &embedded_objects)?
        }
        _ => Default::default(),
    };
    config::object_routing::validate_bindings(
        settings.object_routing.as_ref(),
        &pool,
        &object_pools,
    )?;
    catalog.install_object_ranges(routed_objects);
    let mut gateway_publisher = object_gateway::Publisher::new(settings, pool.id());
    let routes = if settings.s3.is_some() {
        let shared = files
            .as_ref()
            .map(|files| -> Result<_> {
                let objects: Arc<dyn contracts::ObjectService> =
                    Arc::new(objects::FileObjects::new(files.clone())?);
                Ok((DatasetId(settings.nfs.as_ref().unwrap().dataset), objects))
            })
            .transpose()?;
        let routes = Arc::new(backend::Routes {
            ordinary: local_objects.as_ref().expect("S3 local service").clone(),
            shared,
        });
        let guarded: Arc<dyn contracts::ObjectService> = Arc::new(catalog::objects::Objects {
            catalog: catalog.clone(),
            inner: routes,
        });
        Some(backend::local_owner(guarded))
    } else {
        None
    };
    if settings.console.enabled
        && let (Some(s3), Some(routes)) = (&settings.s3, &routes)
    {
        console::attach_user(
            &mut auth_config,
            routes.clone(),
            s3.buckets.clone(),
            files.as_ref().map(|f| f.dataset_id().0),
        );
        let port = Arc::new(std::sync::atomic::AtomicU16::new(0));
        let binding = Arc::new(console::containers::Dynamic {
            catalog: catalog.clone(),
            kind: contracts::containers::Kind::Bucket,
            objects: routes.clone(),
            host: String::new(),
            port,
            read_only: false,
        });
        auth_config.user_catalog = Some(binding.clone());
        auth_config.user_objects = Some(binding);
    }
    let file_share_port = {
        match (&files, &settings.nfs) {
            (Some(files), Some(nfs)) => {
                Some(console::attach_files(&mut auth_config, files.clone(), nfs))
            }
            _ => None,
        }
    };
    if let (Some(nfs), Some(port)) = (&settings.nfs, &file_share_port) {
        auth_config.user_files = Some(Arc::new(console::containers::Dynamic {
            catalog: catalog.clone(),
            kind: contracts::containers::Kind::Share,
            objects: pool.user_objects(),
            host: nfs.public_host.clone().unwrap_or_else(|| {
                auth_config
                    .public_origin
                    .host_str()
                    .unwrap_or("localhost")
                    .into()
            }),
            port: port.clone(),
            read_only: nfs.read_only,
        }));
    }
    if let Some(files) = &auth_config.user_files {
        auth_config.webdav = Some(Arc::new(webdav::Gateway::new(
            files.clone(),
            pool.protocol_records("webdav-locks")?,
            webdav::Config {
                max_file_bytes: settings.console.max_upload_bytes,
                memory_reserve: auth_config.memory_reserve.clone(),
            },
        )?));
    }
    let registry_console = if settings.console.enabled {
        settings
            .registry
            .as_ref()
            .map(console::registry::Native::new)
            .transpose()?
    } else {
        None
    };
    if let Some(port) = &registry_console {
        auth_config.user_registry = Some(port.clone());
    }
    let web_gateway =
        if settings.console.enabled && (settings.s3.is_some() || settings.nfs.is_some()) {
            let objects: Arc<dyn contracts::ObjectService> = if let Some(routes) = &routes {
                routes.clone()
            } else {
                let shared = files
                    .as_ref()
                    .map(|f| -> Result<_> {
                        Ok((
                            f.dataset_id(),
                            Arc::new(objects::FileObjects::new(f.clone())?)
                                as Arc<dyn contracts::ObjectService>,
                        ))
                    })
                    .transpose()?;
                Arc::new(catalog::objects::Objects {
                    catalog: catalog.clone(),
                    inner: Arc::new(backend::Routes {
                        ordinary: pool.user_objects(),
                        shared,
                    }),
                })
            };
            let workspace = settings.upload_work_directory();
            let mut config = s3::Config::new(workspace);
            config.persistent_state = Some(s3::PersistentState {
                records: pool.protocol_records("web-multipart")?,
                parts: pool.tenant_protocol_objects("web-multipart-parts")?,
            });
            config.max_object_bytes = settings.console.max_upload_bytes;
            config.max_spool_bytes = settings.console.max_pending_upload_bytes;
            config.max_multipart_uploads = settings.console.max_upload_sessions;
            config.multipart_ttl = Duration::from_secs(settings.console.upload_ttl_seconds);
            config.memory_reserve = auth_config.memory_reserve.clone();
            let engine = s3::Gateway::native_uploads(objects.clone(), config)?;
            auth_config.uploads = Some(Arc::new(console::uploads::Native {
                catalog: catalog.clone(),
                objects,
                engine: engine.uploads(),
                max: settings.console.max_upload_bytes,
            }));
            Some(engine)
        } else {
            None
        };
    let authority = auth::Authority::new(pool.protocol_records("identity")?, auth_config).await?;
    let mut gateway = if let (Some(s3), Some(routes)) = (&settings.s3, routes) {
        let provider = Arc::new(backend::Credentials(authority.clone()));
        let mut config = s3.build(&pool, provider)?;
        config.staged_credits = settings.staged_s3_credits();
        config.bucket_directory = Some(catalog.clone());
        config.node_credits = credits.clone();
        let service = s3::Gateway::new(routes, config)?;
        Some(service)
    } else {
        None
    };
    let mut registry_gateway = if let Some(config) = &settings.registry {
        let authorization = Arc::new(backend::registry::Identity::new(authority.clone(), config)?);
        Some(::registry::Gateway::new(
            backend::local_owner(pool.protocol_objects("registry")?),
            pool.protocol_records("registry")?,
            config.build(&pool),
            authorization,
        )?)
    } else {
        None
    };
    if let (Some(port), Some(gateway)) = (&registry_console, &registry_gateway) {
        port.bind(gateway)?;
    }
    let registry_listener = if let Some(config) = &settings.registry {
        Some(tokio::net::TcpListener::bind(config.bind).await?)
    } else {
        None
    };
    let registry_address = registry_listener
        .as_ref()
        .map(tokio::net::TcpListener::local_addr)
        .transpose()?;
    let s3_listener = if let Some(s3) = &settings.s3 {
        Some(tokio::net::TcpListener::bind(s3.bind).await?)
    } else {
        None
    };
    let s3_address = s3_listener
        .as_ref()
        .map(tokio::net::TcpListener::local_addr)
        .transpose()?;
    let journaled_file_writes = settings.storage.journaled_file_writes;
    let nfs = if let (Some(settings), Some(files)) = (&settings.nfs, &files) {
        let export = Arc::new(nfs_exports::Exports::new(catalog.clone(), files.clone())?);
        let mut config = nfs::Config::with_state_store(
            files_owner.protocol_records(&format!("nfs-{}", settings.dataset))?,
        );
        config.allowed_peers = settings.allowed_peers.clone();
        config.node_credits = credits.clone();
        config.root_squash = settings.root_squash;
        config.read_only = settings.read_only;
        config.journaled_file_writes = journaled_file_writes;
        config.cross_inode_write_groups = settings.cross_inode_write_groups;
        config.max_connections = settings.max_connections;
        config.max_clients = settings.max_clients;
        config.max_states = settings.max_states;
        config.max_io_bytes = settings.max_io_bytes;
        config.max_record_bytes = settings.max_io_bytes as usize + 4096;
        config.max_reply_bytes = settings.max_io_bytes as usize + 4096;
        config.max_replay_bytes = settings.max_replay_bytes;
        config.lease = Duration::from_secs(settings.lease_seconds);
        Some(if let Some(token) = handoff {
            nfs::Server::bind_handoff(settings.bind, export, config, token)?
        } else {
            nfs::Server::bind(settings.bind, export, config)?
        })
    } else {
        None
    };
    let auth_server = authority.clone().serve(settings.auth.bind).await?;
    let auth_address = auth_server.local_addr();
    let nfs = nfs.map(nfs::Server::start).transpose()?;
    let nfs_address = nfs.as_ref().map(nfs::RunningServer::local_addr);
    if let (Some(port), Some(address)) = (&file_share_port, nfs_address)
        && settings
            .nfs
            .as_ref()
            .is_some_and(|n| n.public_port.is_none())
    {
        port.store(address.port(), std::sync::atomic::Ordering::Release);
    }
    console.ready(auth_address, s3_address, nfs_address, registry_address)?;
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let (exited, mut s3_exited) = tokio::sync::oneshot::channel();
    let mut s3_task = if let (Some(gateway), Some(listener)) = (&gateway, s3_listener) {
        let gateway = gateway.clone();
        let mut stopping = stopping.clone();
        Some(tokio::spawn(async move {
            let result = gateway
                .serve(listener, async move {
                    if !*stopping.borrow() {
                        let _ = stopping.changed().await;
                    }
                })
                .await;
            let _ = exited.send(());
            result
        }))
    } else {
        drop(exited);
        None
    };
    let (registry_exit, mut registry_exited) = tokio::sync::oneshot::channel();
    let mut registry_task =
        if let (Some(gateway), Some(listener)) = (&registry_gateway, registry_listener) {
            let gateway = gateway.clone();
            let mut stopping = stopping.clone();
            Some(tokio::spawn(async move {
                let result = gateway
                    .serve(listener, async move {
                        if !*stopping.borrow() {
                            let _ = stopping.changed().await;
                        }
                    })
                    .await;
                let _ = registry_exit.send(());
                result
            }))
        } else {
            drop(registry_exit);
            None
        };
    let (journal_stop, journal_stopping) = tokio::sync::watch::channel(false);
    let object_owner = match (&settings.object_routing, local_objects) {
        (Some(placement), Some(local)) => placement.start_owner(settings, local, &pool)?,
        _ => None,
    };
    let block = settings
        .block
        .as_ref()
        .map(|block| {
            block.start(
                block_pool.as_ref().unwrap_or(&pool),
                settings.max_blocking_workers,
                credits.clone(),
            )
        })
        .transpose()?;
    let (block_owner, block_metrics, block_relocation) = match block {
        Some((server, owner, relocation)) => {
            (Some(server), Some(Arc::downgrade(&owner)), relocation)
        }
        None => (None, None, None),
    };
    let mut journals = tokio::task::JoinSet::new();
    let primary_journal = lifecycle::start_journal(
        pool.clone(),
        journal_stopping.clone(),
        settings.storage.journaled_file_writes && nfs_pool.is_none(),
    )?;
    if let Some(primary_journal) = primary_journal {
        journals.spawn(async move {
            (
                None,
                lifecycle::journal_exit(&mut Some(primary_journal)).await,
            )
        });
    }
    if let Some(owner) = &nfs_pool
        && let Some(worker) = lifecycle::start_journal(
            owner.clone(),
            journal_stopping.clone(),
            settings.storage.journaled_file_writes,
        )?
    {
        journals.spawn(async move { (None, lifecycle::journal_exit(&mut Some(worker)).await) });
    }
    for (&shard, owner) in &object_pools {
        if let Some(worker) =
            lifecycle::start_journal(owner.clone(), journal_stopping.clone(), false)?
        {
            journals.spawn(async move {
                (
                    Some(shard),
                    lifecycle::journal_exit(&mut Some(worker)).await,
                )
            });
        }
    }
    for (name, owner) in [("object", &object_owner), ("block", &block_owner)] {
        if let Some(owner) = owner {
            eprintln!("Native {name} owner RPC listening on {}", owner.address());
        }
    }
    let mut owner_watch = (object_owner.is_some() || block_owner.is_some())
        .then(|| tokio::time::interval(Duration::from_secs(1)));
    let maintenance = lifecycle::Maintenance::start(
        authority.clone(),
        files.clone(),
        catalog.clone(),
        web_gateway.as_ref().map(|g| g.uploads()),
        Duration::from_secs(settings.nfs.as_ref().map_or(0, |nfs| nfs.lease_seconds)),
    );
    let administration = control::serve(&settings.control_socket, commands.clone())?;
    if let Some(health) = &health {
        health.ready(true);
    }
    eprintln!(
        "Native owner ready: group={} auth={} s3={:?} nfs={:?} registry={:?}",
        control::hex(&pool.id()),
        auth_address,
        s3_address,
        nfs_address,
        registry_address
    );
    let recovered = operation::ready(settings, &pool)?;
    if control::handoff_path(&settings.control_socket).exists()
        && operation::read(&settings.control_socket)?.is_some()
    {
        std::fs::remove_file(control::handoff_path(&settings.control_socket))?;
    }
    if let Some(request) = recovered {
        let (reply, _) = tokio::sync::oneshot::channel();
        let _ = commands.try_send(control::Command { request, reply });
    }
    let mut operation_record = None;
    let mut restart_owner = false;
    let mut drain_reply = None;
    let mut planned = false;
    let mut save_handoff = false;
    let mut failure = None;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut pending_route = None::<(
        oneshot::Receiver<Result<object_gateway::Prepared>>,
        oneshot::Sender<ControlReply>,
    )>;
    let route_reply = |group, result: Result<()>| {
        let (ok, phase, error) = match result {
            Ok(()) => (true, "serving", None),
            Err(error) => (false, "rejected", Some(error.to_string())),
        };
        ControlReply {
            ok,
            phase: phase.into(),
            group,
            generation: 0,
            handoff_token: None,
            error,
            s3: s3_address,
            nfs: nfs_address,
            registry: registry_address,
            auth: Some(auth_address),
            nfs_pairing: None,
            nfs_batching: None,
            commit_metrics: None,
            frame_reads: None,
        }
    };
    loop {
        tokio::select! {
            _ = async { owner_watch.as_mut().expect("owner health watcher").tick().await }, if owner_watch.is_some() => {
                if let Some(relocation) = &block_relocation {
                    relocation.expire_idle();
                }
                if [&object_owner, &block_owner].iter().any(|owner| owner.as_ref().is_some_and(transport::ServerHandle::is_finished)) {
                    capture(&mut failure, Err(Error::ResourceExhausted("native owner RPC stopped".into())));
                    break;
                }
            },
            result = journals.join_next(), if !journals.is_empty() => {
                match result.expect("active journal task") {
                    Ok((Some(shard), result)) => {
                        object_pools[&shard].fence_object_journal();
                        eprintln!("embedded S3 journal stopped for shard {}: {result:?}", shard.0);
                    }
                    Ok((None, result)) => {
                        capture(&mut failure, result);
                        break;
                    }
                    Err(_) => {
                        capture(&mut failure, Err(Error::ResourceExhausted("native journal worker stopped".into())));
                        break;
                    }
                }
            },
            signal = tokio::signal::ctrl_c() => {
                if signal.is_err() { failure = Some(Error::ResourceExhausted("shutdown signal listener failed".into())); }
                break;
            },
            _ = terminate.recv() => break,
            _ = &mut s3_exited, if s3_task.is_some() => {
                failure = Some(Error::ResourceExhausted("S3 listener stopped unexpectedly".into()));
                break;
            },
            _ = &mut registry_exited, if registry_task.is_some() => {
                failure = Some(Error::ResourceExhausted("registry listener stopped unexpectedly".into()));
                break;
            },
            prepared = async { (&mut pending_route.as_mut().expect("pending route").0).await }, if pending_route.is_some() => {
                let (_, reply) = pending_route.take().expect("pending route");
                if reply.is_closed() {
                    continue;
                }
                let result = match prepared {
                    Ok(Ok(prepared)) => gateway_publisher.as_mut().expect("route publisher")
                        .publish(catalog.clone(), pool.clone(), prepared).await,
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(Error::ResourceExhausted("object route probe worker stopped".into())),
                };
                let _ = reply.send(route_reply(control::hex(&pool.id()), result));
            },
            command = incoming.recv() => {
                let Some(command) = command else {
                    failure = Some(Error::ResourceExhausted("native control channel closed".into()));
                    break;
                };
                match command.request {
                    ControlRequest::RetireObjectEndpoint { address } => {
                        if command.reply.is_closed() {
                            continue;
                        }
                        let result = match &gateway_publisher {
                            Some(_) if pending_route.is_some() => Err(Error::ResourceExhausted("object route probe is already in progress".into())),
                            Some(publisher) => publisher.retire(pool.clone(), address).await,
                            None => Err(Error::InvalidArgument("gateway object routing is not configured")),
                        };
                        let _ = command.reply.send(route_reply(control::hex(&pool.id()), result));
                    },
                    request @ (ControlRequest::PublishObjectOwner(_) | ControlRequest::EnrollObjectBucket(_) | ControlRequest::ActivateObjectRange { .. }) => {
                        if command.reply.is_closed() {
                            continue;
                        }
                        let result = match &gateway_publisher {
                            Some(_) if pending_route.is_some() => Err(Error::ResourceExhausted("object route probe is already in progress".into())),
                            Some(publisher) => publisher.begin(request),
                            None => Err(Error::InvalidArgument("gateway object routing is not configured")),
                        };
                        match result {
                            Ok(probe) => pending_route = Some((probe, command.reply)),
                            Err(error) => { let _ = command.reply.send(route_reply(control::hex(&pool.id()), Err(error))); }
                        }
                    },
                    request @ (ControlRequest::Status | ControlRequest::NfsPairing | ControlRequest::NfsBatching | ControlRequest::FrameReads | ControlRequest::CommitMetrics { .. }) => {
                        let store = pool.raw_store();
                        let metrics_phase = match request {
                            ControlRequest::CommitMetrics { phase } => Some(phase),
                            _ => None,
                        };
                        let credits = metrics_phase.and(credits.clone());
                        let block_metrics = metrics_phase.and(block_metrics.as_ref().and_then(|owner| owner.upgrade()));
                        let block_store = metrics_phase.and(block_pool.as_ref().map(pool::Pool::raw_store));
                        let nfs_store = metrics_phase.and(nfs_pool.as_ref().map(|owner| owner.raw_store()));
                        let primary_pool = metrics_phase.map(|_| pool.clone());
                        let files_pool = metrics_phase.map(|_| files_owner.clone());
                        let object_stores: Vec<_> = if metrics_phase.is_some() {
                            object_pools.iter().map(|(shard, owner)| (shard.0, owner.clone())).collect()
                        } else {
                            Vec::new()
                        };
                        let (generation, commit_metrics) = tokio::task::spawn_blocking(move || {
                            let metrics = metrics_phase.map(|phase| {
                                let mut metrics = control::CommitMetricsStatus::snapshot(store.telemetry().commit, phase);
                                let mut s3_inline = primary_pool.as_ref().and_then(|pool| pool.s3_inline_reuse_metrics());
                                if let Some(pool) = primary_pool {
                                    metrics.s3_journal_lanes = pool.s3_journal_progress()
                                        .map(|lanes| lanes.map(|lane| lane.map(Into::into)));
                                }
                                if let Some(pool) = files_pool {
                                    if let Some((edits, groups)) = pool.files_overwrite_reuse_metrics()? {
                                        metrics.files_reused_approvals = Some(edits);
                                        metrics.files_reused_groups = Some(groups);
                                    }
                                }
                                metrics.record_coordination(
                                    &store,
                                    credits.as_deref(),
                                    block_metrics.as_deref(),
                                )?;
                                if let Some(block_store) = &block_store {
                                    let mut block = control::CommitMetricsStatus::snapshot(block_store.telemetry().commit, phase);
                                    block.record_coordination(block_store, None, None)?;
                                    metrics.block_store = Some(Box::new(block));
                                }
                                if let Some(nfs_store) = &nfs_store {
                                    let mut files = control::CommitMetricsStatus::snapshot(nfs_store.telemetry().commit, phase);
                                    files.record_coordination(nfs_store, None, None)?;
                                    metrics.nfs_store = Some(Box::new(files));
                                }
                                for (shard, owner) in &object_stores {
                                    if let Some((objects, proofs)) = owner.s3_inline_reuse_metrics() {
                                        let total = s3_inline.get_or_insert((0, 0));
                                        total.0 += objects;
                                        total.1 += proofs;
                                    }
                                    let object_store = owner.raw_store();
                                    metrics.object_stores.insert(*shard, control::ObjectStoreMetrics::snapshot(&object_store));
                                }
                                if let Some((objects, proofs)) = s3_inline {
                                    metrics.s3_inline_reuse_objects = Some(objects);
                                    metrics.s3_inline_reuse_proofs = Some(proofs);
                                }
                                Ok::<_, Error>(metrics)
                            }).transpose()?;
                            Ok::<_, Error>((store.generation()?, metrics))
                        }).await.map_err(|_|Error::ResourceExhausted("status worker failed".into()))??;
                        let reply = ControlReply { ok:true, phase:"serving".into(), group:control::hex(&pool.id()), generation,
                            handoff_token:None,error:None,s3:s3_address,nfs:nfs_address,registry:registry_address,auth:Some(auth_address),nfs_pairing:if matches!(request,ControlRequest::NfsPairing){nfs.as_ref().map(|server|server.pair_stats().into())}else{None},nfs_batching:if matches!(request,ControlRequest::NfsBatching){nfs.as_ref().map(|server|server.batch_stats().into())}else{None},commit_metrics,frame_reads:if matches!(request,ControlRequest::FrameReads){Some(pool.blob().frame_read_stats().into())}else{None} };
                        let _ = command.reply.send(reply);
                    },
                    request @ (ControlRequest::Restart|ControlRequest::ReplaceDevice{..}|ControlRequest::RemoveDevice{..}) => {
                        match operation::begin(settings,&pool,request) {
                            Ok(record)=>operation_record=Some(record),
                            Err(error)=>{let _=command.reply.send(ControlReply{ok:false,phase:"rejected".into(),group:control::hex(&pool.id()),generation:0,handoff_token:None,error:Some(error.to_string()),s3:s3_address,nfs:nfs_address,registry:registry_address,auth:Some(auth_address),nfs_pairing:None,nfs_batching:None,commit_metrics:None,frame_reads:None});continue;}
                        }
                        restart_owner=true;planned=settings.nfs.is_some();drain_reply=Some(command.reply);break;
                    },
                    ControlRequest::Drain | ControlRequest::Handoff | ControlRequest::HandoffToFile => {
                        planned = matches!(command.request,ControlRequest::Handoff|ControlRequest::HandoffToFile);
                        save_handoff = matches!(command.request,ControlRequest::HandoffToFile);
                        drain_reply = Some(command.reply);
                        break;
                    },
                }
            },
        }
    }
    if let Some((probe, reply)) = pending_route.take() {
        drop(probe);
        let error =
            Error::Conflict("object route publication cancelled by gateway shutdown".into());
        let _ = reply.send(route_reply(control::hex(&pool.id()), Err(error)));
    }
    let deadline = Instant::now() + Duration::from_secs(settings.drain_timeout_seconds);
    catalog.suspend_reclamation();
    if let Some(health) = &health {
        health.ready(false);
    }
    if let Some(files) = &files {
        files.suspend_reclamation();
    }
    let _ = stop.send(true);
    let auth_stopping = tokio::spawn(auth_server.shutdown());
    if let Some(relocation) = &block_relocation {
        relocation.begin_drain();
    }
    let owners_stopping = [object_owner, block_owner]
        .map(|owner| owner.map(|owner| tokio::task::spawn_blocking(move || owner.shutdown())));
    // Shutdown is sequential and awaited: cancellation never claims a blocking backend stopped.
    capture(&mut failure, maintenance.shutdown().await);
    catalog.suspend_reclamation();
    if let Some(files) = &files {
        files.suspend_reclamation();
    }
    let nfs = if let Some(server) = nfs {
        let timeout = remaining(deadline);
        match tokio::task::spawn_blocking(move || {
            let token = if planned {
                server.freeze(timeout).map(Some)
            } else {
                Ok(None)
            };
            let stopped = server.shutdown();
            match (token, stopped) {
                (Ok(token), Ok(())) => Ok(token),
                (Err(error), _) | (_, Err(error)) => Err(Error::Io(error)),
            }
        })
        .await
        {
            Ok(result) => match result {
                Ok(token) => token,
                Err(error) => {
                    capture(&mut failure, Err(error));
                    None
                }
            },
            Err(_) => {
                capture(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        "NFS shutdown worker failed".into(),
                    )),
                );
                None
            }
        }
    } else {
        if planned {
            capture(
                &mut failure,
                Err(Error::InvalidArgument(
                    "planned handoff requires NFS export",
                )),
            );
        }
        None
    };
    match auth_stopping.await {
        Ok(result) => capture(&mut failure, result),
        Err(_) => capture(
            &mut failure,
            Err(Error::ResourceExhausted(
                "authority shutdown task failed".into(),
            )),
        ),
    }
    if let Some(task) = s3_task.take() {
        match tokio::time::timeout(remaining(deadline), task).await {
            Ok(Ok(result)) => capture(&mut failure, result),
            Ok(Err(_)) => capture(
                &mut failure,
                Err(Error::ResourceExhausted("S3 task failed".into())),
            ),
            Err(_) => capture(
                &mut failure,
                Err(Error::ResourceExhausted(
                    "S3 listener did not stop before drain deadline".into(),
                )),
            ),
        }
    }
    if let Some(service) = gateway.take() {
        capture(&mut failure, service.quiesce(remaining(deadline)).await);
        drop(service);
    }
    if let Some(mut task) = registry_task.take() {
        match tokio::time::timeout(remaining(deadline), &mut task).await {
            Ok(Ok(result)) => capture(&mut failure, result),
            Ok(Err(_)) => capture(
                &mut failure,
                Err(Error::ResourceExhausted("registry task failed".into())),
            ),
            Err(_) => {
                task.abort();
                let _ = task.await;
                capture(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        "registry listener did not stop before drain deadline".into(),
                    )),
                );
            }
        }
    }
    if let Some(service) = registry_gateway.take() {
        capture(&mut failure, service.quiesce(remaining(deadline)).await);
        drop(service);
    }
    if let Some(service) = web_gateway {
        capture(&mut failure, service.quiesce(remaining(deadline)).await);
        drop(service);
    }
    for task in owners_stopping.into_iter().flatten() {
        match task.await {
            Ok(result) => capture(&mut failure, result),
            Err(_) => capture(
                &mut failure,
                Err(Error::ResourceExhausted(
                    "native owner RPC shutdown failed".into(),
                )),
            ),
        }
    }
    if let Some(relocation) = block_relocation {
        capture(
            &mut failure,
            crate::block_rpc::quiesce_relocation(&relocation, deadline).await,
        );
    }
    capture(&mut failure, authority.quiesce(remaining(deadline)).await);
    drop(authority);
    drop(files);
    drop(catalog);
    let _ = journal_stop.send(true);
    while let Some(result) = journals.join_next().await {
        capture(
            &mut failure,
            result.map(|(_, result)| result).unwrap_or_else(|_| {
                Err(Error::ResourceExhausted(
                    "native journal worker shutdown failed".into(),
                ))
            }),
        );
    }
    let group = control::hex(&pool.id());
    let maintenance_allowed = failure.is_none();
    let maintenance_settings = settings.console.clone();
    let maintenance_socket = settings.control_socket.clone();
    let automatic_token = if restart_owner { nfs.clone() } else { None };
    let drained = tokio::task::spawn_blocking(move || {
        let mut owner_failure = None;
        for owner in block_pool
            .iter()
            .chain(nfs_pool.iter().map(Arc::as_ref))
            .chain(object_pools.values().map(Arc::as_ref))
        {
            capture(
                &mut owner_failure,
                owner.drain(remaining(deadline)).map(|_| ()),
            );
        }
        let result = (|| {
            let generation = pool.drain(remaining(deadline))?;
            if let Some(error) = owner_failure {
                return Err(error);
            }
            if Instant::now() > deadline {
                return Err(Error::ResourceExhausted(
                    "owner drain deadline exceeded".into(),
                ));
            }
            if maintenance_allowed && let Some(mut record) = operation_record {
                let result = (|| {
                    if let Some(token) = automatic_token {
                        control::save_handoff(&maintenance_socket, &token)?;
                    }
                    operation::execute(
                        &maintenance_settings,
                        &maintenance_socket,
                        &pool,
                        &mut record,
                    )?;
                    pool.raw_store().generation()
                })();
                if let Err(error) = &result {
                    record.phase = "failed".into();
                    record.error = Some(error.to_string().chars().take(512).collect());
                    let _ = operation::write(&maintenance_socket, &record);
                }
                return result;
            }
            Ok(generation)
        })();
        let fallback = pool.raw_store().generation();
        drop(pool);
        (result, fallback)
    })
    .await;
    let generation = match drained {
        Ok((Ok(generation), _)) => generation,
        Ok((Err(error), fallback)) => {
            capture(&mut failure, Err(error));
            fallback.unwrap_or(0)
        }
        Err(_) => {
            capture(
                &mut failure,
                Err(Error::ResourceExhausted("pool drain worker failed".into())),
            );
            0
        }
    };
    if !restart_owner && Instant::now() > deadline {
        capture(
            &mut failure,
            Err(Error::ResourceExhausted(
                "native drain deadline exceeded".into(),
            )),
        );
    }
    if let Some(health) = health {
        capture(&mut failure, health.shutdown().await);
    }
    // Last owner references are dropped above, before a successful handoff ACK is emitted.
    if save_handoff
        && failure.is_none()
        && let Some(token) = &nfs
    {
        capture(
            &mut failure,
            control::save_handoff(&settings.control_socket, token),
        );
    }
    if let Some(reply) = drain_reply {
        let response = ControlReply {
            ok: failure.is_none(),
            phase: if failure.is_some() {
                "failed"
            } else if restart_owner {
                "restarting"
            } else {
                "drained"
            }
            .into(),
            group,
            generation,
            handoff_token: if failure.is_none() {
                nfs.as_ref().map(|token| control::hex(&token.encode()))
            } else {
                None
            },
            error: failure
                .as_ref()
                .map(|_| "native owner could not complete drain".into()),
            s3: None,
            registry: None,
            nfs: None,
            auth: None,
            nfs_pairing: None,
            nfs_batching: None,
            commit_metrics: None,
            frame_reads: None,
        };
        let _ = reply.send(response);
    }
    capture(&mut failure, administration.shutdown().await);
    if restart_owner {
        if let Some(error) = &failure
            && let Some(mut record) = operation::read(&settings.control_socket)?
        {
            record.phase = "failed".into();
            record.error = Some(error.to_string().chars().take(512).collect());
            operation::write(&settings.control_socket, &record)?;
        }
        // Reopen through normal validation even after a failed maintenance attempt. Never reuse
        // a fenced Store; recovery either selects a durable owner or fails closed at startup.
        Ok(true)
    } else {
        failure.map_or(Ok(false), Err)
    }
}
fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}
fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}
