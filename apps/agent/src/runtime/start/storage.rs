use super::super::{maintenance::ActiveMaintenanceTracker, slab::SlabPlane, tree::TreeSyncState};
use crate::{
    config::{AgentConfig, StaticTlsPem, ZeroKnobRuntimeTuning, resolve_zero_knob_limits},
    lifecycle::{ApprovalWorkers, ReplicationCluster},
};
use arc_swap::ArcSwap;
use contracts::admission::Credits;
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, Result};
use parking_lot::Mutex;
use std::{sync::Arc, time::Duration};
use transport::{BootstrapHandle, PkiMaterial, ServerHandle, TlsReloadCallback, bootstrap};
use zeroize::Zeroizing;

pub(super) struct StoragePlane {
    pub(super) zero_knob: ZeroKnobRuntimeTuning,
    pub(super) server_slot: Arc<Mutex<Option<ServerHandle>>>,
    pub(super) repl_slot: Arc<Mutex<Option<Arc<ReplicationCluster>>>>,
    pub(super) bootstrap_handle: Option<BootstrapHandle>,
    pub(super) pki_material: Option<PkiMaterial>,
    pub(super) static_tls: Option<StaticTlsPem>,
    pub(super) bearer_token: Option<Zeroizing<String>>,
    pub(super) owner: Arc<pool::approval::Owner>,
    pub(super) slab_plane: Arc<SlabPlane>,
    pub(super) placement_policy: Arc<ArcSwap<placement::PlacementPolicy>>,
    pub(super) pool_id: [u8; 16],
    pub(super) credits: Option<Arc<Credits>>,
    pub(super) heartbeat_wake: ShutdownSignal,
    pub(super) maintenance: Arc<ActiveMaintenanceTracker>,
    pub(super) tree_state: Arc<TreeSyncState>,
    pub(super) microstore_router: Arc<pool::MicroStoreRouter>,
    pub(super) approval_workers: ApprovalWorkers,
    pub(super) root_files: Option<Arc<pool::Files>>,
}

impl StoragePlane {
    pub(super) fn tls_tuple(&self) -> Option<(&[u8], &[u8], &[u8])> {
        if let Some(ref pki) = self.pki_material {
            Some((
                pki.ca_pem.as_slice(),
                pki.cert_pem.as_slice(),
                pki.key_pem.as_slice(),
            ))
        } else {
            self.static_tls
                .as_ref()
                .map(|s| (s.ca.as_slice(), s.cert.as_slice(), s.key.as_slice()))
        }
    }
}

pub(super) fn open_storage_plane(config: &AgentConfig) -> Result<StoragePlane> {
    config.validate()?;
    let limits = config.limits.build()?;
    let zero_knob = resolve_zero_knob_limits(config, &limits);
    model::log::info(
        "gamja-agent",
        "zero-knob tuning",
        &[
            model::log::Field::str("node_id", &config.identity.node_id),
            model::log::Field::u64("ram", zero_knob.hardware.effective_ram_bytes),
            model::log::Field::usize("max_conn", zero_knob.max_connections),
            model::log::Field::u64("memtable", zero_knob.memtable_budget_bytes),
            model::log::Field::usize("wal_gc", zero_knob.wal_group_commit_max),
            model::log::Field::usize("bg_threads", zero_knob.background_worker_threads),
        ],
    );

    let server_slot: Arc<Mutex<Option<ServerHandle>>> = Arc::new(Mutex::new(None));
    let repl_slot: Arc<Mutex<Option<Arc<ReplicationCluster>>>> = Arc::new(Mutex::new(None));
    let slab_slot: Arc<Mutex<Option<Arc<SlabPlane>>>> = Arc::new(Mutex::new(None));
    let reload_slot = server_slot.clone();
    let reload_repl = repl_slot.clone();
    let reload_slab = slab_slot.clone();
    let on_tls_reload: TlsReloadCallback = Arc::new(move |cert, key, ca| {
        let guard = reload_slot.lock();
        if let Some(server) = guard.as_ref() {
            server.reload_tls(cert, key, ca)?;
        }
        if let Some(repl) = reload_repl.lock().as_ref() {
            repl.update_tls(ca, cert, key);
        }
        if let Some(slab) = reload_slab.lock().as_ref() {
            slab.transport.reload_mtls(ca, cert, key)?;
        }
        Ok(())
    });

    let bootstrap_handle = match config.build_bootstrap_config()? {
        Some(boot_cfg) => Some(bootstrap(boot_cfg, Some(on_tls_reload))?),
        None => None,
    };
    let pki_material = bootstrap_handle.as_ref().and_then(BootstrapHandle::pki);
    let static_tls = config.read_static_tls()?;
    let bearer_token = config.read_bearer_token()?;

    let raw_store = pool::Pool::open_store(
        volume::device::Group::open(&config.datasets.devices)?,
        limits.clone(),
    )?;
    if let Some(wal_dir) = config.datasets.approval_directory.as_deref() {
        raw_store.attach_overlay_wal_dir(wal_dir)?;
    }
    let memtable_budget = usize::try_from(zero_knob.memtable_budget_bytes)
        .unwrap_or(usize::MAX)
        .clamp(64 * 1024, limits.memory_bytes.max(64 * 1024));
    raw_store.set_overlay_flush_threshold_bytes(memtable_budget)?;
    raw_store.set_wal_group_commit_max(zero_knob.wal_group_commit_max)?;
    let pool_id = raw_store.id();
    if let Some(expected) = config.expected_group()?
        && pool_id != expected
    {
        return Err(Error::Conflict(
            "opened Pool identity does not match expected_pool_id".into(),
        ));
    }

    let tls_pem = if let Some(ref pki) = pki_material {
        Some((
            pki.ca_pem.as_slice(),
            pki.cert_pem.as_slice(),
            pki.key_pem.as_slice(),
        ))
    } else {
        static_tls
            .as_ref()
            .map(|s| (s.ca.as_slice(), s.cert.as_slice(), s.key.as_slice()))
    };
    let placement_policy = Arc::new(ArcSwap::from_pointee(placement::PlacementPolicy::default()));
    let slab_plane = Arc::new(SlabPlane::open(
        config,
        &raw_store,
        pool_id,
        tls_pem,
        bearer_token.as_deref().map(String::as_str),
        Arc::clone(&placement_policy),
    )?);
    *slab_slot.lock() = Some(Arc::clone(&slab_plane));

    let owner = Arc::new(pool::approval::Owner::open_bound_store_with_fabric(
        raw_store,
        config.datasets.approval_directory.as_deref(),
        Some(Arc::clone(&slab_plane.fabric)),
    )?);

    if config.storage.journal_wait_ms != 0 {
        let admission = owner.raw_store().create_node_journal_admission(
            limits.max_write_waiters,
            Duration::from_millis(config.storage.journal_wait_ms),
        )?;
        owner.raw_store().attach_node_journal_admission(admission)?;
    }
    let credits = if config.storage.coordinated_io {
        let store = owner.raw_store();
        store.enable_device_queue_with_limits(&limits)?;
        store.enable_commit_queue()?;
        Some(Credits::new(
            config.network.max_blocking_workers,
            limits.memory_bytes,
            limits.max_transfer_bytes,
            [
                config.block.is_some(),
                config.datasets.buckets_enabled,
                config.datasets.shares_enabled || config.nfs_root.is_some(),
            ],
        )?)
    } else {
        None
    };

    let heartbeat_wake = ShutdownSignal::new();
    let maintenance = ActiveMaintenanceTracker::new();
    let tree_state = Arc::new(TreeSyncState::new(config.identity.node_id.clone()));

    let microstore_config = config
        .storage
        .build_microstore_config(config.datasets.approval_directory.clone(), limits);
    let microstore_router = open_microstore_router(config, &owner, &slab_plane, microstore_config)?;
    slab_plane.attach_microstore_router(&microstore_router);
    for shard in microstore_router.shards().iter() {
        slab_plane.register_local_disk(shard);
    }

    let approval_workers =
        ApprovalWorkers::start(&[(owner.as_ref(), config.network.max_blocking_workers)])?;
    let root_files = open_root_files(config, &owner)?;

    Ok(StoragePlane {
        zero_knob,
        server_slot,
        repl_slot,
        bootstrap_handle,
        pki_material,
        static_tls,
        bearer_token,
        owner,
        slab_plane,
        placement_policy,
        pool_id,
        credits,
        heartbeat_wake,
        maintenance,
        tree_state,
        microstore_router,
        approval_workers,
        root_files,
    })
}

fn open_microstore_router(
    config: &AgentConfig,
    owner: &Arc<pool::approval::Owner>,
    slab_plane: &SlabPlane,
    microstore_config: pool::MicroStoreConfig,
) -> Result<Arc<pool::MicroStoreRouter>> {
    let fabric = Some(Arc::clone(&slab_plane.fabric));
    let cap = pool::microstore::DEFAULT_SHARD_IMAGE_CAPACITY;
    let primary_path = &config.datasets.devices[0];
    if config.storage.microstore_disks.is_empty() {
        let primary_spec = pool::DiskSpec {
            disk_id: "disk-00".into(),
            control_path: primary_path.clone(),
            devices: config.datasets.devices.clone(),
            media_class: config.storage.media_class,
            shards_override: None,
        };
        if microstore_config.shard_count_for(&primary_spec)? == 1 {
            return Ok(Arc::new(
                pool::MicroStoreRouter::open_with_primary_and_fabric(
                    pool::microstore::PrimaryMicroStoreSpec {
                        config: microstore_config,
                        primary_owner: Arc::clone(owner),
                        primary_disk_id: primary_spec.disk_id,
                        primary_media_class: primary_spec.media_class,
                        extra_disks: Vec::new(),
                        image_capacity: cap,
                        fabric,
                    },
                )?,
            ));
        }
        let disks = config
            .storage
            .resolve_microstore_disks(&config.datasets.devices);
        return Ok(Arc::new(pool::MicroStoreRouter::open_with_fabric(
            microstore_config,
            disks,
            cap,
            fabric,
        )?));
    }

    let disks = config
        .storage
        .resolve_microstore_disks(&config.datasets.devices);
    if disks[0].control_path == *primary_path && microstore_config.shard_count_for(&disks[0])? == 1
    {
        return Ok(Arc::new(
            pool::MicroStoreRouter::open_with_primary_and_fabric(
                pool::microstore::PrimaryMicroStoreSpec {
                    config: microstore_config,
                    primary_owner: Arc::clone(owner),
                    primary_disk_id: disks[0].disk_id.clone(),
                    primary_media_class: disks[0].media_class,
                    extra_disks: disks[1..].to_vec(),
                    image_capacity: cap,
                    fabric,
                },
            )?,
        ));
    }

    Ok(Arc::new(pool::MicroStoreRouter::open_with_fabric(
        microstore_config,
        disks,
        cap,
        fabric,
    )?))
}

fn open_root_files(
    config: &AgentConfig,
    owner: &pool::approval::Owner,
) -> Result<Option<Arc<pool::Files>>> {
    let Some(nfs_cfg) = &config.nfs_root else {
        return Ok(None);
    };
    let files = owner.filesystem(DatasetId(nfs_cfg.dataset), nfs_cfg.create)?;
    files.suspend_reclamation();
    if nfs_cfg.root_mode.is_some() || nfs_cfg.root_uid.is_some() || nfs_cfg.root_gid.is_some() {
        files
            .setattr(
                files.root(),
                &contracts::files::FileSetAttributes {
                    mode: nfs_cfg.root_mode,
                    uid: nfs_cfg.root_uid,
                    gid: nfs_cfg.root_gid,
                    ..Default::default()
                },
            )
            .map_err(Error::backend)?;
    }
    Ok(Some(files))
}
