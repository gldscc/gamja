use super::super::{
    admin::AgentAdminService,
    projection_state::ProjectionStateHandler,
    quota::AgentQuotaRuntime,
    shield::{AgentShieldRuntime, SHIELD_STATE_NS},
    shield_service::ShieldStateHandler,
    telemetry::AgentTelemetryEngine,
};
use super::storage::StoragePlane;
use crate::{
    block::BlockHandle,
    catalog::{AdmittedObjects, Catalog, StateUploadActivity, UserObjectRouter},
    config::{AgentConfig, derive_replica_id, encode_hex, parse_hex16},
    lifecycle::{AgentIlmRuntime, AgentSnapshotRuntime, ReplicationCluster},
    table_runtime::{TableRuntime, TableRuntimeConfig},
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    ObjectService, StateStore,
    agent::NodeState,
    containers::Directory,
    files::FilesPort,
    replication::{ReplicaGroupId, ReplicaId},
    routing::ShardId,
};
use model::{Result, ShardedCache};
use parking_lot::Mutex;
use pool::IntoPoolStorageAccess;
use std::{
    sync::{Arc, atomic::AtomicU32},
    time::Instant,
};
use transport::{
    BlockAdminPeer, BlockServices, CatalogServices, FilesServices, MultiplexServices,
    ObjectServices, StateServices, TableServices,
};

const MAX_CACHED_STATE_NAMESPACES: usize = 256;

pub(super) struct DataServices {
    pub(super) catalog: Arc<Catalog>,
    pub(super) branched_user: Arc<dyn ObjectService>,
    pub(super) s3_parts: Arc<dyn ObjectService>,
    pub(super) web_parts: Arc<dyn ObjectService>,
    pub(super) registry_objects: Arc<dyn ObjectService>,
    pub(super) table_runtime: Arc<TableRuntime>,
    pub(super) quota: Arc<AgentQuotaRuntime>,
    pub(super) ilm: Arc<AgentIlmRuntime>,
    pub(super) snapshot_scheduler: Arc<AgentSnapshotRuntime>,
    pub(super) block_handle: Option<BlockHandle>,
    pub(super) replica_id: ReplicaId,
    pub(super) online_gc: Arc<pool::gc::OnlineGcEngine>,
    pub(super) scrubber: Arc<pool::BitRotScrubber>,
    pub(super) scrub_iops_limit: Arc<AtomicU32>,
    pub(super) telemetry_engine: Arc<AgentTelemetryEngine>,
}

pub(super) struct ReplicationAndShield {
    pub(super) replication: Option<Arc<ReplicationCluster>>,
    pub(super) shield: Arc<AgentShieldRuntime>,
    pub(super) admin: Arc<AgentAdminService>,
}

pub(super) fn init_data_services(
    config: &AgentConfig,
    storage: &StoragePlane,
) -> Result<(DataServices, MultiplexServices)> {
    let owner = &storage.owner;
    let uploads = StateUploadActivity::open(owner.as_ref())?;
    let catalog = Catalog::open(
        owner.clone(),
        config,
        storage.root_files.clone(),
        uploads.clone(),
    )?;

    let quota = Arc::new(AgentQuotaRuntime::new(
        owner.raw_store().into_storage_access(),
        catalog.clone(),
    ));

    let branched_user =
        build_user_object_router(owner.as_ref(), config, storage, &catalog, &quota)?;
    let storage_access = owner.raw_store().into_storage_access();
    let ilm = Arc::new(AgentIlmRuntime::new(
        storage_access.clone(),
        owner.runtime().clone(),
        catalog.clone(),
        branched_user.clone(),
        config.lifecycle.ilm_batch_size,
    ));
    let snapshot_scheduler = Arc::new(AgentSnapshotRuntime::new(
        storage_access,
        owner.runtime().clone(),
        catalog.clone(),
        branched_user.clone(),
    ));
    let s3_parts = owner.tenant_protocol_objects("s3-parts")?;
    let web_parts = owner.tenant_protocol_objects("web-multipart-parts")?;
    let registry_objects = owner.protocol_objects("registry")?;

    let (table_runtime, table_port, table_services) =
        open_table_services(owner.as_ref(), config, storage)?;
    let files_services = build_files_services(storage, &catalog, &quota);
    let catalog_services =
        CatalogServices::new(catalog.clone()).with_upload_activity(uploads.clone());

    let replica_id = config
        .replication
        .as_ref()
        .map(|r| r.replica_id)
        .or(config.identity.replica_id)
        .unwrap_or_else(|| derive_replica_id(storage.pool_id, &config.identity.node_id));

    let housekeeping = open_housekeeping_engines(config, owner.as_ref(), storage)?;

    let sqs_extension = crate::runtime::sqs::build_sqs_extension(
        owner.raw_store(),
        Arc::clone(&storage.slab_plane.fabric) as Arc<dyn contracts::slab::SlabPort>,
        table_port,
        Arc::clone(&table_runtime) as Arc<dyn contracts::table::PlatformTableEnsurePort>,
    );

    let services = MultiplexServices::default()
        .with_files(files_services)
        .with_catalog(catalog_services)
        .with_table(table_services)
        .with_extension(&storage.slab_plane.rpc_extension())?
        .with_extension(&sqs_extension)?;
    let has_tls = storage.tls_tuple().is_some();
    let (block_handle, services) = attach_block_services(
        config,
        owner.as_ref(),
        storage.microstore_router.as_ref(),
        has_tls,
        services,
    )?;

    Ok((
        DataServices {
            catalog,
            branched_user,
            s3_parts,
            web_parts,
            registry_objects,
            table_runtime,
            quota,
            ilm,
            snapshot_scheduler,
            block_handle,
            replica_id,
            online_gc: housekeeping.online_gc,
            scrubber: housekeeping.scrubber,
            scrub_iops_limit: housekeeping.scrub_iops_limit,
            telemetry_engine: housekeeping.telemetry_engine,
        },
        services,
    ))
}

fn build_user_object_router(
    owner: &pool::approval::Owner,
    _config: &AgentConfig,
    storage: &StoragePlane,
    catalog: &Arc<Catalog>,
    quota: &Arc<AgentQuotaRuntime>,
) -> Result<Arc<dyn ObjectService>> {
    let local_objects: Arc<dyn ObjectService> = match &storage.microstore_router {
        Some(router) => Arc::new(
            crate::runtime::microstore_routing::MicroStoreObjectRouter::new(Arc::clone(router)),
        ),
        None => owner.user_objects(),
    };
    let shared_root = storage
        .root_files
        .as_ref()
        .map(|files| -> Result<_> {
            let svc: Arc<dyn ObjectService> = Arc::new(objects::FileObjects::new(files.clone())?);
            Ok((files.dataset_id(), svc))
        })
        .transpose()?;
    let user_router: Arc<dyn ObjectService> = Arc::new(UserObjectRouter {
        ordinary: local_objects,
        shared: shared_root,
    });
    let admitted_user: Arc<dyn ObjectService> = Arc::new(AdmittedObjects {
        catalog: catalog.clone(),
        inner: user_router,
    });
    let branched: Arc<dyn ObjectService> = Arc::new(crate::catalog::BranchObjectRouter::new(
        admitted_user,
        owner.raw_store(),
        owner.pool().blob(),
        owner.pool().metadata(),
    ));
    Ok(quota.wrap_objects(branched))
}

fn open_table_services(
    owner: &pool::approval::Owner,
    config: &AgentConfig,
    storage: &StoragePlane,
) -> Result<(
    Arc<TableRuntime>,
    Arc<dyn contracts::table::TablePort>,
    TableServices,
)> {
    let table_cfg = TableRuntimeConfig {
        group_id: config
            .replication
            .as_ref()
            .map_or(ReplicaGroupId([1; 16]), |r| r.group_id),
        ..TableRuntimeConfig::default()
    };
    let table_runtime = TableRuntime::open_with_slab_and_maintenance(
        owner.raw_store(),
        owner.runtime().clone(),
        table_cfg.clone(),
        Arc::clone(&storage.slab_plane.fabric) as Arc<dyn contracts::slab::SlabPort>,
        |engine| Arc::new(crate::table_runtime::LocalGsiRecordSink::new(engine)),
        Some(storage.maintenance.clone()),
    )?;
    let (table_port, vector_port, stream_port): (
        Arc<dyn contracts::table::TablePort>,
        Arc<dyn contracts::table::VectorSearchPort>,
        Arc<dyn contracts::table::StreamConsumerPort>,
    ) = match &storage.microstore_router {
        Some(router) => {
            let routed = Arc::new(
                crate::runtime::microstore_routing::MicroStoreTableRouter::new(
                    Arc::clone(router),
                    Arc::clone(&table_runtime),
                    table_cfg,
                    Arc::clone(&storage.slab_plane.fabric) as Arc<dyn contracts::slab::SlabPort>,
                ),
            );
            (routed.clone(), routed.clone(), routed)
        }
        None => (
            table_runtime.clone(),
            table_runtime.clone(),
            table_runtime.clone(),
        ),
    };
    let table_services =
        TableServices::from_ports(Arc::clone(&table_port), vector_port, stream_port)
            .with_directory(table_runtime.clone())
            .with_split(table_runtime.clone())
            .with_platform_ensure(table_runtime.clone());
    Ok((table_runtime, table_port, table_services))
}

fn build_files_services(
    storage: &StoragePlane,
    catalog: &Arc<Catalog>,
    quota: &Arc<AgentQuotaRuntime>,
) -> FilesServices {
    let files_catalog = catalog.clone();
    let files_quota = quota.clone();
    let admit_catalog = catalog.clone();
    let files_router = storage.microstore_router.clone();
    let root_owner = Arc::clone(&storage.owner);
    let mut files_services = FilesServices::new()
        .with_resolver(Arc::new(move |dataset| {
            let port = if let Some(router) = &files_router
                && files_catalog.is_active_share(dataset)
                && !root_owner.pool().contains_filesystem(dataset)?
            {
                let shard = router.shard_for_dataset_healthy(dataset)?;
                shard.pool.files_port(dataset, true)?
            } else {
                files_catalog.files_port(dataset)?
            };
            Ok(files_quota.wrap_files(dataset, port))
        }))
        .with_admission(Arc::new(move |dataset| admit_catalog.enter(dataset)));
    if let Some(root) = &storage.root_files {
        let root_port: Arc<dyn FilesPort> = root.clone();
        files_services =
            files_services.with_default(quota.wrap_files(root.dataset_id(), root_port));
    }
    files_services
}

struct HousekeepingEngines {
    online_gc: Arc<pool::gc::OnlineGcEngine>,
    scrubber: Arc<pool::BitRotScrubber>,
    scrub_iops_limit: Arc<AtomicU32>,
    telemetry_engine: Arc<AgentTelemetryEngine>,
}

fn open_housekeeping_engines(
    config: &AgentConfig,
    owner: &pool::approval::Owner,
    storage: &StoragePlane,
) -> Result<HousekeepingEngines> {
    let online_gc = Arc::new(pool::gc::OnlineGcEngine::for_runtime(
        owner.runtime().clone(),
        config.gc.to_online_gc_config(),
    )?);
    let scrub_iops_limit = Arc::new(AtomicU32::new(0));
    let scrub_cfg = pool::ScrubConfig {
        source: format!("gamja-agent/{}", config.identity.node_id),
        max_extents_per_tick: (storage.zero_knob.scrub_iops_cap as usize).clamp(64, 4096),
        ..pool::ScrubConfig::default()
    };
    let scrubber = Arc::new(
        pool::BitRotScrubber::with_config(owner.raw_store(), scrub_cfg)?
            .with_dynamic_iops_limit(Arc::clone(&scrub_iops_limit)),
    );
    let telemetry_engine = Arc::new(AgentTelemetryEngine::open(config, owner.raw_store())?);
    let _ = telemetry_engine.sample_once();
    Ok(HousekeepingEngines {
        online_gc,
        scrubber,
        scrub_iops_limit,
        telemetry_engine,
    })
}

fn attach_block_services(
    config: &AgentConfig,
    owner: &pool::approval::Owner,
    microstore_router: Option<&Arc<pool::MicroStoreRouter>>,
    has_tls: bool,
    mut services: MultiplexServices,
) -> Result<(Option<BlockHandle>, MultiplexServices)> {
    let Some(block_cfg) = &config.block else {
        return Ok((None, services));
    };
    let cold = block_cfg.cold.as_ref().map(|c| c.resolve()).transpose()?;
    let handle = BlockHandle::open(
        owner,
        ShardId(block_cfg.shard),
        cold,
        block_cfg.standalone_attachment_recovery,
    )?;
    let local_writer = block_cfg
        .local_writer
        .as_deref()
        .map(parse_hex16)
        .transpose()?;
    let block_owner: Arc<dyn contracts::block::BlockOwner> = match microstore_router {
        Some(router) => Arc::new(
            crate::runtime::microstore_routing::MicroStoreBlockRouter::new(
                Arc::clone(router),
                handle.block_owner(),
            ),
        ),
        None => handle.block_owner(),
    };
    services = services.with_block(BlockServices {
        owner: block_owner,
        local_writer: if has_tls { None } else { local_writer },
    });
    if has_tls {
        let block_admin_peer = if let Some(admin_id) = block_cfg.admin_identity.as_deref() {
            BlockAdminPeer {
                identity: parse_hex16(admin_id)?,
                owner: handle.block_admin(),
                input_reserved: true,
            }
        } else {
            BlockAdminPeer::role_authorized(handle.block_admin(), true)
        };
        services = services.with_block_admin(block_admin_peer);
    }
    Ok((Some(handle), services))
}

pub(super) fn init_replication_and_shield(
    config: &AgentConfig,
    storage: &StoragePlane,
    data: &DataServices,
    mut services: MultiplexServices,
) -> Result<(ReplicationAndShield, MultiplexServices)> {
    let tls_tuple = storage.tls_tuple();
    let rebalance_throttle_mbps = Arc::new(AtomicU32::new(0));
    let placement_policy = Arc::clone(&storage.placement_policy);
    let replication = config
        .replication
        .as_ref()
        .map(|repl_cfg| {
            ReplicationCluster::open(crate::lifecycle::ReplicationOpenParams {
                node_id: &config.identity.node_id,
                config: repl_cfg,
                ec: &config.ec,
                owner: storage.owner.as_ref(),
                tls: tls_tuple,
                bearer: storage.bearer_token.as_deref().map(String::as_str),
                heartbeat_wake: storage.heartbeat_wake.clone(),
                rebalance_throttle_mbps: Arc::clone(&rebalance_throttle_mbps),
                slab_fabric: Arc::clone(&storage.slab_plane.fabric),
                local_shards: Arc::clone(storage.slab_plane.local_backend())
                    as Arc<dyn replication::ShardTransport>,
            })
        })
        .transpose()?;
    if let Some(repl) = &replication {
        repl.set_maintenance_tracker(storage.maintenance.clone());
        *storage.repl_slot.lock() = Some(repl.clone());
        services = services.with_quorum(repl.quorum_service());
    }

    let shield = Arc::new(AgentShieldRuntime::new(
        config.identity.node_id.clone(),
        storage.owner.pool().blob(),
        data.catalog.clone(),
    ));
    let user_objects: Arc<dyn ObjectService> = shield.wrap_objects(data.branched_user.clone());
    let object_services = ObjectServices::scoped()
        .with_scope("user", user_objects.clone())
        .with_scope("tenant:s3-parts", data.s3_parts.clone())
        .with_scope("tenant:web-multipart-parts", data.web_parts.clone())
        .with_scope("protocol:registry", data.registry_objects.clone());

    data.table_runtime
        .attach_auto_rag_objects(data.catalog.clone(), user_objects);
    let state_services = build_state_services(storage, data, &shield);

    let admin = Arc::new(AgentAdminService {
        node_id: config.identity.node_id.clone(),
        rack: config.identity.rack.clone(),
        replica_id: data.replica_id,
        pool_id_hex: encode_hex(&storage.pool_id),
        zone: config.storage.zone.clone(),
        media_class: Some(config.storage.media_class_str().to_owned()),
        tier_role: config.storage.tier_role_str().map(str::to_owned),
        labels: config.storage.labels.clone(),
        primary_affinity: config.storage.primary_affinity,
        pool: storage.owner.clone(),
        store: storage.owner.raw_store(),
        online_gc: data.online_gc.clone(),
        replication: replication.clone(),
        maintenance: storage.maintenance.clone(),
        join_candidates: config.datasets.join_candidates.clone(),
        started: Instant::now(),
        node_state: ArcSwap::from_pointee(NodeState::Active),
        node_state_lock: Mutex::new(()),
        rpc_addr: ArcSwap::from_pointee(config.network.rpc_bind.to_string()),
        metrics_addr: ArcSwapOption::new(
            config.network.metrics_bind.map(|a| Arc::new(a.to_string())),
        ),
        heartbeat_wake: storage.heartbeat_wake.clone(),
        scrub_iops_limit: Arc::clone(&data.scrub_iops_limit),
        rebalance_throttle_mbps,
        placement_policy,
        slab_fabric: Arc::clone(&storage.slab_plane.fabric),
    });

    services = services
        .with_objects(object_services)
        .with_state(state_services)
        .with_agent_admin(admin.clone());

    Ok((
        ReplicationAndShield {
            replication,
            shield,
            admin,
        },
        services,
    ))
}

fn build_state_services(
    storage: &StoragePlane,
    data: &DataServices,
    shield: &Arc<AgentShieldRuntime>,
) -> StateServices {
    let branch_state: Arc<dyn StateStore> = Arc::new(crate::catalog::BranchStateHandler::new(
        storage.owner.raw_store(),
    ));
    let branch_table_state: Arc<dyn StateStore> = Arc::new(
        crate::table_runtime::BranchTableStateHandler::new(data.table_runtime.clone()),
    );
    let shield_for_rag = Arc::clone(shield);
    let auto_rag_state: Arc<dyn StateStore> = Arc::new(
        crate::table_runtime::AutoRagStateHandler::new(data.table_runtime.auto_rag().clone())
            .with_shield_hook(Arc::new(move |evt| {
                shield_for_rag.record_external_event(evt)
            })),
    );
    let projection_state: Arc<dyn StateStore> = Arc::new(ProjectionStateHandler::new(
        storage.owner.pool().projection_store(),
    ));
    let shield_state: Arc<dyn StateStore> = Arc::new(ShieldStateHandler::new(shield.clone()));

    let state_owner = storage.owner.clone();
    let state_cache = Arc::new(ShardedCache::<String, Arc<dyn StateStore>>::new(
        MAX_CACHED_STATE_NAMESPACES,
    ));
    StateServices::new().with_resolver(Arc::new(move |ns: &str| {
        if ns == contracts::branch::BRANCH_STATE_NS {
            return Ok(branch_state.clone());
        }
        if ns == crate::table_runtime::BRANCH_TABLE_STATE_NS {
            return Ok(branch_table_state.clone());
        }
        if ns == contracts::auto_rag::AUTO_RAG_STATE_NS {
            return Ok(auto_rag_state.clone());
        }
        if ns == contracts::projection::PROJECTION_STATE_NS {
            return Ok(projection_state.clone());
        }
        if ns == SHIELD_STATE_NS {
            return Ok(shield_state.clone());
        }
        resolve_cached_namespace(&state_cache, ns, |name| state_owner.protocol_records(name))
    }))
}

fn resolve_cached_namespace(
    state_cache: &ShardedCache<String, Arc<dyn StateStore>>,
    ns: &str,
    open: impl FnOnce(&str) -> Result<Arc<dyn StateStore>>,
) -> Result<Arc<dyn StateStore>> {
    state_cache.get_or_try_insert_with(ns, || open(ns))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{StateMutation, StatePage, StateValue, state::RecordVisit};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Dummy(String);
    impl StateStore for Dummy {
        fn load(&self, k: &str) -> Result<Option<StateValue>> {
            Ok((k == "__ns").then(|| StateValue::from(self.0.as_bytes().to_vec())))
        }
        fn read_inline(&self, _: &mut RecordVisit<'_>) -> Result<()> {
            Ok(())
        }
        fn save(&self, _: &str, _: &[u8]) -> Result<()> {
            Ok(())
        }
        fn remove(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn list(&self, _: &str, _: Option<&str>, _: usize) -> Result<StatePage> {
            Ok(StatePage {
                keys: vec![],
                next_cursor: None,
            })
        }
        fn apply(&self, _: &[StateMutation]) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn state_cache_rwlock_concurrent_reads_writes_and_eviction() -> Result<()> {
        let (cache, opens) = (
            Arc::new(ShardedCache::<String, Arc<dyn StateStore>>::new(
                MAX_CACHED_STATE_NAMESPACES,
            )),
            Arc::new(AtomicUsize::new(0)),
        );
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for i in 0..200 {
                        let ns = format!("ns-{}", i % 16);
                        let st = resolve_cached_namespace(&cache, &ns, |n| {
                            opens.fetch_add(1, Ordering::Relaxed);
                            Ok(Arc::new(Dummy(n.into())))
                        })
                        .unwrap();
                        assert_eq!(&st.load("__ns").unwrap().unwrap()[..], ns.as_bytes());
                    }
                });
            }
        });
        assert!(opens.load(Ordering::Relaxed) <= 16);
        for i in 0..(MAX_CACHED_STATE_NAMESPACES + 10) {
            resolve_cached_namespace(&cache, &format!("evict-{i}"), |n| {
                Ok(Arc::new(Dummy(n.into())))
            })?;
        }
        assert!(cache.len() <= MAX_CACHED_STATE_NAMESPACES);
        Ok(())
    }
}
