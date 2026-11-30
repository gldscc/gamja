use super::super::{
    admin::AgentAdminService,
    shield::{AgentShieldRuntime, SHIELD_STATE_NS},
    shield_service::ShieldStateHandler,
    telemetry_engine::AgentTelemetryEngine,
};
use super::storage::StoragePlane;
use crate::{
    block::BlockHandle,
    catalog::{AdmittedObjects, Catalog, StateUploadActivity, UserObjectRouter},
    config::{AgentConfig, derive_replica_id, encode_hex, parse_hex16},
    lifecycle::ReplicationCluster,
    table_runtime::{TableRuntime, TableRuntimeConfig},
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    ObjectService, StateStore,
    agent::NodeState,
    containers::Directory,
    replication::{ReplicaGroupId, ReplicaId},
    routing::ShardId,
};
use model::{CachePadded, MutexExt, Result, RwLockExt};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, RwLock},
    time::Instant,
};
use transport::{
    BlockAdminPeer, BlockServices, CatalogServices, FilesServices, MultiplexServices,
    ObjectServices, StateServices, TableServices,
};

const MAX_CACHED_STATE_NAMESPACES: usize = 256;
const STATE_CACHE_SHARDS: usize = 16;
const MAX_CACHED_STATE_NAMESPACES_PER_SHARD: usize =
    MAX_CACHED_STATE_NAMESPACES / STATE_CACHE_SHARDS;

pub(super) struct DataServices {
    pub(super) catalog: Arc<Catalog>,
    pub(super) branched_user: Arc<dyn ObjectService>,
    pub(super) s3_parts: Arc<dyn ObjectService>,
    pub(super) web_parts: Arc<dyn ObjectService>,
    pub(super) registry_objects: Arc<dyn ObjectService>,
    pub(super) table_runtime: Arc<TableRuntime>,
    pub(super) block_handle: Option<BlockHandle>,
    pub(super) replica_id: ReplicaId,
    pub(super) online_gc: Arc<pool::gc::OnlineGcEngine>,
    pub(super) scrubber: Arc<pool::BitRotScrubber>,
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

    let local_objects =
        owner.user_objects_with_threshold(config.storage.small_object_threshold_bytes)?;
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
    let branched_user: Arc<dyn ObjectService> = Arc::new(crate::catalog::BranchObjectRouter::new(
        admitted_user,
        owner.raw_store(),
    ));
    let s3_parts = owner.tenant_protocol_objects("s3-parts")?;
    let web_parts = owner.tenant_protocol_objects("web-multipart-parts")?;
    let registry_objects = owner.protocol_objects("registry")?;

    let table_cfg = TableRuntimeConfig {
        group_id: config
            .replication
            .as_ref()
            .map_or(ReplicaGroupId([1; 16]), |r| r.group_id),
        ..TableRuntimeConfig::default()
    };
    let table_runtime = TableRuntime::open_with_maintenance(
        owner.raw_store(),
        owner.runtime().clone(),
        table_cfg,
        Arc::new(crate::table_runtime::NoopGsiRecordSink),
        Some(storage.maintenance.clone()),
    )?;

    let files_catalog = catalog.clone();
    let admit_catalog = catalog.clone();
    let mut files_services = FilesServices::new()
        .with_resolver(Arc::new(move |dataset| files_catalog.files_port(dataset)))
        .with_admission(Arc::new(move |dataset| admit_catalog.enter(dataset)));
    if let Some(root) = &storage.root_files {
        files_services = files_services.with_default(root.clone());
    }

    let catalog_services =
        CatalogServices::new(catalog.clone()).with_upload_activity(uploads.clone());
    let table_services = TableServices::from_ports(
        table_runtime.clone(),
        table_runtime.clone(),
        table_runtime.clone(),
    )
    .with_directory(table_runtime.clone())
    .with_split(table_runtime.clone());

    let replica_id = config
        .replication
        .as_ref()
        .map(|r| r.replica_id)
        .or(config.replica_id)
        .unwrap_or_else(|| derive_replica_id(storage.pool_id, &config.node_id));

    let online_gc = Arc::new(pool::gc::OnlineGcEngine::for_runtime(
        owner.runtime().clone(),
        config.gc.to_online_gc_config(),
    )?);
    let scrub_cfg = pool::ScrubConfig {
        source: format!("gamja-agent/{}", config.node_id),
        max_extents_per_tick: (storage.zero_knob.scrub_iops_cap as usize).clamp(64, 4096),
        ..pool::ScrubConfig::default()
    };
    let scrubber = Arc::new(pool::BitRotScrubber::with_config(
        owner.raw_store(),
        scrub_cfg,
    )?);
    let telemetry_engine = Arc::new(AgentTelemetryEngine::open(config, owner.raw_store())?);
    let _ = telemetry_engine.sample_once();

    let mut services = MultiplexServices::default()
        .with_files(files_services)
        .with_catalog(catalog_services)
        .with_table(table_services);

    let has_tls = storage.tls_tuple().is_some();
    let block_handle = if let Some(block_cfg) = &config.block {
        let cold = block_cfg.cold.as_ref().map(|c| c.resolve()).transpose()?;
        let handle = BlockHandle::open(
            owner.as_ref(),
            ShardId(block_cfg.shard),
            cold,
            block_cfg.standalone_attachment_recovery,
        )?;
        let local_writer = block_cfg
            .local_writer
            .as_deref()
            .map(parse_hex16)
            .transpose()?;
        services = services.with_block(BlockServices {
            owner: handle.block_owner(),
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
        Some(handle)
    } else {
        None
    };

    Ok((
        DataServices {
            catalog,
            branched_user,
            s3_parts,
            web_parts,
            registry_objects,
            table_runtime,
            block_handle,
            replica_id,
            online_gc,
            scrubber,
            telemetry_engine,
        },
        services,
    ))
}

pub(super) fn init_replication_and_shield(
    config: &AgentConfig,
    storage: &StoragePlane,
    data: &DataServices,
    mut services: MultiplexServices,
) -> Result<(ReplicationAndShield, MultiplexServices)> {
    let tls_tuple = storage.tls_tuple();
    let replication = config
        .replication
        .as_ref()
        .map(|repl_cfg| {
            ReplicationCluster::open(crate::lifecycle::ReplicationOpenParams {
                node_id: &config.node_id,
                rack: &config.rack,
                config: repl_cfg,
                ec: &config.ec,
                owner: storage.owner.as_ref(),
                tls: tls_tuple,
                bearer: storage.bearer_token.as_deref().map(String::as_str),
                heartbeat_wake: storage.heartbeat_wake.clone(),
            })
        })
        .transpose()?;
    if let Some(repl) = &replication {
        repl.set_maintenance_tracker(storage.maintenance.clone());
        *storage.repl_slot.lock_or_recover() = Some(repl.clone());
        services = services
            .with_quorum(repl.quorum_service())
            .with_shards(repl.shard_service());
    }

    let shield = Arc::new(AgentShieldRuntime::new(
        config.node_id.clone(),
        storage.owner.pool().blob(),
        data.catalog.clone(),
    ));
    let shielded_user = shield.wrap_objects(data.branched_user.clone());
    let user_objects: Arc<dyn ObjectService> = Arc::new(node::LocalObjects::new(Arc::new(
        node::Owner::new(shielded_user),
    )));
    let object_services = ObjectServices::scoped()
        .with_scope("user", user_objects.clone())
        .with_scope("tenant:s3-parts", data.s3_parts.clone())
        .with_scope("tenant:web-multipart-parts", data.web_parts.clone())
        .with_scope("protocol:registry", data.registry_objects.clone());

    data.table_runtime
        .attach_auto_rag_objects(data.catalog.clone(), user_objects);
    let state_services = build_state_services(storage, data, &shield);

    let admin = Arc::new(AgentAdminService {
        node_id: config.node_id.clone(),
        rack: config.rack.clone(),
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
        join_candidates: config.join_candidates.clone(),
        started: Instant::now(),
        node_state: ArcSwap::from_pointee(NodeState::Active),
        node_state_lock: Mutex::new(()),
        rpc_addr: ArcSwap::from_pointee(config.rpc_bind.to_string()),
        metrics_addr: ArcSwapOption::new(config.metrics_bind.map(|a| Arc::new(a.to_string()))),
        heartbeat_wake: storage.heartbeat_wake.clone(),
        scrub_iops_limit: std::sync::atomic::AtomicU32::new(0),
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
    let shield_state: Arc<dyn StateStore> = Arc::new(ShieldStateHandler::new(shield.clone()));

    let state_owner = storage.owner.clone();
    let state_cache = Arc::new(ShardedStateCache::new());
    StateServices::new().with_resolver(Arc::new(move |ns: &str| {
        if ns == crate::table_runtime::BRANCH_TABLE_STATE_NS {
            return Ok(branch_table_state.clone());
        }
        if ns == crate::table_runtime::AUTO_RAG_STATE_NS {
            return Ok(auto_rag_state.clone());
        }
        if ns == SHIELD_STATE_NS {
            return Ok(shield_state.clone());
        }
        resolve_cached_namespace(&state_cache, ns, |name| state_owner.protocol_records(name))
    }))
}

type StateCacheShard = CachePadded<RwLock<BTreeMap<String, Arc<dyn StateStore>>>>;

struct ShardedStateCache {
    shards: [StateCacheShard; STATE_CACHE_SHARDS],
}

impl ShardedStateCache {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
        }
    }

    fn shard(&self, ns: &str) -> &RwLock<BTreeMap<String, Arc<dyn StateStore>>> {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for &b in ns.as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        let idx = ((hash ^ (hash >> 32)) as usize) & (STATE_CACHE_SHARDS - 1);
        &self.shards[idx]
    }

    #[cfg(test)]
    fn total_len(&self) -> usize {
        self.shards.iter().map(|s| s.read_or_recover().len()).sum()
    }
}

fn resolve_cached_namespace(
    state_cache: &ShardedStateCache,
    ns: &str,
    open: impl FnOnce(&str) -> Result<Arc<dyn StateStore>>,
) -> Result<Arc<dyn StateStore>> {
    let shard = state_cache.shard(ns);
    if let Some(existing) = shard.read_or_recover().get(ns) {
        return Ok(existing.clone());
    }
    let mut cache = shard.write_or_recover();
    if let Some(existing) = cache.get(ns) {
        return Ok(existing.clone());
    }
    let opened = open(ns)?;
    if cache.len() >= MAX_CACHED_STATE_NAMESPACES_PER_SHARD {
        cache.clear();
    }
    cache.insert(ns.to_owned(), opened.clone());
    Ok(opened)
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{StateMutation, StatePage, StateValue, state::RecordVisit};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DummyStateStore {
        ns: String,
    }

    impl StateStore for DummyStateStore {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            if key == "__ns" {
                Ok(Some(StateValue::from(self.ns.as_bytes().to_vec())))
            } else {
                Ok(None)
            }
        }

        fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
            Ok(())
        }

        fn save(&self, _key: &str, _bytes: &[u8]) -> Result<()> {
            Ok(())
        }

        fn remove(&self, _key: &str) -> Result<()> {
            Ok(())
        }

        fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
            Ok(StatePage {
                keys: Vec::new(),
                next_cursor: None,
            })
        }

        fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn state_cache_rwlock_concurrent_reads_writes_and_eviction() -> Result<()> {
        let state_cache = Arc::new(ShardedStateCache::new());
        let open_calls = Arc::new(AtomicUsize::new(0));

        for idx in 0..8 {
            let ns = format!("ns-{idx}");
            let store = resolve_cached_namespace(&state_cache, &ns, |name| {
                open_calls.fetch_add(1, Ordering::Relaxed);
                Ok(Arc::new(DummyStateStore {
                    ns: name.to_owned(),
                }))
            })?;
            assert!(store.load("__ns")?.is_some());
        }
        assert_eq!(open_calls.load(Ordering::Relaxed), 8);

        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for iter in 0..200 {
                        let ns = format!("ns-{}", iter % 16);
                        if let Ok(store) = resolve_cached_namespace(&state_cache, &ns, |name| {
                            open_calls.fetch_add(1, Ordering::Relaxed);
                            Ok(Arc::new(DummyStateStore {
                                ns: name.to_owned(),
                            }))
                        }) && let Ok(Some(val)) = store.load("__ns")
                        {
                            assert_eq!(&val[..], ns.as_bytes());
                        }
                    }
                });
            }
        });

        assert!(open_calls.load(Ordering::Relaxed) <= 16);

        for idx in 0..(MAX_CACHED_STATE_NAMESPACES + 10) {
            let ns = format!("evict-{idx}");
            let _ = resolve_cached_namespace(&state_cache, &ns, |name| {
                Ok(Arc::new(DummyStateStore {
                    ns: name.to_owned(),
                }))
            })?;
        }
        assert!(state_cache.total_len() <= MAX_CACHED_STATE_NAMESPACES);
        Ok(())
    }
}
