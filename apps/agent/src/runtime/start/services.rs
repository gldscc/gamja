use super::super::{
    AgentProjectionRpc, AgentShieldRpc,
    admin::AgentAdminService,
    housekeeping::{NodeHousekeeping, NodeHousekeepingParams},
    microstore_routing::{
        MicroStoreBlockRouter, MicroStoreBlockRouterConfig, MicroStoreObjectRouter,
        MicroStoreTableRouter,
    },
    quota::AgentQuotaRuntime,
    shield::AgentShieldRuntime,
    telemetry::AgentTelemetryEngine,
};
use super::storage::StoragePlane;
use crate::{
    block::BlockHandle,
    catalog::{AdmittedObjects, AgentBranchRpc, Catalog, TableUploadActivity, UserObjectRouter},
    config::{AgentConfig, derive_replica_id, encode_hex, parse_hex16},
    lifecycle::{AgentIlmRuntime, AgentSnapshotRuntime, ReplicationCluster},
    table_runtime::{AgentAutoRagRpc, TableRuntime, TableRuntimeConfig},
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    ObjectService,
    agent::NodeState,
    containers::{Directory, UploadActivity},
    files::FilesPort,
    replication::{ReplicaGroupId, ReplicaId},
    routing::ShardId,
    table::TablePort,
};
use model::Result;
use parking_lot::Mutex;
use pool::IntoPoolStorageAccess;
use std::{
    sync::{Arc, atomic::AtomicU32},
    time::Instant,
};
use transport::{
    AutoRagRpcExtension, BlockAdminPeer, BlockServices, BranchRpcExtension, CatalogServices,
    FilesServices, MultiplexServices, ObjectServices, ProjectionRpcExtension, ShieldRpcExtension,
    TableServices,
};

pub(super) struct DataServices {
    pub(super) catalog: Arc<Catalog>,
    pub(super) branched_user: Arc<dyn ObjectService>,
    pub(super) s3_parts: Arc<dyn ObjectService>,
    pub(super) web_parts: Arc<dyn ObjectService>,
    pub(super) registry_objects: Arc<dyn ObjectService>,
    pub(super) block_handle: Option<BlockHandle>,
    pub(super) block_router: Option<Arc<MicroStoreBlockRouter>>,
    pub(super) table_runtime: Arc<TableRuntime>,
    pub(super) table_router: Option<Arc<MicroStoreTableRouter>>,
    pub(super) quota: Arc<AgentQuotaRuntime>,
    pub(super) ilm: Arc<AgentIlmRuntime>,
    pub(super) snapshot_scheduler: Arc<AgentSnapshotRuntime>,
    pub(super) replica_id: ReplicaId,
    pub(super) housekeeping: Arc<NodeHousekeeping>,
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
    let opened_tables = open_table_services(owner.as_ref(), config, storage)?;
    let table_runtime = opened_tables.table_runtime;
    let table_router = opened_tables.table_router;
    let uploads: Arc<dyn UploadActivity> = Arc::new(TableUploadActivity::new(
        Arc::clone(&opened_tables.table_port),
        Arc::clone(&opened_tables.directory_port),
    ));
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
        Arc::clone(&opened_tables.table_port),
        Arc::clone(&opened_tables.ensure_port),
    );
    let rdb_extension =
        crate::runtime::rdb::build_rdb_extension(crate::runtime::rdb::RdbExtensionDeps {
            single_store: owner.raw_store(),
            microstore_router: storage.microstore_router.clone(),
            slab: Arc::clone(&storage.slab_plane.fabric) as Arc<dyn contracts::slab::SlabPort>,
            table: opened_tables.table_port,
            ensure: opened_tables.ensure_port,
            sqs: Arc::clone(sqs_extension.engine()) as Arc<dyn contracts::sqs::SqsPort>,
        });
    let projection_rpc = Arc::new(AgentProjectionRpc::new(owner.pool().projection_store()));

    let services = MultiplexServices::default()
        .with_files(files_services)
        .with_catalog(catalog_services)
        .with_table(opened_tables.services)
        .with_extension(&storage.slab_plane.rpc_extension())?
        .with_extension(&sqs_extension)?
        .with_extension(&rdb_extension)?
        .with_extension(&ProjectionRpcExtension::new(projection_rpc))?;
    let has_tls = storage.tls_tuple().is_some();
    let (block_handle, block_router, services) = attach_block_services(
        config,
        owner.as_ref(),
        storage.microstore_router.as_ref(),
        has_tls,
        services,
    )?;
    let branch_rpc = Arc::new(
        AgentBranchRpc::new(
            owner.raw_store(),
            Arc::clone(&storage.slab_plane.fabric) as Arc<dyn contracts::slab::SlabPort>,
            Arc::clone(&table_runtime),
        )
        .with_microstore_routers(table_router.clone(), block_router.clone()),
    );
    let services = services.with_extension(&BranchRpcExtension::new(branch_rpc))?;

    Ok((
        DataServices {
            catalog,
            branched_user,
            s3_parts,
            web_parts,
            registry_objects,
            table_runtime,
            table_router,
            quota,
            ilm,
            snapshot_scheduler,
            block_handle,
            block_router,
            replica_id,
            housekeeping: housekeeping.housekeeping,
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
        Some(router) => Arc::new(MicroStoreObjectRouter::new(Arc::clone(router))),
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
    let branched: Arc<dyn ObjectService> = match &storage.microstore_router {
        Some(router) => Arc::new(crate::catalog::BranchObjectRouter::with_microstore(
            admitted_user,
            Arc::clone(router),
        )),
        None => Arc::new(crate::catalog::BranchObjectRouter::new(
            admitted_user,
            owner.raw_store(),
            owner.pool().blob(),
            owner.pool().metadata(),
        )),
    };
    Ok(quota.wrap_objects(branched))
}

struct OpenedTableServices {
    table_runtime: Arc<TableRuntime>,
    table_router: Option<Arc<MicroStoreTableRouter>>,
    table_port: Arc<dyn TablePort>,
    directory_port: Arc<dyn contracts::table::PartitionDirectoryPort>,
    ensure_port: Arc<dyn contracts::table::PlatformTableEnsurePort>,
    services: TableServices,
}

fn open_table_services(
    owner: &pool::approval::Owner,
    config: &AgentConfig,
    storage: &StoragePlane,
) -> Result<OpenedTableServices> {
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
    if let Some(router) = &storage.microstore_router {
        let routed = Arc::new(MicroStoreTableRouter::new(
            Arc::clone(router),
            owner.runtime().clone(),
            table_cfg,
            Arc::clone(&storage.slab_plane.fabric) as Arc<dyn contracts::slab::SlabPort>,
            Some(storage.maintenance.clone()),
        ));
        let table_port: Arc<dyn TablePort> = routed.clone();
        let directory_port: Arc<dyn contracts::table::PartitionDirectoryPort> = routed.clone();
        let ensure_port: Arc<dyn contracts::table::PlatformTableEnsurePort> = routed.clone();
        let services =
            TableServices::from_ports(Arc::clone(&table_port), routed.clone(), routed.clone())
                .with_directory(Arc::clone(&directory_port))
                .with_split(routed.clone())
                .with_platform_ensure(Arc::clone(&ensure_port));
        return Ok(OpenedTableServices {
            table_runtime,
            table_router: Some(routed),
            table_port,
            directory_port,
            ensure_port,
            services,
        });
    }
    let table_port: Arc<dyn TablePort> = table_runtime.clone();
    let directory_port: Arc<dyn contracts::table::PartitionDirectoryPort> = table_runtime.clone();
    let ensure_port: Arc<dyn contracts::table::PlatformTableEnsurePort> = table_runtime.clone();
    let services = TableServices::from_ports(
        Arc::clone(&table_port),
        table_runtime.clone(),
        table_runtime.clone(),
    )
    .with_directory(Arc::clone(&directory_port))
    .with_split(table_runtime.clone())
    .with_platform_ensure(Arc::clone(&ensure_port));
    Ok(OpenedTableServices {
        table_runtime,
        table_router: None,
        table_port,
        directory_port,
        ensure_port,
        services,
    })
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
    housekeeping: Arc<NodeHousekeeping>,
    scrub_iops_limit: Arc<AtomicU32>,
    telemetry_engine: Arc<AgentTelemetryEngine>,
}

fn open_housekeeping_engines(
    config: &AgentConfig,
    owner: &pool::approval::Owner,
    storage: &StoragePlane,
) -> Result<HousekeepingEngines> {
    let gc_config = config.gc.to_online_gc_config();
    let primary_gc = Arc::new(pool::gc::OnlineGcEngine::for_runtime(
        owner.runtime().clone(),
        gc_config.clone(),
    )?);
    let scrub_iops_limit = Arc::new(AtomicU32::new(0));
    let scrub_cfg = pool::ScrubConfig {
        source: format!("gamja-agent/{}", config.identity.node_id),
        max_extents_per_tick: (storage.zero_knob.scrub_iops_cap as usize).clamp(64, 4096),
        ..pool::ScrubConfig::default()
    };
    let primary_scrubber = Arc::new(
        pool::BitRotScrubber::with_config(owner.raw_store(), scrub_cfg.clone())?
            .with_dynamic_iops_limit(Arc::clone(&scrub_iops_limit)),
    );
    let housekeeping = Arc::new(NodeHousekeeping::new(NodeHousekeepingParams {
        primary_store_id: owner.raw_store().id(),
        primary_gc,
        primary_scrubber,
        router: Arc::clone(&storage.microstore_slot),
        gc_config,
        scrub_config: scrub_cfg,
        scrub_iops_limit: Arc::clone(&scrub_iops_limit),
    }));
    let telemetry_engine = Arc::new(AgentTelemetryEngine::open(config, owner.raw_store())?);
    let _ = telemetry_engine.sample_once();
    Ok(HousekeepingEngines {
        housekeeping,
        scrub_iops_limit,
        telemetry_engine,
    })
}

struct ResolvedBlockPorts {
    router: Option<Arc<MicroStoreBlockRouter>>,
    owner: Arc<dyn contracts::block::BlockOwner>,
    admin: Arc<dyn contracts::block::BlockAdmin>,
}

fn attach_block_services(
    config: &AgentConfig,
    owner: &pool::approval::Owner,
    microstore_router: Option<&Arc<pool::MicroStoreRouter>>,
    has_tls: bool,
    mut services: MultiplexServices,
) -> Result<(
    Option<BlockHandle>,
    Option<Arc<MicroStoreBlockRouter>>,
    MultiplexServices,
)> {
    let Some(block_cfg) = &config.block else {
        return Ok((None, None, services));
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
    let resolved = match microstore_router {
        Some(router) => {
            let routed = Arc::new(MicroStoreBlockRouter::new(
                Arc::clone(router),
                MicroStoreBlockRouterConfig {
                    shard_id: ShardId(block_cfg.shard),
                    pool_id: owner.raw_store().id(),
                    cold,
                    standalone_attachment_recovery: block_cfg.standalone_attachment_recovery,
                },
            ));
            ResolvedBlockPorts {
                owner: routed.clone(),
                admin: routed.clone(),
                router: Some(routed),
            }
        }
        None => ResolvedBlockPorts {
            router: None,
            owner: handle.block_owner(),
            admin: handle.block_admin(),
        },
    };
    services = services.with_block(BlockServices {
        owner: resolved.owner,
        local_writer: if has_tls { None } else { local_writer },
    });
    if has_tls {
        let block_admin_peer = if let Some(admin_id) = block_cfg.admin_identity.as_deref() {
            BlockAdminPeer {
                identity: parse_hex16(admin_id)?,
                owner: resolved.admin,
                input_reserved: true,
            }
        } else {
            BlockAdminPeer::role_authorized(resolved.admin, true)
        };
        services = services.with_block_admin(block_admin_peer);
    }
    Ok((Some(handle), resolved.router, services))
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
    let shield_for_rag = Arc::clone(&shield);
    let autorag_rpc = Arc::new(
        AgentAutoRagRpc::new(data.table_runtime.auto_rag().clone()).with_shield_hook(Arc::new(
            move |evt| shield_for_rag.record_external_event(evt),
        )),
    );
    let shield_rpc = Arc::new(AgentShieldRpc::new(Arc::clone(&shield)));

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
        housekeeping: data.housekeeping.clone(),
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
        .with_extension(&AutoRagRpcExtension::new(autorag_rpc))?
        .with_extension(&ShieldRpcExtension::new(shield_rpc))?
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
