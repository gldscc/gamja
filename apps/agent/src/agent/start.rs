use super::{
    admin::AgentAdminService,
    maintenance::ActiveMaintenanceTracker,
    node::AgentNode,
    telemetry_engine::AgentTelemetryEngine,
    tree::TreeSyncState,
    workers::{
        epoch_watch_loop, heartbeat_loop, maintenance_loop, online_gc_loop, scrubber_loop,
        telemetry_loop,
    },
};
use crate::{
    block::BlockHandle,
    catalog::{AdmittedObjects, Catalog, StateUploadActivity, UserObjectRouter},
    config::{AgentConfig, derive_replica_id, encode_hex, parse_hex16, resolve_zero_knob_limits},
    lifecycle::{
        ApprovalWorkers, AutoSealWorker, HealerWorker, OrphanGcWorker, ReplicationCluster,
    },
    table_runtime::{TableRuntime, TableRuntimeConfig},
};
use contracts::{
    ObjectService, StateStore,
    agent::{AgentAdmin, NodeState},
    containers::Directory,
    controller::DiscoverRequest,
    replication::ReplicaGroupId,
    routing::ShardId,
};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use transport::{
    AuthMode, BlockAdminPeer, BlockServices, CatalogServices, FilesServices, MetricsServerHandle,
    MetricsSnapshot, MultiplexServices, ObjectServices, RpcMetrics, ServerConfig, ServerHandle,
    ShutdownSignal, StateServices, SupervisedWorker, TableServices, TaskSupervisor,
    TlsReloadCallback, bootstrap, start_metrics_server, start_multiplex, start_multiplex_tls,
};

const MAX_CACHED_STATE_NAMESPACES: usize = 256;
const ONLINE_GC_WORKER_STATE_BYTES: usize = 4096;

impl AgentNode {
    /// Open local storage without implicit formatting, enroll/load mTLS credentials, mount all
    /// owner services onto a single `:7000` multiplexed listener, and start `:9090` probes/metrics.
    pub fn start(config: AgentConfig) -> Result<Self> {
        config.validate()?;
        let limits = config.limits.build()?;
        let zero_knob = resolve_zero_knob_limits(&config, &limits);
        eprintln!(
            "gamja-agent zero-knob tuning: node_id={} effective_ram_bytes={} max_connections={} memtable_budget_bytes={} wal_group_commit_max={} rebuild_iops_cap={} scrub_iops_cap={} background_worker_threads={}",
            config.node_id,
            zero_knob.hardware.effective_ram_bytes,
            zero_knob.max_connections,
            zero_knob.memtable_budget_bytes,
            zero_knob.wal_group_commit_max,
            zero_knob.rebuild_iops_cap,
            zero_knob.scrub_iops_cap,
            zero_knob.background_worker_threads,
        );

        let server_slot: Arc<Mutex<Option<ServerHandle>>> = Arc::new(Mutex::new(None));
        let repl_slot: Arc<Mutex<Option<Arc<ReplicationCluster>>>> = Arc::new(Mutex::new(None));
        let reload_slot = server_slot.clone();
        let reload_repl = repl_slot.clone();
        let on_tls_reload: TlsReloadCallback = Arc::new(move |cert, key, ca| {
            let guard = reload_slot
                .lock()
                .map_err(|_| Error::ResourceExhausted("agent server slot poisoned".into()))?;
            if let Some(server) = guard.as_ref() {
                server.reload_tls(cert, key, ca)?;
            }
            if let Ok(rguard) = reload_repl.lock()
                && let Some(repl) = rguard.as_ref()
            {
                repl.update_tls(ca, cert, key);
            }
            Ok(())
        });

        let bootstrap_handle = match config.build_bootstrap_config()? {
            Some(boot_cfg) => Some(bootstrap(boot_cfg, Some(on_tls_reload))?),
            None => None,
        };
        let static_tls = config.read_static_tls()?;
        let bearer_token = config.read_bearer_token()?;

        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &config.devices,
            config.approval_directory.as_deref(),
            limits.clone(),
        )?);
        let pool_id = owner.id();
        if let Some(expected) = config.expected_group()?
            && pool_id != expected
        {
            return Err(Error::Conflict(
                "opened Pool identity does not match expected_pool_id".into(),
            ));
        }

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
            Some(contracts::admission::Credits::new(
                config.max_blocking_workers,
                limits.memory_bytes,
                limits.max_transfer_bytes,
                [
                    config.block.is_some(),
                    config.buckets_enabled,
                    config.shares_enabled || config.nfs_root.is_some(),
                ],
            )?)
        } else {
            None
        };

        // Determine active TLS credential bytes for server + replication peer clients.
        let pki_material = bootstrap_handle.as_ref().and_then(|h| h.pki());
        let tls_tuple = if let Some(ref pki) = pki_material {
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

        let heartbeat_wake = ShutdownSignal::new();
        let maintenance = ActiveMaintenanceTracker::new();
        let tree_state = Arc::new(TreeSyncState::new(config.node_id.clone()));

        let microstore_config = config
            .storage
            .build_microstore_config(config.approval_directory.clone(), limits.clone());
        let microstore_router = if config.storage.uses_microstore_router() {
            let disks = config.storage.resolve_microstore_disks(&config.devices);
            Some(Arc::new(pool::MicroStoreRouter::open(
                microstore_config.clone(),
                disks,
            )?))
        } else {
            None
        };

        let replication = config
            .replication
            .as_ref()
            .map(|repl_cfg| {
                ReplicationCluster::open(
                    &config.node_id,
                    &config.rack,
                    repl_cfg,
                    &config.ec,
                    owner.as_ref(),
                    tls_tuple,
                    bearer_token.as_deref().map(String::as_str),
                    heartbeat_wake.clone(),
                )
            })
            .transpose()?;
        if let Some(repl) = &replication {
            repl.set_maintenance_tracker(maintenance.clone());
            *repl_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(repl.clone());
        }

        let approval_workers =
            ApprovalWorkers::start(&[(owner.as_ref(), config.max_blocking_workers)])?;

        let root_files = if let Some(nfs_cfg) = &config.nfs_root {
            let files = owner.filesystem(DatasetId(nfs_cfg.dataset), nfs_cfg.create)?;
            files.suspend_reclamation();
            if nfs_cfg.root_mode.is_some()
                || nfs_cfg.root_uid.is_some()
                || nfs_cfg.root_gid.is_some()
            {
                files
                    .setattr(
                        files.root(),
                        &filesystem::model::SetAttributes {
                            mode: nfs_cfg.root_mode,
                            uid: nfs_cfg.root_uid,
                            gid: nfs_cfg.root_gid,
                            ..Default::default()
                        },
                    )
                    .map_err(|e| Error::Backend(Box::new(e)))?;
            }
            Some(files)
        } else {
            None
        };

        let uploads = StateUploadActivity::open(owner.as_ref())?;
        let catalog = Catalog::open(owner.clone(), &config, root_files.clone(), uploads.clone())?;

        // Build scoped object services.
        let local_objects =
            owner.user_objects_with_threshold(config.storage.small_object_threshold_bytes)?;
        let shared_root = root_files
            .as_ref()
            .map(|files| -> Result<_> {
                let svc: Arc<dyn ObjectService> =
                    Arc::new(objects::FileObjects::new(files.clone())?);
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
        let branched_user: Arc<dyn ObjectService> = Arc::new(
            crate::catalog::BranchObjectRouter::new(admitted_user, owner.raw_store()),
        );
        let user_objects: Arc<dyn ObjectService> = Arc::new(node::LocalObjects::new(Arc::new(
            node::Owner::new(branched_user),
        )));
        let s3_parts = owner.tenant_protocol_objects("s3-parts")?;
        let web_parts = owner.tenant_protocol_objects("web-multipart-parts")?;
        let registry_objects = owner.protocol_objects("registry")?;

        let object_services = ObjectServices::scoped()
            .with_scope("user", user_objects.clone())
            .with_scope("tenant:s3-parts", s3_parts)
            .with_scope("tenant:web-multipart-parts", web_parts)
            .with_scope("protocol:registry", registry_objects);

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
            Some(maintenance.clone()),
        )?;
        table_runtime.attach_auto_rag_objects(catalog.clone(), user_objects.clone());
        let branch_table_state: Arc<dyn StateStore> = Arc::new(
            crate::table_runtime::BranchTableStateHandler::new(table_runtime.clone()),
        );
        let auto_rag_state: Arc<dyn StateStore> = Arc::new(
            crate::table_runtime::AutoRagStateHandler::new(table_runtime.auto_rag().clone()),
        );

        // Cached state namespace resolver.
        let state_owner = owner.clone();
        let state_cache: Arc<Mutex<BTreeMap<String, Arc<dyn StateStore>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let state_services = StateServices::new().with_resolver(Arc::new(move |ns: &str| {
            if ns == crate::table_runtime::BRANCH_TABLE_STATE_NS {
                return Ok(branch_table_state.clone());
            }
            if ns == crate::table_runtime::AUTO_RAG_STATE_NS {
                return Ok(auto_rag_state.clone());
            }
            let mut cache = state_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = cache.get(ns) {
                return Ok(existing.clone());
            }
            let opened = state_owner.protocol_records(ns)?;
            if cache.len() >= MAX_CACHED_STATE_NAMESPACES {
                cache.clear();
            }
            cache.insert(ns.to_owned(), opened.clone());
            Ok(opened)
        }));

        // Files resolver + catalog admission hook.
        let files_catalog = catalog.clone();
        let admit_catalog = catalog.clone();
        let mut files_services = FilesServices::new()
            .with_resolver(Arc::new(move |dataset| files_catalog.files_port(dataset)))
            .with_admission(Arc::new(move |dataset| admit_catalog.enter(dataset)));
        if let Some(root) = &root_files {
            files_services = files_services.with_default(root.clone());
        }

        let catalog_services = CatalogServices::new(catalog.clone()).with_upload_activity(uploads);

        let replica_id = config
            .replication
            .as_ref()
            .map(|r| r.replica_id)
            .or(config.replica_id)
            .unwrap_or_else(|| derive_replica_id(pool_id, &config.node_id));

        let online_gc = Arc::new(pool::gc::OnlineGcEngine::for_runtime(
            owner.runtime().clone(),
            config.gc.to_online_gc_config(),
        )?);

        let scrub_cfg = pool::ScrubConfig {
            source: format!("gamja-agent/{}", config.node_id),
            max_extents_per_tick: (zero_knob.scrub_iops_cap as usize).clamp(64, 4096),
            ..pool::ScrubConfig::default()
        };
        let scrubber = Arc::new(pool::BitRotScrubber::with_config(
            owner.raw_store(),
            scrub_cfg,
        )?);
        let telemetry_engine = Arc::new(AgentTelemetryEngine::open(&config, owner.raw_store())?);
        let _ = telemetry_engine.sample_once();

        let admin = Arc::new(AgentAdminService {
            node_id: config.node_id.clone(),
            rack: config.rack.clone(),
            replica_id,
            pool_id_hex: encode_hex(&pool_id),
            zone: config.storage.zone.clone(),
            media_class: Some(config.storage.media_class_str().to_owned()),
            tier_role: config.storage.tier_role_str().map(str::to_owned),
            labels: config.storage.labels.clone(),
            primary_affinity: config.storage.primary_affinity,
            pool: owner.clone(),
            store: owner.raw_store(),
            online_gc: online_gc.clone(),
            replication: replication.clone(),
            maintenance: maintenance.clone(),
            join_candidates: config.join_candidates.clone(),
            started: Instant::now(),
            node_state: RwLock::new(NodeState::Active),
            rpc_addr: RwLock::new(config.rpc_bind.to_string()),
            metrics_addr: RwLock::new(config.metrics_bind.map(|a| a.to_string())),
            heartbeat_wake: heartbeat_wake.clone(),
        });

        let table_services = TableServices::from_ports(
            table_runtime.clone(),
            table_runtime.clone(),
            table_runtime.clone(),
        )
        .with_directory(table_runtime.clone())
        .with_split(table_runtime.clone());

        let mut services = MultiplexServices::default()
            .with_objects(object_services)
            .with_state(state_services)
            .with_files(files_services)
            .with_catalog(catalog_services)
            .with_table(table_services)
            .with_agent_admin(admin.clone());

        // Block owner + BlockAdmin.
        let mut block_handle_slot = None;
        if let Some(block_cfg) = &config.block {
            let cold = block_cfg.cold.as_ref().map(|c| c.resolve()).transpose()?;
            let block_handle = BlockHandle::open(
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
                owner: block_handle.block_owner(),
                local_writer: if tls_tuple.is_some() {
                    None
                } else {
                    local_writer
                },
            });
            if tls_tuple.is_some() {
                let block_admin_peer = if let Some(admin_id) = block_cfg.admin_identity.as_deref() {
                    BlockAdminPeer {
                        identity: parse_hex16(admin_id)?,
                        owner: block_handle.block_admin(),
                        input_reserved: true,
                    }
                } else {
                    BlockAdminPeer::role_authorized(block_handle.block_admin(), true)
                };
                services = services.with_block_admin(block_admin_peer);
            }
            block_handle_slot = Some(block_handle);
        }

        if let Some(repl) = &replication {
            services = services
                .with_quorum(repl.quorum_service())
                .with_shards(repl.shard_service());
        }

        let store_for_mem = owner.raw_store();
        let mut server_cfg = if tls_tuple.is_some() {
            let mut cfg = ServerConfig::mtls(config.rpc_bind);
            if let Some(ref tok) = bearer_token {
                cfg.auth_mode = AuthMode::MtlsAndBearer;
                cfg.token = tok.to_string();
            }
            cfg
        } else {
            let tok = bearer_token
                .as_deref()
                .map(String::as_str)
                .ok_or(Error::InvalidArgument(
                    "loopback gamja-agent requires bearer token",
                ))?;
            let mut cfg = ServerConfig::loopback(config.rpc_bind.port(), tok);
            cfg.bind = config.rpc_bind;
            cfg
        };
        server_cfg.allow_console_admin = config.allow_console_admin;
        server_cfg.max_workers = (config.max_blocking_workers * 2)
            .max(zero_knob.background_worker_threads)
            .clamp(4, 32);
        server_cfg.max_connections = zero_knob.max_connections.clamp(1, 1024);
        server_cfg.node_credits = credits;
        server_cfg.memory_reserve = Some(Arc::new(move |bytes| {
            Ok(Box::new(store_for_mem.reserve_memory(bytes)?))
        }));

        if let Some(repl) = &replication {
            repl.startup_follower_catchup()?;
        }

        let server = if let Some((ca, cert, key)) = tls_tuple {
            start_multiplex_tls(server_cfg, services, cert, key, ca)?
        } else {
            start_multiplex(server_cfg, services)?
        };
        let rpc_addr = server.address();
        let rpc_metrics: Arc<RpcMetrics> = server.rpc_metrics();
        let advertised = config
            .advertise_addr
            .clone()
            .unwrap_or_else(|| rpc_addr.to_string());
        admin.set_rpc_addr(advertised);
        *server_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(server);

        let workers = TaskSupervisor::new();
        if let Some(repl) = &replication {
            if let Some(interval) = repl.sweep_interval() {
                workers.register(
                    HealerWorker::start(repl.clone(), &owner.raw_store(), interval)?
                        .into_supervised()?,
                );
            }
            if let Some(interval) = repl.orphan_scrub_interval() {
                workers.register(
                    OrphanGcWorker::start(repl.clone(), &owner.raw_store(), interval)?
                        .into_supervised()?,
                );
            }
            if let Some(interval) = repl.auto_seal_interval() {
                workers.register(
                    AutoSealWorker::start(repl.clone(), &owner.raw_store(), interval)?
                        .into_supervised()?,
                );
            }
        }

        let metrics = if let Some(metrics_bind) = config.metrics_bind {
            let admin_for_metrics = admin.clone();
            let store_for_metrics = owner.raw_store();
            let rpc_for_metrics = rpc_metrics.clone();
            let table_for_metrics = table_runtime.clone();
            let handle = start_metrics_server(
                metrics_bind,
                Arc::new(move || {
                    let telemetry = admin_for_metrics.telemetry().ok();
                    let fenced = store_for_metrics.is_fenced()
                        || telemetry
                            .as_ref()
                            .and_then(|t| t.status.replication.as_ref())
                            .is_some_and(|r| r.fenced);
                    let node_state = telemetry.as_ref().map_or_else(
                        || admin_for_metrics.current_node_state(),
                        |t| t.status.node_state,
                    );
                    let table = Some(
                        table_for_metrics.telemetry_snapshot(rpc_for_metrics.table_snapshot()),
                    );
                    MetricsSnapshot {
                        ready: !fenced && node_state != NodeState::Maintenance,
                        fenced,
                        node_state,
                        telemetry,
                        rpc: Some(rpc_for_metrics.snapshot()),
                        table,
                    }
                }),
            )?;
            let bound = handle.address();
            admin.set_metrics_addr(Some(bound.to_string()));
            Some(handle)
        } else {
            None
        };
        let metrics_addr = metrics.as_ref().map(MetricsServerHandle::address);

        // Bounded background non-blocking epoch-guarded online GC thread (`gamja-online-gc`).
        if config.gc.interval_secs > 0 {
            let gc_lease = owner
                .raw_store()
                .reserve_memory(ONLINE_GC_WORKER_STATE_BYTES)?;
            let gc_engine = online_gc.clone();
            let gc_for_stop = online_gc.clone();
            let gc_maint = maintenance.clone();
            let interval = Duration::from_secs(config.gc.interval_secs);
            let gc_worker = SupervisedWorker::spawn("gamja-online-gc", move |signal| {
                online_gc_loop(gc_engine, gc_maint, signal, interval, gc_lease);
                Ok(())
            })?
            .with_on_shutdown(move || gc_for_stop.request_stop());
            workers.register(gc_worker);
        }

        // Bounded `P2` idle bit-rot scrubber worker (`gamja-scrubber`).
        if config.gc.scrub_interval_secs > 0 {
            let scrub_lease = owner
                .raw_store()
                .reserve_memory(ONLINE_GC_WORKER_STATE_BYTES)?;
            let scrub_worker_ref = scrubber.clone();
            let scrub_repl = replication.clone();
            let scrub_maint = maintenance.clone();
            let scrub_interval = Duration::from_secs(config.gc.scrub_interval_secs);
            let scrub_worker = SupervisedWorker::spawn("gamja-scrubber", move |signal| {
                scrubber_loop(
                    scrub_worker_ref,
                    scrub_repl,
                    scrub_maint,
                    signal,
                    scrub_interval,
                    scrub_lease,
                );
                Ok(())
            })?;
            workers.register(scrub_worker);
        }

        // Background catalog retirement & share orphan maintenance thread.
        let maint_catalog = catalog.clone();
        let maint_root = root_files.clone();
        workers.spawn("gamja-agent-maint", move |signal| {
            maintenance_loop(maint_catalog, maint_root, signal);
            Ok(())
        })?;

        // Background `P2` telemetry sampling & `_gamja_ops` rollup worker (`gamja-telemetry`).
        let telem_ref = telemetry_engine.clone();
        workers.spawn("gamja-telemetry", move |signal| {
            telemetry_loop(telem_ref, signal, Duration::from_secs(10));
            Ok(())
        })?;

        // Supervised table background workers (`TtlReaper`, `SpfreshMaintainer`, `GsiApplier`).
        table_runtime.spawn_workers(&workers)?;

        // Background 5s heartbeat thread + k=32 tree topology sync when enrolled with gamja-controller.
        if let Some(ctrl) = bootstrap_handle
            .as_ref()
            .and_then(|h| h.controller().cloned())
        {
            let hb_admin = admin.clone();
            let hb_tree = tree_state.clone();
            let interval = Duration::from_millis(config.heartbeat_interval_ms);
            if let Ok(reply) = ctrl.discover(&DiscoverRequest {
                since_revision: 0,
                wait_timeout_ms: 0,
            }) {
                hb_tree.sync_from_agents(&reply.agents);
            }
            // Send first heartbeat synchronously (best-effort) so discovery sees the agent immediately.
            if let Ok(status) = hb_admin.status() {
                let req = hb_admin.build_heartbeat_request(status);
                let _ = ctrl.heartbeat(&req);
            }
            let epoch_ctrl = ctrl.clone();
            let epoch_admin = admin.clone();
            let epoch_tree = tree_state.clone();
            let epoch_repl = replication.clone();
            workers.spawn("gamja-agent-epoch", move |signal| {
                epoch_watch_loop(epoch_ctrl, epoch_admin, epoch_tree, epoch_repl, signal);
                Ok(())
            })?;
            workers.spawn_with_signal("gamja-agent-hb", heartbeat_wake, move |signal| {
                heartbeat_loop(ctrl, hb_admin, hb_tree, signal, interval);
                Ok(())
            })?;
        }

        Ok(Self {
            node_id: config.node_id,
            pool_id,
            replica_id,
            rpc_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.drain_timeout_seconds),
            pool: Some(owner),
            microstore_config,
            microstore: RwLock::new(microstore_router),
            scrubber,
            maintenance,
            tree_state,
            zero_knob,
            telemetry_engine: Some(telemetry_engine),
            catalog: Some(catalog),
            root_files,
            block_handle: block_handle_slot,
            table_runtime: Some(table_runtime),
            admin,
            replication,
            approval_workers: Some(approval_workers),
            server_slot,
            metrics,
            bootstrap: bootstrap_handle,
            workers,
        })
    }
}
