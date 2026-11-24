//! Live daemon startup: pool coordination, approval workers, protocol gateways, and control wiring.

use super::{
    ControlReply, OwnerPools, Settings, backend, catalog, config, console, control, health,
    lifecycle, nfs_exports, object_gateway, operation,
};
use crate::block_rpc::BlockHandle;
use contracts::routing::ShardId;
use model::{DatasetId, Result};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};

pub(super) struct Endpoints {
    pub(super) auth: SocketAddr,
    pub(super) s3: Option<SocketAddr>,
    pub(super) nfs: Option<SocketAddr>,
    pub(super) registry: Option<SocketAddr>,
    pub(super) replication_rpc: Option<SocketAddr>,
}

impl Endpoints {
    pub(super) fn reply(
        &self,
        ok: bool,
        phase: &str,
        group: String,
        generation: u64,
    ) -> ControlReply {
        ControlReply {
            ok,
            phase: phase.into(),
            group,
            generation,
            handoff_token: None,
            error: None,
            s3: self.s3,
            nfs: self.nfs,
            registry: self.registry,
            auth: Some(self.auth),
            nfs_pairing: None,
            nfs_batching: None,
            commit_metrics: None,
            frame_reads: None,
            replication_rpc: self.replication_rpc,
            replication: None,
            reconcile: None,
            stripe_manifest: None,
        }
    }

    pub(super) fn route_reply(&self, group: String, result: Result<()>) -> ControlReply {
        match result {
            Ok(()) => self.reply(true, "serving", group, 0),
            Err(error) => {
                let mut reply = self.reply(false, "rejected", group, 0);
                reply.error = Some(error.to_string());
                reply
            }
        }
    }
}

pub(super) struct StartedDaemon {
    pub(super) pool: Arc<pool::approval::Owner>,
    pub(super) block_pool: Option<pool::approval::Owner>,
    pub(super) nfs_pool: Option<pool::approval::Owner>,
    pub(super) object_pools: BTreeMap<ShardId, pool::approval::Owner>,
    pub(super) files: Option<Arc<pool::Files>>,
    pub(super) credits: Option<Arc<contracts::admission::Credits>>,
    pub(super) replication_handle: Option<lifecycle::ReplicationHandle>,
    pub(super) approval_workers: lifecycle::ApprovalWorkers,
    pub(super) catalog: Arc<catalog::Catalog>,
    pub(super) health: Option<health::Server>,
    pub(super) incoming: mpsc::Receiver<control::Command>,
    pub(super) console: console::Observer,
    pub(super) gateway_publisher: Option<object_gateway::Publisher>,
    pub(super) web_gateway: Option<s3::Gateway>,
    pub(super) authority: Arc<auth::Authority>,
    pub(super) gateway: Option<s3::Gateway>,
    pub(super) registry_gateway: Option<::registry::Gateway>,
    pub(super) nfs: Option<nfs::RunningServer>,
    pub(super) auth_server: auth::http::RunningServer,
    pub(super) stop: watch::Sender<bool>,
    pub(super) s3_exited: oneshot::Receiver<()>,
    pub(super) s3_task: Option<JoinHandle<Result<()>>>,
    pub(super) registry_exited: oneshot::Receiver<()>,
    pub(super) registry_task: Option<JoinHandle<Result<()>>>,
    pub(super) object_owner: Option<transport::ServerHandle>,
    pub(super) block_owner: Option<transport::ServerHandle>,
    pub(super) block_handle: Option<Arc<BlockHandle>>,
    pub(super) block_metrics: Option<Weak<BlockHandle>>,
    pub(super) block_relocation: Option<Arc<pool::block::RelocationAdmin>>,
    pub(super) owner_watch: Option<tokio::time::Interval>,
    pub(super) maintenance: lifecycle::Maintenance,
    pub(super) administration: control::Running,
    pub(super) endpoints: Endpoints,
}

pub(super) async fn start(
    settings: &Settings,
    pools: OwnerPools,
    node_limits: volume::Limits,
    files: Option<Arc<pool::Files>>,
    handoff: Option<nfs::HandoffToken>,
    mut auth_config: auth::Config,
) -> Result<StartedDaemon> {
    let OwnerPools {
        primary: pool,
        block: block_pool,
        nfs: nfs_pool,
        objects: object_pools,
    } = pools;
    let pool = Arc::new(pool);
    let files_owner = nfs_pool.as_ref().unwrap_or(pool.as_ref());
    let owners = || {
        std::iter::once(pool.as_ref())
            .chain(block_pool.as_ref())
            .chain(nfs_pool.as_ref())
            .chain(object_pools.values())
    };
    if let Some(block) = &block_pool {
        block.raw_store().limit_journal_slots(1)?;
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
    let replication_handle = settings
        .replication
        .as_ref()
        .map(|replication| lifecycle::ReplicationHandle::start(settings, replication, &pool))
        .transpose()?;
    let replication_address = replication_handle
        .as_ref()
        .map(lifecycle::ReplicationHandle::address);
    if let Some(address) = replication_address {
        eprintln!("Native replication RPC listening on {address}");
    }
    let approval_workers = {
        let mut specs = Vec::new();
        specs.push((pool.as_ref(), settings.max_blocking_workers));
        if let Some(block) = &block_pool {
            // Partitioned block_pool caps its local journal slots to 1.
            specs.push((block, 1));
        }
        if let Some(nfs) = &nfs_pool {
            specs.push((nfs, settings.max_blocking_workers));
        }
        for owner in object_pools.values() {
            specs.push((owner, settings.max_blocking_workers));
        }
        lifecycle::ApprovalWorkers::start(&specs)?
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
    let (commands, incoming) = tokio::sync::mpsc::channel(4);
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
            placement.build_routes_with_embedded(settings, pool.pool(), local, &embedded_objects)?
        }
        _ => Default::default(),
    };
    drop(embedded_objects);
    let embedded_pool_refs: BTreeMap<_, _> = object_pools
        .iter()
        .map(|(&shard, owner)| (shard, owner.pool()))
        .collect();
    config::object_routing::validate_bindings(
        settings.object_routing.as_ref(),
        pool.pool(),
        &embedded_pool_refs,
    )?;
    drop(embedded_pool_refs);
    catalog.install_object_ranges(routed_objects);
    let gateway_publisher = object_gateway::Publisher::new(settings, pool.id());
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
    let file_share_port = match (&files, &settings.nfs) {
        (Some(files), Some(nfs)) => {
            Some(console::attach_files(&mut auth_config, files.clone(), nfs))
        }
        _ => None,
    };
    if let (Some(nfs), Some(port)) = (&settings.nfs, &file_share_port) {
        auth_config.user_files = Some(Arc::new(console::containers::Dynamic {
            catalog: catalog.clone(),
            kind: contracts::containers::Kind::Share,
            objects: pool
                .user_objects_with_threshold(settings.storage.small_object_threshold_bytes)?,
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
                        ordinary: pool.user_objects_with_threshold(
                            settings.storage.small_object_threshold_bytes,
                        )?,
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
    let gateway = if let (Some(s3), Some(routes)) = (&settings.s3, routes) {
        let provider = Arc::new(backend::Credentials(authority.clone()));
        let mut config = s3.build(pool.pool(), provider)?;
        config.staged_credits = settings.staged_s3_credits();
        config.bucket_directory = Some(catalog.clone());
        config.node_credits = credits.clone();
        let service = s3::Gateway::new(routes, config)?;
        Some(service)
    } else {
        None
    };
    let registry_gateway = if let Some(config) = &settings.registry {
        let authorization = Arc::new(backend::registry::Identity::new(authority.clone(), config)?);
        Some(::registry::Gateway::new(
            backend::local_owner(pool.protocol_objects("registry")?),
            pool.protocol_records("registry")?,
            config.build(pool.pool()),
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
    let nfs = if let (Some(settings), Some(files)) = (&settings.nfs, &files) {
        let export = Arc::new(nfs_exports::Exports::new(catalog.clone(), files.clone())?);
        let mut config = nfs::Config::with_state_store(
            files_owner.protocol_records(&format!("nfs-{}", settings.dataset))?,
        );
        config.allowed_peers = settings.allowed_peers.clone();
        config.node_credits = credits.clone();
        config.root_squash = settings.root_squash;
        config.read_only = settings.read_only;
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
    let (exited, s3_exited) = tokio::sync::oneshot::channel();
    let s3_task = if let (Some(gateway), Some(listener)) = (&gateway, s3_listener) {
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
    let (registry_exit, registry_exited) = tokio::sync::oneshot::channel();
    let registry_task =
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
    let object_owner = match (&settings.object_routing, local_objects) {
        (Some(placement), Some(local)) => placement.start_owner(settings, local, pool.pool())?,
        _ => None,
    };
    let block = settings
        .block
        .as_ref()
        .map(|block| {
            block.start(
                block_pool.as_ref().unwrap_or(pool.as_ref()),
                settings.max_blocking_workers,
                credits.clone(),
            )
        })
        .transpose()?;
    let (block_owner, block_handle, block_metrics, block_relocation) = match block {
        Some((server, owner, relocation)) => {
            let weak = Arc::downgrade(&owner);
            (Some(server), Some(owner), Some(weak), relocation)
        }
        None => (None, None, None, None),
    };
    for (name, owner) in [("object", &object_owner), ("block", &block_owner)] {
        if let Some(owner) = owner {
            eprintln!("Native {name} owner RPC listening on {}", owner.address());
        }
    }
    let owner_watch = (object_owner.is_some()
        || block_owner.is_some()
        || replication_handle.is_some()
        || approval_workers.is_active())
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
    let recovered = operation::ready(settings, pool.pool())?;
    if control::handoff_path(&settings.control_socket).exists()
        && operation::read(&settings.control_socket)?.is_some()
    {
        std::fs::remove_file(control::handoff_path(&settings.control_socket))?;
    }
    if let Some(request) = recovered {
        let (reply, _) = tokio::sync::oneshot::channel();
        let _ = commands.try_send(control::Command { request, reply });
    }
    Ok(StartedDaemon {
        pool,
        block_pool,
        nfs_pool,
        object_pools,
        files,
        credits,
        replication_handle,
        approval_workers,
        catalog,
        health,
        incoming,
        console,
        gateway_publisher,
        web_gateway,
        authority,
        gateway,
        registry_gateway,
        nfs,
        auth_server,
        stop,
        s3_exited,
        s3_task,
        registry_exited,
        registry_task,
        object_owner,
        block_owner,
        block_handle,
        block_metrics,
        block_relocation,
        owner_watch,
        maintenance,
        administration,
        endpoints: Endpoints {
            auth: auth_address,
            s3: s3_address,
            nfs: nfs_address,
            registry: registry_address,
            replication_rpc: replication_address,
        },
    })
}
