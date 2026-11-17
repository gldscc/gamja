//! One local raw owner shared by S3, NFS and identity state. No implicit formatting.
mod backend;
mod catalog;
mod config;
mod console;
pub mod control;
mod health;
mod lifecycle;
mod nfs_exports;
mod operation;
use crate::backend::nfs::Export;
pub use config::Settings;
pub use control::{ControlReply, ControlRequest, control};
use model::{DatasetId, Error, Result};
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

pub fn operation_status(socket: &Path) -> Result<String> {
    serde_json::to_string(&operation::read(socket)?).map_err(|e| Error::Backend(Box::new(e)))
}
pub fn run(configuration: &Path, handoff: Option<nfs::HandoffToken>) -> Result<()> {
    let settings = Settings::read(configuration)?;
    run_settings(settings, handoff, Some(configuration.canonicalize()?))
}
pub fn run_env(handoff: Option<nfs::HandoffToken>) -> Result<()> {
    run_settings(Settings::from_env()?, handoff, None)
}
fn run_settings(
    settings: Settings,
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
    let pool = pool::Pool::open(&console::members(&settings)?, settings.limits()?)?;
    operation::recover_journal(&settings, &pool)?;
    if operation::read(&settings.control_socket)?
        .is_some_and(|r| r.group != control::hex(&pool.id()))
    {
        return Err(Error::Conflict("operation journal group mismatch".into()));
    }
    let files = if let Some(nfs) = &settings.nfs {
        let files = pool.filesystem(DatasetId(nfs.dataset), nfs.create)?;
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
            pool.protocol_records(&format!("nfs-{}", nfs.dataset))?,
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
            pool.protocol_records(&format!("nfs-{}", nfs.dataset))?,
            export_id,
        )
        .map_err(|e| Error::Backend(Box::new(e)))?;
    }
    let mut auth_config = settings.auth.build(&pool)?;
    auth_config.s3_endpoint = settings.s3_origin();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(settings.max_blocking_workers)
        .build()?;
    let result = runtime.block_on(serve(&settings, pool, files, handoff, auth_config));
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
    files: Option<Arc<pool::Files>>,
    handoff: Option<nfs::HandoffToken>,
    mut auth_config: auth::Config,
) -> Result<bool> {
    let pool = Arc::new(pool);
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
        pool.raw_store(),
        &settings.console,
        Arc::downgrade(&pool.blob()),
        commands.clone(),
        settings.nfs.is_some(),
        settings.control_socket.clone(),
    )
    .await?;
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
            ordinary: pool
                .user_objects_with_threshold(settings.storage.small_object_threshold_bytes)?,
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
        config.bucket_directory = Some(catalog.clone());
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
    let nfs = if let (Some(settings), Some(files)) = (&settings.nfs, &files) {
        let export = Arc::new(nfs_exports::Exports::new(catalog.clone(), files.clone())?);
        let mut config = nfs::Config::with_state_store(
            pool.protocol_records(&format!("nfs-{}", settings.dataset))?,
        );
        config.allowed_peers = settings.allowed_peers.clone();
        config.root_squash = settings.root_squash;
        config.read_only = settings.read_only;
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
    loop {
        tokio::select! {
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
            command = incoming.recv() => {
                let Some(command) = command else {
                    failure = Some(Error::ResourceExhausted("native control channel closed".into()));
                    break;
                };
                match command.request {
                    request @ (ControlRequest::Status | ControlRequest::NfsPairing | ControlRequest::NfsBatching | ControlRequest::FrameReads | ControlRequest::CommitMetrics { .. }) => {
                        let store = pool.raw_store();
                        let commit_metrics = if let ControlRequest::CommitMetrics { phase } = request {
                            Some(control::CommitMetricsStatus::snapshot(store.telemetry().commit, phase))
                        } else { None };
                        let generation = tokio::task::spawn_blocking(move || {
                            let generation = store.generation();
                            drop(store);
                            generation
                        }).await.map_err(|_|Error::ResourceExhausted("status worker failed".into()))??;
                        let reply = ControlReply { ok:true, phase:"serving".into(), group:control::hex(&pool.id()), generation,
                            handoff_token:None,error:None,s3:s3_address,nfs:nfs_address,registry:registry_address,auth:Some(auth_address),nfs_pairing:if matches!(request,ControlRequest::NfsPairing){nfs.as_ref().map(|server|server.pair_stats().into())}else{None},nfs_batching:if matches!(request,ControlRequest::NfsBatching){nfs.as_ref().map(|server|server.batch_stats().into())}else{None},commit_metrics,frame_reads:if matches!(request,ControlRequest::FrameReads){Some(pool.blob().frame_read_stats().into())}else{None} };
                        let _ = command.reply.send(reply);
                    },
                    request @ (ControlRequest::Restart|ControlRequest::ReplaceDevice{..}|ControlRequest::RemoveDevice{..}) => {
                        if let Err(error)=operation::validate(settings,&pool,&request) {
                            let _=command.reply.send(ControlReply{ok:false,phase:"rejected".into(),group:control::hex(&pool.id()),generation:0,handoff_token:None,error:Some(error.to_string()),s3:s3_address,nfs:nfs_address,registry:registry_address,auth:Some(auth_address),nfs_pairing:None,nfs_batching:None,commit_metrics:None,frame_reads:None});continue;
                        }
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
    capture(&mut failure, authority.quiesce(remaining(deadline)).await);
    drop(authority);
    drop(files);
    drop(catalog);
    let group = control::hex(&pool.id());
    let maintenance_allowed = failure.is_none();
    let maintenance_settings = settings.console.clone();
    let maintenance_socket = settings.control_socket.clone();
    let automatic_token = if restart_owner { nfs.clone() } else { None };
    let drained = tokio::task::spawn_blocking(move || {
        let result = (|| {
            let generation = pool.drain(remaining(deadline))?;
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
