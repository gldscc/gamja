//! Live daemon control loop, metrics/replication queries, and sequential drain/maintenance shutdown.

use super::{
    ControlReply, ControlRequest, Settings, control, lifecycle, object_gateway, operation,
    startup::StartedDaemon,
};
use model::{Error, Result};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

struct ShutdownTrigger {
    operation_record: Option<operation::Record>,
    restart_owner: bool,
    drain_reply: Option<oneshot::Sender<ControlReply>>,
    planned: bool,
    save_handoff: bool,
    failure: Option<Error>,
}

pub(super) async fn run_and_drain(settings: &Settings, mut daemon: StartedDaemon) -> Result<bool> {
    let trigger = run_control_loop(settings, &mut daemon).await?;
    drain_and_finish(settings, daemon, trigger).await
}

async fn run_control_loop(
    settings: &Settings,
    daemon: &mut StartedDaemon,
) -> Result<ShutdownTrigger> {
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

    loop {
        tokio::select! {
            _ = async { daemon.owner_watch.as_mut().expect("owner health watcher").tick().await }, if daemon.owner_watch.is_some() => {
                if let Some(relocation) = &daemon.block_relocation {
                    relocation.expire_idle();
                }
                if [&daemon.object_owner, &daemon.block_owner].iter().any(|owner| owner.as_ref().is_some_and(transport::ServerHandle::is_finished)) {
                    capture(&mut failure, Err(Error::ResourceExhausted("native owner RPC stopped".into())));
                    break;
                }
                if daemon.replication_handle.as_ref().is_some_and(lifecycle::ReplicationHandle::is_server_finished) {
                    capture(&mut failure, Err(Error::ResourceExhausted("native replication RPC stopped".into())));
                    break;
                }
                if daemon.approval_workers.has_failed() {
                    capture(&mut failure, Err(Error::OutcomeUnknown("shared approval worker stopped; reopen the Store".into())));
                    break;
                }
            },
            signal = tokio::signal::ctrl_c() => {
                if signal.is_err() {
                    failure = Some(Error::ResourceExhausted("shutdown signal listener failed".into()));
                }
                break;
            },
            _ = terminate.recv() => break,
            _ = &mut daemon.s3_exited, if daemon.s3_task.is_some() => {
                failure = Some(Error::ResourceExhausted("S3 listener stopped unexpectedly".into()));
                break;
            },
            _ = &mut daemon.registry_exited, if daemon.registry_task.is_some() => {
                failure = Some(Error::ResourceExhausted("registry listener stopped unexpectedly".into()));
                break;
            },
            prepared = async { (&mut pending_route.as_mut().expect("pending route").0).await }, if pending_route.is_some() => {
                let (_, reply) = pending_route.take().expect("pending route");
                if reply.is_closed() {
                    continue;
                }
                let result = match prepared {
                    Ok(Ok(prepared)) => daemon.gateway_publisher.as_mut().expect("route publisher")
                        .publish(daemon.catalog.clone(), daemon.pool.clone(), prepared).await,
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(Error::ResourceExhausted("object route probe worker stopped".into())),
                };
                let _ = reply.send(daemon.endpoints.route_reply(control::hex(&daemon.pool.id()), result));
            },
            command = daemon.incoming.recv() => {
                let Some(command) = command else {
                    failure = Some(Error::ResourceExhausted("native control channel closed".into()));
                    break;
                };
                match command.request {
                    ControlRequest::RetireObjectEndpoint { address } => {
                        if command.reply.is_closed() {
                            continue;
                        }
                        let result = match &daemon.gateway_publisher {
                            Some(_) if pending_route.is_some() => Err(Error::ResourceExhausted("object route probe is already in progress".into())),
                            Some(publisher) => publisher.retire(daemon.pool.clone(), address).await,
                            None => Err(Error::InvalidArgument("gateway object routing is not configured")),
                        };
                        let _ = command.reply.send(daemon.endpoints.route_reply(control::hex(&daemon.pool.id()), result));
                    },
                    request @ (ControlRequest::PublishObjectOwner(_) | ControlRequest::EnrollObjectBucket(_) | ControlRequest::ActivateObjectRange { .. }) => {
                        if command.reply.is_closed() {
                            continue;
                        }
                        let result = match &daemon.gateway_publisher {
                            Some(_) if pending_route.is_some() => Err(Error::ResourceExhausted("object route probe is already in progress".into())),
                            Some(publisher) => publisher.begin(request),
                            None => Err(Error::InvalidArgument("gateway object routing is not configured")),
                        };
                        match result {
                            Ok(probe) => pending_route = Some((probe, command.reply)),
                            Err(error) => {
                                let _ = command.reply.send(daemon.endpoints.route_reply(control::hex(&daemon.pool.id()), Err(error)));
                            }
                        }
                    },
                    request @ (ControlRequest::Status | ControlRequest::NfsPairing | ControlRequest::NfsBatching | ControlRequest::FrameReads | ControlRequest::CommitMetrics { .. }) => {
                        let reply = handle_status_request(daemon, request).await?;
                        let _ = command.reply.send(reply);
                    },
                    ControlRequest::ReplicationStatus => {
                        let controller = match daemon
                            .replication_handle
                            .as_ref()
                            .ok_or(Error::InvalidArgument("replication is not configured"))
                            .and_then(lifecycle::ReplicationHandle::controller)
                        {
                            Ok(controller) => controller,
                            Err(error) => {
                                let _ = command.reply.send(daemon.endpoints.route_reply(control::hex(&daemon.pool.id()), Err(error)));
                                continue;
                            }
                        };
                        let store = daemon.pool.raw_store();
                        let result = tokio::task::spawn_blocking(move || {
                            Ok::<_, Error>((store.generation()?, controller.status()?))
                        })
                        .await
                        .map_err(|_| Error::ResourceExhausted("replication status worker failed".into()))
                        .and_then(|inner| inner);
                        let group = control::hex(&daemon.pool.id());
                        let reply = match result {
                            Ok((generation, status)) => {
                                let mut reply = daemon.endpoints.reply(true, "serving", group, generation);
                                reply.replication = Some(status);
                                reply
                            }
                            Err(error) => daemon.endpoints.route_reply(group, Err(error)),
                        };
                        let _ = command.reply.send(reply);
                    },
                    ControlRequest::TriggerReconcile => {
                        let controller = match daemon
                            .replication_handle
                            .as_ref()
                            .ok_or(Error::InvalidArgument("replication is not configured"))
                            .and_then(lifecycle::ReplicationHandle::controller)
                        {
                            Ok(controller) => controller,
                            Err(error) => {
                                let _ = command.reply.send(daemon.endpoints.route_reply(control::hex(&daemon.pool.id()), Err(error)));
                                continue;
                            }
                        };
                        let store = daemon.pool.raw_store();
                        let result = tokio::task::spawn_blocking(move || {
                            let report = controller.trigger_reconcile()?;
                            Ok::<_, Error>((store.generation()?, report))
                        })
                        .await
                        .map_err(|_| Error::ResourceExhausted("reconcile worker failed".into()))
                        .and_then(|inner| inner);
                        let group = control::hex(&daemon.pool.id());
                        let reply = match result {
                            Ok((generation, report)) => {
                                let mut reply = daemon.endpoints.reply(true, "serving", group, generation);
                                reply.reconcile = Some(report);
                                reply
                            }
                            Err(error) => daemon.endpoints.route_reply(group, Err(error)),
                        };
                        let _ = command.reply.send(reply);
                    },
                    ControlRequest::SealSegment { segment, source, scheme } => {
                        let controller = match daemon
                            .replication_handle
                            .as_ref()
                            .ok_or(Error::InvalidArgument("replication is not configured"))
                            .and_then(lifecycle::ReplicationHandle::controller)
                        {
                            Ok(controller) => controller,
                            Err(error) => {
                                let _ = command.reply.send(daemon.endpoints.route_reply(control::hex(&daemon.pool.id()), Err(error)));
                                continue;
                            }
                        };
                        let store = daemon.pool.raw_store();
                        let result = tokio::task::spawn_blocking(move || {
                            let manifest = controller.seal_segment(segment, &source, scheme)?;
                            Ok::<_, Error>((store.generation()?, manifest))
                        })
                        .await
                        .map_err(|_| Error::ResourceExhausted("seal segment worker failed".into()))
                        .and_then(|inner| inner);
                        let group = control::hex(&daemon.pool.id());
                        let reply = match result {
                            Ok((generation, manifest)) => {
                                let mut reply = daemon.endpoints.reply(true, "serving", group, generation);
                                reply.stripe_manifest = Some(manifest);
                                reply
                            }
                            Err(error) => daemon.endpoints.route_reply(group, Err(error)),
                        };
                        let _ = command.reply.send(reply);
                    },
                    request @ (ControlRequest::Restart | ControlRequest::ReplaceDevice { .. } | ControlRequest::RemoveDevice { .. }) => {
                        match operation::begin(settings, daemon.pool.pool(), request) {
                            Ok(record) => operation_record = Some(record),
                            Err(error) => {
                                let _ = command.reply.send(daemon.endpoints.route_reply(control::hex(&daemon.pool.id()), Err(error)));
                                continue;
                            }
                        }
                        restart_owner = true;
                        planned = settings.nfs.is_some();
                        drain_reply = Some(command.reply);
                        break;
                    },
                    ControlRequest::Drain | ControlRequest::Handoff | ControlRequest::HandoffToFile => {
                        planned = matches!(command.request, ControlRequest::Handoff | ControlRequest::HandoffToFile);
                        save_handoff = matches!(command.request, ControlRequest::HandoffToFile);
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
        let _ = reply.send(
            daemon
                .endpoints
                .route_reply(control::hex(&daemon.pool.id()), Err(error)),
        );
    }

    Ok(ShutdownTrigger {
        operation_record,
        restart_owner,
        drain_reply,
        planned,
        save_handoff,
        failure,
    })
}

async fn handle_status_request(
    daemon: &StartedDaemon,
    request: ControlRequest,
) -> Result<ControlReply> {
    let store = daemon.pool.raw_store();
    let metrics_phase = match request {
        ControlRequest::CommitMetrics { phase } => Some(phase),
        _ => None,
    };
    let credits = metrics_phase.and(daemon.credits.clone());
    let block_cold = metrics_phase.and_then(|_| {
        daemon
            .block_metrics
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .and_then(|owner| owner.cold_stats())
    });
    let primary_pending = metrics_phase.and_then(|_| daemon.pool.runtime().pending_status().ok());
    let block_store = metrics_phase.and_then(|_| {
        daemon
            .block_pool
            .as_ref()
            .map(|owner| (owner.raw_store(), owner.runtime().pending_status().ok()))
    });
    let nfs_store = metrics_phase.and_then(|_| {
        daemon
            .nfs_pool
            .as_ref()
            .map(|owner| (owner.raw_store(), owner.runtime().pending_status().ok()))
    });
    let object_stores: Vec<_> = if metrics_phase.is_some() {
        daemon
            .object_pools
            .iter()
            .map(|(shard, owner)| (shard.0, owner.raw_store()))
            .collect()
    } else {
        Vec::new()
    };
    let (generation, commit_metrics) = tokio::task::spawn_blocking(move || {
        let metrics = metrics_phase
            .map(|phase| {
                let mut metrics =
                    control::CommitMetricsStatus::snapshot(store.telemetry().commit, phase);
                metrics.record_coordination(
                    &store,
                    credits.as_deref(),
                    block_cold,
                    primary_pending,
                )?;
                if let Some((block_store, pending)) = &block_store {
                    let mut block = control::CommitMetricsStatus::snapshot(
                        block_store.telemetry().commit,
                        phase,
                    );
                    block.record_coordination(block_store, None, None, *pending)?;
                    metrics.block_store = Some(Box::new(block));
                }
                if let Some((nfs_store, pending)) = &nfs_store {
                    let mut files =
                        control::CommitMetricsStatus::snapshot(nfs_store.telemetry().commit, phase);
                    files.record_coordination(nfs_store, None, None, *pending)?;
                    metrics.nfs_store = Some(Box::new(files));
                }
                for (shard, object_store) in &object_stores {
                    metrics
                        .object_stores
                        .insert(*shard, control::ObjectStoreMetrics::snapshot(object_store));
                }
                Ok::<_, Error>(metrics)
            })
            .transpose()?;
        Ok::<_, Error>((store.generation()?, metrics))
    })
    .await
    .map_err(|_| Error::ResourceExhausted("status worker failed".into()))??;

    let mut reply =
        daemon
            .endpoints
            .reply(true, "serving", control::hex(&daemon.pool.id()), generation);
    reply.nfs_pairing = if matches!(request, ControlRequest::NfsPairing) {
        daemon.nfs.as_ref().map(|server| server.pair_stats().into())
    } else {
        None
    };
    reply.nfs_batching = if matches!(request, ControlRequest::NfsBatching) {
        daemon
            .nfs
            .as_ref()
            .map(|server| server.batch_stats().into())
    } else {
        None
    };
    reply.commit_metrics = commit_metrics;
    reply.frame_reads = if matches!(request, ControlRequest::FrameReads) {
        Some(daemon.pool.pool().blob().frame_read_stats().into())
    } else {
        None
    };
    Ok(reply)
}

async fn drain_and_finish(
    settings: &Settings,
    daemon: StartedDaemon,
    trigger: ShutdownTrigger,
) -> Result<bool> {
    let StartedDaemon {
        pool,
        block_pool,
        nfs_pool,
        object_pools,
        files,
        credits: _,
        mut replication_handle,
        mut approval_workers,
        catalog,
        health,
        incoming: _,
        console,
        gateway_publisher: _,
        web_gateway,
        authority,
        mut gateway,
        mut registry_gateway,
        nfs,
        auth_server,
        stop,
        s3_exited: _,
        mut s3_task,
        registry_exited: _,
        mut registry_task,
        object_owner,
        block_owner,
        block_handle,
        block_metrics,
        block_relocation,
        owner_watch: _,
        maintenance,
        administration,
        endpoints: _,
    } = daemon;
    let ShutdownTrigger {
        operation_record,
        restart_owner,
        drain_reply,
        planned,
        save_handoff,
        mut failure,
    } = trigger;

    let deadline = Instant::now() + Duration::from_secs(settings.drain_timeout_seconds);
    catalog.suspend_reclamation();
    if let Some(health) = &health {
        health.ready(false);
    }
    if let Some(files) = &files {
        files.suspend_reclamation();
    }
    let _ = stop.send(true);
    // Clean replication drain stage 1: stop SelfHealer, then drain replication RPC server.
    if let Some(mut repl) = replication_handle.take() {
        match tokio::task::spawn_blocking(move || {
            let result = repl.stop_ingress();
            (repl, result)
        })
        .await
        {
            Ok((repl, result)) => {
                replication_handle = Some(repl);
                capture(&mut failure, result);
            }
            Err(_) => capture(
                &mut failure,
                Err(Error::ResourceExhausted(
                    "replication ingress shutdown failed".into(),
                )),
            ),
        }
    }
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
    drop(block_metrics);
    drop(block_handle);
    drop(console);
    drop(authority);
    drop(files);
    drop(catalog);
    match tokio::task::spawn_blocking(move || approval_workers.shutdown()).await {
        Ok(result) => capture(&mut failure, result),
        Err(_) => capture(
            &mut failure,
            Err(Error::ResourceExhausted(
                "shared approval worker shutdown failed".into(),
            )),
        ),
    }
    // Clean replication drain stage 2: shut down QuorumCoordinator peer threads and release
    // all remaining Arc<Runtime> / Arc<Store> handles before Owner::drain_arc_for_maintenance.
    if let Some(repl) = replication_handle.take() {
        match tokio::task::spawn_blocking(move || repl.shutdown_coordinator()).await {
            Ok(result) => capture(&mut failure, result),
            Err(_) => capture(
                &mut failure,
                Err(Error::ResourceExhausted(
                    "replication coordinator shutdown failed".into(),
                )),
            ),
        }
    }
    let group = control::hex(&pool.id());
    let maintenance_allowed = failure.is_none();
    let maintenance_settings = settings.console.clone();
    let maintenance_socket = settings.control_socket.clone();
    let automatic_token = if restart_owner { nfs.clone() } else { None };
    let drained = tokio::task::spawn_blocking(move || {
        let mut owner_failure = None;
        for owner in block_pool
            .into_iter()
            .chain(nfs_pool)
            .chain(object_pools.into_values())
        {
            capture(
                &mut owner_failure,
                owner.drain_for_maintenance(remaining(deadline)).map(|_| ()),
            );
        }
        let primary_store = pool.raw_store();
        let result = (|| {
            let drained =
                pool::approval::Owner::drain_arc_for_maintenance(pool, remaining(deadline))?;
            let generation = drained.generation();
            if let Some(error) = owner_failure {
                drop(drained);
                return Err(error);
            }
            if Instant::now() > deadline {
                drop(drained);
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
                        drained.pool(),
                        &mut record,
                    )?;
                    drained.pool().raw_store().generation()
                })();
                if let Err(error) = &result {
                    record.phase = "failed".into();
                    record.error = Some(error.to_string().chars().take(512).collect());
                    let _ = operation::write(&maintenance_socket, &record);
                }
                drop(drained);
                return result;
            }
            drop(drained);
            Ok(generation)
        })();
        let fallback = if result.is_err() {
            primary_store.generation()
        } else {
            Ok(0)
        };
        drop(primary_store);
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
            replication_rpc: None,
            replication: None,
            reconcile: None,
            stripe_manifest: None,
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
