//! Node startup orchestration: storage plane, data/replication services, RPC/metrics, and workers.

mod runtime;
mod services;
mod storage;

use super::node::{AgentIdentity, AgentNode, DataPlaneHandles, RuntimeSupervision};
use crate::config::AgentConfig;
use model::Result;
use parking_lot::Mutex;
use std::time::Duration;

impl AgentNode {
    /// Open local storage without implicit formatting, enroll/load mTLS credentials, mount all
    /// owner services onto a single `:7000` multiplexed listener, and start `:9090` probes/metrics.
    pub fn start(config: AgentConfig) -> Result<Self> {
        let mut storage = storage::open_storage_plane(&config)?;
        let (data, mux_services) = services::init_data_services(&config, &storage)?;
        let (repl_shield, mux_services) =
            services::init_replication_and_shield(&config, &storage, &data, mux_services)?;
        let rpc_metrics = runtime::start_rpc_and_metrics(
            &config,
            &mut storage,
            &data,
            &repl_shield,
            mux_services,
        )?;
        let workers = runtime::spawn_background_workers(&config, &storage, &data, &repl_shield)?;

        Ok(Self {
            identity: AgentIdentity {
                node_id: config.identity.node_id,
                pool_id: storage.pool_id,
                replica_id: data.replica_id,
                rpc_addr: rpc_metrics.rpc_addr,
                metrics_addr: rpc_metrics.metrics_addr,
            },
            data: DataPlaneHandles {
                pool: Some(storage.owner),
                microstore_config: storage.microstore_config,
                microstore: storage.microstore_slot,
                microstore_init: Mutex::new(()),
                catalog: Some(data.catalog),
                root_files: storage.root_files,
                block_handle: data.block_handle,
                block_router: data.block_router,
                table_runtime: Some(data.table_runtime),
                table_router: data.table_router,
                quota: data.quota,
                ilm: data.ilm,
                snapshot_scheduler: data.snapshot_scheduler,
                shield: repl_shield.shield,
                replication: repl_shield.replication,
                slab_plane: storage.slab_plane,
            },
            runtime: RuntimeSupervision {
                drain_timeout: Duration::from_secs(config.network.drain_timeout_seconds),
                housekeeping: data.housekeeping,
                maintenance: storage.maintenance,
                tree_state: storage.tree_state,
                telemetry_engine: Some(data.telemetry_engine),
                admin: repl_shield.admin,
                approval_workers: Some(storage.approval_workers),
                server_slot: storage.server_slot,
                metrics: rpc_metrics.metrics,
                bootstrap: storage.bootstrap_handle,
                workers,
            },
        })
    }
}
