#![forbid(unsafe_code)]
//! Stateless `gamja-console` (`:8080` HTTP + `:9090` probes/metrics).
//!
//! Zero local disk storage (`pool`/`volume`/`kv`/`filesystem`/`nfs`/`webdav`/`erasure` excluded).
//! Aggregates `ControllerClient::cluster_snapshot()` + `AgentClient::telemetry()`, serves user
//! S3/Files/Registry browsers & resumable uploads over `:7000` mTLS RPCs, and enforces 4-layer
//! guarded administrative operations.

mod admin;
mod auth_ops;
mod autopilot_proxy;
mod autorag_ops;
mod branch_ops;
pub mod config;
mod ops_proxy;
mod projection_ops;
mod provider;
mod registry_view;
mod router;
mod server;
pub(crate) mod shared;
mod table_admin;
mod table_view;
mod uploads;
mod user;
mod user_ops;
mod user_storage;
mod user_table_codec;
mod user_tables_ops;
mod user_volumes_hooks;

pub use config::ConsoleConfig;
pub use server::ConsoleNode;

/// Public Console HTTP wire DTOs and standalone proxies exposed for contract parity tests.
pub mod wire {
    pub use crate::admin::ops::{
        AdminOpExecuteRequest, AdminOpPreviewReply, AdminOpPreviewRequest, ConsoleAdminOp,
    };
    pub use crate::autopilot_proxy::{AutopilotProxy, AutopilotProxyReply};
    pub use crate::autorag_ops::AutoRagReplayReply;
    pub use crate::ops_proxy::ErasureSummaryReply;
    pub use crate::provider::views::{
        AgentCardView, ClusterView, ReplicaGroupView, ReplicaMemberView,
    };
    pub use crate::table_view::models::{
        TableClusterTelemetry, TableMetricsView, TableOverviewView, TablePartitionView,
        TableSecondaryIndexView, TableSparseIndexView,
    };
}

impl gateway_kit::GatewayConfig for ConsoleConfig {
    fn read(path: &std::path::Path) -> model::Result<Self> {
        Self::read(path)
    }

    fn from_env() -> model::Result<Self> {
        Self::from_env()
    }

    fn validate(&self) -> model::Result<()> {
        self.validate()
    }
}

pub(crate) use model::hex::{decode_array as decode_hex, encode as encode_hex};
