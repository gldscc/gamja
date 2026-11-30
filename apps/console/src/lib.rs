#![forbid(unsafe_code)]
//! Stateless `gamja-console` (`:8080` HTTP + `:9090` probes/metrics).
//!
//! Zero local disk storage (`pool`/`volume`/`kv`/`filesystem`/`nfs`/`webdav`/`erasure` excluded).
//! Aggregates `ControllerClient::cluster_snapshot()` + `AgentClient::telemetry()`, serves user
//! S3/Files/Registry browsers & resumable uploads over `:7000` mTLS RPCs, and enforces 4-layer
//! guarded administrative operations.

pub mod admin;
pub mod auth_ops;
pub mod autopilot_proxy;
pub mod autorag_ops;
pub mod branch_ops;
pub mod config;
pub mod console;
pub mod http_router;
pub mod ops_proxy;
pub mod projection_ops;
pub mod provider;
pub mod registry_view;
pub(crate) mod shared;
pub mod table_admin;
pub mod table_view;
pub mod uploads;
pub mod user_autorag;
pub mod user_branches;
pub mod user_ops;
pub mod user_projections;
pub mod user_storage;
pub mod user_storage_ops;
pub mod user_table_codec;
pub mod user_tables_ops;
pub mod user_volumes_hooks;

pub use config::ConsoleConfig;
pub use console::ConsoleNode;

impl transport::GatewayConfig for ConsoleConfig {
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
