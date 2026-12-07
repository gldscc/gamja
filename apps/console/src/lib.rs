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
pub mod console_http;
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
pub mod user_storage;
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

#[cfg(test)]
pub(crate) mod test_mtls {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::OnceLock;
    use transport::{AgentPoolConfig, MultiplexServices, ServerConfig, ServerHandle};

    pub(crate) struct TestMtls {
        pub ca: Vec<u8>,
        pub srv_cert: Vec<u8>,
        pub srv_key: Vec<u8>,
        pub cli_cert: Vec<u8>,
        pub cli_key: Vec<u8>,
    }

    impl TestMtls {
        pub(crate) fn pool_cfg(&self) -> AgentPoolConfig {
            AgentPoolConfig::mtls(&self.ca, &self.cli_cert, &self.cli_key).unwrap()
        }

        pub(crate) fn serve(&self, svcs: MultiplexServices) -> model::Result<ServerHandle> {
            transport::start_multiplex_tls(
                ServerConfig::mtls(std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                svcs,
                &self.srv_cert,
                &self.srv_key,
                &self.ca,
            )
        }
    }

    pub(crate) fn get() -> &'static TestMtls {
        static PKI: OnceLock<TestMtls> = OnceLock::new();
        PKI.get_or_init(|| {
            let now = pki::now_secs();
            let (mat, ca) = pki::CaAuthority::generate("console-unit-test", now).unwrap();
            let dns = ["localhost".to_owned()];
            let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
            let issue = |serial: u64, role: pki::PeerRole, node_id: &str| {
                let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec()).unwrap();
                let signed = ca
                    .sign_leaf(&pki::LeafCertSpec {
                        serial,
                        role,
                        node_id,
                        dns_names: &dns,
                        ip_addrs: &ips,
                        pubkey_sec1: &kp.pubkey_sec1,
                        now_unix_secs: now,
                        ttl_secs: 3600,
                    })
                    .unwrap();
                (signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec())
            };
            let (srv_cert, srv_key) = issue(10, pki::PeerRole::Agent, "agent-1");
            let (cli_cert, cli_key) = issue(11, pki::PeerRole::Console, "console-1");
            TestMtls {
                ca: mat.cert_pem.into_bytes(),
                srv_cert,
                srv_key,
                cli_cert,
                cli_key,
            }
        })
    }
}
