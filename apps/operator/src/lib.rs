//! `gamja-operator` Kubernetes operator binary skeleton.
//!
//! Provides the kube-rs runtime, `coordination.k8s.io/v1` Lease leader election,
//! `:8080` `/healthz`, `/readyz`, and `/metrics` endpoints, and per-namespace
//! `TokenRequest` -> STS `WebIdentityProvider` credential management.
#![forbid(unsafe_code)]

pub mod config;
pub mod identity;
pub mod leader;
pub mod metrics;
pub mod runtime;
pub mod server;

pub use config::OperatorConfig;
pub use identity::{
    IDLE_EVICTION_SECS, IdentityError, NamespaceCredentials, OPERATOR_SERVICE_ACCOUNT,
    TOKEN_EXPIRATION_SECONDS,
};
pub use leader::{ElectionState, LeaderElectionConfig, LeaseElector};
pub use metrics::OperatorMetrics;
pub use runtime::{ControllerContext, ControllerSpec, OperatorRuntime};

use gateway_kit::CliSpec;
use model::{Error, Result};
use std::ffi::OsString;
use transport::http_client::{HttpClient, HttpClientConfig};

const USAGE: &str = "Usage:
  gamja-operator serve [config.toml]
  gamja-operator check-config [config.toml]
  gamja-operator probe <http://127.0.0.1:8080/readyz|healthz>

Gamja Kubernetes operator (kube-rs runtime, Lease leader election, per-namespace Web-Identity STS).";

const CLI_SPEC: CliSpec = CliSpec::new("gamja-operator", USAGE)
    .with_subcommand_usages(
        "usage: gamja-operator serve [config.toml]",
        "usage: gamja-operator check-config [config.toml]",
        "usage: gamja-operator probe <http://127.0.0.1:8080/readyz|healthz>",
    )
    .with_help_on_empty(true);

/// Execute the `gamja-operator` CLI (`serve` | `check-config` | `probe`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(&CLI_SPEC, args, serve_blocking)
}

fn serve_blocking(config: OperatorConfig) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let client = kube::Client::try_default().await.map_err(|err| {
            Error::backend_message(format!("failed to initialize Kubernetes client: {err}"))
        })?;
        let http_client = HttpClient::new(HttpClientConfig::default())?;
        let runtime = OperatorRuntime::new(client, config, http_client);
        runtime.run(Vec::new()).await
    })
}
