//! Function daemon configuration shared by serve and check-config.

use function::{
    aws::validation::MAX_ZIP_BYTES,
    ports::RuntimePolicyConfig,
    runtime::{SANDBOX_RSS_OVERHEAD_MIB, parse_internal_endpoint},
};
use gateway_kit::{
    BaseSpec, BaseView, BaseViewMut, EnvReader, PlaneIsolationLimits, PlaneIsolationLimitsWire,
    default_agent_wait_secs, default_connections, load_env, read_config,
};
use model::{Error, Result, env};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{BootstrapConfig, BootstrapSettings, http_client::EgressPolicy};

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FunctionGatewayConfig {
    pub bind: SocketAddr,
    pub metrics_bind: Option<SocketAddr>,
    pub region: String,
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub max_blocking_workers: usize,
    pub max_body_bytes: usize,
    pub max_payload_bytes: usize,
    pub request_timeout_seconds: u64,
    pub drain_timeout_seconds: u64,
    pub runtime: RuntimeSettings,
    pub egress: EgressSettings,
    pub internal_gateways: InternalGateways,
    /// id-vault (`gamja-id`) `https://host:port` origin that mints and revokes execution-role
    /// STS sessions over cluster mTLS. Unset leaves execution roles unavailable (retriable).
    pub id_vault_url: Option<String>,
    pub auth: auth::OriginAuthFileSettings,
    pub authz: gateway_kit::AuthzSettings,
    pub bootstrap: Option<BootstrapSettings>,
    pub plane_isolation: Option<PlaneIsolationLimitsWire>,
    #[serde(skip)]
    agent_wait_seconds: u64,
    #[serde(skip)]
    pub(crate) config_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeSettings {
    pub max_isolates: usize,
    pub max_async_workers: usize,
    pub max_memory_mb: u32,
    pub max_timeout_seconds: u64,
    pub code_cache_bytes: u64,
    pub invocation_record_ttl_secs: u64,
}

impl Default for RuntimeSettings {
    fn default() -> Self {
        let policy = RuntimePolicyConfig::default();
        Self {
            max_isolates: policy.max_isolates,
            max_async_workers: 2,
            max_memory_mb: policy.max_memory_mb,
            max_timeout_seconds: policy.max_timeout_seconds,
            code_cache_bytes: policy.code_cache_bytes,
            invocation_record_ttl_secs: function::invocations::DEFAULT_INVOCATION_RECORD_TTL_SECS,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EgressSettings {
    pub enabled: bool,
    pub connect_timeout_seconds: u64,
    pub request_timeout_seconds: u64,
    pub max_response_bytes: usize,
}

impl Default for EgressSettings {
    fn default() -> Self {
        let policy = EgressPolicy::default();
        Self {
            enabled: true,
            connect_timeout_seconds: policy.connect_timeout.as_secs(),
            request_timeout_seconds: policy.request_timeout.as_secs(),
            max_response_bytes: policy.max_response_bytes,
        }
    }
}

impl EgressSettings {
    pub fn policy(&self) -> EgressPolicy {
        EgressPolicy {
            connect_timeout: Duration::from_secs(self.connect_timeout_seconds),
            request_timeout: Duration::from_secs(self.request_timeout_seconds),
            max_response_bytes: self.max_response_bytes,
            ..EgressPolicy::default()
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InternalGateways {
    pub s3_endpoint: Option<String>,
    pub sqs_endpoint: Option<String>,
    pub table_endpoint: Option<String>,
}

impl Default for FunctionGatewayConfig {
    fn default() -> Self {
        let policy = RuntimePolicyConfig::default();
        Self {
            bind: SocketAddr::from(([0, 0, 0, 0], 8087)),
            metrics_bind: Some(SocketAddr::from(([0, 0, 0, 0], 9090))),
            region: "us-east-1".into(),
            max_connections: default_connections(),
            max_active_requests: 32,
            max_blocking_workers: 16,
            max_body_bytes: policy.max_body_bytes,
            max_payload_bytes: policy.max_payload_bytes,
            request_timeout_seconds: 65,
            drain_timeout_seconds: 70,
            runtime: RuntimeSettings::default(),
            egress: EgressSettings::default(),
            internal_gateways: InternalGateways::default(),
            id_vault_url: None,
            auth: Default::default(),
            authz: Default::default(),
            bootstrap: None,
            plane_isolation: None,
            agent_wait_seconds: default_agent_wait_secs(),
            config_dir: None,
        }
    }
}

impl FunctionGatewayConfig {
    /// Resolve effective two-phase CP/DP [`PlaneIsolationLimits`].
    #[must_use]
    pub fn effective_plane_isolation(&self) -> PlaneIsolationLimits {
        self.plane_isolation
            .unwrap_or_default()
            .into_limits(self.max_active_requests)
    }

    pub fn effective_async_workers(&self) -> usize {
        self.runtime
            .max_async_workers
            .min(self.runtime.max_isolates)
            .max(1)
    }

    pub fn runtime_policy(&self) -> RuntimePolicyConfig {
        RuntimePolicyConfig {
            max_isolates: self.runtime.max_isolates,
            max_memory_mb: self.runtime.max_memory_mb,
            max_timeout_seconds: self.runtime.max_timeout_seconds,
            code_cache_bytes: self.runtime.code_cache_bytes,
            egress_enabled: self.egress.enabled,
            max_payload_bytes: self.max_payload_bytes,
            max_body_bytes: self.max_body_bytes,
        }
    }

    fn base(&self) -> BaseView<'_> {
        BaseView {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.as_ref(),
        }
    }

    pub(crate) const fn agent_wait_seconds(&self) -> u64 {
        self.agent_wait_seconds
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base()
            .build_bootstrap_config(BaseSpec::FUNCTION.service_name)
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::FUNCTION,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::FUNCTION.invalid_toml_err.into()))
            },
            |base, cfg| {
                cfg.authz.resolve_paths(base);
                cfg.config_dir = Some(base.to_owned());
            },
            |cfg| cfg.apply_env_with(|key| std::env::var(key).ok()),
            Self::validate,
        )
    }

    pub fn from_env() -> Result<Self> {
        load_env(
            |key| std::env::var(key).ok(),
            Self::apply_env_with,
            Self::validate,
        )
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        BaseViewMut {
            bind: &mut self.bind,
            metrics_bind: &mut self.metrics_bind,
            drain_timeout_seconds: &mut self.drain_timeout_seconds,
            agent_wait_seconds: &mut self.agent_wait_seconds,
            bootstrap: &mut self.bootstrap,
        }
        .apply_env(&env, &BaseSpec::FUNCTION)?;
        env.set_str(env::FUNCTION_REGION, &mut self.region);
        env.set_parsed(
            env::FUNCTION_MAX_CONNECTIONS,
            &mut self.max_connections,
            "invalid Function max_connections",
        )?;
        env.set_opt_str(
            env::FUNCTION_S3_ENDPOINT,
            &mut self.internal_gateways.s3_endpoint,
        );
        env.set_opt_str(
            env::FUNCTION_SQS_ENDPOINT,
            &mut self.internal_gateways.sqs_endpoint,
        );
        env.set_opt_str(
            env::FUNCTION_TABLE_ENDPOINT,
            &mut self.internal_gateways.table_endpoint,
        );
        env.set_opt_str(env::ID_VAULT_URL, &mut self.id_vault_url);
        self.authz.apply_env(&env)?;
        env.apply_plane_isolation(&mut self.plane_isolation)?;
        env.apply_edge_origin_env(
            &[env::PUBLIC_ORIGIN],
            &mut self.auth.public_origin,
            &mut self.auth.allow_insecure_loopback,
            &self.auth.trusted_proxy_ips,
            &self.auth.trusted_proxy_cidrs,
        )
    }

    pub(crate) fn validate_container_memory(&self, limit_bytes: Option<u64>) -> Result<()> {
        const MIB: u64 = 1 << 20;
        // Covers the gateway, the default code cache and the shared request body budget.
        const GATEWAY_RESERVE_MIB: u64 = 512;

        let Some(limit_bytes) = limit_bytes else {
            return Ok(());
        };
        let cache_excess_mib = self
            .runtime
            .code_cache_bytes
            .saturating_sub(RuntimePolicyConfig::default().code_cache_bytes)
            .div_ceil(MIB);
        let worker_mib = u64::from(self.runtime.max_memory_mb)
            + SANDBOX_RSS_OVERHEAD_MIB as u64
            + (MAX_ZIP_BYTES as u64).div_ceil(MIB);
        let required_mib =
            self.runtime.max_isolates as u64 * worker_mib + GATEWAY_RESERVE_MIB + cache_excess_mib;
        if limit_bytes / MIB < required_mib {
            return Err(Error::InvalidArgument(format!(
                "gw-function cgroup memory limit is {} MiB; requires at least {required_mib} MiB for runtime.max_isolates, runtime.max_memory_mb and runtime.code_cache_bytes",
                limit_bytes / MIB,
            ).into()));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.base().validate(&BaseSpec::FUNCTION)?;
        self.authz.validate()?;
        self.auth.to_auth_config()?;
        self.runtime_policy().validate()?;
        if self.runtime.max_isolates >= self.max_blocking_workers {
            return Err(Error::InvalidArgument(
                "runtime.max_isolates must be less than max_blocking_workers".into(),
            ));
        }
        if !(1..=256).contains(&self.runtime.max_async_workers) {
            return Err(Error::InvalidArgument(
                "runtime.max_async_workers must be between 1 and 256".into(),
            ));
        }
        if self.region.is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        if !(1..=512).contains(&self.max_connections)
            || !(1..=512).contains(&self.max_active_requests)
            || !(1..=128).contains(&self.max_blocking_workers)
            || self.max_payload_bytes > self.max_body_bytes
            || !(self.runtime.max_timeout_seconds..=598).contains(&self.request_timeout_seconds)
            || self.drain_timeout_seconds < self.request_timeout_seconds + 2
            || !(1..=60).contains(&self.egress.connect_timeout_seconds)
            || !(1..=598).contains(&self.egress.request_timeout_seconds)
            || !(1024..=67_108_864).contains(&self.egress.max_response_bytes)
        {
            return Err(Error::InvalidArgument(
                BaseSpec::FUNCTION.invalid_limits_err.into(),
            ));
        }
        for url in [
            &self.internal_gateways.s3_endpoint,
            &self.internal_gateways.sqs_endpoint,
            &self.internal_gateways.table_endpoint,
        ]
        .into_iter()
        .flatten()
        {
            parse_internal_endpoint(url)
                .map_err(|e| Error::InvalidArgument(e.detail().to_owned().into()))?;
        }
        if let Some(url) = &self.id_vault_url {
            gateway_kit::http::IdVaultStsClient::validate_endpoint(url)?;
        }
        self.effective_plane_isolation()
            .validate(BaseSpec::FUNCTION.invalid_limits_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::FunctionGatewayConfig;

    #[test]
    fn id_vault_url_must_be_an_https_origin() {
        let mut config = FunctionGatewayConfig::default();
        for valid in ["https://gamja-id:8084", "https://gamja-id:8084/"] {
            config.id_vault_url = Some(valid.into());
            assert!(config.validate().is_ok(), "{valid} rejected");
        }
        for invalid in [
            "http://gamja-id:8084",
            "https://gamja-id:8084/v1",
            "gamja-id:8084",
            "",
        ] {
            config.id_vault_url = Some(invalid.into());
            assert!(config.validate().is_err(), "{invalid} accepted");
        }
    }

    #[test]
    fn container_memory_covers_workers_gateway_and_cache() {
        const MIB: u64 = 1 << 20;
        let mut config = FunctionGatewayConfig::default();
        assert!(config.validate_container_memory(None).is_ok());
        assert!(config.validate_container_memory(Some(2248 * MIB)).is_ok());
        let Err(error) = config.validate_container_memory(Some(2248 * MIB - 1)) else {
            panic!("undersized cgroup limit was accepted");
        };
        assert!(error.to_string().contains("requires at least 2248 MiB"));

        config.runtime.code_cache_bytes += MIB + 1;
        assert!(config.validate_container_memory(Some(2249 * MIB)).is_err());
        assert!(config.validate_container_memory(Some(2250 * MIB)).is_ok());
    }

    #[test]
    fn runtime_leaves_a_blocking_worker_available() {
        let mut config = FunctionGatewayConfig::default();
        assert!(config.validate().is_ok());
        config.runtime.max_isolates = config.max_blocking_workers;
        let Err(error) = config.validate() else {
            panic!("equal isolate and blocking worker limits were accepted");
        };
        assert!(
            error
                .to_string()
                .contains("runtime.max_isolates must be less than max_blocking_workers")
        );
    }
}
