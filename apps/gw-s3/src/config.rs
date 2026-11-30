//! Configuration for stateless `gamja-gw-s3` (TOML + environment overrides).

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::{
    BootstrapConfig, DEFAULT_CONFIG_BYTES, EnvReader, default_agent_wait_secs, default_connections,
    default_drain_secs, default_metrics_bind, default_spool_bytes, default_stream_bytes,
    default_stream_count, default_timeout_secs, default_true, default_workers, loopback_addr,
    read_bounded_utf8_config, resolve_relative_path, split_csv_entries,
    validate_distinct_metrics_port,
};

const fn default_bind() -> SocketAddr {
    loopback_addr(9000)
}
fn default_work_dir() -> PathBuf {
    std::env::temp_dir().join("gamja-gw-s3-spool")
}
const fn default_active_requests() -> usize {
    16
}
const fn default_object_bytes() -> u64 {
    5 * 1024 * 1024 * 1024
}
const fn default_multipart_uploads() -> usize {
    1024
}
const fn default_multipart_ttl_secs() -> u64 {
    3600
}

/// Optional static SigV4 credential for direct/dev setups (in addition to `auth::Authority`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaticCredential {
    pub access_key: String,
    pub secret_key: String,
    pub buckets: Vec<String>,
    #[serde(default = "default_true")]
    pub read: bool,
    #[serde(default = "default_true")]
    pub write: bool,
}

/// Optional TOML bootstrap block (env `GAMJA_CONTROLLER` / `GAMJA_AGENT` takes precedence).
pub type BootstrapSettings = transport::BootstrapSettings;

/// Minimal authority settings so `gamja-gw-s3` can verify STS/OIDC/local-admin credentials
/// stored in `gamja-agent`'s shared `identity` namespace.
pub type AuthSettings = auth::OriginAuthFileSettings;

/// Top-level configuration for `gamja-gw-s3`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct S3GatewayConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_work_dir")]
    pub work_directory: PathBuf,
    #[serde(default)]
    pub buckets: BTreeMap<String, u64>,
    #[serde(default)]
    pub static_credentials: Vec<StaticCredential>,
    #[serde(default = "default_true")]
    pub use_identity_authority: bool,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_active_requests")]
    pub max_active_requests: usize,
    #[serde(default = "default_workers")]
    pub storage_workers: usize,
    #[serde(default = "default_workers")]
    pub read_workers: usize,
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    #[serde(default = "default_stream_bytes")]
    pub stream_buffer_bytes: usize,
    #[serde(default = "default_stream_count")]
    pub stream_buffer_count: usize,
    #[serde(default = "default_object_bytes")]
    pub max_object_bytes: u64,
    #[serde(default = "default_spool_bytes")]
    pub max_spool_bytes: u64,
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_multipart_uploads")]
    pub max_multipart_uploads: usize,
    #[serde(default = "default_multipart_ttl_secs")]
    pub multipart_ttl_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
}

impl Default for S3GatewayConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            metrics_bind: default_metrics_bind(),
            work_directory: default_work_dir(),
            buckets: BTreeMap::new(),
            static_credentials: Vec::new(),
            use_identity_authority: true,
            auth: AuthSettings::default(),
            bootstrap: None,
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            storage_workers: default_workers(),
            read_workers: default_workers(),
            max_blocking_workers: default_workers(),
            io_worker_threads: None,
            stream_buffer_bytes: default_stream_bytes(),
            stream_buffer_count: default_stream_count(),
            max_object_bytes: default_object_bytes(),
            max_spool_bytes: default_spool_bytes(),
            request_timeout_seconds: default_timeout_secs(),
            drain_timeout_seconds: default_drain_secs(),
            max_multipart_uploads: default_multipart_uploads(),
            multipart_ttl_seconds: default_multipart_ttl_secs(),
            agent_wait_seconds: default_agent_wait_secs(),
        }
    }
}

impl S3GatewayConfig {
    pub fn read(path: &Path) -> Result<Self> {
        let text = read_bounded_utf8_config(
            path,
            DEFAULT_CONFIG_BYTES,
            "gamja-gw-s3 config exceeds 128 KiB",
            "gamja-gw-s3 config must be UTF-8",
        )?;
        let mut cfg: Self = toml::from_str(&text)
            .map_err(|_| Error::InvalidArgument("invalid gamja-gw-s3 TOML config"))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        resolve_relative_path(base, &mut cfg.work_directory);
        cfg.apply_env_with(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut cfg = Self::default();
        cfg.apply_env_with(get)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        env.set_parsed("GAMJA_S3_BIND", &mut self.bind, "invalid GAMJA_S3_BIND")?;
        env.set_metrics_bind(&mut self.metrics_bind)?;
        env.set_path("GAMJA_S3_WORK_DIR", &mut self.work_directory);
        env.apply_origin_security_env(
            &["GAMJA_PUBLIC_ORIGIN"],
            &mut self.auth.public_origin,
            &mut self.auth.allow_insecure_loopback,
            &mut self.auth.trusted_proxy_ips,
            &mut self.auth.trusted_proxy_cidrs,
        )?;
        env.set_parsed(
            "GAMJA_S3_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_S3_MAX_CONNECTIONS",
        )?;
        env.insert_u64_map(
            "GAMJA_S3_BUCKETS",
            &mut self.buckets,
            "GAMJA_S3_BUCKETS entries must be <name>=<dataset_id>",
            "invalid bucket dataset id",
        )?;
        env.apply_drain_and_agent_wait(
            &mut self.drain_timeout_seconds,
            &mut self.agent_wait_seconds,
        )?;
        env.set_bool("GAMJA_S3_USE_IDENTITY", &mut self.use_identity_authority)?;
        if let (Some(ak), Some(sk)) = (
            env.get("GAMJA_S3_ACCESS_KEY"),
            env.get("GAMJA_S3_SECRET_KEY"),
        ) {
            let buckets = env
                .get("GAMJA_S3_STATIC_BUCKETS")
                .map(|b| split_csv_entries(&b))
                .unwrap_or_default();
            self.static_credentials.push(StaticCredential {
                access_key: ak,
                secret_key: sk,
                buckets,
                read: true,
                write: true,
            });
        }
        env.apply_bootstrap_settings(&mut self.bootstrap)
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        BootstrapSettings::resolve(self.bootstrap.as_ref(), "gamja-gw-s3")
    }

    pub fn validate(&self) -> Result<()> {
        if self.use_identity_authority {
            self.auth.to_auth_config()?;
        }
        if !self.use_identity_authority && self.static_credentials.is_empty() {
            return Err(Error::InvalidArgument(
                "gamja-gw-s3 requires use_identity_authority or at least one static_credential",
            ));
        }
        if self.max_connections == 0
            || self.max_connections > 256
            || self.max_active_requests == 0
            || self.max_active_requests > 64
            || self.storage_workers == 0
            || self.storage_workers > 64
            || self.read_workers == 0
            || self.read_workers > 64
            || self.max_blocking_workers == 0
            || self.max_blocking_workers > 64
            || self.io_worker_threads.is_some_and(|w| w == 0 || w > 64)
            || !(4096..=256 * 1024).contains(&self.stream_buffer_bytes)
            || !(1..=8).contains(&self.stream_buffer_count)
            || self.max_object_bytes == 0
            || self.max_spool_bytes < self.max_object_bytes
            || self.request_timeout_seconds == 0
            || !(5..=600).contains(&self.drain_timeout_seconds)
            || self.max_multipart_uploads == 0
            || self.max_multipart_uploads > 8192
            || self.multipart_ttl_seconds == 0
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-gw-s3 resource limits",
            ));
        }
        validate_distinct_metrics_port(
            self.bind,
            self.metrics_bind,
            "S3 bind and metrics_bind cannot share a port",
        )?;
        if self.bootstrap.is_some() {
            let _ = self.build_bootstrap_config()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let legacy: S3GatewayConfig = toml::from_str("").expect("empty legacy TOML");
        assert!(legacy.io_worker_threads.is_none());
        legacy.validate().expect("default S3 config validates");

        let from_json: S3GatewayConfig = serde_json::from_str("{}").expect("empty JSON");
        assert!(from_json.io_worker_threads.is_none());

        let with_override: S3GatewayConfig =
            toml::from_str("io_worker_threads = 6\n").expect("TOML with io_worker_threads");
        assert_eq!(with_override.io_worker_threads, Some(6));
        with_override.validate().expect("override validates");

        let json_override: S3GatewayConfig =
            serde_json::from_str(r#"{"io_worker_threads": 4}"#).expect("JSON with override");
        assert_eq!(json_override.io_worker_threads, Some(4));

        for invalid in [0, 65] {
            let bad = S3GatewayConfig {
                io_worker_threads: Some(invalid),
                ..S3GatewayConfig::default()
            };
            assert!(bad.validate().is_err());
        }
    }
}
