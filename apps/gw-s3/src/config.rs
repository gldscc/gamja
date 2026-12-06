//! Configuration for stateless `gamja-gw-s3` (TOML + environment overrides).

use contracts::validation::RejectUnknownFields;
use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, RuntimeLimits, TransferBounds, TransferLimits,
    TransferLimitsWire, default_timeout_secs, default_true, default_workers, load_env,
    loopback_addr, read_config, resolve_relative_path, split_csv_entries,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::BootstrapConfig;

const BASE_SPEC: BaseSpec = BaseSpec {
    service_name: "gamja-gw-s3",
    bind_env_key: gamja_env::S3_BIND,
    invalid_bind_err: "invalid GAMJA_S3_BIND",
    config_too_large_err: "gamja-gw-s3 config exceeds 128 KiB",
    config_utf8_err: "gamja-gw-s3 config must be UTF-8",
    invalid_toml_err: "invalid gamja-gw-s3 TOML config",
    invalid_limits_err: "invalid gamja-gw-s3 resource limits",
    port_collision_err: "S3 bind and metrics_bind cannot share a port",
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
const fn default_security_max_staleness_secs() -> u64 {
    auth::authz::DEFAULT_SECURITY_MAX_STALENESS_SECS
}

/// Optional declarative authz bootstrap & staleness settings for `gamja-gw-s3`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzSettings {
    #[serde(default)]
    pub bootstrap_file: Option<PathBuf>,
    #[serde(default = "default_security_max_staleness_secs")]
    pub security_max_staleness_secs: u64,
}

impl Default for AuthzSettings {
    fn default() -> Self {
        Self {
            bootstrap_file: None,
            security_max_staleness_secs: default_security_max_staleness_secs(),
        }
    }
}

/// Optional TOML bootstrap block (env `GAMJA_CONTROLLER` / `GAMJA_AGENT` takes precedence).
pub type BootstrapSettings = transport::BootstrapSettings;

/// Minimal authority settings so `gamja-gw-s3` can verify STS/OIDC/local-admin credentials
/// stored in `gamja-agent`'s shared `identity` namespace.
pub type AuthSettings = auth::OriginAuthFileSettings;

/// Identity authority, static SigV4 credentials, and seeded bucket-dataset mapping for `gamja-gw-s3`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct S3AuthAccessConfig {
    #[serde(default)]
    pub buckets: BTreeMap<String, u64>,
    #[serde(default)]
    pub static_credentials: Vec<s3::Credential>,
    #[serde(default = "default_true")]
    pub use_identity_authority: bool,
    #[serde(default)]
    pub auth: AuthSettings,
}

impl Default for S3AuthAccessConfig {
    fn default() -> Self {
        Self {
            buckets: BTreeMap::new(),
            static_credentials: Vec::new(),
            use_identity_authority: true,
            auth: AuthSettings::default(),
        }
    }
}

impl S3AuthAccessConfig {
    pub fn validate(&self) -> Result<()> {
        if self.use_identity_authority {
            self.auth.to_auth_config()?;
        }
        if !self.use_identity_authority && self.static_credentials.is_empty() {
            return Err(Error::InvalidArgument(
                "gamja-gw-s3 requires use_identity_authority or at least one static_credential"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Connection, worker, stream-buffer, object-size, and multipart limits for `gamja-gw-s3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct S3TransferLimits {
    #[serde(flatten)]
    pub stream: TransferLimits,
    pub read_workers: usize,
    pub max_object_bytes: u64,
    pub max_multipart_uploads: usize,
    pub multipart_ttl_seconds: u64,
}

#[derive(Deserialize)]
struct S3TransferBoundsWire {
    #[serde(default = "default_workers")]
    read_workers: usize,
    #[serde(default = "default_object_bytes")]
    max_object_bytes: u64,
    #[serde(default = "default_multipart_uploads")]
    max_multipart_uploads: usize,
    #[serde(default = "default_multipart_ttl_secs")]
    multipart_ttl_seconds: u64,
}

impl S3TransferBoundsWire {
    fn into_limits(self, stream: TransferLimitsWire) -> S3TransferLimits {
        S3TransferLimits {
            stream: stream.into_limits(default_active_requests(), default_timeout_secs()),
            read_workers: self.read_workers,
            max_object_bytes: self.max_object_bytes,
            max_multipart_uploads: self.max_multipart_uploads,
            multipart_ttl_seconds: self.multipart_ttl_seconds,
        }
    }
}

impl Default for S3TransferLimits {
    fn default() -> Self {
        Self {
            stream: TransferLimits {
                max_active_requests: default_active_requests(),
                ..TransferLimits::default()
            },
            read_workers: default_workers(),
            max_object_bytes: default_object_bytes(),
            max_multipart_uploads: default_multipart_uploads(),
            multipart_ttl_seconds: default_multipart_ttl_secs(),
        }
    }
}

impl S3TransferLimits {
    pub fn validate(&self, err_msg: &'static str) -> Result<()> {
        let bounds =
            TransferBounds::standard(256, 64, 64, u64::MAX, self.max_object_bytes, u64::MAX);
        self.stream.validate(&bounds, err_msg)?;
        if !(1..=64).contains(&self.read_workers)
            || self.max_object_bytes == 0
            || !(1..=8192).contains(&self.max_multipart_uploads)
            || self.multipart_ttl_seconds == 0
        {
            return Err(Error::InvalidArgument(err_msg.into()));
        }
        Ok(())
    }
}

/// Top-level configuration for `gamja-gw-s3`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(from = "S3GatewayConfigWire")]
pub struct S3GatewayConfig {
    #[serde(flatten)]
    pub base: BaseConfig,
    #[serde(flatten)]
    pub runtime: RuntimeLimits,
    #[serde(flatten)]
    pub access: S3AuthAccessConfig,
    #[serde(default)]
    pub authz: AuthzSettings,
    #[serde(flatten)]
    pub limits: S3TransferLimits,
    #[serde(default = "default_work_dir")]
    pub work_directory: PathBuf,
}

#[derive(Deserialize)]
struct S3GatewayConfigWire {
    #[serde(flatten)]
    base: BaseConfigWire,
    #[serde(flatten)]
    runtime: RuntimeLimits,
    #[serde(flatten)]
    access: S3AuthAccessConfig,
    #[serde(default)]
    authz: AuthzSettings,
    #[serde(flatten)]
    stream: TransferLimitsWire,
    #[serde(flatten)]
    limits: S3TransferBoundsWire,
    #[serde(default = "default_work_dir")]
    work_directory: PathBuf,
    #[serde(flatten)]
    _deny_unknown: RejectUnknownFields,
}

impl From<S3GatewayConfigWire> for S3GatewayConfig {
    fn from(w: S3GatewayConfigWire) -> Self {
        Self {
            base: w.base.into_base(default_bind()),
            runtime: w.runtime,
            access: w.access,
            authz: w.authz,
            limits: w.limits.into_limits(w.stream),
            work_directory: w.work_directory,
        }
    }
}

impl Default for S3GatewayConfig {
    fn default() -> Self {
        Self {
            base: BaseConfig::with_bind(default_bind()),
            runtime: RuntimeLimits::default(),
            access: S3AuthAccessConfig::default(),
            authz: AuthzSettings::default(),
            limits: S3TransferLimits::default(),
            work_directory: default_work_dir(),
        }
    }
}

impl S3GatewayConfig {
    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BASE_SPEC,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BASE_SPEC.invalid_toml_err.into()))
            },
            |base, cfg| {
                resolve_relative_path(base, &mut cfg.work_directory);
                if let Some(ref mut bootstrap) = cfg.authz.bootstrap_file {
                    resolve_relative_path(base, bootstrap);
                }
            },
            |cfg| cfg.apply_env_with(|k| std::env::var(k).ok()),
            Self::validate,
        )
    }

    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        load_env(get, Self::apply_env_with, Self::validate)
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base.apply_env(&env, &BASE_SPEC)?;
        env.set_path("GAMJA_S3_WORK_DIR", &mut self.work_directory);
        if let Some(path) = env.get("GAMJA_AUTHZ_BOOTSTRAP_FILE") {
            self.authz.bootstrap_file = Some(PathBuf::from(path));
        }
        env.set_parsed(
            "GAMJA_SECURITY_MAX_STALENESS_SECS",
            &mut self.authz.security_max_staleness_secs,
            "invalid GAMJA_SECURITY_MAX_STALENESS_SECS",
        )?;
        env.apply_origin_security_env(
            &[gamja_env::PUBLIC_ORIGIN],
            &mut self.access.auth.public_origin,
            &mut self.access.auth.allow_insecure_loopback,
            &mut self.access.auth.trusted_proxy_ips,
            &mut self.access.auth.trusted_proxy_cidrs,
        )?;
        env.set_parsed(
            "GAMJA_S3_MAX_CONNECTIONS",
            &mut self.limits.stream.max_connections,
            "invalid GAMJA_S3_MAX_CONNECTIONS",
        )?;
        env.insert_u64_map(
            "GAMJA_S3_BUCKETS",
            &mut self.access.buckets,
            "GAMJA_S3_BUCKETS entries must be <name>=<dataset_id>",
            "invalid bucket dataset id",
        )?;
        env.set_bool(
            "GAMJA_S3_USE_IDENTITY",
            &mut self.access.use_identity_authority,
        )?;
        if let (Some(ak), Some(sk)) = (
            env.get("GAMJA_S3_ACCESS_KEY"),
            env.get("GAMJA_S3_SECRET_KEY"),
        ) {
            let buckets = env
                .get("GAMJA_S3_STATIC_BUCKETS")
                .map(|b| split_csv_entries(&b))
                .unwrap_or_default();
            self.access.static_credentials.push(s3::Credential {
                access_key: ak,
                secret_key: contracts::SecretString::new(sk),
                buckets,
                read: true,
                write: true,
            });
        }
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base.build_bootstrap_config(BASE_SPEC.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        if self.authz.security_max_staleness_secs == 0 {
            return Err(Error::InvalidArgument(
                "authz.security_max_staleness_secs must be positive".into(),
            ));
        }
        self.access.validate()?;
        self.limits.validate(BASE_SPEC.invalid_limits_err)?;
        self.runtime.validate(64, BASE_SPEC.invalid_limits_err)?;
        self.base.validate(&BASE_SPEC)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let legacy: S3GatewayConfig = toml::from_str("").unwrap();
        assert!(legacy.runtime.io_worker_threads.is_none());
        assert_eq!(legacy.base.bind, default_bind());
        assert_eq!(legacy.limits.stream.max_active_requests, 16);
        legacy.validate().unwrap();
        assert!(
            serde_json::from_str::<S3GatewayConfig>("{}")
                .unwrap()
                .runtime
                .io_worker_threads
                .is_none()
        );
        let over: S3GatewayConfig = toml::from_str("io_worker_threads = 6\n").unwrap();
        assert_eq!(over.runtime.io_worker_threads, Some(6));
        over.validate().unwrap();
        assert_eq!(
            serde_json::from_str::<S3GatewayConfig>(r#"{"io_worker_threads":4}"#)
                .unwrap()
                .runtime
                .io_worker_threads,
            Some(4)
        );
        assert!(toml::from_str::<S3GatewayConfig>("unknown_field = 1\n").is_err());
        assert!(serde_json::from_str::<S3GatewayConfig>(r#"{"unknown_field":1}"#).is_err());
        for bad in [0, 65] {
            let mut cfg = S3GatewayConfig::default();
            cfg.runtime.io_worker_threads = Some(bad);
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn s3_domain_sub_configs_validate_and_round_trip() {
        let mut limits = S3TransferLimits::default();
        limits.validate("bad").unwrap();
        limits.stream.max_connections = 0;
        assert!(limits.validate("bad").is_err());

        let custom = S3TransferLimits {
            stream: TransferLimits {
                max_connections: 32,
                max_active_requests: 8,
                ..TransferLimits::default()
            },
            ..S3TransferLimits::default()
        };
        let cfg = S3GatewayConfig {
            limits: custom,
            ..S3GatewayConfig::default()
        };
        assert_eq!(cfg.limits, custom);
        cfg.validate().unwrap();
        let serialized = toml::to_string(&cfg).unwrap();
        let reparsed: S3GatewayConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(reparsed.limits, custom);

        let no_auth = S3AuthAccessConfig {
            use_identity_authority: false,
            ..S3AuthAccessConfig::default()
        };
        assert!(no_auth.validate().is_err());
    }
}
