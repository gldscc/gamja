//! Configuration for `gamja-id` (`apps/id-vault`, `:8084` HTTP + `:9090` probes).

use gateway_kit::{
    BaseSpec, BaseView, BaseViewMut, EnvReader, GatewayConfig, RuntimeLimits,
    default_agent_wait_secs, default_connections, default_drain_secs, default_metrics_bind,
    default_public_origin, default_workers, load_env, loopback_addr, read_config,
    resolve_relative_path,
};
use model::{Error, Result, env as gamja_env, fs::read_text};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::BootstrapConfig;
use zeroize::Zeroizing;

pub type BootstrapSettings = transport::BootstrapSettings;

const fn default_bind() -> SocketAddr {
    loopback_addr(8084)
}

fn default_issuer() -> String {
    "http://127.0.0.1:8084".to_owned()
}

fn default_region() -> String {
    "us-east-1".to_owned()
}

const fn default_one() -> u8 {
    1
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdVaultAppConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_issuer")]
    pub issuer: String,
    #[serde(default = "default_region")]
    pub region: String,
    /// Public origin of the `/auth/*` front door (`GAMJA_PUBLIC_ORIGIN`); CSRF/Origin checks on
    /// login, DAV-credential, and static-key routes compare against it.
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    /// Verifier-only `[auth]` settings (OIDC verifier); bootstrap seeding stays with console.
    #[serde(default)]
    pub auth: auth::VerifierAuthFileSettings,
    #[serde(default)]
    pub auto_unseal_key: Option<String>,
    #[serde(default)]
    pub auto_unseal_key_file: Option<PathBuf>,
    #[serde(default = "default_one")]
    pub shamir_threshold: u8,
    #[serde(default = "default_one")]
    pub shamir_shares: u8,
    #[serde(default)]
    pub admin_token: Option<String>,
    #[serde(default)]
    pub allow_loopback_webhooks: bool,
    #[serde(default)]
    pub bootstrap: Option<BootstrapSettings>,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default)]
    pub io_worker_threads: Option<usize>,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
}

impl Default for IdVaultAppConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            metrics_bind: default_metrics_bind(),
            issuer: default_issuer(),
            region: default_region(),
            public_origin: default_public_origin(),
            auth: auth::VerifierAuthFileSettings::default(),
            auto_unseal_key: None,
            auto_unseal_key_file: None,
            shamir_threshold: 1,
            shamir_shares: 1,
            admin_token: None,
            allow_loopback_webhooks: false,
            bootstrap: None,
            drain_timeout_seconds: default_drain_secs(),
            max_connections: default_connections(),
            max_blocking_workers: default_workers(),
            io_worker_threads: None,
            agent_wait_seconds: default_agent_wait_secs(),
        }
    }
}

impl IdVaultAppConfig {
    fn base(&self) -> BaseView<'_> {
        BaseView {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.as_ref(),
            plane_isolation: None,
        }
    }

    fn base_mut(&mut self) -> BaseViewMut<'_> {
        BaseViewMut {
            bind: &mut self.bind,
            metrics_bind: &mut self.metrics_bind,
            drain_timeout_seconds: &mut self.drain_timeout_seconds,
            agent_wait_seconds: &mut self.agent_wait_seconds,
            bootstrap: &mut self.bootstrap,
            plane_isolation: None,
        }
    }

    fn runtime_limits(&self) -> RuntimeLimits {
        RuntimeLimits {
            max_blocking_workers: self.max_blocking_workers,
            io_worker_threads: self.io_worker_threads,
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::ID_VAULT,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::ID_VAULT.invalid_toml_err.into()))
            },
            |base, cfg| {
                if let Some(ref mut p) = cfg.auto_unseal_key_file {
                    resolve_relative_path(base, p);
                }
                if let Some(boot) = &mut cfg.bootstrap {
                    if let Some(ref mut p) = boot.pki_dir {
                        resolve_relative_path(base, p);
                    }
                    if let Some(ref mut p) = boot.tls_dir {
                        resolve_relative_path(base, p);
                    }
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
        let has_cluster_env = get(gamja_env::CONTROLLER).is_some_and(|v| !v.trim().is_empty())
            || get(gamja_env::AGENT).is_some_and(|v| !v.trim().is_empty());
        let env = EnvReader::new(get);
        self.base_mut().apply_env(&env, &BaseSpec::ID_VAULT)?;
        env.set_str("GAMJA_ID_VAULT_ISSUER", &mut self.issuer);
        env.set_str("GAMJA_ID_VAULT_REGION", &mut self.region);
        env.set_str(gamja_env::PUBLIC_ORIGIN, &mut self.public_origin);
        env.set_opt_str("GAMJA_ID_VAULT_UNSEAL_KEY", &mut self.auto_unseal_key);
        env.set_opt_path(
            "GAMJA_ID_VAULT_UNSEAL_KEY_FILE",
            &mut self.auto_unseal_key_file,
        );
        env.set_opt_str("GAMJA_ID_VAULT_ADMIN_TOKEN", &mut self.admin_token);
        env.set_parsed(
            "GAMJA_ID_VAULT_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_ID_VAULT_MAX_CONNECTIONS",
        )?;
        env.set_parsed(
            "GAMJA_ID_VAULT_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_ID_VAULT_MAX_BLOCKING_WORKERS",
        )?;
        if has_cluster_env && self.bootstrap.is_none() {
            self.bootstrap = Some(BootstrapSettings::default());
        }
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base()
            .build_bootstrap_config(BaseSpec::ID_VAULT.service_name)
    }

    pub fn load_auto_unseal_key(&self) -> Result<Option<Zeroizing<String>>> {
        if let Some(raw) = &self.auto_unseal_key
            && !raw.trim().is_empty()
        {
            return Ok(Some(Zeroizing::new(raw.trim().to_owned())));
        }
        if let Some(path) = &self.auto_unseal_key_file {
            let txt = read_text(path, 4096)?;
            return Ok(Some(Zeroizing::new(txt.trim().to_owned())));
        }
        Ok(None)
    }

    /// Builds the `auth::Config` of the `/auth/*` front door from `public_origin` and `[auth]`.
    pub fn build_auth_config(&self) -> Result<auth::Config> {
        let network = auth::AuthNetworkConfig::from_parts(
            &self.public_origin,
            self.allow_loopback_webhooks,
            None,
        )?;
        self.auth.to_auth_config(network)
    }

    pub fn validate(&self) -> Result<()> {
        self.build_auth_config()?;
        if self.shamir_threshold == 0 || self.shamir_threshold > self.shamir_shares {
            return Err(Error::InvalidArgument(
                "shamir_threshold must be 1..=shamir_shares".into(),
            ));
        }
        if self.max_connections == 0 {
            return Err(Error::InvalidArgument(
                BaseSpec::ID_VAULT.invalid_limits_err.into(),
            ));
        }
        self.runtime_limits()
            .validate(128, BaseSpec::ID_VAULT.invalid_limits_err)?;
        self.base().validate(&BaseSpec::ID_VAULT)
    }
}

impl GatewayConfig for IdVaultAppConfig {
    fn read(path: &Path) -> Result<Self> {
        Self::read(path)
    }

    fn from_env() -> Result<Self> {
        Self::from_env()
    }

    fn validate(&self) -> Result<()> {
        self.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_front_door_uses_public_origin_and_verifier_only_auth_block() {
        let cfg = IdVaultAppConfig::from_env_with(|k| {
            (k == gamja_env::PUBLIC_ORIGIN).then(|| "https://gamja.example.com".to_owned())
        })
        .expect("env config");
        let auth = cfg.build_auth_config().expect("auth config");
        assert_eq!(
            auth.network.public_origin.origin().ascii_serialization(),
            "https://gamja.example.com"
        );
        // Bootstrap seeding stays with console: the `[auth]` block is verifier-only.
        let seeded = "[auth]\nbootstrap_admin_password_env = \"GAMJA_ADMIN_PW\"\n";
        assert!(toml::from_str::<IdVaultAppConfig>(seeded).is_err());
        let insecure = IdVaultAppConfig {
            public_origin: "http://gamja.example.com".to_owned(),
            ..IdVaultAppConfig::default()
        };
        assert!(insecure.validate().is_err());
    }
}
