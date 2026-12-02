//! Top-level authority [`Config`] composition and validation.

mod domains;

pub(crate) use domains::secure_url;
pub use domains::{
    AuthBackendPorts, AuthIdentityProviders, AuthNetworkConfig, AuthSessionLimits, MemoryReserve,
};

use crate::{
    Mapping, OidcConfig, SamlConfig, ScimConfig, WorkloadOidcConfig, http, rbac, user, webdav,
};
use domains::{trusts_proxy_peer, validate_auth_identity_providers, validate_auth_network};
use model::Result;
use std::{net::IpAddr, sync::Arc, time::Duration};
use zeroize::Zeroizing;

pub struct Config {
    pub rbac: Option<Arc<rbac::Policy>>,
    pub console_group: Option<String>,
    pub user_registry: Option<Arc<dyn user::registry::Registry>>,
    pub user_objects: Option<Arc<dyn user::storage::Storage>>,
    pub user_files: Option<Arc<dyn user::storage::Storage>>,
    pub user_catalog: Option<Arc<dyn user::Catalog>>,
    pub user_usage: Option<Arc<dyn contracts::usage::StorageUsageProvider>>,
    /// Optional static console and read-only telemetry, served by the same authenticated listener.
    pub console: Option<Arc<dyn http::console::ConsoleUi>>,
    pub public_origin: url::Url,
    pub s3_endpoint: Option<String>,
    pub uploads: Option<Arc<dyn user::uploads::Uploads>>,
    pub webdav: Option<Arc<dyn webdav::Service>>,
    pub containers: Option<Arc<dyn contracts::containers::Directory>>,
    pub oidc: Option<OidcConfig>,
    pub workload_oidc: Vec<WorkloadOidcConfig>,
    pub saml: Option<SamlConfig>,
    pub scim: ScimConfig,
    pub bootstrap_admin_password: Option<Zeroizing<String>>,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// Explicit proxy networks for dynamic ingress Pod addresses; pair with network policy.
    pub trusted_proxy_cidrs: Vec<ipnet::IpNet>,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    pub session_ttl: Duration,
    pub credential_max_ttl: Duration,
    pub initial_mappings: Vec<Mapping>,
    pub max_sessions: u64,
    pub max_credentials: u64,
    pub max_flows: u64,
    pub max_service_accounts: u64,
}

impl Config {
    pub fn new(public_origin: &str) -> Result<Self> {
        Ok(Self::from_network(AuthNetworkConfig::new(public_origin)?))
    }

    /// Construct a [`Config`] from an already-parsed [`AuthNetworkConfig`].
    pub fn from_network(network: AuthNetworkConfig) -> Self {
        let limits = AuthSessionLimits::default();
        let providers = AuthIdentityProviders::default();
        let ports = AuthBackendPorts::default();
        Self {
            console: ports.console,
            rbac: providers.rbac,
            console_group: providers.console_group,
            user_catalog: ports.user_catalog,
            user_files: ports.user_files,
            user_objects: ports.user_objects,
            user_registry: ports.user_registry,
            user_usage: ports.user_usage,
            public_origin: network.public_origin,
            s3_endpoint: network.s3_endpoint,
            uploads: ports.uploads,
            containers: ports.containers,
            webdav: ports.webdav,
            oidc: providers.oidc,
            workload_oidc: providers.workload_oidc,
            saml: providers.saml,
            scim: providers.scim,
            bootstrap_admin_password: providers.bootstrap_admin_password,
            allow_insecure_loopback: network.allow_insecure_loopback,
            trusted_proxy_ips: network.trusted_proxy_ips,
            trusted_proxy_cidrs: network.trusted_proxy_cidrs,
            memory_reserve: ports.memory_reserve,
            session_ttl: limits.session_ttl,
            credential_max_ttl: limits.credential_max_ttl,
            initial_mappings: providers.initial_mappings,
            max_sessions: limits.max_sessions,
            max_credentials: limits.max_credentials,
            max_flows: limits.max_flows,
            max_service_accounts: limits.max_service_accounts,
        }
    }

    /// Snapshot the network/origin and proxy trust domain settings.
    pub fn network(&self) -> AuthNetworkConfig {
        AuthNetworkConfig {
            public_origin: self.public_origin.clone(),
            s3_endpoint: self.s3_endpoint.clone(),
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: self.trusted_proxy_ips.clone(),
            trusted_proxy_cidrs: self.trusted_proxy_cidrs.clone(),
        }
    }

    /// Apply a cohesive [`AuthNetworkConfig`] to this authority configuration.
    pub fn with_network(mut self, network: AuthNetworkConfig) -> Self {
        self.public_origin = network.public_origin;
        self.s3_endpoint = network.s3_endpoint;
        self.allow_insecure_loopback = network.allow_insecure_loopback;
        self.trusted_proxy_ips = network.trusted_proxy_ips;
        self.trusted_proxy_cidrs = network.trusted_proxy_cidrs;
        self
    }

    /// Snapshot the session, credential, flow, and service-account limits.
    pub const fn limits(&self) -> AuthSessionLimits {
        AuthSessionLimits {
            session_ttl: self.session_ttl,
            credential_max_ttl: self.credential_max_ttl,
            max_sessions: self.max_sessions,
            max_credentials: self.max_credentials,
            max_flows: self.max_flows,
            max_service_accounts: self.max_service_accounts,
        }
    }

    /// Apply a cohesive [`AuthSessionLimits`] block to this authority configuration.
    pub const fn with_limits(mut self, limits: AuthSessionLimits) -> Self {
        self.session_ttl = limits.session_ttl;
        self.credential_max_ttl = limits.credential_max_ttl;
        self.max_sessions = limits.max_sessions;
        self.max_credentials = limits.max_credentials;
        self.max_flows = limits.max_flows;
        self.max_service_accounts = limits.max_service_accounts;
        self
    }

    /// Snapshot the external identity provider, RBAC, and bootstrap settings.
    pub fn identity_providers(&self) -> AuthIdentityProviders {
        AuthIdentityProviders {
            rbac: self.rbac.clone(),
            console_group: self.console_group.clone(),
            oidc: self.oidc.clone(),
            workload_oidc: self.workload_oidc.clone(),
            saml: self.saml.clone(),
            scim: self.scim.clone(),
            bootstrap_admin_password: self.bootstrap_admin_password.clone(),
            initial_mappings: self.initial_mappings.clone(),
        }
    }

    /// Apply a cohesive [`AuthIdentityProviders`] block to this authority configuration.
    pub fn with_identity_providers(mut self, providers: AuthIdentityProviders) -> Self {
        self.rbac = providers.rbac;
        self.console_group = providers.console_group;
        self.oidc = providers.oidc;
        self.workload_oidc = providers.workload_oidc;
        self.saml = providers.saml;
        self.scim = providers.scim;
        self.bootstrap_admin_password = providers.bootstrap_admin_password;
        self.initial_mappings = providers.initial_mappings;
        self
    }

    /// Snapshot the optional storage, console, WebDAV, and container backend ports.
    pub fn backend_ports(&self) -> AuthBackendPorts {
        AuthBackendPorts {
            user_registry: self.user_registry.clone(),
            user_objects: self.user_objects.clone(),
            user_files: self.user_files.clone(),
            user_catalog: self.user_catalog.clone(),
            user_usage: self.user_usage.clone(),
            console: self.console.clone(),
            uploads: self.uploads.clone(),
            webdav: self.webdav.clone(),
            containers: self.containers.clone(),
            memory_reserve: self.memory_reserve.clone(),
        }
    }

    /// Apply a cohesive [`AuthBackendPorts`] block to this authority configuration.
    pub fn with_backend_ports(mut self, ports: AuthBackendPorts) -> Self {
        self.user_registry = ports.user_registry;
        self.user_objects = ports.user_objects;
        self.user_files = ports.user_files;
        self.user_catalog = ports.user_catalog;
        self.user_usage = ports.user_usage;
        self.console = ports.console;
        self.uploads = ports.uploads;
        self.webdav = ports.webdav;
        self.containers = ports.containers;
        self.memory_reserve = ports.memory_reserve;
        self
    }

    pub fn validate(&self) -> Result<()> {
        validate_auth_network(
            &self.public_origin,
            self.allow_insecure_loopback,
            &self.trusted_proxy_ips,
            &self.trusted_proxy_cidrs,
        )?;
        self.limits().validate()?;
        validate_auth_identity_providers(
            self.oidc.as_ref(),
            &self.workload_oidc,
            self.saml.as_ref(),
            &self.scim,
            self.initial_mappings.len(),
            self.allow_insecure_loopback,
        )
    }

    pub(crate) fn trusts_proxy(&self, peer: IpAddr) -> bool {
        trusts_proxy_peer(&self.trusted_proxy_ips, &self.trusted_proxy_cidrs, peer)
    }

    pub(crate) fn accepts_transport(&self, peer: IpAddr, forwarded_proto: Option<&str>) -> bool {
        if self.trusts_proxy(peer) {
            forwarded_proto == Some("https")
        } else {
            peer.is_loopback()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_config_domain_sub_configs_validate_and_compose() {
        let mut net = AuthNetworkConfig::new("https://console.example.com").unwrap();
        net.trusted_proxy_ips
            .push("10.0.0.1".parse::<IpAddr>().unwrap());
        net.validate().unwrap();
        assert!(net.trusts_proxy("10.0.0.1".parse().unwrap()));
        assert!(net.accepts_transport("10.0.0.1".parse().unwrap(), Some("https")));
        assert!(!net.accepts_transport("10.0.0.1".parse().unwrap(), Some("http")));

        let mut limits = AuthSessionLimits::default();
        limits.validate().unwrap();
        limits.max_sessions = 0;
        assert!(limits.validate().is_err());

        let valid_limits = AuthSessionLimits {
            session_ttl: Duration::from_secs(1800),
            max_sessions: 256,
            ..AuthSessionLimits::default()
        };
        let cfg = Config::new("https://initial.example.com")
            .unwrap()
            .with_network(net)
            .with_limits(valid_limits);
        assert_eq!(cfg.public_origin.as_str(), "https://console.example.com/");
        assert_eq!(cfg.limits(), valid_limits);
        cfg.validate().unwrap();
    }
}
