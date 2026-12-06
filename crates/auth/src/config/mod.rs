//! Top-level authority [`Config`] composition and validation.

mod domains;

pub(crate) use domains::secure_url;
pub use domains::{
    AuthBackendPorts, AuthIdentityProviders, AuthNetworkConfig, AuthSessionLimits, MemoryReserve,
};

use crate::authz::AuthzConfig;
use model::Result;
use std::net::IpAddr;

pub struct Config {
    pub network: AuthNetworkConfig,
    pub limits: AuthSessionLimits,
    pub providers: AuthIdentityProviders,
    pub ports: AuthBackendPorts,
    pub authz: AuthzConfig,
}

impl Config {
    pub fn new(public_origin: &str) -> Result<Self> {
        Ok(Self::from_network(AuthNetworkConfig::new(public_origin)?))
    }

    /// Construct a [`Config`] from an already-parsed [`AuthNetworkConfig`].
    pub fn from_network(network: AuthNetworkConfig) -> Self {
        Self {
            network,
            limits: AuthSessionLimits::default(),
            providers: AuthIdentityProviders::default(),
            ports: AuthBackendPorts::default(),
            authz: AuthzConfig::default(),
        }
    }

    /// Apply a cohesive [`AuthNetworkConfig`] to this authority configuration.
    pub fn with_network(mut self, network: AuthNetworkConfig) -> Self {
        self.network = network;
        self
    }

    /// Apply a cohesive [`AuthSessionLimits`] block to this authority configuration.
    pub const fn with_limits(mut self, limits: AuthSessionLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Apply a cohesive [`AuthIdentityProviders`] block to this authority configuration.
    pub fn with_identity_providers(mut self, providers: AuthIdentityProviders) -> Self {
        self.providers = providers;
        self
    }

    /// Apply a cohesive [`AuthBackendPorts`] block to this authority configuration.
    pub fn with_backend_ports(mut self, ports: AuthBackendPorts) -> Self {
        self.ports = ports;
        self
    }

    /// Apply a cohesive [`AuthzConfig`] block to this authority configuration.
    pub fn with_authz(mut self, authz: AuthzConfig) -> Self {
        self.authz = authz;
        self
    }

    pub fn validate(&self) -> Result<()> {
        self.network.validate()?;
        self.limits.validate()?;
        self.authz.validate()?;
        self.providers
            .validate(self.network.allow_insecure_loopback)
    }

    pub(crate) fn accepts_transport(&self, peer: IpAddr, forwarded_proto: Option<&str>) -> bool {
        self.network.accepts_transport(peer, forwarded_proto)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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
        assert_eq!(
            cfg.network.public_origin.as_str(),
            "https://console.example.com/"
        );
        assert_eq!(cfg.limits, valid_limits);
        cfg.validate().unwrap();
    }
}
