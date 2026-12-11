//! Top-level authority [`Config`] composition and validation.

mod domains;

pub(crate) use domains::secure_url;
pub use domains::{
    AuthBackendPorts, AuthIdentityProviders, AuthNetworkConfig, AuthSessionLimits, MemoryReserve,
};

use crate::authz::AuthzConfig;
use model::Result;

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

    /// Apply a cohesive [`AuthSessionLimits`] block to this authority configuration.
    pub const fn with_limits(mut self, limits: AuthSessionLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn validate(&self) -> Result<()> {
        self.network.validate()?;
        self.limits.validate()?;
        self.authz.validate()?;
        self.providers
            .validate(self.network.allow_insecure_loopback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn auth_config_domain_sub_configs_validate_and_compose() {
        let net = AuthNetworkConfig::new("https://console.example.com").unwrap();
        net.validate().unwrap();

        let mut limits = AuthSessionLimits::default();
        limits.validate().unwrap();
        limits.max_sessions = 0;
        assert!(limits.validate().is_err());
        let bad_epoch = AuthSessionLimits {
            policy_epoch: 0,
            ..AuthSessionLimits::default()
        };
        assert!(bad_epoch.validate().is_err());

        let valid_limits = AuthSessionLimits {
            session_ttl: Duration::from_secs(1800),
            max_sessions: 256,
            ..AuthSessionLimits::default()
        };
        let mut cfg = Config::new("https://initial.example.com")
            .unwrap()
            .with_limits(valid_limits);
        cfg.network = net;
        assert_eq!(
            cfg.network.public_origin.as_str(),
            "https://console.example.com/"
        );
        assert_eq!(cfg.limits, valid_limits);
        cfg.validate().unwrap();
    }
}
