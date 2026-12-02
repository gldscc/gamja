//! Downstream `auth::Config` and `transport::BootstrapConfig` builders for [`ConsoleConfig`].

use super::{BASE_SPEC, ConsoleConfig};
use model::Result;
use transport::BootstrapConfig;

impl ConsoleConfig {
    pub fn build_auth_config(&self) -> Result<auth::Config> {
        let network = auth::AuthNetworkConfig::from_parts(
            &self.public_origin,
            self.allow_insecure_loopback,
            &self.trusted_proxy_ips,
            &self.trusted_proxy_cidrs,
            self.s3_endpoint.as_deref(),
        )?;
        self.auth.to_auth_config(network)
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base().build_bootstrap_config(BASE_SPEC.service_name)
    }
}
