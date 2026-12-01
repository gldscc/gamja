//! Downstream `auth::Config` and `transport::BootstrapConfig` builders for [`ConsoleConfig`].

use super::{BASE_SPEC, ConsoleConfig};
use model::Result;
use transport::BootstrapConfig;

impl ConsoleConfig {
    pub fn build_auth_config(&self) -> Result<auth::Config> {
        self.auth.to_auth_config(auth::AuthOriginContext {
            public_origin: &self.public_origin,
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: &self.trusted_proxy_ips,
            trusted_proxy_cidrs: &self.trusted_proxy_cidrs,
            s3_endpoint: self.s3_endpoint.as_deref(),
        })
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base().build_bootstrap_config(BASE_SPEC.service_name)
    }
}
