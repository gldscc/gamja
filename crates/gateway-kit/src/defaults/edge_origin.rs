//! Origin and proxy-trust overrides for edge-fronted cluster mTLS gateways (#646, #989).

use super::EnvReader;
use contracts::validation::reject_trusted_proxies;
use model::{Result, env};
use std::net::IpAddr;

impl<F> EnvReader<F>
where
    F: Fn(&str) -> Option<String>,
{
    /// Apply `origin_keys` and `GAMJA_ALLOW_INSECURE_LOOPBACK` for an edge-fronted cluster mTLS
    /// gateway. Any configured trusted proxy IP/CIDR (file settings or `GAMJA_TRUSTED_PROXY_*`)
    /// fails closed through [`reject_trusted_proxies`].
    pub fn apply_edge_origin_env(
        &self,
        origin_keys: &[&str],
        public_origin: &mut String,
        allow_insecure_loopback: &mut bool,
        trusted_proxy_ips: &[IpAddr],
        trusted_proxy_cidrs: &[String],
    ) -> Result<()> {
        self.set_str_any(origin_keys, public_origin);
        self.set_bool(env::ALLOW_INSECURE_LOOPBACK, allow_insecure_loopback)?;
        let env_set = self.get(env::TRUSTED_PROXY_IPS).is_some()
            || self.get(env::TRUSTED_PROXY_CIDRS).is_some();
        reject_trusted_proxies(trusted_proxy_ips, trusted_proxy_cidrs, env_set)
    }
}
