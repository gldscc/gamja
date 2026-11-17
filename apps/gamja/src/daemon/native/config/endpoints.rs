//! Advertised addresses are independent of private listener addresses.
use super::Settings;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoints {
    pub public_origin: Option<String>,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<std::net::IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    pub console_origin: Option<String>,
    pub s3_origin: Option<String>,
    pub registry_origin: Option<String>,
}
fn origin(value: &str) -> Result<url::Url> {
    let url = url::Url::parse(value)
        .map_err(|_| Error::InvalidArgument("invalid public endpoint origin"))?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::InvalidArgument(
            "public endpoints must be HTTP origins without a path",
        ));
    }
    Ok(url)
}
impl Settings {
    pub(super) fn resolve_endpoints(&mut self) -> Result<()> {
        let e = &self.endpoints;
        for value in [
            &e.public_origin,
            &e.console_origin,
            &e.s3_origin,
            &e.registry_origin,
        ]
        .into_iter()
        .flatten()
        {
            let u = origin(value)?;
            if u.scheme() != "https"
                && !(self.auth.allow_insecure_loopback
                    && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
            {
                return Err(Error::InvalidArgument("public endpoint requires HTTPS"));
            }
        }
        self.auth
            .trusted_proxy_ips
            .extend(e.trusted_proxy_ips.iter().copied());
        self.auth.trusted_proxy_ips.sort();
        self.auth.trusted_proxy_ips.dedup();
        self.auth
            .trusted_proxy_cidrs
            .extend(e.trusted_proxy_cidrs.iter().cloned());
        self.auth.trusted_proxy_cidrs.sort();
        self.auth.trusted_proxy_cidrs.dedup();
        if let Some(registry) = &mut self.registry {
            registry
                .trusted_proxy_ips
                .extend(e.trusted_proxy_ips.iter().copied());
            registry.trusted_proxy_ips.sort();
            registry.trusted_proxy_ips.dedup();
            registry
                .trusted_proxy_cidrs
                .extend(e.trusted_proxy_cidrs.iter().cloned());
            registry.trusted_proxy_cidrs.sort();
            registry.trusted_proxy_cidrs.dedup();
        }
        if let Some(value) = e.console_origin.as_ref().or(e.public_origin.as_ref()) {
            self.auth.public_origin = origin(value)?.to_string();
        }
        if let Some(registry) = &mut self.registry
            && let Some(value) = e.registry_origin.as_ref().or(e.public_origin.as_ref())
        {
            registry.public_origin = origin(value)?.to_string();
        }
        if let Some(nfs) = &mut self.nfs
            && nfs.public_host.is_none()
            && let Some(value) = &e.public_origin
        {
            nfs.public_host = origin(value)?.host_str().map(str::to_owned);
        }
        Ok(())
    }
    pub fn s3_origin(&self) -> Option<String> {
        self.s3.as_ref()?;
        self.endpoints
            .s3_origin
            .as_ref()
            .or(self.endpoints.public_origin.as_ref())
            .cloned()
    }
}
