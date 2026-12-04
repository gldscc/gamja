use crate::{EnvReader, default_public_origin};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// Shared public-origin, loopback-override, and reverse-proxy trust settings
/// composed by HTTP-facing gateways and the management console.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OriginSecurity {
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
}

impl Default for OriginSecurity {
    fn default() -> Self {
        Self {
            public_origin: default_public_origin(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
        }
    }
}

impl OriginSecurity {
    /// Borrow these origin/proxy fields as a read-only [`OriginSecurityView`].
    pub fn as_view(&self) -> OriginSecurityView<'_> {
        OriginSecurityView {
            public_origin: &self.public_origin,
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: &self.trusted_proxy_ips,
            trusted_proxy_cidrs: &self.trusted_proxy_cidrs,
        }
    }

    /// Borrow these origin/proxy fields mutably as an [`OriginSecurityViewMut`].
    pub fn as_view_mut(&mut self) -> OriginSecurityViewMut<'_> {
        OriginSecurityViewMut {
            public_origin: &mut self.public_origin,
            allow_insecure_loopback: &mut self.allow_insecure_loopback,
            trusted_proxy_ips: &mut self.trusted_proxy_ips,
            trusted_proxy_cidrs: &mut self.trusted_proxy_cidrs,
        }
    }

    /// Apply `origin_keys`, `GAMJA_ALLOW_INSECURE_LOOPBACK`, and trusted proxy env overrides.
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, origin_keys: &[&str]) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.as_view_mut().apply_env(env, origin_keys)
    }

    /// Parse and validate `public_origin`, restricting HTTP to explicit loopback fixtures.
    pub fn parse_origin(&self, bind: SocketAddr) -> Result<url::Url> {
        self.as_view().parse_origin(bind)
    }

    /// Reject non-loopback listener bindings that lack trusted reverse-proxy IPs or CIDRs.
    pub fn validate_proxy_exposure(&self, bind: SocketAddr, err_msg: &'static str) -> Result<()> {
        self.as_view().validate_proxy_exposure(bind, err_msg)
    }
}

/// Zero-copy borrowed view of [`OriginSecurity`] fields.
#[derive(Clone, Copy, Debug)]
pub struct OriginSecurityView<'a> {
    pub public_origin: &'a str,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: &'a [IpAddr],
    pub trusted_proxy_cidrs: &'a [String],
}

impl OriginSecurityView<'_> {
    /// Materialize an owned [`OriginSecurity`] snapshot.
    pub fn to_owned_config(&self) -> OriginSecurity {
        OriginSecurity {
            public_origin: self.public_origin.to_owned(),
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: self.trusted_proxy_ips.to_vec(),
            trusted_proxy_cidrs: self.trusted_proxy_cidrs.to_vec(),
        }
    }

    /// Parse and validate `public_origin`, restricting HTTP to explicit loopback fixtures.
    pub fn parse_origin(&self, bind: SocketAddr) -> Result<url::Url> {
        let origin = url::Url::parse(self.public_origin)
            .map_err(|_| Error::InvalidArgument("invalid public_origin URL".into()))?;
        if origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.path() != "/"
            || !matches!(origin.scheme(), "https" | "http")
        {
            return Err(Error::InvalidArgument(
                "public_origin must be an HTTP(S) origin without path or credentials".into(),
            ));
        }
        let insecure = self.allow_insecure_loopback
            && bind.ip().is_loopback()
            && origin.host_str().is_some_and(|host| {
                host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            });
        if origin.scheme() != "https" && !insecure {
            return Err(Error::InvalidArgument(
                "public_origin requires HTTPS; HTTP is restricted to explicit loopback fixtures"
                    .into(),
            ));
        }
        Ok(origin)
    }

    /// Reject non-loopback listener bindings that lack trusted reverse-proxy IPs or CIDRs.
    pub fn validate_proxy_exposure(&self, bind: SocketAddr, err_msg: &'static str) -> Result<()> {
        if !bind.ip().is_loopback()
            && self.trusted_proxy_ips.is_empty()
            && self.trusted_proxy_cidrs.is_empty()
        {
            return Err(Error::InvalidArgument(err_msg.into()));
        }
        Ok(())
    }

    /// Reject non-loopback listener bindings without both HTTPS `public_origin` and trusted proxies.
    pub fn check_https_proxy(&self, bind: SocketAddr, err_msg: &'static str) -> Result<()> {
        if !bind.ip().is_loopback() {
            let origin = url::Url::parse(self.public_origin)
                .map_err(|_| Error::InvalidArgument("invalid public_origin URL".into()))?;
            if origin.scheme() != "https" {
                return Err(Error::InvalidArgument(err_msg.into()));
            }
            self.validate_proxy_exposure(bind, err_msg)?;
        }
        Ok(())
    }
}

/// Mutable borrowed view of [`OriginSecurity`] fields for env overrides.
pub struct OriginSecurityViewMut<'a> {
    pub public_origin: &'a mut String,
    pub allow_insecure_loopback: &'a mut bool,
    pub trusted_proxy_ips: &'a mut Vec<IpAddr>,
    pub trusted_proxy_cidrs: &'a mut Vec<String>,
}

impl OriginSecurityViewMut<'_> {
    /// Apply `origin_keys`, `GAMJA_ALLOW_INSECURE_LOOPBACK`, and trusted proxy env overrides.
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, origin_keys: &[&str]) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        env.apply_origin_security_env(
            origin_keys,
            self.public_origin,
            self.allow_insecure_loopback,
            self.trusted_proxy_ips,
            self.trusted_proxy_cidrs,
        )
    }
}
