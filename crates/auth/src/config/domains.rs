//! Cohesive domain sub-configurations and validation helpers for [`super::Config`].

use crate::{ExternalAuthState, OidcConfig, SamlConfig, ScimConfig, authz, oidc, webdav};
use contracts::ops::WorkloadOidcIssuerConfig;
use model::{Error, Result};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};
use zeroize::Zeroizing;

pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send>> + Send + Sync;

/// Network origin, loopback override, and reverse-proxy trust configuration for [`super::Config`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthNetworkConfig {
    pub public_origin: url::Url,
    pub s3_endpoint: Option<String>,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// Explicit proxy networks for dynamic ingress Pod addresses; pair with network policy.
    pub trusted_proxy_cidrs: Vec<ipnet::IpNet>,
    /// When `true`, browser `Accept: text/html` OIDC/SAML callbacks redirect to `/console/`.
    pub console_redirect_enabled: bool,
}

impl AuthNetworkConfig {
    pub fn new(public_origin: &str) -> Result<Self> {
        let origin = url::Url::parse(public_origin)
            .map_err(|_| Error::InvalidArgument("invalid public origin".into()))?;
        Ok(Self {
            public_origin: origin,
            s3_endpoint: None,
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            console_redirect_enabled: false,
        })
    }

    /// Construct from unparsed gateway origin URL and reverse-proxy trust settings.
    pub fn from_parts(
        public_origin: &str,
        allow_insecure_loopback: bool,
        trusted_proxy_ips: &[IpAddr],
        trusted_proxy_cidrs: &[String],
        s3_endpoint: Option<&str>,
    ) -> Result<Self> {
        let mut net = Self::new(public_origin)?;
        net.allow_insecure_loopback = allow_insecure_loopback;
        net.s3_endpoint = s3_endpoint.map(str::to_owned);
        net.trusted_proxy_ips = trusted_proxy_ips.to_vec();
        net.trusted_proxy_cidrs = trusted_proxy_cidrs
            .iter()
            .map(|c| {
                c.parse()
                    .map_err(|e| Error::invalid_input("invalid trusted proxy CIDR", e))
            })
            .collect::<Result<_>>()?;
        Ok(net)
    }

    pub fn validate(&self) -> Result<()> {
        validate_auth_network(
            &self.public_origin,
            self.allow_insecure_loopback,
            &self.trusted_proxy_ips,
            &self.trusted_proxy_cidrs,
        )
    }

    #[cfg(test)]
    pub fn trusts_proxy(&self, peer: IpAddr) -> bool {
        crate::http::front_door::TrustedProxy::trusts_peer_slices(
            &self.trusted_proxy_ips,
            &self.trusted_proxy_cidrs,
            peer,
        )
    }

    pub fn accepts_transport(&self, peer: IpAddr, forwarded_proto: Option<&str>) -> bool {
        crate::http::front_door::TrustedProxy::accepts_transport_for(
            &self.trusted_proxy_ips,
            &self.trusted_proxy_cidrs,
            peer,
            forwarded_proto,
        )
    }
}

/// Session, temporary credential, login flow, and static access key capacity and TTL bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthSessionLimits {
    pub session_ttl: Duration,
    pub credential_max_ttl: Duration,
    pub max_sessions: u64,
    pub max_credentials: u64,
    pub max_flows: u64,
    pub max_static_keys: u64,
}

impl Default for AuthSessionLimits {
    fn default() -> Self {
        Self {
            session_ttl: Duration::from_secs(Self::DEFAULT_SESSION_TTL_SECS),
            credential_max_ttl: Duration::from_secs(Self::DEFAULT_CREDENTIAL_MAX_TTL_SECS),
            max_sessions: 4096,
            max_credentials: 4096,
            max_flows: 1024,
            max_static_keys: 2048,
        }
    }
}

impl AuthSessionLimits {
    pub const DEFAULT_SESSION_TTL_SECS: u64 = 3600;
    pub const DEFAULT_CREDENTIAL_MAX_TTL_SECS: u64 = 3600;

    pub const fn default_session_ttl_secs() -> u64 {
        Self::DEFAULT_SESSION_TTL_SECS
    }

    pub const fn default_credential_max_ttl_secs() -> u64 {
        Self::DEFAULT_CREDENTIAL_MAX_TTL_SECS
    }

    pub fn validate(&self) -> Result<()> {
        if self.session_ttl < Duration::from_secs(1)
            || self.session_ttl > Duration::from_secs(86400)
            || self.credential_max_ttl < Duration::from_secs(authz::MIN_SESSION_SECS)
            || self.credential_max_ttl > Duration::from_secs(authz::MAX_SESSION_SECS)
            || self.max_sessions == 0
            || self.max_sessions > 65536
            || self.max_credentials == 0
            || self.max_credentials > 65536
            || self.max_flows == 0
            || self.max_flows > 8192
            || self.max_static_keys == 0
            || self.max_static_keys > 65536
        {
            return Err(Error::InvalidArgument(
                "invalid authority configuration or TLS origin".into(),
            ));
        }
        Ok(())
    }
}

/// External identity providers (OIDC, SAML, SCIM), startup `_gamja.idp.oidc` seed issuers,
/// and bootstrap admin settings.
pub struct AuthIdentityProviders {
    pub oidc: Option<OidcConfig>,
    /// Optional startup seed persisted into `_gamja.idp.oidc` when the table is initially empty.
    pub seed_workload_oidc_issuers: Vec<WorkloadOidcIssuerConfig>,
    pub saml: Option<SamlConfig>,
    pub scim: ScimConfig,
    pub bootstrap_admin_password: Option<Zeroizing<String>>,
    pub claim_to_tag: BTreeMap<String, String>,
    pub claim_capture: Vec<String>,
}

impl Default for AuthIdentityProviders {
    fn default() -> Self {
        Self {
            oidc: None,
            seed_workload_oidc_issuers: Vec::new(),
            saml: None,
            scim: ScimConfig::new(),
            bootstrap_admin_password: None,
            claim_to_tag: BTreeMap::new(),
            claim_capture: Vec::new(),
        }
    }
}

impl AuthIdentityProviders {
    pub fn validate(&self, allow_insecure_loopback: bool) -> Result<()> {
        validate_auth_identity_providers(
            self.oidc.as_ref(),
            &self.seed_workload_oidc_issuers,
            self.saml.as_ref(),
            &self.scim,
            allow_insecure_loopback,
        )?;
        ExternalAuthState::validate_claim_mappings(&self.claim_to_tag, &self.claim_capture)?;
        self.to_external_auth_state()
            .validate(allow_insecure_loopback)
    }

    pub fn to_external_auth_state(&self) -> ExternalAuthState {
        ExternalAuthState {
            oidc: self.oidc.clone(),
            saml: self.saml.clone(),
            scim: self.scim.clone(),
        }
    }
}

/// Optional WebDAV, memory-reservation, and denial-telemetry ports wired into [`crate::Authority`].
#[derive(Default)]
pub struct AuthBackendPorts {
    pub webdav: Option<Arc<dyn webdav::Service>>,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    pub authz_denial_sink: Option<authz::DenialEventSink>,
}

pub(super) fn validate_auth_network(
    url: &url::Url,
    allow_insecure_loopback: bool,
    trusted_proxy_ips: &[IpAddr],
    trusted_proxy_cidrs: &[ipnet::IpNet],
) -> Result<()> {
    if url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || !secure_url(url, allow_insecure_loopback)
        || trusted_proxy_ips.len() > 16
        || trusted_proxy_cidrs.len() > 16
    {
        return Err(Error::InvalidArgument(
            "invalid authority configuration or TLS origin".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_auth_identity_providers(
    oidc: Option<&OidcConfig>,
    seed_workload_oidc: &[WorkloadOidcIssuerConfig],
    saml: Option<&SamlConfig>,
    scim: &ScimConfig,
    allow_insecure_loopback: bool,
) -> Result<()> {
    if let Some(oidc) = oidc {
        oidc.validate(allow_insecure_loopback)?;
    }
    let _ = oidc::validate_workload_issuer_list(seed_workload_oidc, allow_insecure_loopback)?;
    if let Some(saml) = saml {
        saml.validate(allow_insecure_loopback)?;
    }
    scim.validate()?;
    Ok(())
}

pub(crate) fn secure_url(url: &url::Url, allow_loopback: bool) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(raw_host) = url.host_str() else {
        return false;
    };
    let host = raw_host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() || contracts::ssrf::is_obfuscated_numeric_host(&host) {
        return false;
    }
    let is_https = url.scheme() == "https";
    let is_http = url.scheme() == "http";
    if !is_https && !is_http {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if contracts::ssrf::is_loopback_ip(ip) {
            return is_https || allow_loopback;
        }
        if !is_https {
            return false;
        }
        // Reject link-local/IMDS, unspecified, multicast, broadcast, CGNAT, and mapped loopback;
        // RFC1918 private IPs remain configurable only for explicit in-cluster K8s workload overrides
        // (outbound HTTP fetches still enforce `SsrfSafeResolver` + `validate_external_url`).
        return match ip {
            IpAddr::V4(v4) => v4.is_private() || !contracts::ssrf::is_forbidden_ipv4(v4),
            IpAddr::V6(v6) => !contracts::ssrf::is_forbidden_ipv6(v6),
        };
    }
    if host == "localhost" {
        return is_https || allow_loopback;
    }
    is_https
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuthFileSettings;

    #[test]
    fn file_settings_ttl_defaults_match_session_limits_and_preserve_overrides() -> Result<()> {
        let limits = AuthSessionLimits::default();
        assert_eq!(
            limits.session_ttl,
            Duration::from_secs(AuthSessionLimits::DEFAULT_SESSION_TTL_SECS)
        );
        assert_eq!(
            limits.credential_max_ttl,
            Duration::from_secs(AuthSessionLimits::DEFAULT_CREDENTIAL_MAX_TTL_SECS)
        );

        let net = AuthNetworkConfig::new("https://console.gamja.local")?;
        for settings in [
            serde_json::from_str::<AuthFileSettings>("{}").unwrap(),
            AuthFileSettings::default(),
        ] {
            assert_eq!(settings.session_ttl_seconds, limits.session_ttl.as_secs());
            assert_eq!(
                settings.credential_max_ttl_seconds,
                limits.credential_max_ttl.as_secs()
            );
            assert_eq!(settings.to_auth_config(net.clone())?.limits, limits);
        }

        let only_session: AuthFileSettings =
            serde_json::from_str(r#"{"session_ttl_seconds":1800}"#).unwrap();
        let cfg = only_session.to_auth_config(net.clone())?;
        assert_eq!(
            (cfg.limits.session_ttl, cfg.limits.credential_max_ttl),
            (Duration::from_secs(1800), limits.credential_max_ttl)
        );

        let only_cred: AuthFileSettings =
            serde_json::from_str(r#"{"credential_max_ttl_seconds":900}"#).unwrap();
        let cfg = only_cred.to_auth_config(net.clone())?;
        assert_eq!(
            (cfg.limits.session_ttl, cfg.limits.credential_max_ttl),
            (limits.session_ttl, Duration::from_secs(900))
        );

        for invalid_json in [
            r#"{"session_ttl_seconds":0}"#,
            r#"{"session_ttl_seconds":86401}"#,
            r#"{"credential_max_ttl_seconds":0}"#,
            r#"{"credential_max_ttl_seconds":86401}"#,
        ] {
            let parsed: AuthFileSettings = serde_json::from_str(invalid_json).unwrap();
            assert!(
                parsed.to_auth_config(net.clone()).is_err(),
                "{invalid_json}"
            );
        }
        Ok(())
    }
}
