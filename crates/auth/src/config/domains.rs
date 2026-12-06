//! Cohesive domain sub-configurations and validation helpers for [`super::Config`].

use crate::{
    ExternalAuthState, Mapping, OidcConfig, SamlConfig, ScimConfig, WorkloadOidcConfig, authz,
    http, oidc, rbac, user, webdav,
};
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

    pub fn trusts_proxy(&self, peer: IpAddr) -> bool {
        trusts_proxy_peer(&self.trusted_proxy_ips, &self.trusted_proxy_cidrs, peer)
    }

    pub fn accepts_transport(&self, peer: IpAddr, forwarded_proto: Option<&str>) -> bool {
        if self.trusts_proxy(peer) {
            forwarded_proto == Some("https")
        } else {
            peer.is_loopback()
        }
    }
}

/// Session, temporary credential, login flow, and service-account capacity and TTL bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthSessionLimits {
    pub session_ttl: Duration,
    pub credential_max_ttl: Duration,
    pub max_sessions: u64,
    pub max_credentials: u64,
    pub max_flows: u64,
    pub max_service_accounts: u64,
}

impl Default for AuthSessionLimits {
    fn default() -> Self {
        Self {
            session_ttl: Duration::from_secs(3600),
            credential_max_ttl: Duration::from_secs(3600),
            max_sessions: 4096,
            max_credentials: 4096,
            max_flows: 1024,
            max_service_accounts: 2048,
        }
    }
}

impl AuthSessionLimits {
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
            || self.max_service_accounts == 0
            || self.max_service_accounts > 65536
        {
            return Err(Error::InvalidArgument(
                "invalid authority configuration or TLS origin".into(),
            ));
        }
        Ok(())
    }
}

/// External identity providers (OIDC, workload OIDC, SAML, SCIM), RBAC, and bootstrap admin settings.
pub struct AuthIdentityProviders {
    pub rbac: Option<Arc<rbac::Policy>>,
    pub console_group: Option<String>,
    pub oidc: Option<OidcConfig>,
    pub workload_oidc: Vec<WorkloadOidcConfig>,
    pub saml: Option<SamlConfig>,
    pub scim: ScimConfig,
    pub bootstrap_admin_password: Option<Zeroizing<String>>,
    pub initial_mappings: Vec<Mapping>,
    pub claim_to_tag: BTreeMap<String, String>,
    pub claim_capture: Vec<String>,
}

impl Default for AuthIdentityProviders {
    fn default() -> Self {
        Self {
            rbac: None,
            console_group: None,
            oidc: None,
            workload_oidc: Vec::new(),
            saml: None,
            scim: ScimConfig::new(),
            bootstrap_admin_password: None,
            initial_mappings: Vec::new(),
            claim_to_tag: BTreeMap::new(),
            claim_capture: Vec::new(),
        }
    }
}

impl AuthIdentityProviders {
    pub fn validate(&self, allow_insecure_loopback: bool) -> Result<()> {
        validate_auth_identity_providers(
            self.oidc.as_ref(),
            &self.workload_oidc,
            self.saml.as_ref(),
            &self.scim,
            self.initial_mappings.len(),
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
            admin_claim: None,
            workload_oidc: self.workload_oidc.clone(),
        }
    }
}

/// Optional storage, console UI, WebDAV, container, and memory-reservation ports wired into [`crate::Authority`].
#[derive(Default)]
pub struct AuthBackendPorts {
    pub user_registry: Option<Arc<dyn user::registry::Registry>>,
    pub user_objects: Option<Arc<dyn user::storage::Storage>>,
    pub user_files: Option<Arc<dyn user::storage::Storage>>,
    pub user_catalog: Option<Arc<dyn user::Catalog>>,
    pub user_usage: Option<Arc<dyn contracts::usage::StorageUsageProvider>>,
    /// Optional static console and read-only telemetry, served by the same authenticated listener.
    pub console: Option<Arc<dyn http::console::ConsoleUi>>,
    pub uploads: Option<Arc<dyn user::uploads::Uploads>>,
    pub webdav: Option<Arc<dyn webdav::Service>>,
    pub containers: Option<Arc<dyn contracts::containers::Directory>>,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    pub authz_state: Option<Arc<dyn contracts::StateStore>>,
    pub authz_resource_state: Option<Arc<dyn contracts::StateStore>>,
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
    workload_oidc: &[WorkloadOidcConfig],
    saml: Option<&SamlConfig>,
    scim: &ScimConfig,
    initial_mappings_len: usize,
    allow_insecure_loopback: bool,
) -> Result<()> {
    if initial_mappings_len > 64 {
        return Err(Error::InvalidArgument(
            "invalid authority configuration or TLS origin".into(),
        ));
    }
    if let Some(oidc) = oidc {
        oidc.validate(allow_insecure_loopback)?;
    }
    oidc::WorkloadOidcConfig::validate_workload_list(workload_oidc, allow_insecure_loopback)?;
    if let Some(saml) = saml {
        saml.validate(allow_insecure_loopback)?;
    }
    scim.validate()?;
    Ok(())
}

pub(super) fn trusts_proxy_peer(
    trusted_proxy_ips: &[IpAddr],
    trusted_proxy_cidrs: &[ipnet::IpNet],
    peer: IpAddr,
) -> bool {
    trusted_proxy_ips.contains(&peer)
        || trusted_proxy_cidrs
            .iter()
            .any(|network| network.contains(&peer))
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
