//! Docker Basic credentials carrying external OIDC JWT with repository-specific RBAC.

use crate::config::{RegistryGatewayConfig, RegistryRole};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{
    HeaderMap,
    header::{AUTHORIZATION, HOST},
};
use model::{Error, Result};
use registry::{Action, Authorizer};
use std::{net::IpAddr, sync::Arc};
use zeroize::Zeroizing;

pub struct IdentityAuthorizer {
    authority: Arc<auth::Authority>,
    roles: Vec<RegistryRole>,
    host: String,
    default_port: u16,
    proxy_ips: Vec<IpAddr>,
    proxy_networks: Vec<ipnet::IpNet>,
    insecure_loopback: bool,
}

impl IdentityAuthorizer {
    pub fn new(authority: Arc<auth::Authority>, config: &RegistryGatewayConfig) -> Result<Self> {
        let origin = config.origin()?;
        Ok(Self {
            authority,
            roles: config.roles.clone(),
            host: origin[url::Position::BeforeHost..url::Position::AfterPort].to_owned(),
            default_port: if origin.scheme() == "https" { 443 } else { 80 },
            proxy_ips: config.trusted_proxy_ips.clone(),
            proxy_networks: config
                .trusted_proxy_cidrs
                .iter()
                .map(|cidr| {
                    cidr.parse()
                        .map_err(|_| Error::InvalidArgument("invalid registry proxy network"))
                })
                .collect::<Result<_>>()?,
            insecure_loopback: config.allow_insecure_loopback && config.bind.ip().is_loopback(),
        })
    }

    fn transport(&self, peer: IpAddr, headers: &HeaderMap) -> Result<()> {
        let trusted = self.proxy_ips.contains(&peer)
            || self.proxy_networks.iter().any(|net| net.contains(&peer));
        verify_transport(
            &self.host,
            self.default_port,
            trusted,
            self.insecure_loopback && peer.is_loopback(),
            headers,
        )
    }
}

fn verify_transport(
    expected_host: &str,
    default_port: u16,
    trusted: bool,
    insecure_loopback: bool,
    headers: &HeaderMap,
) -> Result<()> {
    let host = single(headers, HOST.as_str())
        .ok_or(Error::InvalidArgument("registry Host is required"))?;
    if !matches!(
        (host_port(host, default_port), host_port(expected_host, default_port)),
        (Some(actual), Some(expected)) if actual == expected
    ) {
        return Err(Error::InvalidArgument(
            "registry Host does not match public origin",
        ));
    }
    let secure = if trusted {
        single(headers, "x-forwarded-proto") == Some("https")
    } else {
        insecure_loopback && !headers.contains_key("x-forwarded-proto")
    };
    if !secure {
        return Err(Error::InvalidArgument(
            "registry credentials require a trusted HTTPS transport",
        ));
    }
    Ok(())
}

fn host_port(value: &str, default_port: u16) -> Option<(String, u16)> {
    if value.len() > 2048 || value.contains('@') {
        return None;
    }
    let authority = value.parse::<http::uri::Authority>().ok()?;
    let raw_host = authority.host();
    if raw_host.is_empty() {
        return None;
    }
    let suffix = value.strip_prefix(raw_host)?;
    let port = if suffix.is_empty() {
        default_port
    } else {
        let digits = suffix.strip_prefix(':')?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u16>().ok()?
    };
    let host = raw_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(raw_host);
    let host = host
        .parse::<IpAddr>()
        .map_or_else(|_| host.to_ascii_lowercase(), |ip| ip.to_string());
    Some((host, port))
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        None
    } else {
        Some(value)
    }
}

fn credentials(headers: &HeaderMap) -> Option<(String, Zeroizing<String>)> {
    let value = single(headers, AUTHORIZATION.as_str())?;
    if value.len() > 24 * 1024 {
        return None;
    }
    let value = value.trim_matches([' ', '\t']);
    let (scheme, encoded) = value.split_once(' ')?;
    let encoded = encoded.trim_start_matches(' ');
    if !scheme.eq_ignore_ascii_case("basic")
        || encoded.is_empty()
        || encoded.contains(char::is_whitespace)
    {
        return None;
    }
    let decoded = Zeroizing::new(STANDARD.decode(encoded).ok()?);
    let decoded = std::str::from_utf8(&decoded).ok()?;
    let (alias, jwt) = decoded.split_once(':')?;
    if alias.is_empty()
        || alias.len() > 128
        || !alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || jwt.is_empty()
        || jwt.len() > 16 * 1024
    {
        return None;
    }
    Some((alias.into(), Zeroizing::new(jwt.into())))
}

fn selected(role: &RegistryRole, identity: &auth::identity::Identity) -> bool {
    role.enabled
        && (role.allow_any_authenticated
            || role.subjects_any.contains(&identity.subject)
            || role.groups_any.iter().any(|g| identity.groups.contains(g))
            || role.roles_any.iter().any(|r| identity.roles.contains(r)))
}

fn permitted(role: &RegistryRole, repository: Option<&str>, action: Action) -> bool {
    match action {
        Action::Discover => true,
        Action::Catalog => role.catalog,
        Action::Pull | Action::Push | Action::Delete => repository.is_some_and(|repo| {
            role.repositories.iter().any(|grant| {
                glob(&grant.repository, repo)
                    && match action {
                        Action::Pull => grant.pull,
                        Action::Push => grant.push,
                        Action::Delete => grant.delete,
                        _ => false,
                    }
            })
        }),
    }
}

fn glob(pattern: &str, value: &str) -> bool {
    let (p, v) = (pattern.as_bytes(), value.as_bytes());
    let (mut i, mut j, mut star, mut retry) = (0, 0, None, 0);
    while j < v.len() {
        if i < p.len() && (p[i] == b'?' || p[i] == v[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == b'*' {
            star = Some(i);
            i += 1;
            retry = j;
        } else if let Some(s) = star {
            retry += 1;
            j = retry;
            i = s + 1;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == b'*' {
        i += 1;
    }
    i == p.len()
}

#[async_trait::async_trait]
impl Authorizer for IdentityAuthorizer {
    async fn authorize(
        &self,
        peer: IpAddr,
        headers: &HeaderMap,
        repository: Option<&str>,
        action: Action,
    ) -> Result<Option<String>> {
        self.transport(peer, headers)?;
        let Some((alias, jwt)) = credentials(headers) else {
            return Ok(None);
        };
        let Some(role) = self
            .roles
            .iter()
            .find(|role| role.name == alias && role.enabled)
        else {
            return Ok(None);
        };
        let identity = match self.authority.verify_identity(&jwt).await {
            Ok(identity) => identity,
            Err(Error::Unauthorized) => return Ok(None),
            Err(error) => return Err(error),
        };
        if !selected(role, &identity) || !permitted(role, repository, action) {
            return Ok(None);
        }
        let verb = match action {
            Action::Discover => None,
            Action::Pull => Some("pull"),
            Action::Push => Some("push"),
            Action::Delete => Some("delete"),
            Action::Catalog => Some("catalog"),
        };
        if let Some(verb) = verb
            && !self.authority.rbac_allows_identity(
                &identity,
                "registry",
                verb,
                repository.unwrap_or("*"),
            )
        {
            return Ok(None);
        }
        Ok(Some(identity.principal(&format!("registry:{}", role.name))))
    }

    fn challenge(&self, _repository: Option<&str>, _action: Action) -> String {
        "Basic realm=\"Gamja Registry\", charset=\"UTF-8\"".into()
    }
}
