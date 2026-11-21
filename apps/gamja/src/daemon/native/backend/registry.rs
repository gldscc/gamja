//! Docker Basic credentials carry an external OIDC JWT; authorization is repository-specific.
use super::super::config::{Registry, RegistryRole};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{
    HeaderMap,
    header::{AUTHORIZATION, HOST},
};
use model::{Error, Result};
use registry::{Action, Authorizer};
use std::{net::IpAddr, sync::Arc};
use zeroize::Zeroizing;

pub struct Identity {
    authority: Arc<auth::Authority>,
    roles: Vec<RegistryRole>,
    host: String,
    default_port: u16,
    proxy_ips: Vec<IpAddr>,
    proxy_networks: Vec<ipnet::IpNet>,
    insecure_loopback: bool,
}
impl Identity {
    pub fn new(authority: Arc<auth::Authority>, config: &Registry) -> Result<Self> {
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
            || self
                .proxy_networks
                .iter()
                .any(|network| network.contains(&peer));
        transport(
            &self.host,
            self.default_port,
            trusted,
            self.insecure_loopback && peer.is_loopback(),
            headers,
        )
    }
}
fn transport(
    expected_host: &str,
    default_port: u16,
    trusted: bool,
    insecure_loopback: bool,
    headers: &HeaderMap,
) -> Result<()> {
    let host = single(headers, HOST.as_str())
        .ok_or(Error::InvalidArgument("registry Host is required"))?;
    if !matches!((host_port(host, default_port),host_port(expected_host, default_port)), (Some(actual), Some(expected)) if actual == expected)
    {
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
        .and_then(|host| host.strip_suffix(']'))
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
        Action::Pull | Action::Push | Action::Delete => repository.is_some_and(|repository| {
            role.repositories.iter().any(|grant| {
                glob(&grant.repository, repository)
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
// Both inputs are bounded at configuration/protocol boundaries; '*' includes repository '/'.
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
impl Authorizer for Identity {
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
pub(crate) fn console_grants(
    roles: &[RegistryRole],
    identity: &auth::identity::Identity,
    repository: Option<&str>,
) -> auth::user::registry::Grants {
    let mut out = auth::user::registry::Grants::default();
    for role in roles.iter().filter(|role| selected(role, identity)) {
        out.any_access |= role.catalog
            || role
                .repositories
                .iter()
                .any(|g| g.pull || g.push || g.delete);
        out.any_push |= role.repositories.iter().any(|g| g.push);
        out.any_pull |= role.repositories.iter().any(|g| g.pull);
        out.catalog |= role.catalog;
        if permitted(role, repository, Action::Pull) {
            out.pull = true;
            out.pull_aliases.push(role.name.clone());
        }
        if permitted(role, repository, Action::Push) {
            out.push = true;
            out.push_aliases.push(role.name.clone());
        }
        out.delete |= permitted(role, repository, Action::Delete);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn role() -> RegistryRole {
        RegistryRole {
            name: "writer".into(),
            enabled: true,
            subjects_any: vec![],
            groups_any: vec!["engineering".into()],
            roles_any: vec![],
            allow_any_authenticated: false,
            catalog: false,
            repositories: vec![super::super::super::config::RepositoryGrant {
                repository: "engineering/*".into(),
                pull: true,
                push: true,
                delete: false,
            }],
        }
    }
    #[test]
    fn grants_are_explicit_and_independent() {
        let r = role();
        let id = auth::identity::Identity {
            issuer: "https://issuer.test".into(),
            subject: "subject".into(),
            groups: vec!["engineering".into()],
            roles: vec![],
            claims: Default::default(),
        };
        assert!(selected(&r, &id));
        assert!(permitted(&r, Some("engineering/app"), Action::Pull));
        assert!(permitted(&r, Some("engineering/app"), Action::Push));
        assert!(!permitted(&r, Some("finance/app"), Action::Pull));
        assert!(!permitted(&r, Some("engineering/app"), Action::Delete));
        assert!(!permitted(&r, None, Action::Catalog));
        assert!(!selected(
            &r,
            &auth::identity::Identity {
                groups: vec![],
                ..id
            }
        ));
    }
    #[test]
    fn basic_parser_rejects_duplicates_and_bad_alias() {
        let mut h = HeaderMap::new();
        h.insert(
            AUTHORIZATION,
            format!("Basic {}", STANDARD.encode("writer:jwt.token.value"))
                .parse()
                .unwrap(),
        );
        assert_eq!(credentials(&h).unwrap().0, "writer");
        h.insert(
            AUTHORIZATION,
            format!("bAsIc   {}", STANDARD.encode("writer:jwt.token.value"))
                .parse()
                .unwrap(),
        );
        assert_eq!(credentials(&h).unwrap().0, "writer");
        h.append(AUTHORIZATION, "Basic Zm9vOmJhcg==".parse().unwrap());
        assert!(credentials(&h).is_none());
        h.clear();
        h.insert(
            AUTHORIZATION,
            format!("Basic {}", STANDARD.encode("non ascii한:token"))
                .parse()
                .unwrap(),
        );
        assert!(credentials(&h).is_none());
    }
    #[test]
    fn transport_requires_actual_proxy_and_single_https_header() {
        let mut h = HeaderMap::new();
        h.insert(HOST, "registry.example.test".parse().unwrap());
        assert!(transport("registry.example.test", 443, false, false, &h).is_err());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(transport("registry.example.test", 443, false, false, &h).is_err());
        assert!(transport("registry.example.test", 443, true, false, &h).is_ok());
        h.append("x-forwarded-proto", "http".parse().unwrap());
        assert!(transport("registry.example.test", 443, true, false, &h).is_err());
        h.remove("x-forwarded-proto");
        assert!(transport("registry.example.test", 443, false, true, &h).is_ok());
        assert!(transport("wrong.example.test", 443, false, true, &h).is_err());
    }
    #[test]
    fn host_authority_accepts_effective_default_ports_and_ipv6() {
        assert_eq!(
            host_port("registry.example:443", 443),
            host_port("REGISTRY.EXAMPLE", 443)
        );
        assert_eq!(
            host_port("registry.example:80", 80),
            host_port("registry.example", 80)
        );
        assert_ne!(
            host_port("registry.example:8443", 443),
            host_port("registry.example", 443)
        );
        assert_eq!(
            host_port("[::1]:443", 443),
            host_port("[0:0:0:0:0:0:0:1]", 443)
        );
        for bad in [
            "user@registry.example",
            "registry.example/path",
            "registry.example?x",
            "registry.example#x",
            "registry.example:",
            "registry.example:abc",
            "registry.example:65536",
        ] {
            assert!(host_port(bad, 443).is_none(), "{bad}");
        }
        let mut h = HeaderMap::new();
        h.insert(HOST, "registry.example:443".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(transport("registry.example", 443, true, false, &h).is_ok());
        h.append(HOST, "registry.example".parse().unwrap());
        assert!(transport("registry.example", 443, true, false, &h).is_err());
    }
    #[test]
    fn glob_bounds_prefixes() {
        assert!(glob("team/*", "team/image"));
        assert!(!glob("team/*", "team2/image"));
        assert!(glob("team/a?c", "team/abc"));
        assert!(!glob("team/a?c", "team/ac"));
    }
}
