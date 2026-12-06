//! OCI Registry Role-First JWT / WebIdentity entry and `auth::authz::Authorizer` enforcement.

use crate::config::RegistryGatewayConfig;
use auth::sts::AssumeWebIdentityParams;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use contracts::{authz::Principal, registry::RegistryRole};
use gateway_kit::security::SecuritySyncTracker;
use http::{
    HeaderMap,
    header::{AUTHORIZATION, HOST},
};
use model::{
    Error, Result,
    cache::ShardedTtlClockCache,
    time::{now_ms, now_secs},
};
use registry::{Action, Authorizer};
use serde_json::Value;
use std::{net::IpAddr, sync::Arc, time::Duration};
use zeroize::Zeroizing;

const ROLE_SESSION_CACHE_CAP: usize = 4_096;
const ROLE_SESSION_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Clone)]
struct CachedRoleSession {
    principal: Principal,
    principal_id: String,
    subject: Option<String>,
    expires_at: u64,
    authz_epoch: u64,
    revocation_epoch: u64,
}

pub struct IdentityAuthorizer {
    authority: Arc<auth::Authority>,
    roles: Vec<RegistryRole>,
    role_claim: String,
    host: String,
    default_port: u16,
    proxy_ips: Vec<IpAddr>,
    proxy_networks: Vec<ipnet::IpNet>,
    insecure_loopback: bool,
    sync_tracker: Arc<SecuritySyncTracker>,
    session_cache: ShardedTtlClockCache<model::ChunkId, CachedRoleSession>,
}

impl IdentityAuthorizer {
    pub fn new(
        authority: Arc<auth::Authority>,
        config: &RegistryGatewayConfig,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Result<Self> {
        let origin = config.origin_url()?;
        Ok(Self {
            authority,
            roles: config.roles.clone(),
            role_claim: config.authz.role_claim.clone(),
            host: origin[url::Position::BeforeHost..url::Position::AfterPort].to_owned(),
            default_port: if origin.scheme() == "https" { 443 } else { 80 },
            proxy_ips: config.origin.trusted_proxy_ips.clone(),
            proxy_networks: config
                .origin
                .trusted_proxy_cidrs
                .iter()
                .map(|cidr| {
                    cidr.parse().map_err(|_| {
                        Error::InvalidArgument("invalid registry proxy network".into())
                    })
                })
                .collect::<Result<_>>()?,
            insecure_loopback: config.origin.allow_insecure_loopback
                && config.base.bind.ip().is_loopback(),
            sync_tracker,
            session_cache: ShardedTtlClockCache::new(
                ROLE_SESSION_CACHE_CAP,
                ROLE_SESSION_CACHE_TTL,
            ),
        })
    }

    fn transport(&self, peer: IpAddr, headers: &HeaderMap) -> Result<bool> {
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

    async fn resolve_role_session(
        &self,
        role_arn: &str,
        jwt: &str,
    ) -> Result<Option<CachedRoleSession>> {
        let authz_epoch = self.authority.authz_store().epoch()?;
        let revocation_epoch = self.authority.local_revocation_epoch();
        let cache_key = session_cache_digest(role_arn, jwt);
        let now = now_secs();
        if let Some(hit) = self.session_cache.get(&cache_key)
            && hit.authz_epoch == authz_epoch
            && hit.revocation_epoch == revocation_epoch
            && hit.expires_at > now
        {
            return Ok(Some(hit));
        }

        let creds = match self
            .authority
            .assume_web_identity_params(AssumeWebIdentityParams {
                token: jwt,
                role_arn,
                session_name: "gw-registry",
                ..Default::default()
            })
            .await
        {
            Ok(creds) => creds,
            Err(Error::Unauthorized | Error::InvalidArgument(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        let Some(session) = self.authority.signing_session(&creds.access_key_id).await? else {
            return Ok(None);
        };
        let Some(principal) = session.authz_principal().cloned() else {
            return Ok(None);
        };
        let cached = CachedRoleSession {
            subject: principal.sub().map(str::to_owned),
            principal_id: session.credential.principal,
            expires_at: creds.expiration,
            principal,
            authz_epoch,
            revocation_epoch,
        };
        self.session_cache.insert(cache_key, cached.clone());
        Ok(Some(cached))
    }

    fn resolve_authz_role_arn(&self, alias: Option<&str>, jwt: &str) -> Result<Option<String>> {
        let (claim_role, claim_ns) = untrusted_jwt_role_hints(jwt, &self.role_claim);
        let hint = alias.or(claim_role.as_deref());
        let Some(raw) = hint else {
            return Ok(None);
        };
        for candidate in candidate_role_arns(raw, claim_ns.as_deref()) {
            if self
                .authority
                .authz_store()
                .resolve_role_by_arn(&candidate)?
                .is_some()
            {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }
}

fn verify_transport(
    expected_host: &str,
    default_port: u16,
    trusted: bool,
    insecure_loopback: bool,
    headers: &HeaderMap,
) -> Result<bool> {
    let host = single(headers, HOST.as_str())
        .ok_or(Error::InvalidArgument("registry Host is required".into()))?;
    if !matches!(
        (host_port(host, default_port), host_port(expected_host, default_port)),
        (Some(actual), Some(expected)) if actual == expected
    ) {
        return Err(Error::InvalidArgument(
            "registry Host does not match public origin".into(),
        ));
    }
    let https = if trusted {
        single(headers, "x-forwarded-proto") == Some("https")
    } else {
        insecure_loopback && !headers.contains_key("x-forwarded-proto")
    };
    if !https {
        return Err(Error::InvalidArgument(
            "registry credentials require a trusted HTTPS transport".into(),
        ));
    }
    Ok(trusted && single(headers, "x-forwarded-proto") == Some("https"))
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

fn extract_credentials(headers: &HeaderMap) -> Option<(Option<String>, Zeroizing<String>)> {
    let value = single(headers, AUTHORIZATION.as_str())?;
    if value.len() > 24 * 1024 {
        return None;
    }
    let value = value.trim_matches([' ', '\t']);
    let (scheme, credential) = value.split_once(' ')?;
    let credential = credential.trim_start_matches(' ');
    if credential.is_empty() || credential.contains(char::is_whitespace) {
        return None;
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        if credential.len() > 16 * 1024 {
            return None;
        }
        return Some((None, Zeroizing::new(credential.into())));
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = Zeroizing::new(STANDARD.decode(credential).ok()?);
    let decoded = std::str::from_utf8(&decoded).ok()?;
    let (alias, jwt) = decoded.split_once(':')?;
    if alias.is_empty()
        || alias.len() > 256
        || !alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-:/".contains(&b))
        || jwt.is_empty()
        || jwt.len() > 16 * 1024
    {
        return None;
    }
    let role_hint = if matches!(alias, "bearer" | "_jwt") {
        None
    } else {
        Some(alias.into())
    };
    Some((role_hint, Zeroizing::new(jwt.into())))
}

fn untrusted_jwt_role_hints(jwt: &str, role_claim: &str) -> (Option<String>, Option<String>) {
    let Some(payload_b64) = jwt.split('.').nth(1) else {
        return (None, None);
    };
    let Ok(raw) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return (None, None);
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
        return (None, None);
    };
    let role = val
        .get(role_claim)
        .and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Array(arr) => arr.first().and_then(|e| e.as_str()).map(str::to_owned),
            _ => None,
        })
        .or_else(|| {
            val.get("roles")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    let ns = val
        .get("ns")
        .or_else(|| val.get("namespace"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    (role, ns)
}

fn candidate_role_arns(raw: &str, claim_ns: Option<&str>) -> Vec<String> {
    if raw.starts_with("arn:") {
        return vec![raw.to_owned()];
    }
    if let Some((ns, name)) = raw.split_once('/')
        && !ns.is_empty()
        && !name.is_empty()
    {
        return vec![format!("arn:gamja:iam::{ns}:role/{name}")];
    }
    let mut out = Vec::with_capacity(2);
    if let Some(ns) = claim_ns.filter(|ns| !ns.is_empty() && *ns != "root") {
        out.push(format!("arn:gamja:iam::{ns}:role/{raw}"));
    }
    out.push(format!("arn:gamja:iam::root:role/{raw}"));
    out
}

fn session_cache_digest(role_arn: &str, jwt: &str) -> model::ChunkId {
    let mut buf = Vec::with_capacity(role_arn.len() + 1 + jwt.len());
    buf.extend_from_slice(role_arn.as_bytes());
    buf.push(0);
    buf.extend_from_slice(jwt.as_bytes());
    model::ChunkId::from_bytes(&buf)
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
                model::pattern::glob_match(&grant.repository, repo)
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

fn iam_action_and_resource(action: Action, repository: Option<&str>) -> (&'static str, String) {
    let iam_action = match action {
        Action::Discover => "registry:Discover",
        Action::Catalog => "registry:Catalog",
        Action::Pull => "registry:Pull",
        Action::Push => "registry:Push",
        Action::Delete => "registry:Delete",
    };
    let resource = match repository {
        Some(repo) => format!("arn:gamja:registry:::repository/{repo}"),
        None => "arn:gamja:registry:::catalog".to_owned(),
    };
    (iam_action, resource)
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
        let secure_proxy = self.transport(peer, headers)?;
        if self.sync_tracker.is_stale_configured(now_ms()) {
            return Ok(None);
        }
        let Some((alias, jwt)) = extract_credentials(headers) else {
            return Ok(None);
        };

        if let Some(role_arn) = self.resolve_authz_role_arn(alias.as_deref(), &jwt)? {
            let Some(session) = self.resolve_role_session(&role_arn, &jwt).await? else {
                return Ok(None);
            };
            let is_write = matches!(action, Action::Push | Action::Delete);
            let sub = session.subject.as_deref();
            if is_write {
                self.authority
                    .check_write_allowed(&session.principal_id, sub)?;
            } else {
                self.authority
                    .check_read_allowed(&session.principal_id, sub)?;
            }
            let (iam_action, resource) = iam_action_and_resource(action, repository);
            let mut req = auth::authz::AuthzRequest::new(iam_action, &resource);
            req.source_ip = Some(peer);
            req.secure_transport = Some(secure_proxy);
            let decision = self
                .authority
                .authorizer()
                .authorize(&session.principal, &req)?;
            if decision.is_allow() {
                return Ok(Some(session.principal_id));
            }
            return Err(Error::Unauthorized);
        }

        let Some(alias) = alias else {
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
        let principal = identity.principal(&format!("registry:{}", role.name));
        let is_write = matches!(action, Action::Push | Action::Delete);
        if is_write {
            self.authority
                .check_write_allowed(&principal, Some(&identity.subject))?;
        } else {
            self.authority
                .check_read_allowed(&principal, Some(&identity.subject))?;
        }
        Ok(Some(principal))
    }

    fn challenge(&self, _repository: Option<&str>, _action: Action) -> String {
        "Basic realm=\"Gamja Registry\", charset=\"UTF-8\"".into()
    }
}
