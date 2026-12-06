//! Role-First JWT / WebIdentity entry and `auth::authz::Authorizer` checks for `/dav/*`.

use crate::config::WebdavGatewayConfig;
use auth::{
    authz::AuthzRequest,
    sts::AssumeWebIdentityParams,
    webdav::{Context as DavContext, Permissions, Reply as DavReply, Service as DavService},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use contracts::{QuarantineSet, authz::Principal};
use gateway_kit::security::SecuritySyncTracker;
use http::{HeaderMap, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Incoming};
use model::{
    ChunkId, Error, Result,
    cache::ShardedTtlClockCache,
    time::{now_ms, now_secs},
};
use serde_json::Value;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::Semaphore;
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

pub(crate) struct WebdavRoleGateway {
    authority: Arc<auth::Authority>,
    dav: Arc<dyn DavService>,
    role_claim: String,
    public_origin: String,
    allow_insecure_loopback: bool,
    proxy_ips: Vec<IpAddr>,
    proxy_cidrs: Vec<ipnet::IpNet>,
    sync_tracker: Arc<SecuritySyncTracker>,
    session_cache: ShardedTtlClockCache<ChunkId, CachedRoleSession>,
    requests: Arc<Semaphore>,
}

impl WebdavRoleGateway {
    pub(crate) fn new(
        authority: Arc<auth::Authority>,
        dav: Arc<dyn DavService>,
        config: &WebdavGatewayConfig,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Result<Self> {
        let proxy_cidrs = config
            .trusted_proxy_cidrs
            .iter()
            .map(|c| {
                c.parse()
                    .map_err(|_| Error::InvalidArgument("invalid webdav proxy CIDR".into()))
            })
            .collect::<Result<Vec<ipnet::IpNet>>>()?;
        let parsed = url::Url::parse(&config.public_origin)
            .map_err(|_| Error::InvalidArgument("invalid webdav public_origin".into()))?;
        let public_origin = parsed.origin().ascii_serialization();
        Ok(Self {
            authority,
            dav,
            role_claim: config.authz.role_claim.clone(),
            public_origin,
            allow_insecure_loopback: config.allow_insecure_loopback,
            proxy_ips: config.trusted_proxy_ips.clone(),
            proxy_cidrs,
            sync_tracker,
            session_cache: ShardedTtlClockCache::new(
                ROLE_SESSION_CACHE_CAP,
                ROLE_SESSION_CACHE_TTL,
            ),
            requests: Arc::new(Semaphore::new(32)),
        })
    }

    pub(crate) fn is_role_first_dav_request(req: &Request<Incoming>) -> bool {
        let path = req.uri().path();
        if path != "/dav" && !path.starts_with("/dav/") {
            return false;
        }
        let Some(raw) = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let raw = raw.trim_matches([' ', '\t']);
        let Some((scheme, cred)) = raw.split_once(' ') else {
            return false;
        };
        if scheme.eq_ignore_ascii_case("bearer") {
            return true;
        }
        if scheme.eq_ignore_ascii_case("basic")
            && let Ok(decoded) = STANDARD.decode(cred.trim())
            && let Ok(text) = std::str::from_utf8(&decoded)
            && let Some((user, pass)) = text.split_once(':')
        {
            return !(user == "oidc" && pass.starts_with("dav1_"));
        }
        false
    }

    pub(crate) async fn handle_role_dav(
        &self,
        request: Request<Incoming>,
        peer: IpAddr,
    ) -> DavReply {
        match self.handle_role_dav_inner(request, peer).await {
            Ok(resp) => resp,
            Err(Error::Unauthorized) => {
                if self.sync_tracker.is_stale_configured(now_ms()) {
                    return boxed_text(
                        StatusCode::FORBIDDEN,
                        "WebDAV security state synchronization is stale",
                    );
                }
                let mut r = boxed_text(StatusCode::UNAUTHORIZED, "WebDAV request denied");
                r.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    header::HeaderValue::from_static(
                        "Basic realm=\"Gamja WebDAV (OIDC token)\", charset=\"UTF-8\"",
                    ),
                );
                r
            }
            Err(err) => {
                if err.to_string().contains("quarantined") {
                    return boxed_text(StatusCode::FORBIDDEN, contracts::QUARANTINED_MSG);
                }
                let status = StatusCode::from_u16(err.http_status())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                boxed_text(status, "WebDAV request denied")
            }
        }
    }

    async fn handle_role_dav_inner(
        &self,
        request: Request<Incoming>,
        peer: IpAddr,
    ) -> Result<DavReply> {
        let permit = self
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("WebDAV request limit reached".into()))?;
        let secure_transport = self.verify_transport(peer, request.headers())?;
        if self.sync_tracker.is_stale_configured(now_ms()) {
            return Err(Error::Unauthorized);
        }
        let headers = request.headers();
        if headers.get_all(header::AUTHORIZATION).iter().count() > 1
            || headers.get_all(header::ORIGIN).iter().count() > 1
        {
            return Err(Error::Unauthorized);
        }
        if headers
            .get(header::ORIGIN)
            .is_some_and(|v| v.to_str().ok() != Some(self.public_origin.as_str()))
        {
            return Err(Error::Unauthorized);
        }
        let (alias, jwt) = extract_jwt_credentials(headers).ok_or(Error::Unauthorized)?;
        let role_arn = self
            .resolve_authz_role_arn(alias.as_deref(), &jwt)?
            .ok_or(Error::Unauthorized)?;
        let session = self
            .resolve_role_session(&role_arn, &jwt)
            .await?
            .ok_or(Error::Unauthorized)?;

        let is_write = !matches!(
            request.method().as_str(),
            "GET" | "HEAD" | "OPTIONS" | "PROPFIND"
        );
        let sub = session.subject.as_deref();
        if is_write {
            self.authority
                .check_write_allowed(&session.principal_id, sub)?;
        } else {
            self.authority
                .check_read_allowed(&session.principal_id, sub)?;
        }

        let permissions = Arc::new(RoleWebdavPermissions {
            authority: Arc::clone(&self.authority),
            principal: session.principal,
            source_ip: Some(peer),
            secure_transport: Some(secure_transport),
        });
        let owner = session.principal_id;
        let origin = self.public_origin.clone();
        self.dav
            .handle(
                request,
                DavContext {
                    owner,
                    origin,
                    permissions,
                    admission: permit,
                },
            )
            .await
    }

    fn verify_transport(&self, peer: IpAddr, headers: &HeaderMap) -> Result<bool> {
        let trusted_proxy = self.proxy_ips.contains(&peer)
            || self.proxy_cidrs.iter().any(|cidr| cidr.contains(&peer));
        let forwarded_https = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|proto| proto.eq_ignore_ascii_case("https"));
        if trusted_proxy {
            if !forwarded_https {
                return Err(Error::Unauthorized);
            }
            return Ok(true);
        }
        if self.allow_insecure_loopback
            && peer.is_loopback()
            && !headers.contains_key("x-forwarded-proto")
        {
            return Ok(false);
        }
        Err(Error::Unauthorized)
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
                session_name: "gw-webdav",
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
}

struct RoleWebdavPermissions {
    authority: Arc<auth::Authority>,
    principal: Principal,
    source_ip: Option<IpAddr>,
    secure_transport: Option<bool>,
}

impl Permissions for RoleWebdavPermissions {
    fn allows(&self, share: &str, path: &str, action: &str) -> bool {
        let iam_action = map_webdav_action(action);
        let resource = webdav_resource_arn(share, path, false);
        let mut req = AuthzRequest::new(iam_action, &resource);
        req.source_ip = self.source_ip;
        req.secure_transport = self.secure_transport;
        self.authority
            .authorizer()
            .authorize(&self.principal, &req)
            .is_ok_and(|d| d.is_allow())
    }

    fn subtree(&self, share: &str, path: &str, actions: &[&str]) -> bool {
        let clean = path.trim_matches('/');
        let folder_arn = webdav_resource_arn(share, clean, false);
        let deep_arn = webdav_resource_arn(share, clean, true);
        actions.iter().all(|action| {
            let iam_action = map_webdav_action(action);
            let mut r1 = AuthzRequest::new(iam_action, &folder_arn);
            r1.source_ip = self.source_ip;
            r1.secure_transport = self.secure_transport;
            let mut r2 = AuthzRequest::new(iam_action, &deep_arn);
            r2.source_ip = self.source_ip;
            r2.secure_transport = self.secure_transport;
            self.authority
                .authorizer()
                .authorize(&self.principal, &r1)
                .is_ok_and(|d| d.is_allow())
                && self
                    .authority
                    .authorizer()
                    .authorize(&self.principal, &r2)
                    .is_ok_and(|d| d.is_allow())
        })
    }
}

fn map_webdav_action(action: &str) -> &'static str {
    match action {
        "share" | "get" => "webdav:Read",
        "list" => "webdav:List",
        "put" | "mkdir" => "webdav:Write",
        "delete" => "webdav:Delete",
        "lock" => "webdav:Lock",
        _ => "webdav:Read",
    }
}

fn webdav_resource_arn(share: &str, path: &str, wildcard_child: bool) -> String {
    let clean = path.trim_matches('/');
    match (clean.is_empty(), wildcard_child) {
        (true, false) => format!("arn:gamja:webdav:::share/{share}"),
        (true, true) => format!("arn:gamja:webdav:::share/{share}/*"),
        (false, false) => format!("arn:gamja:webdav:::share/{share}/{clean}"),
        (false, true) => format!("arn:gamja:webdav:::share/{share}/{clean}/*"),
    }
}

fn extract_jwt_credentials(headers: &HeaderMap) -> Option<(Option<String>, Zeroizing<String>)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    if raw.len() > 24 * 1024 {
        return None;
    }
    let raw = raw.trim_matches([' ', '\t']);
    let (scheme, cred) = raw.split_once(' ')?;
    let cred = cred.trim_start_matches(' ');
    if cred.is_empty() || cred.contains(char::is_whitespace) {
        return None;
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        if cred.len() > 16 * 1024 {
            return None;
        }
        return Some((None, Zeroizing::new(cred.into())));
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = Zeroizing::new(STANDARD.decode(cred).ok()?);
    let text = std::str::from_utf8(&decoded).ok()?;
    let (alias, jwt) = text.split_once(':')?;
    if alias.is_empty() || alias.len() > 256 || jwt.is_empty() || jwt.len() > 16 * 1024 {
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

fn session_cache_digest(role_arn: &str, jwt: &str) -> ChunkId {
    let mut buf = Vec::with_capacity(role_arn.len() + 1 + jwt.len());
    buf.extend_from_slice(role_arn.as_bytes());
    buf.push(0);
    buf.extend_from_slice(jwt.as_bytes());
    ChunkId::from_bytes(&buf)
}

fn boxed_text(status: StatusCode, body: &'static str) -> DavReply {
    let _ = std::any::TypeId::of::<QuarantineSet>();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::from_static(body.as_bytes()))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap_or_else(|_| {
            Response::new(
                Full::new(Bytes::from_static(b""))
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
        })
}
