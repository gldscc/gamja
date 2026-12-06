//! Role-First JWT / WebIdentity entry and `auth::authz::Authorizer` checks for `/dav/*`.

use crate::config::WebdavGatewayConfig;
use auth::{
    authz::AuthzRequest,
    http::{
        front_door::{CsrfOriginGuard, ParsedAuthorization, TrustedProxy},
        role_session::RoleSessionResolver,
        text_plain_response,
    },
    webdav::{Context as DavContext, Permissions, Reply as DavReply, Service as DavService},
};
use contracts::authz::Principal;
use gateway_kit::security::SecuritySyncTracker;
use http::{HeaderMap, StatusCode, header};
use http_body_util::BodyExt;
use hyper::{Request, body::Incoming};
use model::{Error, Result, time::now_ms};
use std::{net::IpAddr, sync::Arc};
use tokio::sync::Semaphore;

pub(crate) struct WebdavRoleGateway {
    roles: RoleSessionResolver,
    dav: Arc<dyn DavService>,
    origin_guard: CsrfOriginGuard,
    allow_insecure_loopback: bool,
    proxy: TrustedProxy,
    sync_tracker: Arc<SecuritySyncTracker>,
    requests: Arc<Semaphore>,
}

impl WebdavRoleGateway {
    pub(crate) fn new(
        authority: Arc<auth::Authority>,
        dav: Arc<dyn DavService>,
        config: &WebdavGatewayConfig,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Result<Self> {
        let proxy = TrustedProxy::parse(
            config.trusted_proxy_ips.clone(),
            &config.trusted_proxy_cidrs,
            "invalid webdav proxy CIDR",
        )?;
        let origin_guard = CsrfOriginGuard::new(&config.public_origin)
            .map_err(|_| Error::InvalidArgument("invalid webdav public_origin".into()))?;
        Ok(Self {
            roles: RoleSessionResolver::new(
                authority,
                config.authz.role_claim.clone(),
                "gw-webdav",
            ),
            dav,
            origin_guard,
            allow_insecure_loopback: config.allow_insecure_loopback,
            proxy,
            sync_tracker,
            requests: Arc::new(Semaphore::new(32)),
        })
    }

    pub(crate) fn is_role_first_dav_request(req: &Request<Incoming>) -> bool {
        let path = req.uri().path();
        if path != "/dav" && !path.starts_with("/dav/") {
            return false;
        }
        match ParsedAuthorization::from_headers(req.headers()) {
            Ok(Some(ParsedAuthorization::Bearer(_))) => true,
            Ok(Some(ParsedAuthorization::Basic(creds))) => {
                !(creds.username == "oidc" && creds.password.expose_secret().starts_with("dav1_"))
            }
            _ => false,
        }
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
        self.origin_guard.verify_optional_origin(headers)?;
        let is_write = !matches!(
            request.method().as_str(),
            "GET" | "HEAD" | "OPTIONS" | "PROPFIND"
        );
        let session = self
            .roles
            .authenticate(headers, is_write)
            .await?
            .ok_or(Error::Unauthorized)?;

        let permissions = Arc::new(RoleWebdavPermissions {
            authority: Arc::clone(self.roles.authority()),
            principal: session.principal,
            source_ip: Some(self.proxy.client_ip(peer, headers)),
            secure_transport: Some(secure_transport),
        });
        let owner = session.principal_id;
        let origin = self.origin_guard.public_origin().to_owned();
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
        let trusted_proxy = self.proxy.trusts_peer(peer);
        if !self.proxy.accepts_transport(peer, headers)
            || (!trusted_proxy
                && (!self.allow_insecure_loopback || headers.contains_key("x-forwarded-proto")))
        {
            return Err(Error::Unauthorized);
        }
        Ok(trusted_proxy)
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

fn boxed_text(status: StatusCode, body: &'static str) -> DavReply {
    text_plain_response(status.as_u16(), body)
        .map(|full| full.map_err(|never| match never {}).boxed_unsync())
}
