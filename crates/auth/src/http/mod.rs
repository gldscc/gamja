//! Bounded HTTP/1 management and STS endpoint. TLS terminates at an explicit trusted proxy.
pub mod console;
mod containers;
#[cfg(test)]
mod proxy_tests;
mod registry;
mod storage;
mod usage;
mod user;
mod webdav;
use crate::Authority;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use serde::Deserialize;
use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};
pub struct RunningServer {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}
impl RunningServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("authority listener failed".into()))?
    }
}
impl Authority {
    pub async fn serve(self: Arc<Self>, address: SocketAddr) -> Result<RunningServer> {
        self.serve_with_shutdown_timeout(address, Duration::from_secs(10))
            .await
    }
    pub async fn serve_with_shutdown_timeout(
        self: Arc<Self>,
        address: SocketAddr,
        shutdown_timeout: Duration,
    ) -> Result<RunningServer> {
        if !address.ip().is_loopback()
            && (self.config.public_origin.scheme() != "https"
                || (self.config.trusted_proxy_ips.is_empty()
                    && self.config.trusted_proxy_cidrs.is_empty()))
        {
            return Err(Error::InvalidArgument(
                "nonloopback authority listener requires HTTPS origin and trusted proxy networks",
            ));
        }
        let listener = TcpListener::bind(address)
            .await
            .map_err(|e| Error::Backend(Box::new(e)))?;
        let address = listener
            .local_addr()
            .map_err(|e| Error::Backend(Box::new(e)))?;
        let (stop, mut stopping) = watch::channel(false);
        let slots = Arc::new(Semaphore::new(32));
        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = stopping.changed() => break,
                    accepted = listener.accept(), if tasks.len() < 32 => {
                        let (stream, peer) = accepted.map_err(|e| Error::Backend(Box::new(e)))?;
                        let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                        let authority = self.clone();
                        let mut connection_stop=stopping.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            let service = service_fn(move |request| {
                                let authority = authority.clone();
                                async move {
                                    let timeout=if request.uri().path().ends_with("/upload")||request.uri().path().ends_with("/command")||request.uri().path().starts_with("/console/api/user/uploads/")||request.uri().path().starts_with("/dav") {600}else{10};
                                    let reply=tokio::time::timeout(Duration::from_secs(timeout),authority.handle(request,peer.ip())).await.unwrap_or_else(|_|storage::transfer::boxed(text(503,"request deadline exceeded")));
                                    Ok::<_,Infallible>(reply)
                                }
                            });
                            let mut builder = hyper::server::conn::http1::Builder::new();
                            builder.keep_alive(false).max_buf_size(16*1024).max_headers(32).timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(10));
                            let connection=builder.serve_connection(TokioIo::new(stream),service);tokio::pin!(connection);
                            tokio::select! {
                                _=tokio::time::sleep(Duration::from_secs(600))=>{},
                                _=connection.as_mut()=>{},
                                _=connection_stop.changed()=>{connection.as_mut().graceful_shutdown();let _=tokio::time::timeout(shutdown_timeout,connection.as_mut()).await;},
                            }
                        });
                    },
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                }
            }
            while tasks.join_next().await.is_some() {}
            Ok(())
        });
        Ok(RunningServer {
            address,
            stop,
            task,
        })
    }
    async fn handle(&self, request: Request<Incoming>, peer: IpAddr) -> storage::transfer::Reply {
        if request.uri().path() == "/dav" || request.uri().path().starts_with("/dav/") {
            return self.dav_response(request, peer).await;
        }
        if matches!(request.method(), &http::Method::GET | &http::Method::HEAD)
            && matches!(
                request.uri().path(),
                "/console/api/user/files/download" | "/console/api/user/objects/download"
            )
        {
            return self.handle_file_download(request, peer).await;
        }
        storage::transfer::boxed(self.handle_buffered(request, peer).await)
    }
    async fn handle_buffered(
        &self,
        request: Request<Incoming>,
        peer: IpAddr,
    ) -> Response<Full<Bytes>> {
        let Ok(_permit) = self.http_slots.clone().try_acquire_owned() else {
            return text(503, "busy");
        };
        if !self.config.accepts_transport(
            peer,
            request
                .headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok()),
        ) {
            return text(403, "untrusted transport");
        }
        let sts =
            request.method() == http::Method::POST && matches!(request.uri().path(), "/" | "/sts");
        match self.route(request, peer).await {
            Ok(response) => response,
            Err(error) => {
                if sts {
                    return sts_error(&error);
                }
                let status = match error {
                    Error::Unauthorized => 401,
                    Error::NotFound => 404,
                    Error::InvalidArgument(_) => 400,
                    Error::Conflict(_) => 409,
                    Error::ResourceExhausted(_) => 429,
                    _ => 503,
                };
                text(
                    status,
                    if status == 503 {
                        "authority unavailable"
                    } else {
                        "request denied"
                    },
                )
            }
        }
    }
    async fn route(
        &self,
        request: Request<Incoming>,
        peer: IpAddr,
    ) -> Result<Response<Full<Bytes>>> {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        if path.starts_with("/scim/v2/") {
            let auth_header = request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let query = request.uri().query().unwrap_or("").to_owned();
            let body_bytes = if matches!(
                method,
                http::Method::POST | http::Method::PUT | http::Method::PATCH
            ) {
                body(request).await?
            } else {
                Bytes::new()
            };
            return self
                .handle_scim(&method, &path, &query, auth_header.as_deref(), &body_bytes)
                .await;
        }
        let cookie = request_cookie(&request, "gamja_session").unwrap_or_default();
        let pending = request_cookie(&request, "gamja_oidc_pending").unwrap_or_default();
        let saml_pending = request_cookie(&request, "gamja_saml_pending").unwrap_or_default();
        let csrf = request
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let query = request.uri().query().unwrap_or("").to_owned();
        let console_navigation = self.config.console.is_some()
            && request
                .headers()
                .get("accept")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|value| value.contains("text/html"));
        if query.len()
            > (if path == "/console/api/user/catalog"
                || path.starts_with("/console/api/user/files/")
                || path.starts_with("/console/api/user/objects/")
            {
                14 * 1024
            } else {
                8192
            })
        {
            return Err(Error::InvalidArgument("query too long"));
        }
        if method == http::Method::POST
            && path != "/auth/saml/acs"
            && !(path == "/auth/dav/credentials" && request.headers().contains_key("authorization"))
            && (path.starts_with("/auth/") || path.starts_with("/console/api/"))
            && request
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok())
                != Some(
                    self.config
                        .public_origin
                        .origin()
                        .ascii_serialization()
                        .as_str(),
                )
        {
            return Err(Error::Unauthorized);
        }
        if method == http::Method::POST && path == "/auth/dav/credentials" {
            return self.dav_credentials_response(request, &cookie, &csrf).await;
        }
        if method == http::Method::POST && path == "/console/api/placement/preview" {
            self.require_admin(&cookie, Some(&csrf)).await?;
            if self.active_rbac().is_some()
                && !self.session_access(&cookie, Some(&csrf)).await?.resource(
                    "system",
                    "get",
                    "placement",
                )
            {
                return Err(Error::Unauthorized);
            }
            let console = self.config.console.as_ref().ok_or(Error::NotFound)?;
            let value = console
                .preview_placement(body(request).await?.to_vec())
                .await?;
            let mut response = Response::new(Full::new(Bytes::from(value)));
            response
                .headers_mut()
                .insert("content-type", "application/json".parse().unwrap());
            response
                .headers_mut()
                .insert("cache-control", "no-store".parse().unwrap());
            console::security(&mut response);
            return Ok(response);
        }
        if method == http::Method::POST && path == "/console/api/operations" {
            self.require_admin(&cookie, Some(&csrf)).await?;
            let console = self.config.console.as_ref().ok_or(Error::NotFound)?;
            let bytes = body(request).await?;
            if bytes.len() > 4096 {
                return Err(Error::InvalidArgument("management request exceeds4KiB"));
            }
            if self.active_rbac().is_some() {
                let access = self.session_access(&cookie, Some(&csrf)).await?;
                let request: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::InvalidArgument("invalid operation request"))?;
                let group = self
                    .config
                    .console_group
                    .as_deref()
                    .ok_or(Error::InvalidArgument(
                        "console group binding required for RBAC",
                    ))?;
                let command = &request["command"];
                let (resource, action, object) = crate::rbac::operation(
                    command["operation"].as_str().unwrap_or(""),
                    group,
                    command["device"].as_u64(),
                )
                .ok_or(Error::InvalidArgument("unknown operation permission"))?;
                if !access.resource(resource, action, &object) {
                    return Err(Error::Unauthorized);
                }
            }
            let value = console.command(bytes.to_vec()).await?;
            if value.len() > 4096 {
                return Err(Error::ResourceExhausted(
                    "management reply exceeds4KiB".into(),
                ));
            }
            let mut response = Response::new(Full::new(Bytes::from(value)));
            *response.status_mut() = http::StatusCode::ACCEPTED;
            response
                .headers_mut()
                .insert("content-type", "application/json".parse().unwrap());
            response
                .headers_mut()
                .insert("cache-control", "no-store".parse().unwrap());
            console::security(&mut response);
            return Ok(response);
        }
        if method == http::Method::POST
            && matches!(
                path.as_str(),
                "/console/api/admin/ops/preview" | "/console/api/admin/ops"
            )
        {
            let (session_id, access) = self.admin_context(&cookie, Some(&csrf)).await?;
            let console = self.config.console.as_ref().ok_or(Error::NotFound)?;
            let bytes = body(request).await?;
            if bytes.len() > 16 * 1024 {
                return Err(Error::InvalidArgument("admin op request exceeds 16 KiB"));
            }
            if self.active_rbac().is_some() {
                let parsed: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::InvalidArgument("invalid admin op request JSON"))?;
                let op = &parsed["op"];
                let action_name = op["action"].as_str().unwrap_or("");
                let target = op["target_node_id"]
                    .as_str()
                    .or_else(|| op["token_id"].as_str())
                    .or(self.config.console_group.as_deref())
                    .unwrap_or("*");
                let (resource, action, object) = crate::rbac::operation(action_name, target, None)
                    .ok_or(Error::InvalidArgument("unknown admin operation"))?;
                if !access.resource(resource, action, &object) {
                    return Err(Error::Unauthorized);
                }
            }
            let reply = if path == "/console/api/admin/ops/preview" {
                console
                    .preview_admin_op(access.principal, session_id, bytes.to_vec())
                    .await?
            } else {
                console
                    .execute_admin_op(access.principal, session_id, bytes.to_vec())
                    .await?
            };
            if reply.len() > 64 * 1024 {
                return Err(Error::ResourceExhausted(
                    "admin op reply exceeds 64 KiB".into(),
                ));
            }
            let mut response = Response::new(Full::new(Bytes::from(reply)));
            response.headers_mut().insert(
                "content-type",
                "application/json; charset=utf-8".parse().unwrap(),
            );
            response
                .headers_mut()
                .insert("cache-control", "no-store".parse().unwrap());
            console::security(&mut response);
            return Ok(response);
        }
        if path == "/console/api/user/containers" && method == http::Method::POST {
            return self.containers_response(request, &cookie, &csrf).await;
        }
        if path.starts_with("/console/api/user/registry/") {
            if method != http::Method::POST {
                return Err(Error::NotFound);
            }
            return self.registry_response(request, &cookie, &csrf).await;
        }
        if matches!(
            path.as_str(),
            "/console/api/user/uploads/command" | "/console/api/user/uploads/part"
        ) && method == http::Method::POST
        {
            return self.upload_response(request, &cookie, &csrf).await;
        }
        if path.starts_with("/console/api/user/files/")
            || path.starts_with("/console/api/user/objects/")
        {
            return self.file_response(request, &cookie, &csrf, &path).await;
        }
        if method == http::Method::GET && path == "/console/api/user/usage" {
            return self.user_usage(&cookie).await;
        }
        if (method == http::Method::GET || method == http::Method::POST)
            && path == "/console/api/user/catalog"
        {
            return self.user_catalog(request, &cookie, &csrf, &query).await;
        }
        if let Some(response) = self
            .console_response(&method, &path, &query, &cookie)
            .await?
        {
            return Ok(response);
        }
        match (method.as_str(), path.as_str()) {
            ("GET", "/auth/rbac") => {
                self.require_resource(&cookie, None, "rbac", "get", "policy")
                    .await?;
                match self.active_rbac() {
                    Some(p) => json(
                        &serde_json::json!({"configured":true,"revision":p.revision(),"settings":p.settings()}),
                    ),
                    None => json(&serde_json::json!({"configured":false})),
                }
            }
            ("POST", "/auth/rbac") => {
                let settings: crate::rbac::Settings = body_json(request).await?;
                let revision = self.update_rbac(&cookie, &csrf, settings).await?;
                json(&serde_json::json!({"ok":true,"revision":revision}))
            }
            ("POST", "/auth/rbac/simulate") => {
                let req: crate::rbac::range::SimulateRequest = body_json(request).await?;
                let range = self.simulate_viewer_range(&cookie, &csrf, req).await?;
                json(&range)
            }
            ("GET", "/auth/range") => json(&self.viewer_range(&cookie).await?),
            ("GET", "/auth/directory") => json(&self.list_directory(&cookie).await?),
            ("POST", "/auth/scim/tokens") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct CreateToken {
                    name: String,
                }
                let input: CreateToken = body_json(request).await?;
                json(&self.issue_scim_token(&cookie, &csrf, &input.name).await?)
            }
            ("POST", "/auth/scim/tokens/revoke") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct RevokeToken {
                    id: String,
                }
                let input: RevokeToken = body_json(request).await?;
                self.revoke_scim_token(&cookie, &csrf, &input.id).await?;
                Ok(text(204, ""))
            }
            ("POST", "/auth/scim/users/status") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct UserStatus {
                    id: String,
                    active: bool,
                }
                let input: UserStatus = body_json(request).await?;
                self.set_scim_user_active(&cookie, &csrf, &input.id, input.active)
                    .await?;
                Ok(text(204, ""))
            }
            ("GET", "/auth/saml/metadata") => {
                let xml = self.saml_metadata()?;
                let mut response = text(200, &xml);
                response.headers_mut().insert(
                    "content-type",
                    "application/samlmetadata+xml; charset=utf-8"
                        .parse()
                        .unwrap(),
                );
                Ok(response)
            }
            ("GET", "/auth/saml/start") => {
                let start = self.saml_start().await?;
                let mut response = text(302, "");
                response.headers_mut().insert(
                    "location",
                    start
                        .authorization_url
                        .parse()
                        .map_err(|_| Error::Unauthorized)?,
                );
                let secure = self.config.public_origin.scheme() == "https";
                set_cookie(
                    &mut response,
                    "gamja_saml_pending",
                    &start.pending_cookie,
                    if secure { "None" } else { "Lax" },
                    secure,
                    300,
                )?;
                Ok(response)
            }
            ("POST", "/auth/saml/acs") => {
                let raw = body(request).await?;
                let fields = form(&raw)?;
                let saml_resp = field(&fields, "SAMLResponse")?;
                let relay_state = fields.get("RelayState").map(String::as_str);
                let session = self.saml_acs(saml_resp, relay_state, &saml_pending).await?;
                let mut response = if console_navigation {
                    let mut response = text(303, "");
                    response
                        .headers_mut()
                        .insert("location", "/console/".parse().unwrap());
                    response
                } else {
                    json(&session)?
                };
                let secure = self.config.public_origin.scheme() == "https";
                set_cookie(
                    &mut response,
                    "gamja_session",
                    &session.cookie,
                    "Strict",
                    secure,
                    self.config.session_ttl.as_secs(),
                )?;
                set_cookie(
                    &mut response,
                    "gamja_saml_pending",
                    "",
                    if secure { "None" } else { "Lax" },
                    secure,
                    0,
                )?;
                Ok(response)
            }
            ("GET", "/auth/status") => json(&self.status().await?),
            ("GET", "/auth/session") => json(&self.user_session(&cookie).await?),
            ("GET", "/auth/oidc/start") => {
                let start = self.oidc_start().await?;
                let mut response = text(302, "");
                response.headers_mut().insert(
                    "location",
                    start
                        .authorization_url
                        .parse()
                        .map_err(|_| Error::Unauthorized)?,
                );
                set_cookie(
                    &mut response,
                    "gamja_oidc_pending",
                    &start.pending_cookie,
                    "Lax",
                    self.config.public_origin.scheme() == "https",
                    300,
                )?;
                Ok(response)
            }
            ("GET", "/auth/oidc/callback") => {
                let fields = form(query.as_bytes())?;
                let session = self
                    .oidc_callback(field(&fields, "state")?, field(&fields, "code")?, &pending)
                    .await?;
                let mut response = if console_navigation {
                    let mut response = text(303, "");
                    response
                        .headers_mut()
                        .insert("location", "/console/".parse().unwrap());
                    response
                } else {
                    json(&session)?
                };
                set_cookie(
                    &mut response,
                    "gamja_session",
                    &session.cookie,
                    "Strict",
                    self.config.public_origin.scheme() == "https",
                    self.config.session_ttl.as_secs(),
                )?;
                set_cookie(
                    &mut response,
                    "gamja_oidc_pending",
                    "",
                    "Lax",
                    self.config.public_origin.scheme() == "https",
                    0,
                )?;
                Ok(response)
            }
            ("POST", "/auth/local/login") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Login {
                    username: String,
                    password: String,
                }
                let login: Login = body_json(request).await?;
                let session = self
                    .local_login(
                        peer,
                        &login.username,
                        zeroize::Zeroizing::new(login.password),
                    )
                    .await?;
                let mut response = json(&session)?;
                set_cookie(
                    &mut response,
                    "gamja_session",
                    &session.cookie,
                    "Strict",
                    self.config.public_origin.scheme() == "https",
                    self.config.session_ttl.as_secs(),
                )?;
                Ok(response)
            }
            ("POST", "/auth/logout") => {
                self.logout(&cookie, &csrf).await?;
                let mut response = text(204, "");
                set_cookie(
                    &mut response,
                    "gamja_session",
                    "",
                    "Strict",
                    self.config.public_origin.scheme() == "https",
                    0,
                )?;
                Ok(response)
            }
            ("POST", "/auth/admin/disable") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Disable {
                    disabled: bool,
                }
                let value: Disable = body_json(request).await?;
                self.set_admin_disabled(&cookie, &csrf, value.disabled)
                    .await?;
                Ok(text(204, ""))
            }
            ("POST", "/auth/mapping") => {
                let mapping = body_json(request).await?;
                self.upsert_mapping(&cookie, &csrf, mapping).await?;
                Ok(text(204, ""))
            }
            ("POST", "/auth/revoke") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Revoke {
                    access_key_id: String,
                }
                let value: Revoke = body_json(request).await?;
                self.revoke(&cookie, &csrf, &value.access_key_id).await?;
                Ok(text(204, ""))
            }
            ("POST", "/") | ("POST", "/sts") => {
                let body = body(request).await?;
                let fields = form(&body)?;
                if fields.keys().any(|key| {
                    ![
                        "Action",
                        "Version",
                        "RoleArn",
                        "RoleSessionName",
                        "WebIdentityToken",
                        "DurationSeconds",
                    ]
                    .contains(&key.as_str())
                }) {
                    return Err(Error::InvalidArgument(
                        "unsupported STS parameter; session policy parameters are not implemented",
                    ));
                }
                if field(&fields, "Action")? != "AssumeRoleWithWebIdentity"
                    || field(&fields, "Version")? != "2011-06-15"
                {
                    return Err(Error::InvalidArgument("unsupported STS action"));
                }
                let duration = fields
                    .get("DurationSeconds")
                    .map(|v| v.parse::<u64>())
                    .transpose()
                    .map_err(|_| Error::InvalidArgument("invalid duration"))?
                    .unwrap_or(3600);
                let credential = self
                    .assume_role_with_web_identity(
                        field(&fields, "WebIdentityToken")?,
                        field(&fields, "RoleArn")?,
                        field(&fields, "RoleSessionName")?,
                        duration,
                    )
                    .await?;
                let xml = format!(
                    "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey><SessionToken>{}</SessionToken><Expiration>{}</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser></AssumeRoleWithWebIdentityResult><ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata></AssumeRoleWithWebIdentityResponse>",
                    escape(&credential.access_key_id),
                    escape(&credential.secret_access_key),
                    escape(&credential.session_token),
                    iso8601(credential.expiration),
                    escape(&credential.principal),
                    escape(field(&fields, "RoleArn")?),
                    crate::random(16)?
                );
                let mut response = text(200, &xml);
                response
                    .headers_mut()
                    .insert("content-type", "text/xml; charset=utf-8".parse().unwrap());
                Ok(response)
            }
            _ => Err(Error::NotFound),
        }
    }
}
fn request_cookie(request: &Request<Incoming>, name: &str) -> Option<String> {
    let value = request.headers().get("cookie")?.to_str().ok()?;
    if value.len() > 2048 {
        return None;
    }
    let mut found = None;
    for part in value.split(';') {
        if let Some((key, value)) = part.trim().split_once('=')
            && key == name
        {
            if found.is_some() {
                return None;
            }
            found = Some(value.to_owned());
        }
    }
    found
}
async fn body(request: Request<Incoming>) -> Result<Bytes> {
    Limited::new(request.into_body(), 64 * 1024)
        .collect()
        .await
        .map(|body| body.to_bytes())
        .map_err(|_| Error::InvalidArgument("body exceeds64KiB or incomplete"))
}
async fn body_json<T: serde::de::DeserializeOwned>(request: Request<Incoming>) -> Result<T> {
    serde_json::from_slice(&body(request).await?)
        .map_err(|_| Error::InvalidArgument("invalid JSON body"))
}
pub(crate) fn form(bytes: &[u8]) -> Result<std::collections::BTreeMap<String, String>> {
    let mut fields = std::collections::BTreeMap::new();
    for (key, value) in url::form_urlencoded::parse(bytes) {
        if fields.len() >= 32
            || key.len() > 128
            || fields
                .insert(key.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(Error::InvalidArgument("duplicate or excessive form fields"));
        }
    }
    Ok(fields)
}
fn field<'a>(fields: &'a std::collections::BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or(Error::InvalidArgument("missing required form field"))
}
fn text(status: u16, value: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::copy_from_slice(value.as_bytes())))
        .unwrap()
}
fn json(value: &impl serde::Serialize) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_string(value).map_err(|e| Error::Backend(Box::new(e)))?;
    let mut response = text(200, &encoded);
    response
        .headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    Ok(response)
}
fn catalog_json(value: &impl serde::Serialize) -> Result<Response<Full<Bytes>>> {
    struct Buffer(Vec<u8>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0.len().saturating_add(bytes.len()) > 512 * 1024 {
                return Err(std::io::Error::other("catalog response bound"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut buffer = Buffer(Vec::new());
    serde_json::to_writer(&mut buffer, value)
        .map_err(|_| Error::ResourceExhausted("catalog response exceeds512KiB".into()))?;
    let mut response = Response::new(Full::new(Bytes::from(buffer.0)));
    for (name, value) in [
        ("content-type", "application/json"),
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
    ] {
        response.headers_mut().insert(
            http::header::HeaderName::from_static(name),
            value.parse().unwrap(),
        );
    }
    console::security(&mut response);
    Ok(response)
}
fn set_cookie(
    response: &mut Response<Full<Bytes>>,
    name: &str,
    value: &str,
    same_site: &str,
    secure: bool,
    age: u64,
) -> Result<()> {
    response.headers_mut().append(
        "set-cookie",
        format!(
            "{name}={value}; HttpOnly; Path=/; SameSite={same_site}; Max-Age={age}{}",
            if secure { "; Secure" } else { "" }
        )
        .parse()
        .map_err(|_| Error::Unauthorized)?,
    );
    Ok(())
}
fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn sts_error(error: &Error) -> Response<Full<Bytes>> {
    let (status, code) = match error {
        Error::Unauthorized => (403, "AccessDenied"),
        Error::InvalidArgument(_) => (400, "ValidationError"),
        Error::ResourceExhausted(_) => (429, "Throttling"),
        _ => (503, "InternalFailure"),
    };
    let mut response = text(
        status,
        &format!(
            "<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><Error><Type>Sender</Type><Code>{code}</Code><Message>Request denied</Message></Error><RequestId>unavailable</RequestId></ErrorResponse>"
        ),
    );
    response
        .headers_mut()
        .insert("content-type", "text/xml; charset=utf-8".parse().unwrap());
    response
}
// Gregorian civil-date conversion, unix seconds (not token parsing or cryptography).
pub(crate) fn iso8601(seconds: u64) -> String {
    let days = (seconds / 86400) as i64 + 719468;
    let era = days / 146097;
    let day = days - era * 146097;
    let year = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    let mut y = year + era * 400;
    let doy = day - (365 * year + year / 4 - year / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += i64::from(m <= 2);
    let s = seconds % 86400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}
