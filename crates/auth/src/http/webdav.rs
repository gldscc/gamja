//! OIDC RBAC for native DAV clients and CSRF-protected console sessions.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
struct Permissions(crate::user::Access);
impl crate::webdav::Permissions for Permissions {
    fn allows(&self, share: &str, path: &str, action: &str) -> bool {
        self.0.resource("shares", "get", share)
            && (action == "share" || self.0.resource("files", action, &format!("{share}/{path}")))
    }
    fn subtree(&self, share: &str, path: &str, actions: &[&str]) -> bool {
        self.0.resource("shares", "get", share)
            && actions.iter().all(|action| {
                self.0.subtree(
                    "files",
                    action,
                    &format!(
                        "{share}/{}",
                        if path.is_empty() {
                            String::new()
                        } else {
                            format!("{}/", path.trim_end_matches('/'))
                        }
                    ),
                )
            })
    }
}
impl Authority {
    pub(super) async fn dav_response(
        &self,
        request: Request<Incoming>,
        peer: IpAddr,
    ) -> crate::webdav::Reply {
        let result = self.dav_authorized(request, peer).await;
        match result {
            Ok(response) => response,
            Err(error) => {
                if crate::quarantine::QuarantineSet::is_quarantine_error(&error) {
                    return storage::transfer::boxed(text(
                        403,
                        contracts::QUARANTINED_PRINCIPAL_MESSAGE,
                    ));
                }
                let status = match error {
                    Error::Unauthorized => 401,
                    Error::NotFound => 404,
                    Error::InvalidArgument(_) => 400,
                    Error::ResourceExhausted(_) => 503,
                    _ => 503,
                };
                let mut r = text(status, "WebDAV request denied");
                if status == 401 {
                    r.headers_mut().insert(
                        http::header::WWW_AUTHENTICATE,
                        http::HeaderValue::from_static(
                            "Basic realm=\"Gamja WebDAV (OIDC token)\", charset=\"UTF-8\"",
                        ),
                    );
                }
                storage::transfer::boxed(r)
            }
        }
    }
    async fn dav_authorized(
        &self,
        request: Request<Incoming>,
        peer: IpAddr,
    ) -> Result<crate::webdav::Reply> {
        let admission = self.enter()?;
        let service = self.config.webdav.clone().ok_or(Error::NotFound)?;
        if !self.config.accepts_transport(
            peer,
            request
                .headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok()),
        ) {
            return Err(Error::Unauthorized);
        }
        let headers = request.headers();
        if headers.get_all("authorization").iter().count() > 1
            || headers.get_all("origin").iter().count() > 1
        {
            return Err(Error::Unauthorized);
        }
        let origin = self.config.public_origin.origin().ascii_serialization();
        if headers
            .get("origin")
            .is_some_and(|v| v.to_str().ok() != Some(origin.as_str()))
        {
            return Err(Error::Unauthorized);
        }
        let access = if let Some(header) = headers.get("authorization") {
            let value = header.to_str().map_err(|_| Error::Unauthorized)?;
            let (scheme, value) = value.split_once(' ').ok_or(Error::Unauthorized)?;
            let (token, username) = if scheme.eq_ignore_ascii_case("bearer") {
                (value.to_owned(), None)
            } else if scheme.eq_ignore_ascii_case("basic") {
                if value.len() > 24 * 1024 {
                    return Err(Error::Unauthorized);
                }
                let decoded = STANDARD.decode(value).map_err(|_| Error::Unauthorized)?;
                let decoded = String::from_utf8(decoded).map_err(|_| Error::Unauthorized)?;
                let (name, token) = decoded.split_once(':').ok_or(Error::Unauthorized)?;
                (token.to_owned(), Some(name.to_owned()))
            } else {
                return Err(Error::Unauthorized);
            };
            if username.as_deref() == Some("oidc") && token.starts_with("dav1_") {
                self.dav_credential_access(&token).await?
            } else {
                let (identity, _) = self.verify_external(&token, None).await?;
                if username
                    .as_ref()
                    .is_some_and(|name| name != "oidc" && name != &identity.subject)
                {
                    return Err(Error::Unauthorized);
                }
                let policy = self.active_rbac().ok_or(Error::Unauthorized)?;
                let bound = policy.bind(&identity);
                crate::user::Access {
                    is_admin: false,
                    principal: identity.subject.clone(),
                    upload_owner: identity.principal("web-upload"),
                    role: None,
                    policy: None,
                    rbac: Some(bound),
                    revision: Some(policy.revision().into()),
                }
            }
        } else {
            let cookie = request_cookie(&request, "gamja_session").ok_or(Error::Unauthorized)?;
            let write = !matches!(request.method().as_str(), "GET" | "HEAD" | "OPTIONS");
            let csrf = if write {
                if headers.get("origin").and_then(|v| v.to_str().ok()) != Some(origin.as_str()) {
                    return Err(Error::Unauthorized);
                }
                Some(
                    headers
                        .get("x-csrf-token")
                        .and_then(|v| v.to_str().ok())
                        .ok_or(Error::Unauthorized)?,
                )
            } else {
                None
            };
            self.session_access(&cookie, csrf).await?
        };
        let is_write = !matches!(
            request.method().as_str(),
            "GET" | "HEAD" | "OPTIONS" | "PROPFIND"
        );
        if is_write {
            self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;
        } else {
            self.check_read_allowed(&access.principal, Some(&access.upload_owner))?;
        }
        let owner = access.upload_owner.clone();
        service
            .handle(
                request,
                crate::webdav::Context {
                    owner,
                    origin,
                    permissions: Arc::new(Permissions(access)),
                    admission,
                },
            )
            .await
    }
}

impl Authority {
    pub(super) async fn dav_credentials_response(
        &self,
        request: Request<Incoming>,
        cookie: &str,
        csrf: &str,
    ) -> Result<Response<Full<Bytes>>> {
        let _request = self.enter()?;
        if self.config.webdav.is_none() {
            return Err(Error::NotFound);
        }
        let (principal, expires) = if let Some(header) = request.headers().get("authorization") {
            if request.headers().get_all("authorization").iter().count() != 1 {
                return Err(Error::Unauthorized);
            }
            let header = header.to_str().map_err(|_| Error::Unauthorized)?;
            let (scheme, token) = header.split_once(' ').ok_or(Error::Unauthorized)?;
            if !scheme.eq_ignore_ascii_case("bearer") || self.active_rbac().is_none() {
                return Err(Error::Unauthorized);
            }
            let (identity, expires) = self.verify_external(token, None).await?;
            (
                crate::session::Principal::External {
                    identity,
                    role_arn: "oidc:webdav".into(),
                },
                expires,
            )
        } else {
            self.dav_session_principal(cookie, csrf).await?
        };
        json(&self.issue_dav_credential(principal, expires).await?)
    }
}
