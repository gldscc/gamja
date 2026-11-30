use super::wire::{body, body_json, escape, field, form, iso8601, json, set_cookie, text};
use crate::Authority;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming};
use model::{Error, Result};
use serde::Deserialize;
use std::net::IpAddr;

pub(super) struct AuthRouteContext<'a> {
    pub(super) peer: IpAddr,
    pub(super) method: &'a http::Method,
    pub(super) path: &'a str,
    pub(super) query: &'a str,
    pub(super) cookie: &'a str,
    pub(super) pending: &'a str,
    pub(super) saml_pending: &'a str,
    pub(super) csrf: &'a str,
    pub(super) console_navigation: bool,
}

impl Authority {
    pub(super) async fn handle_auth_or_sts(
        &self,
        request: Request<Incoming>,
        ctx: AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>> {
        let AuthRouteContext {
            peer,
            method,
            path,
            query,
            cookie,
            pending,
            saml_pending,
            csrf,
            console_navigation,
        } = ctx;
        match (method.as_str(), path) {
            ("GET", "/auth/rbac") => {
                self.require_resource(cookie, None, "rbac", "get", "policy")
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
                let revision = self.update_rbac(cookie, csrf, settings).await?;
                json(&serde_json::json!({"ok":true,"revision":revision}))
            }
            ("POST", "/auth/rbac/simulate") => {
                let req: crate::rbac::range::SimulateRequest = body_json(request).await?;
                let range = self.simulate_viewer_range(cookie, csrf, req).await?;
                json(&range)
            }
            ("GET", "/auth/range") => json(&self.viewer_range(cookie).await?),
            ("GET", "/auth/directory") => json(&self.list_directory(cookie).await?),
            ("POST", "/auth/scim/tokens") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct CreateToken {
                    name: String,
                }
                let input: CreateToken = body_json(request).await?;
                json(&self.issue_scim_token(cookie, csrf, &input.name).await?)
            }
            ("POST", "/auth/scim/tokens/revoke") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct RevokeToken {
                    id: String,
                }
                let input: RevokeToken = body_json(request).await?;
                self.revoke_scim_token(cookie, csrf, &input.id).await?;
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
                self.set_scim_user_active(cookie, csrf, &input.id, input.active)
                    .await?;
                Ok(text(204, ""))
            }
            ("GET", "/auth/saml/metadata") => {
                let xml = self.saml_metadata()?;
                let mut response = text(200, &xml);
                response.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
                );
                Ok(response)
            }
            ("GET", "/auth/saml/start") => {
                let start = self.saml_start().await?;
                let mut response = text(302, "");
                response.headers_mut().insert(
                    http::header::LOCATION,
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
                let session = self.saml_acs(saml_resp, relay_state, saml_pending).await?;
                let mut response = if console_navigation {
                    let mut response = text(303, "");
                    response.headers_mut().insert(
                        http::header::LOCATION,
                        http::HeaderValue::from_static("/console/"),
                    );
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
            ("GET", "/auth/session") => json(&self.user_session(cookie).await?),
            ("GET", "/auth/oidc/start") => {
                let start = self.oidc_start().await?;
                let mut response = text(302, "");
                response.headers_mut().insert(
                    http::header::LOCATION,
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
                    .oidc_callback(field(&fields, "state")?, field(&fields, "code")?, pending)
                    .await?;
                let mut response = if console_navigation {
                    let mut response = text(303, "");
                    response.headers_mut().insert(
                        http::header::LOCATION,
                        http::HeaderValue::from_static("/console/"),
                    );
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
                self.logout(cookie, csrf).await?;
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
                self.set_admin_disabled(cookie, csrf, value.disabled)
                    .await?;
                Ok(text(204, ""))
            }
            ("POST", "/auth/mapping") => {
                let mapping = body_json(request).await?;
                self.upsert_mapping(cookie, csrf, mapping).await?;
                Ok(text(204, ""))
            }
            ("POST", "/auth/revoke") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Revoke {
                    access_key_id: String,
                }
                let value: Revoke = body_json(request).await?;
                self.revoke(cookie, csrf, &value.access_key_id).await?;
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
                response.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("text/xml; charset=utf-8"),
                );
                Ok(response)
            }
            _ => Err(Error::NotFound),
        }
    }
}
