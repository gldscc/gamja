use super::wire::{body, body_json, escape, field, form, iso8601, json, set_cookie, text};
use crate::{Authority, sigv4::SigV4Request, sts::assume::AssumeRoleRequest};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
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
    pub(super) async fn handle_auth_or_sts<B>(
        &self,
        request: Request<B>,
        ctx: AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        match (ctx.method.as_str(), ctx.path) {
            ("GET", "/auth/rbac")
            | ("POST", "/auth/rbac")
            | ("POST", "/auth/rbac/simulate")
            | ("GET", "/auth/range")
            | ("GET", "/auth/directory") => self.handle_rbac_route(request, &ctx).await,
            ("POST", "/auth/scim/tokens")
            | ("POST", "/auth/scim/tokens/revoke")
            | ("POST", "/auth/scim/users/status") => self.handle_scim_route(request, &ctx).await,
            ("GET", "/auth/saml/metadata")
            | ("GET", "/auth/saml/start")
            | ("POST", "/auth/saml/acs") => self.handle_saml_route(request, &ctx).await,
            ("GET", "/auth/oidc/start") | ("GET", "/auth/oidc/callback") => {
                self.handle_oidc_route(&ctx).await
            }
            ("GET", "/auth/status")
            | ("GET", "/auth/session")
            | ("POST", "/auth/local/login")
            | ("POST", "/auth/logout")
            | ("POST", "/auth/admin/disable")
            | ("POST", "/auth/mapping")
            | ("POST", "/auth/revoke") => self.handle_session_route(request, &ctx).await,
            ("POST", "/") | ("POST", "/sts") => self.handle_sts_route(request).await,
            _ => Err(Error::NotFound),
        }
    }

    async fn handle_rbac_route<B>(
        &self,
        request: Request<B>,
        ctx: &AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        match (ctx.method.as_str(), ctx.path) {
            ("GET", "/auth/rbac") => {
                self.require_resource(ctx.cookie, None, "rbac", "get", "policy")
                    .await?;
                self.with_rbac(|rbac| match rbac {
                    Some(p) => json(
                        &serde_json::json!({"configured":true,"revision":p.revision(),"settings":p.settings()}),
                    ),
                    None => json(&serde_json::json!({"configured":false})),
                })
            }
            ("POST", "/auth/rbac") => {
                let settings: crate::rbac::Settings = body_json(request).await?;
                let revision = self.update_rbac(ctx.cookie, ctx.csrf, settings).await?;
                json(&serde_json::json!({"ok":true,"revision":revision}))
            }
            ("POST", "/auth/rbac/simulate") => {
                let req: crate::rbac::range::SimulateRequest = body_json(request).await?;
                let range = self
                    .simulate_viewer_range(ctx.cookie, ctx.csrf, req)
                    .await?;
                json(&range)
            }
            ("GET", "/auth/range") => json(&self.viewer_range(ctx.cookie).await?),
            ("GET", "/auth/directory") => json(&self.list_directory(ctx.cookie).await?),
            _ => Err(Error::NotFound),
        }
    }

    async fn handle_scim_route<B>(
        &self,
        request: Request<B>,
        ctx: &AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        match (ctx.method.as_str(), ctx.path) {
            ("POST", "/auth/scim/tokens") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct CreateToken {
                    name: String,
                }
                let input: CreateToken = body_json(request).await?;
                json(
                    &self
                        .issue_scim_token(ctx.cookie, ctx.csrf, &input.name)
                        .await?,
                )
            }
            ("POST", "/auth/scim/tokens/revoke") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct RevokeToken {
                    id: String,
                }
                let input: RevokeToken = body_json(request).await?;
                self.revoke_scim_token(ctx.cookie, ctx.csrf, &input.id)
                    .await?;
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
                self.set_scim_user_active(ctx.cookie, ctx.csrf, &input.id, input.active)
                    .await?;
                Ok(text(204, ""))
            }
            _ => Err(Error::NotFound),
        }
    }

    async fn handle_saml_route<B>(
        &self,
        request: Request<B>,
        ctx: &AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        match (ctx.method.as_str(), ctx.path) {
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
                let secure = self.config.public_origin.scheme() == "https";
                self.redirect_with_pending_cookie(
                    &start,
                    "gamja_saml_pending",
                    if secure { "None" } else { "Lax" },
                )
            }
            ("POST", "/auth/saml/acs") => {
                let raw = body(request).await?;
                let fields = form(&raw)?;
                let saml_resp = field(&fields, "SAMLResponse")?;
                let relay_state = fields.get("RelayState").map(String::as_str);
                let session = self
                    .saml_acs(saml_resp, relay_state, ctx.saml_pending)
                    .await?;
                let secure = self.config.public_origin.scheme() == "https";
                self.complete_external_login_response(
                    &session,
                    ctx.console_navigation,
                    "gamja_saml_pending",
                    if secure { "None" } else { "Lax" },
                )
            }
            _ => Err(Error::NotFound),
        }
    }

    async fn handle_oidc_route(&self, ctx: &AuthRouteContext<'_>) -> Result<Response<Full<Bytes>>> {
        match (ctx.method.as_str(), ctx.path) {
            ("GET", "/auth/oidc/start") => {
                let start = self.oidc_start().await?;
                self.redirect_with_pending_cookie(&start, "gamja_oidc_pending", "Lax")
            }
            ("GET", "/auth/oidc/callback") => {
                let fields = form(ctx.query.as_bytes())?;
                let session = self
                    .oidc_callback(
                        field(&fields, "state")?,
                        field(&fields, "code")?,
                        ctx.pending,
                    )
                    .await?;
                self.complete_external_login_response(
                    &session,
                    ctx.console_navigation,
                    "gamja_oidc_pending",
                    "Lax",
                )
            }
            _ => Err(Error::NotFound),
        }
    }

    fn redirect_with_pending_cookie(
        &self,
        start: &crate::LoginStart,
        cookie_name: &str,
        samesite: &str,
    ) -> Result<Response<Full<Bytes>>> {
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
            cookie_name,
            &start.pending_cookie,
            samesite,
            self.config.public_origin.scheme() == "https",
            300,
        )?;
        Ok(response)
    }

    fn complete_external_login_response(
        &self,
        session: &crate::ConsoleSession,
        console_navigation: bool,
        pending_cookie_name: &str,
        pending_samesite: &str,
    ) -> Result<Response<Full<Bytes>>> {
        let mut response = if console_navigation {
            let mut response = text(303, "");
            response.headers_mut().insert(
                http::header::LOCATION,
                http::HeaderValue::from_static("/console/"),
            );
            response
        } else {
            json(session)?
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
            pending_cookie_name,
            "",
            pending_samesite,
            secure,
            0,
        )?;
        Ok(response)
    }

    async fn handle_session_route<B>(
        &self,
        request: Request<B>,
        ctx: &AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        match (ctx.method.as_str(), ctx.path) {
            ("GET", "/auth/status") => json(&self.status().await?),
            ("GET", "/auth/session") => json(&self.user_session(ctx.cookie).await?),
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
                        ctx.peer,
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
                self.logout(ctx.cookie, ctx.csrf).await?;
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
                self.set_admin_disabled(ctx.cookie, ctx.csrf, value.disabled)
                    .await?;
                Ok(text(204, ""))
            }
            ("POST", "/auth/mapping") => {
                let mapping = body_json(request).await?;
                self.upsert_mapping(ctx.cookie, ctx.csrf, mapping).await?;
                Ok(text(204, ""))
            }
            ("POST", "/auth/revoke") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Revoke {
                    access_key_id: String,
                }
                let value: Revoke = body_json(request).await?;
                self.revoke(ctx.cookie, ctx.csrf, &value.access_key_id)
                    .await?;
                Ok(text(204, ""))
            }
            _ => Err(Error::NotFound),
        }
    }

    async fn handle_sts_route<B>(&self, request: Request<B>) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (parts, incoming) = request.into_parts();
        let raw_body = streaming::http::collect_limited_body(incoming, 64 * 1024)
            .await
            .map_err(|_| Error::InvalidArgument("body exceeds64KiB or incomplete"))?;
        let fields = form(&raw_body)?;
        if field(&fields, "Version")? != "2011-06-15" {
            return Err(Error::InvalidArgument("unsupported STS action"));
        }
        let xml = match field(&fields, "Action")? {
            "AssumeRoleWithWebIdentity" => {
                check_sts_params(
                    &fields,
                    &[
                        "Action",
                        "Version",
                        "RoleArn",
                        "RoleSessionName",
                        "WebIdentityToken",
                        "DurationSeconds",
                        "Policy",
                    ],
                )?;
                let duration = parse_sts_duration(&fields)?.unwrap_or(3600);
                let role_arn = field(&fields, "RoleArn")?;
                let credential = self
                    .assume_role_with_web_identity_with_policy(
                        field(&fields, "WebIdentityToken")?,
                        role_arn,
                        field(&fields, "RoleSessionName")?,
                        duration,
                        fields.get("Policy").map(String::as_str),
                    )
                    .await?;
                format!(
                    "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey><SessionToken>{}</SessionToken><Expiration>{}</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser></AssumeRoleWithWebIdentityResult><ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata></AssumeRoleWithWebIdentityResponse>",
                    escape(&credential.access_key_id),
                    escape(&credential.secret_access_key),
                    escape(&credential.session_token),
                    iso8601(credential.expiration),
                    escape(&credential.principal),
                    escape(role_arn),
                    crate::random(16)?
                )
            }
            "AssumeRole" => {
                check_sts_params(
                    &fields,
                    &[
                        "Action",
                        "Version",
                        "RoleArn",
                        "RoleSessionName",
                        "DurationSeconds",
                        "Policy",
                        "ExternalId",
                    ],
                )?;
                let sigv4_req = SigV4Request {
                    method: parts.method.as_str(),
                    path: parts.uri.path(),
                    query: parts.uri.query().unwrap_or(""),
                    headers: &parts.headers,
                    body: &raw_body,
                };
                let duration = parse_sts_duration(&fields)?;
                let assumed = self
                    .assume_role_sigv4(
                        sigv4_req,
                        AssumeRoleRequest {
                            role_arn: field(&fields, "RoleArn")?,
                            role_session_name: field(&fields, "RoleSessionName")?,
                            duration_seconds: duration,
                            policy_json: fields.get("Policy").map(String::as_str),
                            external_id: fields.get("ExternalId").map(String::as_str),
                        },
                    )
                    .await?;
                format!(
                    "<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleResult><Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey><SessionToken>{}</SessionToken><Expiration>{}</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser></AssumeRoleResult><ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata></AssumeRoleResponse>",
                    escape(&assumed.credentials.access_key_id),
                    escape(&assumed.credentials.secret_access_key),
                    escape(&assumed.credentials.session_token),
                    iso8601(assumed.credentials.expiration),
                    escape(&assumed.assumed_role_id),
                    escape(&assumed.assumed_role_arn),
                    crate::random(16)?
                )
            }
            "GetCallerIdentity" => {
                check_sts_params(&fields, &["Action", "Version"])?;
                let sigv4_req = SigV4Request {
                    method: parts.method.as_str(),
                    path: parts.uri.path(),
                    query: parts.uri.query().unwrap_or(""),
                    headers: &parts.headers,
                    body: &raw_body,
                };
                let caller = self.get_caller_identity_sigv4(sigv4_req).await?;
                format!(
                    "<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><GetCallerIdentityResult><Arn>{}</Arn><UserId>{}</UserId><Account>{}</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata></GetCallerIdentityResponse>",
                    escape(&caller.arn),
                    escape(&caller.user_id),
                    escape(&caller.account_id),
                    crate::random(16)?
                )
            }
            _ => return Err(Error::InvalidArgument("unsupported STS action")),
        };
        let mut response = text(200, &xml);
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/xml; charset=utf-8"),
        );
        Ok(response)
    }
}

fn check_sts_params(
    fields: &std::collections::BTreeMap<String, String>,
    allowed: &[&str],
) -> Result<()> {
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(Error::InvalidArgument("unsupported STS parameter"));
    }
    Ok(())
}

fn parse_sts_duration(fields: &std::collections::BTreeMap<String, String>) -> Result<Option<u64>> {
    fields
        .get("DurationSeconds")
        .map(|v| v.parse::<u64>())
        .transpose()
        .map_err(|_| Error::InvalidArgument("invalid duration"))
}
