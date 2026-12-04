//! Session, local-login, RBAC policy/range, and SCIM token/user administration routes.

use super::AuthRouteContext;
use crate::{
    Authority,
    http::wire::{body_json, json, set_cookie, text},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use model::{Error, Result};
use serde::Deserialize;

impl Authority {
    pub(super) async fn handle_rbac_route<B>(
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

    pub(super) async fn handle_scim_route<B>(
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

    pub(super) async fn handle_session_route<B>(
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
            ("POST", "/auth/local/login") => self.local_login_response(request, ctx).await,
            ("POST", "/auth/logout") => {
                self.logout(ctx.cookie, ctx.csrf).await?;
                let mut response = text(204, "");
                set_cookie(
                    &mut response,
                    "gamja_session",
                    "",
                    "Strict",
                    self.config.network.public_origin.scheme() == "https",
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

    async fn local_login_response<B>(
        &self,
        request: Request<B>,
        ctx: &AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Login {
            username: String,
            password: contracts::SecretString,
        }
        let login: Login = body_json(request).await?;
        let session = self
            .local_login(
                ctx.peer,
                &login.username,
                zeroize::Zeroizing::new(login.password.expose_secret().to_owned()),
            )
            .await?;
        let mut response = json(&session)?;
        set_cookie(
            &mut response,
            "gamja_session",
            &session.cookie,
            "Strict",
            self.config.network.public_origin.scheme() == "https",
            self.config.limits.session_ttl.as_secs(),
        )?;
        Ok(response)
    }
}
