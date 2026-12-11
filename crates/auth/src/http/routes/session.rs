//! Session, local-login, and admin-disable routes.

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
                    contracts::headers::CONSOLE_SESSION_COOKIE,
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
            contracts::headers::CONSOLE_SESSION_COOKIE,
            &session.cookie,
            "Strict",
            self.config.network.public_origin.scheme() == "https",
            self.config.limits.session_ttl.as_secs(),
        )?;
        Ok(response)
    }
}
