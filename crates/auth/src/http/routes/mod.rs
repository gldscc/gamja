//! Route-domain dispatcher for OIDC/SAML, STS, and session/RBAC/SCIM endpoints.

mod oidc;
mod session;
mod sts;

use crate::Authority;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use model::{Error, Result};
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
            (_, p) if p.starts_with("/auth/v1/authz/") => {
                self.handle_authz_route(
                    ctx.method, ctx.path, ctx.query, ctx.cookie, ctx.csrf, request,
                )
                .await
            }
            _ => Err(Error::NotFound),
        }
    }
}
