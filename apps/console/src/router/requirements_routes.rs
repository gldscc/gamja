#![forbid(unsafe_code)]
//! Static session/identity route requirement entries shared by both console binaries.

use super::requirements::{
    MethodMatch as M, PathMatch as P, PolicyCheck as C, RouteRule, get, pfx, post, rule,
};

/// Session, login handshake, and self-service identity routes served by both console binaries.
pub(super) const SESSION_ROUTES: &[RouteRule] = &[
    // Public console HTML/assets and auth handshake routes.
    rule(M::Get, P::Exact("/"), C::Public),
    rule(M::Get, P::Exact("/console"), C::Public),
    rule(M::Get, P::ConsoleUiNonApi, C::Public),
    rule(M::Get, P::Exact("/auth/status"), C::Public),
    rule(M::Post, P::Exact("/auth/local/login"), C::Public),
    rule(M::Post, P::Exact("/auth/logout"), C::Public),
    rule(M::Get, P::Exact("/auth/oidc/start"), C::Public),
    rule(M::Get, P::Exact("/auth/oidc/callback"), C::Public),
    rule(M::Get, P::Exact("/auth/saml/metadata"), C::Public),
    rule(M::Get, P::Exact("/auth/saml/start"), C::Public),
    rule(M::Post, P::Exact("/auth/saml/acs"), C::Public),
    rule(M::Get, P::Exact("/auth/session"), C::Authenticated),
    rule(
        M::Post,
        P::Exact("/auth/v1/authz/capabilities"),
        C::Authenticated,
    ),
    rule(M::Get, P::Exact("/auth/v1/denials"), C::Authenticated),
    rule(M::Get, P::Prefix("/auth/v1/denials/"), C::Authenticated),
    get("/auth/v1/static-keys", "iam:ListAccessKeys"),
    post("/auth/v1/static-keys", "iam:CreateAccessKey"),
    pfx(M::Get, "/auth/v1/static-keys/", "iam:ListAccessKeys"),
    pfx(M::Post, "/auth/v1/static-keys/", "iam:CreateAccessKey"),
    pfx(M::Patch, "/auth/v1/static-keys/", "iam:CreateAccessKey"),
    pfx(M::Delete, "/auth/v1/static-keys/", "iam:DeleteAccessKey"),
    post("/auth/dav/credentials", "webdav:Read"),
    post("/auth/revoke", "iam:DeleteAccessKey"),
];
