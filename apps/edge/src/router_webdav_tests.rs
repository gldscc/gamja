//! WebDAV host split: gw-webdav serves only `/dav`; every user auth front-door path on the
//! dedicated WebDAV host reaches gamja-id at the same public URL.

use super::*;

fn webdav_cfg() -> RouterConfig {
    RouterConfig {
        console_host: Some("console.gamja.local".into()),
        webdav_host: Some("dav.gamja.local".into()),
        id_vault_host: Some("id.gamja.local".into()),
        ..RouterConfig::default()
    }
}

fn on_webdav_host<'a>(method: &'a str, path: &'a str) -> RequestMeta<'a> {
    RequestMeta {
        host: Some("dav.gamja.local:443"),
        method,
        path,
        ..RequestMeta::default()
    }
}

#[test]
fn webdav_host_routes_auth_front_door_to_id_vault() {
    let cfg = webdav_cfg();
    for (method, path) in [
        ("POST", "/auth/local/login"),
        ("GET", "/auth/session"),
        ("GET", "/auth/status"),
        ("POST", "/auth/logout"),
        ("POST", "/auth/revoke"),
        ("GET", "/auth/oidc/start"),
        ("GET", "/auth/oidc/callback"),
        ("GET", "/auth/saml/metadata"),
        ("POST", "/auth/saml/acs"),
        ("POST", "/auth/dav/credentials"),
        ("GET", "/auth/v1/static-keys"),
        ("POST", "/auth/v1/static-keys"),
        ("PATCH", "/auth/v1/static-keys/GKEXAMPLE"),
        ("DELETE", "/auth/v1/static-keys/GKEXAMPLE"),
        ("GET", "/auth/v1/authz/capabilities"),
    ] {
        assert_eq!(
            route(EdgeRole::Data, &cfg, &on_webdav_host(method, path)),
            RouteTarget::Proxy(UpstreamService::IdVault),
            "{method} {path} on the WebDAV host must reach gamja-id"
        );
    }
}

#[test]
fn webdav_host_keeps_dav_on_gw_webdav_and_denies_control_auth() {
    let cfg = webdav_cfg();
    for (method, path) in [
        ("PROPFIND", "/dav"),
        ("GET", "/dav/bucket/file.txt"),
        ("PUT", "/dav/bucket/file.txt"),
    ] {
        assert_eq!(
            route(EdgeRole::Data, &cfg, &on_webdav_host(method, path)),
            RouteTarget::Proxy(UpstreamService::GwWebdav),
            "{method} {path} must stay on gw-webdav"
        );
    }
    for path in [
        "/auth/scim/v2/Users",
        "/auth/admin/disable",
        "/auth/v1/authz/roles",
    ] {
        assert!(
            matches!(
                route(EdgeRole::Data, &cfg, &on_webdav_host("GET", path)),
                RouteTarget::Deny { status: 404, .. }
            ),
            "control-only {path} must stay denied on the data role"
        );
    }
}
