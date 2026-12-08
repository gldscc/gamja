#![forbid(unsafe_code)]
//! Pure, deterministic Role-Partitioned Routing SSOT for `gamja-edge`.
//!
//! Zero I/O, zero allocations on the hot path where possible, and strict fail-closed
//! separation between `--role control` and `--role data` (Law 1: zero combined mode).
//! Zero NFS (`:2049`) routes or config fields exist anywhere in this module.

use serde::{Deserialize, Serialize};

/// Mandatory fail-closed deployment role. There is intentionally no `Both` variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeRole {
    Control,
    Data,
}

impl EdgeRole {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "control" => Some(Self::Control),
            "data" => Some(Self::Data),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Data => "data",
        }
    }
}

/// Canonical upstream services reachable from `gamja-edge`.
/// NFS (`:2049`) is intentionally absent by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamService {
    ConsoleAdmin,
    ConsoleUser,
    IdVault,
    GwS3,
    GwRegistry,
    GwWebdav,
    GwTable,
    GwSqs,
    GwFunction,
    GwRdb,
    GwKvstore,
    GwRdbMgmt,
}

impl UpstreamService {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConsoleAdmin => "console-admin",
            Self::ConsoleUser => "console-user",
            Self::IdVault => "id-vault",
            Self::GwS3 => "gw-s3",
            Self::GwRegistry => "gw-registry",
            Self::GwWebdav => "gw-webdav",
            Self::GwTable => "gw-table",
            Self::GwSqs => "gw-sqs",
            Self::GwFunction => "gw-function",
            Self::GwRdb => "gw-rdb",
            Self::GwKvstore => "gw-kvstore",
            Self::GwRdbMgmt => "gw-rdb-mgmt",
        }
    }

    /// True for streaming object/blob/DAV gateways that use 300s idle-per-chunk timeouts.
    pub const fn is_streaming_gateway(self) -> bool {
        matches!(self, Self::GwS3 | Self::GwRegistry | Self::GwWebdav)
    }

    /// True for services where response compression must be disabled.
    pub const fn disable_compression(self) -> bool {
        matches!(self, Self::GwS3 | Self::GwRegistry)
    }
}

/// Outcome of pure edge route evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteTarget {
    Proxy(UpstreamService),
    Redirect { status: u16, location: &'static str },
    Deny { status: u16, reason: &'static str },
}

/// Hostname and optional-service configuration for the pure router.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouterConfig {
    /// Dedicated hostname for Admin Console (`--role control`).
    pub admin_console_host: Option<String>,
    /// Dedicated hostname for KVStore Management HTTP (`--role control`).
    pub kvstore_host: Option<String>,
    /// Enable KVStore Management HTTP routes on `--role control`.
    pub kvstore_enabled: bool,
    /// Enable future RDB Management HTTP routes on `--role control`.
    pub rdb_mgmt_enabled: bool,
    /// Dedicated data-plane hostnames (`--role data`).
    pub console_host: Option<String>,
    pub s3_host: Option<String>,
    pub registry_host: Option<String>,
    pub webdav_host: Option<String>,
    pub table_host: Option<String>,
    pub sqs_host: Option<String>,
    pub function_host: Option<String>,
    pub rdb_data_host: Option<String>,
    pub id_vault_host: Option<String>,
    /// Redirect unsigned `/` -> `/console/` on unified single-host data mode (default true).
    pub unified_root_redirect: bool,
}

impl RouterConfig {
    pub fn unified_default() -> Self {
        Self {
            unified_root_redirect: true,
            ..Self::default()
        }
    }
}

/// Borrowed HTTP request metadata fed into the pure router.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestMeta<'a> {
    pub host: Option<&'a str>,
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub authorization: Option<&'a str>,
    pub amz_target: Option<&'a str>,
}

/// Returns true for Console SSE event stream requests (`GET /console/api/events/stream`).
pub fn is_sse_request(method: &str, path: &str) -> bool {
    method.eq_ignore_ascii_case("GET") && path == "/console/api/events/stream"
}

/// Pure, deterministic, role-partitioned route evaluation.
pub fn route(role: EdgeRole, cfg: &RouterConfig, req: &RequestMeta<'_>) -> RouteTarget {
    match role {
        EdgeRole::Control => route_control(cfg, req),
        EdgeRole::Data => route_data(cfg, req),
    }
}

fn route_control(cfg: &RouterConfig, req: &RequestMeta<'_>) -> RouteTarget {
    let host = req.host.map(strip_host_port);
    let sigv4 = extract_sigv4_service(req.authorization, req.query);

    // 1. Reject any explicitly data-plane SigV4 service fail-closed.
    if let Some(svc) = sigv4 {
        match svc {
            "iam" => return RouteTarget::Proxy(UpstreamService::IdVault),
            "kvstore" | "elasticache" if cfg.kvstore_enabled => {
                return RouteTarget::Proxy(UpstreamService::GwKvstore);
            }
            "rds" if cfg.rdb_mgmt_enabled => {
                return RouteTarget::Proxy(UpstreamService::GwRdbMgmt);
            }
            _ => {
                return RouteTarget::Deny {
                    status: 404,
                    reason: "service not mounted on control role",
                };
            }
        }
    }

    // 2. Reject data-plane X-Amz-Target dispatches fail-closed.
    if req.amz_target.is_some() {
        return RouteTarget::Deny {
            status: 404,
            reason: "amz-target not mounted on control role",
        };
    }

    // 3. Dedicated KVStore host or path/Action dispatch when enabled.
    if cfg.kvstore_enabled
        && (host_matches(host, cfg.kvstore_host.as_deref())
            || path_is_or_under(req.path, "/v1/kvstore")
            || query_has_cache_cluster_action(req.query))
    {
        return RouteTarget::Proxy(UpstreamService::GwKvstore);
    }

    // 4. Future RDB Management HTTP when enabled.
    if cfg.rdb_mgmt_enabled && path_is_or_under(req.path, "/v1/rdb") {
        return RouteTarget::Proxy(UpstreamService::GwRdbMgmt);
    }

    // 5. id-vault Control Plane paths.
    if is_id_vault_control_path(req.path) {
        return RouteTarget::Proxy(UpstreamService::IdVault);
    }

    // 6. Unsigned `/` -> 302 /console/.
    if req.path == "/" && is_unsigned(req) {
        return RouteTarget::Redirect {
            status: 302,
            location: "/console/",
        };
    }

    // 7. Admin Console routes (both dedicated adminConsoleHost and unified control host).
    if is_admin_console_path(req.path) {
        return RouteTarget::Proxy(UpstreamService::ConsoleAdmin);
    }

    // 8. Dedicated adminConsoleHost static assets under root (e.g. /assets/*) excluding
    //    explicitly forbidden data-plane prefixes.
    if host_matches(host, cfg.admin_console_host.as_deref()) && is_console_static_asset(req.path) {
        return RouteTarget::Proxy(UpstreamService::ConsoleAdmin);
    }

    RouteTarget::Deny {
        status: 404,
        reason: "route not mounted on control role",
    }
}

fn route_data(cfg: &RouterConfig, req: &RequestMeta<'_>) -> RouteTarget {
    let host = req.host.map(strip_host_port);
    let sigv4 = extract_sigv4_service(req.authorization, req.query);

    // 0. Fail-closed deny for any control-plane-only SigV4 service or path.
    if matches!(sigv4, Some("iam" | "rds" | "kvstore" | "elasticache")) {
        return RouteTarget::Deny {
            status: 404,
            reason: "control service denied on data role",
        };
    }
    if is_control_only_path(req.path) {
        return RouteTarget::Deny {
            status: 404,
            reason: "control path denied on data role",
        };
    }

    // 1. Dedicated data hostnames + S3 virtual-host style (`<bucket>.<s3Host>`).
    if let Some(target) = route_data_by_host(cfg, host, req) {
        return target;
    }

    // 2. SigV4 Authorization service scope & presigned query `X-Amz-Algorithm=AWS4-HMAC-SHA256`.
    if let Some(svc) = sigv4 {
        return match svc {
            "s3" => RouteTarget::Proxy(UpstreamService::GwS3),
            "ecr" => RouteTarget::Proxy(UpstreamService::GwRegistry),
            "sqs" => RouteTarget::Proxy(UpstreamService::GwSqs),
            "lambda" => RouteTarget::Proxy(UpstreamService::GwFunction),
            "rds-data" => RouteTarget::Proxy(UpstreamService::GwRdb),
            "dynamodb" => RouteTarget::Proxy(UpstreamService::GwTable),
            "kms" | "secretsmanager" | "sts" => RouteTarget::Proxy(UpstreamService::IdVault),
            _ => RouteTarget::Deny {
                status: 404,
                reason: "unknown sigv4 service on data role",
            },
        };
    }

    // 3. X-Amz-Target header dispatch.
    if let Some(target) = req.amz_target.and_then(route_amz_target) {
        return RouteTarget::Proxy(target);
    }

    // 4. Path/method dispatch.
    if path_is_or_under(req.path, "/v2") {
        return RouteTarget::Proxy(UpstreamService::GwRegistry);
    }
    if path_is_or_under(req.path, "/dav") {
        return RouteTarget::Proxy(UpstreamService::GwWebdav);
    }
    if is_rdb_data_path(req.method, req.path) {
        return RouteTarget::Proxy(UpstreamService::GwRdb);
    }
    if is_id_vault_data_path(req.method, req.path) {
        return RouteTarget::Proxy(UpstreamService::IdVault);
    }
    if is_user_console_path(req.path) {
        return RouteTarget::Proxy(UpstreamService::ConsoleUser);
    }

    // 5. Unsigned `/` -> 302 /console/ (unified single-host mode).
    if req.path == "/" && is_unsigned(req) && cfg.unified_root_redirect {
        return RouteTarget::Redirect {
            status: 302,
            location: "/console/",
        };
    }

    // 6. Default fallback -> gw-s3 (anonymous public bucket reads).
    RouteTarget::Proxy(UpstreamService::GwS3)
}

fn route_data_by_host(
    cfg: &RouterConfig,
    host: Option<&str>,
    req: &RequestMeta<'_>,
) -> Option<RouteTarget> {
    let h = host?;
    if host_matches(Some(h), cfg.console_host.as_deref()) {
        if req.path == "/" && is_unsigned(req) {
            return Some(RouteTarget::Redirect {
                status: 302,
                location: "/console/",
            });
        }
        return Some(RouteTarget::Proxy(UpstreamService::ConsoleUser));
    }
    if let Some(s3_host) = cfg.s3_host.as_deref().map(strip_host_port)
        && (h.eq_ignore_ascii_case(s3_host) || is_subdomain_of(h, s3_host))
    {
        return Some(RouteTarget::Proxy(UpstreamService::GwS3));
    }
    if host_matches(Some(h), cfg.registry_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwRegistry));
    }
    if host_matches(Some(h), cfg.webdav_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwWebdav));
    }
    if host_matches(Some(h), cfg.table_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwTable));
    }
    if host_matches(Some(h), cfg.sqs_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwSqs));
    }
    if host_matches(Some(h), cfg.function_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwFunction));
    }
    if host_matches(Some(h), cfg.rdb_data_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwRdb));
    }
    if host_matches(Some(h), cfg.id_vault_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::IdVault));
    }
    None
}

fn route_amz_target(target: &str) -> Option<UpstreamService> {
    let t = target.trim();
    if t.starts_with("AmazonEC2ContainerRegistry_V20150921.") {
        Some(UpstreamService::GwRegistry)
    } else if t.starts_with("AmazonSQS.") {
        Some(UpstreamService::GwSqs)
    } else if t.starts_with("TrentService.") || t.starts_with("secretsmanager.") {
        Some(UpstreamService::IdVault)
    } else if t.starts_with("DynamoDB_") || t.starts_with("GamjaVector_") {
        Some(UpstreamService::GwTable)
    } else {
        None
    }
}

fn is_id_vault_control_path(path: &str) -> bool {
    path_is_or_under(path, "/v1/sys")
        || path == "/v1/idp/jwks/rotate"
        || path_is_or_under(path, "/v1/idp/tenants")
        || path_is_or_under(path, "/v1/idp/users")
        || path.starts_with("/v1/idp/groups")
        || path_is_or_under(path, "/v1/idp/clients")
        || path.starts_with("/v1/idp/settings/email")
        || path == "/v1/idp/simulate-token"
}

fn is_id_vault_data_path(method: &str, path: &str) -> bool {
    (method.eq_ignore_ascii_case("POST") && path == "/sts")
        || path.starts_with("/.well-known/")
        || path.starts_with("/oauth/")
        || path.starts_with("/v1/secret/data/")
        || path == "/v1/auth/kubernetes/login"
        || path == "/v1/auth/jwt/login"
        || path.starts_with("/v1/pki/issue/")
        || path.starts_with("/v1/ssh/sign/")
        || path.starts_with("/v1/idp/email/")
}

fn is_rdb_data_path(method: &str, path: &str) -> bool {
    method.eq_ignore_ascii_case("POST")
        && matches!(
            path,
            "/Execute"
                | "/BatchExecute"
                | "/BeginTransaction"
                | "/CommitTransaction"
                | "/RollbackTransaction"
        )
}

fn is_admin_console_path(path: &str) -> bool {
    if path == "/console" || path == "/console/" {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/console/api/") {
        return rest == "snapshot"
            || rest == "cluster/snapshot"
            || rest == "placement/preview"
            || rest == "operations"
            || rest.starts_with("admin/")
            || rest == "admin"
            || rest.starts_with("ops/")
            || rest == "ops"
            || rest.starts_with("autopilot/")
            || rest == "autopilot"
            || rest.starts_with("events/")
            || rest == "events"
            || rest.starts_with("hooks")
            || rest.starts_with("tables/");
    }
    if path.starts_with("/console/") {
        return true;
    }
    path_is_or_under(path, "/auth/v1/authz")
        || path_is_or_under(path, "/auth/scim")
        || path == "/auth/admin/disable"
        || is_shared_auth_session_path(path)
}

fn is_user_console_path(path: &str) -> bool {
    if path == "/console" || path == "/console/" {
        return true;
    }
    if path.starts_with("/console/api/") {
        return path_is_or_under(path, "/console/api/user");
    }
    if path.starts_with("/console/") {
        return true;
    }
    is_shared_auth_session_path(path)
        || path.starts_with("/auth/v1/static-keys")
        || path == "/auth/dav/credentials"
        || path == "/auth/revoke"
        || path == "/auth/v1/authz/capabilities"
}

fn is_shared_auth_session_path(path: &str) -> bool {
    matches!(
        path,
        "/auth/status" | "/auth/session" | "/auth/local/login" | "/auth/logout"
    ) || path.starts_with("/auth/oidc/")
        || path.starts_with("/auth/saml/")
}

fn is_control_only_path(path: &str) -> bool {
    if is_id_vault_control_path(path)
        || path_is_or_under(path, "/v1/kvstore")
        || path_is_or_under(path, "/v1/rdb")
        || path_is_or_under(path, "/auth/scim")
        || path == "/auth/admin/disable"
    {
        return true;
    }
    if path_is_or_under(path, "/auth/v1/authz") && path != "/auth/v1/authz/capabilities" {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/console/api/") {
        return rest == "snapshot"
            || rest.starts_with("snapshot/")
            || rest == "cluster"
            || rest.starts_with("cluster/")
            || rest == "admin"
            || rest.starts_with("admin/")
            || rest == "ops"
            || rest.starts_with("ops/")
            || rest == "autopilot"
            || rest.starts_with("autopilot/")
            || rest == "events"
            || rest.starts_with("events/")
            || rest.starts_with("hooks")
            || rest.starts_with("tables/")
            || rest == "placement/preview"
            || rest == "operations";
    }
    false
}

fn is_console_static_asset(path: &str) -> bool {
    path.starts_with("/assets/") || path == "/favicon.ico" || path == "/favicon.svg"
}

fn is_unsigned(req: &RequestMeta<'_>) -> bool {
    req.authorization.is_none() && extract_presign_service(req.query).is_none()
}

/// Extract AWS SigV4 service scope from either `Authorization: AWS4-HMAC-SHA256 ...`
/// or presigned query parameters (`X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=...`).
pub fn extract_sigv4_service<'a>(
    authorization: Option<&'a str>,
    query: Option<&'a str>,
) -> Option<&'a str> {
    if let Some(auth) = authorization
        && let Some(svc) = extract_auth_header_sigv4_service(auth)
    {
        return Some(svc);
    }
    extract_presign_service(query)
}

fn extract_auth_header_sigv4_service(auth: &str) -> Option<&str> {
    let trimmed = auth.trim();
    if !trimmed.starts_with("AWS4-HMAC-SHA256") {
        return None;
    }
    let cred_idx = trimmed.find("Credential=")?;
    let rest = &trimmed[cred_idx + "Credential=".len()..];
    let cred = rest.split([',', ' ']).next()?;
    parse_credential_service(cred)
}

fn extract_presign_service(query: Option<&str>) -> Option<&str> {
    let q = query?;
    let mut has_algo = false;
    let mut cred_val: Option<&str> = None;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("X-Amz-Algorithm") && v == "AWS4-HMAC-SHA256" {
                has_algo = true;
            } else if k.eq_ignore_ascii_case("X-Amz-Credential") {
                cred_val = Some(v);
            }
        }
    }
    if !has_algo {
        return None;
    }
    let cred = cred_val?;
    parse_credential_service(cred)
}

/// Parse `<access_key>/<date>/<region>/<service>/aws4_request` (handles raw `/` or `%2F`).
fn parse_credential_service(cred: &str) -> Option<&str> {
    let mut parts = cred.split('/');
    let _ak = parts.next()?;
    let _date = parts.next()?;
    let _region = parts.next()?;
    if let Some(svc) = parts.next() {
        let terminator = parts.next()?;
        if terminator == "aws4_request" && !svc.is_empty() {
            return Some(svc);
        }
        return None;
    }
    // Percent-encoded `%2F` / `%2f` separator in query strings.
    let mut encoded_parts = split_percent_slash(cred);
    let _ak = encoded_parts.next()?;
    let _date = encoded_parts.next()?;
    let _region = encoded_parts.next()?;
    let svc = encoded_parts.next()?;
    let terminator = encoded_parts.next()?;
    if terminator == "aws4_request" && !svc.is_empty() {
        Some(svc)
    } else {
        None
    }
}

fn split_percent_slash(s: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(s);
    std::iter::from_fn(move || {
        let current = rest?;
        let upper = current.find("%2F");
        let lower = current.find("%2f");
        let pos = match (upper, lower) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if let Some(i) = pos {
            let head = &current[..i];
            rest = Some(&current[i + 3..]);
            Some(head)
        } else {
            rest = None;
            Some(current)
        }
    })
}

fn query_has_cache_cluster_action(query: Option<&str>) -> bool {
    let Some(q) = query else { return false };
    q.split('&').any(|pair| {
        pair.split_once('=')
            .is_some_and(|(k, v)| k == "Action" && v.contains("CacheCluster"))
    })
}

fn path_is_or_under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub fn strip_host_port(host: &str) -> &str {
    let h = host.trim();
    if let Some(bracketed) = h.strip_prefix('[')
        && let Some(end) = bracketed.find(']')
    {
        return &h[..=end + 1];
    }
    h.split(':').next().unwrap_or(h)
}

fn host_matches(req_host: Option<&str>, configured: Option<&str>) -> bool {
    match (req_host, configured) {
        (Some(a), Some(b)) if !b.is_empty() => a.eq_ignore_ascii_case(strip_host_port(b)),
        _ => false,
    }
}

fn is_subdomain_of(host: &str, suffix: &str) -> bool {
    if host.len() <= suffix.len() + 1 {
        return false;
    }
    let split = host.len() - suffix.len();
    host.as_bytes()[split - 1] == b'.' && host[split..].eq_ignore_ascii_case(suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req<'a>(method: &'a str, path: &'a str) -> RequestMeta<'a> {
        RequestMeta {
            method,
            path,
            ..RequestMeta::default()
        }
    }

    fn sigv4_header(service: &str) -> String {
        format!(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261209/us-east-1/{service}/aws4_request, SignedHeaders=host, Signature=deadbeef"
        )
    }

    #[test]
    fn role_parse_rejects_combined_mode() {
        assert_eq!(EdgeRole::parse("control"), Some(EdgeRole::Control));
        assert_eq!(EdgeRole::parse("data"), Some(EdgeRole::Data));
        assert_eq!(EdgeRole::parse("both"), None);
        assert_eq!(EdgeRole::parse("all"), None);
        assert_eq!(EdgeRole::parse(""), None);
    }

    #[test]
    fn control_role_mounts_only_control_services_and_denies_data() {
        let cfg = RouterConfig {
            kvstore_enabled: true,
            rdb_mgmt_enabled: true,
            ..RouterConfig::unified_default()
        };

        // Admin Console
        assert_eq!(
            route(EdgeRole::Control, &cfg, &req("GET", "/")),
            RouteTarget::Redirect {
                status: 302,
                location: "/console/",
            }
        );
        for p in [
            "/console",
            "/console/",
            "/console/api/snapshot",
            "/console/api/cluster/snapshot",
            "/console/api/admin/users",
            "/console/api/ops/nodes",
            "/console/api/autopilot/status",
            "/console/api/events/stream",
            "/console/api/hooks",
            "/console/api/tables/list",
            "/console/api/placement/preview",
            "/console/api/operations",
            "/auth/v1/authz/roles",
            "/auth/scim/v2/Users",
            "/auth/admin/disable",
            "/auth/status",
            "/auth/session",
            "/auth/local/login",
            "/auth/logout",
            "/auth/oidc/callback",
            "/auth/saml/acs",
        ] {
            assert_eq!(
                route(EdgeRole::Control, &cfg, &req("GET", p)),
                RouteTarget::Proxy(UpstreamService::ConsoleAdmin),
                "control path {p}"
            );
        }

        // id-vault Control Plane
        for p in [
            "/v1/sys/health",
            "/v1/idp/jwks/rotate",
            "/v1/idp/tenants",
            "/v1/idp/users/alice",
            "/v1/idp/groups/devs",
            "/v1/idp/clients/app1",
            "/v1/idp/settings/email",
            "/v1/idp/simulate-token",
        ] {
            assert_eq!(
                route(EdgeRole::Control, &cfg, &req("POST", p)),
                RouteTarget::Proxy(UpstreamService::IdVault),
                "id-vault control path {p}"
            );
        }
        let iam_auth = sigv4_header("iam");
        assert_eq!(
            route(
                EdgeRole::Control,
                &cfg,
                &RequestMeta {
                    method: "POST",
                    path: "/",
                    authorization: Some(&iam_auth),
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(UpstreamService::IdVault)
        );

        // KVStore & RDB Mgmt
        assert_eq!(
            route(EdgeRole::Control, &cfg, &req("GET", "/v1/kvstore/clusters")),
            RouteTarget::Proxy(UpstreamService::GwKvstore)
        );
        assert_eq!(
            route(
                EdgeRole::Control,
                &cfg,
                &RequestMeta {
                    method: "POST",
                    path: "/",
                    query: Some("Action=CreateCacheCluster&Version=2015-02-02"),
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(UpstreamService::GwKvstore)
        );
        let rds_auth = sigv4_header("rds");
        assert_eq!(
            route(
                EdgeRole::Control,
                &cfg,
                &RequestMeta {
                    method: "POST",
                    path: "/",
                    authorization: Some(&rds_auth),
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(UpstreamService::GwRdbMgmt)
        );

        // Data-plane routes MUST be denied 404 on control role
        for svc in [
            "s3",
            "ecr",
            "sqs",
            "lambda",
            "rds-data",
            "dynamodb",
            "kms",
            "secretsmanager",
            "sts",
        ] {
            let auth = sigv4_header(svc);
            let res = route(
                EdgeRole::Control,
                &cfg,
                &RequestMeta {
                    method: "POST",
                    path: "/",
                    authorization: Some(&auth),
                    ..RequestMeta::default()
                },
            );
            assert!(
                matches!(res, RouteTarget::Deny { status: 404, .. }),
                "control must deny sigv4 {svc}, got {res:?}"
            );
        }
        for p in [
            "/v2/",
            "/dav/file.txt",
            "/Execute",
            "/v1/secret/data/app",
            "/console/api/user/profile",
            "/my-bucket/object.bin",
        ] {
            let res = route(EdgeRole::Control, &cfg, &req("GET", p));
            assert!(
                matches!(res, RouteTarget::Deny { status: 404, .. }),
                "control must deny data path {p}, got {res:?}"
            );
        }
    }

    #[test]
    fn data_role_routes_all_data_services_and_denies_control() {
        let cfg = RouterConfig {
            console_host: Some("console.gamja.local".into()),
            s3_host: Some("s3.gamja.local".into()),
            registry_host: Some("registry.gamja.local".into()),
            webdav_host: Some("dav.gamja.local".into()),
            table_host: Some("table.gamja.local".into()),
            sqs_host: Some("sqs.gamja.local".into()),
            function_host: Some("fn.gamja.local".into()),
            rdb_data_host: Some("rdb.gamja.local".into()),
            id_vault_host: Some("id.gamja.local".into()),
            unified_root_redirect: true,
            ..RouterConfig::default()
        };

        // Dedicated hostnames & S3 virtual-host
        assert_eq!(
            route(
                EdgeRole::Data,
                &cfg,
                &RequestMeta {
                    host: Some("my-bucket.s3.gamja.local:8443"),
                    method: "GET",
                    path: "/key.txt",
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(UpstreamService::GwS3)
        );
        assert_eq!(
            route(
                EdgeRole::Data,
                &cfg,
                &RequestMeta {
                    host: Some("registry.gamja.local"),
                    method: "GET",
                    path: "/v2/",
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(UpstreamService::GwRegistry)
        );
        assert_eq!(
            route(
                EdgeRole::Data,
                &cfg,
                &RequestMeta {
                    host: Some("fn.gamja.local"),
                    method: "POST",
                    path: "/2015-03-31/functions/demo/invocations",
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(UpstreamService::GwFunction)
        );

        // SigV4 header & presign dispatch
        for (svc, expected) in [
            ("s3", UpstreamService::GwS3),
            ("ecr", UpstreamService::GwRegistry),
            ("sqs", UpstreamService::GwSqs),
            ("lambda", UpstreamService::GwFunction),
            ("rds-data", UpstreamService::GwRdb),
            ("dynamodb", UpstreamService::GwTable),
            ("kms", UpstreamService::IdVault),
            ("secretsmanager", UpstreamService::IdVault),
            ("sts", UpstreamService::IdVault),
        ] {
            let auth = sigv4_header(svc);
            assert_eq!(
                route(
                    EdgeRole::Data,
                    &cfg,
                    &RequestMeta {
                        method: "POST",
                        path: "/",
                        authorization: Some(&auth),
                        ..RequestMeta::default()
                    }
                ),
                RouteTarget::Proxy(expected),
                "sigv4 {svc}"
            );
        }
        assert_eq!(
            route(
                EdgeRole::Data,
                &cfg,
                &RequestMeta {
                    method: "GET",
                    path: "/bucket/obj",
                    query: Some(
                        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F20261209%2Fus-east-1%2Fs3%2Faws4_request"
                    ),
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(UpstreamService::GwS3)
        );

        // X-Amz-Target dispatch
        for (target, expected) in [
            (
                "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken",
                UpstreamService::GwRegistry,
            ),
            ("AmazonSQS.SendMessage", UpstreamService::GwSqs),
            ("TrentService.Encrypt", UpstreamService::IdVault),
            ("secretsmanager.GetSecretValue", UpstreamService::IdVault),
            ("DynamoDB_20120810.GetItem", UpstreamService::GwTable),
            ("GamjaVector_20250101.Query", UpstreamService::GwTable),
        ] {
            assert_eq!(
                route(
                    EdgeRole::Data,
                    &cfg,
                    &RequestMeta {
                        method: "POST",
                        path: "/",
                        amz_target: Some(target),
                        ..RequestMeta::default()
                    }
                ),
                RouteTarget::Proxy(expected),
                "amz-target {target}"
            );
        }

        // Path/method dispatch
        assert_eq!(
            route(
                EdgeRole::Data,
                &cfg,
                &req("GET", "/v2/repo/manifests/latest")
            ),
            RouteTarget::Proxy(UpstreamService::GwRegistry)
        );
        assert_eq!(
            route(EdgeRole::Data, &cfg, &req("PROPFIND", "/dav/docs/")),
            RouteTarget::Proxy(UpstreamService::GwWebdav)
        );
        assert_eq!(
            route(EdgeRole::Data, &cfg, &req("POST", "/Execute")),
            RouteTarget::Proxy(UpstreamService::GwRdb)
        );
        for (m, p) in [
            ("POST", "/sts"),
            ("GET", "/.well-known/openid-configuration"),
            ("POST", "/oauth/token"),
            ("GET", "/v1/secret/data/db"),
            ("POST", "/v1/auth/kubernetes/login"),
            ("POST", "/v1/auth/jwt/login"),
            ("POST", "/v1/pki/issue/web"),
            ("POST", "/v1/ssh/sign/ops"),
            ("POST", "/v1/idp/email/verify"),
        ] {
            assert_eq!(
                route(EdgeRole::Data, &cfg, &req(m, p)),
                RouteTarget::Proxy(UpstreamService::IdVault),
                "id-vault data {m} {p}"
            );
        }

        // User console allowed
        for p in [
            "/console",
            "/console/api/user/profile",
            "/auth/status",
            "/auth/v1/static-keys",
            "/auth/dav/credentials",
            "/auth/revoke",
            "/auth/v1/authz/capabilities",
        ] {
            assert_eq!(
                route(EdgeRole::Data, &cfg, &req("GET", p)),
                RouteTarget::Proxy(UpstreamService::ConsoleUser),
                "user console {p}"
            );
        }

        // Default fallback -> gw-s3
        assert_eq!(
            route(
                EdgeRole::Data,
                &cfg,
                &req("GET", "/public-bucket/index.html")
            ),
            RouteTarget::Proxy(UpstreamService::GwS3)
        );

        // Control-plane paths and SigV4 MUST be denied 404 on data role
        for svc in ["iam", "rds", "kvstore", "elasticache"] {
            let auth = sigv4_header(svc);
            let res = route(
                EdgeRole::Data,
                &cfg,
                &RequestMeta {
                    method: "POST",
                    path: "/",
                    authorization: Some(&auth),
                    ..RequestMeta::default()
                },
            );
            assert!(
                matches!(res, RouteTarget::Deny { status: 404, .. }),
                "data must deny sigv4 {svc}"
            );
        }
        for p in [
            "/console/api/admin/users",
            "/console/api/ops/nodes",
            "/console/api/autopilot/status",
            "/console/api/events/stream",
            "/console/api/snapshot",
            "/console/api/cluster/snapshot",
            "/auth/v1/authz/roles",
            "/auth/scim/v2/Users",
            "/auth/admin/disable",
            "/v1/sys/seal-status",
            "/v1/idp/tenants",
            "/v1/idp/jwks/rotate",
            "/v1/kvstore/clusters",
            "/v1/rdb/instances",
        ] {
            let res = route(EdgeRole::Data, &cfg, &req("GET", p));
            assert!(
                matches!(res, RouteTarget::Deny { status: 404, .. }),
                "data must deny control path {p}, got {res:?}"
            );
        }
    }

    #[test]
    fn zero_nfs_surface_in_upstream_services() {
        let all = [
            UpstreamService::ConsoleAdmin,
            UpstreamService::ConsoleUser,
            UpstreamService::IdVault,
            UpstreamService::GwS3,
            UpstreamService::GwRegistry,
            UpstreamService::GwWebdav,
            UpstreamService::GwTable,
            UpstreamService::GwSqs,
            UpstreamService::GwFunction,
            UpstreamService::GwRdb,
            UpstreamService::GwKvstore,
            UpstreamService::GwRdbMgmt,
        ];
        for svc in all {
            assert!(!svc.as_str().contains("nfs"));
        }
    }
}
