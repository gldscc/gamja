#![forbid(unsafe_code)]
//! Static IAM route requirement table and `/auth/v1/authz/*` enforcement for `gamja-console`.

use super::requirements_routes::CORE_AND_USER_REQUIREMENTS;
use contracts::iam_actions::s3 as s3_actions;
use http::Method;
use std::borrow::Cow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MethodMatch {
    Any,
    Get,
    Post,
    Put,
    Delete,
    GetOrPost,
}

impl MethodMatch {
    fn matches(self, method: &Method) -> bool {
        match self {
            Self::Any => true,
            Self::Get => *method == Method::GET || *method == Method::HEAD,
            Self::Post => *method == Method::POST,
            Self::Put => *method == Method::PUT,
            Self::Delete => *method == Method::DELETE,
            Self::GetOrPost => {
                *method == Method::GET || *method == Method::HEAD || *method == Method::POST
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PathMatch {
    Exact(&'static str),
    Prefix(&'static str),
    PrefixSuffix(&'static str, &'static str),
    ConsoleUiNonApi,
}

impl PathMatch {
    fn matches(self, path: &str) -> bool {
        match self {
            Self::Exact(exact) => path == exact,
            Self::Prefix(prefix) => path.starts_with(prefix),
            Self::PrefixSuffix(prefix, suffix) => {
                path.starts_with(prefix)
                    && path.ends_with(suffix)
                    && path.len() > prefix.len() + suffix.len()
            }
            Self::ConsoleUiNonApi => {
                path.starts_with("/console/") && !path.starts_with("/console/api/")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ResourceBinding {
    Wildcard,
    FixedArn(&'static str),
    BucketQueryParam,
    TablePathSegment,
    VolumePathSegment,
    HookPathSegment,
    ProjectionPathSegment,
    AutoRagPathSegment,
    AuthzNsSegment,
    AuthzNsEntity(&'static str),
    AuthzBucketSegment,
    PlatformTableSegment,
    BodyScoped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PolicyCheck {
    Public,
    Authenticated,
    DynamicAdminOp,
    Require {
        action: &'static str,
        resource: ResourceBinding,
    },
}

#[derive(Clone, Copy, Debug)]
pub(super) struct RouteRule {
    pub(super) method: MethodMatch,
    pub(super) path: PathMatch,
    pub(super) policy: PolicyCheck,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ResolvedRequirement {
    Public,
    Authenticated,
    DynamicAdminOp,
    Authorize {
        action: &'static str,
        resource: Cow<'static, str>,
    },
    HandlerScoped {
        action: &'static str,
    },
}

pub(super) const fn rule(method: MethodMatch, path: PathMatch, policy: PolicyCheck) -> RouteRule {
    RouteRule {
        method,
        path,
        policy,
    }
}

pub(super) const fn get(path: &'static str, action: &'static str) -> RouteRule {
    exact_r(MethodMatch::Get, path, action, ResourceBinding::Wildcard)
}

pub(super) const fn post(path: &'static str, action: &'static str) -> RouteRule {
    exact_r(MethodMatch::Post, path, action, ResourceBinding::Wildcard)
}

pub(super) const fn put(path: &'static str, action: &'static str) -> RouteRule {
    exact_r(MethodMatch::Put, path, action, ResourceBinding::Wildcard)
}

pub(super) const fn get_post(path: &'static str, action: &'static str) -> RouteRule {
    exact_r(
        MethodMatch::GetOrPost,
        path,
        action,
        ResourceBinding::Wildcard,
    )
}

pub(super) const fn exact_r(
    method: MethodMatch,
    path: &'static str,
    action: &'static str,
    resource: ResourceBinding,
) -> RouteRule {
    rule(
        method,
        PathMatch::Exact(path),
        PolicyCheck::Require { action, resource },
    )
}

pub(super) const fn pfx(method: MethodMatch, p: &'static str, action: &'static str) -> RouteRule {
    rule(
        method,
        PathMatch::Prefix(p),
        PolicyCheck::Require {
            action,
            resource: ResourceBinding::Wildcard,
        },
    )
}

pub(super) const fn psfx(
    method: MethodMatch,
    p: &'static str,
    s: &'static str,
    action: &'static str,
    resource: ResourceBinding,
) -> RouteRule {
    rule(
        method,
        PathMatch::PrefixSuffix(p, s),
        PolicyCheck::Require { action, resource },
    )
}

/// Removed RBAC endpoints returning `404 Not Found`.
pub(super) fn is_removed_route(path: &str) -> bool {
    matches!(
        path,
        "/auth/rbac" | "/auth/rbac/simulate" | "/auth/range" | "/auth/directory" | "/auth/mapping"
    )
}

use MethodMatch as M;
use PathMatch as P;
use PolicyCheck as C;
use ResourceBinding as B;

/// Static IAM requirement table for `/auth/v1/authz/*` and identity routes.
pub(super) const AUTHZ_AND_IDENTITY_REQUIREMENTS: &[RouteRule] = &[
    // Pure Role-Only Authz routes & Authority identity admin routes.
    get("/auth/v1/authz/actions", "iam:ListPolicies"),
    get("/auth/v1/authz/namespaces", "iam:ListNamespaces"),
    post("/auth/v1/authz/namespaces", "iam:CreateNamespace"),
    psfx(
        M::Put,
        "/auth/v1/authz/namespaces/",
        "/boundary",
        "iam:PutNamespaceBoundary",
        B::AuthzNsSegment,
    ),
    psfx(
        M::Delete,
        "/auth/v1/authz/namespaces/",
        "/boundary",
        "iam:DeleteNamespaceBoundary",
        B::AuthzNsSegment,
    ),
    psfx(
        M::Get,
        "/auth/v1/authz/namespaces/",
        "",
        "iam:GetNamespace",
        B::AuthzNsSegment,
    ),
    psfx(
        M::Put,
        "/auth/v1/authz/namespaces/",
        "",
        "iam:UpdateNamespace",
        B::AuthzNsSegment,
    ),
    psfx(
        M::Delete,
        "/auth/v1/authz/namespaces/",
        "",
        "iam:DeleteNamespace",
        B::AuthzNsSegment,
    ),
    get("/auth/v1/authz/policies", "iam:ListPolicies"),
    post("/auth/v1/authz/policies", "iam:CreatePolicy"),
    psfx(
        M::Get,
        "/auth/v1/authz/policies/",
        "",
        "iam:GetPolicy",
        B::AuthzNsEntity("policy"),
    ),
    psfx(
        M::Put,
        "/auth/v1/authz/policies/",
        "",
        "iam:UpdatePolicy",
        B::AuthzNsEntity("policy"),
    ),
    psfx(
        M::Delete,
        "/auth/v1/authz/policies/",
        "",
        "iam:DeletePolicy",
        B::AuthzNsEntity("policy"),
    ),
    get("/auth/v1/authz/roles", "iam:ListRoles"),
    post("/auth/v1/authz/roles", "iam:CreateRole"),
    psfx(
        M::Get,
        "/auth/v1/authz/roles/",
        "",
        "iam:GetRole",
        B::AuthzNsEntity("role"),
    ),
    psfx(
        M::Put,
        "/auth/v1/authz/roles/",
        "",
        "iam:UpdateRole",
        B::AuthzNsEntity("role"),
    ),
    psfx(
        M::Delete,
        "/auth/v1/authz/roles/",
        "",
        "iam:DeleteRole",
        B::AuthzNsEntity("role"),
    ),
    get(
        "/auth/v1/authz/resource-policies",
        s3_actions::GET_BUCKET_POLICY,
    ),
    post(
        "/auth/v1/authz/resource-policies",
        s3_actions::PUT_BUCKET_POLICY,
    ),
    psfx(
        M::Get,
        "/auth/v1/authz/resource-policies/",
        "",
        s3_actions::GET_BUCKET_POLICY,
        B::AuthzBucketSegment,
    ),
    psfx(
        M::Put,
        "/auth/v1/authz/resource-policies/",
        "",
        s3_actions::PUT_BUCKET_POLICY,
        B::AuthzBucketSegment,
    ),
    psfx(
        M::Delete,
        "/auth/v1/authz/resource-policies/",
        "",
        s3_actions::DELETE_BUCKET_POLICY,
        B::AuthzBucketSegment,
    ),
    post("/auth/v1/authz/explain", "iam:SimulatePrincipalPolicy"),
    rule(
        M::Post,
        P::Exact("/auth/v1/authz/capabilities"),
        C::Authenticated,
    ),
    get("/auth/service-accounts", "iam:ListServiceAccounts"),
    post("/auth/service-accounts", "iam:CreateServiceAccount"),
    pfx(M::Get, "/auth/service-accounts/", "iam:GetServiceAccount"),
    pfx(
        M::Post,
        "/auth/service-accounts/",
        "iam:RotateServiceAccount",
    ),
    pfx(
        M::Delete,
        "/auth/service-accounts/",
        "iam:DeleteServiceAccount",
    ),
    post("/auth/dav/credentials", "webdav:Read"),
    post("/auth/scim/tokens", "cluster:ExternalAuthPut"),
    post("/auth/scim/tokens/revoke", "cluster:ExternalAuthPut"),
    post("/auth/scim/users/status", "cluster:ExternalAuthPut"),
    post("/auth/admin/disable", "cluster:ExternalAuthPut"),
    post("/auth/revoke", "iam:DeleteAccessKey"),
];

pub(super) fn resolve_route_requirement(
    method: &Method,
    path: &str,
    query: &str,
) -> Option<ResolvedRequirement> {
    for table in [CORE_AND_USER_REQUIREMENTS, AUTHZ_AND_IDENTITY_REQUIREMENTS] {
        for rule in table {
            if rule.method.matches(method) && rule.path.matches(path) {
                return Some(resolve_policy(rule.policy, rule.path, path, query));
            }
        }
    }
    None
}

fn resolve_policy(
    policy: PolicyCheck,
    matcher: PathMatch,
    path: &str,
    query: &str,
) -> ResolvedRequirement {
    match policy {
        PolicyCheck::Public => ResolvedRequirement::Public,
        PolicyCheck::Authenticated => ResolvedRequirement::Authenticated,
        PolicyCheck::DynamicAdminOp => ResolvedRequirement::DynamicAdminOp,
        PolicyCheck::Require { action, resource } => {
            match bind_resource(resource, matcher, path, query) {
                Some(arn) => ResolvedRequirement::Authorize {
                    action,
                    resource: arn,
                },
                None => ResolvedRequirement::HandlerScoped { action },
            }
        }
    }
}

fn bind_resource(
    binding: ResourceBinding,
    matcher: PathMatch,
    path: &str,
    query: &str,
) -> Option<Cow<'static, str>> {
    match binding {
        ResourceBinding::Wildcard => Some(Cow::Borrowed("*")),
        ResourceBinding::FixedArn(arn) => Some(Cow::Borrowed(arn)),
        ResourceBinding::BodyScoped | ResourceBinding::VolumePathSegment => None,
        ResourceBinding::BucketQueryParam => {
            let bucket = query_val(query, "bucket")?;
            Some(Cow::Owned(format!("arn:aws:s3:::{bucket}")))
        }
        ResourceBinding::TablePathSegment => {
            let table = extract_middle(matcher, path)?;
            Some(Cow::Owned(format!(
                "arn:aws:dynamodb:us-east-1:000000000000:table/{table}"
            )))
        }
        ResourceBinding::HookPathSegment => {
            let id = extract_middle(matcher, path)?;
            Some(Cow::Owned(format!("arn:gamja:cluster:::hook/{id}")))
        }
        ResourceBinding::ProjectionPathSegment => {
            let id = extract_middle(matcher, path)?;
            Some(Cow::Owned(format!("arn:gamja:storage:::projection/{id}")))
        }
        ResourceBinding::AutoRagPathSegment => {
            let id = extract_middle(matcher, path)?;
            Some(Cow::Owned(format!("arn:gamja:storage:::autorag/{id}")))
        }
        ResourceBinding::AuthzNsSegment => {
            let ns = extract_middle(matcher, path)?;
            Some(Cow::Owned(format!("arn:gamja:iam::{ns}:namespace/{ns}")))
        }
        ResourceBinding::AuthzNsEntity(kind) => {
            let tail = extract_middle(matcher, path)?;
            let (ns, name) = tail.split_once('/')?;
            Some(Cow::Owned(format!("arn:gamja:iam::{ns}:{kind}/{name}")))
        }
        ResourceBinding::AuthzBucketSegment => {
            let bucket = extract_middle(matcher, path)?;
            Some(Cow::Owned(format!("arn:aws:s3:::{bucket}")))
        }
        ResourceBinding::PlatformTableSegment => {
            let table = extract_middle(matcher, path)?;
            let arn = table
                .strip_prefix(contracts::table::PLATFORM_TABLE_PREFIX)
                .and_then(|rest| rest.split_once('.'))
                .and_then(|(svc, _)| contracts::table::PlatformService::parse(svc).ok())
                .map_or_else(
                    || format!("arn:gamja:platform-table:::service/invalid/{table}"),
                    |svc| contracts::table::platform_table_arn(svc, table),
                );
            Some(Cow::Owned(arn))
        }
    }
}

fn extract_middle(matcher: PathMatch, path: &str) -> Option<&str> {
    match matcher {
        PathMatch::PrefixSuffix(prefix, suffix) => path
            .strip_prefix(prefix)?
            .strip_suffix(suffix)
            .filter(|s| !s.is_empty()),
        PathMatch::Prefix(prefix) => path.strip_prefix(prefix).filter(|s| !s.is_empty()),
        PathMatch::Exact(_) | PathMatch::ConsoleUiNonApi => None,
    }
}

fn query_val<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key && !v.is_empty()).then_some(v)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::tests::{collect_rs_files, extract_exact_console_api_routes};
    use contracts::iam_actions::lookup_action;
    use std::path::Path;

    #[test]
    fn every_exact_console_router_route_is_bound_in_static_requirement_table() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut source_files = Vec::new();
        collect_rs_files(&manifest_dir.join("src/router"), &mut source_files);
        source_files.push(manifest_dir.join("src/autopilot_proxy.rs"));

        let mut uncovered = Vec::new();
        for file in source_files {
            if file
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("requirements"))
            {
                continue;
            }
            let content = model::fs::read_text(&file, 4 * 1024 * 1024).unwrap();
            for route in extract_exact_console_api_routes(&content) {
                let any_bound = [Method::GET, Method::POST, Method::PUT, Method::DELETE]
                    .into_iter()
                    .any(|m| resolve_route_requirement(&m, &route, "").is_some());
                if !any_bound {
                    uncovered.push(format!("{route} ({})", file.display()));
                }
            }
        }
        assert!(
            uncovered.is_empty(),
            "console router exact routes missing from ROUTE_REQUIREMENTS:\n  - {}",
            uncovered.join("\n  - ")
        );
    }

    #[test]
    fn every_static_route_action_exists_in_action_catalog() {
        for rule in CORE_AND_USER_REQUIREMENTS
            .iter()
            .chain(AUTHZ_AND_IDENTITY_REQUIREMENTS.iter())
        {
            if let PolicyCheck::Require { action, .. } = rule.policy {
                assert!(
                    lookup_action(action).is_some(),
                    "route {:?} references unknown catalog action `{action}`",
                    rule.path
                );
            }
        }
    }

    #[test]
    fn removed_rbac_routes_are_blocked() {
        for path in [
            "/auth/rbac",
            "/auth/rbac/simulate",
            "/auth/range",
            "/auth/directory",
            "/auth/mapping",
        ] {
            assert!(is_removed_route(path), "expected {path} removed");
        }
    }

    #[test]
    fn no_api_or_authz_route_resolves_as_public() {
        for path in [
            "/console/api/autopilot/status",
            "/console/api/admin/branches",
            "/console/api/admin/auth/config",
            "/console/api/admin/ops",
            "/console/api/user/tables",
            "/console/api/user/catalog",
            "/auth/v1/authz/roles",
            "/auth/v1/authz/capabilities",
        ] {
            for method in [Method::GET, Method::POST, Method::PUT, Method::DELETE] {
                if let Some(res) = resolve_route_requirement(&method, path, "") {
                    assert!(
                        !matches!(res, ResolvedRequirement::Public),
                        "{method} {path} unexpectedly resolved to Public!"
                    );
                }
            }
        }
    }

    #[test]
    fn platform_table_routes_bind_to_inspect_platform_table_arn() {
        assert_eq!(
            resolve_route_requirement(&Method::GET, "/console/api/admin/platform-tables", ""),
            Some(ResolvedRequirement::Authorize {
                action: contracts::iam_actions::gamja::INSPECT_PLATFORM_TABLE,
                resource: Cow::Borrowed("arn:gamja:platform-table:::service/*"),
            })
        );
        assert_eq!(
            resolve_route_requirement(
                &Method::GET,
                "/console/api/admin/platform-tables/_gamja.idp.users",
                ""
            ),
            Some(ResolvedRequirement::Authorize {
                action: contracts::iam_actions::gamja::INSPECT_PLATFORM_TABLE,
                resource: Cow::Borrowed("arn:gamja:platform-table:::service/idp/_gamja.idp.users"),
            })
        );
    }
}
