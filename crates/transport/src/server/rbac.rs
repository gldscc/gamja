//! Path + SPIFFE [`PeerRole`] + scope RBAC matrix enforced BEFORE reading request bodies.

use super::{
    registry::ExtensionRbacPolicy,
    routes::{RouteRbacPolicy, RpcRoute},
};
use hyper::HeaderMap;
use model::{DatasetId, Error, Result};
use pki::{PeerPrincipal, PeerRole};

/// Authentication mode for an mTLS transport server listener (`:7000` / `:7443`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthMode {
    /// Cluster default: require verified mTLS peer certificate carrying a valid SPIFFE
    /// `PeerPrincipal` and enforce the full path + role + scope RBAC matrix. No Bearer token required.
    #[default]
    MtlsPrincipal,
    /// Defense-in-depth: require BOTH a valid `Authorization: Bearer` token AND a valid
    /// SPIFFE `PeerPrincipal` + full path/role/scope RBAC.
    MtlsAndBearer,
}

impl AuthMode {
    pub const fn requires_bearer(self) -> bool {
        matches!(self, Self::MtlsAndBearer)
    }

    pub const fn enforces_role_rbac(self) -> bool {
        let _ = self;
        true
    }
}

/// Verified route-level scope extracted from HTTP headers prior to reading the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AuthorizedScope {
    None,
    Object { scope: String },
    State { namespace: String, read_only: bool },
    Files { dataset: Option<DatasetId> },
    Catalog { role: Option<PeerRole> },
    BlockAdmin { role: Option<PeerRole> },
    Table { role: Option<PeerRole> },
}

/// Enforce the Slice 5A path + `PeerRole` + scope matrix BEFORE reading any request body.
#[cfg(test)]
pub(crate) fn authorize_route(
    path: &str,
    headers: &HeaderMap,
    enforce_role_rbac: bool,
    principal: Option<&PeerPrincipal>,
    allow_console_admin: bool,
) -> Result<AuthorizedScope> {
    let route = super::routes::lookup_by_path(path)
        .ok_or(Error::InvalidArgument("unknown RPC service path".into()))?;
    authorize_resolved_route(
        route,
        headers,
        enforce_role_rbac,
        principal,
        allow_console_admin,
    )
}

/// Enforce the declarative [`RouteRbacPolicy`] on an already-resolved [`RpcRoute`].
pub(crate) fn authorize_resolved_route(
    route: &RpcRoute,
    headers: &HeaderMap,
    enforce_role_rbac: bool,
    principal: Option<&PeerPrincipal>,
    allow_console_admin: bool,
) -> Result<AuthorizedScope> {
    let role = if enforce_role_rbac {
        let p = principal.ok_or(Error::Unauthorized)?;
        Some(p.role)
    } else {
        None
    };

    match route.rbac {
        RouteRbacPolicy::Roles(allowed) => {
            require_role(role, allowed)?;
            Ok(AuthorizedScope::None)
        }
        RouteRbacPolicy::BlockAdmin(allowed) => {
            require_role(role, allowed)?;
            Ok(AuthorizedScope::BlockAdmin { role })
        }
        RouteRbacPolicy::Files(allowed) => {
            require_role(role, allowed)?;
            let dataset = extract_optional_dataset(headers)?;
            Ok(AuthorizedScope::Files { dataset })
        }
        RouteRbacPolicy::Catalog(allowed) => {
            require_role(role, allowed)?;
            Ok(AuthorizedScope::Catalog { role })
        }
        RouteRbacPolicy::Table(allowed) => {
            require_role(role, allowed)?;
            Ok(AuthorizedScope::Table { role })
        }
        RouteRbacPolicy::AgentAdmin => {
            if let Some(role) = role {
                let allowed = matches!(role, PeerRole::Controller | PeerRole::CliAdmin)
                    || (role == PeerRole::Console && allow_console_admin);
                if !allowed {
                    return Err(Error::Unauthorized);
                }
            }
            Ok(AuthorizedScope::None)
        }
        RouteRbacPolicy::ObjectScope => {
            let scope = extract_object_scope(headers)?;
            if let Some(role) = role
                && !object_scope_allowed(role, &scope)
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::Object { scope })
        }
        RouteRbacPolicy::StateNamespace => {
            let namespace = extract_state_namespace(headers)?;
            let read_only = match role {
                Some(role) => {
                    state_namespace_access(role, &namespace).ok_or(Error::Unauthorized)?
                }
                None => false,
            };
            Ok(AuthorizedScope::State {
                namespace,
                read_only,
            })
        }
    }
}

/// Enforce a dynamic [`ExtensionRbacPolicy`] BEFORE reading any request body.
pub(crate) fn authorize_extension_route(
    policy: &ExtensionRbacPolicy,
    enforce_role_rbac: bool,
    principal: Option<&PeerPrincipal>,
) -> Result<()> {
    if !enforce_role_rbac {
        return Ok(());
    }
    let peer = principal.ok_or(Error::Unauthorized)?;
    match policy {
        ExtensionRbacPolicy::AnyAuthenticatedPeer => Ok(()),
        ExtensionRbacPolicy::Roles(allowed) => require_role(Some(peer.role), allowed),
    }
}

fn require_role(role: Option<PeerRole>, allowed: &[PeerRole]) -> Result<()> {
    if let Some(role) = role
        && !allowed.contains(&role)
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

pub(crate) fn validate_object_scope(scope: &str) -> Result<()> {
    if scope.is_empty()
        || scope.len() > 64
        || !scope.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b':')
        })
    {
        return Err(Error::InvalidArgument("invalid object scope header".into()));
    }
    Ok(())
}

pub(crate) fn validate_state_namespace(ns: &str) -> Result<()> {
    if ns.is_empty()
        || ns.len() > 64
        || !ns
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "invalid state namespace header".into(),
        ));
    }
    Ok(())
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::InvalidArgument("duplicate RPC scope header".into()));
    }
    let text = first
        .to_str()
        .map_err(|_| Error::InvalidArgument("non-ASCII RPC scope header".into()))?;
    Ok(Some(text))
}

fn extract_object_scope(headers: &HeaderMap) -> Result<String> {
    match single_header(headers, contracts::headers::OBJECT_SCOPE)? {
        Some(scope) => {
            validate_object_scope(scope)?;
            Ok(scope.to_owned())
        }
        None => Ok("user".to_owned()),
    }
}

fn extract_state_namespace(headers: &HeaderMap) -> Result<String> {
    let ns = single_header(headers, contracts::headers::STATE_NS)?.ok_or(
        Error::InvalidArgument("missing x-gamja-state-ns header".into()),
    )?;
    validate_state_namespace(ns)?;
    Ok(ns.to_owned())
}

fn extract_optional_dataset(headers: &HeaderMap) -> Result<Option<DatasetId>> {
    let Some(raw) = single_header(headers, contracts::headers::DATASET)? else {
        return Ok(None);
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidArgument(
            "invalid x-gamja-dataset header".into(),
        ));
    }
    let id = raw
        .parse::<u64>()
        .map_err(|_| Error::InvalidArgument("invalid x-gamja-dataset header".into()))?;
    Ok(Some(DatasetId(id)))
}

fn object_scope_allowed(role: PeerRole, scope: &str) -> bool {
    match role {
        PeerRole::GatewayS3 => matches!(scope, "user" | "tenant:s3-parts"),
        PeerRole::GatewayRegistry => scope == "protocol:registry",
        PeerRole::Console => {
            matches!(
                scope,
                "user" | "protocol:registry" | "tenant:web-multipart-parts"
            )
        }
        PeerRole::Agent => scope == "user",
        _ => false,
    }
}

/// Returns `Some(read_only)` if allowed, `None` if denied.
fn state_namespace_access(role: PeerRole, ns: &str) -> Option<bool> {
    const SHIELD_NS: &str = contracts::security_shield::SHIELD_STATE_NS;
    const BRANCH_NS: &str = contracts::branch::BRANCH_STATE_NS;
    const BRANCH_TABLE_NS: &str = contracts::table::BRANCH_TABLE_STATE_NS;
    const AUTO_RAG_NS: &str = contracts::auto_rag::AUTO_RAG_STATE_NS;
    const PROJECTION_NS: &str = contracts::projection::PROJECTION_STATE_NS;

    // Hard-cut dead legacy dummy namespaces across every role.
    if matches!(ns, "branches" | "projections" | "autorag") {
        return None;
    }

    match role {
        PeerRole::GatewayS3 => match ns {
            "s3-state" | "identity" | AUTO_RAG_NS => Some(false),
            SHIELD_NS => Some(true),
            _ => None,
        },
        PeerRole::GatewayNfs => match ns {
            SHIELD_NS | PROJECTION_NS => Some(true),
            other if other.starts_with("nfs-") && other.len() > 4 => Some(false),
            _ => None,
        },
        PeerRole::GatewayTable => match ns {
            "identity" | BRANCH_TABLE_NS => Some(false),
            SHIELD_NS => Some(true),
            _ => None,
        },
        PeerRole::GatewayRegistry => match ns {
            "registry" | "identity" => Some(false),
            SHIELD_NS => Some(true),
            _ => None,
        },
        PeerRole::GatewayWebdav => match ns {
            "webdav-locks" | "identity" => Some(false),
            SHIELD_NS => Some(true),
            _ => None,
        },
        PeerRole::Console => match ns {
            "identity" | "web-multipart" | BRANCH_NS | BRANCH_TABLE_NS | AUTO_RAG_NS
            | PROJECTION_NS => Some(false),
            "registry" | SHIELD_NS => Some(true),
            _ => None,
        },
        PeerRole::Controller => Some(false),
        PeerRole::Agent | PeerRole::CsiNode | PeerRole::CsiController | PeerRole::CliAdmin => None,
    }
}

/// Check catalog mutation permission (`CREATE`/`DELETE`) for the caller's role.
pub(crate) fn authorize_catalog_mutation(
    role: Option<PeerRole>,
    kind: contracts::containers::Kind,
) -> Result<()> {
    let Some(role) = role else {
        return Ok(());
    };
    let allowed = match role {
        PeerRole::Console | PeerRole::Controller => true,
        PeerRole::GatewayS3 => kind == contracts::containers::Kind::Bucket,
        _ => false,
    };
    if !allowed {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_ROLES: [PeerRole; 11] = [
        PeerRole::Agent,
        PeerRole::Controller,
        PeerRole::Console,
        PeerRole::GatewayS3,
        PeerRole::GatewayNfs,
        PeerRole::GatewayTable,
        PeerRole::GatewayRegistry,
        PeerRole::GatewayWebdav,
        PeerRole::CsiNode,
        PeerRole::CsiController,
        PeerRole::CliAdmin,
    ];

    const ALL_NAMESPACES: [&str; 16] = [
        "identity",
        "s3-state",
        "nfs-ds1",
        "nfs-",
        "registry",
        "webdav-locks",
        "web-multipart",
        "branches",
        "projections",
        "autorag",
        contracts::security_shield::SHIELD_STATE_NS,
        contracts::branch::BRANCH_STATE_NS,
        contracts::table::BRANCH_TABLE_STATE_NS,
        contracts::auto_rag::AUTO_RAG_STATE_NS,
        contracts::projection::PROJECTION_STATE_NS,
        "unknown-ns",
    ];

    #[test]
    fn state_namespace_access_exhaustive_matrix_across_all_roles() {
        const SHIELD: &str = contracts::security_shield::SHIELD_STATE_NS;
        const BRANCH: &str = contracts::branch::BRANCH_STATE_NS;
        const BRANCH_TABLE: &str = contracts::table::BRANCH_TABLE_STATE_NS;
        const AUTO_RAG: &str = contracts::auto_rag::AUTO_RAG_STATE_NS;
        const PROJECTION: &str = contracts::projection::PROJECTION_STATE_NS;

        for role in ALL_ROLES {
            for ns in ALL_NAMESPACES {
                let expected = if matches!(ns, "branches" | "projections" | "autorag") {
                    None
                } else {
                    match role {
                        PeerRole::Controller => Some(false),
                        PeerRole::GatewayS3 => match ns {
                            "s3-state" | "identity" | AUTO_RAG => Some(false),
                            SHIELD => Some(true),
                            _ => None,
                        },
                        PeerRole::GatewayNfs => match ns {
                            "nfs-ds1" => Some(false),
                            SHIELD | PROJECTION => Some(true),
                            _ => None,
                        },
                        PeerRole::GatewayTable => match ns {
                            "identity" | BRANCH_TABLE => Some(false),
                            SHIELD => Some(true),
                            _ => None,
                        },
                        PeerRole::GatewayRegistry => match ns {
                            "registry" | "identity" => Some(false),
                            SHIELD => Some(true),
                            _ => None,
                        },
                        PeerRole::GatewayWebdav => match ns {
                            "webdav-locks" | "identity" => Some(false),
                            SHIELD => Some(true),
                            _ => None,
                        },
                        PeerRole::Console => match ns {
                            "identity" | "web-multipart" | BRANCH | BRANCH_TABLE | AUTO_RAG
                            | PROJECTION => Some(false),
                            "registry" | SHIELD => Some(true),
                            _ => None,
                        },
                        PeerRole::Agent
                        | PeerRole::CsiNode
                        | PeerRole::CsiController
                        | PeerRole::CliAdmin => None,
                    }
                };
                assert_eq!(
                    state_namespace_access(role, ns),
                    expected,
                    "RBAC mismatch for role={role:?} ns={ns:?}"
                );
            }
        }
        // Explicitly verify removed dead dummy namespaces are denied for Console and every role.
        for dead_ns in ["branches", "projections", "autorag"] {
            assert_eq!(state_namespace_access(PeerRole::Console, dead_ns), None);
            for role in ALL_ROLES {
                assert_eq!(
                    state_namespace_access(role, dead_ns),
                    None,
                    "dead dummy namespace {dead_ns:?} must be denied for {role:?}"
                );
            }
        }
    }

    #[test]
    fn internal_gamja_namespaces_have_non_controller_access_and_legacy_dummies_denied() {
        const INTERNAL_NAMESPACES: [&str; 5] = [
            contracts::security_shield::SHIELD_STATE_NS,
            contracts::branch::BRANCH_STATE_NS,
            contracts::table::BRANCH_TABLE_STATE_NS,
            contracts::auto_rag::AUTO_RAG_STATE_NS,
            contracts::projection::PROJECTION_STATE_NS,
        ];

        for ns in INTERNAL_NAMESPACES {
            assert!(
                ns.starts_with("__gamja_"),
                "internal state namespace {ns:?} must use __gamja_* prefix"
            );
            let non_controller_allowed = ALL_ROLES
                .iter()
                .copied()
                .filter(|&role| role != PeerRole::Controller)
                .any(|role| state_namespace_access(role, ns).is_some());
            assert!(
                non_controller_allowed,
                "internal state namespace {ns:?} must grant access to at least one non-Controller PeerRole"
            );
        }

        for legacy_dummy in ["branches", "projections", "autorag"] {
            for role in ALL_ROLES {
                assert_eq!(
                    state_namespace_access(role, legacy_dummy),
                    None,
                    "legacy dummy namespace {legacy_dummy:?} must remain denied for {role:?}"
                );
            }
        }
    }
}
