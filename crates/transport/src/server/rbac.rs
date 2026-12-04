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
    if ns == contracts::security_shield::SHIELD_STATE_NS {
        return match role {
            PeerRole::Controller => Some(false),
            PeerRole::GatewayS3
            | PeerRole::GatewayNfs
            | PeerRole::GatewayRegistry
            | PeerRole::GatewayWebdav
            | PeerRole::Console => Some(true),
            _ => None,
        };
    }
    match role {
        PeerRole::GatewayS3 => matches!(ns, "s3-state" | "identity").then_some(false),
        PeerRole::GatewayNfs => (ns.starts_with("nfs-") && ns.len() > 4).then_some(false),
        PeerRole::GatewayRegistry => matches!(ns, "registry" | "identity").then_some(false),
        PeerRole::GatewayWebdav => matches!(ns, "webdav-locks" | "identity").then_some(false),
        PeerRole::Console => match ns {
            "identity" | "web-multipart" | "branches" | "projections" | "autorag" => Some(false),
            "registry" => Some(true),
            _ => None,
        },
        PeerRole::Controller => Some(false),
        _ => None,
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

    #[test]
    fn console_state_namespace_access_allows_catalog_rw_and_registry_ro() {
        for ns in [
            "identity",
            "web-multipart",
            "branches",
            "projections",
            "autorag",
        ] {
            assert_eq!(state_namespace_access(PeerRole::Console, ns), Some(false));
        }
        assert_eq!(
            state_namespace_access(PeerRole::Console, "registry"),
            Some(true)
        );
        assert_eq!(state_namespace_access(PeerRole::Console, "s3-state"), None);
    }

    #[test]
    fn shield_state_namespace_allows_gateway_and_console_readonly_only() {
        let ns = contracts::security_shield::SHIELD_STATE_NS;
        for role in [
            PeerRole::GatewayS3,
            PeerRole::GatewayNfs,
            PeerRole::GatewayRegistry,
            PeerRole::GatewayWebdav,
            PeerRole::Console,
        ] {
            assert_eq!(state_namespace_access(role, ns), Some(true));
        }
        assert_eq!(
            state_namespace_access(PeerRole::Controller, ns),
            Some(false)
        );
        assert_eq!(state_namespace_access(PeerRole::CsiNode, ns), None);
    }
}
