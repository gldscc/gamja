//! Path + SPIFFE [`PeerRole`] + scope RBAC matrix enforced BEFORE reading request bodies.

use crate::{
    pki::{PeerPrincipal, PeerRole},
    wire,
};
use hyper::HeaderMap;
use model::{DatasetId, Error, Result};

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
    pub const fn requires_tls(self) -> bool {
        let _ = self;
        true
    }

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
pub(crate) fn authorize_route(
    path: &str,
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

    match path {
        "/v1/block" | "/v1/block/read" => {
            if let Some(role) = role
                && role != PeerRole::CsiNode
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::None)
        }
        "/v1/block/admin" => {
            if let Some(role) = role
                && !matches!(
                    role,
                    PeerRole::CsiController | PeerRole::Controller | PeerRole::CliAdmin
                )
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::BlockAdmin { role })
        }
        p if p.starts_with("/v1/repl/quorum/") || p.starts_with("/v1/repl/shard/") => {
            if let Some(role) = role
                && !matches!(role, PeerRole::Agent | PeerRole::Controller)
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::None)
        }
        "/v1/objects"
        | "/v1/objects/read"
        | "/v1/objects/write"
        | "/v1/objects/activation"
        | "/v1/objects/clone" => {
            let scope = extract_object_scope(headers)?;
            if let Some(role) = role
                && !object_scope_allowed(role, &scope)
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::Object { scope })
        }
        "/v1/state" => {
            let namespace = extract_state_namespace(headers)?;
            let read_only = if let Some(role) = role {
                match state_namespace_access(role, &namespace) {
                    Some(ro) => ro,
                    None => return Err(Error::Unauthorized),
                }
            } else {
                false
            };
            Ok(AuthorizedScope::State {
                namespace,
                read_only,
            })
        }
        "/v1/files" | "/v1/files/read" | "/v1/files/write" => {
            if let Some(role) = role
                && !matches!(
                    role,
                    PeerRole::GatewayNfs | PeerRole::GatewayWebdav | PeerRole::Console
                )
            {
                return Err(Error::Unauthorized);
            }
            let dataset = extract_optional_dataset(headers)?;
            Ok(AuthorizedScope::Files { dataset })
        }
        "/v1/catalog" => {
            if let Some(role) = role
                && !matches!(
                    role,
                    PeerRole::GatewayS3
                        | PeerRole::GatewayNfs
                        | PeerRole::GatewayWebdav
                        | PeerRole::Console
                        | PeerRole::Controller
                )
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::Catalog { role })
        }
        "/v1/agent/status" | "/v1/agent/telemetry" => {
            if let Some(role) = role
                && !matches!(
                    role,
                    PeerRole::Controller | PeerRole::Console | PeerRole::CliAdmin | PeerRole::Agent
                )
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::None)
        }
        "/v1/agent/admin" => {
            if let Some(role) = role {
                let allowed = matches!(role, PeerRole::Controller | PeerRole::CliAdmin)
                    || (role == PeerRole::Console && allow_console_admin);
                if !allowed {
                    return Err(Error::Unauthorized);
                }
            }
            Ok(AuthorizedScope::None)
        }
        "/v1/control" | "/v1/metadata" | "/v1/blob/prepare" | "/v1/blob/read"
        | "/v1/blob/apply" => {
            if let Some(role) = role
                && !matches!(role, PeerRole::Controller | PeerRole::Agent)
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::None)
        }
        "/v1/table/op" => {
            if let Some(role) = role
                && !matches!(
                    role,
                    PeerRole::GatewayS3
                        | PeerRole::GatewayNfs
                        | PeerRole::GatewayRegistry
                        | PeerRole::GatewayWebdav
                        | PeerRole::Console
                        | PeerRole::Agent
                        | PeerRole::Controller
                )
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::Table { role })
        }
        "/v1/table/admin" => {
            if let Some(role) = role
                && !matches!(
                    role,
                    PeerRole::Controller | PeerRole::Agent | PeerRole::Console | PeerRole::CliAdmin
                )
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::None)
        }
        "/v1/table/split" => {
            if let Some(role) = role
                && !matches!(role, PeerRole::Controller | PeerRole::Agent)
            {
                return Err(Error::Unauthorized);
            }
            Ok(AuthorizedScope::None)
        }
        _ => Err(Error::InvalidArgument("unknown RPC service path")),
    }
}

pub(crate) fn validate_object_scope(scope: &str) -> Result<()> {
    if scope.is_empty()
        || scope.len() > 64
        || !scope.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b':')
        })
    {
        return Err(Error::InvalidArgument("invalid object scope header"));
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
        return Err(Error::InvalidArgument("invalid state namespace header"));
    }
    Ok(())
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::InvalidArgument("duplicate RPC scope header"));
    }
    let text = first
        .to_str()
        .map_err(|_| Error::InvalidArgument("non-ASCII RPC scope header"))?;
    Ok(Some(text))
}

fn extract_object_scope(headers: &HeaderMap) -> Result<String> {
    match single_header(headers, wire::OBJECT_SCOPE_HEADER)? {
        Some(scope) => {
            validate_object_scope(scope)?;
            Ok(scope.to_owned())
        }
        None => Ok("user".to_owned()),
    }
}

fn extract_state_namespace(headers: &HeaderMap) -> Result<String> {
    let ns = single_header(headers, wire::STATE_NS_HEADER)?
        .ok_or(Error::InvalidArgument("missing x-gamja-state-ns header"))?;
    validate_state_namespace(ns)?;
    Ok(ns.to_owned())
}

fn extract_optional_dataset(headers: &HeaderMap) -> Result<Option<DatasetId>> {
    let Some(raw) = single_header(headers, wire::FILES_DATASET_HEADER)? else {
        return Ok(None);
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidArgument("invalid x-gamja-dataset header"));
    }
    let id = raw
        .parse::<u64>()
        .map_err(|_| Error::InvalidArgument("invalid x-gamja-dataset header"))?;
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
}
