//! Single Source of Truth registry for all cluster `StateStore` namespaces and role ACLs.

use model::{Error, Result};

/// State namespace owned by `crates/auth` for IAM-style roles, policies, and authz epochs.
pub const AUTHZ_STATE_NS: &str = "authz";

/// State namespace owned by `crates/auth` for same-account bucket/resource policies.
pub const AUTHZ_RESOURCE_STATE_NS: &str = "authz-resource";

/// State namespace for STS credentials, signing sessions, and external auth config.
pub const IDENTITY_STATE_NS: &str = "identity";

/// State namespace for S3 bucket/multipart metadata.
pub const S3_STATE_NS: &str = "s3-state";

/// State namespace prefix (`nfs-<dataset>`) for per-dataset NFSv4 state.
pub const NFS_STATE_NS_PREFIX: &str = "nfs-";

/// State namespace for OCI distribution registry metadata.
pub const REGISTRY_STATE_NS: &str = "registry";

/// State namespace for distributed WebDAV lock records.
pub const WEBDAV_LOCKS_STATE_NS: &str = "webdav-locks";

/// State namespace for Console web multipart upload tracking.
pub const WEB_MULTIPART_STATE_NS: &str = "web-multipart";

/// Declarative specification of a cluster `StateStore` namespace and its authorized peer roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateNamespaceSpec {
    /// Exact namespace identifier or prefix (when `is_prefix` is `true`).
    pub name: &'static str,
    /// When `true`, matches `<name><non-empty-suffix>` (e.g. `nfs-ds1`).
    pub is_prefix: bool,
    /// Owning component or crate.
    pub owner: &'static str,
    /// Canonical SPIFFE peer role names (`PeerRole::as_str()`) granted read+write access.
    pub writers: &'static [&'static str],
    /// Canonical SPIFFE peer role names (`PeerRole::as_str()`) granted read-only access
    /// (writers also implicitly hold read access).
    pub readers: &'static [&'static str],
}

impl StateNamespaceSpec {
    /// Returns `true` when `ns` matches this namespace specification.
    pub fn matches(&self, ns: &str) -> bool {
        if self.is_prefix {
            ns.starts_with(self.name) && ns.len() > self.name.len()
        } else {
            ns == self.name
        }
    }

    /// Returns `Some(false)` for read-write, `Some(true)` for read-only, or `None` if denied.
    pub fn access_for_role_name(&self, role: &str) -> Option<bool> {
        if self.writers.contains(&role) {
            Some(false)
        } else if self.readers.contains(&role) {
            Some(true)
        } else {
            None
        }
    }

    /// Returns `Some(false)` for read-write, `Some(true)` for read-only, or `None` if denied.
    #[cfg(feature = "control")]
    pub fn access_for_role(&self, role: crate::controller::PeerRole) -> Option<bool> {
        self.access_for_role_name(role.as_str())
    }
}

/// Canonical Single Source of Truth table of every registered `StateStore` namespace.
pub const STATE_NAMESPACES: &[StateNamespaceSpec] = &[
    StateNamespaceSpec {
        name: AUTHZ_STATE_NS,
        is_prefix: false,
        owner: "auth",
        writers: &["console", "controller"],
        readers: &[
            "console",
            "controller",
            "gateway-s3",
            "gateway-nfs",
            "gateway-table",
            "gateway-registry",
            "gateway-webdav",
        ],
    },
    StateNamespaceSpec {
        name: AUTHZ_RESOURCE_STATE_NS,
        is_prefix: false,
        owner: "auth",
        writers: &["console", "gateway-s3", "controller"],
        readers: &[
            "console",
            "controller",
            "gateway-s3",
            "gateway-nfs",
            "gateway-table",
            "gateway-registry",
            "gateway-webdav",
        ],
    },
    StateNamespaceSpec {
        name: IDENTITY_STATE_NS,
        is_prefix: false,
        owner: "auth",
        writers: &[
            "controller",
            "console",
            "gateway-s3",
            "gateway-table",
            "gateway-registry",
            "gateway-webdav",
        ],
        readers: &[
            "controller",
            "console",
            "gateway-s3",
            "gateway-table",
            "gateway-registry",
            "gateway-webdav",
        ],
    },
    StateNamespaceSpec {
        name: S3_STATE_NS,
        is_prefix: false,
        owner: "s3",
        writers: &["controller", "gateway-s3"],
        readers: &["controller", "gateway-s3"],
    },
    StateNamespaceSpec {
        name: NFS_STATE_NS_PREFIX,
        is_prefix: true,
        owner: "nfs",
        writers: &["controller", "gateway-nfs"],
        readers: &["controller", "gateway-nfs"],
    },
    StateNamespaceSpec {
        name: REGISTRY_STATE_NS,
        is_prefix: false,
        owner: "registry",
        writers: &["controller", "gateway-registry"],
        readers: &["controller", "gateway-registry", "console"],
    },
    StateNamespaceSpec {
        name: WEBDAV_LOCKS_STATE_NS,
        is_prefix: false,
        owner: "webdav",
        writers: &["controller", "gateway-webdav"],
        readers: &["controller", "gateway-webdav"],
    },
    StateNamespaceSpec {
        name: WEB_MULTIPART_STATE_NS,
        is_prefix: false,
        owner: "console",
        writers: &["controller", "console"],
        readers: &["controller", "console"],
    },
    StateNamespaceSpec {
        name: "__gamja_shield",
        is_prefix: false,
        owner: "agent",
        writers: &["controller"],
        readers: &[
            "controller",
            "console",
            "gateway-s3",
            "gateway-nfs",
            "gateway-table",
            "gateway-registry",
            "gateway-webdav",
        ],
    },
    StateNamespaceSpec {
        name: "__gamja_branch",
        is_prefix: false,
        owner: "branch",
        writers: &["controller", "console"],
        readers: &["controller", "console"],
    },
    StateNamespaceSpec {
        name: "__gamja_table_branch",
        is_prefix: false,
        owner: "table",
        writers: &["controller", "console", "gateway-table"],
        readers: &["controller", "console", "gateway-table"],
    },
    StateNamespaceSpec {
        name: "__gamja_auto_rag",
        is_prefix: false,
        owner: "table",
        writers: &["controller", "console", "gateway-s3"],
        readers: &["controller", "console", "gateway-s3"],
    },
    StateNamespaceSpec {
        name: "__gamja_projection",
        is_prefix: false,
        owner: "filesystem",
        writers: &["controller", "console"],
        readers: &["controller", "console", "gateway-nfs"],
    },
];

/// Validate `x-gamja-state-ns` header syntax (`1..=64` ASCII `[A-Za-z0-9._-]`).
pub fn validate_state_namespace(ns: &str) -> Result<()> {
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

/// Look up the [`StateNamespaceSpec`] matching `ns`, if registered.
pub fn lookup_state_namespace(ns: &str) -> Option<&'static StateNamespaceSpec> {
    STATE_NAMESPACES.iter().find(|spec| spec.matches(ns))
}

/// Resolve `Some(read_only)` for `(role_name, ns)` against [`STATE_NAMESPACES`], or `None` if denied.
pub fn state_namespace_access_by_role_name(role: &str, ns: &str) -> Option<bool> {
    if validate_state_namespace(ns).is_err() {
        return None;
    }
    lookup_state_namespace(ns)?.access_for_role_name(role)
}

/// Resolve `Some(read_only)` for `(PeerRole, ns)` against [`STATE_NAMESPACES`], or `None` if denied.
#[cfg(feature = "control")]
pub fn state_namespace_access(role: crate::controller::PeerRole, ns: &str) -> Option<bool> {
    state_namespace_access_by_role_name(role.as_str(), ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authz_and_authz_resource_have_expected_acl_matrix() {
        assert_eq!(
            state_namespace_access_by_role_name("console", AUTHZ_STATE_NS),
            Some(false)
        );
        assert_eq!(
            state_namespace_access_by_role_name("controller", AUTHZ_STATE_NS),
            Some(false)
        );
        for gw in [
            "gateway-s3",
            "gateway-nfs",
            "gateway-table",
            "gateway-registry",
            "gateway-webdav",
        ] {
            assert_eq!(
                state_namespace_access_by_role_name(gw, AUTHZ_STATE_NS),
                Some(true),
                "{gw} must be read-only on authz"
            );
        }
        for denied in ["agent", "csi-node", "csi-controller", "cli-admin"] {
            assert_eq!(
                state_namespace_access_by_role_name(denied, AUTHZ_STATE_NS),
                None
            );
            assert_eq!(
                state_namespace_access_by_role_name(denied, AUTHZ_RESOURCE_STATE_NS),
                None
            );
        }

        assert_eq!(
            state_namespace_access_by_role_name("console", AUTHZ_RESOURCE_STATE_NS),
            Some(false)
        );
        assert_eq!(
            state_namespace_access_by_role_name("gateway-s3", AUTHZ_RESOURCE_STATE_NS),
            Some(false)
        );
        for ro_gw in [
            "gateway-nfs",
            "gateway-table",
            "gateway-registry",
            "gateway-webdav",
        ] {
            assert_eq!(
                state_namespace_access_by_role_name(ro_gw, AUTHZ_RESOURCE_STATE_NS),
                Some(true)
            );
        }
    }

    #[test]
    fn legacy_dummy_namespaces_and_empty_nfs_prefix_are_denied() {
        for ns in ["branches", "projections", "autorag", "nfs-", "unknown-ns"] {
            for role in [
                "controller",
                "console",
                "gateway-s3",
                "gateway-nfs",
                "gateway-table",
                "gateway-registry",
                "gateway-webdav",
                "agent",
            ] {
                assert_eq!(
                    state_namespace_access_by_role_name(role, ns),
                    None,
                    "namespace {ns} must be denied for {role}"
                );
            }
        }
        assert_eq!(
            state_namespace_access_by_role_name("gateway-nfs", "nfs-ds1"),
            Some(false)
        );
    }

    #[cfg(all(
        feature = "object",
        feature = "files",
        feature = "table",
        feature = "control"
    ))]
    #[test]
    fn internal_namespace_names_match_canonical_module_constants() {
        for expected in [
            crate::security_shield::SHIELD_STATE_NS,
            crate::branch::BRANCH_STATE_NS,
            crate::table::BRANCH_TABLE_STATE_NS,
            crate::auto_rag::AUTO_RAG_STATE_NS,
            crate::projection::PROJECTION_STATE_NS,
        ] {
            assert!(
                lookup_state_namespace(expected).is_some(),
                "missing STATE_NAMESPACES entry for {expected}"
            );
        }
    }
}
