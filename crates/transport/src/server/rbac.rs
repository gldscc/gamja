//! Pre-body SPIFFE peer authorization backed by `contracts::authz::builtin::PEER_POLICIES`
//! and `contracts::state::namespace::STATE_NAMESPACES`.

use super::{
    registry::ExtensionRbacPolicy,
    routes::{RouteRbacPolicy, RpcRoute},
};
use contracts::{
    authz::{
        AuthMethod, AuthenticatedPrincipalSpec, AuthzDoc, EffectiveSet, EffectiveSetInput, NoTrace,
        PolicyKind, Principal, PrincipalKind, RequestContext, builtin, evaluate,
    },
    iam_actions::peer as peer_actions,
};
use hyper::HeaderMap;
use model::{DatasetId, Error, Result};
use pki::{PeerPrincipal, PeerRole};
use std::{collections::BTreeMap, sync::OnceLock};

/// Authentication mode for an mTLS transport server listener (`:7000` / `:7443`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthMode {
    /// Cluster default: require verified mTLS peer certificate carrying a valid SPIFFE
    /// `PeerPrincipal` and enforce the full path + role + scope policy. No Bearer token required.
    #[default]
    MtlsPrincipal,
    /// Defense-in-depth: require BOTH a valid `Authorization: Bearer` token AND a valid
    /// SPIFFE `PeerPrincipal` + full path/role/scope policy.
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

static PEER_EFFECTIVE_SETS: OnceLock<Vec<(&'static str, EffectiveSet)>> = OnceLock::new();

fn peer_effective_sets() -> &'static [(&'static str, EffectiveSet)] {
    PEER_EFFECTIVE_SETS.get_or_init(|| {
        builtin::PEER_POLICIES
            .iter()
            .map(|spec| {
                let policy = builtin::peer_policy_for_role_name(spec.role)
                    .unwrap_or_else(|| panic!("missing builtin peer policy for {}", spec.role));
                let set = EffectiveSet::build(EffectiveSetInput {
                    identity_docs: vec![AuthzDoc {
                        doc_id: format!("builtin-peer-{}", spec.role),
                        authoring_namespace: "root".to_owned(),
                        kind: PolicyKind::Managed,
                        policy,
                    }],
                    ..Default::default()
                })
                .unwrap_or_else(|e| {
                    panic!("invalid builtin peer effective set {}: {e}", spec.role)
                });
                (spec.role, set)
            })
            .collect()
    })
}

fn effective_set_for_role(role: PeerRole) -> Option<&'static EffectiveSet> {
    let role_str = role.as_str();
    peer_effective_sets()
        .iter()
        .find(|(r, _)| *r == role_str)
        .map(|(_, set)| set)
}

fn peer_role_principal(role: PeerRole, node_id: &str) -> Result<Principal> {
    let role_str = role.as_str();
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::Peer,
        arn: format!("arn:gamja:peer:::{role_str}/{node_id}"),
        namespace: "root".to_owned(),
        userid: format!("{role_str}/{node_id}"),
        role_name: Some(role_str.to_owned()),
        role_session_name: None,
        source_identity: None,
        issuer: None,
        sub: None,
        aud: Vec::new(),
        tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::PeerMtls,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: Some(node_id.to_owned()),
    })
    .map_err(|_| Error::Unauthorized)
}

/// Enforce `PEER_POLICIES` `peer:PlatformTable{Read,Write}` authorization for `role`
/// targeting `arn:gamja:platform-table:::service/<service>/<table>`.
pub fn authorize_platform_table_peer(
    role: PeerRole,
    service: contracts::table::PlatformService,
    table_name: &str,
    is_write: bool,
) -> Result<()> {
    let action = if is_write {
        peer_actions::PLATFORM_TABLE_WRITE
    } else {
        peer_actions::PLATFORM_TABLE_READ
    };
    let resource = contracts::table::platform_table_arn(service, table_name);
    let principal = peer_role_principal(role, "platform-table")?;
    require_peer_action(&principal, role, action, &resource, None)
}

fn eval_peer_policy(
    principal: &Principal,
    role: PeerRole,
    action: &str,
    resource: &str,
    allow_console_admin: Option<bool>,
) -> bool {
    let Some(effective) = effective_set_for_role(role) else {
        return false;
    };
    let ctx = RequestContext::new(principal, action, resource, 0)
        .with_allow_console_admin(allow_console_admin);
    evaluate(effective, &ctx, &mut NoTrace).is_allow()
}

fn require_peer_action(
    principal: &Principal,
    role: PeerRole,
    action: &str,
    resource: &str,
    allow_console_admin: Option<bool>,
) -> Result<()> {
    if eval_peer_policy(principal, role, action, resource, allow_console_admin) {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}

fn rpc_resource(path: &str) -> String {
    format!("arn:gamja:rpc:::{path}")
}

/// Enforce route authorization and header scope extraction BEFORE reading any request body.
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
    let peer = if enforce_role_rbac {
        Some(principal.ok_or(Error::Unauthorized)?)
    } else {
        None
    };
    let authz = peer
        .map(|p| peer_role_principal(p.role, &p.node_id).map(|ap| (p.role, ap)))
        .transpose()?;

    match route.rbac {
        RouteRbacPolicy::Rpc => {
            if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::RPC_INVOKE,
                    &rpc_resource(route.path),
                    None,
                )?;
            }
            Ok(AuthorizedScope::None)
        }
        RouteRbacPolicy::BlockAdmin => {
            let role = if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::BLOCK_ADMIN,
                    &rpc_resource(route.path),
                    None,
                )?;
                Some(role)
            } else {
                None
            };
            Ok(AuthorizedScope::BlockAdmin { role })
        }
        RouteRbacPolicy::Files => {
            if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::RPC_INVOKE,
                    &rpc_resource(route.path),
                    None,
                )?;
            }
            let dataset = extract_optional_dataset(headers)?;
            Ok(AuthorizedScope::Files { dataset })
        }
        RouteRbacPolicy::Catalog => {
            let role = if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::RPC_INVOKE,
                    &rpc_resource(route.path),
                    None,
                )?;
                Some(role)
            } else {
                None
            };
            Ok(AuthorizedScope::Catalog { role })
        }
        RouteRbacPolicy::Table | RouteRbacPolicy::PlatformTable => {
            let role = if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::RPC_INVOKE,
                    &rpc_resource(route.path),
                    None,
                )?;
                Some(role)
            } else {
                None
            };
            Ok(AuthorizedScope::Table { role })
        }
        RouteRbacPolicy::AgentAdmin => {
            if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::AGENT_ADMIN,
                    &rpc_resource(route.path),
                    Some(allow_console_admin),
                )?;
            }
            Ok(AuthorizedScope::None)
        }
        RouteRbacPolicy::ObjectScope => {
            let scope = extract_object_scope(headers)?;
            if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::RPC_INVOKE,
                    &rpc_resource(route.path),
                    None,
                )?;
                let scope_res = format!("arn:gamja:object-scope:::{scope}");
                require_peer_action(ap, role, peer_actions::OBJECT_SCOPE, &scope_res, None)?;
            }
            Ok(AuthorizedScope::Object { scope })
        }
        RouteRbacPolicy::StateNamespace => {
            let namespace = extract_state_namespace(headers)?;
            let read_only = match authz {
                Some((role, ref ap)) => {
                    require_peer_action(
                        ap,
                        role,
                        peer_actions::RPC_INVOKE,
                        &rpc_resource(route.path),
                        None,
                    )?;
                    let ssot_ro =
                        contracts::state::namespace::state_namespace_access(role, &namespace)
                            .ok_or(Error::Unauthorized)?;
                    let state_res = format!("arn:gamja:state:::{namespace}");
                    require_peer_action(ap, role, peer_actions::STATE_READ, &state_res, None)?;
                    let can_write =
                        eval_peer_policy(ap, role, peer_actions::STATE_WRITE, &state_res, None);
                    ssot_ro || !can_write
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
        ExtensionRbacPolicy::Roles(allowed) => {
            if allowed.contains(&peer.role) {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        }
    }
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
    contracts::state::namespace::validate_state_namespace(ns)?;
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

/// Check catalog mutation permission (`CREATE`/`DELETE`) via `PEER_POLICIES`.
pub(crate) fn authorize_catalog_mutation(
    role: Option<PeerRole>,
    kind: contracts::containers::Kind,
) -> Result<()> {
    let Some(role) = role else {
        return Ok(());
    };
    let principal = peer_role_principal(role, "catalog-peer")?;
    let resource = format!("arn:gamja:catalog:::{}", kind.prefix());
    require_peer_action(
        &principal,
        role,
        peer_actions::CATALOG_CREATE,
        &resource,
        None,
    )?;
    require_peer_action(
        &principal,
        role,
        peer_actions::CATALOG_DELETE,
        &resource,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClientConfig, StateClient,
        server::{MultiplexServices, ServerConfig, StateServices, start_multiplex_tls},
    };
    use bytes::Bytes;
    use contracts::{
        StateMutation, StatePage, StateStore, StateValue,
        containers::Kind as ContainerKind,
        state::namespace::{
            AUTHZ_RESOURCE_STATE_NS, AUTHZ_STATE_NS, STATE_NAMESPACES,
            state_namespace_access_by_role_name,
        },
    };
    use hyper::header::HeaderValue;
    use parking_lot::Mutex;
    use pki::{CaAuthority, LeafCertSpec, generate_keypair_and_pop, now_secs};
    use std::{
        collections::BTreeMap as StdBTreeMap,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    const ALL_ROLES: [PeerRole; 15] = [
        PeerRole::Agent,
        PeerRole::Controller,
        PeerRole::Console,
        PeerRole::IdVault,
        PeerRole::Autopilot,
        PeerRole::GatewayS3,
        PeerRole::GatewayNfs,
        PeerRole::GatewayTable,
        PeerRole::GatewayRegistry,
        PeerRole::GatewayWebdav,
        PeerRole::GatewaySqs,
        PeerRole::GatewayRdb,
        PeerRole::CsiNode,
        PeerRole::CsiController,
        PeerRole::CliAdmin,
    ];

    const ALL_NAMESPACES: [&str; 18] = [
        AUTHZ_STATE_NS,
        AUTHZ_RESOURCE_STATE_NS,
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

    fn principal(role: PeerRole) -> PeerPrincipal {
        PeerPrincipal {
            fingerprint: [0u8; 16],
            role,
            node_id: "node-1".into(),
        }
    }

    fn state_headers(ns: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            contracts::headers::STATE_NS,
            HeaderValue::from_str(ns).unwrap(),
        );
        h
    }

    fn object_headers(scope: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            contracts::headers::OBJECT_SCOPE,
            HeaderValue::from_str(scope).unwrap(),
        );
        h
    }

    #[test]
    fn state_namespace_acl_exhaustive_matrix_across_all_roles() {
        for role in ALL_ROLES {
            let p = principal(role);
            for ns in ALL_NAMESPACES {
                let expected = state_namespace_access_by_role_name(role.as_str(), ns);
                let res = authorize_route(
                    crate::wire::state::PATH,
                    &state_headers(ns),
                    true,
                    Some(&p),
                    false,
                );
                match expected {
                    None => assert!(
                        matches!(res, Err(Error::Unauthorized)),
                        "expected Unauthorized for role={role:?} ns={ns:?}, got {res:?}"
                    ),
                    Some(ro) => assert_eq!(
                        res.unwrap(),
                        AuthorizedScope::State {
                            namespace: ns.to_owned(),
                            read_only: ro,
                        },
                        "RBAC mismatch for role={role:?} ns={ns:?}"
                    ),
                }
            }
        }
        // Verify registered non-prefix namespaces from STATE_NAMESPACES all authorize cleanly.
        for spec in STATE_NAMESPACES {
            let ns = if spec.is_prefix {
                format!("{}ds99", spec.name)
            } else {
                spec.name.to_owned()
            };
            for &writer in spec.writers {
                let role = PeerRole::parse(writer).unwrap();
                let p = principal(role);
                assert_eq!(
                    authorize_route(
                        crate::wire::state::PATH,
                        &state_headers(&ns),
                        true,
                        Some(&p),
                        false,
                    )
                    .unwrap(),
                    AuthorizedScope::State {
                        namespace: ns.clone(),
                        read_only: false,
                    }
                );
            }
        }
    }

    #[test]
    fn object_scope_and_catalog_mutation_parity_across_all_roles() {
        let scopes = [
            "user",
            "tenant:s3-parts",
            "protocol:registry",
            "tenant:web-multipart-parts",
            "unknown-scope",
        ];
        for role in ALL_ROLES {
            let p = principal(role);
            for scope in scopes {
                let expected = match role {
                    PeerRole::GatewayS3 => matches!(scope, "user" | "tenant:s3-parts"),
                    PeerRole::GatewayRegistry => scope == "protocol:registry",
                    PeerRole::Console => matches!(
                        scope,
                        "user" | "protocol:registry" | "tenant:web-multipart-parts"
                    ),
                    PeerRole::Agent => scope == "user",
                    _ => false,
                };
                let res =
                    authorize_route("/v1/objects", &object_headers(scope), true, Some(&p), false);
                assert_eq!(
                    res.is_ok(),
                    expected,
                    "object scope mismatch for role={role:?} scope={scope:?}"
                );
            }

            for kind in [ContainerKind::Bucket, ContainerKind::Share] {
                let expected = matches!(role, PeerRole::Console | PeerRole::Controller)
                    || (role == PeerRole::GatewayS3 && kind == ContainerKind::Bucket);
                assert_eq!(
                    authorize_catalog_mutation(Some(role), kind).is_ok(),
                    expected,
                    "catalog mutation mismatch for role={role:?} kind={kind:?}"
                );
            }
        }
    }

    #[derive(Default)]
    struct MemState {
        rows: Mutex<StdBTreeMap<String, Vec<u8>>>,
    }

    impl StateStore for MemState {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            Ok(self.rows.lock().get(key).cloned().map(Bytes::from))
        }

        fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
            self.rows.lock().insert(key.to_owned(), bytes.to_vec());
            Ok(())
        }

        fn remove(&self, key: &str) -> Result<()> {
            self.rows.lock().remove(key);
            Ok(())
        }

        fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
            let rows = self.rows.lock();
            let keys: Vec<String> = rows
                .keys()
                .filter(|k| k.starts_with(prefix))
                .filter(|k| after.is_none_or(|a| k.as_str() > a))
                .take(limit)
                .cloned()
                .collect();
            Ok(StatePage {
                keys,
                next_cursor: None,
            })
        }

        fn apply(&self, changes: &[StateMutation]) -> Result<()> {
            let mut rows = self.rows.lock();
            for ch in changes {
                match &ch.value {
                    Some(v) => {
                        rows.insert(ch.key.clone(), v.to_vec());
                    }
                    None => {
                        rows.remove(&ch.key);
                    }
                }
            }
            Ok(())
        }
    }

    fn issue_peer_cert(
        ca: &CaAuthority,
        serial: u64,
        role: PeerRole,
        node: &str,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = generate_keypair_and_pop(|_| b"rbac-mtls-pop".to_vec())?;
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let signed = ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id: node,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now_secs(),
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    }

    #[test]
    fn authz_and_authz_resource_state_namespaces_end_to_end_over_mtls() -> Result<()> {
        let (mat, ca) = CaAuthority::generate("Gamja-WP4b-Authz-CA", now_secs())?;
        let ca_pem = mat.cert_pem.into_bytes();
        let (srv_cert, srv_key) = issue_peer_cert(&ca, 1, PeerRole::Agent, "agent-1")?;

        let authz_store = Arc::new(MemState::default());
        let resource_store = Arc::new(MemState::default());
        let services = MultiplexServices::default().with_state(
            StateServices::new()
                .with_namespace(AUTHZ_STATE_NS, authz_store)
                .with_namespace(AUTHZ_RESOURCE_STATE_NS, resource_store),
        );
        let server = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            services,
            &srv_cert,
            &srv_key,
            &ca_pem,
        )?;
        let addr = server.address();

        let connect = |serial: u64, role: PeerRole, node: &str, ns: &str| -> Result<StateClient> {
            let (cert, key) = issue_peer_cert(&ca, serial, role, node)?;
            StateClient::with_tls(ClientConfig::mtls(addr), ns, &ca_pem, &cert, &key)
        };

        // Console and Controller can read & write both `authz` and `authz-resource`.
        let console_authz = connect(2, PeerRole::Console, "console-1", AUTHZ_STATE_NS)?;
        console_authz.save("authz/v1/epoch", b"1")?;
        assert_eq!(
            console_authz.load("authz/v1/epoch")?.as_deref(),
            Some(&b"1"[..])
        );

        let ctrl_authz = connect(3, PeerRole::Controller, "ctrl-1", AUTHZ_STATE_NS)?;
        ctrl_authz.save("authz/v1/ns/root", b"root")?;
        assert_eq!(
            ctrl_authz.load("authz/v1/epoch")?.as_deref(),
            Some(&b"1"[..])
        );

        let console_res = connect(4, PeerRole::Console, "console-1", AUTHZ_RESOURCE_STATE_NS)?;
        console_res.save("authz-resource/v1/s3/bkt-a", b"pol-a")?;

        // GatewayS3: read-only on `authz`, read-write on `authz-resource`.
        let s3_authz = connect(5, PeerRole::GatewayS3, "gw-s3-1", AUTHZ_STATE_NS)?;
        assert_eq!(s3_authz.load("authz/v1/epoch")?.as_deref(), Some(&b"1"[..]));
        assert!(matches!(
            s3_authz.save("authz/v1/epoch", b"999"),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            s3_authz.remove("authz/v1/epoch"),
            Err(Error::Unauthorized)
        ));

        let s3_res = connect(6, PeerRole::GatewayS3, "gw-s3-1", AUTHZ_RESOURCE_STATE_NS)?;
        assert_eq!(
            s3_res.load("authz-resource/v1/s3/bkt-a")?.as_deref(),
            Some(&b"pol-a"[..])
        );
        s3_res.save("authz-resource/v1/s3/bkt-b", b"pol-b")?;
        assert_eq!(
            s3_res.load("authz-resource/v1/s3/bkt-b")?.as_deref(),
            Some(&b"pol-b"[..])
        );

        // Other gateways (Table, NFS, Registry, WebDAV): read-only on both `authz` and `authz-resource`.
        for (idx, (role, node)) in [
            (PeerRole::GatewayTable, "gw-table-1"),
            (PeerRole::GatewayNfs, "gw-nfs-1"),
            (PeerRole::GatewayRegistry, "gw-reg-1"),
            (PeerRole::GatewayWebdav, "gw-dav-1"),
        ]
        .into_iter()
        .enumerate()
        {
            let base = 10 + (idx as u64) * 2;
            let ro_authz = connect(base, role, node, AUTHZ_STATE_NS)?;
            assert_eq!(ro_authz.load("authz/v1/epoch")?.as_deref(), Some(&b"1"[..]));
            assert!(matches!(
                ro_authz.save("authz/v1/epoch", b"2"),
                Err(Error::Unauthorized)
            ));

            let ro_res = connect(base + 1, role, node, AUTHZ_RESOURCE_STATE_NS)?;
            assert_eq!(
                ro_res.load("authz-resource/v1/s3/bkt-b")?.as_deref(),
                Some(&b"pol-b"[..])
            );
            assert!(matches!(
                ro_res.save("authz-resource/v1/s3/bkt-b", b"x"),
                Err(Error::Unauthorized)
            ));
        }

        // Non-gateway internal roles are denied both reading and writing `authz` and `authz-resource`.
        for (idx, (role, node)) in [
            (PeerRole::Agent, "agent-2"),
            (PeerRole::CsiNode, "csi-node-1"),
            (PeerRole::CsiController, "csi-ctrl-1"),
            (PeerRole::CliAdmin, "cli-1"),
        ]
        .into_iter()
        .enumerate()
        {
            let base = 30 + (idx as u64) * 2;
            let denied_authz = connect(base, role, node, AUTHZ_STATE_NS)?;
            assert!(matches!(
                denied_authz.load("authz/v1/epoch"),
                Err(Error::Unauthorized)
            ));
            let denied_res = connect(base + 1, role, node, AUTHZ_RESOURCE_STATE_NS)?;
            assert!(matches!(
                denied_res.load("authz-resource/v1/s3/bkt-a"),
                Err(Error::Unauthorized)
            ));
        }

        server.shutdown()
    }

    #[test]
    fn read_only_state_namespace_rejects_save_and_apply_cleanly_over_mtls() -> Result<()> {
        let (mat, ca) = CaAuthority::generate("Gamja-RO-State-Drain-CA", now_secs())?;
        let ca_pem = mat.cert_pem.into_bytes();
        let (srv_cert, srv_key) = issue_peer_cert(&ca, 1, PeerRole::Agent, "agent-1")?;

        let authz_store = Arc::new(MemState::default());
        let services = MultiplexServices::default()
            .with_state(StateServices::new().with_namespace(AUTHZ_STATE_NS, authz_store));
        let server = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            services,
            &srv_cert,
            &srv_key,
            &ca_pem,
        )?;
        let addr = server.address();

        let (cli_cert, cli_key) = issue_peer_cert(&ca, 2, PeerRole::GatewayTable, "gw-table-1")?;
        let ro_client = StateClient::with_tls(
            ClientConfig::mtls(addr),
            AUTHZ_STATE_NS,
            &ca_pem,
            &cli_cert,
            &cli_key,
        )?;

        let small_payload = vec![b'a'; 512];
        let large_payload = vec![b'b'; 8192];
        for i in 0..20usize {
            let key = format!("authz/v1/test/{i}");
            assert!(
                matches!(
                    ro_client.save(&key, &small_payload),
                    Err(Error::Unauthorized)
                ),
                "expected Unauthorized for small save at iter {i}"
            );
            assert!(
                matches!(
                    ro_client.save(&key, &large_payload),
                    Err(Error::Unauthorized)
                ),
                "expected Unauthorized for large save at iter {i}"
            );
            assert!(
                matches!(
                    ro_client.apply(&[StateMutation {
                        key: key.clone(),
                        condition: contracts::StateCondition::Any,
                        value: Some(small_payload.clone()),
                    }]),
                    Err(Error::Unauthorized)
                ),
                "expected Unauthorized for small apply at iter {i}"
            );
            assert!(
                matches!(
                    ro_client.apply(&[StateMutation {
                        key,
                        condition: contracts::StateCondition::Any,
                        value: Some(large_payload.clone()),
                    }]),
                    Err(Error::Unauthorized)
                ),
                "expected Unauthorized for large apply at iter {i}"
            );
        }

        server.shutdown()
    }
}
