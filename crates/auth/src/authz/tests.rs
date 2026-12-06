//! Deterministic WP2 tests for `AuthzStore`, 4-stage `Authorizer`, `DenialEmitter`,
//! `bootstrap`, STS tag persistence + 300s TTL + dual AWS/Gamja ARN, and `/auth/v1/authz/*` HTTP routes.

use super::*;
use crate::{
    Authority, OidcConfig,
    sigv4::SigV4Request,
    sts::{AssumeWebIdentityParams, assume::AssumeRoleRequest},
    test_support::{MemState, loopback_cfg, signed_sts_headers, xml_tag},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    authz::{
        AuthMethod, AuthenticatedPrincipalSpec, AuthzQuotas, ContextNeeds, Decision, DenyReason,
        Principal, PrincipalKind,
    },
    events::CloudEvent,
    security_shield::{QuarantineTarget, QuarantinedPrincipal},
    state::RecordVisit,
};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http_body_util::Full;
use hyper::{Request, body::Bytes, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use jsonwebtoken::Algorithm as JwtAlgorithm;
use model::{Error, Result, time::Clock};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use transport::http_client::{HttpClient, HttpRequest};

#[derive(Default)]
struct CountingStore {
    inner: MemState,
    list_calls: AtomicUsize,
}

impl CountingStore {
    fn list_calls(&self) -> usize {
        self.list_calls.load(Ordering::Acquire)
    }
    fn reset_list_calls(&self) {
        self.list_calls.store(0, Ordering::Release);
    }
}

impl StateStore for CountingStore {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        self.inner.load(key)
    }
    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        self.inner.read_inline(visit)
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.inner.save(key, bytes)
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.inner.remove(key)
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        self.list_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.list(prefix, after, limit)
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        self.inner.apply(changes)
    }
}

struct MockClock(AtomicU64);

impl MockClock {
    fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }
    fn set_ms(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::Release);
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

struct CustomOidcServer {
    issuer: String,
    key: SigningKey,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CustomOidcServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CustomOidcServer {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let jwks = json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "k1",
                "alg": "EdDSA",
                "use": "sig",
                "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            }]
        });
        let iss = issuer.clone();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = streaming::net::accept_resilient(&listener).await;
                let (iss, jwks) = (iss.clone(), jwks.clone());
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let (iss, jwks) = (iss.clone(), jwks.clone());
                        async move {
                            let body = match req.uri().path() {
                                "/.well-known/openid-configuration" => json!({
                                    "issuer": iss,
                                    "authorization_endpoint": format!("{iss}/authorize"),
                                    "token_endpoint": format!("{iss}/token"),
                                    "jwks_uri": format!("{iss}/jwks"),
                                    "code_challenge_methods_supported": ["S256"],
                                }),
                                "/jwks" => jwks,
                                _ => json!({}),
                            };
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                Bytes::from(body.to_string()),
                            )))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Self { issuer, key, task }
    }

    fn sign(&self, claims: &Value) -> String {
        let mut h = jsonwebtoken::Header::new(JwtAlgorithm::EdDSA);
        h.kid = Some("k1".into());
        let der = self.key.to_pkcs8_der().unwrap();
        jsonwebtoken::encode(
            &h,
            claims,
            &jsonwebtoken::EncodingKey::from_ed_der(der.as_bytes()),
        )
        .unwrap()
    }
}

fn s3_allow(resource: &str) -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": resource}]
    })
    .to_string()
}

fn s3_res_allow(resource: &str) -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": resource}]
    })
    .to_string()
}

fn trust_all_web(allow_tag_session: bool) -> String {
    let actions: Value = if allow_tag_session {
        json!([
            "sts:AssumeRoleWithWebIdentity",
            "sts:AssumeRole",
            "sts:TagSession"
        ])
    } else {
        json!(["sts:AssumeRoleWithWebIdentity", "sts:AssumeRole"])
    };
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": actions
        }]
    })
    .to_string()
}

#[test]
fn store_o1_quotas_and_cas_epoch_without_prefix_scan() -> Result<()> {
    let raw_store = Arc::new(CountingStore::default());
    let quotas = AuthzQuotas {
        max_namespaces: 2,
        max_policies_per_namespace: 2,
        max_roles_per_namespace: 2,
        ..AuthzQuotas::default()
    };
    let store = AuthzStore::new(raw_store.clone(), raw_store.clone(), quotas)?;
    let root = ActorAuthority::root();

    raw_store.reset_list_calls();
    let (_, e1) = store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "alpha".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    let (_, e2) = store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "beta".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    assert_eq!(e2, e1 + 1);
    assert_eq!(store.namespace_count()?, 2);

    let quota_err = store
        .upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: "gamma".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap_err();
    assert!(matches!(quota_err, Error::ResourceExhausted(_)));

    // Updating existing namespace succeeds without consuming extra quota.
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "alpha".into(),
            display_name: Some("Alpha".into()),
            description: None,
            boundary_policy_json: None,
        },
    )?;

    // Policy & Role O(1) per-namespace quotas.
    for p in ["p1", "p2"] {
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "alpha".into(),
                name: p.into(),
                description: None,
                policy_json: s3_allow("arn:aws:s3:::b/*"),
            },
        )?;
    }
    assert!(matches!(
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "alpha".into(),
                name: "p3".into(),
                description: None,
                policy_json: s3_allow("arn:aws:s3:::b/*"),
            },
        ),
        Err(Error::ResourceExhausted(_))
    ));

    for r in ["r1", "r2"] {
        store.upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "alpha".into(),
                name: r.into(),
                description: None,
                trust_policy_json: trust_all_web(true),
                attached_policies: vec!["p1".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
    }
    assert!(matches!(
        store.upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "alpha".into(),
                name: "r3".into(),
                description: None,
                trust_policy_json: trust_all_web(true),
                attached_policies: vec![],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 600,
                allow_console_admin: false,
                enabled: true,
            },
        ),
        Err(Error::ResourceExhausted(_))
    ));
    // Delete frees slot and bumps epoch atomically.
    let del_epoch = store.delete_role(&root, "alpha", "r2")?;
    assert!(del_epoch > e2);
    assert_eq!(store.namespace_counts("alpha")?.unwrap().roles, 1);

    // ZERO StateStore::list() prefix scans happened across all quota/counter operations.
    assert_eq!(raw_store.list_calls(), 0);
    Ok(())
}

#[test]
fn store_cursor_pagination_and_dual_arn_resolution() -> Result<()> {
    let mem = Arc::new(MemState::default());
    let store = AuthzStore::new(mem.clone(), mem, AuthzQuotas::default())?;
    let root = ActorAuthority::root();

    for ns in ["root", "alpha", "beta", "gamma"] {
        store.upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: ns.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
    }
    for pol in ["p-a", "p-b", "p-c"] {
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "alpha".into(),
                name: pol.into(),
                description: None,
                policy_json: s3_allow("arn:aws:s3:::data/*"),
            },
        )?;
    }
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "alpha".into(),
            name: "worker".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec!["p-a".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3_600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "root".into(),
            name: "admin-role".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec![],
            inline_policy_json: Some(s3_allow("*")),
            permission_boundary: None,
            max_session_secs: 3_600,
            allow_console_admin: true,
            enabled: true,
        },
    )?;
    for b in ["b1", "b2", "b3"] {
        store.put_resource_policy(
            &root,
            UpsertResourcePolicyInput {
                bucket: b.into(),
                authoring_namespace: "root".into(),
                policy_json: s3_res_allow(&format!("arn:aws:s3:::{b}/*")),
            },
        )?;
    }

    // Cursor-paginated namespaces (excludes child role/policy/meta keys cleanly).
    let p1 = store.list_namespaces(None, 2)?;
    let p2 = store.list_namespaces(p1.next_cursor.as_deref(), 2)?;
    assert_eq!(p1.items.len(), 2);
    assert_eq!(p2.items.len(), 2);
    assert!(p2.next_cursor.is_none());

    // Cursor-paginated policies, roles, and resource policies.
    let pol1 = store.list_policies("alpha", None, 2)?;
    let pol2 = store.list_policies("alpha", pol1.next_cursor.as_deref(), 2)?;
    assert_eq!(pol1.items.len(), 2);
    assert_eq!(pol2.items.len(), 1);

    let rp1 = store.list_resource_policies(None, 2)?;
    let rp2 = store.list_resource_policies(rp1.next_cursor.as_deref(), 2)?;
    assert_eq!(rp1.items.len(), 2);
    assert_eq!(rp2.items.len(), 1);

    // O(1) role resolution by dual AWS/Gamja ARN + 000000000000 alias.
    assert_eq!(
        store
            .resolve_role_by_arn("arn:aws:iam::alpha:role/worker")?
            .unwrap()
            .name,
        "worker"
    );
    assert_eq!(
        store
            .resolve_role_by_arn("arn:gamja:iam::alpha:role/worker")?
            .unwrap()
            .name,
        "worker"
    );
    assert_eq!(
        store
            .resolve_role_by_arn("arn:aws:iam::000000000000:role/admin-role")?
            .unwrap()
            .namespace,
        "root"
    );
    Ok(())
}

#[test]
fn delegation_authority_and_namespace_boundary_enforcement() -> Result<()> {
    let mem = Arc::new(MemState::default());
    let store = AuthzStore::new(mem.clone(), mem, AuthzQuotas::default())?;
    let root = ActorAuthority::root();

    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "team-a".into(),
            display_name: None,
            description: None,
            boundary_policy_json: Some(s3_allow("arn:aws:s3:::team-a/*")),
        },
    )?;
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "team-b".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "root".into(),
            name: "shared-read-public".into(),
            description: None,
            policy_json: s3_allow("arn:aws:s3:::team-a/public/*"),
        },
    )?;
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "team-b".into(),
            name: "secret".into(),
            description: None,
            policy_json: s3_allow("*"),
        },
    )?;

    let store = Arc::new(store);
    let team_a_p = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::team-a:assumed-role/admin/s1".into(),
        namespace: "team-a".into(),
        userid: "a1".into(),
        role_name: Some("admin".into()),
        role_session_name: Some("s1".into()),
        source_identity: None,
        issuer: Some("https://idp.test".into()),
        sub: Some("a1".into()),
        aud: vec![],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcBearer,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })?;
    let team_a_admin = ActorAuthority::from_principal(&team_a_p);
    // Non-root cannot alter boundary policy.
    assert!(matches!(
        store.upsert_namespace(
            &team_a_admin,
            UpsertNamespaceInput {
                namespace: "team-a".into(),
                display_name: Some("Team A".into()),
                description: None,
                boundary_policy_json: None,
            },
        ),
        Err(Error::Unauthorized)
    ));
    // Non-root cannot attach policies from team-b.
    assert!(matches!(
        store.upsert_role(
            &team_a_admin,
            UpsertRoleInput {
                namespace: "team-a".into(),
                name: "bad".into(),
                description: None,
                trust_policy_json: trust_all_web(false),
                attached_policies: vec!["team-b/secret".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 600,
                allow_console_admin: false,
                enabled: true,
            },
        ),
        Err(Error::Unauthorized)
    ));
    // Non-root CAN attach own policy + root shared/* policy.
    store.upsert_policy(
        &team_a_admin,
        UpsertPolicyInput {
            namespace: "team-a".into(),
            name: "rw".into(),
            description: None,
            policy_json: s3_allow("*"),
        },
    )?;
    store.upsert_role(
        &team_a_admin,
        UpsertRoleInput {
            namespace: "team-a".into(),
            name: "good".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec!["rw".into(), "root/shared-read-public".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    // Authorizer respects authoring namespace boundary: team-a policy claiming `*` is bounded to `team-a/*`.
    let denials = Arc::new(DenialEmitter::new(Duration::from_secs(60), None));
    let authz = Authorizer::new(
        store,
        Arc::new(contracts::QuarantineSet::new()),
        denials,
        120_000,
        1 << 20,
    );
    let p = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::team-a:assumed-role/good/s1".into(),
        namespace: "team-a".into(),
        userid: "u1".into(),
        role_name: Some("good".into()),
        role_session_name: Some("s1".into()),
        source_identity: None,
        issuer: Some("https://idp.test".into()),
        sub: Some("u1".into()),
        aud: vec![],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        auth_method: AuthMethod::SigV4,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })?;
    assert_eq!(
        authz.authorize(
            &p,
            &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::team-a/k")
        )?,
        Decision::Allow
    );
    assert_eq!(
        authz.authorize(
            &p,
            &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::other/k")
        )?,
        Decision::Deny(DenyReason::AuthoringBoundary)
    );
    Ok(())
}

#[tokio::test]
async fn startup_refuses_legacy_rbac_and_mapping_keys_fail_closed() -> Result<()> {
    let st1 = Arc::new(MemState::default());
    drop(Authority::new(st1.clone(), loopback_cfg()).await?);
    st1.save("auth/v1/rbac/policy", br#"{}"#)?;
    let err1 = Authority::new(st1, loopback_cfg()).await.err().unwrap();
    assert!(matches!(err1, Error::InvalidArgument(_)), "{err1:?}");

    let st2 = Arc::new(MemState::default());
    drop(Authority::new(st2.clone(), loopback_cfg()).await?);
    st2.save("auth/v1/mapping/old-role", br#"{}"#)?;
    let err2 = Authority::new(st2, loopback_cfg()).await.err().unwrap();
    assert!(matches!(err2, Error::InvalidArgument(_)), "{err2:?}");
    Ok(())
}

#[test]
fn authorizer_four_stages_rate_limited_denials_lazy_tags_explain_and_capabilities() -> Result<()> {
    let mem = Arc::new(MemState::default());
    let store = Arc::new(AuthzStore::new(mem.clone(), mem, AuthzQuotas::default())?);
    let root = ActorAuthority::root();
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "prod".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    let tag_gated_policy = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": "arn:aws:s3:::res-bucket/*",
            "Condition": { "StringEquals": { "aws:ResourceTag/env": "prod" } }
        }]
    })
    .to_string();
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "prod".into(),
            name: "app".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec![],
            inline_policy_json: Some(tag_gated_policy),
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let emitted: Arc<Mutex<Vec<CloudEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let emitted_c = emitted.clone();
    let denials = Arc::new(DenialEmitter::new(
        Duration::from_secs(60),
        Some(Arc::new(move |evt| emitted_c.lock().push(evt))),
    ));
    let clock = Arc::new(MockClock::new(1_000_000));
    let quarantine = Arc::new(contracts::QuarantineSet::new());
    let rev_epoch = Arc::new(AtomicU64::new(5));
    let sync_ms = Arc::new(AtomicU64::new(1_000_000));
    let issuer_ok = Arc::new(AtomicUsize::new(1));
    let issuer_ok_c = issuer_ok.clone();

    let authorizer = Authorizer::new(store, quarantine.clone(), denials, 120_000, 1 << 20)
        .with_clock(clock.clone())
        .with_shared_epochs(sync_ms, rev_epoch.clone())
        .with_issuer_check(Arc::new(move |_| issuer_ok_c.load(Ordering::Acquire) == 1));

    let base_spec = AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:aws:sts::prod:assumed-role/app/s1".into(),
        namespace: "prod".into(),
        userid: "alice".into(),
        role_name: Some("app".into()),
        role_session_name: Some("s1".into()),
        source_identity: None,
        issuer: Some("https://idp.example".into()),
        sub: Some("alice".into()),
        aud: vec![],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcBearer,
        expires_at: Some(2_000),
        revocation_epoch: Some(5),
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    };

    // Stage 1 failures -> Deny(Credential).
    let mut expired = base_spec.clone();
    expired.expires_at = Some(999);
    assert_eq!(
        authorizer.authorize(
            &Principal::authenticated(expired)?,
            &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
        )?,
        Decision::Deny(DenyReason::Credential)
    );
    let mut stale_rev = base_spec.clone();
    stale_rev.revocation_epoch = Some(4);
    assert_eq!(
        authorizer.authorize(
            &Principal::authenticated(stale_rev)?,
            &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
        )?,
        Decision::Deny(DenyReason::Credential)
    );
    let mut scim_off = base_spec.clone();
    scim_off.scim_active = false;
    assert_eq!(
        authorizer.authorize(
            &Principal::authenticated(scim_off)?,
            &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
        )?,
        Decision::Deny(DenyReason::Credential)
    );
    let valid_p = Principal::authenticated(base_spec)?;
    issuer_ok.store(0, Ordering::Release);
    assert_eq!(
        authorizer.authorize(
            &valid_p,
            &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
        )?,
        Decision::Deny(DenyReason::Credential)
    );
    issuer_ok.store(1, Ordering::Release);

    // Stage 2 Quarantine.
    quarantine.quarantine(QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id: "alice".into(),
            reason: "anomaly".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-1".into(),
        quarantined_at_ms: 100,
        quarantined_by: "test".into(),
    })?;
    assert_eq!(
        authorizer.authorize(
            &valid_p,
            &AuthzRequest::new("s3:PutObject", "arn:aws:s3:::res-bucket/k")
        )?,
        Decision::Deny(DenyReason::Quarantine)
    );
    quarantine.unquarantine("alice");

    // Stage 3 Staleness > 120s.
    clock.set_ms(1_120_001);
    assert_eq!(
        authorizer.authorize(
            &valid_p,
            &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
        )?,
        Decision::Deny(DenyReason::Staleness)
    );
    authorizer.record_security_sync();

    // Rate limit check on identical denials: multiple Credential/Staleness denies above deduplicated cleanly.
    let count_before = emitted.lock().len();
    assert_eq!(
        authorizer.authorize(
            &valid_p,
            &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
        )?,
        Decision::Deny(DenyReason::ImplicitDeny)
    );
    assert_eq!(
        authorizer.authorize(
            &valid_p,
            &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
        )?,
        Decision::Deny(DenyReason::ImplicitDeny)
    );
    assert_eq!(emitted.lock().len(), count_before + 1);
    assert_eq!(
        emitted.lock().last().unwrap().event_type,
        "io.gamja.authz.denied"
    );

    // Two-phase lazy resource tags via `needs(...)` callback.
    let loader_calls = AtomicUsize::new(0);
    let loader = |n: &ContextNeeds| -> Result<LazyResourceContext> {
        loader_calls.fetch_add(1, Ordering::AcqRel);
        assert!(n.needs_resource_tags);
        let mut rtags = BTreeMap::new();
        rtags.insert("env".into(), "prod".into());
        Ok(LazyResourceContext {
            resource_tags: rtags,
            ..Default::default()
        })
    };
    let mut req = AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k");
    req.tag_loader = Some(&loader);
    assert_eq!(authorizer.authorize(&valid_p, &req)?, Decision::Allow);
    assert_eq!(loader_calls.load(Ordering::Acquire), 1);

    // Explain + Capabilities (<= 256).
    let explained = authorizer.explain(&valid_p, &req)?;
    assert_eq!(explained.decision, Decision::Allow);
    assert!(!explained.trace.entries.is_empty());

    let caps = authorizer.capabilities(
        &valid_p,
        &[
            req.clone(),
            AuthzRequest::new("s3:DeleteObject", "arn:aws:s3:::res-bucket/k"),
        ],
    )?;
    assert_eq!(caps[0].decision, Decision::Allow);
    assert_eq!(caps[1].decision, Decision::Deny(DenyReason::ImplicitDeny));
    Ok(())
}

#[tokio::test]
async fn web_identity_oidc_tags_300s_ttl_dual_arn_tag_session_and_sigv4_chaining() -> Result<()> {
    let idp = CustomOidcServer::start().await;
    let state = Arc::new(MemState::default());
    let mut cfg = loopback_cfg();
    let mut oidc = OidcConfig::new(&idp.issuer, "sts-client");
    oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.providers.oidc = Some(oidc);
    cfg.providers
        .claim_to_tag
        .insert("department".into(), "dept".into());
    cfg.providers.claim_capture = vec!["groups".into()];

    let auth = Authority::new(state.clone(), cfg).await?;
    let root = ActorAuthority::root();
    auth.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "eng".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    auth.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "eng".into(),
            name: "tenant-s3".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::data/${aws:PrincipalTag/tenant_id}/*",
                        "Condition": { "StringEquals": { "aws:PrincipalTag/dept": "platform" } }
                    },
                    {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Resource": "arn:gamja:iam::eng:role/hop2"
                    }
                ]
            })
            .to_string(),
        },
    )?;
    auth.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "eng".into(),
            name: "hop2-pol".into(),
            description: None,
            policy_json: s3_allow("arn:aws:s3:::data/${aws:PrincipalTag/tenant_id}/*"),
        },
    )?;
    auth.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "eng".into(),
            name: "deployer".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec!["tenant-s3".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "eng".into(),
            name: "taggable".into(),
            description: None,
            trust_policy_json: trust_all_web(true),
            attached_policies: vec!["tenant-s3".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "eng".into(),
            name: "hop2".into(),
            description: None,
            trust_policy_json: trust_all_web(true),
            attached_policies: vec!["hop2-pol".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let now = model::time::now_secs();
    let jwt = idp.sign(&json!({
        "iss": idp.issuer,
        "sub": "deploy-bot",
        "aud": "sts-client",
        "iat": now - 1,
        "exp": now + 900,
        "groups": ["release"],
        "department": "platform",
        "https://aws.amazon.com/source_identity": "ci-run-42",
        "https://aws.amazon.com/tags": {
            "principal_tags": { "tenant_id": "acme" },
            "transitive_tag_keys": ["tenant_id"]
        }
    }));

    // 1. 299s rejected, 300s accepted, > role.max_session_secs (600) clamped to 600s!
    assert!(matches!(
        auth.assume_web_identity_params(AssumeWebIdentityParams {
            token: &jwt,
            role_arn: "arn:aws:iam::eng:role/deployer",
            session_name: "s-short",
            duration_seconds: Some(299),
            ..Default::default()
        })
        .await,
        Err(Error::InvalidArgument(_))
    ));
    let c_clamped = auth
        .assume_web_identity_params(AssumeWebIdentityParams {
            token: &jwt,
            role_arn: "arn:aws:iam::eng:role/deployer",
            session_name: "s-300",
            duration_seconds: Some(1_200),
            ..Default::default()
        })
        .await?;
    assert!(c_clamped.expiration <= now + 601);

    // 2. Evict StsSessionCache to prove `Issued` persists tags/claims/source_identity cleanly!
    auth.sts_cache.invalidate_all();
    assert!(
        auth.authorize(
            &c_clamped.access_key_id,
            Some(&c_clamped.session_token),
            "s3:GetObject",
            "arn:aws:s3:::data/acme/report.json"
        )
        .await?
    );
    assert!(
        !auth
            .authorize(
                &c_clamped.access_key_id,
                Some(&c_clamped.session_token),
                "s3:GetObject",
                "arn:aws:s3:::data/evil/report.json"
            )
            .await?
    );
    let sess = auth
        .signing_session(&c_clamped.access_key_id)
        .await?
        .unwrap();
    let ap = sess.authz_principal().unwrap();
    assert_eq!(ap.source_identity(), Some("ci-run-42"));
    assert_eq!(ap.tags().get("tenant_id").map(String::as_str), Some("acme"));
    assert_eq!(ap.tags().get("dept").map(String::as_str), Some("platform"));

    // 3. Explicit STS `Tags` fail-closed on `deployer` (no `sts:TagSession`) & succeed on `taggable`.
    let explicit_tags = vec![("env".to_owned(), "stage".to_owned())];
    assert!(matches!(
        auth.assume_web_identity_params(AssumeWebIdentityParams {
            token: &jwt,
            role_arn: "arn:gamja:iam::eng:role/deployer",
            session_name: "s-notag",
            duration_seconds: Some(300),
            tags: &explicit_tags,
            ..Default::default()
        })
        .await,
        Err(Error::Unauthorized)
    ));
    let server = auth.clone().serve("127.0.0.1:0".parse().unwrap()).await?;
    let base = format!("http://{}", server.local_addr());
    let cli = HttpClient::new(Default::default())?;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRoleWithWebIdentity")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", "arn:gamja:iam::eng:role/taggable")
        .append_pair("RoleSessionName", "gamja-sess")
        .append_pair("DurationSeconds", "300")
        .append_pair("WebIdentityToken", &jwt)
        .append_pair("Tags.member.1.Key", "env")
        .append_pair("Tags.member.1.Value", "stage")
        .finish();
    let resp = cli
        .send(
            HttpRequest::post(format!("{base}/sts"))
                .header("content-type", "application/x-www-form-urlencoded")?
                .body(form),
        )
        .await?;
    assert_eq!(resp.status, 200);
    let xml = resp.text()?;
    assert_eq!(
        xml_tag(xml, "Arn").as_deref(),
        Some("arn:gamja:sts::eng:assumed-role/taggable/gamja-sess")
    );
    server.shutdown().await?;

    // 4. SigV4 AssumeRole chaining propagates transitive `tenant_id` & `source_identity`, drops non-transitive `dept`.
    let sigv4_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRole")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", "arn:gamja:iam::eng:role/hop2")
        .append_pair("RoleSessionName", "hop2-sess")
        .finish()
        .into_bytes();
    let hdrs = signed_sts_headers(
        &c_clamped.access_key_id,
        c_clamped.secret_access_key.expose_secret(),
        Some(&c_clamped.session_token),
        &sigv4_body,
    );
    let chained = auth
        .assume_role_sigv4(
            SigV4Request {
                method: "POST",
                path: "/sts",
                query: "",
                headers: &hdrs,
                body: &sigv4_body,
            },
            AssumeRoleRequest {
                role_arn: "arn:gamja:iam::eng:role/hop2",
                role_session_name: "hop2-sess",
                duration_seconds: Some(300),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(
        chained.assumed_role_arn,
        "arn:gamja:sts::eng:assumed-role/hop2/hop2-sess"
    );
    let chained_sess = auth
        .signing_session(&chained.credentials.access_key_id)
        .await?
        .unwrap();
    let cp = chained_sess.authz_principal().unwrap();
    assert_eq!(cp.source_identity(), Some("ci-run-42"));
    assert_eq!(cp.tags().get("tenant_id").map(String::as_str), Some("acme"));
    assert!(!cp.tags().contains_key("dept"));
    assert!(chained_sess.allows("s3:GetObject", "arn:aws:s3:::data/acme/file")?);
    Ok(())
}

#[test]
fn bootstrap_yaml_idempotent_with_epoch_stamping() -> Result<()> {
    let tmp_path = std::env::temp_dir().join(format!(
        "gamja_authz_bootstrap_{}_{}.yaml",
        std::process::id(),
        model::time::now_ms()
    ));
    model::fs::atomic_write(
        &tmp_path,
        br#"
namespaces:
  - namespace: data
    display_name: Data
policies:
  - namespace: data
    name: ro
    policy_json:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Action: "s3:GetObject"
          Resource: "arn:aws:s3:::pub/*"
roles:
  - namespace: data
    name: reader
    trust_policy_json:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal: "*"
          Action: "sts:AssumeRoleWithWebIdentity"
    attached_policies:
      - ro
"#,
        None,
    )?;
    let mem = Arc::new(MemState::default());
    let store = AuthzStore::new(mem.clone(), mem, AuthzQuotas::default())?;
    let r1 = bootstrap_from_file(&store, &tmp_path)?;
    let r2 = bootstrap_from_file(&store, &tmp_path)?;
    let _ = std::fs::remove_file(&tmp_path);
    assert!(r1.epoch > 0);
    assert!(r2.epoch > r1.epoch);
    assert_eq!(store.namespace_count()?, 1);
    let _res: Option<ResourcePolicyRecord> = store.get_resource_policy("pub")?;
    Ok(())
}

#[tokio::test]
async fn http_authz_routes_crud_lint_pagination_actions_explain_and_capabilities() -> Result<()> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = l.local_addr()?;
    drop(l);
    let base = format!("http://{addr}");
    let mut cfg = crate::Config::new(&base)?;
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Strong-Admin-Pass-9876!".into()));
    let auth = Authority::new(Arc::new(MemState::default()), cfg).await?;
    let srv = auth.clone().serve(addr).await?;
    let cli = HttpClient::new(Default::default())?;

    let login = cli
        .send(
            HttpRequest::post(format!("{base}/auth/local/login"))
                .header("origin", &base)?
                .json(&json!({"username":"admin","password":"Strong-Admin-Pass-9876!"}))?,
        )
        .await?;
    assert_eq!(login.status, 200);
    let cookie = login.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let sess: Value = login.json()?;
    let csrf = sess["csrf_token"].as_str().unwrap().to_owned();

    // 1. Create namespace & check actions catalog.
    let ns_put = cli
        .send(
            HttpRequest::put(format!("{base}/auth/v1/authz/namespaces/finance"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({"display_name":"Finance"}))?,
        )
        .await?;
    assert_eq!(ns_put.status, 200);

    let actions = cli
        .send(HttpRequest::get(format!("{base}/auth/v1/authz/actions")).header("cookie", &cookie)?)
        .await?;
    assert_eq!(actions.status, 200);
    let act_json: Value = actions.json()?;
    assert!(!act_json["actions"].as_array().unwrap().is_empty());

    // 2. Policy `?validate=true` rejects invalid IAM action lint error with 400.
    let bad_pol = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/policies/finance/bad?validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({
                "policy_json": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect":"Allow","Action":"unknownsvc:DoThing","Resource":"*"}]
                }
            }))?,
        )
        .await?;
    assert_eq!(bad_pol.status, 400);

    // Valid policies + role.
    for p in ["p1", "p2"] {
        let r = cli
            .send(
                HttpRequest::put(format!("{base}/auth/v1/authz/policies/finance/{p}?validate=true"))
                    .header("origin", &base)?
                    .header("cookie", &cookie)?
                    .header("x-csrf-token", &csrf)?
                    .json(&json!({
                        "policy_json": {
                            "Version": "2012-10-17",
                            "Statement": [{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::ledger/*"}]
                        }
                    }))?,
            )
            .await?;
        assert_eq!(r.status, 200);
    }
    let page1: Value = cli
        .send(
            HttpRequest::get(format!(
                "{base}/auth/v1/authz/policies?namespace=finance&limit=1"
            ))
            .header("cookie", &cookie)?,
        )
        .await?
        .json()?;
    assert_eq!(page1["items"].as_array().unwrap().len(), 1);
    let cursor = page1["next_cursor"].as_str().unwrap();
    let page2: Value = cli
        .send(
            HttpRequest::get(format!(
                "{base}/auth/v1/authz/policies?namespace=finance&limit=1&cursor={cursor}"
            ))
            .header("cookie", &cookie)?,
        )
        .await?
        .json()?;
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);

    let role_put = cli
        .send(
            HttpRequest::put(format!("{base}/auth/v1/authz/roles/finance/auditor"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({
                    "trust_policy_json": trust_all_web(false),
                    "attached_policies": ["p1"],
                    "max_session_secs": 300
                }))?,
        )
        .await?;
    assert_eq!(role_put.status, 200);

    // 3. Explain + Capabilities.
    let exp_resp: Value = cli
        .send(
            HttpRequest::post(format!("{base}/auth/v1/authz/explain"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({
                    "role_arn": "arn:gamja:iam::finance:role/auditor",
                    "action": "s3:GetObject",
                    "resource": "arn:aws:s3:::ledger/q1.csv"
                }))?,
        )
        .await?
        .json()?;
    assert_eq!(exp_resp["decision"], json!("allow"));

    let caps_resp: Value = cli
        .send(
            HttpRequest::post(format!("{base}/auth/v1/authz/capabilities"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({
                    "role_arn": "arn:gamja:iam::finance:role/auditor",
                    "checks": [
                        {"action":"s3:GetObject","resource":"arn:aws:s3:::ledger/q1.csv"},
                        {"action":"s3:DeleteObject","resource":"arn:aws:s3:::ledger/q1.csv"}
                    ]
                }))?,
        )
        .await?
        .json()?;
    assert_eq!(caps_resp["results"][0]["decision"], json!("allow"));
    assert_eq!(
        caps_resp["results"][1]["decision"]["deny"],
        json!("implicit_deny")
    );

    srv.shutdown().await?;
    Ok(())
}
