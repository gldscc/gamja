use super::*;
use crate::{
    authz::{ActorAuthority, UpsertRoleInput},
    test_support::{CountingMemTable, loopback_cfg, mem_tables},
};
use contracts::security_shield::QuarantinedPrincipal;

#[tokio::test]
async fn role_access_context_enforces_authz_role_policies() {
    let store = mem_tables();
    let mut cfg = loopback_cfg();
    cfg.providers.oidc = Some(crate::OidcConfig::new("https://idp.example", "console"));
    let auth = Authority::new(store, cfg).await.unwrap();
    let actor = ActorAuthority::root();
    auth.authz_store()
        .upsert_namespace(
            &actor,
            crate::authz::UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap();
    auth.authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "reader".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/*"},{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/secret/*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();

    let id = Identity {
        provider: IdentityProvider::Oidc,
        issuer: "https://idp.example".into(),
        subject: "bob".into(),
        ..Default::default()
    };
    let (access, _) = auth
        .role_access_context("arn:gamja:iam::root:role/reader", id.clone())
        .await
        .unwrap();
    assert!(!access.is_admin);
    assert!(access.allows("s3:GetObject", "arn:aws:s3:::shared/public.txt"));
    assert!(!access.allows("s3:GetObject", "arn:aws:s3:::shared/secret/key.txt"));
    assert!(!access.allows("s3:PutObject", "arn:aws:s3:::shared/public.txt"));
    assert!(!access.allows("s3:GetObject", "arn:aws:s3:::other/public.txt"));
    assert!(
        auth.role_access_context("arn:gamja:iam::root:role/missing", id)
            .await
            .is_err()
    );
}

struct DummyWebDavService;

impl crate::webdav::Service for DummyWebDavService {
    fn handle(
        &self,
        _request: hyper::Request<hyper::body::Incoming>,
        _context: crate::webdav::Context,
    ) -> crate::webdav::Work {
        Box::pin(async { Err(Error::NotFound) })
    }

    fn quiesce(
        &self,
        _timeout: std::time::Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}

async fn setup_counting_authority() -> (
    Arc<Authority>,
    Arc<CountingMemTable>,
    ConsoleSession,
    ConsoleSession,
) {
    let table = Arc::new(CountingMemTable::default());
    let mut cfg = loopback_cfg();
    cfg.ports.webdav = Some(Arc::new(DummyWebDavService));
    cfg.providers.oidc = Some(crate::OidcConfig::new("https://idp.example", "console"));
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    let auth = Authority::new(table.into_client(), cfg).await.unwrap();
    let actor = ActorAuthority::root();
    auth.authz_store()
        .upsert_namespace(
            &actor,
            crate::authz::UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap();
    auth.authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "reader".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    let admin_sess = auth.create_session(Principal::LocalAdmin).await.unwrap();
    let ext_sess = auth
        .create_session(Principal::External {
            identity: Box::new(Identity {
                provider: IdentityProvider::Oidc,
                issuer: "https://idp.example".into(),
                subject: "bob".into(),
                ..Default::default()
            }),
            role_arn: "arn:gamja:iam::root:role/reader".into(),
        })
        .await
        .unwrap();
    (auth, table, admin_sess, ext_sess)
}

fn dav_cred_req() -> hyper::Request<http_body_util::Full<bytes::Bytes>> {
    hyper::Request::builder()
        .method("POST")
        .uri("/auth/dav/credentials")
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap()
}

#[tokio::test]
async fn cookie_credential_issuance_and_console_session_resolve_once() {
    let (auth, table, admin_sess, ext_sess) = setup_counting_authority().await;

    // 1. User STS issuance with external cookie session: 1 session lookup, 1 role lookup.
    table.reset_read_counts();
    let ext_sts = auth
        .issue_user_sts(crate::sts::IssueUserStsRequest {
            cookie: &ext_sess.cookie,
            csrf: &ext_sess.csrf_token,
            duration_seconds: 900,
            scope: crate::sts::UserStsScope::S3,
            role_session_name: None,
        })
        .await
        .unwrap();
    assert_eq!(ext_sts.scope, "s3");
    assert_eq!(table.get_calls_matching("\"session\""), 1);
    assert_eq!(table.get_calls_matching("role/reader"), 1);

    // 2. User STS issuance with local admin cookie session: 1 session lookup, 1 admin lookup.
    table.reset_read_counts();
    auth.issue_user_sts(crate::sts::IssueUserStsRequest {
        cookie: &admin_sess.cookie,
        csrf: &admin_sess.csrf_token,
        duration_seconds: 900,
        scope: crate::sts::UserStsScope::All,
        role_session_name: None,
    })
    .await
    .unwrap();
    assert_eq!(table.get_calls_matching("\"session\""), 1);
    assert_eq!(table.get_calls_matching("v1/admin"), 1);

    // 3. WebDAV credential issuance with external cookie: 1 session lookup, 1 role lookup.
    table.reset_read_counts();
    let resp = auth
        .dav_credentials_response(dav_cred_req(), &ext_sess.cookie, &ext_sess.csrf_token)
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(table.get_calls_matching("\"session\""), 1);
    assert_eq!(table.get_calls_matching("role/reader"), 1);

    // 4. WebDAV credential issuance with local admin cookie: 1 session lookup, 1 admin lookup.
    table.reset_read_counts();
    let resp = auth
        .dav_credentials_response(dav_cred_req(), &admin_sess.cookie, &admin_sess.csrf_token)
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(table.get_calls_matching("\"session\""), 1);
    assert_eq!(table.get_calls_matching("v1/admin"), 1);

    // 5. Console session check: 1 session lookup, 1 admin lookup; denies non-admin once.
    table.reset_read_counts();
    let described = auth.console_session(&admin_sess.cookie).await.unwrap();
    assert!(described.is_admin);
    assert_eq!(table.get_calls_matching("\"session\""), 1);
    assert_eq!(table.get_calls_matching("v1/admin"), 1);

    table.reset_read_counts();
    assert!(matches!(
        auth.console_session(&ext_sess.cookie).await,
        Err(Error::Unauthorized)
    ));
    assert_eq!(table.get_calls_matching("\"session\""), 1);
    assert_eq!(table.get_calls_matching("role/reader"), 1);

    // 6. Quarantined principal is denied across write and credential issuance paths.
    auth.quarantine_principal(QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: "bob".into(),
            reason: "test quarantine".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-1".into(),
        quarantined_at_ms: 1_000,
        quarantined_by: "admin".into(),
    })
    .unwrap();
    table.reset_read_counts();
    let denied_kind = contracts::QuarantineSet::denied_error().kind();
    assert_eq!(
        auth.verify_session_write(&ext_sess.cookie, &ext_sess.csrf_token)
            .await
            .unwrap_err()
            .kind(),
        denied_kind
    );
    assert_eq!(
        auth.issue_user_sts(crate::sts::IssueUserStsRequest {
            cookie: &ext_sess.cookie,
            csrf: &ext_sess.csrf_token,
            duration_seconds: 900,
            scope: crate::sts::UserStsScope::S3,
            role_session_name: None,
        })
        .await
        .err()
        .expect("quarantined user STS must be denied")
        .kind(),
        denied_kind
    );
    assert_eq!(
        auth.dav_credentials_response(dav_cred_req(), &ext_sess.cookie, &ext_sess.csrf_token)
            .await
            .unwrap_err()
            .kind(),
        denied_kind
    );
    assert_eq!(table.get_calls_matching("\"session\""), 3);
    assert_eq!(table.get_calls_matching("role/reader"), 3);
}

#[tokio::test]
async fn canonical_csrf_predicate_covers_all_cookie_auth_entry_points() {
    let (auth, table, admin_sess, _ext_sess) = setup_counting_authority().await;

    for bad_csrf in ["wrong-csrf", ""] {
        table.reset_read_counts();
        assert!(matches!(
            auth.session_access(&admin_sess.cookie, Some(bad_csrf))
                .await,
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            auth.session_access_with_context(&admin_sess.cookie, Some(bad_csrf))
                .await,
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            auth.authorize_privileged_action(
                &admin_sess.cookie,
                Some(bad_csrf),
                "cluster:Snapshot",
                "*"
            )
            .await,
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            auth.verify_session_write(&admin_sess.cookie, bad_csrf)
                .await,
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            auth.issue_user_sts(crate::sts::IssueUserStsRequest {
                cookie: &admin_sess.cookie,
                csrf: bad_csrf,
                duration_seconds: 900,
                scope: crate::sts::UserStsScope::All,
                role_session_name: None,
            })
            .await,
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            auth.dav_credentials_response(dav_cred_req(), &admin_sess.cookie, bad_csrf)
                .await,
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            auth.authorize_authz_route_authenticated(&admin_sess.cookie, Some(bad_csrf))
                .await,
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            auth.logout(&admin_sess.cookie, bad_csrf).await,
            Err(Error::Unauthorized)
        ));
        assert_eq!(table.get_calls_matching("\"session\""), 8);
        assert_eq!(table.get_calls_matching("v1/admin"), 0);
    }

    // Valid CSRF and read-only None CSRF succeed; logout invalidates the session.
    assert!(
        auth.session_access(&admin_sess.cookie, Some(&admin_sess.csrf_token))
            .await
            .is_ok()
    );
    assert!(
        auth.session_access_with_context(&admin_sess.cookie, None)
            .await
            .is_ok()
    );
    assert!(
        auth.authorize_privileged_action(
            &admin_sess.cookie,
            Some(&admin_sess.csrf_token),
            "cluster:Snapshot",
            "*"
        )
        .await
        .is_ok()
    );
    assert!(
        auth.verify_session_write(&admin_sess.cookie, &admin_sess.csrf_token)
            .await
            .is_ok()
    );
    assert!(
        auth.authorize_authz_route_authenticated(&admin_sess.cookie, Some(&admin_sess.csrf_token))
            .await
            .is_ok()
    );
    auth.logout(&admin_sess.cookie, &admin_sess.csrf_token)
        .await
        .unwrap();
    assert!(matches!(
        auth.session_access(&admin_sess.cookie, None).await,
        Err(Error::Unauthorized)
    ));
}
