#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
mod common;
#[path = "identity_flow/files.rs"]
mod files_http;
#[path = "identity_flow/registry.rs"]
mod registry_http;

use auth::{
    Authority, Config,
    authz::{ActorAuthority, UpsertRoleInput},
    oidc::JwtAlgorithm,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::{
    Http, MockIdp, NullConsole, form_body, loopback_cfg, mem_tables, now_secs, oidc_session,
    secret, seed_role, sign_eddsa, start_oidc,
};
use ed25519_dalek::SigningKey;
use model::{Error, Result};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const ORG: &str = "http://127.0.0.1:33333";

async fn serve(a: &Arc<Authority>) -> (auth::http::RunningServer, Http) {
    let s = a
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let h = Http::new(s.local_addr(), ORG);
    (s, h)
}
async fn sts_web(h: &Http, role: &str, tok: &str) -> transport::http_client::HttpResponse {
    h.send(
        transport::http_client::HttpRequest::post(format!("{}/sts", h.base))
            .header("content-type", "application/x-www-form-urlencoded")
            .unwrap()
            .body(form_body(&[
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", role),
                ("RoleSessionName", "http"),
                ("WebIdentityToken", tok),
                ("DurationSeconds", "900"),
            ])),
    )
    .await
}

#[tokio::test]
async fn cryptographic_oidc_pkce_sts_persistence_revocation_jwt_and_http() {
    let idp = MockIdp::start().await;
    let state = mem_tables();
    let auth = Authority::new(state.clone(), idp.config()).await.unwrap();
    idp.seed_role(&auth);
    let role = "arn:aws:iam::123456789012:role/storage";

    let (login, f) = start_oidc(&auth).await;
    *idp.st.flow.lock() = Some((f["nonce"].clone(), f["code_challenge"].clone()));
    assert!(
        auth.oidc_callback(&f["state"], "code", "wrong")
            .await
            .is_err()
    );
    let sess = auth
        .oidc_callback(&f["state"], "code", &login.pending_cookie)
        .await
        .unwrap();
    assert!(
        auth.oidc_callback(&f["state"], "code", &login.pending_cookie)
            .await
            .is_err()
    );

    let cred = auth
        .assume_role_with_web_identity(&idp.token(), role, "client", 900)
        .await
        .unwrap();
    let tok = Some(cred.session_token.as_str());
    for (t, act, res, ok) in [
        (tok, "s3:GetObject", "arn:aws:s3:::data/f", true),
        (None, "s3:GetObject", "arn:aws:s3:::data/f", false),
        (Some("wrong"), "s3:GetObject", "arn:aws:s3:::data/f", false),
        (tok, "s3:DeleteObject", "arn:aws:s3:::data/f", false),
        (tok, "s3:GetObject", "arn:aws:s3:::other/f", false),
    ] {
        assert_eq!(
            auth.authorize(&cred.access_key_id, t, act, res)
                .await
                .unwrap(),
            ok
        );
    }
    let restored = Authority::new(state, idp.config()).await.unwrap();
    let sig = restored.lookup(&cred.access_key_id).await.unwrap().unwrap();
    assert!(sig.secret_key == cred.secret_access_key && sig.principal == cred.principal);
    assert!(
        restored
            .revoke(&sess.cookie, "bad", &cred.access_key_id)
            .await
            .is_err()
    );
    restored
        .revoke(&sess.cookie, &sess.csrf_token, &cred.access_key_id)
        .await
        .unwrap();
    assert!(
        restored
            .lookup(&cred.access_key_id)
            .await
            .unwrap()
            .is_none()
    );

    let (srv, h) = serve(&restored).await;
    // Embedded POST /sts is permanently purged from Authority HTTP (`gamja-id` owns external STS).
    let sts = sts_web(&h, role, &idp.token()).await;
    assert_eq!(sts.status, 404);
    assert_eq!(
        h.post_st("/auth/admin/disable", None, json!({"disabled":true}))
            .await,
        401
    );
    srv.shutdown().await.unwrap();

    // JWT claim / key / HS256 / unmapped group / unknown kid spam rejections.
    let auth2 = Authority::new(mem_tables(), idp.config()).await.unwrap();
    auth2.verify_identity(&idp.token()).await.unwrap();
    for (k, v) in [
        ("iss", json!("https://wrong")),
        ("aud", json!("other")),
        ("exp", json!(now_secs() - 1)),
        ("iat", json!(now_secs() + 20)),
        ("nbf", json!(now_secs() + 20)),
        ("azp", json!("other")),
    ] {
        let mut c = idp.claims();
        c[k] = v;
        let t = sign_eddsa(&idp.key, "test-key", &c);
        assert!(auth2.verify_identity(&t).await.is_err());
    }
    let wrong_k = sign_eddsa(
        &SigningKey::from_bytes(&[42; 32]),
        "test-key",
        &idp.claims(),
    );
    assert!(auth2.verify_identity(&wrong_k).await.is_err());
    let mut hdr = jsonwebtoken::Header::new(JwtAlgorithm::HS256);
    hdr.kid = Some("test-key".into());
    let forged = jsonwebtoken::encode(
        &hdr,
        &idp.claims(),
        &jsonwebtoken::EncodingKey::from_secret(b"x").unwrap(),
    )
    .unwrap();
    assert!(auth2.verify_identity(&forged).await.is_err());
    let mut unauth = idp.claims();
    unauth["groups"] = json!(["visitors"]);
    let ut = sign_eddsa(&idp.key, "test-key", &unauth);
    assert!(
        auth2
            .assume_role_with_web_identity(&ut, role, "s", 900)
            .await
            .is_err()
    );
    assert!(
        auth2
            .assume_role_with_web_identity(
                &idp.token(),
                "arn:aws:iam::123456789012:role/other",
                "s",
                900
            )
            .await
            .is_err()
    );
    let before = idp.st.jh.load(Ordering::SeqCst);
    for _ in 0..8 {
        let rt = sign_eddsa(&idp.key, "random-kid", &idp.claims());
        assert!(auth2.verify_identity(&rt).await.is_err());
    }
    assert_eq!(
        (
            idp.st.jh.load(Ordering::SeqCst),
            auth2.jwks_cache_stats().await.0
        ),
        (before, 1)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_argon_reserve_rate_limit_origin_csrf_and_oidc_replay_revocation() {
    let state = mem_tables();
    let live = Arc::new(AtomicUsize::new(0));
    struct Lease(Arc<AtomicUsize>);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let mut cfg = loopback_cfg(ORG, Some("a-strong-bootstrap-password"));
    let lc = live.clone();
    cfg.ports.memory_reserve = Some(Arc::new(move |b| {
        assert!(b >= 19 << 20 && lc.fetch_add(1, Ordering::SeqCst) == 0);
        Ok(Box::new(Lease(lc.clone())))
    }));
    let boot = Authority::new(state.clone(), cfg).await.unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 0);
    let tid = state
        .ensure_table(&contracts::table::platform_specs::auth_sessions_spec())
        .unwrap();
    let item = state
        .tables()
        .get_item(&contracts::table::GetItemReq {
            table_id: tid,
            key: contracts::table::TableKey {
                pk: contracts::table::KeyScalar::String("meta".to_string()),
                sk: Some(contracts::table::KeyScalar::String("v1/admin".to_string())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap()
        .item
        .unwrap();
    let enc = match item.get("val") {
        Some(contracts::table::AttributeValue::B(b)) => String::from_utf8(b.clone()).unwrap(),
        other => panic!("unexpected val attr: {other:?}"),
    };
    assert!(enc.contains("argon2id") && !enc.contains("a-strong-bootstrap-password"));
    drop(boot);

    let auth = Authority::new(state.clone(), loopback_cfg(ORG, None))
        .await
        .unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    assert!(
        auth.local_login(ip, "someone", secret("a-strong-bootstrap-password"))
            .await
            .is_err()
    );
    let (srv, h) = serve(&auth).await;
    let lr = h
        .send(h.post(
            "/auth/local/login",
            None,
            json!({"username":"admin","password":"a-strong-bootstrap-password"}),
        ))
        .await;
    assert_eq!(lr.status, 200);
    let sc = lr.headers["set-cookie"].to_str().unwrap().to_owned();
    assert!(sc.contains("HttpOnly") && sc.contains("SameSite=Strict"));
    let sess: Value = lr.json().unwrap();
    let (ck, csrf) = (
        sess["cookie"].as_str().unwrap(),
        sess["csrf_token"].as_str().unwrap(),
    );
    assert_eq!(
        h.post_st(
            "/auth/admin/disable",
            Some((ck, "")),
            json!({"disabled":true})
        )
        .await,
        401
    );
    assert_eq!(
        h.post_st(
            "/auth/admin/disable",
            Some((ck, csrf)),
            json!({"disabled":true})
        )
        .await,
        204
    );
    let bad = h
        .send(
            transport::http_client::HttpRequest::post(format!("{}/sts", h.base))
                .header("content-type", "application/x-www-form-urlencoded")
                .unwrap()
                .body(form_body(&[
                    ("Action", "AssumeRoleWithWebIdentity"),
                    ("Version", "2011-06-15"),
                    ("Policy", "{}"),
                ])),
        )
        .await;
    assert_eq!(bad.status, 404);
    srv.shutdown().await.unwrap();

    let restored = Authority::new(state, loopback_cfg(ORG, Some("another-password")))
        .await
        .unwrap();
    assert!(restored.status().await.unwrap().local_admin_disabled);
    for _ in 0..5 {
        assert!(
            restored
                .local_login(ip, "admin", secret("another-password"))
                .await
                .is_err()
        );
    }
    assert!(matches!(
        restored
            .local_login(ip, "admin", secret("another-password"))
            .await,
        Err(Error::ResourceExhausted(_))
    ));

    // OIDC nonce mismatch, concurrent one-use callback, credential expiry prune, mapping disable revokes grants.
    let idp = MockIdp::start().await;
    let st = mem_tables();
    let auth = Authority::new(st.clone(), idp.config()).await.unwrap();
    idp.seed_role(&auth);
    let (s0, f0) = start_oidc(&auth).await;
    *idp.st.flow.lock() = Some(("wrong".into(), f0["code_challenge"].clone()));
    assert!(
        auth.oidc_callback(&f0["state"], "code", &s0.pending_cookie)
            .await
            .is_err()
    );
    let session_tid = st
        .ensure_table(&contracts::table::platform_specs::auth_sessions_spec())
        .unwrap();
    let sess_resp = st
        .tables()
        .query(&contracts::table::QueryReq {
            table_id: session_tid,
            index_name: None,
            key_condition: contracts::table::KeyCondition {
                expression: "pk = :pk".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: std::collections::BTreeMap::from([(
                    ":pk".into(),
                    contracts::table::AttributeValue::S("session".into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 128,
            exclusive_start_key: None,
        })
        .unwrap();
    assert!(sess_resp.items.is_empty());

    let (s1, f1) = start_oidc(&auth).await;
    *idp.st.flow.lock() = Some((f1["nonce"].clone(), f1["code_challenge"].clone()));
    let (a, b) = tokio::join!(
        auth.oidc_callback(&f1["state"], "code", &s1.pending_cookie),
        auth.oidc_callback(&f1["state"], "code", &s1.pending_cookie)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let session = a.or(b).unwrap();

    let role = "arn:aws:iam::123456789012:role/storage";
    let exp = auth
        .assume_role_with_web_identity(&idp.token(), role, "exp", 900)
        .await
        .unwrap();
    let k = format!("auth/v1/credential/{}", exp.access_key_id);
    let tid = st
        .ensure_table(&contracts::table::platform_specs::auth_sessions_spec())
        .unwrap();
    let key = contracts::table::TableKey {
        pk: contracts::table::KeyScalar::String("credential".to_string()),
        sk: Some(contracts::table::KeyScalar::String(
            exp.access_key_id.clone(),
        )),
    };
    let mut item = st
        .tables()
        .get_item(&contracts::table::GetItemReq {
            table_id: tid,
            key: key.clone(),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap()
        .item
        .unwrap();
    let raw = match item.get("val") {
        Some(contracts::table::AttributeValue::B(b)) => b.clone(),
        other => panic!("unexpected val attr: {other:?}"),
    };
    let mut rec: Value = serde_json::from_slice(&raw).unwrap();
    let expired = now_secs() - 1;
    rec["expires"] = json!(expired);
    let bytes = serde_json::to_vec(&rec).unwrap();
    let rev = model::ChunkId::from_bytes(&bytes).0.to_vec();
    item.insert(
        "val".to_string(),
        contracts::table::AttributeValue::B(bytes),
    );
    item.insert("rev".to_string(), contracts::table::AttributeValue::B(rev));
    item.insert(
        "ttl_secs".to_string(),
        contracts::table::AttributeValue::N(expired.to_string()),
    );
    st.tables()
        .put_item(&contracts::table::PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        })
        .unwrap();
    assert!(auth.lookup(&exp.access_key_id).await.unwrap().is_none());
    auth.prune_expired("credential", None, 1).await.unwrap();
    assert!(
        st.tables()
            .get_item(&contracts::table::GetItemReq {
                table_id: tid,
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })
            .unwrap()
            .item
            .is_none(),
        "expected {k} to be pruned"
    );

    let cred = auth
        .assume_role_with_web_identity(&idp.token(), role, "client", 900)
        .await
        .unwrap();
    let cur_role = auth
        .authz_store()
        .get_role("123456789012", "storage")
        .unwrap()
        .unwrap();
    auth.authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: cur_role.namespace,
                name: cur_role.name,
                description: cur_role.description,
                trust_policy_json: cur_role.trust_policy_json,
                attached_policies: cur_role.attached_policies,
                inline_policy_json: cur_role.inline_policy_json,
                permission_boundary: cur_role.permission_boundary,
                max_session_secs: cur_role.max_session_secs,
                allow_console_admin: cur_role.allow_console_admin,
                enabled: false,
            },
        )
        .unwrap();
    auth.bump_revocation_epoch().unwrap();
    assert!(
        auth.lookup(&cred.access_key_id).await.unwrap().is_none()
            && auth.console_session(&session.cookie).await.is_err()
    );
}

#[tokio::test]
async fn jwks_bounds_outage_503_recovery_and_nonblocking_cached_kid() {
    let idp = MockIdp::start().await;
    let orig = idp.st.jwks.lock().clone();
    assert!(
        Authority::new(mem_tables(), Config::new("http://example.com").unwrap())
            .await
            .is_err()
    );
    let mut bad_ttl = idp.config();
    bad_ttl.providers.oidc.as_mut().unwrap().cache_ttl = Duration::from_secs(7200);
    assert!(Authority::new(mem_tables(), bad_ttl).await.is_err());

    *idp.st.jwks.lock() = json!({"keys": vec![orig["keys"][0].clone(); 17]});
    let auth = Authority::new(mem_tables(), idp.config()).await.unwrap();
    assert!(
        auth.verify_identity(&idp.token()).await.is_err()
            && auth.jwks_cache_stats().await == (0, 0)
    );

    *idp.st.jwks.lock() = json!({"keys": []});
    let mut cfg = idp.config();
    cfg.providers.oidc.as_mut().unwrap().refresh_cooldown = Duration::from_millis(30);
    let auth = Authority::new(mem_tables(), cfg).await.unwrap();
    assert!(matches!(
        auth.verify_identity(&idp.token()).await,
        Err(Error::Backend(_))
    ));
    *idp.st.jwks.lock() = orig;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(auth.verify_identity(&idp.token()).await.is_ok());

    idp.st.fail.store(1, Ordering::SeqCst);
    let mut cfg = idp.config();
    cfg.providers.oidc.as_mut().unwrap().refresh_cooldown = Duration::from_millis(120);
    let auth = Authority::new(mem_tables(), cfg).await.unwrap();
    idp.seed_role(&auth);
    let (srv, h) = serve(&auth).await;
    let role = "arn:aws:iam::123456789012:role/storage";
    assert!(matches!(
        auth.assume_role_with_web_identity(&idp.token(), role, "http", 900)
            .await,
        Err(Error::Backend(_))
    ));
    assert!(matches!(
        auth.verify_identity(&idp.token()).await,
        Err(Error::Backend(_))
    ));
    assert!(matches!(
        auth.assume_role_with_web_identity(&idp.token(), role, "http", 900)
            .await,
        Err(Error::Backend(_))
    ));
    tokio::time::sleep(Duration::from_millis(150)).await;
    let ok_cred = auth
        .assume_role_with_web_identity(&idp.token(), role, "http", 900)
        .await
        .unwrap();
    assert!(ok_cred.access_key_id.starts_with("ASIA"));
    let mut inv = idp.claims();
    inv["aud"] = "wrong".into();
    let bad = sign_eddsa(&idp.key, "test-key", &inv);
    assert!(
        matches!(auth.verify_identity(&bad).await, Err(Error::Unauthorized))
            && matches!(
                auth.assume_role_with_web_identity(&bad, role, "http", 900)
                    .await,
                Err(Error::Unauthorized)
            )
    );
    assert_eq!(sts_web(&h, role, &idp.token()).await.status, 404);
    srv.shutdown().await.unwrap();
    auth.quiesce(Duration::from_secs(2)).await.unwrap();

    // Cached kid verifies promptly while unknown kid JWKS refresh sleeps.
    *idp.st.jwks.lock() = json!({"keys":[{"kty":"OKP","crv":"Ed25519","kid":"kid-known","alg":"EdDSA","use":"sig","x":URL_SAFE_NO_PAD.encode(idp.key.verifying_key().to_bytes())}]});
    let mut cfg = idp.config();
    cfg.providers.oidc.as_mut().unwrap().refresh_cooldown = Duration::from_millis(10);
    let auth = Authority::new(mem_tables(), cfg).await.unwrap();
    let (known, unknown) = (
        sign_eddsa(&idp.key, "kid-known", &idp.claims()),
        sign_eddsa(&idp.key, "kid-unknown", &idp.claims()),
    );
    assert_eq!(
        auth.verify_identity(&known).await.unwrap().subject,
        "person-stable"
    );
    tokio::time::sleep(Duration::from_millis(25)).await;
    idp.st.delay_ms.store(300, Ordering::SeqCst);
    let a2 = auth.clone();
    let ut = tokio::spawn(async move { a2.verify_identity(&unknown).await });
    tokio::time::timeout(Duration::from_secs(2), idp.st.started.notified())
        .await
        .unwrap();
    let t0 = Instant::now();
    assert_eq!(
        auth.verify_identity(&known).await.unwrap().subject,
        "person-stable"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(50)
            && matches!(ut.await.unwrap(), Err(Error::Unauthorized))
    );
    auth.quiesce(Duration::from_secs(2)).await.unwrap();
}

struct ScopedConsole(Arc<AtomicUsize>);
impl auth::http::console::ConsoleUi for ScopedConsole {
    fn asset(&self, _: &str) -> Option<auth::http::console::ConsoleAsset> {
        None
    }
    fn snapshot(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async {
            Ok(json!({"volume":{"id":"test-group"},"devices":[{"id":0,"path":"/v"},{"id":1,"path":"/h"}],"management":["restart"],"jobs":[{"detail":"h"}],"candidates":["/h"]}).to_string().into_bytes())
        })
    }
    fn command(
        &self,
        _: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + '_>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(b"{}".into()) })
    }
}
struct TestCatalog(Arc<AtomicUsize>, bool);
impl auth::user::Catalog for TestCatalog {
    fn buckets(&self) -> Vec<String> {
        vec!["data".into(), "private".into()]
    }
    fn list(
        &self,
        _: &str,
        pfx: &str,
        after: Option<&str>,
        lim: usize,
    ) -> Result<auth::user::Page> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let row = |key: String| auth::user::Entry {
            key,
            size: 4,
            modified_unix_seconds: None,
            version: None,
            content_hash: None,
        };
        if !self.1 {
            return Ok(auth::user::Page {
                objects: vec![row(format!("{pfx}file.bin"))],
                next_cursor: None,
            });
        }
        let mut ks: Vec<String> = [
            "docs/0000.txt",
            "docs/0001.txt",
            "docs0.txt",
            "hidden/p.csv",
            "last/z.txt",
            "other/file",
            "team/a_public.txt",
            "team/private/payroll.csv",
            "team/z.txt",
        ]
        .into_iter()
        .filter(|k| k.starts_with(pfx) && after.is_none_or(|a| *k > a))
        .take(lim + 1)
        .map(Into::into)
        .collect();
        let nc = (ks.len() > lim)
            .then(|| {
                ks.pop();
                ks.last().cloned()
            })
            .flatten();
        Ok(auth::user::Page {
            objects: ks.into_iter().map(row).collect(),
            next_cursor: nc,
        })
    }
}

#[tokio::test]
async fn oidc_catalog_rbac_cursor_sealing_folder_pagination_and_dynamic_admin_recheck() {
    let idp = MockIdp::start().await;

    // 1. Ordinary OIDC catalog + dynamic admin toggle.
    let mut cfg = idp.config();
    cfg.providers.bootstrap_admin_password = Some(secret("local-admin-only-test-password"));
    cfg.ports.console = Some(Arc::new(NullConsole));
    cfg.ports.user_catalog = Some(Arc::new(TestCatalog(Arc::new(AtomicUsize::new(0)), false)));
    let auth = Authority::new(mem_tables(), cfg).await.unwrap();
    seed_role(
        &auth,
        "123456789012",
        "storage",
        &json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": idp.issuer,
                        "gamja:claim/groups": ["operators"]
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::data"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"},{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*"}]}"#,
        false,
    );
    let sess = oidc_session(&idp, &auth).await;
    assert!(
        !sess.is_admin
            && auth
                .authorize_session(&sess.cookie, "s3:GetObject", "arn:aws:s3:::data/f")
                .await
                .unwrap()
            && !auth
                .authorize_session(&sess.cookie, "s3:DeleteObject", "arn:aws:s3:::data/f")
                .await
                .unwrap()
    );
    let (srv, h) = serve(&auth).await;
    let sc = Some(sess.cookie.as_str());
    let sp = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
    assert_eq!(
        h.get_json("/console/api/user/catalog", sc).await["buckets"],
        json!(["data"])
    );
    assert_eq!(
        h.get_json("/console/api/user/catalog?bucket=data&prefix=docs%2F", sc)
            .await["objects"][0]["key"],
        "docs/file.bin"
    );
    assert_eq!(
        h.get_st("/console/api/user/catalog?bucket=private", sc)
            .await,
        401
    );
    assert_eq!(
        h.get_st("/console/api/snapshot?is_admin=true", sc).await,
        401
    );
    assert_eq!(
        h.post_st(
            "/console/api/operations",
            sp,
            json!({"confirmation":"x","command":{"operation":"drain"}})
        )
        .await,
        401
    );
    for (ca, en, st) in [(true, true, 200), (false, true, 401), (false, false, 401)] {
        let cur = auth
            .authz_store()
            .get_role("123456789012", "storage")
            .unwrap()
            .unwrap();
        auth.authz_store()
            .upsert_role(
                &ActorAuthority::root(),
                UpsertRoleInput {
                    namespace: cur.namespace,
                    name: cur.name,
                    description: cur.description,
                    trust_policy_json: cur.trust_policy_json,
                    attached_policies: cur.attached_policies,
                    inline_policy_json: if ca {
                        Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#.into())
                    } else {
                        cur.inline_policy_json
                    },
                    permission_boundary: cur.permission_boundary,
                    max_session_secs: cur.max_session_secs,
                    allow_console_admin: ca,
                    enabled: en,
                },
            )
            .unwrap();
        if en {
            assert_eq!(h.get_st("/console/api/snapshot", sc).await, st);
        } else {
            assert!(auth.user_session(&sess.cookie).await.is_err());
        }
    }
    srv.shutdown().await.unwrap();

    // 2. Policy resource filtering, sealed cursors, folder mode binding, and restart policy re-eval.
    let (state, calls, cmds) = (
        mem_tables(),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    );
    let mk_cfg = || {
        let mut c = idp.config();
        c.ports.console = Some(Arc::new(ScopedConsole(cmds.clone())));
        c.ports.user_catalog = Some(Arc::new(TestCatalog(calls.clone(), true)));
        c
    };
    let auth = Authority::new(state.clone(), mk_cfg()).await.unwrap();
    let v_trust = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "gamja:issuer": idp.issuer,
                    "gamja:claim/groups": ["operators"]
                }
            }
        }]
    })
    .to_string();
    seed_role(
        &auth,
        "root",
        "v",
        &v_trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"cluster:Snapshot","Resource":"*"},{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::data"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"},{"Effect":"Deny","Action":"s3:GetObject","Resource":["arn:aws:s3:::data/team/private/*","arn:aws:s3:::data/hidden/*","arn:aws:s3:::data/other/*"]}]}"#,
        true,
    );
    let (sess, other) = (
        oidc_session(&idp, &auth).await,
        oidc_session(&idp, &auth).await,
    );
    let (srv, h) = serve(&auth).await;
    let sp = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
    let cat = "/console/api/user/catalog";
    let page = h
        .post_json(cat, sp, json!({"bucket":"data","prefix":"team/","limit":2}))
        .await;
    let cur = page["next_cursor"].as_str().unwrap();
    assert!(
        page["objects"][0]["key"] == "team/a_public.txt"
            && cur.starts_with("c1.")
            && !cur.contains("payroll")
    );
    assert_eq!(
        h.post_json(
            cat,
            sp,
            json!({"bucket":"data","prefix":"team/","limit":2,"after":cur})
        )
        .await["objects"][0]["key"],
        "team/z.txt"
    );

    let before = calls.load(Ordering::SeqCst);
    let mut tamp = cur.as_bytes().to_vec();
    tamp[20] = if tamp[20] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        h.post_st(cat, Some((&sess.cookie, "wrong")), json!({"bucket":"data"}))
            .await,
        401
    );
    assert_eq!(h.post_st(cat, sp, json!({"bucket":"private"})).await, 401);
    for bad in [
        json!({"bucket":"data","after":"raw"}),
        json!({"bucket":"data","prefix":"other/","after":cur}),
        json!({"bucket":"data","prefix":"team/","after":String::from_utf8(tamp).unwrap()}),
    ] {
        assert_eq!(h.post_st(cat, sp, bad).await, 400);
    }
    assert_eq!(
        h.post_st(
            cat,
            Some((&other.cookie, &other.csrf_token)),
            json!({"bucket":"data","prefix":"team/","after":cur})
        )
        .await,
        400
    );
    assert_eq!(calls.load(Ordering::SeqCst), before);

    // Folder pagination binds encrypted cursor to listing mode.
    let fp1 = h
        .post_json(cat, sp, json!({"bucket":"data","folders":true,"limit":1}))
        .await;
    let fcur = fp1["next_cursor"].as_str().unwrap();
    assert!(fp1["prefixes"] == json!(["docs/"]) && fp1["objects"] == json!([]));
    assert_eq!(
        h.post_st(
            cat,
            sp,
            json!({"bucket":"data","folders":false,"limit":1,"after":fcur})
        )
        .await,
        400
    );
    assert_eq!(
        h.post_json(
            cat,
            sp,
            json!({"bucket":"data","folders":true,"limit":1,"after":fcur})
        )
        .await["objects"][0]["key"],
        "docs0.txt"
    );

    let snap = h
        .get_json("/console/api/snapshot", Some(&sess.cookie))
        .await;
    assert!(snap["volume"]["id"] == "test-group" && snap["devices"].as_array().unwrap().len() == 2);
    assert_eq!(
        h.post_st(
            "/console/api/operations",
            sp,
            json!({"command":{"operation":"replace","device":0},"confirmation":"test-group"})
        )
        .await,
        401
    );
    assert!(
        cmds.load(Ordering::SeqCst) == 0 && h.get_st("/auth/rbac", Some(&sess.cookie)).await == 404
    );
    srv.shutdown().await.unwrap();

    seed_role(
        &auth,
        "root",
        "v",
        &v_trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::data"}]}"#,
        false,
    );
    let auth2 = Authority::new(state, mk_cfg()).await.unwrap();
    assert!(!auth2.user_session(&sess.cookie).await.unwrap().is_admin);
    let (srv2, h2) = serve(&auth2).await;
    assert_eq!(
        h2.post_st(
            cat,
            sp,
            json!({"bucket":"data","prefix":"team/","after":cur})
        )
        .await,
        400
    );
    srv2.shutdown().await.unwrap();
}
