use super::*;
use crate::{
    Authority, Config, Mapping, OidcConfig,
    identity::{Identity, IdentityProvider},
    rbac::{Policy as RbacPolicy, Settings as RbacSettings},
    session::Principal,
    sigv4::{SigV4Credentials, SigV4Request, SigV4Verifier, sha256_hex, sign_v4},
};
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore, StateValue,
    security_shield::QuarantinedPrincipal,
};
use model::{ChunkId, Error, MutexExt, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

#[derive(Default)]
struct CountingStore {
    data: Mutex<BTreeMap<String, Vec<u8>>>,
    read_inline_calls: AtomicU64,
}

impl StateStore for CountingStore {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self
            .data
            .lock_or_recover()
            .get(key)
            .cloned()
            .map(Into::into))
    }

    fn read_inline(&self, visit: &mut contracts::state::RecordVisit<'_>) -> Result<()> {
        self.read_inline_calls.fetch_add(1, Ordering::AcqRel);
        visit(&|k| self.load(k))
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.data
            .lock_or_recover()
            .insert(key.to_owned(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.data.lock_or_recover().remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let data = self.data.lock_or_recover();
        let mut keys: Vec<_> = data
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect();
        let next_cursor = if keys.len() > limit {
            keys.pop();
            keys.last().cloned()
        } else {
            None
        };
        Ok(StatePage { keys, next_cursor })
    }

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut data = self.data.lock_or_recover();
        for change in changes {
            let current = data.get(&change.key);
            let ok = match change.condition {
                StateCondition::Any => true,
                StateCondition::Missing => current.is_none(),
                StateCondition::Revision(rev) => {
                    current.is_some_and(|val| ChunkId::from_bytes(val) == rev)
                }
            };
            if !ok {
                return Err(Error::Conflict("CAS".into()));
            }
        }
        for change in changes {
            match &change.value {
                Some(v) => {
                    data.insert(change.key.clone(), v.clone());
                }
                None => {
                    data.remove(&change.key);
                }
            }
        }
        Ok(())
    }
}

const TEST_ORIGIN: &str = "http://127.0.0.1:34444";
const TEST_ISSUER: &str = "https://idp.sa.example.test";
const TEST_ROLE: &str = "arn:aws:iam::123456789012:role/sa-worker";

fn external_identity(subject: &str, group: &str) -> Identity {
    Identity {
        provider: IdentityProvider::Oidc,
        issuer: TEST_ISSUER.to_owned(),
        subject: subject.to_owned(),
        groups: vec![group.to_owned()],
        ..Identity::default()
    }
}

fn test_mapping(policy_json: &str) -> Mapping {
    Mapping {
        role_arn: TEST_ROLE.to_owned(),
        issuer: TEST_ISSUER.to_owned(),
        subjects_any: vec!["alice".to_owned()],
        groups_any: Vec::new(),
        roles_any: Vec::new(),
        trusted_principals: Vec::new(),
        external_id: None,
        allow_any_authenticated: false,
        console_admin: false,
        enabled: true,
        policy_json: policy_json.to_owned(),
    }
}

async fn test_authority(
    store: Arc<CountingStore>,
    max_service_accounts: u64,
    rbac_csv: Option<&str>,
    mapping: Option<Mapping>,
) -> Result<Arc<Authority>> {
    let mut config = Config::new(TEST_ORIGIN)?;
    config.allow_insecure_loopback = true;
    config.oidc = Some(OidcConfig::new(TEST_ISSUER, "console"));
    config.bootstrap_admin_password = Some(zeroize::Zeroizing::new(
        "Admin-Service-Pass-123!".to_owned(),
    ));
    config.max_service_accounts = max_service_accounts;
    if let Some(csv) = rbac_csv {
        config.rbac = Some(Arc::new(RbacPolicy::new(RbacSettings {
            scopes: vec!["groups".to_owned()],
            default_role: None,
            policy_csv: csv.to_owned(),
        })?));
    }
    if let Some(m) = mapping {
        config.initial_mappings = vec![m];
    }
    Authority::new(store, config).await
}

fn cookie_pair(set_cookie: &str) -> &str {
    set_cookie.split(';').next().unwrap_or("")
}

#[test]
fn key_format_secret_redaction_and_config_bounds() -> Result<()> {
    let key = generate_access_key()?;
    assert_eq!(key.len(), 36);
    assert!(key.starts_with("GJSA"));
    assert!(is_service_account_key(&key));
    assert!(
        key[4..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
    );

    assert!(!is_service_account_key(
        "GJAS0123456789ABCDEF0123456789ABCDEF"
    ));
    assert!(!is_service_account_key(
        "GJSA0123456789abcdef0123456789abcdef"
    ));
    assert!(!is_service_account_key("GJSA0123"));
    assert!(!is_service_account_key(
        "GJSA0123456789ABCDEF0123456789ABCDEG"
    ));

    let created = ServiceAccountCreated {
        access_key: key.clone(),
        secret_access_key: "super-plaintext-secret-value".to_owned(),
        name: "ci-worker".to_owned(),
        description: "test".to_owned(),
        owner_subject: "alice".to_owned(),
        owner_provider: IdentityProvider::Oidc,
        owner_issuer: TEST_ISSUER.to_owned(),
        role_arn: None,
        policy_json: None,
        created_at: 100,
        expires_at: None,
        disabled: false,
        revoked: false,
    };
    let debug_created = format!("{created:?}");
    assert!(!debug_created.contains("super-plaintext-secret-value"));
    assert!(debug_created.contains("[REDACTED]"));

    let record = ServiceAccountRecord {
        access_key: key,
        name: "ci-worker".to_owned(),
        description: "test".to_owned(),
        owner_subject: "alice".to_owned(),
        owner_identity: external_identity("alice", "devs"),
        role_arn: None,
        policy_json: None,
        secret_salt: [0xAB; 16],
        created_at: 100,
        expires_at: None,
        disabled: false,
        revoked: false,
    };
    let debug_record = format!("{record:?}");
    assert!(!debug_record.contains("171"));
    assert!(debug_record.contains("[REDACTED]"));

    let mut cfg = Config::new("https://auth.example.test")?;
    assert_eq!(cfg.max_service_accounts, 2048);
    assert!(cfg.validate().is_ok());
    cfg.max_service_accounts = 0;
    assert!(cfg.validate().is_err());
    cfg.max_service_accounts = 65537;
    assert!(cfg.validate().is_err());
    Ok(())
}

#[tokio::test]
async fn crud_http_lifecycle_secret_omission_owner_isolation_and_bounds() -> Result<()> {
    let store = Arc::new(CountingStore::default());
    let rbac_csv = "\
        g, groups:devs, role:dev\n\
        g, groups:viewers, role:viewer\n\
        p, role:dev, credentials, create, *, allow\n\
        p, role:dev, objects, get, dev-bucket/*, allow\n\
        p, role:viewer, buckets, get, public, allow";
    let authority = test_authority(store, 2, Some(rbac_csv), None).await?;
    let server = Arc::clone(&authority)
        .serve("127.0.0.1:0".parse().unwrap())
        .await?;
    let base = format!("http://{}", server.local_addr());
    let client = reqwest::Client::new();

    // LocalAdmin login over HTTP for admin verification.
    let login_res = client
        .post(format!("{base}/auth/local/login"))
        .header("origin", TEST_ORIGIN)
        .json(&json!({"username": "admin", "password": "Admin-Service-Pass-123!"}))
        .send()
        .await
        .unwrap();
    assert_eq!(login_res.status(), 200);
    let admin_cookie = cookie_pair(
        login_res
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .to_owned();
    let admin_json: Value = login_res.json().await.unwrap();
    let admin_csrf = admin_json["csrf_token"].as_str().unwrap().to_owned();

    let alice_session = authority
        .create_session(Principal::External {
            identity: external_identity("alice", "devs"),
            role_arn: "oidc:rbac".into(),
        })
        .await?;
    let carol_session = authority
        .create_session(Principal::External {
            identity: external_identity("carol", "devs"),
            role_arn: "oidc:rbac".into(),
        })
        .await?;
    let viewer_session = authority
        .create_session(Principal::External {
            identity: external_identity("bob", "viewers"),
            role_arn: "oidc:rbac".into(),
        })
        .await?;

    // Unauthenticated / missing CSRF / missing Origin rejected.
    let unauth = client
        .post(format!("{base}/auth/service-accounts"))
        .header("origin", TEST_ORIGIN)
        .json(&json!({"name": "unauth"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    let no_csrf = client
        .post(format!("{base}/auth/service-accounts"))
        .header("origin", TEST_ORIGIN)
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .json(&json!({"name": "no-csrf"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), 401);

    let no_origin = client
        .post(format!("{base}/auth/service-accounts"))
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .header("x-csrf-token", &alice_session.csrf_token)
        .json(&json!({"name": "no-origin"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_origin.status(), 401);

    // Caller without `credentials:create` RBAC denied.
    let viewer_denied = client
        .post(format!("{base}/auth/service-accounts"))
        .header("origin", TEST_ORIGIN)
        .header("cookie", format!("gamja_session={}", viewer_session.cookie))
        .header("x-csrf-token", &viewer_session.csrf_token)
        .json(&json!({"name": "viewer-sa"}))
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_denied.status(), 401);

    // Strict input bounds: name, description, policy scope/size, and past expires_at.
    for bad_body in [
        json!({"name": ""}),
        json!({"name": "a".repeat(65)}),
        json!({"name": "bad\nname"}),
        json!({"name": "ok", "description": "d".repeat(513)}),
        json!({"name": "ok", "description": "bad\x07desc"}),
        json!({"name": "ok", "expires_at": crate::now()? - 1}),
        json!({
            "name": "ok",
            "policy_json": r#"{"Statement":[{"Effect":"Allow","Action":"ec2:*","Resource":"*"}]}"#,
        }),
        json!({
            "name": "ok",
            "policy_json": format!(
                r#"{{"Statement":[{{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/{}"}}]}}"#,
                "x".repeat(16 * 1024)
            ),
        }),
    ] {
        let res = client
            .post(format!("{base}/auth/service-accounts"))
            .header("origin", TEST_ORIGIN)
            .header("cookie", format!("gamja_session={}", alice_session.cookie))
            .header("x-csrf-token", &alice_session.csrf_token)
            .json(&bad_body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400, "expected 400 for {bad_body}");
    }

    // Alice creates SA 1 -> 201 Created, one-time secret returned, Cache-Control: no-store.
    let create_res = client
        .post(format!("{base}/auth/service-accounts"))
        .header("origin", TEST_ORIGIN)
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .header("x-csrf-token", &alice_session.csrf_token)
        .json(&json!({
            "name": "etl-reader",
            "description": "Nightly ETL reader",
            "policy_json": r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::dev-bucket/*"}]}"#,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status(), 201);
    assert_eq!(
        create_res
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let alice_created: Value = create_res.json().await.unwrap();
    let alice_ak = alice_created["access_key"].as_str().unwrap().to_owned();
    assert!(is_service_account_key(&alice_ak));
    assert!(
        !alice_created["secret_access_key"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    assert_eq!(alice_created["owner_subject"], "alice");
    assert!(!alice_created["disabled"].as_bool().unwrap());
    assert!(!alice_created["revoked"].as_bool().unwrap());

    // Carol creates SA 2 (hitting max_service_accounts = 2).
    let carol_create = client
        .post(format!("{base}/auth/service-accounts"))
        .header("origin", TEST_ORIGIN)
        .header("cookie", format!("gamja_session={}", carol_session.cookie))
        .header("x-csrf-token", &carol_session.csrf_token)
        .json(&json!({"name": "carol-job"}))
        .send()
        .await
        .unwrap();
    assert_eq!(carol_create.status(), 201);
    let carol_created: Value = carol_create.json().await.unwrap();
    let carol_ak = carol_created["access_key"].as_str().unwrap().to_owned();

    // 3rd creation fails against max_service_accounts = 2 (429 ResourceExhausted).
    let cap_res = client
        .post(format!("{base}/auth/service-accounts"))
        .header("origin", TEST_ORIGIN)
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .header("x-csrf-token", &alice_session.csrf_token)
        .json(&json!({"name": "over-cap"}))
        .send()
        .await
        .unwrap();
    assert_eq!(cap_res.status(), 429);

    // GET list: Alice sees only Alice's SA; Carol sees only Carol's; Admin sees both; NEVER exposes secrets!
    let alice_list: Value = client
        .get(format!("{base}/auth/service-accounts"))
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_items = alice_list["service_accounts"].as_array().unwrap();
    assert_eq!(alice_items.len(), 1);
    assert_eq!(alice_items[0]["access_key"], alice_ak);
    assert!(alice_items[0].get("secret_access_key").is_none());
    assert!(alice_items[0].get("secret_salt").is_none());

    let carol_list: Value = client
        .get(format!("{base}/auth/service-accounts"))
        .header("cookie", format!("gamja_session={}", carol_session.cookie))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let carol_items = carol_list["service_accounts"].as_array().unwrap();
    assert_eq!(carol_items.len(), 1);
    assert_eq!(carol_items[0]["access_key"], carol_ak);

    let admin_list: Value = client
        .get(format!("{base}/auth/service-accounts"))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_items = admin_list["service_accounts"].as_array().unwrap();
    assert_eq!(admin_items.len(), 2);
    for item in admin_items {
        assert!(item.get("secret_access_key").is_none());
        assert!(item.get("secret_salt").is_none());
    }

    // Owner isolation on GET / PATCH / DELETE.
    let cross_get = client
        .get(format!("{base}/auth/service-accounts/{carol_ak}"))
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_get.status(), 401);

    let cross_patch = client
        .patch(format!("{base}/auth/service-accounts/{carol_ak}"))
        .header("origin", TEST_ORIGIN)
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .header("x-csrf-token", &alice_session.csrf_token)
        .json(&json!({"disabled": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_patch.status(), 401);

    let cross_delete = client
        .delete(format!("{base}/auth/service-accounts/{carol_ak}"))
        .header("origin", TEST_ORIGIN)
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .header("x-csrf-token", &alice_session.csrf_token)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_delete.status(), 401);

    // PATCH without Origin header is also blocked.
    let patch_no_origin = client
        .patch(format!("{base}/auth/service-accounts/{alice_ak}"))
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .header("x-csrf-token", &alice_session.csrf_token)
        .json(&json!({"disabled": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_no_origin.status(), 401);

    // Alice updates description, expires_at, disabled via HTTP PATCH, then clears expires_at/policy_json.
    let future_exp = crate::now()? + 3600;
    let alice_patch: Value = client
        .patch(format!("{base}/auth/service-accounts/{alice_ak}"))
        .header("origin", TEST_ORIGIN)
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .header("x-csrf-token", &alice_session.csrf_token)
        .json(&json!({
            "description": "paused ETL",
            "expires_at": future_exp,
            "disabled": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_patch["description"], "paused ETL");
    assert_eq!(alice_patch["expires_at"], future_exp);
    assert_eq!(alice_patch["disabled"], true);
    assert!(alice_patch.get("secret_access_key").is_none());

    let alice_clear: Value = client
        .patch(format!("{base}/auth/service-accounts/{alice_ak}"))
        .header("origin", TEST_ORIGIN)
        .header("cookie", format!("gamja_session={}", alice_session.cookie))
        .header("x-csrf-token", &alice_session.csrf_token)
        .json(&json!({
            "expires_at": null,
            "policy_json": null,
            "disabled": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(alice_clear["expires_at"].is_null());
    assert!(alice_clear["policy_json"].is_null());
    assert_eq!(alice_clear["disabled"], false);

    // Admin can DELETE Carol's SA; Carol's GET confirms `revoked: true`.
    let admin_del = client
        .delete(format!("{base}/auth/service-accounts/{carol_ak}"))
        .header("origin", TEST_ORIGIN)
        .header("cookie", &admin_cookie)
        .header("x-csrf-token", &admin_csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_del.status(), 204);

    let carol_get: Value = client
        .get(format!("{base}/auth/service-accounts/{carol_ak}"))
        .header("cookie", format!("gamja_session={}", carol_session.cookie))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(carol_get["revoked"], true);

    server.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn sigv4_multi_service_policy_narrowing_and_role_intersection() -> Result<()> {
    let store = Arc::new(CountingStore::default());
    let mapping = test_mapping(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::finance/*"}]}"#,
    );
    let rbac_csv = "\
        g, groups:devs, role:dev\n\
        p, role:dev, credentials, create, *, allow\n\
        p, role:dev, objects, get, finance/*, allow\n\
        p, role:dev, objects, put, finance/*, allow";
    let authority = test_authority(store, 64, Some(rbac_csv), Some(mapping)).await?;

    let admin_session = authority.create_session(Principal::LocalAdmin).await?;
    let alice_session = authority
        .create_session(Principal::External {
            identity: external_identity("alice", "devs"),
            role_arn: "oidc:rbac".into(),
        })
        .await?;

    // 1. Admin creates MultiService SA (S3 + DynamoDB + GamjaVector + explicit Deny).
    let multi_policy = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "dynamodb:GetItem", "gamjavector:Query"],
                "Resource": [
                    "arn:aws:s3:::data/*",
                    "arn:aws:dynamodb:*:*:table/orders",
                    "arn:aws:gamjavector:*:*:index/docs"
                ]
            },
            {
                "Effect": "Deny",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::data/secret/*"
            }
        ]
    }"#;
    let multi_sa = authority
        .create_service_account(
            &admin_session.cookie,
            &admin_session.csrf_token,
            CreateServiceAccountRequest {
                name: "multi-svc".into(),
                description: "multi-service workload".into(),
                role_arn: None,
                policy_json: Some(multi_policy.into()),
                expires_at: None,
            },
        )
        .await?;

    // Verify SigV4 signing across s3, dynamodb, and gamjavector using `GJSA` + returned secret!
    let signing_session = authority
        .signing_session(&multi_sa.access_key)
        .await?
        .unwrap();
    assert!(signing_session.credential.session_token.is_none());
    assert_eq!(
        signing_session.credential.principal,
        format!("sa:{}", multi_sa.access_key)
    );
    assert_eq!(
        signing_session.credential.secret_key,
        multi_sa.secret_access_key
    );

    let now_secs = crate::now()?;
    let amz_date = crate::http::iso8601(now_secs).replace(['-', ':'], "");
    let payload = b"{\"TableName\":\"orders\"}";
    let payload_hash = sha256_hex(payload);

    for service in ["s3", "dynamodb", "gamjavector"] {
        let auth_header = sign_v4(
            SigV4Credentials {
                access_key: &multi_sa.access_key,
                secret_key: &multi_sa.secret_access_key,
                region: "us-east-1",
                service,
            },
            "POST",
            "/",
            "",
            &[
                ("host", "gamja.local"),
                ("x-amz-content-sha256", &payload_hash),
                ("x-amz-date", &amz_date),
            ],
            &amz_date,
            &payload_hash,
        );
        let mut headers = http::HeaderMap::new();
        headers.insert("host", http::HeaderValue::from_static("gamja.local"));
        headers.insert(
            "x-amz-content-sha256",
            http::HeaderValue::from_str(&payload_hash).unwrap(),
        );
        headers.insert(
            "x-amz-date",
            http::HeaderValue::from_str(&amz_date).unwrap(),
        );
        headers.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&auth_header).unwrap(),
        );

        let verifier = SigV4Verifier::new("us-east-1", &[service], 300);
        let validated = verifier
            .parse_and_validate_at(
                SigV4Request {
                    method: "POST",
                    path: "/",
                    query: "",
                    headers: &headers,
                    body: payload,
                },
                now_secs,
            )
            .unwrap();
        assert_eq!(validated.access_key(), multi_sa.access_key);
        assert!(
            validated
                .verify_signature(&signing_session.credential.secret_key)
                .is_ok()
        );
        assert!(validated.verify_signature("wrong-secret").is_err());
    }

    assert!(signing_session.allows("s3:GetObject", "arn:aws:s3:::data/public.csv")?);
    assert!(!signing_session.allows("s3:GetObject", "arn:aws:s3:::data/secret/key.txt")?);
    assert!(!signing_session.allows("s3:PutObject", "arn:aws:s3:::data/public.csv")?);
    assert!(signing_session.allows(
        "dynamodb:GetItem",
        "arn:aws:dynamodb:us-east-1:0:table/orders"
    )?);
    assert!(!signing_session.allows(
        "dynamodb:DeleteItem",
        "arn:aws:dynamodb:us-east-1:0:table/orders"
    )?);
    assert!(signing_session.allows(
        "gamjavector:Query",
        "arn:aws:gamjavector:us-east-1:0:index/docs"
    )?);

    // 2. Narrowing intersection: `role_arn` mapping + `policy_json` + `rbac::Policy`.
    let narrowed_sa = authority
        .create_service_account(
            &alice_session.cookie,
            &alice_session.csrf_token,
            CreateServiceAccountRequest {
                name: "narrowed".into(),
                description: "narrowed from finance role".into(),
                role_arn: Some(TEST_ROLE.into()),
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/reports/*"}]}"#.into(),
                ),
                expires_at: None,
            },
        )
        .await?;
    let narrowed_session = authority
        .signing_session(&narrowed_sa.access_key)
        .await?
        .unwrap();
    assert!(narrowed_session.allows("s3:GetObject", "arn:aws:s3:::finance/reports/q1.csv")?);
    // Mapping allows PutObject and other finance/* paths, but inline policy_json narrows them away.
    assert!(!narrowed_session.allows("s3:PutObject", "arn:aws:s3:::finance/reports/q1.csv")?);
    assert!(!narrowed_session.allows("s3:GetObject", "arn:aws:s3:::finance/other/q1.csv")?);

    // 3. Non-escalation: broad inline policy cannot exceed Mapping or RBAC permissions.
    let broad_sa = authority
        .create_service_account(
            &alice_session.cookie,
            &alice_session.csrf_token,
            CreateServiceAccountRequest {
                name: "non-escalating".into(),
                description: "wildcard inline policy bounded by role and RBAC".into(),
                role_arn: Some(TEST_ROLE.into()),
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#.into(),
                ),
                expires_at: None,
            },
        )
        .await?;
    let broad_session = authority
        .signing_session(&broad_sa.access_key)
        .await?
        .unwrap();
    assert!(broad_session.allows("s3:PutObject", "arn:aws:s3:::finance/ok.csv")?);
    assert!(!broad_session.allows("s3:DeleteObject", "arn:aws:s3:::finance/ok.csv")?);
    assert!(!broad_session.allows("s3:GetObject", "arn:aws:s3:::other-bucket/ok.csv")?);

    // `authorize` bridge rejects unexpected session_token for `GJSA` and accepts `None`.
    assert!(
        authority
            .authorize(
                &broad_sa.access_key,
                None,
                "s3:PutObject",
                "arn:aws:s3:::finance/ok.csv"
            )
            .await?
    );
    assert!(
        !authority
            .authorize(
                &broad_sa.access_key,
                Some("unexpected-token"),
                "s3:PutObject",
                "arn:aws:s3:::finance/ok.csv"
            )
            .await?
    );

    Ok(())
}

#[tokio::test]
async fn patch_and_delete_immediately_invalidate_sts_cache() -> Result<()> {
    let store = Arc::new(CountingStore::default());
    let authority = test_authority(Arc::clone(&store), 64, None, None).await?;
    let admin = authority.create_session(Principal::LocalAdmin).await?;

    let sa = authority
        .create_service_account(
            &admin.cookie,
            &admin.csrf_token,
            CreateServiceAccountRequest {
                name: "cache-test".into(),
                description: "initial".into(),
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::app/*"}]}"#.into(),
                ),
                expires_at: None,
            },
        )
        .await?;

    // Warm StsSessionCache (1 read_inline), second lookup hits cache (still 1 read_inline).
    let s1 = authority.signing_session(&sa.access_key).await?.unwrap();
    assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);
    assert!(s1.allows("s3:PutObject", "arn:aws:s3:::app/a.txt")?);

    let s2 = authority.signing_session(&sa.access_key).await?.unwrap();
    assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);
    assert!(s2.allows("s3:PutObject", "arn:aws:s3:::app/a.txt")?);

    // PATCH narrowing policy_json immediately invalidates cache even inside 5s TTL.
    let updated = authority
        .update_service_account(
            &admin.cookie,
            &admin.csrf_token,
            &sa.access_key,
            UpdateServiceAccountRequest {
                description: Some("read-only".into()),
                policy_json: Some(Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::app/*"}]}"#.into(),
                )),
                ..UpdateServiceAccountRequest::default()
            },
        )
        .await?;
    assert_eq!(updated.description, "read-only");

    let s3 = authority.signing_session(&sa.access_key).await?.unwrap();
    assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 2);
    assert!(s3.allows("s3:GetObject", "arn:aws:s3:::app/a.txt")?);
    assert!(!s3.allows("s3:PutObject", "arn:aws:s3:::app/a.txt")?);

    // PATCH disabled = true immediately invalidates cache and rejects signing_session / lookup.
    authority
        .update_service_account(
            &admin.cookie,
            &admin.csrf_token,
            &sa.access_key,
            UpdateServiceAccountRequest {
                disabled: Some(true),
                ..UpdateServiceAccountRequest::default()
            },
        )
        .await?;
    assert!(authority.signing_session(&sa.access_key).await?.is_none());
    assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 3);
    assert!(authority.lookup(&sa.access_key).await?.is_none());
    assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 4);

    // Re-enable via PATCH restores signing_session.
    authority
        .update_service_account(
            &admin.cookie,
            &admin.csrf_token,
            &sa.access_key,
            UpdateServiceAccountRequest {
                disabled: Some(false),
                ..UpdateServiceAccountRequest::default()
            },
        )
        .await?;
    assert!(authority.signing_session(&sa.access_key).await?.is_some());
    assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 5);

    // DELETE permanently revokes SA and immediately invalidates StsSessionCache.
    authority
        .revoke_service_account(&admin.cookie, &admin.csrf_token, &sa.access_key)
        .await?;
    assert!(authority.signing_session(&sa.access_key).await?.is_none());
    assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 6);

    // Permanently revoked SA cannot be re-enabled or modified via PATCH.
    let err = authority
        .update_service_account(
            &admin.cookie,
            &admin.csrf_token,
            &sa.access_key,
            UpdateServiceAccountRequest {
                disabled: Some(false),
                ..UpdateServiceAccountRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)));

    Ok(())
}

#[tokio::test]
async fn live_expiry_and_quarantine_block_cached_service_accounts() -> Result<()> {
    let store = Arc::new(CountingStore::default());
    let rbac_csv = "\
        g, groups:devs, role:dev\n\
        p, role:dev, credentials, create, *, allow\n\
        p, role:dev, objects, *, dev/*, allow";
    let authority = test_authority(Arc::clone(&store), 64, Some(rbac_csv), None).await?;
    let alice = authority
        .create_session(Principal::External {
            identity: external_identity("alice", "devs"),
            role_arn: "oidc:rbac".into(),
        })
        .await?;

    let sa = authority
        .create_service_account(
            &alice.cookie,
            &alice.csrf_token,
            CreateServiceAccountRequest {
                name: "ephemeral-sa".into(),
                description: "short lived".into(),
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::dev/*"}]}"#.into(),
                ),
                expires_at: Some(crate::now()? + 2),
            },
        )
        .await?;

    // Warm cache.
    let session = authority.signing_session(&sa.access_key).await?.unwrap();
    assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);
    assert!(session.allows("s3:PutObject", "arn:aws:s3:::dev/file.txt")?);

    // Quarantine by access_key (`GJSA...`) -> live cache hit blocks writes while allowing read inspection.
    authority.quarantine_principal(QuarantinedPrincipal {
        principal_id: sa.access_key.clone(),
        reason: "compromised sa".into(),
        incident_id: "inc-sa-1".into(),
        worm_lock_id: None,
        quarantined_at_ms: 1_000,
        quarantined_by: "shield".into(),
    })?;
    let cached_q = authority.signing_session(&sa.access_key).await?.unwrap();
    assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);
    assert!(cached_q.is_quarantined());
    assert!(!cached_q.allows("s3:PutObject", "arn:aws:s3:::dev/file.txt")?);
    assert!(cached_q.allows("s3:GetObject", "arn:aws:s3:::dev/file.txt")?);

    // Block reads also takes effect immediately on cached hits.
    authority.set_quarantine_block_reads(true);
    let cached_qr = authority.signing_session(&sa.access_key).await?.unwrap();
    assert!(!cached_qr.allows("s3:GetObject", "arn:aws:s3:::dev/file.txt")?);
    authority.set_quarantine_block_reads(false);
    authority.unquarantine_principal(&sa.access_key);

    // Quarantine by owner_subject (`alice`) also blocks the service account immediately.
    authority.quarantine_principal(QuarantinedPrincipal {
        principal_id: "alice".into(),
        reason: "owner compromised".into(),
        incident_id: "inc-sa-2".into(),
        worm_lock_id: None,
        quarantined_at_ms: 2_000,
        quarantined_by: "shield".into(),
    })?;
    let cached_owner_q = authority.signing_session(&sa.access_key).await?.unwrap();
    assert!(!cached_owner_q.allows("s3:PutObject", "arn:aws:s3:::dev/file.txt")?);
    authority.unquarantine_principal("alice");

    // Wait for expires_at -> live cache hit detects expiry inside 5s TTL and returns None.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(authority.signing_session(&sa.access_key).await?.is_none());
    assert_eq!(store.read_inline_calls.load(Ordering::Acquire), 1);

    Ok(())
}

#[tokio::test]
async fn gjsa_sts_get_caller_identity_and_assume_role_over_http() -> Result<()> {
    let store = Arc::new(CountingStore::default());
    let mut mapping = test_mapping(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:GetItem","dynamodb:PutItem"],"Resource":"arn:aws:dynamodb:*:*:table/orders"}]}"#,
    );
    mapping.trusted_principals = vec!["arn:aws:iam::000000000000:user/GJSA*".to_owned()];
    mapping.external_id = Some("ext-sa-42".to_owned());

    let rbac_csv = "\
        g, groups:devs, role:dev\n\
        p, role:dev, credentials, create, *, allow\n\
        p, role:dev, tables, get, orders, allow\n\
        p, role:dev, tables, put, orders, allow";
    let authority = test_authority(store, 64, Some(rbac_csv), Some(mapping)).await?;
    let server = Arc::clone(&authority)
        .serve("127.0.0.1:0".parse().unwrap())
        .await?;
    let base = format!("http://{}", server.local_addr());
    let client = reqwest::Client::new();

    let alice = authority
        .create_session(Principal::External {
            identity: external_identity("alice", "devs"),
            role_arn: "oidc:rbac".into(),
        })
        .await?;

    let sa = authority
        .create_service_account(
            &alice.cookie,
            &alice.csrf_token,
            CreateServiceAccountRequest {
                name: "sts-caller-sa".into(),
                description: "workload calling sts".into(),
                role_arn: None,
                policy_json: Some(format!(
                    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["sts:GetCallerIdentity","sts:AssumeRole"],"Resource":["*","{TEST_ROLE}"]}}]}}"#
                )),
                expires_at: None,
            },
        )
        .await?;

    let now_secs = crate::now()?;
    let amz_date = crate::http::iso8601(now_secs).replace(['-', ':'], "");

    // 1. GetCallerIdentity via HTTP /sts signed with GJSA (no x-amz-security-token).
    let gci_body = "Action=GetCallerIdentity&Version=2011-06-15";
    let gci_hash = sha256_hex(gci_body.as_bytes());
    let gci_authz = sign_v4(
        SigV4Credentials {
            access_key: &sa.access_key,
            secret_key: &sa.secret_access_key,
            region: "us-east-1",
            service: "sts",
        },
        "POST",
        "/sts",
        "",
        &[
            ("host", "127.0.0.1"),
            ("x-amz-content-sha256", &gci_hash),
            ("x-amz-date", &amz_date),
        ],
        &amz_date,
        &gci_hash,
    );
    let gci_res = client
        .post(format!("{base}/sts"))
        .header("host", "127.0.0.1")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &gci_hash)
        .header("authorization", gci_authz)
        .body(gci_body)
        .send()
        .await
        .unwrap();
    assert_eq!(gci_res.status(), 200);
    let gci_xml = gci_res.text().await.unwrap();
    assert!(gci_xml.contains(&format!("<UserId>{}</UserId>", sa.access_key)));
    assert!(gci_xml.contains(&format!(
        "<Arn>arn:aws:iam::000000000000:user/{}</Arn>",
        sa.access_key
    )));

    // 2. AssumeRole via HTTP /sts signed with GJSA + ExternalId + narrowing Policy.
    let session_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"arn:aws:dynamodb:*:*:table/orders"}]}"#;
    let ar_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRole")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", TEST_ROLE)
        .append_pair("RoleSessionName", "sa-assumed")
        .append_pair("ExternalId", "ext-sa-42")
        .append_pair("DurationSeconds", "900")
        .append_pair("Policy", session_policy)
        .finish();
    let ar_hash = sha256_hex(ar_body.as_bytes());
    let ar_authz = sign_v4(
        SigV4Credentials {
            access_key: &sa.access_key,
            secret_key: &sa.secret_access_key,
            region: "us-east-1",
            service: "sts",
        },
        "POST",
        "/sts",
        "",
        &[
            ("host", "127.0.0.1"),
            ("x-amz-content-sha256", &ar_hash),
            ("x-amz-date", &amz_date),
        ],
        &amz_date,
        &ar_hash,
    );
    let ar_res = client
        .post(format!("{base}/sts"))
        .header("host", "127.0.0.1")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &ar_hash)
        .header("authorization", ar_authz)
        .body(ar_body)
        .send()
        .await
        .unwrap();
    assert_eq!(ar_res.status(), 200);
    let ar_xml = ar_res.text().await.unwrap();
    let ak_start = ar_xml.find("<AccessKeyId>").unwrap() + "<AccessKeyId>".len();
    let ak_end = ar_xml[ak_start..].find("</AccessKeyId>").unwrap() + ak_start;
    let assumed_ak = &ar_xml[ak_start..ak_end];
    assert!(assumed_ak.starts_with("GJAS"));

    let assumed_session = authority.signing_session(assumed_ak).await?.unwrap();
    assert_eq!(assumed_session.chain_depth(), 1);
    assert!(assumed_session.allows(
        "dynamodb:GetItem",
        "arn:aws:dynamodb:us-east-1:000000000000:table/orders"
    )?);
    assert!(!assumed_session.allows(
        "dynamodb:PutItem",
        "arn:aws:dynamodb:us-east-1:000000000000:table/orders"
    )?);

    // 3. Revoking GJSA immediately blocks subsequent STS calls.
    authority
        .revoke_service_account(&alice.cookie, &alice.csrf_token, &sa.access_key)
        .await?;
    let gci_revoked = client
        .post(format!("{base}/sts"))
        .header("host", "127.0.0.1")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &gci_hash)
        .header(
            "authorization",
            sign_v4(
                SigV4Credentials {
                    access_key: &sa.access_key,
                    secret_key: &sa.secret_access_key,
                    region: "us-east-1",
                    service: "sts",
                },
                "POST",
                "/sts",
                "",
                &[
                    ("host", "127.0.0.1"),
                    ("x-amz-content-sha256", &gci_hash),
                    ("x-amz-date", &amz_date),
                ],
                &amz_date,
                &gci_hash,
            ),
        )
        .body(gci_body)
        .send()
        .await
        .unwrap();
    assert_eq!(gci_revoked.status(), 403);

    server.shutdown().await?;
    Ok(())
}
