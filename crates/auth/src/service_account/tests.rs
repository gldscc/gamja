use super::*;
use crate::{
    Authority, OidcConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    session::Principal,
    sigv4::{SigV4Credentials, SigV4Request, SigV4Verifier, sha256_hex, sign_v4},
    test_support::{CountingMemTable, loopback_cfg, mem_tables, xml_tag},
};
use contracts::{security_shield::QuarantinedPrincipal, table::PlatformTableClient};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use transport::http_client::{HttpClient, HttpRequest, HttpResponse, Method};

const ORIGIN: &str = "http://127.0.0.1:34444";
const ISS: &str = "https://idp.sa.example.test";
const ROLE: &str = "arn:aws:iam::123456789012:role/sa-worker";

fn ext_id(sub: &str, grp: &str) -> Identity {
    Identity {
        provider: IdentityProvider::Oidc,
        issuer: ISS.into(),
        subject: sub.into(),
        groups: vec![grp.into()],
        ..Default::default()
    }
}
fn seed_role(auth: &Authority, ns: &str, name: &str, trust_json: &str, policy_json: &str) {
    let actor = ActorAuthority::root();
    if auth.authz_store().get_namespace(ns).unwrap().is_none() {
        auth.authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: ns.into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
    }
    auth.authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: ns.into(),
                name: name.into(),
                description: None,
                trust_policy_json: trust_json.into(),
                attached_policies: vec![],
                inline_policy_json: Some(policy_json.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
}

async fn test_auth(store: PlatformTableClient, max_sa: u64) -> Result<Arc<Authority>> {
    let mut cfg = loopback_cfg();
    cfg.network.public_origin = url::Url::parse(ORIGIN).unwrap();
    cfg.providers.oidc = Some(OidcConfig::new(ISS, "console"));
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    cfg.limits.max_service_accounts = max_sa;
    Authority::new(store, cfg).await
}
fn req_sa(
    name: &str,
    role: Option<&str>,
    pol: Option<&str>,
    exp: Option<u64>,
) -> CreateServiceAccountRequest {
    CreateServiceAccountRequest {
        name: name.into(),
        description: "d".into(),
        role_arn: role.map(Into::into),
        policy_json: pol.map(Into::into),
        expires_at: exp,
    }
}

struct Api(HttpClient, String);
impl Api {
    async fn call(
        &self,
        m: Method,
        p: &str,
        s: Option<(&str, &str)>,
        org: bool,
        b: Option<Value>,
    ) -> HttpResponse {
        let mut r = HttpRequest::new(m, format!("{}{p}", self.1));
        if org {
            r = r.header("origin", ORIGIN).unwrap();
        }
        if let Some((ck, csrf)) = s {
            r = r.header("cookie", ck).unwrap();
            if !csrf.is_empty() {
                r = r.header("x-csrf-token", csrf).unwrap();
            }
        }
        if let Some(v) = b {
            r = r.json(&v).unwrap();
        }
        self.0.send(r).await.unwrap()
    }
    async fn get(&self, p: &str, ck: &str) -> HttpResponse {
        self.call(Method::GET, p, Some((ck, "")), false, None).await
    }
    async fn post(&self, p: &str, s: Option<(&str, &str)>, b: Value) -> HttpResponse {
        self.call(Method::POST, p, s, true, Some(b)).await
    }
    async fn patch(&self, p: &str, s: (&str, &str), b: Value) -> HttpResponse {
        self.call(Method::PATCH, p, Some(s), true, Some(b)).await
    }
    async fn del(&self, p: &str, s: (&str, &str)) -> HttpResponse {
        self.call(Method::DELETE, p, Some(s), true, None).await
    }
    async fn sts(&self, ak: &str, sk: &str, body: &str) -> HttpResponse {
        let dt = crate::http::iso8601(crate::now().unwrap()).replace(['-', ':'], "");
        let hash = sha256_hex(body.as_bytes());
        let az = sign_v4(
            SigV4Credentials {
                access_key: ak,
                secret_key: sk,
                region: "us-east-1",
                service: "sts",
            },
            "POST",
            "/sts",
            "",
            &[
                ("host", "127.0.0.1"),
                (contracts::headers::amz::CONTENT_SHA256, &hash),
                (contracts::headers::amz::DATE, &dt),
            ],
            &dt,
            &hash,
        );
        self.0
            .send(
                HttpRequest::post(format!("{}/sts", self.1))
                    .header("host", "127.0.0.1")
                    .unwrap()
                    .header("content-type", "application/x-www-form-urlencoded")
                    .unwrap()
                    .header(contracts::headers::amz::DATE, &dt)
                    .unwrap()
                    .header(contracts::headers::amz::CONTENT_SHA256, &hash)
                    .unwrap()
                    .header("authorization", &az)
                    .unwrap()
                    .body(body.to_owned()),
            )
            .await
            .unwrap()
    }
}

#[test]
fn key_format_secret_redaction_and_config_bounds() -> Result<()> {
    let key = generate_access_key()?;
    assert!(key.len() == 36 && key.starts_with("GJSA") && is_service_account_key(&key));
    for bad in [
        "GJAS0123456789ABCDEF0123456789ABCDEF",
        "GJSA0123456789abcdef0123456789abcdef",
        "GJSA0123",
        "GJSA0123456789ABCDEF0123456789ABCDEG",
    ] {
        assert!(!is_service_account_key(bad));
    }
    let c = ServiceAccountCreated {
        access_key: key.clone(),
        secret_access_key: "super-secret".into(),
        name: "ci".into(),
        description: String::new(),
        owner_subject: "admin".into(),
        owner_provider: IdentityProvider::Local,
        owner_issuer: "local".into(),
        role_arn: None,
        policy_json: None,
        created_at: 1,
        expires_at: None,
        disabled: false,
        revoked: false,
    };
    let r = ServiceAccountRecord {
        access_key: key,
        secret_salt: [0xAB; 16],
        name: "ci".into(),
        description: String::new(),
        owner_subject: "admin".into(),
        owner_identity: Identity::default(),
        role_arn: None,
        policy_json: None,
        created_at: 1,
        expires_at: None,
        disabled: false,
        revoked: false,
    };
    assert!(!format!("{c:?}").contains("super-secret") && format!("{c:?}").contains("[REDACTED]"));
    assert!(!format!("{r:?}").contains("171") && format!("{r:?}").contains("[REDACTED]"));
    let mut cfg = loopback_cfg();
    assert!(cfg.limits.max_service_accounts == 2048 && cfg.validate().is_ok());
    for bad in [0, 65_537] {
        cfg.limits.max_service_accounts = bad;
        assert!(cfg.validate().is_err());
    }
    Ok(())
}

#[tokio::test]
async fn crud_http_lifecycle_secret_omission_owner_isolation_and_bounds() -> Result<()> {
    let auth = test_auth(mem_tables(), 2).await?;
    let allow_all_trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#;
    seed_role(
        &auth,
        "root",
        "dev",
        allow_all_trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:CreateServiceAccount","Resource":"*"}]}"#,
    );
    seed_role(
        &auth,
        "root",
        "viewer",
        allow_all_trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListAllMyBuckets","Resource":"*"}]}"#,
    );
    let srv = auth.clone().serve("127.0.0.1:0".parse().unwrap()).await?;
    let api = Api(
        HttpClient::new(Default::default()).unwrap(),
        format!("http://{}", srv.local_addr()),
    );

    let login = api
        .post(
            "/auth/local/login",
            None,
            json!({"username":"admin","password":"Admin-Test-Pass-1234!"}),
        )
        .await;
    let ack = login.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let acsrf = login.json::<Value>().unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mk_s = |sub: &str, grp: &str, role_arn: &str| {
        let a = auth.clone();
        let sub = sub.to_owned();
        let grp = grp.to_owned();
        let role_arn = role_arn.to_owned();
        async move {
            a.create_session(Principal::External {
                identity: Box::new(ext_id(&sub, &grp)),
                role_arn,
            })
            .await
            .unwrap()
        }
    };
    let (alice, carol, bob) = (
        mk_s("alice", "devs", "arn:gamja:iam::root:role/dev").await,
        mk_s("carol", "devs", "arn:gamja:iam::root:role/dev").await,
        mk_s("bob", "viewers", "arn:gamja:iam::root:role/viewer").await,
    );
    let (al_ck, ca_ck, bo_ck) = (
        format!("gamja_session={}", alice.cookie),
        format!("gamja_session={}", carol.cookie),
        format!("gamja_session={}", bob.cookie),
    );
    let (as_, cs_, bs_, ads) = (
        (al_ck.as_str(), alice.csrf_token.as_str()),
        (ca_ck.as_str(), carol.csrf_token.as_str()),
        (bo_ck.as_str(), bob.csrf_token.as_str()),
        (ack.as_str(), acsrf.as_str()),
    );

    for (s, org) in [
        (None, true),
        (Some((al_ck.as_str(), "")), true),
        (Some(as_), false),
        (Some(bs_), true),
    ] {
        assert_eq!(
            api.call(
                Method::POST,
                "/auth/service-accounts",
                s,
                org,
                Some(json!({"name":"x"}))
            )
            .await
            .status,
            401
        );
    }
    for bad in [
        json!({"name":""}),
        json!({"name":"a".repeat(65)}),
        json!({"name":"bad\nname"}),
        json!({"name":"ok","description":"d".repeat(513)}),
        json!({"name":"ok","description":"bad\x07"}),
        json!({"name":"ok","expires_at":crate::now()? - 1}),
        json!({"name":"ok","policy_json":r#"{"Statement":[{"Effect":"Allow","Action":"ec2:*","Resource":"*"}]}"#}),
        json!({"name":"ok","unknown":true}),
    ] {
        assert_eq!(
            api.post("/auth/service-accounts", Some(as_), bad)
                .await
                .status,
            400
        );
    }

    let r = api
        .post(
            "/auth/service-accounts",
            Some(as_),
            json!({"name":"alice-etl"}),
        )
        .await;
    assert_eq!(
        (
            r.status.as_u16(),
            r.headers.get("cache-control").and_then(|v| v.to_str().ok())
        ),
        (201, Some("no-store"))
    );
    let cv: Value = r.json().unwrap();
    let al_ak = cv["access_key"].as_str().unwrap().to_owned();
    assert!(
        is_service_account_key(&al_ak)
            && !cv["secret_access_key"].as_str().unwrap().is_empty()
            && cv["owner_subject"] == "alice"
    );

    let ca_ak = api
        .post(
            "/auth/service-accounts",
            Some(cs_),
            json!({"name":"carol-job"}),
        )
        .await
        .json::<Value>()
        .unwrap()["access_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        api.post("/auth/service-accounts", Some(as_), json!({"name":"over"}))
            .await
            .status,
        429
    );

    for (ck, n) in [(&al_ck, 1usize), (&ca_ck, 1), (&ack, 2)] {
        let arr = api
            .get("/auth/service-accounts", ck)
            .await
            .json::<Value>()
            .unwrap()["service_accounts"]
            .as_array()
            .unwrap()
            .clone();
        assert!(arr.len() == n && arr.iter().all(|i| i.get("secret_access_key").is_none() && i.get("secret_salt").is_none()));
    }

    let (ap, cp) = (
        format!("/auth/service-accounts/{al_ak}"),
        format!("/auth/service-accounts/{ca_ak}"),
    );
    assert_eq!(api.get(&cp, &al_ck).await.status, 401);
    assert_eq!(
        api.patch(&cp, as_, json!({"disabled":true})).await.status,
        401
    );
    assert_eq!(api.del(&cp, as_).await.status, 401);
    assert_eq!(
        api.call(
            Method::PATCH,
            &ap,
            Some(as_),
            false,
            Some(json!({"disabled":true}))
        )
        .await
        .status,
        401
    );

    let exp = crate::now()? + 3600;
    let p1: Value = api
        .patch(
            &ap,
            as_,
            json!({"description":"p","expires_at":exp,"disabled":true}),
        )
        .await
        .json()
        .unwrap();
    assert!(
        p1["description"] == "p"
            && p1["expires_at"] == exp
            && p1["disabled"] == true
            && p1.get("secret_access_key").is_none()
    );
    let p2: Value = api
        .patch(
            &ap,
            as_,
            json!({"expires_at":null,"policy_json":null,"disabled":false}),
        )
        .await
        .json()
        .unwrap();
    assert!(p2["expires_at"].is_null() && p2["policy_json"].is_null() && p2["disabled"] == false);

    assert_eq!(api.del(&cp, ads).await.status, 204);
    assert_eq!(
        api.get(&cp, &ca_ck).await.json::<Value>().unwrap()["revoked"],
        true
    );
    srv.shutdown().await
}

#[tokio::test]
async fn sigv4_intersection_cache_invalidation_quarantine_expiry_and_sts() -> Result<()> {
    let store = Arc::new(CountingMemTable::default());
    let auth = test_auth(store.into_client(), 64).await?;
    seed_role(
        &auth,
        "root",
        "dev",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:CreateServiceAccount","iam:PassRole","s3:*","dynamodb:*"],"Resource":"*"}]}"#,
    );
    seed_role(
        &auth,
        "123456789012",
        "sa-worker",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:gamja:iam::root:static/*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"ext-sa-42"}}}]}"#,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","dynamodb:GetItem","dynamodb:PutItem"],"Resource":["arn:aws:s3:::finance/*","arn:aws:dynamodb:*:*:table/orders"]}]}"#,
    );
    let admin = auth.create_session(Principal::LocalAdmin).await?;
    let alice = auth
        .create_session(Principal::External {
            identity: Box::new(ext_id("alice", "devs")),
            role_arn: "arn:gamja:iam::root:role/dev".into(),
        })
        .await?;

    // 1. Multi-service SigV4 + explicit Deny.
    let mpol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","dynamodb:GetItem","gamjavector:Query"],"Resource":["arn:aws:s3:::data/*","arn:aws:dynamodb:*:*:table/orders","arn:aws:gamjavector:*:*:index/docs"]},{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/secret/*"}]}"#;
    let multi = auth
        .create_service_account(
            &admin.cookie,
            &admin.csrf_token,
            req_sa("multi", None, Some(mpol), None),
        )
        .await?;
    let ms = auth.signing_session(&multi.access_key).await?.unwrap();
    let (now_s, payload) = (crate::now()?, br#"{"TableName":"orders"}"#);
    let (amz, ph) = (
        crate::http::iso8601(now_s).replace(['-', ':'], ""),
        sha256_hex(payload),
    );
    for svc in ["s3", "dynamodb", "gamjavector"] {
        let az = sign_v4(
            SigV4Credentials {
                access_key: &multi.access_key,
                secret_key: multi.secret_access_key.expose_secret(),
                region: "us-east-1",
                service: svc,
            },
            "POST",
            "/",
            "",
            &[
                ("host", "gamja.local"),
                (contracts::headers::amz::CONTENT_SHA256, &ph),
                (contracts::headers::amz::DATE, &amz),
            ],
            &amz,
            &ph,
        );
        let mut h = http::HeaderMap::new();
        for (k, v) in [
            ("host", "gamja.local"),
            (contracts::headers::amz::CONTENT_SHA256, &ph),
            (contracts::headers::amz::DATE, &amz),
            ("authorization", &az),
        ] {
            h.insert(
                http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        let v = SigV4Verifier::new("us-east-1", &[svc], 300)
            .parse_and_validate_at(
                SigV4Request {
                    method: "POST",
                    path: "/",
                    query: "",
                    headers: &h,
                    body: payload,
                },
                now_s,
            )
            .unwrap();
        assert!(
            v.access_key() == multi.access_key
                && v.verify_signature(ms.credential.secret_key.expose_secret())
                    .is_ok()
                && v.verify_signature("wrong").is_err()
        );
    }
    use contracts::iam_actions::{
        dynamodb as ddb_actions, gamjavector as vec_actions, s3 as s3_actions,
    };
    assert!(
        ms.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::data/p")?
            && !ms.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::data/secret/k")?
            && ms.allows(
                ddb_actions::GET_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/orders"
            )?
            && ms.allows(
                vec_actions::QUERY,
                "arn:aws:gamjavector:us-east-1:0:index/docs"
            )?
    );

    // 2. Role + inline narrowing + non-escalation + unexpected session_token denied.
    let narrow = auth.create_service_account(&alice.cookie, &alice.csrf_token, req_sa("n", Some(ROLE), Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/r/*"}]}"#), None)).await?;
    let ns = auth.signing_session(&narrow.access_key).await?.unwrap();
    assert!(
        ns.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/r/q")?
            && !ns.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/r/q")?
    );
    let broad = auth.create_service_account(&alice.cookie, &alice.csrf_token, req_sa("b", Some(ROLE), Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#), None)).await?;
    for (tok, act, ok) in [
        (None, s3_actions::PUT_OBJECT, true),
        (Some("bad"), s3_actions::PUT_OBJECT, false),
        (None, s3_actions::DELETE_OBJECT, false),
    ] {
        assert_eq!(
            auth.authorize(&broad.access_key, tok, act, "arn:aws:s3:::finance/ok")
                .await?,
            ok
        );
    }

    // 3. PATCH & DELETE immediately invalidate StsSessionCache; revoked SA rejects PATCH.
    let r0 = auth.records.inline_calls();
    assert!(
        auth.signing_session(&multi.access_key).await?.is_some()
            && auth.records.inline_calls() == r0
    );
    for (dis, live) in [(true, false), (false, true)] {
        auth.update_service_account(
            &admin.cookie,
            &admin.csrf_token,
            &multi.access_key,
            UpdateServiceAccountRequest {
                disabled: Some(dis),
                ..Default::default()
            },
        )
        .await?;
        assert_eq!(
            auth.signing_session(&multi.access_key).await?.is_some(),
            live
        );
    }
    auth.revoke_service_account(&admin.cookie, &admin.csrf_token, &multi.access_key)
        .await?;
    assert!(auth.signing_session(&multi.access_key).await?.is_none());
    assert!(matches!(
        auth.update_service_account(
            &admin.cookie,
            &admin.csrf_token,
            &multi.access_key,
            UpdateServiceAccountRequest {
                disabled: Some(false),
                ..Default::default()
            }
        )
        .await,
        Err(Error::Conflict(_))
    ));

    // 4. Live quarantine (GJSA & owner) + live expiry on cache hit.
    let eph = auth.create_service_account(&alice.cookie, &alice.csrf_token, req_sa("eph", None, Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::finance/*"}]}"#), Some(crate::now()? + 2))).await?;
    assert!(
        auth.signing_session(&eph.access_key)
            .await?
            .unwrap()
            .allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/f")?
    );
    let r1 = auth.records.inline_calls();
    for pid in [eph.access_key.clone(), "alice".into()] {
        auth.quarantine_principal(QuarantinedPrincipal {
            target: contracts::security_shield::QuarantineTarget {
                principal_id: pid.clone(),
                reason: "c".into(),
                worm_lock_id: None,
            },
            incident_id: "i".into(),
            quarantined_at_ms: 1000,
            quarantined_by: "s".into(),
        })?;
        let q = auth.signing_session(&eph.access_key).await?.unwrap();
        assert_eq!(
            auth.records.inline_calls(),
            r1,
            "expected cache hit for pid={pid}"
        );
        assert!(
            !q.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/f")?,
            "expected PUT denied under quarantine for pid={pid}"
        );
        assert!(
            q.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/f")?,
            "expected GET allowed under quarantine for pid={pid}"
        );
        auth.set_quarantine_block_reads(true);
        assert!(
            !auth
                .signing_session(&eph.access_key)
                .await?
                .unwrap()
                .allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/f")?
        );
        auth.set_quarantine_block_reads(false);
        auth.unquarantine_principal(&pid);
    }

    // 5. GJSA STS GetCallerIdentity + AssumeRole + revoke blocks STS.
    let sts_sa = auth.create_service_account(&alice.cookie, &alice.csrf_token, req_sa("sts", None, Some(&format!(r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["sts:GetCallerIdentity","sts:AssumeRole"],"Resource":["*","{ROLE}"]}}]}}"#)), None)).await?;
    let srv = auth.clone().serve("127.0.0.1:0".parse().unwrap()).await?;
    let api = Api(
        HttpClient::new(Default::default()).unwrap(),
        format!("http://{}", srv.local_addr()),
    );
    let gci = api
        .sts(
            &sts_sa.access_key,
            sts_sa.secret_access_key.expose_secret(),
            "Action=GetCallerIdentity&Version=2011-06-15",
        )
        .await;
    assert!(
        gci.status == 200
            && xml_tag(gci.text().unwrap(), "UserId").as_deref()
                == Some(sts_sa.access_key.as_str())
    );
    let ar_b = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRole").append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", ROLE).append_pair("RoleSessionName", "sa-assumed")
        .append_pair("ExternalId", "ext-sa-42").append_pair("DurationSeconds", "900")
        .append_pair("Policy", r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"arn:aws:dynamodb:*:*:table/orders"}]}"#).finish();
    let ar = api
        .sts(
            &sts_sa.access_key,
            sts_sa.secret_access_key.expose_secret(),
            &ar_b,
        )
        .await;
    assert_eq!(ar.status, 200);
    let ak = xml_tag(ar.text().unwrap(), "AccessKeyId").unwrap();
    let asess = auth.signing_session(&ak).await?.unwrap();
    assert!(
        ak.starts_with("GJAS")
            && asess.chain_depth() == 1
            && asess.allows(
                ddb_actions::GET_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/orders"
            )?
            && !asess.allows(
                ddb_actions::PUT_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/orders"
            )?
    );
    auth.revoke_service_account(&alice.cookie, &alice.csrf_token, &sts_sa.access_key)
        .await?;
    assert_eq!(
        api.sts(
            &sts_sa.access_key,
            sts_sa.secret_access_key.expose_secret(),
            "Action=GetCallerIdentity&Version=2011-06-15"
        )
        .await
        .status,
        403
    );
    srv.shutdown().await?;

    let r2 = auth.records.inline_calls();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(
        auth.signing_session(&eph.access_key).await?.is_none() && auth.records.inline_calls() == r2
    );
    Ok(())
}
