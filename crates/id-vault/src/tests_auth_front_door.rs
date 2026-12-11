//! #962: `gamja-id` is the single auth HTTP front door. Local login, `/auth/dav/credentials`
//! issuance, and static-key CRUD run on the shared `auth::Authority` through `dispatch_raw`.

use crate::{
    IdVaultService, crypto::StaticAutoUnseal, http::is_auth_front_door_path,
    tests::open_test_vault_with_auth,
};
use auth::http::front_door::FrontDoorTransport;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{net::Ipv4Addr, sync::Arc};
use zeroize::Zeroizing;

const ORIGIN: &str = "https://id.gamja.test";
const ADMIN_PW: &str = "Front-Door-Admin-Pass-962!";

struct Session {
    cookie: String,
    csrf: String,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("json body")
    }
}

async fn call(
    svc: &IdVaultService,
    method: Method,
    path: &str,
    session: Option<&Session>,
    body: Option<Value>,
) -> Reply {
    let mut headers = HeaderMap::new();
    headers.insert("origin", HeaderValue::from_static(ORIGIN));
    if let Some(s) = session {
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("gamja_session={}", s.cookie)).expect("cookie"),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&s.csrf).expect("csrf"),
        );
    }
    let body = match body {
        Some(v) => {
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            Bytes::from(serde_json::to_vec(&v).expect("json"))
        }
        None => Bytes::new(),
    };
    // Edge-forwarded HTTPS hop, as resolved by `resolve_edge_transport`.
    let remote = FrontDoorTransport::resolved(Some(Ipv4Addr::LOCALHOST.into()), Some(true));
    let resp = svc
        .handle_resolved(&method, path, &headers, body, remote)
        .await;
    let (parts, body) = resp.into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.expect("body").to_bytes(),
    }
}

#[test]
fn auth_front_door_path_set_is_the_auth_prefix() {
    for p in [
        "/auth",
        "/auth/local/login",
        "/auth/dav/credentials",
        "/auth/v1/static-keys/x",
    ] {
        assert!(is_auth_front_door_path(p), "{p}");
    }
    for p in ["/authx", "/v1/auth/jwt/login", "/oauth2/token", "/dav/auth"] {
        assert!(!is_auth_front_door_path(p), "{p}");
    }
}

#[tokio::test]
async fn id_vault_serves_login_dav_credentials_and_static_key_crud() {
    let h = open_test_vault_with_auth(
        Arc::new(StaticAutoUnseal::from_bytes([0x62u8; 32])),
        |cfg| cfg.providers.bootstrap_admin_password = Some(Zeroizing::new(ADMIN_PW.to_owned())),
    )
    .await
    .expect("vault");
    h.svc.bootstrap_auto_unseal().expect("unseal");
    let svc = h.svc.as_ref();

    // Unauthenticated session probe and a wrong password stay fail-closed.
    let anon = call(svc, Method::GET, "/auth/session", None, None).await;
    assert_eq!(anon.status, StatusCode::UNAUTHORIZED);
    let wrong = json!({"username": "admin", "password": "not-the-password"});
    let bad = call(svc, Method::POST, "/auth/local/login", None, Some(wrong)).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);

    // 1. Local login through `/auth/local/login` mints the session cookie and CSRF token.
    let creds = json!({"username": "admin", "password": ADMIN_PW});
    let login = call(svc, Method::POST, "/auth/local/login", None, Some(creds)).await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let set_cookie = login.headers["set-cookie"].to_str().expect("set-cookie");
    assert!(set_cookie.starts_with("gamja_session=") && set_cookie.contains("HttpOnly"));
    let sess = login.json();
    let session = Session {
        cookie: sess["cookie"].as_str().expect("cookie").to_owned(),
        csrf: sess["csrf_token"].as_str().expect("csrf").to_owned(),
    };
    let probe = call(svc, Method::GET, "/auth/session", Some(&session), None).await;
    assert_eq!(probe.status, StatusCode::OK, "{:?}", probe.body);

    // 2. `/auth/dav/credentials` issues a `dav1_` WebDAV credential for the session; a missing
    //    CSRF token is refused.
    let no_csrf = Session {
        cookie: session.cookie.clone(),
        csrf: String::new(),
    };
    let denied = call(
        svc,
        Method::POST,
        "/auth/dav/credentials",
        Some(&no_csrf),
        None,
    )
    .await;
    assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    let dav = call(
        svc,
        Method::POST,
        "/auth/dav/credentials",
        Some(&session),
        None,
    )
    .await;
    assert_eq!(dav.status, StatusCode::OK, "{:?}", dav.body);
    let dav = dav.json();
    assert_eq!(dav["username"], "oidc");
    assert!(
        dav["password"]
            .as_str()
            .expect("password")
            .starts_with("dav1_")
    );

    // 3. Static-key CRUD over `/auth/v1/static-keys`.
    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::fd-bucket/*"}]}"#;
    let create = json!({"name": "fd-ci", "description": "front door", "policy_json": policy});
    let created = call(
        svc,
        Method::POST,
        "/auth/v1/static-keys",
        Some(&session),
        Some(create),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let key = created.json()["access_key"]
        .as_str()
        .expect("access_key")
        .to_owned();
    assert!(auth::static_key::is_static_access_key(&key));
    let listed = call(
        svc,
        Method::GET,
        "/auth/v1/static-keys",
        Some(&session),
        None,
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&listed.body).contains(&key));
    let key_path = format!("/auth/v1/static-keys/{key}");
    let disable = Some(json!({"disabled": true}));
    let patched = call(svc, Method::PATCH, &key_path, Some(&session), disable).await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
    assert_eq!(patched.json()["disabled"], true);
    let deleted = call(svc, Method::DELETE, &key_path, Some(&session), None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let relisted = call(
        svc,
        Method::GET,
        "/auth/v1/static-keys",
        Some(&session),
        None,
    )
    .await;
    let relisted = relisted.json();
    let entry = relisted["static_keys"]
        .as_array()
        .expect("static_keys")
        .iter()
        .find(|k| k["access_key"] == key.as_str())
        .expect("revoked key summary");
    assert_eq!(entry["revoked"], true, "{entry}");

    // 4. Logout revokes the session; unknown auth paths are 404 on the front door.
    let out = call(svc, Method::POST, "/auth/logout", Some(&session), None).await;
    assert!(out.status.is_success(), "{:?}", out.status);
    let gone = call(svc, Method::GET, "/auth/session", Some(&session), None).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
    let unknown = call(svc, Method::GET, "/auth/no-such-route", None, None).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}
