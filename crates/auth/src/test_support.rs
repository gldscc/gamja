#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
use crate::{
    Authority, Config, Mapping, OidcConfig,
    identity::Identity,
    oidc::JwtAlgorithm,
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{StateCondition, StateMutation, StatePage, StateStore, StateValue};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http::{HeaderMap, HeaderValue};
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::{ChunkId, Error, MutexExt, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
pub(crate) struct MemState {
    pub data: Mutex<BTreeMap<String, Vec<u8>>>,
    pub loads: AtomicUsize,
    pub saves: AtomicUsize,
    pub read_inline_calls: AtomicUsize,
    pub fail_next_apply: AtomicBool,
}

impl MemState {
    pub fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }
    pub fn inline_calls(&self) -> usize {
        self.read_inline_calls.load(Ordering::Acquire)
    }
    pub fn reset_loads(&self) {
        self.loads.store(0, Ordering::SeqCst);
    }
}

impl StateStore for MemState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        self.loads.fetch_add(1, Ordering::SeqCst);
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
    fn save(&self, key: &str, value: &[u8]) -> Result<()> {
        self.saves.fetch_add(1, Ordering::SeqCst);
        self.data.lock_or_recover().insert(key.into(), value.into());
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
        if self.fail_next_apply.swap(false, Ordering::SeqCst) {
            return Err(Error::Backend("injected apply failure".into()));
        }
        let mut data = self.data.lock_or_recover();
        for c in changes {
            let cur = data.get(&c.key);
            let ok = match c.condition {
                StateCondition::Any => true,
                StateCondition::Missing => cur.is_none(),
                StateCondition::Revision(rev) => cur.is_some_and(|v| ChunkId::from_bytes(v) == rev),
            };
            if !ok {
                return Err(Error::Conflict("CAS".into()));
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => {
                    data.insert(c.key.clone(), v.clone());
                }
                None => {
                    data.remove(&c.key);
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn loopback_cfg() -> Config {
    let mut cfg = Config::new("http://127.0.0.1:39001").unwrap();
    cfg.allow_insecure_loopback = true;
    cfg
}

pub(crate) fn make_mapping(role_arn: &str, policy_json: &str) -> Mapping {
    Mapping {
        role_arn: role_arn.into(),
        issuer: "https://idp.example".into(),
        subjects_any: Vec::new(),
        groups_any: Vec::new(),
        roles_any: Vec::new(),
        allow_any_authenticated: true,
        console_admin: false,
        enabled: true,
        policy_json: policy_json.into(),
        trusted_principals: Vec::new(),
        external_id: None,
    }
}

pub(crate) fn ext_identity(sub: &str, groups: &[&str]) -> Identity {
    Identity {
        issuer: "https://idp.example".into(),
        subject: sub.into(),
        groups: groups.iter().map(|s| (*s).into()).collect(),
        roles: Vec::new(),
        ..Default::default()
    }
}

pub(crate) fn amz_date_now() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let days = (now / 86400) as i64 + 719468;
    let era = days / 146097;
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let tod = now % 86400;
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

pub(crate) fn signed_sts_headers(
    ak: &str,
    sk: &str,
    token: Option<&str>,
    body: &[u8],
) -> HeaderMap {
    let amz_date = amz_date_now();
    let payload_hash = sha256_hex(body);
    let mut pairs = vec![
        ("host", "127.0.0.1:8000"),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    if let Some(tok) = token {
        pairs.push(("x-amz-security-token", tok));
    }
    let auth = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "sts",
        },
        "POST",
        "/sts",
        "",
        &pairs,
        &amz_date,
        &payload_hash,
    );
    let mut map = HeaderMap::new();
    for (k, v) in pairs {
        map.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    map.insert("authorization", HeaderValue::from_str(&auth).unwrap());
    map
}

pub(crate) fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].to_owned())
}

pub(crate) struct MockOidcIdp {
    pub issuer: String,
    key: SigningKey,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for MockOidcIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl MockOidcIdp {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let jwks = json!({"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","alg":"EdDSA","use":"sig","x":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())}]});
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
                                "/.well-known/openid-configuration" => {
                                    json!({"issuer":iss,"authorization_endpoint":format!("{iss}/authorize"),"token_endpoint":format!("{iss}/token"),"jwks_uri":format!("{iss}/jwks"),"code_challenge_methods_supported":["S256"]})
                                }
                                "/jwks" => jwks,
                                _ => json!({}),
                            };
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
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
    pub fn sign_jwt(&self, sub: &str, groups: &[&str]) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut h = jsonwebtoken::Header::new(JwtAlgorithm::EdDSA);
        h.kid = Some("k1".into());
        let der = self.key.to_pkcs8_der().unwrap();
        let claims: Value = json!({"iss":self.issuer,"sub":sub,"aud":"console","iat":now-1,"exp":now+600,"groups":groups});
        jsonwebtoken::encode(
            &h,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_der(der.as_bytes()),
        )
        .unwrap()
    }
    pub fn oidc_config(&self) -> OidcConfig {
        let mut c = OidcConfig::new(&self.issuer, "console");
        c.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
        c
    }
}

pub(crate) async fn make_authority(store: Arc<MemState>, mappings: Vec<Mapping>) -> Arc<Authority> {
    let mut cfg = loopback_cfg();
    cfg.initial_mappings = mappings;
    Authority::new(store, cfg).await.unwrap()
}
