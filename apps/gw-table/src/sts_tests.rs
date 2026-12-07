#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(clippy::disallowed_types)]
use crate::{
    TableGatewayConfig,
    auth_sigv4::SigV4Verifier,
    error::DynamoErrorCode,
    gateway::{GatewayApp, serve_http},
    test_support::{
        MapCluster, TestTablePort, format_amz_date, impl_table_port, item_key, make_schema,
        split_dir, test_adm,
    },
};
use auth::{
    Authority, Config, WorkloadOidcConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sigv4::{SigV4Credentials, SigV4Request, sha256_hex, sign_v4 as auth_sign_v4},
    sts::{AssumeWebIdentityParams, TemporaryCredentials, assume::AssumeRoleRequest},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::{
    security_shield::QuarantinedPrincipal,
    table::{
        AttributeValue, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
        DistanceMetric, GetItemReq, GetItemResp, Item, KeyScalar, PartitionDirectoryPort,
        PartitionId, PlatformTableClient, PlatformTableEnsurePort, PutItemReq, PutItemResp,
        QuantizationKind, ReturnValues, TableId, TableKey, TablePort, VectorIndexSpec,
        VectorQueryReq, VectorQueryResp, VectorSearchHit, VectorSearchPort,
        platform_specs::shield_quarantine_spec,
    },
    test_support::MemTable,
};
use model::Result;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

#[derive(Default)]
struct MockPart(Mutex<BTreeMap<(TableId, Vec<u8>), Item>>);
impl TestTablePort for MockPart {
    fn put_item(&self, r: &PutItemReq) -> Result<PutItemResp> {
        let k = item_key(&r.item)?.encode_composite_key()?;
        Ok(PutItemResp {
            attributes: self
                .0
                .lock()
                .unwrap()
                .insert((r.table_id, k), r.item.clone()),
        })
    }
    fn get_item(&self, r: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp {
            item: self
                .0
                .lock()
                .unwrap()
                .get(&(r.table_id, r.key.encode_composite_key()?))
                .cloned(),
        })
    }
    fn delete_item(&self, r: &DeleteItemReq) -> Result<DeleteItemResp> {
        Ok(DeleteItemResp {
            attributes: self
                .0
                .lock()
                .unwrap()
                .remove(&(r.table_id, r.key.encode_composite_key()?)),
        })
    }
}
impl_table_port!(MockPart);
impl VectorSearchPort for MockPart {
    fn vector_query(&self, r: &VectorQueryReq) -> Result<VectorQueryResp> {
        let hits = self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|((t, _), _)| *t == r.table_id)
            .take(r.top_k)
            .map(|(_, it)| {
                Ok(VectorSearchHit {
                    key: item_key(it)?,
                    item: Some(it.clone()),
                    score: 0.99,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(VectorQueryResp {
            hits,
            probed_lists: 1,
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
}

mod rs256 {
    use super::*;
    pub const N_B64: &str = "0gfAvmldUuMyvPgbEDPy3LWyy25cXUdBvkJubekItQDjXO0uEjPvxlyyNmF_NadprBCFMWYpJBiTW2zzgX6VzRNG6JfJNJC2vzGlIqU1YUSCuulAku7T9LeXFmRsBVQRwl309hE14PzfOwZgbDun0FD8g0UUTRFQWYxhwD7gVniMr0uwpSY3XtFp1IUvWGErlwf7Mgj0sxcWYsotQxVH05k3AGkJMLdRsrujsBjPXd61TX8GSX4IYIOoQA-5G3AiyLo5msJ_iBH1qa3MstpVQ9PM3-9Hf1sP2cXMUf5fsDwitH2QVMlEr_MQOrRLXUMUp5595gW7MrCsEKVYH8nWWQ";
    pub const E_B64: &str = "AQAB";
    const N_HEX: &str = "d207c0be695d52e332bcf81b1033f2dcb5b2cb6e5c5d4741be426e6de908b500e35ced2e1233efc65cb236617f35a769ac10853166292418935b6cf3817e95cd1346e897c93490b6bf31a522a535614482bae94092eed3f4b79716646c055411c25df4f61135e0fcdf3b06606c3ba7d050fc8345144d1150598c61c03ee056788caf4bb0a526375ed169d4852f58612b9707fb3208f4b3171662ca2d431547d3993700690930b751b2bba3b018cf5ddeb54d7f06497e086083a8400fb91b7022c8ba399ac27f8811f5a9adccb2da5543d3ccdfef477f5b0fd9c5cc51fe5fb03c22b47d9054c944aff3103ab44b5d4314a79e7de605bb32b0ac10a5581fc9d659";
    const D_HEX: &str = "3fe165c94448c336212f8292d0a9cc3b3ef463956c785e7ceb7e4f1214e7b60dd0196a7631c9242b83f41c40292dcb7e837bfed6d888b8d6d4b2e0ff6b2a722b8eaa6982090b78dc6c68901e6a7b42db509bc2e80608a7e4ed960194879a53489782764805520add3e94384b498017796fb86dc0abfd08c0148c730ac2d4fed75c099d8dcbb549abe4e2b9f0c1262c0de3b00dcbad70ad0a9a21e615eb4db84932582b52b63e186bd41141635e4e11197433d9c9b9753c29e1ff9f41563c833241de8b099ca1bdf473e2e999db4ba0b427b62b6000234e344abd394d59e83b4106fc8fa5f9d4983fe1029c254fc3290fdbf06ec295b121bb0d3d4a115c92acd5";
    fn from_be(b: &[u8; 256]) -> [u64; 32] {
        std::array::from_fn(|i| {
            u64::from_be_bytes(b[256 - (i + 1) * 8..256 - i * 8].try_into().unwrap())
        })
    }
    fn from_hex(h: &str) -> [u64; 32] {
        from_be(&std::array::from_fn(|i| {
            u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()
        }))
    }
    fn mul_mod(a: &[u64; 32], b: &[u64; 32], m: &[u64; 32]) -> [u64; 32] {
        let mut p = [0u64; 64];
        for i in 0..32 {
            let mut c = 0u128;
            for j in 0..32 {
                let v = u128::from(a[i]) * u128::from(b[j]) + u128::from(p[i + j]) + c;
                (p[i + j], c) = (v as u64, v >> 64);
            }
            p[i + 32] = c as u64;
        }
        let mut r = [0u64; 33];
        for bit in (0..4096).rev() {
            let mut c = (p[bit / 64] >> (bit % 64)) & 1;
            for x in &mut r {
                let nxt = (*x >> 63) & 1;
                (*x, c) = ((*x << 1) | c, nxt);
            }
            let ge = r[32] != 0
                || (0..32)
                    .rev()
                    .find_map(|i| match r[i].cmp(&m[i]) {
                        Ordering::Equal => None,
                        o => Some(o != Ordering::Less),
                    })
                    .unwrap_or(true);
            if ge {
                let mut bw = 0u128;
                for i in 0..32 {
                    let d = u128::from(r[i]).wrapping_sub(u128::from(m[i]) + bw);
                    (r[i], bw) = (d as u64, (d >> 127) & 1);
                }
                r[32] = r[32].wrapping_sub(bw as u64);
            }
        }
        r[..32].try_into().unwrap()
    }
    pub fn sign_jwt(claims: &Value, kid: &str) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"alg":"RS256","typ":"JWT","kid":kid}).to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let digest = Sha256::digest(input.as_bytes());
        const PFX: [u8; 19] = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let mut em = [0xffu8; 256];
        (em[0], em[1]) = (0, 1);
        let t = 256 - PFX.len() - digest.len();
        em[t - 1] = 0;
        em[t..t + PFX.len()].copy_from_slice(&PFX);
        em[t + PFX.len()..].copy_from_slice(&digest);
        let (n, d, mut cur, mut acc) = (from_hex(N_HEX), from_hex(D_HEX), from_be(&em), [0u64; 32]);
        acc[0] = 1;
        for limb in d {
            for bit in 0..64 {
                if (limb >> bit) & 1 == 1 {
                    acc = mul_mod(&acc, &cur, &n);
                }
                cur = mul_mod(&cur, &cur, &n);
            }
        }
        let mut sig = [0u8; 256];
        for (i, l) in acc.iter().enumerate() {
            sig[256 - (i + 1) * 8..256 - i * 8].copy_from_slice(&l.to_be_bytes());
        }
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

fn now_secs() -> u64 {
    model::time::now_secs()
}
struct Creds(String, String, Option<String>);
impl Creds {
    fn from_temp(t: TemporaryCredentials) -> Self {
        Self(
            t.access_key_id,
            t.secret_access_key.expose_secret().to_owned(),
            Some(t.session_token),
        )
    }
    fn no_tok(&self) -> Self {
        Self(self.0.clone(), self.1.clone(), None)
    }
}

async fn sts_assume_role_sigv4(
    authority: &Authority,
    c: &Creds,
    params: AssumeRoleRequest<'_>,
) -> Result<auth::sts::assume::AssumedRoleCredentials> {
    let body = b"Action=AssumeRole&Version=2011-06-15";
    let (host, dt, hash) = (
        "sts.gamja.internal",
        format_amz_date(now_secs()),
        sha256_hex(body),
    );
    let mut sh = vec![
        ("host", host),
        (contracts::headers::amz::CONTENT_SHA256, &hash),
        (contracts::headers::amz::DATE, &dt),
    ];
    if let Some(t) = c.2.as_deref() {
        sh.push((contracts::headers::amz::SECURITY_TOKEN, t));
    }
    sh.sort_by_key(|a| a.0);
    let az = auth_sign_v4(
        SigV4Credentials {
            access_key: &c.0,
            secret_key: &c.1,
            region: "us-east-1",
            service: "sts",
        },
        "POST",
        "/",
        "",
        &sh,
        &dt,
        &hash,
    );
    let mut hdrs = http::HeaderMap::new();
    hdrs.insert("host", host.parse().unwrap());
    hdrs.insert(contracts::headers::amz::DATE, dt.parse().unwrap());
    hdrs.insert(
        contracts::headers::amz::CONTENT_SHA256,
        hash.parse().unwrap(),
    );
    if let Some(t) = c.2.as_deref() {
        hdrs.insert(contracts::headers::amz::SECURITY_TOKEN, t.parse().unwrap());
    }
    hdrs.insert("authorization", az.parse().unwrap());
    authority
        .assume_role_sigv4(
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &hdrs,
                body,
            },
            params,
        )
        .await
}

async fn http(
    addr: SocketAddr,
    m: &str,
    path: &str,
    hdrs: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, String) {
    let mut req = format!(
        "{m} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in hdrs {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut raw = vec![];
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.lines();
    let st = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let rh = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().into()))
        })
        .collect();
    (st, rh, resp.into())
}

async fn signed(
    addr: SocketAddr,
    path: &str,
    ct: &str,
    tgt: Option<&str>,
    svc: &str,
    c: &Creds,
    body: &[u8],
) -> (u16, String) {
    let (host, dt, hash) = (
        addr.to_string(),
        format_amz_date(now_secs()),
        sha256_hex(body),
    );
    let mut sh = vec![
        ("host", host.as_str()),
        (contracts::headers::amz::CONTENT_SHA256, &hash),
        (contracts::headers::amz::DATE, &dt),
    ];
    if let Some(t) = c.2.as_deref() {
        sh.push((contracts::headers::amz::SECURITY_TOKEN, t));
    }
    if let Some(t) = tgt {
        sh.push((contracts::headers::amz::TARGET, t));
    }
    sh.sort_by_key(|a| a.0);
    let az = auth_sign_v4(
        SigV4Credentials {
            access_key: &c.0,
            secret_key: &c.1,
            region: "us-east-1",
            service: svc,
        },
        "POST",
        path,
        "",
        &sh,
        &dt,
        &hash,
    );
    let mut h = vec![
        ("Content-Type", ct),
        ("X-Amz-Date", &dt),
        ("X-Amz-Content-Sha256", &hash),
        ("Authorization", &az),
    ];
    if let Some(t) = tgt {
        h.push(("X-Amz-Target", t));
    }
    if let Some(t) = c.2.as_deref() {
        h.push(("X-Amz-Security-Token", t));
    }
    let (st, _, resp) = http(addr, "POST", path, &h, body).await;
    (st, resp)
}
async fn ddb(addr: SocketAddr, op: &str, c: &Creds, body: &Value) -> (u16, Value) {
    let tgt = format!("DynamoDB_20120810.{op}");
    let (st, s) = signed(
        addr,
        "/",
        "application/json",
        Some(&tgt),
        "dynamodb",
        c,
        &serde_json::to_vec(body).unwrap(),
    )
    .await;
    (st, serde_json::from_str(&s).unwrap_or(Value::Null))
}
async fn vec_q(addr: SocketAddr, c: &Creds, body: &Value) -> (u16, Value) {
    let mut payload = body.clone();
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("TableName".into(), json!("orders"));
    }
    let (st, s) = signed(
        addr,
        "/",
        "application/json",
        Some("GamjaVector_20260101.QueryVectors"),
        "gamjavector",
        c,
        &serde_json::to_vec(&payload).unwrap(),
    )
    .await;
    (st, serde_json::from_str(&s).unwrap_or(Value::Null))
}

async fn mock_oidc() -> (String, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let iss = format!("http://{}", l.local_addr().unwrap());
    let ic = iss.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut s, _) = streaming::net::accept_resilient(&l).await;
            let iss = ic.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                let path = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                let (st, b) = match path.as_str() {
                    "/.well-known/openid-configuration" => ("200 OK", json!({"issuer":iss,"jwks_uri":format!("{iss}/jwks"),"response_types_supported":["id_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}).to_string()),
                    "/jwks" => ("200 OK", json!({"keys":[{"kty":"RSA","kid":"k1","alg":"RS256","use":"sig","n":rs256::N_B64,"e":rs256::E_B64}]}).to_string()),
                    _ => ("404 Not Found", "{}".into()),
                };
                let _ = s.write_all(format!("HTTP/1.1 {st}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()).as_bytes()).await;
            });
        }
    });
    (iss, task)
}

#[tokio::test]
async fn gw_table_k8s_irsa_sts_chaining_and_managed_service_account_e2e() -> Result<()> {
    let (iss, oidc_task) = mock_oidc().await;
    let (r_ent, r_h1, r_h2) = (
        "arn:aws:iam::123456789012:role/k8s-table-entry",
        "arn:aws:iam::123456789012:role/k8s-table-hop1",
        "arn:aws:iam::123456789012:role/k8s-table-hop2",
    );
    let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    let mut cfg = Config::new("http://127.0.0.1:8080")?;
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("GwTable-Admin-Pass-1234!".into()));
    cfg.providers.workload_oidc = vec![WorkloadOidcConfig::new(
        "k8s-table",
        &iss,
        vec!["gamja-sts".into()],
    )];
    let auth = Authority::new(tables, cfg).await?;
    let root = ActorAuthority::root();
    auth.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "123456789012".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    for (pname, pjson) in [
        (
            "entry-pol",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*","sts:AssumeRole"],"Resource":"*"}]}"#,
        ),
        (
            "hop1-pol",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:GetItem","dynamodb:PutItem","gamjavector:QueryVectors","sts:AssumeRole"],"Resource":"arn:aws:dynamodb:us-east-1:000000000000:table/orders"}]}"#,
        ),
        (
            "hop2-pol",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}"#,
        ),
        (
            "tenant-leading-keys-pol",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:PutItem","dynamodb:GetItem","dynamodb:UpdateItem","dynamodb:DeleteItem","dynamodb:Query","dynamodb:BatchGetItem","dynamodb:BatchWriteItem","dynamodb:TransactGetItems","dynamodb:TransactWriteItems"],"Resource":"arn:aws:dynamodb:us-east-1:000000000000:table/orders","Condition":{"ForAllValues:StringEquals":{"dynamodb:LeadingKeys":["${aws:PrincipalTag/tenant_id}"]}}}]}"#,
        ),
    ] {
        auth.authz_store().upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "123456789012".into(),
                name: pname.into(),
                description: None,
                policy_json: pjson.into(),
            },
        )?;
    }
    let web_trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":"system:serviceaccount:prod-apps:table-worker"}}}]}"#;
    let h1_trust = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"{r_ent}"}},"Action":"sts:AssumeRole"}}]}}"#
    );
    let h2_trust = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"{r_h1}"}},"Action":"sts:AssumeRole"}}]}}"#
    );
    let tenant_trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["sts:AssumeRoleWithWebIdentity","sts:TagSession"]}]}"#;
    for (rname, trust, pol) in [
        ("k8s-table-entry", web_trust, "entry-pol"),
        ("k8s-table-hop1", h1_trust.as_str(), "hop1-pol"),
        ("k8s-table-hop2", h2_trust.as_str(), "hop2-pol"),
        ("tenant-ddb-worker", tenant_trust, "tenant-leading-keys-pol"),
    ] {
        auth.authz_store().upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "123456789012".into(),
                name: rname.into(),
                description: None,
                trust_policy_json: trust.into(),
                attached_policies: vec![pol.into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
    }
    auth.sync_authz_epoch()?;
    let auth_srv = Arc::clone(&auth)
        .serve("127.0.0.1:0".parse().unwrap())
        .await?;
    let auth_addr = auth_srv.local_addr();

    let mut orders = make_schema(20, "orders", true, 0, 0);
    orders.vector_indexes.push(VectorIndexSpec {
        name: "emb_idx".into(),
        vector_attr: "emb".into(),
        dimension: 2,
        metric: DistanceMetric::Cosine,
        quantization: QuantizationKind::Float32,
        nlist: 4,
    });
    let secret_tbl = make_schema(21, "secret_tbl", true, 0, 0);
    let cluster = MapCluster::with_ports(
        Some(orders.clone()),
        Some(split_dir(orders.id, 1, &[])),
        BTreeMap::from([(PartitionId(1), Arc::new(MockPart::default()))]),
    );
    cluster
        .dirs
        .lock()
        .unwrap()
        .insert(secret_tbl.id, Arc::new(split_dir(secret_tbl.id, 1, &[])));
    cluster
        .schemas
        .lock()
        .unwrap()
        .insert(secret_tbl.name.clone(), secret_tbl);

    let ver = Arc::new(SigV4Verifier::new(
        "us-east-1",
        300,
        Some(Arc::clone(&auth)),
    )?);
    let app = GatewayApp::new(
        cluster.clone(),
        cluster.clone(),
        cluster,
        Arc::new(test_adm()),
        ver,
        4 << 20,
        Duration::from_secs(10),
    );
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let tbl = l.local_addr()?;
    let (stop_tx, stop_rx) = watch::channel(false);
    let tbl_task = tokio::spawn(async move {
        serve_http(l, app, 32, Duration::from_secs(5), stop_rx)
            .await
            .unwrap();
    });

    // 1. K8s IRSA JWT -> STS AssumeRoleWithWebIdentity -> DynamoDB/Vector + AssumeRole hop1/hop2.
    let now = now_secs();
    let jwt = rs256::sign_jwt(
        &json!({
            "iss": iss, "sub": "system:serviceaccount:prod-apps:table-worker", "aud": ["gamja-sts"],
            "iat": now.saturating_sub(5), "nbf": now.saturating_sub(5), "exp": now + 3600,
            "kubernetes.io": {"namespace":"prod-apps","serviceaccount":{"name":"table-worker","uid":"sa-1"},"pod":{"name":"w-0","uid":"p-1"}}
        }),
        "k1",
    );
    let sp = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:PutItem","dynamodb:GetItem","gamjavector:QueryVectors","sts:AssumeRole"],"Resource":["arn:aws:dynamodb:us-east-1:000000000000:table/orders","arn:aws:iam::123456789012:role/k8s-table-hop1"]}]}"#;
    let c0 = Creds::from_temp(
        auth.assume_web_identity_params(AssumeWebIdentityParams {
            token: &jwt,
            role_arn: r_ent,
            session_name: "k8s-tbl",
            duration_seconds: Some(1800),
            session_policy_json: Some(sp),
            ..Default::default()
        })
        .await?,
    );
    assert!(c0.0.starts_with("ASIA") && c0.0.len() == 20);

    let put_b = json!({"TableName":"orders","Item":{"pk":{"S":"ord-1"},"sk":{"N":"1"},"emb":{"V":[1.0,0.0]}}});
    let get_b = json!({"TableName":"orders","Key":{"pk":{"S":"ord-1"},"sk":{"N":"1"}}});
    let vec_b = json!({"IndexName":"emb_idx","Vector":[1.0,0.0],"TopK":3});
    let deny = Some(DynamoErrorCode::AccessDeniedException.wire_type());
    let unrec = Some(DynamoErrorCode::UnrecognizedClientException.wire_type());

    assert_eq!(ddb(tbl, "PutItem", &c0, &put_b).await.0, 200);
    let (st, r) = ddb(tbl, "GetItem", &c0, &get_b).await;
    assert_eq!((st, r["Item"]["pk"]["S"].as_str()), (200, Some("ord-1")));
    assert_eq!(
        vec_q(tbl, &c0, &vec_b).await.1["Hits"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    for (op, cr, exp) in [
        ("DeleteItem", &c0, &deny),
        ("GetItem", &c0.no_tok(), &unrec),
    ] {
        let (st, e) = ddb(tbl, op, cr, &get_b).await;
        assert_eq!((st, e["__type"].as_str()), (400, exp.as_deref()));
    }

    let c1 = Creds::from_temp(
        sts_assume_role_sigv4(
            &auth,
            &c0,
            AssumeRoleRequest {
                role_arn: r_h1,
                role_session_name: "hop1-ro",
                duration_seconds: Some(900),
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"arn:aws:dynamodb:us-east-1:000000000000:table/orders"}]}"#,
                ),
                ..Default::default()
            },
        )
        .await?
        .credentials,
    );
    assert_eq!(ddb(tbl, "GetItem", &c1, &get_b).await.0, 200);
    assert_eq!(
        ddb(tbl, "PutItem", &c1, &put_b).await.1["__type"].as_str(),
        deny.as_deref()
    );
    assert!(matches!(
        sts_assume_role_sigv4(
            &auth,
            &c1,
            AssumeRoleRequest {
                role_arn: r_h2,
                role_session_name: "hop2-denied",
                ..Default::default()
            },
        )
        .await,
        Err(model::Error::Unauthorized)
    ));

    // 1b. dynamodb:LeadingKeys row-level tenant isolation via PrincipalTag/tenant_id.
    let t_jwt = rs256::sign_jwt(
        &json!({
            "iss": iss, "sub": "system:serviceaccount:prod-apps:table-worker", "aud": ["gamja-sts"],
            "iat": now.saturating_sub(5), "nbf": now.saturating_sub(5), "exp": now + 3600,
            "tenant_id": "acme"
        }),
        "k1",
    );
    let t_tags = [("tenant_id".to_owned(), "acme".to_owned())];
    let ct = Creds::from_temp(
        auth.assume_web_identity_params(AssumeWebIdentityParams {
            token: &t_jwt,
            role_arn: "arn:aws:iam::123456789012:role/tenant-ddb-worker",
            session_name: "acme-ddb",
            duration_seconds: Some(1800),
            tags: &t_tags,
            ..Default::default()
        })
        .await?,
    );
    let acme_put = json!({"TableName":"orders","Item":{"pk":{"S":"acme"},"sk":{"N":"1"}}});
    let beta_put = json!({"TableName":"orders","Item":{"pk":{"S":"beta"},"sk":{"N":"1"}}});
    let acme_get = json!({"TableName":"orders","Key":{"pk":{"S":"acme"},"sk":{"N":"1"}}});
    let beta_get = json!({"TableName":"orders","Key":{"pk":{"S":"beta"},"sk":{"N":"1"}}});
    let acme_q = json!({"TableName":"orders","KeyConditionExpression":"#p = :v","ExpressionAttributeNames":{"#p":"pk"},"ExpressionAttributeValues":{":v":{"S":"acme"}}});
    let beta_q = json!({"TableName":"orders","KeyConditionExpression":"#p = :v","ExpressionAttributeNames":{"#p":"pk"},"ExpressionAttributeValues":{":v":{"S":"beta"}}});
    let batch_mixed = json!({"RequestItems":{"orders":{"Keys":[{"pk":{"S":"acme"},"sk":{"N":"1"}},{"pk":{"S":"beta"},"sk":{"N":"1"}}]}}});
    let batch_acme =
        json!({"RequestItems":{"orders":{"Keys":[{"pk":{"S":"acme"},"sk":{"N":"1"}}]}}});
    let tx_beta = json!({"TransactItems":[{"Put":{"TableName":"orders","Item":{"pk":{"S":"beta"},"sk":{"N":"1"}}}}]});

    assert_eq!(ddb(tbl, "PutItem", &ct, &acme_put).await.0, 200);
    assert_eq!(ddb(tbl, "GetItem", &ct, &acme_get).await.0, 200);
    assert_ne!(
        ddb(tbl, "Query", &ct, &acme_q).await.1["__type"].as_str(),
        deny.as_deref()
    );
    assert_ne!(
        ddb(tbl, "BatchGetItem", &ct, &batch_acme).await.1["__type"].as_str(),
        deny.as_deref()
    );

    for (op, body) in [
        ("PutItem", &beta_put),
        ("GetItem", &beta_get),
        ("Query", &beta_q),
        ("BatchGetItem", &batch_mixed),
        ("TransactWriteItems", &tx_beta),
    ] {
        let (st_bad, e_bad) = ddb(tbl, op, &ct, body).await;
        assert_eq!(
            (st_bad, e_bad["__type"].as_str()),
            (400, deny.as_deref()),
            "expected LeadingKeys deny for {op}"
        );
    }

    // 2. Managed static IAM key (AKIA): allow, out-of-policy deny, quarantine, PATCH disable/narrow, DELETE.
    let org = "http://127.0.0.1:8080";
    let (st, hdrs, lbody) = http(
        auth_addr,
        "POST",
        "/auth/local/login",
        &[("Content-Type", "application/json"), ("Origin", org)],
        json!({"username":"admin","password":"GwTable-Admin-Pass-1234!"})
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(st, 200);
    let ck = hdrs
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let csrf = serde_json::from_str::<Value>(&lbody).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let ah = [
        ("Content-Type", "application/json"),
        ("Cookie", &ck),
        ("Origin", org),
        ("X-CSRF-Token", &csrf),
    ];

    let mut sas = vec![];
    for name in ["tbl-sa-patch", "tbl-sa-del"] {
        let req = json!({"name":name,"description":"e2e","policy_json":r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:PutItem","dynamodb:GetItem","gamjavector:QueryVectors"],"Resource":"arn:aws:dynamodb:us-east-1:000000000000:table/orders"}]}"#}).to_string();
        let (st, _, r) = http(
            auth_addr,
            "POST",
            "/auth/v1/static-keys",
            &ah,
            req.as_bytes(),
        )
        .await;
        assert_eq!(st, 201);
        let v: Value = serde_json::from_str(&r).unwrap();
        let c = Creds(
            v["access_key"].as_str().unwrap().into(),
            v["secret_access_key"].as_str().unwrap().into(),
            None,
        );
        assert!(
            c.0.starts_with("AKIA")
                && c.0.len() == 20
                && ddb(tbl, "PutItem", &c, &put_b).await.0 == 200
                && vec_q(tbl, &c, &vec_b).await.0 == 200
        );
        sas.push(c);
    }
    let (sa_p, sa_d) = (&sas[0], &sas[1]);
    assert_eq!(
        ddb(
            tbl,
            "GetItem",
            sa_p,
            &json!({"TableName":"secret_tbl","Key":{"pk":{"S":"k"},"sk":{"N":"1"}}})
        )
        .await
        .1["__type"]
            .as_str(),
        deny.as_deref()
    );

    auth.replace_quarantine_list(vec![QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: sa_p.0.clone(),
            reason: "e2e".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-1".into(),
        quarantined_at_ms: now * 1000,
        quarantined_by: "admin".into(),
    }])?;
    assert_eq!(
        ddb(tbl, "PutItem", sa_p, &put_b).await.1["__type"].as_str(),
        deny.as_deref()
    );
    assert_eq!(ddb(tbl, "GetItem", sa_p, &get_b).await.0, 200);
    auth.set_quarantine_block_reads(true);
    assert_eq!(
        ddb(tbl, "GetItem", sa_p, &get_b).await.1["__type"].as_str(),
        deny.as_deref()
    );
    auth.set_quarantine_block_reads(false);
    auth.replace_quarantine_list(vec![])?;

    let pp = format!("/auth/v1/static-keys/{}", sa_p.0);
    assert_eq!(
        http(auth_addr, "PATCH", &pp, &ah, br#"{"disabled":true}"#)
            .await
            .0,
        200
    );
    assert_eq!(
        ddb(tbl, "GetItem", sa_p, &get_b).await.1["__type"].as_str(),
        unrec.as_deref()
    );
    let narrow = json!({"disabled":false,"policy_json":r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"arn:aws:dynamodb:us-east-1:000000000000:table/orders"}]}"#}).to_string();
    assert_eq!(
        http(auth_addr, "PATCH", &pp, &ah, narrow.as_bytes())
            .await
            .0,
        200
    );
    assert_eq!(ddb(tbl, "GetItem", sa_p, &get_b).await.0, 200);
    assert_eq!(
        ddb(tbl, "PutItem", sa_p, &put_b).await.1["__type"].as_str(),
        deny.as_deref()
    );
    assert_eq!(
        http(
            auth_addr,
            "DELETE",
            &format!("/auth/v1/static-keys/{}", sa_d.0),
            &ah[1..],
            b""
        )
        .await
        .0,
        204
    );
    assert_eq!(
        ddb(tbl, "GetItem", sa_d, &get_b).await.1["__type"].as_str(),
        unrec.as_deref()
    );

    let parsed: TableGatewayConfig = toml::from_str("[auth]\npublic_origin = \"https://table.example.com\"\ntrusted_proxy_cidrs = [\"10.0.0.0/8\"]\n[[auth.workload_oidc_issuers]]\nname = \"k8s-prod\"\nissuer_url = \"https://kubernetes.default.svc.cluster.local\"\naudiences = [\"gamja-sts\"]\nallowed_algorithms = [\"RS256\", \"ES256\", \"EdDSA\"]\nenabled = true\n").unwrap();
    parsed.validate()?;
    assert_eq!(parsed.auth.workload_oidc_issuers.len(), 1);

    let _ = stop_tx.send(true);
    tbl_task.await.unwrap();
    auth_srv.shutdown().await?;
    auth.quiesce(Duration::from_secs(2)).await?;
    oidc_task.abort();
    Ok(())
}

#[tokio::test]
async fn table_gateway_syncs_quarantine_from_agent_and_rejects_requests() -> Result<()> {
    let mem_tables = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(Arc::clone(&mem_tables));
    let quarantine_tid = platform.ensure_table(&shield_quarantine_spec())?;

    // Pre-seed a managed Service Account in the shared `_gamja.auth.sessions` table.
    let mut seed_cfg = Config::new("http://127.0.0.1:8080")?;
    seed_cfg.network.allow_insecure_loopback = true;
    seed_cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("GwTable-Admin-Pass-1234!".into()));
    let seed_auth = Authority::new(platform, seed_cfg).await?;
    let seed_srv = Arc::clone(&seed_auth)
        .serve("127.0.0.1:0".parse().unwrap())
        .await?;
    let seed_addr = seed_srv.local_addr();
    let org = "http://127.0.0.1:8080";
    let (st, hdrs, lbody) = http(
        seed_addr,
        "POST",
        "/auth/local/login",
        &[("Content-Type", "application/json"), ("Origin", org)],
        json!({"username":"admin","password":"GwTable-Admin-Pass-1234!"})
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(st, 200);
    let ck = hdrs
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let csrf = serde_json::from_str::<Value>(&lbody).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let sa_req = json!({
        "name": "tbl-quarantine-sa",
        "description": "quarantine sync e2e",
        "policy_json": r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:PutItem","dynamodb:GetItem"],"Resource":"*"}]}"#
    })
    .to_string();
    let (st, _, r) = http(
        seed_addr,
        "POST",
        "/auth/v1/static-keys",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &ck),
            ("Origin", org),
            ("X-CSRF-Token", &csrf),
        ],
        sa_req.as_bytes(),
    )
    .await;
    assert_eq!(st, 201);
    let v: Value = serde_json::from_str(&r).unwrap();
    let sa_creds = Creds(
        v["access_key"].as_str().unwrap().into(),
        v["secret_access_key"].as_str().unwrap().into(),
        None,
    );
    seed_srv.shutdown().await?;
    seed_auth.quiesce(Duration::from_secs(2)).await?;

    // Start a mock Agent exposing `/v1/platform-table/{rpc,ensure}` over mTLS.
    let now = pki::now_secs();
    let (mat, ca_auth) = pki::CaAuthority::generate("gw-table-sts-test", now)?;
    let ca = mat.cert_pem.into_bytes();
    let dns = ["localhost".to_owned()];
    let ips = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    let issue = |serial: u64, role: pki::PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec())?;
        let signed = ca_auth.sign_leaf(&pki::LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now,
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    };
    let (srv_cert, srv_key) = issue(10, pki::PeerRole::Agent, "agent-1")?;
    let (cli_cert, cli_key) = issue(11, pki::PeerRole::GatewayTable, "gw-table-1")?;
    let tls_dir_guard = tempfile::tempdir().map_err(model::Error::backend)?;
    let client_tls_dir = tls_dir_guard.path().join("client-tls");
    transport::bootstrap::write_pki_files_atomic(&client_tls_dir, &ca, &cli_cert, &cli_key)?;
    let mut table_svc =
        transport::TableServices::new(Arc::clone(&mem_tables) as Arc<dyn TablePort>);
    table_svc.directory = Some(Arc::clone(&mem_tables) as Arc<dyn PartitionDirectoryPort>);
    table_svc.platform_ensure = Some(Arc::clone(&mem_tables) as Arc<dyn PlatformTableEnsurePort>);
    let svcs = transport::MultiplexServices::default().with_table(table_svc);
    let agent = transport::start_multiplex_tls(
        transport::ServerConfig::mtls(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            0,
        ))),
        svcs,
        &srv_cert,
        &srv_key,
        &ca,
    )?;

    let mut cfg = TableGatewayConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        metrics_bind: None,
        bootstrap: Some(transport::BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: Some(client_tls_dir),
        }),
        ..TableGatewayConfig::default()
    };
    cfg.auth.public_origin = org.into();
    cfg.auth.allow_insecure_loopback = true;

    let gw = crate::TableGatewayNode::start(cfg).await?;
    let addr = gw.http_addr();
    let put_body = json!({"TableName":"orders","Item":{"pk":{"S":"k1"},"sk":{"N":"1"}}});
    let deny = Some(format!(
        "com.amazonaws.dynamodb.v20120810#{}",
        DynamoErrorCode::AccessDeniedException.as_str()
    ));

    // 1. Before quarantine: SigV4 + IAM passes (request reaches table backend rather than AccessDeniedException).
    let (_, pre_body) = ddb(addr, "PutItem", &sa_creds, &put_body).await;
    assert_ne!(pre_body["__type"].as_str(), deny.as_deref());

    // 2. Agent publishes principal in `_gamja.shield.quarantine` -> gw-table syncs & denies!
    let q = QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: sa_creds.0.clone(),
            reason: "ransomware suspected".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-tbl-1".into(),
        quarantined_at_ms: now_secs() * 1000,
        quarantined_by: "controller".into(),
    };
    mem_tables.put_item(&PutItemReq {
        table_id: quarantine_tid,
        item: BTreeMap::from([
            ("principal_id".into(), AttributeValue::S(sa_creds.0.clone())),
            (
                "record".into(),
                AttributeValue::B(serde_json::to_vec(&q).unwrap()),
            ),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    gw.sync_quarantine_now()?;
    assert!(gw.authority().unwrap().is_quarantined(&sa_creds.0));

    let (q_st, q_body) = ddb(addr, "PutItem", &sa_creds, &put_body).await;
    assert_eq!(q_st, 400);
    assert_eq!(q_body["__type"].as_str(), deny.as_deref());

    // 3. Clearing quarantine entry on agent and re-syncing restores access immediately.
    mem_tables.delete_item(&DeleteItemReq {
        table_id: quarantine_tid,
        key: TableKey {
            pk: KeyScalar::String(sa_creds.0.clone()),
            sk: None,
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    gw.sync_quarantine_now()?;
    assert!(!gw.authority().unwrap().is_quarantined(&sa_creds.0));
    let (_, post_body) = ddb(addr, "PutItem", &sa_creds, &put_body).await;
    assert_ne!(post_body["__type"].as_str(), deny.as_deref());

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
