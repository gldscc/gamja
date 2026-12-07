use super::*;
use auth::{
    Authority, Config, WorkloadOidcConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
};
use contracts::{
    security_shield::QuarantinedPrincipal,
    table::{
        AttributeValue, DeleteItemReq, KeyScalar, PutItemReq, ReturnValues, TableKey,
        platform_specs::shield_quarantine_spec,
    },
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

mod rs256 {
    use super::*;
    use std::cmp::Ordering;

    pub const N_B64: &str = "0gfAvmldUuMyvPgbEDPy3LWyy25cXUdBvkJubekItQDjXO0uEjPvxlyyNmF_NadprBCFMWYpJBiTW2zzgX6VzRNG6JfJNJC2vzGlIqU1YUSCuulAku7T9LeXFmRsBVQRwl309hE14PzfOwZgbDun0FD8g0UUTRFQWYxhwD7gVniMr0uwpSY3XtFp1IUvWGErlwf7Mgj0sxcWYsotQxVH05k3AGkJMLdRsrujsBjPXd61TX8GSX4IYIOoQA-5G3AiyLo5msJ_iBH1qa3MstpVQ9PM3-9Hf1sP2cXMUf5fsDwitH2QVMlEr_MQOrRLXUMUp5595gW7MrCsEKVYH8nWWQ";
    pub const E_B64: &str = "AQAB";
    const N_HEX: &str = "d207c0be695d52e332bcf81b1033f2dcb5b2cb6e5c5d4741be426e6de908b500e35ced2e1233efc65cb236617f35a769ac10853166292418935b6cf3817e95cd1346e897c93490b6bf31a522a535614482bae94092eed3f4b79716646c055411c25df4f61135e0fcdf3b06606c3ba7d050fc8345144d1150598c61c03ee056788caf4bb0a526375ed169d4852f58612b9707fb3208f4b3171662ca2d431547d3993700690930b751b2bba3b018cf5ddeb54d7f06497e086083a8400fb91b7022c8ba399ac27f8811f5a9adccb2da5543d3ccdfef477f5b0fd9c5cc51fe5fb03c22b47d9054c944aff3103ab44b5d4314a79e7de605bb32b0ac10a5581fc9d659";
    const D_HEX: &str = "3fe165c94448c336212f8292d0a9cc3b3ef463956c785e7ceb7e4f1214e7b60dd0196a7631c9242b83f41c40292dcb7e837bfed6d888b8d6d4b2e0ff6b2a722b8eaa6982090b78dc6c68901e6a7b42db509bc2e80608a7e4ed960194879a53489782764805520add3e94384b498017796fb86dc0abfd08c0148c730ac2d4fed75c099d8dcbb549abe4e2b9f0c1262c0de3b00dcbad70ad0a9a21e615eb4db84932582b52b63e186bd41141635e4e11197433d9c9b9753c29e1ff9f41563c833241de8b099ca1bdf473e2e999db4ba0b427b62b6000234e344abd394d59e83b4106fc8fa5f9d4983fe1029c254fc3290fdbf06ec295b121bb0d3d4a115c92acd5";

    fn b64url(inp: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(inp.len().div_ceil(3) * 4);
        for c in inp.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            if c.len() > 1 {
                out.push(T[((n >> 6) & 63) as usize] as char);
            }
            if c.len() > 2 {
                out.push(T[(n & 63) as usize] as char);
            }
        }
        out
    }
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
        let mut prod = [0u64; 64];
        for i in 0..32 {
            let mut c = 0u128;
            for j in 0..32 {
                let v = u128::from(a[i]) * u128::from(b[j]) + u128::from(prod[i + j]) + c;
                (prod[i + j], c) = (v as u64, v >> 64);
            }
            prod[i + 32] = c as u64;
        }
        let mut rem = [0u64; 33];
        for bit in (0..4096).rev() {
            let mut c = (prod[bit / 64] >> (bit % 64)) & 1;
            for r in &mut rem {
                let nxt = (*r >> 63) & 1;
                (*r, c) = ((*r << 1) | c, nxt);
            }
            let cmp = (0..32).rev().find_map(|i| match rem[i].cmp(&m[i]) {
                Ordering::Equal => None,
                o => Some(o),
            });
            if rem[32] != 0 || cmp != Some(Ordering::Less) {
                let mut bw = 0u128;
                for i in 0..32 {
                    let d = u128::from(rem[i]).wrapping_sub(u128::from(m[i]) + bw);
                    (rem[i], bw) = (d as u64, (d >> 127) & 1);
                }
                rem[32] = rem[32].wrapping_sub(bw as u64);
            }
        }
        rem[..32].try_into().unwrap()
    }
    pub fn sign_jwt(claims: &serde_json::Value, kid: &str) -> String {
        let hdr = serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": kid});
        let input = format!(
            "{}.{}",
            b64url(hdr.to_string().as_bytes()),
            b64url(claims.to_string().as_bytes())
        );
        let digest = Sha256::digest(input.as_bytes());
        const PFX: [u8; 19] = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let mut em = [0xffu8; 256];
        (em[0], em[1]) = (0, 1);
        let t0 = 256 - PFX.len() - digest.len();
        em[t0 - 1] = 0;
        em[t0..t0 + PFX.len()].copy_from_slice(&PFX);
        em[t0 + PFX.len()..].copy_from_slice(&digest);
        let (n, d) = (from_hex(N_HEX), from_hex(D_HEX));
        let (mut acc, mut cur) = ([0u64; 32], from_be(&em));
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
        format!("{input}.{}", b64url(&sig))
    }
}

fn form_encode(params: &[(&str, &str)]) -> String {
    let pct = |s: &str| -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    params
        .iter()
        .map(|(k, v)| format!("{}={}", pct(k), pct(v)))
        .collect::<Vec<_>>()
        .join("&")
}

async fn start_mock_oidc() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let iss_c = issuer.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut s, _) = streaming::net::accept_resilient(&listener).await;
            let iss = iss_c.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (st, body) = match path {
                    "/.well-known/openid-configuration" => ("200 OK", serde_json::json!({"issuer": iss, "jwks_uri": format!("{iss}/openid/v1/jwks"), "response_types_supported": ["id_token"], "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"]}).to_string()),
                    "/openid/v1/jwks" => ("200 OK", serde_json::json!({"keys": [{"kty": "RSA", "kid": "k8s-sa-kid-1", "alg": "RS256", "use": "sig", "n": rs256::N_B64, "e": rs256::E_B64}]}).to_string()),
                    _ => ("404 Not Found", "{}".into()),
                };
                let resp = format!(
                    "HTTP/1.1 {st}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (issuer, task)
}

async fn sts_post(
    client: &transport::http_client::HttpClient,
    addr: SocketAddr,
    cred: Option<(&str, &str, &str)>,
    params: &[(&str, &str)],
) -> transport::http_client::HttpResponse {
    let body = form_encode(params);
    let host = addr.to_string();
    let mut req = transport::http_client::HttpRequest::post(format!("http://{host}/sts"))
        .header("content-type", "application/x-www-form-urlencoded")
        .unwrap();
    if let Some((ak, sk, tok)) = cred {
        let (date, hash) = (amz_date_now(), sha256_hex(body.as_bytes()));
        let hdrs = [
            ("host", host.as_str()),
            (contracts::headers::amz::CONTENT_SHA256, &hash),
            (contracts::headers::amz::DATE, &date),
            (contracts::headers::amz::SECURITY_TOKEN, tok),
        ];
        let creds = SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "sts",
        };
        let authz = sign_v4(creds, "POST", "/sts", "", &hdrs, &date, &hash);
        req = req
            .header("host", &host)
            .unwrap()
            .header(contracts::headers::amz::DATE, &date)
            .unwrap()
            .header(contracts::headers::amz::CONTENT_SHA256, &hash)
            .unwrap()
            .header(contracts::headers::amz::SECURITY_TOKEN, tok)
            .unwrap()
            .header("authorization", &authz)
            .unwrap();
    }
    client.send(req.body(body)).await.unwrap()
}

fn sts_creds(xml: &str) -> (String, String, String) {
    (
        xml_tag(xml, "AccessKeyId").into(),
        xml_tag(xml, "SecretAccessKey").into(),
        xml_tag(xml, "SessionToken").into(),
    )
}

#[tokio::test]
async fn gw_s3_k8s_irsa_sts_chaining_and_managed_service_account_e2e() -> Result<()> {
    let (k8s_issuer, k8s_task) = start_mock_oidc().await;
    let tables = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(Arc::clone(&tables));
    let outbox = Arc::new(MemAutoRag::default());
    let dir = tempfile::tempdir()?;
    let agent = start_agent_with_tables(&["prod", "restricted"], tables, outbox)?;

    let (r_entry, r_hop1, r_hop2) = (
        "arn:aws:iam::123456789012:role/k8s-entry",
        "arn:aws:iam::123456789012:role/k8s-hop1",
        "arn:aws:iam::123456789012:role/k8s-hop2",
    );
    let mut auth_cfg = Config::new("http://127.0.0.1:8080")?;
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("GwS3-Admin-Pass-1234!".into()));
    auth_cfg.providers.workload_oidc = vec![WorkloadOidcConfig::new(
        "k8s-prod",
        &k8s_issuer,
        vec!["gamja-sts".into()],
    )];
    let authority = Authority::new(platform.clone(), auth_cfg).await?;
    let root = ActorAuthority::root();
    authority.authz_store().upsert_namespace(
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
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","sts:AssumeRole"],"Resource":"*"}]}"#,
        ),
        (
            "hop1-pol",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","sts:AssumeRole"],"Resource":"arn:aws:s3:::prod/*"}]}"#,
        ),
        (
            "hop2-pol",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
        ),
        (
            "tenant-prefix-pol",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":"arn:aws:s3:::prod","Condition":{"StringLike":{"s3:prefix":["${aws:PrincipalTag/tenant_id}/*"]}}},{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":"arn:aws:s3:::prod/${aws:PrincipalTag/tenant_id}/*"}]}"#,
        ),
    ] {
        authority.authz_store().upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "123456789012".into(),
                name: pname.into(),
                description: None,
                policy_json: pjson.into(),
            },
        )?;
    }
    let web_trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":"system:serviceaccount:prod-apps:s3-worker"}}}]}"#.to_string();
    let hop1_trust = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"{r_entry}"}},"Action":"sts:AssumeRole"}}]}}"#
    );
    let hop2_trust = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"{r_hop1}"}},"Action":"sts:AssumeRole"}}]}}"#
    );
    let tenant_trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["sts:AssumeRoleWithWebIdentity","sts:TagSession"]}]}"#;
    for (rname, trust, pol) in [
        ("k8s-entry", web_trust.as_str(), "entry-pol"),
        ("k8s-hop1", hop1_trust.as_str(), "hop1-pol"),
        ("k8s-hop2", hop2_trust.as_str(), "hop2-pol"),
        ("tenant-worker", tenant_trust, "tenant-prefix-pol"),
    ] {
        authority.authz_store().upsert_role(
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
    authority.sync_authz_epoch()?;
    let auth_srv = authority
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await?;
    let auth_addr = auth_srv.local_addr();

    let gw_cfg = base_cfg(&dir.path().join("spool"), agent.address());
    let gw = S3GatewayNode::start(gw_cfg).await?;
    let (s3_addr, client) = (
        gw.s3_addr(),
        transport::http_client::HttpClient::new(Default::default()).unwrap(),
    );
    let s3 = |m, p, b, c| send_signed(&client, m, s3_addr, p, "", b, &[], c);
    let s3_q = |m, p, q, b, c| send_signed(&client, m, s3_addr, p, q, b, &[], c);

    // 1. K8s Projected SA JWT -> STS AssumeRoleWithWebIdentity -> AssumeRole hop1 -> hop2 denied.
    let now = now_secs();
    let claims = serde_json::json!({
        "iss": k8s_issuer, "sub": "system:serviceaccount:prod-apps:s3-worker", "aud": ["gamja-sts"],
        "iat": now.saturating_sub(5), "nbf": now.saturating_sub(5), "exp": now + 3600,
        "kubernetes.io": {"namespace": "prod-apps", "serviceaccount": {"name": "s3-worker", "uid": "sa-1"}, "pod": {"name": "s3-worker-0", "uid": "pod-1"}}
    });
    let jwt = rs256::sign_jwt(&claims, "k8s-sa-kid-1");
    let pol0 = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","sts:AssumeRole"],"Resource":["arn:aws:s3:::prod/irsa/*","arn:aws:iam::123456789012:role/k8s-hop1"]}]}"#;
    let r0 = sts_post(
        &client,
        auth_addr,
        None,
        &[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", r_entry),
            ("RoleSessionName", "k8s-s3-session"),
            ("DurationSeconds", "1800"),
            ("WebIdentityToken", &jwt),
            ("Policy", pol0),
        ],
    )
    .await;
    assert_eq!(r0.status, 200);
    let (ak0, sk0, tok0) = sts_creds(r0.text().unwrap());
    assert!(ak0.starts_with("GJAS"));
    let c0 = (ak0.as_str(), sk0.as_str(), Some(tok0.as_str()));
    assert_eq!(
        s3("PUT", "/prod/irsa/hello.txt", b"irsa-payload", c0)
            .await
            .status,
        200
    );
    let g0 = s3("GET", "/prod/irsa/hello.txt", b"", c0).await;
    assert_eq!(
        (g0.status.as_u16(), g0.body.as_ref()),
        (200, b"irsa-payload".as_slice())
    );
    assert_eq!(
        s3("PUT", "/prod/other/nope.txt", b"x", c0).await.status,
        403
    );

    let pol1 = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::prod/irsa/*"}]}"#;
    let r1 = sts_post(
        &client,
        auth_addr,
        Some((&ak0, &sk0, &tok0)),
        &[
            ("Action", "AssumeRole"),
            ("Version", "2011-06-15"),
            ("RoleArn", r_hop1),
            ("RoleSessionName", "hop1-ro"),
            ("DurationSeconds", "900"),
            ("Policy", pol1),
        ],
    )
    .await;
    assert_eq!(r1.status, 200);
    let (ak1, sk1, tok1) = sts_creds(r1.text().unwrap());
    let c1 = (ak1.as_str(), sk1.as_str(), Some(tok1.as_str()));
    assert_eq!(s3("GET", "/prod/irsa/hello.txt", b"", c1).await.status, 200);
    assert_eq!(
        s3("PUT", "/prod/irsa/blocked.txt", b"no", c1).await.status,
        403
    );
    let r2 = sts_post(
        &client,
        auth_addr,
        Some((&ak1, &sk1, &tok1)),
        &[
            ("Action", "AssumeRole"),
            ("Version", "2011-06-15"),
            ("RoleArn", r_hop2),
            ("RoleSessionName", "hop2"),
        ],
    )
    .await;
    assert_eq!(r2.status, 403);

    // 1b. Bucket Policy API (?policy) + same-account Allow/Deny + s3:prefix / tenant_id isolation.
    let admin_sts = sts_post(
        &client,
        auth_addr,
        None,
        &[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", r_entry),
            ("RoleSessionName", "policy-admin"),
            ("DurationSeconds", "1800"),
            ("WebIdentityToken", &jwt),
        ],
    )
    .await;
    assert_eq!(admin_sts.status, 200);
    let (adm_ak, adm_sk, adm_tok) = sts_creds(admin_sts.text().unwrap());
    let cadm = (adm_ak.as_str(), adm_sk.as_str(), Some(adm_tok.as_str()));
    assert_eq!(s3_q("GET", "/prod", "policy=", b"", cadm).await.status, 404);
    assert_eq!(
        s3_q("PUT", "/prod", "policy=", b"{bad json", cadm)
            .await
            .status,
        400
    );
    let bucket_pol = br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::prod/irsa/blocked-by-bucket.txt"},{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/tenant-worker"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::prod/shared/*"}]}"#;
    assert_eq!(
        s3_q("PUT", "/prod", "policy=", bucket_pol, cadm)
            .await
            .status,
        204
    );
    let got_pol = s3_q("GET", "/prod", "policy=", b"", cadm).await;
    assert_eq!(got_pol.status, 200);
    assert!(got_pol.text().unwrap().contains("blocked-by-bucket.txt"));
    assert_eq!(
        s3("PUT", "/prod/irsa/blocked-by-bucket.txt", b"x", cadm)
            .await
            .status,
        200
    );
    assert_eq!(
        s3("GET", "/prod/irsa/blocked-by-bucket.txt", b"", cadm)
            .await
            .status,
        403
    );

    let t_claims = serde_json::json!({
        "iss": k8s_issuer, "sub": "system:serviceaccount:prod-apps:s3-worker", "aud": ["gamja-sts"],
        "iat": now.saturating_sub(5), "nbf": now.saturating_sub(5), "exp": now + 3600,
        "tenant_id": "acme"
    });
    let t_jwt = rs256::sign_jwt(&t_claims, "k8s-sa-kid-1");
    let t_sts = sts_post(
        &client,
        auth_addr,
        None,
        &[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", "arn:aws:iam::123456789012:role/tenant-worker"),
            ("RoleSessionName", "acme-worker"),
            ("DurationSeconds", "1800"),
            ("WebIdentityToken", &t_jwt),
            ("Tags.member.1.Key", "tenant_id"),
            ("Tags.member.1.Value", "acme"),
        ],
    )
    .await;
    assert_eq!(t_sts.status, 200);
    let (tak, tsk, ttok) = sts_creds(t_sts.text().unwrap());
    let ct = (tak.as_str(), tsk.as_str(), Some(ttok.as_str()));
    assert_eq!(
        s3("PUT", "/prod/acme/item.txt", b"ok", ct).await.status,
        200
    );
    assert_eq!(
        s3("PUT", "/prod/shared/doc.txt", b"ok", cadm).await.status,
        200
    );
    // Bucket policy grants tenant-worker access to /prod/shared/* even though identity policy only allows acme/*.
    assert_eq!(s3("GET", "/prod/shared/doc.txt", b"", ct).await.status, 200);
    assert_eq!(
        s3_q(
            "GET",
            "/prod",
            "delimiter=%2F&list-type=2&prefix=acme%2F",
            b"",
            ct
        )
        .await
        .status,
        200
    );
    assert_eq!(
        s3_q(
            "GET",
            "/prod",
            "delimiter=%2F&list-type=2&prefix=beta%2F",
            b"",
            ct
        )
        .await
        .status,
        403
    );
    assert_eq!(
        s3_q("DELETE", "/prod", "policy=", b"", cadm).await.status,
        204
    );
    assert_eq!(s3_q("GET", "/prod", "policy=", b"", cadm).await.status, 404);
    // Once bucket policy is deleted, /prod/shared/* is denied again!
    assert_eq!(s3("GET", "/prod/shared/doc.txt", b"", ct).await.status, 403);

    // 2. Managed Service Account (GJSA...) -> SigV4 S3 + quarantine + PATCH/DELETE revocation.
    let origin = "http://127.0.0.1:8080";
    let lbody = serde_json::to_vec(
        &serde_json::json!({"username": "admin", "password": "GwS3-Admin-Pass-1234!"}),
    )
    .unwrap();
    let login = client
        .send(
            transport::http_client::HttpRequest::post(format!(
                "http://{auth_addr}/auth/local/login"
            ))
            .header("Origin", origin)
            .unwrap()
            .header("content-type", "application/json")
            .unwrap()
            .body(lbody),
        )
        .await
        .unwrap();
    assert_eq!(login.status, 200);
    let cookie = login.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let lv: serde_json::Value = login.json().unwrap();
    let csrf = lv["csrf_token"].as_str().unwrap().to_owned();
    let auth_call =
        |m: transport::http_client::Method, path: String, body: Option<serde_json::Value>| {
            let mut r =
                transport::http_client::HttpRequest::new(m, format!("http://{auth_addr}{path}"))
                    .header("Cookie", &cookie)
                    .unwrap()
                    .header("Origin", origin)
                    .unwrap()
                    .header("X-CSRF-Token", &csrf)
                    .unwrap();
            if let Some(v) = body {
                r = r
                    .header("content-type", "application/json")
                    .unwrap()
                    .body(serde_json::to_vec(&v).unwrap());
            }
            client.send(r)
        };

    let sa_pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":"arn:aws:s3:::prod/sa/*"}]}"#;
    let mut sas = Vec::new();
    for name in ["s3-sa-patch", "s3-sa-del"] {
        let r = auth_call(
            transport::http_client::Method::POST,
            "/auth/service-accounts".into(),
            Some(serde_json::json!({"name": name, "description": "e2e", "policy_json": sa_pol})),
        )
        .await
        .unwrap();
        assert_eq!(r.status, 201);
        let v: serde_json::Value = r.json().unwrap();
        let (ak, sk) = (
            v["access_key"].as_str().unwrap().to_owned(),
            v["secret_access_key"].as_str().unwrap().to_owned(),
        );
        assert!(ak.starts_with("GJSA"));
        sas.push((ak, sk));
    }
    let ((p_ak, p_sk), (d_ak, d_sk)) = (&sas[0], &sas[1]);
    let (cp, cd) = (
        (p_ak.as_str(), p_sk.as_str(), None),
        (d_ak.as_str(), d_sk.as_str(), None),
    );
    for (c, key) in [(cp, "/prod/sa/patch.txt"), (cd, "/prod/sa/del.txt")] {
        assert_eq!(s3("PUT", key, b"sa-body", c).await.status, 200);
        assert_eq!(s3("GET", key, b"", c).await.status, 200);
    }
    assert_eq!(
        s3("PUT", "/restricted/secret.txt", b"no", cp).await.status,
        403
    );

    let q = QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: p_ak.clone(),
            reason: "e2e".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-1".into(),
        quarantined_at_ms: now * 1000,
        quarantined_by: "admin".into(),
    };
    let q_tid = platform.ensure_table(&shield_quarantine_spec())?;
    platform.tables().put_item(&PutItemReq {
        table_id: q_tid,
        item: std::collections::BTreeMap::from([
            ("principal_id".into(), AttributeValue::S(p_ak.clone())),
            (
                "record".into(),
                AttributeValue::B(serde_json::to_vec(&q).unwrap()),
            ),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert_eq!(s3("PUT", "/prod/sa/quar.txt", b"q", cp).await.status, 403);
    platform.tables().delete_item(&DeleteItemReq {
        table_id: q_tid,
        key: TableKey {
            pk: KeyScalar::String(p_ak.clone()),
            sk: None,
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert_eq!(
        s3("PUT", "/prod/sa/unquar.txt", b"ok", cp).await.status,
        200
    );

    let pr = auth_call(
        transport::http_client::Method::PATCH,
        format!("/auth/service-accounts/{p_ak}"),
        Some(serde_json::json!({"disabled": true})),
    )
    .await
    .unwrap();
    let dr = auth_call(
        transport::http_client::Method::DELETE,
        format!("/auth/service-accounts/{d_ak}"),
        None,
    )
    .await
    .unwrap();
    assert_eq!((pr.status.as_u16(), dr.status.as_u16()), (200, 204));
    assert!(
        authority.signing_session(p_ak).await?.is_none()
            && authority.signing_session(d_ak).await?.is_none()
    );

    tokio::time::sleep(Duration::from_millis(5200)).await;
    for (c, key) in [(cp, "/prod/sa/patch.txt"), (cd, "/prod/sa/del.txt")] {
        assert_eq!(s3("GET", key, b"", c).await.status, 403);
    }

    k8s_task.abort();
    auth_srv.shutdown().await?;
    authority.quiesce(Duration::from_secs(2)).await?;
    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
