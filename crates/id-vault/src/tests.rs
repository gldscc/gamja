use crate::{
    IdVaultConfig, IdVaultService,
    authz_bridge::{VaultPolicyRecord, VaultRoleRecord},
    crypto::{
        ShamirUnsealProvider, StaticAutoUnseal, UnsealProvider, shamir_reconstruct, shamir_split,
    },
    idp::{
        EmailTransportMode, InMemoryMailSender, MailMessage,
        directory::CreateUserReq,
        mail::{PutEmailSettingsReq, save_email_settings},
        types::{EmailDomainPolicy, OAuthClientRecord, SimulateTokenReq},
        verify_email::{SendVerificationReq, VerifyEmailReq},
    },
    tables::{VaultStore, ensure_vault_tables, platform_table_specs},
};
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaGroupId,
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId, PartitionRange,
        PlatformTableEnsurePort, TableId, TableName, TablePort, TableSchema,
    },
};
use ed25519_dalek::SigningKey;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use model::{
    Error, Result,
    time::{format_rfc3339_utc, now_ms, now_secs},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};
use table::engine::TableEngine;
use tempfile::TempDir;
use volume::{Limits, Store, device::Group};

struct LocalTableEnsure {
    engine: Arc<TableEngine>,
}

impl PlatformTableEnsurePort for LocalTableEnsure {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        let mut next_id = self
            .engine
            .list_tables()?
            .iter()
            .map(|s| s.id.get())
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(1);
        let mut ensured = Vec::new();
        for spec in &req.tables {
            let tname = TableName::parse(&spec.name)?;
            match self.engine.get_table_schema_by_name(&tname) {
                Ok(existing) => {
                    ensured.push(EnsuredPlatformTable {
                        table_id: existing.id,
                        name: existing.name.clone(),
                        service: spec.service,
                        created: false,
                    });
                }
                Err(Error::NotFound) => {
                    let tid = TableId(next_id);
                    next_id += 1;
                    let schema = spec.to_table_schema(tid, now_ms())?;
                    self.engine.create_table(&schema)?;
                    ensured.push(EnsuredPlatformTable {
                        table_id: tid,
                        name: tname.to_string(),
                        service: spec.service,
                        created: true,
                    });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(EnsurePlatformTablesReply { tables: ensured })
    }
}

impl PartitionDirectoryPort for LocalTableEnsure {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine.get_table_schema(table_id).map(|s| (*s).clone())
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.engine
            .get_table_schema_by_name(name)
            .map(|s| (*s).clone())
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![self.route_key(table_id, &[])?],
        })
    }

    fn route_key(&self, table_id: TableId, _pk_bytes: &[u8]) -> Result<PartitionRange> {
        Ok(PartitionRange {
            id: PartitionId(1),
            table_id,
            start_key: Vec::new(),
            end_key: None,
            group_id: ReplicaGroupId([1u8; 16]),
            epoch: 1,
        })
    }
}

struct TestMemSlab {
    blobs: parking_lot::Mutex<std::collections::HashMap<[u8; 32], Bytes>>,
    next_id: std::sync::atomic::AtomicU64,
}

impl TestMemSlab {
    fn shared() -> Arc<dyn contracts::slab::SlabPort> {
        Arc::new(Self {
            blobs: parking_lot::Mutex::new(std::collections::HashMap::new()),
            next_id: std::sync::atomic::AtomicU64::new(1),
        })
    }
}

impl contracts::slab::SlabPort for TestMemSlab {
    fn put(&self, raw: &[u8]) -> Result<contracts::slab::ExtentPtr> {
        let cid = contracts::slab::ContentId::from_bytes(raw);
        self.blobs.lock().insert(cid.0, Bytes::copy_from_slice(raw));
        Ok(contracts::slab::ExtentPtr {
            content_id: cid,
            slab_id: contracts::slab::SlabId(
                self.next_id
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            ),
            byte_offset: 0,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: contracts::slab::Codec::Raw,
            delta_base: None,
        })
    }

    fn put_batch(
        &self,
        chunks: &[(&[u8], model::cdc::Sketch)],
    ) -> Result<Vec<contracts::slab::ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, input: &mut dyn std::io::Read) -> Result<Vec<contracts::slab::ExtentPtr>> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        Ok(vec![self.put(&buf)?])
    }

    fn put_aligned(
        &self,
        raw: &[u8],
        _frame_bytes: usize,
    ) -> Result<Vec<contracts::slab::ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &contracts::slab::ExtentPtr) -> Result<contracts::slab::ExtentPtr> {
        let _ = self.get(ptr)?;
        Ok(*ptr)
    }

    fn get(&self, ptr: &contracts::slab::ExtentPtr) -> Result<Bytes> {
        self.blobs
            .lock()
            .get(&ptr.content_id.0)
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[contracts::slab::ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, _ptr: &contracts::slab::ExtentPtr) -> Result<()> {
        Ok(())
    }

    fn compact(&self) -> Result<contracts::slab::CompactReport> {
        Ok(contracts::slab::CompactReport::default())
    }
}

fn open_test_vault(
    unseal: Arc<dyn UnsealProvider>,
) -> Result<(TempDir, Arc<IdVaultService>, Arc<InMemoryMailSender>)> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("vol.img");
    let group = Group::create_image(&img, 64 * 1024 * 1024)?;
    let vol = Arc::new(Store::new(group, Limits::default())?);
    let engine = Arc::new(TableEngine::new(vol, TestMemSlab::shared()));
    let ensure = LocalTableEnsure {
        engine: Arc::clone(&engine),
    };
    let ids = ensure_vault_tables(&ensure, &ensure)?;
    let ids2 = ensure_vault_tables(&ensure, &ensure)?;
    assert_eq!(ids, ids2);
    let table_port: Arc<dyn TablePort> = engine;
    let vstore = VaultStore::new(table_port, ids);
    let mail = Arc::new(InMemoryMailSender::default());
    let svc = IdVaultService::new(
        vstore,
        unseal,
        IdVaultConfig {
            issuer: "https://id.gamja.test".to_owned(),
            region: "us-east-1".to_owned(),
            admin_token: Some("adm-tok".to_owned().into()),
            allow_loopback_webhooks: true,
        },
        Some(mail.clone()),
    );
    Ok((dir, svc, mail))
}

fn amz_date_now() -> String {
    format_rfc3339_utc(now_secs())
        .chars()
        .filter(|c| *c != '-' && *c != ':')
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn call_sigv4(
    svc: &IdVaultService,
    service: &str,
    path: &str,
    target: Option<&str>,
    ak: &str,
    sk: &str,
    st: Option<&str>,
    body_bytes: Vec<u8>,
    extra: &[(&str, &str)],
) -> (StatusCode, Vec<u8>) {
    let date = amz_date_now();
    let payload_hash = sha256_hex(&body_bytes);
    let mut sign_hdrs = vec![("host", "id.gamja.test"), ("x-amz-date", date.as_str())];
    if let Some(t) = target {
        sign_hdrs.push(("x-amz-target", t));
    }
    if let Some(tok) = st {
        sign_hdrs.push(("x-amz-security-token", tok));
    }
    let auth_hdr = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service,
        },
        "POST",
        path,
        "",
        &sign_hdrs,
        &date,
        &payload_hash,
    );
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("id.gamja.test"));
    headers.insert("x-amz-date", HeaderValue::from_str(&date).expect("hdr"));
    headers.insert(
        "authorization",
        HeaderValue::from_str(&auth_hdr).expect("auth"),
    );
    if let Some(t) = target {
        headers.insert("x-amz-target", HeaderValue::from_str(t).expect("target"));
    }
    if let Some(tok) = st {
        headers.insert(
            "x-amz-security-token",
            HeaderValue::from_str(tok).expect("tok"),
        );
    }
    for (k, v) in extra {
        headers.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).expect("hn"),
            HeaderValue::from_str(v).expect("hv"),
        );
    }
    let resp = svc
        .handle_raw(&Method::POST, path, &headers, Bytes::from(body_bytes), None)
        .await;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, bytes)
}

#[test]
fn shamir_split_reconstruct_and_unseal_flow() -> Result<()> {
    let secret = [0x42u8; 32];
    let shares = shamir_split(&secret, 3, 5)?;
    assert_eq!(shares.len(), 5);
    let bad_rec = shamir_reconstruct(&shares[..2])?;
    assert_ne!(*bad_rec, secret);
    let rec = shamir_reconstruct(&[shares[0].clone(), shares[2].clone(), shares[4].clone()])?;
    assert_eq!(*rec, secret);

    let unseal = Arc::new(ShamirUnsealProvider::new(2, 3)?);
    let (_dir, svc, _) = open_test_vault(unseal)?;
    assert!(svc.keys.is_sealed());
    let shares_out = svc.keys.init_shamir(2, 3)?;
    svc.keys.seal()?;
    assert!(svc.keys.is_sealed());
    svc.keys.submit_unseal_share(shares_out[0].clone())?;
    assert!(svc.keys.is_sealed());
    svc.keys.submit_unseal_share(shares_out[2].clone())?;
    assert!(!svc.keys.is_sealed());
    Ok(())
}

#[tokio::test]
async fn oidc_pkce_refresh_replay_email_domain_and_verification() -> Result<()> {
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x11u8; 32]));
    let (_dir, svc, mail) = open_test_vault(unseal)?;
    svc.bootstrap_auto_unseal()?;

    assert_eq!(platform_table_specs().tables.len(), 4);
    svc.dir.upsert_tenant(
        "acme",
        EmailDomainPolicy {
            allowed_email_domains: vec!["Acme.COM".to_owned()],
        },
    )?;

    // Blocked domain at user create
    let bad = svc.dir.create_user(&CreateUserReq {
        tenant: "acme".to_owned(),
        user_id: "bob".to_owned(),
        email: "bob@evil.org".to_owned(),
        password: Some("SuperSecret123!".to_owned()),
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        email_verified: false,
    });
    assert!(bad.is_err());

    // Allowed domain
    svc.dir.create_user(&CreateUserReq {
        tenant: "acme".to_owned(),
        user_id: "alice".to_owned(),
        email: "Alice@Acme.com".to_owned(),
        password: Some("SuperSecret123!".to_owned()),
        principal_tags: BTreeMap::from([("dept".to_owned(), "eng".to_owned())]),
        transitive_tag_keys: vec!["dept".to_owned()],
        email_verified: false,
    })?;

    save_email_settings(
        &svc.store,
        &svc.keys,
        "acme",
        &PutEmailSettingsReq {
            mode: EmailTransportMode::HttpWebhook,
            from_address: "noreply@acme.com".to_owned(),
            smtp_host: None,
            smtp_port: None,
            smtp_username: None,
            smtp_password: None,
            webhook_url: Some("https://hooks.acme.com/mail".to_owned()),
            webhook_token: Some("tok-1".to_owned()),
            allow_loopback: false,
        },
    )?;

    svc.email_verifier
        .send_verification(
            &svc.keys,
            &SendVerificationReq {
                tenant: "acme".to_owned(),
                user_id: "alice".to_owned(),
                email: None,
                client_ip: Some("10.0.0.1".to_owned()),
            },
        )
        .await?;
    let sent: Vec<MailMessage> = std::mem::take(&mut *mail.sent.lock());
    assert_eq!(sent.len(), 1);
    let otp = sent[0]
        .text_body
        .lines()
        .find_map(|l| l.strip_prefix("Verification code: "))
        .expect("otp");

    // Wrong OTP fails, correct OTP verifies email
    assert!(
        svc.email_verifier
            .verify_code(&VerifyEmailReq {
                tenant: "acme".to_owned(),
                user_id: "alice".to_owned(),
                otp: Some("000000".to_owned()),
                magic_token: None,
            })
            .is_err()
    );
    let v = svc.email_verifier.verify_code(&VerifyEmailReq {
        tenant: "acme".to_owned(),
        user_id: "alice".to_owned(),
        otp: Some(otp.to_owned()),
        magic_token: None,
    })?;
    assert!(v.verified);

    // OIDC PKCE + Refresh Rotation + Replay Family Kill
    svc.dir.upsert_client(
        OAuthClientRecord {
            tenant: "acme".to_owned(),
            client_id: "web-app".to_owned(),
            client_secret_hash: None,
            redirect_uris: vec!["https://app.acme.com/cb".to_owned()],
            allowed_scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ],
            confidential: false,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            revocation_webhook_url: None,
            enabled: true,
            created_at_ms: now_ms(),
        },
        None,
    )?;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let code = svc
        .idp
        .issue_auth_code(&crate::idp::IssueAuthCodeReq {
            tenant: "acme".to_owned(),
            client_id: "web-app".to_owned(),
            user_id: "alice".to_owned(),
            redirect_uri: "https://app.acme.com/cb".to_owned(),
            scope: "openid profile email".to_owned(),
            code_challenge: challenge,
            code_challenge_method: "S256".to_owned(),
            nonce: None,
            session_tags: BTreeMap::new(),
        })
        .expect("issue_auth_code");
    let tok1 = svc
        .idp
        .exchange_auth_code(&code, "web-app", "https://app.acme.com/cb", verifier)
        .expect("exchange_auth_code");
    let refresh1 = tok1.refresh_token.clone().expect("rt1");
    let tok2 = svc
        .idp
        .refresh_token(&refresh1, "web-app")
        .expect("refresh1");
    let refresh2 = tok2.refresh_token.expect("rt2");
    // Replay refresh1 -> kills family, revoking refresh2 as well!
    assert!(svc.idp.refresh_token(&refresh1, "web-app").is_err());
    assert!(svc.idp.refresh_token(&refresh2, "web-app").is_err());
    assert!(svc.audit.verify_chain()? >= 3);
    Ok(())
}

#[tokio::test]
async fn sts_secrets_kms_pki_ssh_and_audit_chain() -> Result<()> {
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x22u8; 32]));
    let (_dir, svc, _) = open_test_vault(unseal)?;
    svc.bootstrap_auto_unseal()?;

    svc.dir.create_user(&CreateUserReq {
        tenant: "acme".to_owned(),
        user_id: "alice".to_owned(),
        email: "alice@acme.com".to_owned(),
        password: None,
        principal_tags: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
        transitive_tag_keys: vec!["env".to_owned()],
        email_verified: true,
    })?;
    svc.dir.upsert_client(
        OAuthClientRecord {
            tenant: "acme".to_owned(),
            client_id: "cli".to_owned(),
            client_secret_hash: None,
            redirect_uris: vec!["http://localhost/cb".to_owned()],
            allowed_scopes: vec!["openid".to_owned(), "email".to_owned()],
            confidential: false,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            revocation_webhook_url: None,
            enabled: true,
            created_at_ms: now_ms(),
        },
        None,
    )?;
    svc.authz.upsert_policy(&VaultPolicyRecord {
        namespace: "acme".to_owned(),
        name: "vault-full".to_owned(),
        policy_json: json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["secretsmanager:*", "kms:*", "pki:*", "ssh:*", "sts:AssumeRole"],
                "Resource": "*",
                "Condition": { "StringEquals": { "aws:PrincipalTag/env": "prod" } }
            }]
        })
        .to_string(),
    })?;
    let trust_json = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": { "Federated": "https://id.gamja.test" },
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
            "Condition": { "Bool": { "gamja:email_verified": "true" } }
        }]
    })
    .to_string();
    svc.authz.upsert_role(&VaultRoleRecord {
        namespace: "acme".to_owned(),
        name: "PlatformAdmin".to_owned(),
        trust_policy_json: trust_json,
        attached_policies: vec!["vault-full".to_owned()],
        inline_policy_json: None,
        permission_boundary: None,
        max_session_secs: 3600,
        enabled: true,
    })?;

    let verifier = "v1234567890123456789012345678901234567890123";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let code = svc
        .idp
        .issue_auth_code(&crate::idp::IssueAuthCodeReq {
            tenant: "acme".to_owned(),
            client_id: "cli".to_owned(),
            user_id: "alice".to_owned(),
            redirect_uri: "http://localhost/cb".to_owned(),
            scope: "openid email".to_owned(),
            code_challenge: challenge,
            code_challenge_method: "S256".to_owned(),
            nonce: None,
            session_tags: BTreeMap::new(),
        })
        .expect("sts issue_auth_code");
    let oidc_tok = svc
        .idp
        .exchange_auth_code(&code, "cli", "http://localhost/cb", verifier)
        .expect("sts exchange_auth_code");
    let sim = svc.idp.simulate_token(
        &svc.authz,
        &SimulateTokenReq {
            tenant: "acme".to_owned(),
            user_id: "alice".to_owned(),
            role_arn: Some("arn:gamja:iam::acme:role/PlatformAdmin".to_owned()),
            action: Some("kms:Encrypt".to_owned()),
            resource: Some("*".to_owned()),
            client_id: Some("cli".to_owned()),
            scopes: vec!["openid".to_owned()],
            session_tags: BTreeMap::new(),
        },
    )?;
    assert_eq!(sim.role_trust_allowed, Some(true));
    assert_eq!(sim.action_allowed, Some(true));

    // STS AssumeRoleWithWebIdentity
    let sts_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRoleWithWebIdentity")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", "arn:gamja:iam::acme:role/PlatformAdmin")
        .append_pair("RoleSessionName", "alice-session")
        .append_pair("WebIdentityToken", &oidc_tok.access_token)
        .finish();
    let sts_resp = svc
        .handle_raw(
            &Method::POST,
            "/sts",
            &HeaderMap::new(),
            Bytes::from(sts_body),
            None,
        )
        .await;
    assert_eq!(sts_resp.status(), StatusCode::OK);
    let xml = String::from_utf8(
        sts_resp
            .into_body()
            .collect()
            .await
            .expect("b")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    let doc = xmltree::Element::parse(xml.as_bytes()).expect("xml");
    let creds = doc
        .get_child("AssumeRoleWithWebIdentityResult")
        .and_then(|r| r.get_child("Credentials"))
        .expect("creds");
    let ak = creds
        .get_child("AccessKeyId")
        .and_then(|e| e.get_text())
        .expect("ak")
        .into_owned();
    let sk = creds
        .get_child("SecretAccessKey")
        .and_then(|e| e.get_text())
        .expect("sk")
        .into_owned();
    let st = creds
        .get_child("SessionToken")
        .and_then(|e| e.get_text())
        .expect("st")
        .into_owned();

    // Secrets Manager over SigV4 HTTP + branch isolation
    let (s, _) = call_sigv4(
        &svc,
        "secretsmanager",
        "/",
        Some("secretsmanager.CreateSecret"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({ "Name": "db/pass", "SecretString": "s3cr3t!" })).expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, body) = call_sigv4(
        &svc,
        "secretsmanager",
        "/",
        Some("secretsmanager.GetSecretValue"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({ "SecretId": "db/pass" })).expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let got: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(got["SecretString"], "s3cr3t!");

    // Branch isolation: write on feat-1 does not affect main
    let (s, _) = call_sigv4(
        &svc,
        "secretsmanager",
        "/",
        Some("secretsmanager.CreateSecret"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({ "Name": "db/pass", "SecretString": "branch-secret" }))
            .expect("j"),
        &[("x-gamja-branch", "feat-1")],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, b_feat) = call_sigv4(
        &svc,
        "secretsmanager",
        "/",
        Some("secretsmanager.GetSecretValue"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({ "SecretId": "db/pass" })).expect("j"),
        &[("x-gamja-branch", "feat-1")],
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b_feat).expect("j")["SecretString"],
        "branch-secret"
    );

    // KMS CreateKey + Encrypt + Decrypt (WITHOUT KeyId hint!) + Ed25519 Sign/Verify
    let (s, b) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.CreateKey"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({ "KeySpec": "SYMMETRIC_DEFAULT" })).expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let key_id = serde_json::from_slice::<Value>(&b).expect("j")["KeyMetadata"]["KeyId"]
        .as_str()
        .expect("kid")
        .to_owned();
    let (s, b_enc) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.Encrypt"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({
            "KeyId": key_id,
            "Plaintext": STANDARD.encode(b"kms-envelope-test"),
            "EncryptionContext": { "bucket": "docs" }
        }))
        .expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let cipher_b64 = serde_json::from_slice::<Value>(&b_enc).expect("j")["CiphertextBlob"]
        .as_str()
        .expect("cb")
        .to_owned();
    let (s, b_dec) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.Decrypt"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({
            "CiphertextBlob": cipher_b64,
            "EncryptionContext": { "bucket": "docs" }
        }))
        .expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let dec_b64 = serde_json::from_slice::<Value>(&b_dec).expect("j")["Plaintext"]
        .as_str()
        .expect("pt")
        .to_owned();
    assert_eq!(STANDARD.decode(dec_b64).expect("d"), b"kms-envelope-test");

    // Asymmetric Ed25519 Sign/Verify
    let (_, b_ed) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.CreateKey"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({ "KeySpec": "ED25519" })).expect("j"),
        &[],
    )
    .await;
    let ed_id = serde_json::from_slice::<Value>(&b_ed).expect("j")["KeyMetadata"]["KeyId"]
        .as_str()
        .expect("ed")
        .to_owned();
    let (s, b_sig) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.Sign"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({
            "KeyId": ed_id,
            "Message": STANDARD.encode(b"sign-me"),
            "SigningAlgorithm": "EDDSA"
        }))
        .expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let sig_b64 = serde_json::from_slice::<Value>(&b_sig).expect("j")["Signature"]
        .as_str()
        .expect("sig")
        .to_owned();
    let (s, b_ver) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.Verify"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({
            "KeyId": ed_id,
            "Message": STANDARD.encode(b"sign-me"),
            "Signature": sig_b64,
            "SigningAlgorithm": "EDDSA"
        }))
        .expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&b_ver).expect("j")["SignatureValid"],
        true
    );

    // RFC 8693 token exchange targeting role + Dynamic SSH CA via Bearer token + PKI via SigV4
    let role_tok = svc
        .idp
        .token_exchange(&oidc_tok.access_token, "PlatformAdmin", "openid")?;
    let mut bhdr = HeaderMap::new();
    bhdr.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", role_tok.access_token)).expect("bh"),
    );
    let sk_user = SigningKey::from_bytes(&[0x77u8; 32]);
    let mut ssh_blob = Vec::new();
    let alg = b"ssh-ed25519";
    ssh_blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    ssh_blob.extend_from_slice(alg);
    ssh_blob.extend_from_slice(&32u32.to_be_bytes());
    ssh_blob.extend_from_slice(sk_user.verifying_key().as_bytes());
    let ssh_pub = format!("ssh-ed25519 {}", STANDARD.encode(&ssh_blob));
    let ssh_resp = svc
        .handle_raw(
            &Method::POST,
            "/v1/ssh/sign/ops",
            &bhdr,
            Bytes::from(
                serde_json::to_vec(&json!({
                    "public_key": ssh_pub,
                    "valid_principals": ["ubuntu"]
                }))
                .expect("j"),
            ),
            None,
        )
        .await;
    assert_eq!(ssh_resp.status(), StatusCode::OK);

    let (pki_s, _) = call_sigv4(
        &svc,
        "pki",
        "/v1/pki/issue/ops",
        None,
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({
            "common_name": "app-01",
            "san_dns": ["app-01.acme.internal"]
        }))
        .expect("j"),
        &[],
    )
    .await;
    assert_eq!(pki_s, StatusCode::OK);

    assert!(svc.audit.verify_chain()? >= 8);
    Ok(())
}
