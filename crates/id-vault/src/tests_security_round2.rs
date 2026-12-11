//! Targeted regression tests for PR #778 round 1/5 security findings (#1–#12).

#[cfg(test)]
mod round2_tests {
    use crate::{
        IdVaultService,
        crypto::StaticAutoUnseal,
        idp::{
            crypto_auth::verify_password,
            directory::CreateUserReq,
            mail::read_smtp_reply_with_timeout,
            password_guard::PasswordGuardConfig,
            types::{OAuthClientRecord, PasskeyCredential},
            vault_token::RECENT_SESSION_MAX_AGE_SECS,
            verify_email::{SendVerificationReq, VerifyEmailReq},
        },
        tests::{TestVaultHandle, open_test_vault_with_guard},
    };
    use auth::authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use bytes::Bytes;
    use contracts::table::AttributeValue;
    use http::{HeaderMap, Method, StatusCode};
    use http_body_util::BodyExt;
    use model::{
        Error, Result,
        time::{now_ms, now_secs},
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
        time::Duration,
    };
    use tokio::io::{AsyncWriteExt, BufReader};

    async fn open_vault(pw_cfg: Option<PasswordGuardConfig>) -> Result<TestVaultHandle> {
        let h = open_test_vault_with_guard(
            Arc::new(StaticAutoUnseal::from_bytes([0x5au8; 32])),
            pw_cfg,
        )
        .await?;
        h.svc.bootstrap_auto_unseal()?;
        Ok(h)
    }

    fn bearer(tok: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", format!("Bearer {tok}").parse().expect("h"));
        h
    }

    async fn body_json(resp: http::Response<http_body_util::Full<Bytes>>) -> Value {
        let b = resp.into_body().collect().await.expect("b").to_bytes();
        serde_json::from_slice(&b).unwrap_or(Value::Null)
    }

    async fn issue_interactive_token(
        svc: &IdVaultService,
        tenant: &str,
        user_id: &str,
        client_id: &str,
        session_tags: BTreeMap<String, String>,
    ) -> Result<(String, String)> {
        let verifier = "verifier-12345678901234567890123456789012345678901234";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let resp = svc
            .handle_raw(
                &Method::POST,
                "/oauth2/authorize",
                &HeaderMap::new(),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "tenant": tenant,
                        "user_id": user_id,
                        "password": "SuperSecret!1234",
                        "client_id": client_id,
                        "redirect_uri": "https://app.example/cb",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "session_tags": session_tags,
                    }))
                    .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let code = body_json(resp).await["code"]
            .as_str()
            .expect("c")
            .to_owned();
        let tok =
            svc.idp
                .exchange_auth_code(&code, client_id, "https://app.example/cb", verifier)?;
        Ok((tok.access_token, tok.refresh_token.expect("rt")))
    }

    fn seed_user_and_client(
        svc: &IdVaultService,
        tenant: &str,
        user_id: &str,
        email: &str,
        email_verified: bool,
        client_id: &str,
        principal_tags: BTreeMap<String, String>,
    ) -> Result<()> {
        svc.dir.create_user(&CreateUserReq {
            tenant: tenant.to_owned(),
            user_id: user_id.to_owned(),
            email: email.to_owned(),
            password: Some("SuperSecret!1234".to_owned()),
            email_verified,
            principal_tags,
            transitive_tag_keys: Vec::new(),
        })?;
        svc.dir.upsert_client(
            OAuthClientRecord {
                tenant: tenant.to_owned(),
                client_id: client_id.to_owned(),
                confidential: false,
                client_secret_hash: None,
                redirect_uris: vec!["https://app.example/cb".to_owned()],
                allowed_scopes: vec!["openid".into(), "profile".into(), "email".into()],
                principal_tags: BTreeMap::new(),
                transitive_tag_keys: Vec::new(),
                enabled: true,
                revocation_webhook_url: None,
                created_at_ms: now_ms(),
            },
            None,
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn r1_and_r2_vault_tag_session_separation_and_source_aud_preservation() -> Result<()> {
        let h = open_vault(None).await?;
        let svc = &h.svc;
        let root = ActorAuthority::root();
        let store = svc.authority.authz_store();
        store.upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: "acme".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "acme".into(),
                name: "kv-all".into(),
                description: None,
                policy_json: json!({
                    "Version": "2012-10-17",
                    "Statement": [{ "Effect": "Allow", "Action": ["secretsmanager:*"], "Resource": "*" }]
                })
                .to_string(),
            },
        )?;
        // Role with audience-constrained trust policy (`oidc:aud == app-aud`) and NO `sts:TagSession`.
        store.upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "acme".into(),
                name: "AudRole".into(),
                description: None,
                trust_policy_json: json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Principal": { "Federated": "https://id.gamja.test" },
                        "Action": "sts:AssumeRoleWithWebIdentity",
                        "Condition": { "StringEquals": { "gamja:aud": "app-aud" } }
                    }]
                })
                .to_string(),
                attached_policies: vec!["kv-all".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
        let _ = svc.authority.sync_authz_epoch()?;

        let mut dir_tags = BTreeMap::new();
        dir_tags.insert("env".to_owned(), "prod".to_owned());
        seed_user_and_client(
            svc,
            "acme",
            "alice",
            "alice@acme.test",
            true,
            "app-aud",
            dir_tags,
        )?;

        // 1. Caller session_tags attempting to override directory tag `env` or use untrusted session
        // tags without `sts:TagSession` MUST be denied!
        let mut override_tags = BTreeMap::new();
        override_tags.insert("env".to_owned(), "dev".to_owned());
        let (tok_override, _) =
            issue_interactive_token(svc, "acme", "alice", "app-aud", override_tags).await?;
        assert!(
            svc.idp
                .mint_vault_role_token(&svc.iam, &tok_override, "AudRole", "")
                .is_err(),
            "caller session_tags must never override directory tags"
        );

        let mut extra_tags = BTreeMap::new();
        extra_tags.insert("team".to_owned(), "sec".to_owned());
        let (tok_extra, _) =
            issue_interactive_token(svc, "acme", "alice", "app-aud", extra_tags).await?;
        assert!(
            svc.idp
                .mint_vault_role_token(&svc.iam, &tok_extra, "AudRole", "")
                .is_err(),
            "session_tags without sts:TagSession permission must be denied"
        );

        // 2. Clean token without caller session tags succeeds AND preserves source `aud == "app-aud"`
        // so the minted Vault token works against a protected Vault secret operation!
        let (clean_tok, _) =
            issue_interactive_token(svc, "acme", "alice", "app-aud", BTreeMap::new()).await?;
        let vault_tok = svc
            .idp
            .mint_vault_role_token(&svc.iam, &clean_tok, "AudRole", "")?
            .access_token;
        let put = svc
            .handle_raw(
                &Method::POST,
                "/v1/secret/data/app/cfg",
                &bearer(&vault_tok),
                Bytes::from(r#"{"data":{"k":"v"}}"#),
                None,
            )
            .await;
        assert_eq!(put.status(), StatusCode::OK);
        Ok(())
    }

    #[tokio::test]
    async fn r3_session_boundary_auth_time_preserved_across_refresh_and_exchange() -> Result<()> {
        let h = open_vault(None).await?;
        let svc = &h.svc;
        seed_user_and_client(
            svc,
            "acme",
            "alice",
            "alice@acme.test",
            false,
            "web-app",
            BTreeMap::new(),
        )?;
        svc.dir.upsert_client(
            OAuthClientRecord {
                tenant: "acme".into(),
                client_id: "downstream-svc".into(),
                confidential: false,
                client_secret_hash: None,
                redirect_uris: vec!["https://svc.example/cb".into()],
                allowed_scopes: vec!["openid".into()],
                principal_tags: BTreeMap::new(),
                transitive_tag_keys: Vec::new(),
                enabled: true,
                revocation_webhook_url: None,
                created_at_ms: now_ms(),
            },
            None,
        )?;
        let (tok, rt) =
            issue_interactive_token(svc, "acme", "alice", "web-app", BTreeMap::new()).await?;

        // Exchanged token MUST be rejected by interactive session boundary.
        let exchanged = svc.idp.token_exchange(&tok, "downstream-svc", "openid")?;
        assert!(
            svc.idp
                .verify_interactive_session_token(
                    &exchanged.access_token,
                    Some(RECENT_SESSION_MAX_AGE_SECS),
                )
                .is_err()
        );

        // Backdate `auth_time` on stored refresh token so it is stale (> 900s), then refresh:
        // refreshed token gets a fresh `iat`, but MUST retain the stale `auth_time` and be rejected!
        let rpk = format!("OIDC#REFRESH#{rt}");
        let mut item = svc
            .store
            .get_item(svc.store.ids.idp_tokens, &rpk, "META")?
            .expect("rt item");
        let mut val: Value = serde_json::from_str(match item.get("payload").expect("p") {
            AttributeValue::S(s) => s,
            _ => panic!("not str"),
        })
        .expect("json");
        let stale = now_secs().saturating_sub(RECENT_SESSION_MAX_AGE_SECS + 120);
        val["auth_time"] = json!(stale);
        item.insert(
            "payload".to_owned(),
            AttributeValue::S(serde_json::to_string(&val).expect("s")),
        );
        svc.store
            .put_json(svc.store.ids.idp_tokens, &rpk, "META", &val, |it| {
                it.insert("used".to_owned(), AttributeValue::Bool(false));
            })?;
        let refreshed = svc.idp.refresh_token(&rt, "web-app")?;
        let claims = svc.idp.verify_access_token(&refreshed.access_token)?;
        assert_eq!(claims.auth_time, Some(stale));
        assert!(
            svc.idp
                .verify_interactive_session_token(
                    &refreshed.access_token,
                    Some(RECENT_SESSION_MAX_AGE_SECS),
                )
                .is_err(),
            "stale auth_time must be rejected even after refresh mints a new iat"
        );
        Ok(())
    }

    #[tokio::test]
    async fn r4_directory_iam_actions_registered_with_tenant_scope() -> Result<()> {
        let h = open_vault(None).await?;
        let svc = &h.svc;
        let root = ActorAuthority::root();
        let store = svc.authority.authz_store();
        store.upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: "acme".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        // Compiling a policy with the 5 new canonical directory actions MUST succeed!
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "acme".into(),
                name: "idp-dir-admin".into(),
                description: None,
                policy_json: json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": [
                            contracts::iam_actions::iam::CREATE_USER,
                            contracts::iam_actions::iam::CREATE_GROUP,
                            contracts::iam_actions::iam::ADD_USER_TO_GROUP,
                            contracts::iam_actions::iam::CREATE_OAUTH_CLIENT,
                            contracts::iam_actions::iam::MANAGE_EMAIL_SETTINGS
                        ],
                        "Resource": "arn:gamja:iam::acme:idp/acme"
                    }]
                })
                .to_string(),
            },
        )?;
        store.upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "acme".into(),
                name: "DirAdmin".into(),
                description: None,
                trust_policy_json: json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Principal": { "AWS": "*" },
                        "Action": "sts:AssumeRole"
                    }]
                })
                .to_string(),
                attached_policies: vec!["idp-dir-admin".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
        let _ = svc.authority.sync_authz_epoch()?;
        let principal =
            auth::authz::pure_eval::mint_principal(contracts::authz::AuthenticatedPrincipalSpec {
                kind: contracts::authz::PrincipalKind::RoleSession,
                arn: "arn:gamja:sts::acme:assumed-role/DirAdmin/s1".into(),
                namespace: "acme".into(),
                userid: "s1".into(),
                role_name: Some("DirAdmin".into()),
                role_session_name: Some("s1".into()),
                source_identity: None,
                issuer: None,
                sub: None,
                aud: Vec::new(),
                tags: BTreeMap::new(),
                transitive_tag_keys: Vec::new(),
                claims: BTreeMap::new(),
                auth_method: contracts::authz::AuthMethod::SigV4,
                expires_at: Some(now_secs() + 3600),
                revocation_epoch: None,
                scim_active: true,
                access_key_id: None,
                service_account_id: None,
                peer_node_id: None,
            })?;
        let caller = crate::authz_bridge::VerifiedCaller {
            principal,
            account_id: "acme".into(),
            role_arn: Some("arn:gamja:iam::acme:role/DirAdmin".into()),
            inline_policy_json: None,
            session_policy_json: None,
            email_verified: None,
            chain_depth: 0,
            expires_at_sec: Some(now_secs() + 3600),
            access_key_id: None,
            signing_session: None,
            source_ip: None,
            secure_transport: Some(true),
        };
        // Allowed in own tenant `acme`, denied cross-tenant `other`.
        svc.iam.authorize_caller(
            &caller,
            contracts::iam_actions::iam::CREATE_USER,
            "arn:gamja:iam::acme:idp/acme",
            &BTreeMap::new(),
        )?;
        assert!(
            svc.iam
                .authorize_caller(
                    &caller,
                    contracts::iam_actions::iam::CREATE_USER,
                    "arn:gamja:iam::other:idp/other",
                    &BTreeMap::new(),
                )
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn r7_edge_principal_ip_throttling_and_r8_client_secret_hash_bounds() -> Result<()> {
        let proxy_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let principal = |role| pki::PeerPrincipal {
            fingerprint: [9; 16],
            role,
            node_id: "peer-0".into(),
        };
        let edge = principal(pki::PeerRole::Edge);
        let rdb = principal(pki::PeerRole::GatewayRdb);
        let h = open_vault(Some(PasswordGuardConfig {
            max_concurrency: 4,
            per_account_per_min: 100,
            per_source_ip_per_min: 1,
        }))
        .await?;
        let svc = &h.svc;
        seed_user_and_client(
            svc,
            "acme",
            "u1",
            "u1@acme.test",
            true,
            "app1",
            BTreeMap::new(),
        )?;
        seed_user_and_client(
            svc,
            "acme",
            "u2",
            "u2@acme.test",
            true,
            "app2",
            BTreeMap::new(),
        )?;

        let verifier = "verifier-12345678901234567890123456789012345678901234";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let auth_body = |uid: &str, cid: &str| {
            Bytes::from(
                serde_json::to_vec(&json!({
                    "tenant": "acme", "user_id": uid, "password": "SuperSecret!1234",
                    "client_id": cid, "redirect_uri": "https://app.example/cb",
                    "code_challenge": challenge, "code_challenge_method": "S256"
                }))
                .expect("j"),
            )
        };

        // Distinct clients forwarded by a verified PeerRole::Edge peer get distinct IP buckets (both succeed with limit=1).
        let mut h_c1 = HeaderMap::new();
        h_c1.insert("x-forwarded-for", "203.0.113.10".parse().expect("h"));
        let mut h_c2 = HeaderMap::new();
        h_c2.insert("x-forwarded-for", "203.0.113.11".parse().expect("h"));
        assert_eq!(
            svc.handle_raw_from_peer(
                &Method::POST,
                "/oauth2/authorize",
                &h_c1,
                auth_body("u1", "app1"),
                Some(proxy_ip),
                Some(&edge)
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            svc.handle_raw_from_peer(
                &Method::POST,
                "/oauth2/authorize",
                &h_c2,
                auth_body("u2", "app2"),
                Some(proxy_ip),
                Some(&edge)
            )
            .await
            .status(),
            StatusCode::OK
        );

        // A non-edge mTLS peer spoofing X-Forwarded-For MUST still be keyed to its direct peer IP.
        let untrusted = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        assert_eq!(
            svc.handle_raw_from_peer(
                &Method::POST,
                "/oauth2/authorize",
                &h_c1,
                auth_body("u1", "app1"),
                Some(untrusted),
                Some(&rdb)
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            svc.handle_raw_from_peer(
                &Method::POST,
                "/oauth2/authorize",
                &h_c2,
                auth_body("u2", "app2"),
                Some(untrusted),
                Some(&rdb)
            )
            .await
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // R8: Caller-supplied `client_secret_hash` MUST be rejected on POST /v1/idp/clients.
        let mut adm = HeaderMap::new();
        adm.insert("x-vault-token", "adm-tok".parse().expect("h"));
        let bad_client = svc
            .handle_raw(
                &Method::POST,
                "/v1/idp/clients",
                &adm,
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "tenant": "acme",
                        "client_id": "evil-cli",
                        "confidential": true,
                        "client_secret_hash": "$argon2id$v=19$m=1048576,t=99,p=4$c2FsdHNhbHQ$aGFzaA"
                    }))
                    .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(bad_client.status(), StatusCode::BAD_REQUEST);

        // R8: verify_password rejects excessive Argon2 cost parameters and non-argon2id algorithms.
        assert!(!verify_password(
            "$argon2id$v=19$m=1048576,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",
            "anything"
        ));
        assert!(!verify_password(
            "$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",
            "anything"
        ));
        Ok(())
    }

    #[tokio::test]
    async fn r9_legacy_rows_cas_and_r10_r11_r12_email_and_smtp_deadline() -> Result<()> {
        let h = open_vault(None).await?;
        let svc = &h.svc;
        seed_user_and_client(
            svc,
            "acme",
            "alice",
            "alice@acme.test",
            false,
            "web-app",
            BTreeMap::new(),
        )?;
        svc.dir.add_user_passkey(
            "acme",
            "alice",
            PasskeyCredential {
                credential_id_b64: "cred-1".into(),
                alg: "EdDSA".into(),
                pubkey_b64: "AAAA".into(),
                sign_count: 1,
                rp_id: "id.gamja.test".into(),
            },
        )?;

        // R9: Simulate legacy user row lacking top-level `updated_at_ms` attribute.
        let user = svc.dir.get_user("acme", "alice")?.expect("u");
        let upk = "IDP#USER#acme#alice";
        svc.store
            .put_json(svc.store.ids.idp_directory, upk, "META", &user, |item| {
                item.insert("entity_kind".to_owned(), AttributeValue::S("USER".into()));
                item.insert(
                    "entity_sk".to_owned(),
                    AttributeValue::S("acme#alice".into()),
                );
            })?;
        // Advancing sign_count on legacy row MUST succeed and preserve counter across ordinary edits.
        svc.dir
            .advance_passkey_sign_count("acme", "alice", "cred-1", 1, 2)?;
        svc.dir
            .set_user_status("acme", "alice", crate::idp::UserStatus::Active)?;
        let after = svc.dir.get_user("acme", "alice")?.expect("u");
        assert_eq!(after.passkeys[0].sign_count, 2);

        // R9: Simulate legacy refresh token lacking top-level `used` attribute.
        let (tok, rt) =
            issue_interactive_token(svc, "acme", "alice", "web-app", BTreeMap::new()).await?;
        let rpk = format!("OIDC#REFRESH#{rt}");
        let rval: Value = svc
            .store
            .get_json(svc.store.ids.idp_tokens, &rpk, "META")?
            .expect("rt");
        svc.store
            .put_json(svc.store.ids.idp_tokens, &rpk, "META", &rval, |_| {})?;
        // First refresh on legacy row MUST succeed (not misclassified as replay!).
        assert!(svc.idp.refresh_token(&rt, "web-app").is_ok());

        // R10 & R11: Emailed verification link leads to reachable `/verify-email` UI page,
        // does not mutate on GET, and completes via authenticated POST while preserving edits.
        let _ = svc
            .email_verifier
            .send_verification(
                &svc.keys,
                &SendVerificationReq {
                    tenant: "acme".into(),
                    user_id: "alice".into(),
                    email: Some("new@acme.test".into()),
                    client_ip: None,
                },
            )
            .await?;
        let body = h.mail.sent.lock().last().expect("mail").text_body.clone();
        let link = body
            .lines()
            .find_map(|l| l.strip_prefix("Magic link: "))
            .expect("magic link");
        let path_q = link
            .strip_prefix("https://id.gamja.test")
            .expect("issuer prefix");
        assert!(path_q.starts_with("/verify-email?"), "{path_q}");
        let page = svc
            .handle_raw(&Method::GET, path_q, &HeaderMap::new(), Bytes::new(), None)
            .await;
        assert_eq!(page.status(), StatusCode::OK);
        assert!(
            !svc.dir
                .get_user("acme", "alice")?
                .expect("u")
                .email_verified,
            "GET /verify-email must not mutate state"
        );
        // Extract magic_token from link query and POST with authenticated session.
        let q = path_q.split_once('?').expect("q").1;
        let magic = q
            .split('&')
            .find_map(|kv| kv.strip_prefix("magic_token="))
            .expect("magic_token");
        // Wrong attempt must fail without corrupting valid record.
        assert!(
            svc.email_verifier
                .verify_code(&VerifyEmailReq {
                    tenant: "acme".into(),
                    user_id: "alice".into(),
                    otp: Some("000000".into()),
                    magic_token: None,
                })
                .is_err()
        );
        // Unauthenticated POST fails with 401; authenticated POST succeeds with 200.
        let vbody = Bytes::from(
            serde_json::to_vec(&json!({
                "tenant": "acme", "user_id": "alice", "magic_token": magic
            }))
            .expect("j"),
        );
        assert_eq!(
            svc.handle_raw(
                &Method::POST,
                "/v1/idp/email/verify",
                &HeaderMap::new(),
                vbody.clone(),
                None
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            svc.handle_raw(
                &Method::POST,
                "/v1/idp/email/verify",
                &bearer(&tok),
                vbody,
                None
            )
            .await
            .status(),
            StatusCode::OK
        );
        let verified_u = svc.dir.get_user("acme", "alice")?.expect("u");
        assert!(verified_u.email_verified);
        assert_eq!(verified_u.email, "new@acme.test");

        // R12: Slowloris SMTP trickle MUST hit absolute reply deadline instead of resetting per chunk.
        let (mut writer, reader) = tokio::io::duplex(64);
        tokio::spawn(async move {
            for _ in 0..20 {
                if writer.write_all(b"250-a\r\n").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });
        let mut br = BufReader::new(reader);
        let res = read_smtp_reply_with_timeout(&mut br, "250", Duration::from_millis(80)).await;
        assert!(matches!(res, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut));
        Ok(())
    }

    fn xml_tag_value<'a>(xml: &'a str, tag: &str) -> &'a str {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let start = xml.find(&open).expect("open tag") + open.len();
        let end = xml[start..].find(&close).expect("close tag") + start;
        &xml[start..end]
    }

    async fn exchange_web_identity_for_access_key(
        svc: &IdVaultService,
        role_arn: &str,
        session_name: &str,
        token: &str,
    ) -> Result<String> {
        let params = BTreeMap::from([
            ("Action".to_owned(), "AssumeRoleWithWebIdentity".to_owned()),
            ("RoleArn".to_owned(), role_arn.to_owned()),
            ("RoleSessionName".to_owned(), session_name.to_owned()),
            ("WebIdentityToken".to_owned(), token.to_owned()),
            ("DurationSeconds".to_owned(), "900".to_owned()),
        ]);
        let xml = svc.sts.handle_query(&params, None).await?;
        Ok(xml_tag_value(&xml, "AccessKeyId").to_owned())
    }

    #[tokio::test]
    async fn suspending_user_revokes_only_matching_tenant_and_issuer_sessions() -> Result<()> {
        let h = open_vault(None).await?;
        let svc = &h.svc;

        // Seed two users with identical user_id "bob" in different tenants ("acme" and "beta").
        seed_user_and_client(
            svc,
            "acme",
            "bob",
            "bob@acme.test",
            true,
            "cli-acme",
            BTreeMap::new(),
        )?;
        seed_user_and_client(
            svc,
            "beta",
            "bob",
            "bob@beta.test",
            true,
            "cli-beta",
            BTreeMap::new(),
        )?;

        let actor = ActorAuthority::root();
        svc.authority.authz_store().upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: "123456789012".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        svc.authority.authz_store().upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "123456789012".into(),
                name: "bob-role".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"},{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;

        let role_arn = "arn:aws:iam::123456789012:role/bob-role";
        // 1. Real local IdP OIDC -> STS session for ("acme", "bob").
        let (acme_tok, _) =
            issue_interactive_token(svc, "acme", "bob", "cli-acme", BTreeMap::new()).await?;
        let acme_ak =
            exchange_web_identity_for_access_key(svc, role_arn, "acme-bob-sess", &acme_tok).await?;

        // 2. Real local IdP OIDC -> STS session for ("beta", "bob") (same subject, different tenant).
        let (beta_tok, _) =
            issue_interactive_token(svc, "beta", "bob", "cli-beta", BTreeMap::new()).await?;
        let beta_ak =
            exchange_web_identity_for_access_key(svc, role_arn, "beta-bob-sess", &beta_tok).await?;

        // 3. External issuer OIDC STS session with the same subject "bob".
        let ext_ak = svc
            .authority
            .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
                identity: auth::identity::Identity {
                    provider: auth::identity::IdentityProvider::Oidc,
                    issuer: "https://external-idp.example.test".into(),
                    tenant: None,
                    subject: "bob".into(),
                    groups: vec![],
                    ..Default::default()
                },
                token_exp: now_secs() + 3600,
                email_verified: Some(true),
                role_arn,
                session_name: "ext-bob-sess",
                duration_seconds: Some(900),
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .await?
            .credentials
            .access_key_id;

        // 4. Local service identity STS session.
        let svc_ak = svc
            .authority
            .assume_role_as_service(
                "lambda.amazonaws.com",
                auth::sts::assume::AssumeRoleRequest {
                    role_arn,
                    role_session_name: "bob",
                    duration_seconds: Some(900),
                    policy_json: None,
                    external_id: None,
                    tags: &[],
                    transitive_tag_keys: &[],
                    source_identity: None,
                },
            )
            .await?
            .credentials
            .access_key_id;

        // Warm caches for all four sessions.
        for ak in [&acme_ak, &beta_ak, &ext_ak, &svc_ak] {
            assert!(
                svc.authority
                    .signing_session_with_freshness(
                        ak,
                        auth::VerificationFreshness::CachedDataPlane,
                    )
                    .await?
                    .is_some()
            );
        }
        let epoch_before = svc.authority.local_revocation_epoch();

        // Suspend ONLY ("acme", "bob").
        svc.dir
            .set_user_status("acme", "bob", crate::idp::types::UserStatus::Suspended)?;
        assert!(svc.authority.local_revocation_epoch() > epoch_before);

        // ("acme", "bob") is immediately rejected under both LiveControlPlane and CachedDataPlane.
        assert!(
            svc.authority
                .signing_session_with_freshness(
                    &acme_ak,
                    auth::VerificationFreshness::LiveControlPlane,
                )
                .await?
                .is_none()
        );
        assert!(
            svc.authority
                .signing_session_with_freshness(
                    &acme_ak,
                    auth::VerificationFreshness::CachedDataPlane,
                )
                .await?
                .is_none()
        );

        // Unrelated tenant ("beta", "bob"), external issuer, and service sessions remain intact.
        for (label, ak) in [
            ("beta tenant", &beta_ak),
            ("external issuer", &ext_ak),
            ("service identity", &svc_ak),
        ] {
            assert!(
                svc.authority
                    .signing_session_with_freshness(
                        ak,
                        auth::VerificationFreshness::LiveControlPlane,
                    )
                    .await?
                    .is_some(),
                "{label} session must remain active when acme/bob is suspended"
            );
            assert!(
                svc.authority
                    .signing_session_with_freshness(
                        ak,
                        auth::VerificationFreshness::CachedDataPlane,
                    )
                    .await?
                    .is_some(),
                "{label} cached session must remain active when acme/bob is suspended"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn suspending_user_fails_closed_on_partial_revocation_and_concurrent_issuance()
    -> Result<()> {
        let h = open_vault(None).await?;
        let svc = &h.svc;

        seed_user_and_client(
            svc,
            "acme",
            "carol",
            "carol@acme.test",
            true,
            "cli-carol",
            BTreeMap::new(),
        )?;

        let actor = ActorAuthority::root();
        svc.authority.authz_store().upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: "123456789012".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        svc.authority.authz_store().upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "123456789012".into(),
                name: "carol-role".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
        let role_arn = "arn:aws:iam::123456789012:role/carol-role";

        // Issue two interactive tokens and one active STS session before suspension.
        let (tok_1, _) =
            issue_interactive_token(svc, "acme", "carol", "cli-carol", BTreeMap::new()).await?;
        let (tok_concurrent, _) =
            issue_interactive_token(svc, "acme", "carol", "cli-carol", BTreeMap::new()).await?;
        let ak_existing =
            exchange_web_identity_for_access_key(svc, role_arn, "carol-existing", &tok_1).await?;

        // Simulate partial suspension: user status is durably committed to Suspended in
        // `_gamja.idp.directory` BEFORE the multi-row credential revocation completes (e.g. crash
        // or transient error between update_user_cas and revoke_sts_sessions_for_user).
        svc.dir.update_user_cas("acme", "carol", |u| {
            u.status = crate::idp::types::UserStatus::Suspended;
            Ok(())
        })?;

        // 1. Even before the STS credential row is marked `revoked = true`, LiveControlPlane MUST
        //    fail closed against the authoritative suspended user record in `_gamja.idp.directory`.
        assert!(
            svc.authority
                .signing_session_with_freshness(
                    &ak_existing,
                    auth::VerificationFreshness::LiveControlPlane,
                )
                .await?
                .is_none(),
            "authoritative suspension gate must reject un-revoked STS session under LiveControlPlane"
        );

        // 2. Concurrent issuance using an already-issued, unexpired OIDC access token MUST fail closed.
        let concurrent_res =
            exchange_web_identity_for_access_key(svc, role_arn, "carol-race", &tok_concurrent)
                .await;
        assert!(
            matches!(concurrent_res, Err(Error::Unauthorized)),
            "concurrent STS issuance for a suspended user must fail closed with Unauthorized, got: {concurrent_res:?}"
        );

        // 3. Safe idempotent completion: re-running set_user_status(Suspended) completes credential
        //    revocation and invalidates caches cleanly.
        svc.dir
            .set_user_status("acme", "carol", crate::idp::types::UserStatus::Suspended)?;
        assert!(
            svc.authority
                .signing_session_with_freshness(
                    &ak_existing,
                    auth::VerificationFreshness::CachedDataPlane,
                )
                .await?
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn id_vault_iam_bridge_fails_closed_when_security_sync_tracker_is_stale() -> Result<()> {
        let h = open_vault(None).await?;
        let stale_tracker = Arc::new(gateway_kit::security::SecuritySyncTracker::new(0, 1_000));
        let stale_bridge =
            crate::authz_bridge::IamBridge::new(Arc::clone(&h.svc.authority), "us-east-1")
                .with_sync_tracker(stale_tracker);

        let verify_res = stale_bridge
            .verify_sigv4_with_peer(
                auth::sigv4::SigV4Request {
                    method: "GET",
                    path: "/v1/vault/status",
                    query: "",
                    headers: &HeaderMap::new(),
                    body: &[],
                },
                &["sts"],
                gateway_kit::FrontDoorTransport::resolved(None, Some(true)),
            )
            .await;
        let Err(verify_err) = verify_res else {
            panic!("stale tracker must fail closed on verify_sigv4_with_peer");
        };
        assert!(
            verify_err.to_string().contains("security sync stale"),
            "expected security sync stale error, got: {verify_err}"
        );

        let dummy_caller = crate::authz_bridge::VerifiedCaller {
            principal: contracts::authz::Principal::anonymous(),
            account_id: "123456789012".into(),
            role_arn: None,
            inline_policy_json: None,
            session_policy_json: None,
            email_verified: None,
            chain_depth: 0,
            expires_at_sec: None,
            access_key_id: None,
            signing_session: None,
            source_ip: None,
            secure_transport: Some(true),
        };
        let authz_err = stale_bridge
            .authorize_caller(
                &dummy_caller,
                "vault:ReadSecret",
                "arn:aws:secretsmanager:us-east-1:123456789012:secret:test",
                &BTreeMap::new(),
            )
            .expect_err("stale tracker must fail closed on authorize_caller");
        assert!(
            authz_err.to_string().contains("security sync stale"),
            "expected security sync stale error, got: {authz_err}"
        );
        Ok(())
    }
}
