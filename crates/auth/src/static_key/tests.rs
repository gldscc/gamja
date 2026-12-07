#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{
    Authority, Config,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    session::Principal,
    sigv4::SigV4Request,
    sts::assume::AssumeRoleRequest,
    test_support::{MockOidcIdp, loopback_cfg, mem_tables, signed_sts_headers},
};
use contracts::{
    iam_actions::{s3 as s3_actions, sts as sts_actions},
    security_shield::QuarantinedPrincipal,
};
use serde_json::json;
use std::time::Duration;

const ROLE: &str = "arn:gamja:iam::root:role/finance-reader";

fn req_key(
    name: &str,
    role_arn: Option<&str>,
    policy_json: Option<&str>,
    expires_at: Option<u64>,
) -> CreateStaticKeyRequest {
    CreateStaticKeyRequest {
        name: name.into(),
        description: "unit".into(),
        namespace: None,
        role_arn: role_arn.map(str::to_owned),
        policy_json: policy_json.map(str::to_owned),
        expires_at,
    }
}

#[test]
fn static_key_format_and_validation_are_strict_aws_akia_20_chars() {
    let key = generate_access_key().unwrap();
    assert_eq!(key.len(), 20);
    assert!(key.starts_with("AKIA"));
    assert!(is_static_access_key(&key));

    for bad in [
        "ASIA0123456789ABCDEF",
        "AKIA0123456789abcdef",
        "AKIA0123",
        "AKIA0123456789ABCDEG",
        "AKIA0123456789ABCDEF0123456789ABCDEF",
    ] {
        assert!(!is_static_access_key(bad), "unexpectedly accepted {bad}");
    }
    let mut cfg = Config::new("https://auth.example.test").unwrap();
    assert!(cfg.limits.max_static_keys == 2048 && cfg.validate().is_ok());
    for bad in [0, 65537] {
        cfg.limits.max_static_keys = bad;
        assert!(cfg.validate().is_err());
    }
}

#[tokio::test]
async fn static_key_crud_policy_narrowing_quarantine_expiry_and_sts_assume() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let mut cfg = loopback_cfg();
    cfg.providers.oidc = Some(idp.oidc_config());
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    cfg.limits.max_static_keys = 8;
    let auth = Authority::new(mem_tables(), cfg).await?;

    let actor = ActorAuthority::root();
    auth.authz_store().upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    let role_pol = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": "arn:aws:s3:::finance/*"
        }]
    })
    .to_string();
    let role_trust = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:AssumeRole"]
        }]
    })
    .to_string();
    auth.authz_store().upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "root".into(),
            name: "finance-reader".into(),
            description: None,
            trust_policy_json: role_trust,
            attached_policies: vec![],
            inline_policy_json: Some(role_pol),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let admin = auth.create_session(Principal::LocalAdmin).await?;
    let alice_id = Identity {
        provider: IdentityProvider::Oidc,
        issuer: idp.issuer.clone(),
        subject: "alice".into(),
        ..Identity::default()
    };
    let alice = auth
        .create_session(Principal::External {
            identity: Box::new(alice_id),
            role_arn: ROLE.into(),
        })
        .await?;

    // 1. Role-bound AKIA key with narrower session policy intersection.
    let narrow = auth
        .create_static_key(
            &admin.cookie,
            &admin.csrf_token,
            req_key(
                "narrow",
                Some(ROLE),
                Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/r/*"}]}"#),
                None,
            ),
        )
        .await?;
    assert!(is_static_access_key(&narrow.access_key));
    let s = auth
        .signing_session(&narrow.access_key)
        .await?
        .expect("AKIA session");
    assert_eq!(s.credential.session_token, None);
    assert!(s.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/r/a.csv")?);
    assert!(!s.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/r/a.csv")?);
    assert!(!s.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/w/a.csv")?);

    // 2. Quarantine + update disable + revoke immediately blocks access.
    auth.quarantine_principal(QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: narrow.access_key.clone(),
            reason: "compromised".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-1".into(),
        quarantined_at_ms: 1000,
        quarantined_by: "admin".into(),
    })?;
    auth.set_quarantine_block_reads(true);
    assert!(
        !auth
            .signing_session(&narrow.access_key)
            .await?
            .unwrap()
            .allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/r/a.csv")?
    );
    auth.set_quarantine_block_reads(false);
    auth.unquarantine_principal(&narrow.access_key);

    auth.update_static_key(
        &admin.cookie,
        &admin.csrf_token,
        &narrow.access_key,
        UpdateStaticKeyRequest {
            disabled: Some(true),
            ..Default::default()
        },
    )
    .await?;
    assert!(auth.signing_session(&narrow.access_key).await?.is_none());

    // 3. Static key with STS AssumeRole + GetCallerIdentity mints AWS-standard ASIA... key.
    let sts_key = auth
        .create_static_key_as_root(req_key(
            "sts-caller",
            None,
            Some(&format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["sts:GetCallerIdentity","sts:AssumeRole"],"Resource":["*","{ROLE}"]}}]}}"#
            )),
            None,
        ))
        .await?;
    let body = b"Action=GetCallerIdentity&Version=2011-06-15";
    let hdrs = signed_sts_headers(
        &sts_key.access_key,
        sts_key.secret_access_key.expose_secret(),
        None,
        body,
    );
    let cid = auth
        .get_caller_identity_sigv4(SigV4Request {
            method: "POST",
            path: "/sts",
            query: "",
            headers: &hdrs,
            body,
        })
        .await?;
    assert_eq!(cid.user_id, sts_key.access_key);

    let assume_body = b"Action=AssumeRole&Version=2011-06-15";
    let assume_hdrs = signed_sts_headers(
        &sts_key.access_key,
        sts_key.secret_access_key.expose_secret(),
        None,
        assume_body,
    );
    let (caller_ak, caller_sess) = auth
        .verify_sigv4_session(
            SigV4Request {
                method: "POST",
                path: "/sts",
                query: "",
                headers: &assume_hdrs,
                body: assume_body,
            },
            "us-east-1",
            &["sts"],
        )
        .await
        .map_err(|_| Error::Unauthorized)?;
    let assumed = auth
        .assume_role_with_session(
            &caller_ak,
            &caller_sess,
            AssumeRoleRequest {
                role_arn: ROLE,
                role_session_name: "from-akia",
                duration_seconds: Some(900),
                ..Default::default()
            },
        )
        .await?;
    assert!(crate::sts::is_sts_access_key(
        &assumed.credentials.access_key_id
    ));
    assert!(
        auth.authorize(
            &assumed.credentials.access_key_id,
            Some(&assumed.credentials.session_token),
            s3_actions::GET_OBJECT,
            "arn:aws:s3:::finance/doc.csv",
        )
        .await?
    );

    // 4. Expiry enforced on cache hit; non-owner cannot access admin's key.
    let eph = auth
        .create_static_key_as_root(req_key(
            "eph",
            None,
            Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/*"}]}"#),
            Some(crate::now()? + 1),
        ))
        .await?;
    assert!(auth.signing_session(&eph.access_key).await?.is_some());
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(auth.signing_session(&eph.access_key).await?.is_none());
    assert!(matches!(
        auth.get_static_key(&alice.cookie, &sts_key.access_key)
            .await,
        Err(Error::Unauthorized)
    ));

    auth.revoke_static_key(&admin.cookie, &admin.csrf_token, &sts_key.access_key)
        .await?;
    assert!(auth.signing_session(&sts_key.access_key).await?.is_none());
    assert!(auth.list_static_keys(&admin.cookie).await?.len() >= 3);
    let _ = sts_actions::ASSUME_ROLE;
    Ok(())
}
