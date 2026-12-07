#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use auth::{Authority, OidcConfig, oidc::JwtAlgorithm};
use common::{MockIdp, free_addr, loopback_cfg, mem_tables, seed_role};
use contracts::{QUARANTINED_MSG, security_shield::QuarantinedPrincipal};
use model::Result;
use serde_json::json;

#[tokio::test]
async fn wait_free_arcswap_quarantine_blocks_writes_and_sts_and_allows_unquarantine() -> Result<()>
{
    let idp = MockIdp::start_with("mallory", &["devs"], "gamja-console", None, None).await;
    let (_, origin) = free_addr();
    let role_arn = "arn:aws:iam::gamja:role/dev-rw";
    let mut cfg = loopback_cfg(&origin, None);
    let mut oidc = OidcConfig::new(&idp.issuer, "gamja-console");
    oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.providers.oidc = Some(oidc);

    let auth = Authority::new(mem_tables(), cfg).await?;
    seed_role(
        &auth,
        "gamja",
        "dev-rw",
        &json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": idp.issuer,
                        "gamja:sub": "mallory"
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","webdav:*"],"Resource":"*"}]}"#,
        false,
    );

    // Before quarantine: STS + SigV4 succeed.
    let jwt = idp.token_for("mallory", "gamja-console", &["devs"]);
    let creds = auth
        .assume_role_with_web_identity(&jwt, role_arn, "s1", 3600)
        .await?;
    assert!(auth::sts::is_sts_access_key(&creds.access_key_id));
    let sig = auth.signing_session(&creds.access_key_id).await?.unwrap();
    assert!(sig.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);

    // Quarantine `mallory` -> SigV4 writes and STS blocked; reads allowed until block_reads=true.
    auth.quarantine_principal(QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: "mallory".into(),
            reason: "ransomware".into(),
            worm_lock_id: Some("worm-42".into()),
        },
        incident_id: "inc-42".into(),
        quarantined_at_ms: 2_000_000,
        quarantined_by: "shield".into(),
    })?;
    assert!(
        auth.is_quarantined("mallory")
            && auth.list_quarantined().len() == 1
            && sig.is_quarantined()
    );
    assert!(
        !sig.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?
            && !sig.allows("s3:DeleteObject", "arn:aws:s3:::finance/doc.csv")?
    );
    assert!(
        sig.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?
            && sig.allows("s3:ListBucket", "arn:aws:s3:::finance")?
    );
    assert!(
        auth.check_sigv4_allowed("mallory", "s3:PutObject").is_err()
            && auth.check_sigv4_allowed("mallory", "s3:GetObject").is_ok()
    );

    let sts_blk = auth
        .assume_role_with_web_identity(&jwt, role_arn, "s2", 3600)
        .await;
    assert!(
        sts_blk
            .as_ref()
            .is_err_and(|err| err.to_string().contains(QUARANTINED_MSG)),
        "expected quarantine error on STS, got {sts_blk:?}"
    );

    auth.set_quarantine_block_reads(true);
    assert!(!sig.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?);

    // Unquarantine immediately restores writes.
    assert!(auth.unquarantine_principal("mallory").is_some() && !auth.is_quarantined("mallory"));
    assert!(sig.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);
    Ok(())
}
