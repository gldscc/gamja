#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use auth::{Authority, Mapping, OidcConfig, oidc::JwtAlgorithm};
use common::{
    Http, Memory, MockIdp, NullConsole, StubFiles, free_addr, loopback_cfg, oidc_session,
    rbac_policy, share,
};
use contracts::{
    QUARANTINED_PRINCIPAL_MESSAGE,
    containers::{Container, Create, Directory as ContainerDirectory, Kind},
    security_shield::QuarantinedPrincipal,
};
use model::{DatasetId, Result};
use serde_json::json;
use std::sync::Arc;

struct MockContainers;
impl ContainerDirectory for MockContainers {
    fn containers(&self, _: Kind) -> Result<Vec<Container>> {
        Ok(vec![])
    }
    fn create(&self, r: Create) -> Result<Container> {
        Ok(Container {
            id: r.name.clone(),
            name: r.name,
            kind: r.kind,
            dataset: 1,
            revision: 1,
            slot: 0,
            read_only: r.read_only,
        })
    }
    fn delete(&self, _: Kind, _: &str, _: u64) -> Result<()> {
        Ok(())
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

#[tokio::test]
async fn wait_free_arcswap_quarantine_blocks_writes_and_sts_with_403_and_allows_unquarantine()
-> Result<()> {
    let idp = MockIdp::start_with("mallory", &["devs"], "gamja-console", None, None).await;
    let (addr, origin) = free_addr();
    let role_arn = "arn:aws:iam::gamja:role/dev-rw";
    let mut cfg = loopback_cfg(&origin, None);
    let mut oidc = OidcConfig::new(&idp.issuer, "gamja-console");
    oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.oidc = Some(oidc);
    cfg.console = Some(Arc::new(NullConsole));
    cfg.user_files = Some(Arc::new(StubFiles::shares_only(vec![share(
        "share-a", "share-a", false, "/",
    )])));
    cfg.containers = Some(Arc::new(MockContainers));
    cfg.rbac = Some(rbac_policy(
        &["groups"],
        "g, groups:devs, role:dev\np, role:dev, shares, get, *, allow\np, role:dev, files, *, *, allow\np, role:dev, buckets, *, *, allow\np, role:dev, objects, *, *, allow",
    ));
    cfg.initial_mappings = vec![Mapping {
        role_arn: role_arn.into(),
        issuer: idp.issuer.clone(),
        subjects_any: vec!["mallory".into()],
        groups_any: vec![],
        roles_any: vec![],
        allow_any_authenticated: false,
        console_admin: false,
        enabled: true,
        policy_json: r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#.into(),
        trusted_principals: vec![],
        external_id: None,
    }];

    let auth = Authority::new(Arc::new(Memory::default()), cfg).await?;
    let server = auth.clone().serve(addr).await?;
    let h = Http::new(addr, &origin);
    let sess = oidc_session(&idp, &auth).await;
    let sc = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));

    // Before quarantine: STS + SigV4 + mkdir succeed.
    let jwt = idp.token_for("mallory", "gamja-console", &["devs"]);
    let sts = |sn: &str| {
        h.cli.post(format!("{origin}/")).form(&[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", role_arn),
            ("RoleSessionName", sn),
            ("WebIdentityToken", jwt.as_str()),
        ])
    };
    let sts_xml = sts("s1").send().await.unwrap().text().await.unwrap();
    let ak = &sts_xml
        [sts_xml.find("<AccessKeyId>").unwrap() + 13..sts_xml.find("</AccessKeyId>").unwrap()];
    let sig = auth.signing_session(ak).await?.unwrap();
    assert!(sig.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);
    assert_eq!(
        h.post_st(
            "/console/api/user/files/mkdir",
            sc,
            json!({"share":"share-a","path":"pre"})
        )
        .await,
        200
    );

    // Quarantine `mallory` -> SigV4 writes, STS, file/container mutations all 403; reads allowed until block_reads=true.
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

    let sts_blk = sts("s2").send().await.unwrap();
    assert!(
        sts_blk.status() == 403
            && sts_blk
                .text()
                .await
                .unwrap()
                .contains(QUARANTINED_PRINCIPAL_MESSAGE)
    );
    for (p, body) in [
        (
            "/console/api/user/files/mkdir",
            json!({"share":"share-a","path":"evil"}),
        ),
        (
            "/console/api/user/containers",
            json!({"operation":"create","kind":"bucket","name":"evil-bkt"}),
        ),
    ] {
        let r = h.post(p, sc, body).send().await.unwrap();
        assert!(r.status() == 403 && r.text().await.unwrap() == QUARANTINED_PRINCIPAL_MESSAGE);
    }
    assert_eq!(
        h.post_st(
            "/console/api/user/files/list",
            sc,
            json!({"share":"share-a","path":""})
        )
        .await,
        200
    );

    auth.set_quarantine_block_reads(true);
    assert!(!sig.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?);
    assert_eq!(
        h.post_st(
            "/console/api/user/files/list",
            sc,
            json!({"share":"share-a","path":""})
        )
        .await,
        403
    );

    // Unquarantine immediately restores writes.
    assert!(auth.unquarantine_principal("mallory").is_some() && !auth.is_quarantined("mallory"));
    assert!(sig.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);
    assert_eq!(
        h.post_st(
            "/console/api/user/files/mkdir",
            sc,
            json!({"share":"share-a","path":"clean"})
        )
        .await,
        200
    );
    server.shutdown().await?;
    Ok(())
}
