#![allow(clippy::unwrap_used, clippy::too_many_arguments)]
mod common;
use auth::{Authority, OidcConfig, oidc::JwtAlgorithm};
use common::{
    Http, Memory, MockIdp, NullConsole, StubFiles, TestSaml, free_addr, loopback_cfg, node,
    oidc_session, secret, seed_role, share,
};
use contracts::{
    registry::{Descriptor, Image, Manifest, Page as RegPage, Registry as RegMetadata},
    usage::{
        StorageSpaceKind, StorageSpaceUsage, StorageUsageProvider, StorageUsageReport,
        StorageUsageSummary, UsageScope,
    },
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};

struct MockCatalog(BTreeMap<String, Vec<(String, u64)>>);
impl auth::user::Catalog for MockCatalog {
    fn buckets(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }
    fn list(
        &self,
        bkt: &str,
        pfx: &str,
        after: Option<&str>,
        lim: usize,
    ) -> Result<auth::user::Page> {
        let mut objs: Vec<_> = self
            .0
            .get(bkt)
            .ok_or(Error::NotFound)?
            .iter()
            .filter(|(k, _)| k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a))
            .take(lim + 1)
            .map(|(k, sz)| auth::user::Entry {
                key: k.clone(),
                size: *sz,
                modified_unix_seconds: Some(1_700_000_000),
                version: None,
                content_hash: None,
            })
            .collect();
        let next_cursor = (objs.len() > lim)
            .then(|| {
                objs.pop();
                objs.last().map(|e| e.key.clone())
            })
            .flatten();
        Ok(auth::user::Page {
            objects: objs,
            next_cursor,
        })
    }
}

type ManifestEntry = (String, u64, Vec<(String, u64)>);
struct MockReg(Vec<String>, BTreeMap<String, Vec<ManifestEntry>>);
impl RegMetadata for MockReg {
    fn repositories(&self, pfx: &str, after: Option<&str>, lim: usize) -> Result<RegPage<String>> {
        let mut items: Vec<_> = self
            .0
            .iter()
            .filter(|r| r.starts_with(pfx) && after.is_none_or(|a| r.as_str() > a))
            .take(lim + 1)
            .cloned()
            .collect();
        let next_cursor = (items.len() > lim)
            .then(|| {
                items.pop();
                items.last().cloned()
            })
            .flatten();
        Ok(RegPage { items, next_cursor })
    }
    fn images(
        &self,
        repo: &str,
        _: bool,
        after: Option<&str>,
        lim: usize,
    ) -> Result<RegPage<Image>> {
        let mut items: Vec<_> = self
            .1
            .get(repo)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|(d, _, _)| after.is_none_or(|a| d.as_str() > a))
            .take(lim + 1)
            .map(|(d, b, _)| Image {
                reference: d.clone(),
                digest: d,
                revision: "r".into(),
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                manifest_bytes: b,
            })
            .collect();
        let next_cursor = (items.len() > lim)
            .then(|| {
                items.pop();
                items.last().map(|i| i.reference.clone())
            })
            .flatten();
        Ok(RegPage { items, next_cursor })
    }
    fn manifest(&self, repo: &str, r: &str) -> Result<Manifest> {
        let (d, mb, ls) = self
            .1
            .get(repo)
            .and_then(|v| v.iter().find(|(x, _, _)| x == r))
            .ok_or(Error::NotFound)?;
        Ok(Manifest {
            image: Image {
                reference: d.clone(),
                digest: d.clone(),
                revision: "1".into(),
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                manifest_bytes: *mb,
            },
            image_bytes: Some(ls.iter().map(|(_, s)| *s).sum()),
            created: None,
            platforms: vec![],
            layers: ls
                .iter()
                .map(|(ld, sz)| Descriptor {
                    digest: ld.clone(),
                    media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
                    size: *sz,
                })
                .collect(),
            descriptors_truncated: false,
            artifact_type: None,
            subject: None,
            annotations: BTreeMap::new(),
            manifest_preview: String::new(),
            manifest_truncated: false,
        })
    }
    fn create_repository(&self, _: &str) -> Result<()> {
        Err(Error::Unauthorized)
    }
    fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
        Err(Error::Unauthorized)
    }
}
impl auth::user::registry::Registry for MockReg {
    fn endpoint(&self) -> &str {
        "http://127.0.0.1:5000"
    }
    fn policy_revision(&self) -> &str {
        "rev-1"
    }
    fn grants(
        &self,
        id: &auth::identity::Identity,
        repo: Option<&str>,
    ) -> auth::user::registry::Grants {
        if !id.groups.iter().any(|g| g == "team-a") {
            return Default::default();
        }
        auth::user::registry::Grants {
            any_access: true,
            any_pull: true,
            any_push: false,
            catalog: true,
            pull: repo.is_some_and(|r| r.starts_with("team-a/")),
            push: false,
            delete: false,
            pull_aliases: vec!["team-a-pull".into()],
            push_aliases: vec![],
        }
    }
}

struct LeakyUsage(Vec<StorageSpaceUsage>);
impl StorageUsageProvider for LeakyUsage {
    fn collect_usage(&self, _: &UsageScope) -> Result<StorageUsageReport> {
        Ok(StorageUsageReport {
            summary: StorageUsageSummary::from_spaces(&self.0, false, 1_794_582_000_000),
            spaces: self.0.clone(),
        })
    }
}
fn sp(
    kind: StorageSpaceKind,
    id: &str,
    lb: u64,
    sb: Option<u64>,
    items: u64,
    trunc: bool,
) -> StorageSpaceUsage {
    StorageSpaceUsage {
        kind,
        id: id.into(),
        name: id.into(),
        dataset: None,
        logical_bytes: Some(lb),
        stored_bytes: sb,
        item_count: Some(items),
        truncated: trunc,
        read_only: false,
        owner: None,
        updated_at_ms: Some(1_700_000_000_000),
    }
}

#[tokio::test]
async fn user_usage_enforces_rbac_prefix_filtering_layer_dedup_iam_wildcards_and_caps() {
    let (saml, issuer, pw) = (
        TestSaml::new(),
        "https://idp.example.test/saml",
        "StrongPass!123456",
    );

    // 1. Strict RBAC filtering, prefix recomputation, zero-grant user, and admin full view.
    let (addr, origin) = free_addr();
    let (acs, aud) = (
        format!("{origin}/auth/saml/acs"),
        format!("{origin}/auth/saml/metadata"),
    );
    let mut cfg = loopback_cfg(&origin, Some(pw));
    cfg.ports.console = Some(Arc::new(NullConsole));
    cfg.providers.saml = Some(saml.saml_config(issuer, Some(aud.clone())));
    cfg.ports.user_catalog = Some(Arc::new(MockCatalog(BTreeMap::from([
        ("team-a".into(), vec![("a.bin".into(), 1000)]),
        (
            "shared".into(),
            vec![
                ("private/s.bin".into(), 999_999),
                ("public/doc.txt".into(), 250),
            ],
        ),
        ("secret-bucket".into(), vec![("top".into(), 8_888_888)]),
    ]))));
    cfg.ports.user_files = Some(Arc::new(StubFiles {
        shares: vec![
            share("share-a", "A", false, "/a"),
            share("share-secret", "S", false, "/s"),
        ],
        tree: BTreeMap::from([(
            ("share-a".into(), String::new()),
            vec![node("r.md", "file", 400)],
        )]),
    }));
    cfg.ports.user_registry = Some(Arc::new(MockReg(
        vec!["team-a/app".into(), "corp/secret".into()],
        BTreeMap::from([
            (
                "team-a/app".into(),
                vec![("sha256:aaa".into(), 128, vec![("sha256:l1".into(), 2048)])],
            ),
            (
                "corp/secret".into(),
                vec![(
                    "sha256:bbb".into(),
                    128,
                    vec![("sha256:l2".into(), 9_000_000)],
                )],
            ),
        ]),
    )));
    cfg.ports.user_usage = Some(Arc::new(LeakyUsage(vec![
        sp(StorageSpaceKind::Bucket, "team-a", 1000, None, 1, false),
        sp(
            StorageSpaceKind::Bucket,
            "shared",
            1_000_249,
            Some(500_000),
            2,
            false,
        ),
        sp(
            StorageSpaceKind::Bucket,
            "secret-bucket",
            8_888_888,
            None,
            99,
            true,
        ),
        sp(StorageSpaceKind::Share, "share-a", 400, None, 1, false),
        sp(
            StorageSpaceKind::Share,
            "share-secret",
            7_777_777,
            None,
            50,
            true,
        ),
        sp(
            StorageSpaceKind::Registry,
            "team-a/app",
            2176,
            None,
            1,
            false,
        ),
        sp(
            StorageSpaceKind::Registry,
            "corp/secret",
            9_000_128,
            None,
            1,
            true,
        ),
    ])));
    let auth = Authority::new(Arc::new(Memory::default()), cfg)
        .await
        .unwrap();
    seed_role(
        &auth,
        "root",
        "team-a",
        &serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": issuer,
                        "gamja:claim/groups": ["team-a"]
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::team-a"},{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::team-a/*"},{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::shared"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/public/*"},{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/share-a","arn:gamja:webdav:::share/share-a/*"]},{"Effect":"Allow","Action":"webdav:Read","Resource":"arn:gamja:webdav:::share/share-a/*"},{"Effect":"Allow","Action":"registry:Catalog","Resource":"arn:gamja:registry:::catalog"},{"Effect":"Allow","Action":"registry:Pull","Resource":"arn:gamja:registry:::repository/team-a/*"}]}"#,
        false,
    );
    seed_role(
        &auth,
        "root",
        "none-viewer",
        &serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": issuer,
                        "gamja:claim/groups": ["none"]
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#,
        false,
    );
    let srv = auth.clone().serve(addr).await.unwrap();
    let h = Http::new(addr, &origin);
    assert_eq!(h.get_st("/console/api/user/usage", None).await, 401);

    let ack = saml
        .saml_login(&auth, issuer, &acs, &aud, "alice", &["team-a"])
        .await;
    let alice = h.get_json("/console/api/user/usage", Some(&ack)).await;
    let ids: Vec<&str> = alice["spaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert!(
        ids.contains(&"team-a")
            && ids.contains(&"shared")
            && ids.contains(&"share-a")
            && ids.contains(&"team-a/app")
    );
    assert!(
        !ids.contains(&"secret-bucket")
            && !ids.contains(&"share-secret")
            && !ids.contains(&"corp/secret")
    );
    let sh = alice["spaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "shared")
        .unwrap();
    assert!(
        sh["logical_bytes"] == 250
            && sh["item_count"] == 1
            && sh["stored_bytes"].is_null()
            && sh["read_only"] == true
    );
    assert!(
        alice["summary"]["total_logical_bytes"] == 3826
            && alice["summary"]["total_items"] == 4
            && alice["summary"]["truncated"] == false
    );

    let bck = saml
        .saml_login(&auth, issuer, &acs, &aud, "bob", &["none"])
        .await;
    let bob = h.get_json("/console/api/user/usage", Some(&bck)).await;
    assert!(
        bob["spaces"].as_array().unwrap().is_empty() && bob["summary"]["total_logical_bytes"] == 0
    );

    let admin = auth
        .local_login("127.0.0.1".parse().unwrap(), "admin", secret(pw))
        .await
        .unwrap();
    let adm = h
        .get_json("/console/api/user/usage", Some(&admin.cookie))
        .await;
    assert!(adm["spaces"].as_array().unwrap().len() == 7 && adm["summary"]["truncated"] == true);
    srv.shutdown().await.unwrap();

    // 2. Without a rollup usage provider, returns explicit degraded/empty state without O(N) fallback scans.
    let (addr, origin) = free_addr();
    let (acs, aud) = (
        format!("{origin}/auth/saml/acs"),
        format!("{origin}/auth/saml/metadata"),
    );
    let mut cfg = loopback_cfg(&origin, Some(pw));
    cfg.ports.console = Some(Arc::new(NullConsole));
    cfg.providers.saml = Some(saml.saml_config(issuer, Some(aud.clone())));
    let mut bmap: BTreeMap<String, Vec<(String, u64)>> = (0..135)
        .map(|i| (format!("a-hid-{i:03}"), vec![("x".into(), 10)]))
        .collect();
    bmap.insert("z-tail".into(), vec![("ok.txt".into(), 777)]);
    cfg.ports.user_catalog = Some(Arc::new(MockCatalog(bmap)));
    cfg.ports.user_registry = Some(Arc::new(MockReg(
        vec!["team-a/web".into()],
        BTreeMap::from([(
            "team-a/web".into(),
            vec![
                (
                    "sha256:m1".into(),
                    100,
                    vec![("sha256:base".into(), 5000), ("sha256:a1".into(), 1000)],
                ),
                (
                    "sha256:m2".into(),
                    100,
                    vec![("sha256:base".into(), 5000), ("sha256:a2".into(), 2000)],
                ),
            ],
        )]),
    )));
    let auth = Authority::new(Arc::new(Memory::default()), cfg)
        .await
        .unwrap();
    seed_role(
        &auth,
        "root",
        "tail",
        &serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": issuer,
                        "gamja:claim/groups": ["tail"]
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::z-tail"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::z-tail/*"}]}"#,
        false,
    );
    let srv = auth.clone().serve(addr).await.unwrap();
    let h = Http::new(addr, &origin);
    let dck = saml
        .saml_login(&auth, issuer, &acs, &aud, "dave", &["tail"])
        .await;
    let dave = h.get_json("/console/api/user/usage", Some(&dck)).await;
    assert!(
        dave["spaces"].as_array().unwrap().is_empty()
            && dave["summary"]["truncated"] == true
            && dave["summary"]["total_logical_bytes"].is_null()
            && dave["summary"]["total_items"].is_null()
            && dave["summary"]["bucket_logical_bytes"].is_null()
            && dave["summary"]["share_logical_bytes"].is_null()
            && dave["summary"]["registry_logical_bytes"].is_null()
    );
    let admin = auth
        .local_login("127.0.0.1".parse().unwrap(), "admin", secret(pw))
        .await
        .unwrap();
    let adm_u = h
        .get_json("/console/api/user/usage", Some(&admin.cookie))
        .await;
    assert!(
        adm_u["spaces"].as_array().unwrap().is_empty()
            && adm_u["summary"]["truncated"] == true
            && adm_u["summary"]["total_logical_bytes"].is_null()
            && adm_u["summary"]["total_items"].is_null()
    );
    srv.shutdown().await.unwrap();

    // 3. IAM `?` wildcard never leaks whole-bucket bytes.
    let idp = MockIdp::start_with("charlie", &["one-char"], "console", None, None).await;
    let (addr, origin) = free_addr();
    let mut cfg = loopback_cfg(&origin, Some(pw));
    cfg.ports.console = Some(Arc::new(NullConsole));
    let mut oidc = OidcConfig::new(&idp.issuer, "console");
    oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.providers.oidc = Some(oidc);
    cfg.ports.user_catalog = Some(Arc::new(MockCatalog(BTreeMap::from([(
        "shared".into(),
        vec![("a".into(), 111), ("secret.bin".into(), 9_999_999)],
    )]))));
    cfg.ports.user_usage = Some(Arc::new(LeakyUsage(vec![sp(
        StorageSpaceKind::Bucket,
        "shared",
        10_000_110,
        Some(5_000_000),
        2,
        false,
    )])));
    let auth = Authority::new(Arc::new(Memory::default()), cfg)
        .await
        .unwrap();
    seed_role(
        &auth,
        "123456789012",
        "one-char",
        &serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": idp.issuer,
                        "gamja:claim/groups": ["one-char"]
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::shared"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/?"}]}"#,
        false,
    );
    let srv = auth.clone().serve(addr).await.unwrap();
    let sess = oidc_session(&idp, &auth).await;
    let body = Http::new(addr, &origin)
        .get_json("/console/api/user/usage", Some(&sess.cookie))
        .await;
    assert!(
        body["spaces"][0]["logical_bytes"] == 111
            && body["spaces"][0]["item_count"] == 1
            && body["spaces"][0]["stored_bytes"].is_null()
    );
    srv.shutdown().await.unwrap();
}
