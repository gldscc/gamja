use super::*;
use auth::user::registry::{Grants, Registry};
use contracts::registry::{Image, Manifest, Page, Registry as Metadata};
use std::sync::atomic::AtomicBool;

struct Catalog {
    calls: AtomicUsize,
    enabled: AtomicBool,
    native_delete: AtomicBool,
}
impl Metadata for Catalog {
    fn repositories(&self, _: &str, _: Option<&str>, _: usize) -> Result<Page<String>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Page {
            items: vec!["private".into(), "team/app".into()],
            next_cursor: Some("z-private".into()),
        })
    }
    fn images(&self, _: &str, _: bool, _: Option<&str>, _: usize) -> Result<Page<Image>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Page {
            items: vec![Image {
                reference: "latest".into(),
                digest: format!("sha256:{}", "a".repeat(64)),
                revision: "b".repeat(64),
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                manifest_bytes: 256,
            }],
            next_cursor: None,
        })
    }
    fn manifest(&self, _: &str, _: &str) -> Result<Manifest> {
        Err(Error::NotFound)
    }
    fn create_repository(&self, _: &str) -> Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
impl Registry for Catalog {
    fn endpoint(&self) -> &str {
        "https://registry.example"
    }
    fn policy_revision(&self) -> &str {
        "native-policy-v1"
    }
    fn grants(&self, id: &auth::identity::Identity, repo: Option<&str>) -> Grants {
        let sel = self.enabled.load(Ordering::SeqCst) && id.groups.iter().any(|g| g == "operators");
        let perm = sel && repo == Some("team/app");
        Grants {
            any_access: sel,
            any_pull: sel,
            any_push: sel,
            catalog: sel,
            pull: perm,
            push: perm,
            delete: perm && self.native_delete.load(Ordering::SeqCst),
            pull_aliases: vec!["reader".into()],
            push_aliases: vec!["writer".into()],
        }
    }
}

#[tokio::test]
async fn registry_sessions_enforce_native_grants_and_rbac_intersection() {
    let idp = MockIdp::start().await;
    let cat = Arc::new(Catalog {
        calls: AtomicUsize::new(0),
        enabled: AtomicBool::new(true),
        native_delete: AtomicBool::new(false),
    });
    let base_cfg = || {
        let mut c = idp.config();
        c.ports.console = Some(Arc::new(NullConsole));
        c.ports.user_registry = Some(cat.clone());
        c
    };
    let (q, cmd) = (
        "/console/api/user/registry/query",
        "/console/api/user/registry/command",
    );
    let del = json!({"operation":"delete","repository":"team/app","reference":"latest","revision":"b".repeat(64)});

    // Native grants + opaque cursor + delete toggle + disable revokes user_session.
    let auth = Authority::new(Arc::new(Memory::default()), base_cfg())
        .await
        .unwrap();
    let sess = oidc_session(&idp, &auth).await;
    let sc = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
    assert!(
        !sess.is_admin
            && auth.console_session(&sess.cookie).await.is_err()
            && !auth
                .authorize_session(&sess.cookie, "s3:GetObject", "arn:aws:s3:::data/a")
                .await
                .unwrap()
    );
    let srv = auth
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let h = Http::new(srv.local_addr(), "http://127.0.0.1:33333");
    let page = h.post_json(q, sc, json!({})).await;
    let cur = page["next_cursor"].as_str().unwrap();
    assert!(page["items"] == json!(["team/app"]) && !cur.contains("private"));
    let b = cat.calls.load(Ordering::SeqCst);
    assert!(
        h.post_st(q, sc, json!({"prefix":"team/","after":cur}))
            .await
            == 400
            && cat.calls.load(Ordering::SeqCst) == b
    );
    let tags = h.post_json(q, sc, json!({"repository":"team/app"})).await;
    assert!(tags["items"][0]["reference"] == "latest" && tags["can_delete"] == false);
    let b = cat.calls.load(Ordering::SeqCst);
    assert!(h.post_st(cmd, sc, del.clone()).await == 401 && cat.calls.load(Ordering::SeqCst) == b);
    cat.native_delete.store(true, Ordering::SeqCst);
    assert_eq!(h.post_st(cmd, sc, del.clone()).await, 200);
    cat.enabled.store(false, Ordering::SeqCst);
    assert!(auth.user_session(&sess.cookie).await.is_err());
    auth.logout(&sess.cookie, &sess.csrf_token).await.unwrap();
    srv.shutdown().await.unwrap();
    auth.quiesce(Duration::from_secs(2)).await.unwrap();

    // Role policy intersects native permissions: denies create/delete even when native allows.
    cat.enabled.store(true, Ordering::SeqCst);
    let auth = Authority::new(Arc::new(Memory::default()), base_cfg())
        .await
        .unwrap();
    seed_role(
        &auth,
        "root",
        "reg-reader",
        &json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": idp.issuer,
                        "gamja:claim/groups": ["operators"]
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"registry:Catalog","Resource":"arn:gamja:registry:::catalog"},{"Effect":"Allow","Action":"registry:Pull","Resource":"arn:gamja:registry:::repository/team/*"},{"Effect":"Deny","Action":"registry:Delete","Resource":"*"}]}"#,
        false,
    );
    let sess = oidc_session(&idp, &auth).await;
    let sc = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
    let srv = auth
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let h = Http::new(srv.local_addr(), "http://127.0.0.1:33333");
    let page = h.post_json(q, sc, json!({})).await;
    assert!(page["items"] == json!(["team/app"]) && page["can_create"] == false);
    let b = cat.calls.load(Ordering::SeqCst);
    assert_eq!(
        h.post_st(
            cmd,
            sc,
            json!({"operation":"create","repository":"team/app"})
        )
        .await,
        401
    );
    assert_eq!(h.post_st(cmd, sc, del).await, 401);
    assert_eq!(cat.calls.load(Ordering::SeqCst), b);
    assert_eq!(
        h.post_st(q, sc, json!({"repository":"private","is_admin":true}))
            .await,
        400
    );
    srv.shutdown().await.unwrap();
    auth.quiesce(Duration::from_secs(2)).await.unwrap();
}
