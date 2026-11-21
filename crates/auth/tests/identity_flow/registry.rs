use super::*;
use auth::user::registry::{Grants, Registry};
use contracts::registry::{Image, Manifest, Page, Registry as Metadata};
use std::sync::atomic::AtomicBool;
struct Catalog {
    calls: AtomicUsize,
    enabled: AtomicBool,
    native_delete: AtomicBool,
}
impl Catalog {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            enabled: AtomicBool::new(true),
            native_delete: AtomicBool::new(false),
        }
    }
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
        let selected =
            self.enabled.load(Ordering::SeqCst) && id.groups.iter().any(|g| g == "operators");
        let permitted = selected && repo == Some("team/app");
        Grants {
            any_access: selected,
            any_pull: selected,
            any_push: selected,
            catalog: selected,
            pull: permitted,
            push: permitted,
            delete: permitted && self.native_delete.load(Ordering::SeqCst),
            pull_aliases: vec!["reader".into()],
            push_aliases: vec!["writer".into()],
        }
    }
}
#[tokio::test]
async fn registry_only_sessions_do_not_gain_s3_or_admin_and_native_grants_are_not_bypassed() {
    let idp = Idp::start().await;
    let catalog = Arc::new(Catalog::new());
    let mut config = idp.config();
    config.initial_mappings.clear();
    config.console = Some(Arc::new(ShellFixture));
    config.user_registry = Some(catalog.clone());
    let authority = Authority::new(Arc::new(Memory::default()), config)
        .await
        .unwrap();
    let session = oidc_session(&idp, &authority).await;
    assert!(!session.is_admin);
    assert!(authority.console_session(&session.cookie).await.is_err());
    assert!(
        !authority
            .authorize_session(&session.cookie, "s3:GetObject", "arn:aws:s3:::data/a")
            .await
            .unwrap()
    );
    let server = authority
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let root = format!("http://{}/console/api/user/registry", server.local_addr());
    let client = reqwest::Client::new();
    let post = |suffix: &str, body: Value| {
        client
            .post(format!("{root}/{suffix}"))
            .header("Origin", "http://127.0.0.1:33333")
            .header("Cookie", format!("gamja_session={}", session.cookie))
            .header("X-CSRF-Token", &session.csrf_token)
            .json(&body)
    };
    let page: Value = post("query", json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page["items"], json!(["team/app"]));
    let cursor = page["next_cursor"].as_str().unwrap();
    assert!(!cursor.contains("private"));
    let before = catalog.calls.load(Ordering::SeqCst);
    assert_eq!(
        post("query", json!({"prefix":"team/","after":cursor}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(catalog.calls.load(Ordering::SeqCst), before);
    let tags: Value = post("query", json!({"repository":"team/app"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tags["items"][0]["reference"], "latest");
    assert_eq!(tags["can_delete"], false);
    let before = catalog.calls.load(Ordering::SeqCst);
    assert_eq!(post("command",json!({"operation":"delete","repository":"team/app","reference":"latest","revision":"b".repeat(64)})).send().await.unwrap().status(),401);
    assert_eq!(catalog.calls.load(Ordering::SeqCst), before);
    catalog.native_delete.store(true, Ordering::SeqCst);
    assert_eq!(post("command",json!({"operation":"delete","repository":"team/app","reference":"latest","revision":"b".repeat(64)})).send().await.unwrap().status(),200);
    catalog.enabled.store(false, Ordering::SeqCst);
    assert!(authority.user_session(&session.cookie).await.is_err());
    authority
        .logout(&session.cookie, &session.csrf_token)
        .await
        .unwrap();
    server.shutdown().await.unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();
}
#[tokio::test]
async fn registry_claim_rbac_is_intersected_with_native_permissions() {
    let idp = Idp::start().await;
    let catalog = Arc::new(Catalog::new());
    catalog.native_delete.store(true, Ordering::SeqCst);
    let mut config = idp.config();
    config.initial_mappings.clear();
    config.console = Some(Arc::new(ShellFixture));
    config.user_registry = Some(catalog.clone());
    config.rbac=Some(Arc::new(auth::rbac::Policy::new(auth::rbac::Settings{scopes:vec!["groups".into()],default_role:None,policy_csv:"g, groups:operators, role:reader\np, role:reader, registry, catalog, *, allow\np, role:reader, registry, pull, team/*, allow\np, role:reader, registry, delete, *, deny".into()}).unwrap()));
    let authority = Authority::new(Arc::new(Memory::default()), config)
        .await
        .unwrap();
    let session = oidc_session(&idp, &authority).await;
    let server = authority
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let root = format!("http://{}/console/api/user/registry", server.local_addr());
    let client = reqwest::Client::new();
    let post = |suffix: &str, body: Value| {
        client
            .post(format!("{root}/{suffix}"))
            .header("Origin", "http://127.0.0.1:33333")
            .header("Cookie", format!("gamja_session={}", session.cookie))
            .header("X-CSRF-Token", &session.csrf_token)
            .json(&body)
    };
    let page: Value = post("query", json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page["items"], json!(["team/app"]));
    assert_eq!(page["can_create"], false);
    let before = catalog.calls.load(Ordering::SeqCst);
    assert_eq!(
        post(
            "command",
            json!({"operation":"create","repository":"team/app"})
        )
        .send()
        .await
        .unwrap()
        .status(),
        401
    );
    assert_eq!(post("command",json!({"operation":"delete","repository":"team/app","reference":"latest","revision":"b".repeat(64)})).send().await.unwrap().status(),401);
    assert_eq!(catalog.calls.load(Ordering::SeqCst), before);
    assert_eq!(
        post("query", json!({"repository":"private","is_admin":true}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    server.shutdown().await.unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();
}
