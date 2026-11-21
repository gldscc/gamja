use contracts::{StateCondition, StateMutation, StatePage, StateStore};
use dashboard::{Dashboard, Settings, model::Snapshot, provider::Provider};
use model::{ChunkId, Error, Result};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
struct Memory(Mutex<BTreeMap<String, Vec<u8>>>);
impl StateStore for Memory {
    fn load(&self, k: &str) -> Result<Option<contracts::StateValue>> {
        Ok(self.0.lock().unwrap().get(k).cloned().map(Into::into))
    }
    fn save(&self, k: &str, v: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert(k.into(), v.into());
        Ok(())
    }
    fn remove(&self, k: &str) -> Result<()> {
        self.0.lock().unwrap().remove(k);
        Ok(())
    }
    fn list(&self, p: &str, a: Option<&str>, n: usize) -> Result<StatePage> {
        let state = self.0.lock().unwrap();
        let mut keys: Vec<_> = state
            .keys()
            .filter(|k| k.starts_with(p) && a.is_none_or(|a| k.as_str() > a))
            .take(n + 1)
            .cloned()
            .collect();
        let next_cursor = if keys.len() > n {
            keys.pop();
            keys.last().cloned()
        } else {
            None
        };
        Ok(StatePage { keys, next_cursor })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        for c in changes {
            let v = state.get(&c.key);
            let valid = match c.condition {
                StateCondition::Any => true,
                StateCondition::Missing => v.is_none(),
                StateCondition::Revision(r) => v.is_some_and(|v| ChunkId::from_bytes(v) == r),
            };
            if !valid {
                return Err(Error::Conflict("CAS".into()));
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => {
                    state.insert(c.key.clone(), v.clone());
                }
                None => {
                    state.remove(&c.key);
                }
            }
        }
        Ok(())
    }
}
struct Fixture(Arc<AtomicUsize>);
impl Provider for Fixture {
    fn preview_placement(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        if bytes != b"{\"revision\":1}" {
            return Err(Error::InvalidArgument("fixture requires exact JSON bytes"));
        }
        Ok(br#"{"revision":1,"changes":[]}"#.to_vec())
    }
    fn snapshot(&self) -> Result<Snapshot> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let mut s: Snapshot =
            serde_json::from_str(include_str!("../examples/fixtures/overview.json")).unwrap();
        s.captured_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        Ok(s)
    }
}

#[tokio::test]
async fn console_reuses_real_auth_and_serves_only_cached_bounded_snapshots() -> Result<()> {
    let port = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = port.local_addr()?;
    drop(port);
    let origin = format!("http://{address}");
    let samples = Arc::new(AtomicUsize::new(0));
    let ui = Dashboard::new(
        Arc::new(Fixture(samples.clone())),
        Settings {
            interval: Duration::from_secs(60),
            history_samples: 120,
        },
    )
    .await?;
    let mut config = auth::Config::new(&origin)?;
    config.allow_insecure_loopback = true;
    config.bootstrap_admin_password = Some(zeroize::Zeroizing::new(
        "isolated-dashboard-test-password".into(),
    ));
    config.console = Some(ui);
    let authority = auth::Authority::new(Arc::new(Memory::default()), config).await?;
    let server = authority.serve(address).await?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let shell = client
        .get(format!("{origin}/console/"))
        .send()
        .await
        .unwrap();
    assert!(shell.status().is_success());
    assert!(
        shell.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("script-src 'self'")
    );
    assert!(shell.text().await.unwrap().contains("Sign in"));
    let unauth = client
        .get(format!("{origin}/console/api/snapshot"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    let forgery = client
        .get(format!("{origin}/console/api/snapshot"))
        .header("Cookie", "gamja_session=forged")
        .send()
        .await
        .unwrap();
    assert_eq!(forgery.status(), 401);
    let login = client
        .post(format!("{origin}/auth/local/login"))
        .header("Origin", &origin)
        .json(
            &serde_json::json!({"username":"admin","password":"isolated-dashboard-test-password"}),
        )
        .send()
        .await
        .unwrap();
    assert!(login.status().is_success());
    let raw = login.headers()["set-cookie"].to_str().unwrap().to_owned();
    assert!(raw.contains("HttpOnly"));
    let cookie = raw.split(';').next().unwrap().to_owned();
    let session: serde_json::Value = login.json().await.unwrap();
    let preview = |token: &str| {
        client
            .post(format!("{origin}/console/api/placement/preview"))
            .header("Origin", &origin)
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", token)
            .body("{\"revision\":1}")
    };
    assert_eq!(preview("forged").send().await.unwrap().status(), 401);
    let planned = preview(session["csrf_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(planned.status(), 200);
    assert_eq!(planned.headers()["cache-control"], "no-store");
    assert_eq!(
        planned.json::<serde_json::Value>().await.unwrap()["revision"],
        1
    );
    for _ in 0..3 {
        let response = client
            .get(format!("{origin}/console/api/snapshot"))
            .header("Cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success());
        assert_eq!(response.headers()["cache-control"], "no-store");
        let value: Snapshot = response.json().await.unwrap();
        assert_eq!(value.devices.len(), 3);
        assert_eq!(value.source, "preview");
    }
    assert_eq!(
        samples.load(Ordering::SeqCst),
        1,
        "page reads must not rescan storage"
    );
    let missing = client
        .get(format!("{origin}/console/assets/unknown.mjs"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
    for method in [reqwest::Method::GET, reqwest::Method::HEAD] {
        let missing_page = client
            .request(method.clone(), format!("{origin}/console/missing"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_page.status(), 404);
        assert!(
            missing_page.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        assert!(
            missing_page
                .headers()
                .contains_key("content-security-policy")
        );
        let body = missing_page.text().await.unwrap();
        if method == reqwest::Method::GET {
            assert!(body.contains("Page not found"));
            assert!(body.contains("/console/#/overview"));
        } else {
            assert!(body.is_empty());
        }
    }
    let missing_api = client
        .get(format!("{origin}/console/api/unknown"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_api.status(), 404);
    assert!(
        !missing_api
            .text()
            .await
            .unwrap()
            .contains("<!doctype html>")
    );
    let script = client
        .get(format!("{origin}/console/assets/app/main.mjs"))
        .send()
        .await
        .unwrap();
    assert!(script.status().is_success());
    assert!(
        script.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    let no_csrf = client
        .post(format!("{origin}/auth/logout"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), 401);
    let logout = client
        .post(format!("{origin}/auth/logout"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", session["csrf_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), 204);
    assert_eq!(
        client
            .get(format!("{origin}/console/api/snapshot"))
            .header("Cookie", &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    server.shutdown().await?;
    Ok(())
}

#[test]
fn telemetry_rejects_nonfinite_metrics_oversized_fields_and_unbounded_history() {
    let mut s: Snapshot =
        serde_json::from_str(include_str!("../examples/fixtures/overview.json")).unwrap();
    s.validate().unwrap();
    s.performance.p99_ms = Some(f64::NAN);
    assert!(s.validate().is_err());
    s.performance.p99_ms = None;
    s.runtime.name = "x".repeat(129);
    assert!(s.validate().is_err());
    s.runtime.name = "Gamja".into();
    s.history.resize(121, s.history[0].clone());
    assert!(s.validate().is_err());
}

#[test]
fn native_telemetry_is_read_only_and_does_not_invent_performance_measurements() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let group = volume::device::Group::create_image(
        directory.path().join("volume.image"),
        16 * 1024 * 1024,
    )?;
    let store = Arc::new(volume::Store::new(group, volume::Limits::default())?);
    store.transaction(|tx| tx.put(b"key", b"value"))?;
    let generation = store.generation()?;
    let provider = dashboard::provider::NativeProvider::new(store.clone(), Vec::new())?;
    let snapshot = provider.snapshot()?;
    assert_eq!(store.generation()?, generation);
    assert_eq!(snapshot.volume.generation, generation);
    assert_eq!(snapshot.devices.len(), 1);
    assert_eq!(snapshot.devices[0].kind, "image");
    assert_eq!(snapshot.volume.capacity_bytes, 16 * 1024 * 1024);
    assert_eq!(snapshot.performance.read_iops, Some(0.0));
    assert!(snapshot.performance.p99_ms.is_none());
    assert!(snapshot.memory.accounted_bytes >= snapshot.memory.cache_bytes);
    Ok(())
}
