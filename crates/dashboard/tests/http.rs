#![allow(clippy::unwrap_used)]
use contracts::{StateCondition, StateMutation, StatePage, StateStore};
use dashboard::{Dashboard, Settings, model::Snapshot, provider::Provider};
use model::{ChunkId, Error, Result};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
struct Memory(Mutex<BTreeMap<String, Vec<u8>>>);
impl StateStore for Memory {
    fn load(&self, k: &str) -> Result<Option<contracts::StateValue>> {
        Ok(self.0.lock().get(k).cloned().map(Into::into))
    }
    fn save(&self, k: &str, v: &[u8]) -> Result<()> {
        self.0.lock().insert(k.into(), v.into());
        Ok(())
    }
    fn remove(&self, k: &str) -> Result<()> {
        self.0.lock().remove(k);
        Ok(())
    }
    fn list(&self, p: &str, a: Option<&str>, n: usize) -> Result<StatePage> {
        let state = self.0.lock();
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
        let mut state = self.0.lock();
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
            return Err(Error::InvalidArgument(
                "fixture requires exact JSON bytes".into(),
            ));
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
    config.network.allow_insecure_loopback = true;
    config.providers.bootstrap_admin_password = Some(zeroize::Zeroizing::new(
        "isolated-dashboard-test-password".into(),
    ));
    config.ports.console = Some(ui);
    let authority = auth::Authority::new(Arc::new(Memory::default()), config).await?;
    let server = authority.serve(address).await?;
    use transport::http_client::{HttpClient, HttpRequest, Method};
    let client = HttpClient::new(Default::default()).unwrap();
    let shell = client
        .send(HttpRequest::get(format!("{origin}/console/")))
        .await
        .unwrap();
    assert!(shell.status.is_success());
    assert!(
        shell.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("script-src 'self'")
    );
    let shell_body = shell.text().unwrap();
    assert!(shell_body.contains("/console/assets/console.js"));
    assert!(shell_body.contains("/console/assets/console.css"));
    assert!(shell_body.contains("<div id=\"root\"></div>"));
    let unauth = client
        .send(HttpRequest::get(format!("{origin}/console/api/snapshot")))
        .await
        .unwrap();
    assert_eq!(unauth.status, 401);
    let forgery = client
        .send(
            HttpRequest::get(format!("{origin}/console/api/snapshot"))
                .header("Cookie", "gamja_session=forged")
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forgery.status, 401);
    let login = client
        .send(
            HttpRequest::post(format!("{origin}/auth/local/login"))
                .header("Origin", &origin)
                .unwrap()
                .json(&serde_json::json!({"username":"admin","password":"isolated-dashboard-test-password"}))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(login.status.is_success());
    let raw = login.headers["set-cookie"].to_str().unwrap().to_owned();
    assert!(raw.contains("HttpOnly"));
    let cookie = raw.split(';').next().unwrap().to_owned();
    let session: serde_json::Value = login.json().unwrap();
    let preview = |token: &str| {
        HttpRequest::post(format!("{origin}/console/api/placement/preview"))
            .header("Origin", &origin)
            .unwrap()
            .header("Cookie", &cookie)
            .unwrap()
            .header("X-CSRF-Token", token)
            .unwrap()
            .body("{\"revision\":1}")
    };
    assert_eq!(client.send(preview("forged")).await.unwrap().status, 401);
    let planned = client
        .send(preview(session["csrf_token"].as_str().unwrap()))
        .await
        .unwrap();
    assert_eq!(planned.status, 200);
    assert_eq!(planned.headers["cache-control"], "no-store");
    assert_eq!(planned.json::<serde_json::Value>().unwrap()["revision"], 1);
    for _ in 0..3 {
        let response = client
            .send(
                HttpRequest::get(format!("{origin}/console/api/snapshot"))
                    .header("Cookie", &cookie)
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response.status.is_success());
        assert_eq!(response.headers["cache-control"], "no-store");
        let value: Snapshot = response.json().unwrap();
        assert_eq!(value.devices.len(), 3);
        assert_eq!(value.source, "preview");
    }
    assert_eq!(
        samples.load(Ordering::SeqCst),
        1,
        "page reads must not rescan storage"
    );
    let missing = client
        .send(HttpRequest::get(format!(
            "{origin}/console/assets/unknown.js"
        )))
        .await
        .unwrap();
    assert_eq!(missing.status, 404);
    for method in [Method::GET, Method::HEAD] {
        let missing_page = client
            .send(HttpRequest::new(
                method.clone(),
                format!("{origin}/console/missing"),
            ))
            .await
            .unwrap();
        assert_eq!(missing_page.status, 404);
        assert!(
            missing_page.headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        assert!(missing_page.headers.contains_key("content-security-policy"));
        let body = missing_page.text().unwrap();
        if method == Method::GET {
            assert!(body.contains("Page not found"));
            assert!(body.contains("/console/#/overview"));
        } else {
            assert!(body.is_empty());
        }
    }
    let missing_api = client
        .send(HttpRequest::get(format!("{origin}/console/api/unknown")))
        .await
        .unwrap();
    assert_eq!(missing_api.status, 404);
    assert!(!missing_api.text().unwrap().contains("<!doctype html>"));
    let script = client
        .send(HttpRequest::get(format!(
            "{origin}/console/assets/console.js"
        )))
        .await
        .unwrap();
    assert!(script.status.is_success());
    assert!(
        script.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    let styles = client
        .send(HttpRequest::get(format!(
            "{origin}/console/assets/console.css"
        )))
        .await
        .unwrap();
    assert!(styles.status.is_success());
    assert!(
        styles.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/css")
    );
    for method in [Method::GET, Method::HEAD] {
        let not_found_asset = client
            .send(HttpRequest::new(
                method.clone(),
                format!("{origin}/console/404"),
            ))
            .await
            .unwrap();
        assert!(not_found_asset.status.is_success() || not_found_asset.status == 404);
        assert!(
            not_found_asset.headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        let body = not_found_asset.text().unwrap();
        if method == Method::GET {
            assert!(body.contains("Page not found"));
        } else {
            assert!(body.is_empty());
        }
    }
    let no_csrf = client
        .send(
            HttpRequest::post(format!("{origin}/auth/logout"))
                .header("Origin", &origin)
                .unwrap()
                .header("Cookie", &cookie)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status, 401);
    let logout = client
        .send(
            HttpRequest::post(format!("{origin}/auth/logout"))
                .header("Origin", &origin)
                .unwrap()
                .header("Cookie", &cookie)
                .unwrap()
                .header("X-CSRF-Token", session["csrf_token"].as_str().unwrap())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout.status, 204);
    assert_eq!(
        client
            .send(
                HttpRequest::get(format!("{origin}/console/api/snapshot"))
                    .header("Cookie", &cookie)
                    .unwrap(),
            )
            .await
            .unwrap()
            .status,
        401
    );
    server.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn console_serves_dynamic_split_js_chunks_and_rejects_unknown_assets() -> Result<()> {
    let assets_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/dist/assets");
    let mut split_chunks: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in std::fs::read_dir(&assets_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if name.ends_with(".js") && name != "console.js" {
            #[allow(clippy::disallowed_methods)]
            split_chunks.push((name, std::fs::read(&path)?));
        }
    }
    split_chunks.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(
        !split_chunks.is_empty(),
        "expected React.lazy split .js chunks in {}",
        assets_dir.display()
    );

    let port = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = port.local_addr()?;
    drop(port);
    let origin = format!("http://{address}");
    let ui = Dashboard::new(
        Arc::new(Fixture(Arc::new(AtomicUsize::new(0)))),
        Settings {
            interval: Duration::from_secs(60),
            history_samples: 120,
        },
    )
    .await?;
    let mut config = auth::Config::new(&origin)?;
    config.network.allow_insecure_loopback = true;
    config.providers.bootstrap_admin_password = Some(zeroize::Zeroizing::new(
        "isolated-dashboard-test-password".into(),
    ));
    config.ports.console = Some(ui);
    let authority = auth::Authority::new(Arc::new(Memory::default()), config).await?;
    let server = authority.serve(address).await?;
    use transport::http_client::{HttpClient, HttpRequest};
    let client = HttpClient::new(Default::default()).unwrap();

    let entry = client
        .send(HttpRequest::get(format!(
            "{origin}/console/assets/console.js"
        )))
        .await
        .unwrap();
    assert_eq!(entry.status, 200);
    assert!(
        entry.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );

    for (name, expected_bytes) in &split_chunks {
        let resp = client
            .send(HttpRequest::get(format!("{origin}/console/assets/{name}")))
            .await
            .unwrap();
        assert_eq!(resp.status, 200, "chunk {name} should return 200 OK");
        assert!(
            resp.headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/javascript"),
            "chunk {name} should have text/javascript content-type"
        );
        assert_eq!(resp.body.as_ref(), expected_bytes.as_slice());
    }

    let unknown = client
        .send(HttpRequest::get(format!(
            "{origin}/console/assets/unknown.js"
        )))
        .await
        .unwrap();
    assert_eq!(unknown.status, 404);

    server.shutdown().await?;
    Ok(())
}

#[test]
fn telemetry_rejects_nonfinite_metrics_oversized_fields_and_unbounded_history() -> Result<()> {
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

    // PerformanceWindow derives rates from contracts::agent::IoTelemetryCounters without volume.
    let initial = contracts::agent::IoTelemetryCounters::default();
    let mut window = dashboard::provider::PerformanceWindow::new(initial);
    let idle = window.sample(initial);
    assert_eq!(idle.read_iops, Some(0.0));
    assert!(idle.p99_ms.is_none());
    let mut next = initial;
    next.reads = 10;
    next.read_bytes = 40_960;
    next.latency[15] = 10;
    let active = window.sample(next);
    assert!(active.read_iops.unwrap_or(0.0) > 0.0);
    assert!(active.p99_ms.is_some());
    Ok(())
}
