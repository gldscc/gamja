use super::*;

struct PausedCleanup {
    started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}
impl contracts::StateStore for PausedCleanup {
    fn load(&self, key: &str) -> Result<Option<contracts::StateValue>> {
        Ok((key == "control").then(|| {
            contracts::StateValue::from_static(
                b"{\"version\":1,\"dataset_indexed\":true,\"slots\":0,\"bytes\":0}",
            )
        }))
    }
    fn save(&self, _: &str, _: &[u8]) -> Result<()> {
        unreachable!()
    }
    fn remove(&self, _: &str) -> Result<()> {
        unreachable!()
    }
    fn apply(&self, _: &[contracts::StateMutation]) -> Result<()> {
        unreachable!()
    }
    fn list(&self, _: &str, _: Option<&str>, _: usize) -> Result<contracts::StatePage> {
        if let Some(started) = self.started.lock().unwrap().take() {
            let _ = started.send(());
            self.release.lock().unwrap().recv().unwrap();
        }
        Ok(contracts::StatePage {
            keys: Vec::new(),
            next_cursor: None,
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_background_cleanup_does_not_block_accept_or_foreground_requests() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let records = Arc::new(PausedCleanup {
        started: Mutex::new(Some(started)),
        release: Mutex::new(blocked),
    });
    let server = Running::start_with_state(
        store.clone(),
        directory.path(),
        None,
        Some(s3::PersistentState {
            records,
            parts: store,
        }),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(2), ready)
        .await
        .unwrap()
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        request(
            server.address,
            "HEAD",
            "/test-bucket/missing",
            Vec::new(),
            &[],
            Some(SECRET),
        ),
    )
    .await;
    release.send(()).unwrap();
    assert_eq!(
        response
            .expect("expiry work stalled accepting a foreground connection")
            .status,
        404
    );
    server.stop().await;
}
