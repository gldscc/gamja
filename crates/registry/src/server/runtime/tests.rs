use super::*;
use std::sync::atomic::AtomicBool;

struct Allow;
#[async_trait::async_trait]
impl Authorizer for Allow {
    async fn authorize(
        &self,
        _: std::net::IpAddr,
        _: &http::HeaderMap,
        _: Option<&str>,
        _: crate::Action,
    ) -> model::Result<Option<String>> {
        Ok(Some("test".into()))
    }
    fn challenge(&self, _: Option<&str>, _: crate::Action) -> String {
        "Basic realm=\"test\"".into()
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canceled_worker_keeps_lease_and_queued_work_cannot_start_after_quiesce() {
    let directory = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        directory.path().join("pool"),
        64 * 1024 * 1024,
        volume::Limits::default(),
    )
    .unwrap();
    let mut config = Config::new(DatasetId(7), directory.path().join("spool"));
    config.storage_workers = 1;
    let gateway = Gateway::new(
        pool.tenant_protocol_objects("drain-test").unwrap(),
        pool.protocol_records("drain-test").unwrap(),
        config,
        Arc::new(Allow),
    )
    .unwrap();
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let worker = gateway.clone();
    let first = tokio::spawn(async move {
        worker
            .work(move |_| {
                let _ = entered.send(());
                blocked.recv().unwrap();
                Ok(())
            })
            .await
    });
    started.await.unwrap();
    let ran = Arc::new(AtomicBool::new(false));
    let flag = ran.clone();
    let queued = gateway.work(move |_| {
        flag.store(true, Ordering::Release);
        Ok(())
    });
    tokio::pin!(queued);
    assert!(futures_util::poll!(&mut queued).is_pending());
    first.abort();
    assert!(gateway.quiesce(Duration::from_millis(10)).await.is_err());
    assert!(!ran.load(Ordering::Acquire));
    release.send(()).unwrap();
    assert!(queued.await.is_err());
    gateway.quiesce(Duration::from_secs(1)).await.unwrap();
    assert!(!ran.load(Ordering::Acquire));
}
