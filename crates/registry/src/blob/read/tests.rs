use super::*;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
struct Allow;
#[async_trait::async_trait]
impl crate::Authorizer for Allow {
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
async fn native_owned_read_and_canceled_worker_keep_exact_admission_across_quiesce() {
    let directory = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        directory.path().join("pool"),
        64 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let objects = pool.tenant_protocol_objects("owned-reads").unwrap();
    let dataset = model::DatasetId(7);
    let body = vec![9; 8192];
    let digest = format!("sha256:{}", "0".repeat(64));
    let key = wire::blob_key("repo", &digest);
    objects
        .put_object(
            dataset,
            &key,
            &mut &body[..],
            model::ObjectCondition::Missing,
            digest.as_bytes(),
        )
        .unwrap();
    let mut config = crate::Config::new(dataset, directory.path().join("spool-read"));
    config.storage_workers = 1;
    let gateway = Gateway::new(
        objects,
        pool.protocol_records("owned-reads").unwrap(),
        config,
        Arc::new(Allow),
    )
    .unwrap();
    let store = pool.raw_store();
    assert!(gateway.open_object("absent".into()).await.is_err());
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(gateway.state.workers.available_permits(), 1);
    let first = gateway
        .open_object(key.clone())
        .await
        .unwrap_or_else(|e| panic!("{}", e.status));
    assert_eq!(store.activity().read_views, 1);
    assert!(first.read.body.supports_frames());
    let queued = gateway.open_object(key.clone());
    tokio::pin!(queued);
    assert!(futures_util::poll!(&mut queued).is_pending());
    assert_eq!(store.activity().read_views, 1);
    drop(first);
    let second = queued.await.unwrap_or_else(|e| panic!("{}", e.status));
    assert_eq!(store.activity().read_views, 1);
    drop(second);
    assert_eq!(store.activity().read_views, 0);
    let mut headers = http::HeaderMap::new();
    headers.insert("range", http::HeaderValue::from_static("bytes=9000-"));
    assert!(matches!(
        gateway
            .blob("repo".into(), digest.clone(), http::Method::GET, headers)
            .await,
        Err(error) if error.status == 416
    ));
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(gateway.state.workers.available_permits(), 1);
    let opened = gateway
        .open_object(key)
        .await
        .unwrap_or_else(|e| panic!("{}", e.status));
    let mut reply = gateway
        .owned_object_reply(opened, "application/octet-stream".into(), digest, None)
        .unwrap_or_else(|e| panic!("{}", e.status));
    let bytes = reply
        .body_mut()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let retained = bytes.clone();
    drop(bytes);
    assert!(reply.body_mut().frame().await.is_none());
    assert_eq!(&retained[..], body);
    assert_eq!(store.activity().read_views, 1);
    assert!(gateway.quiesce(Duration::from_millis(20)).await.is_err());
    drop(retained);
    gateway.quiesce(Duration::from_secs(2)).await.unwrap();
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(gateway.state.workers.available_permits(), 1);

    // Canceled worker future keeps its permit until blocking work exits; queued work cannot start after quiesce.
    let mut drain_config = crate::Config::new(dataset, directory.path().join("spool-drain"));
    drain_config.storage_workers = 1;
    let drain = Gateway::new(
        pool.tenant_protocol_objects("drain-test").unwrap(),
        pool.protocol_records("drain-test").unwrap(),
        drain_config,
        Arc::new(Allow),
    )
    .unwrap();
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let worker = drain.clone();
    let active = tokio::spawn(async move {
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
    let queued = drain.work(move |_| {
        flag.store(true, Ordering::Release);
        Ok(())
    });
    tokio::pin!(queued);
    assert!(futures_util::poll!(&mut queued).is_pending());
    active.abort();
    assert!(drain.quiesce(Duration::from_millis(10)).await.is_err());
    assert!(!ran.load(Ordering::Acquire));
    release.send(()).unwrap();
    assert!(queued.await.is_err());
    drain.quiesce(Duration::from_secs(1)).await.unwrap();
    assert!(!ran.load(Ordering::Acquire));
}
