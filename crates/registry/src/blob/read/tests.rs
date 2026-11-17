use super::*;
use std::{sync::Arc, time::Duration};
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
async fn native_owned_open_error_cancel_and_last_network_clone_keep_exact_admission() {
    let directory = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        directory.path().join("pool"),
        128 << 20,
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
    let mut config = crate::Config::new(dataset, directory.path().join("spool"));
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
    assert!(
        matches!(gateway.blob("repo".into(),digest.clone(),http::Method::GET,headers).await,Err(error)if error.status==416)
    );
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
}
