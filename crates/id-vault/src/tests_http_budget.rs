#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::{
    IdVaultConfig, IdVaultService, crypto::ShamirUnsealProvider, http::handle_http_body,
    tests::open_test_vault,
};
use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use hyper::body::{Body, Frame, SizeHint};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::mpsc;

struct ChannelBody {
    rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
    hint: SizeHint,
}

impl ChannelBody {
    fn new(
        rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
        exact: Option<u64>,
    ) -> Self {
        let mut hint = SizeHint::new();
        if let Some(n) = exact {
            hint.set_exact(n);
        }
        Self { rx, hint }
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.hint
    }
}

async fn test_svc_with_limits(
    max_body: usize,
    max_inflight: usize,
    timeout: Duration,
) -> (crate::tests::TestVaultHandle, Arc<IdVaultService>) {
    let handle = open_test_vault(Arc::new(ShamirUnsealProvider::new(2, 3).unwrap()))
        .await
        .expect("open test vault");
    let svc = IdVaultService::new(
        handle.svc.store.clone(),
        Arc::clone(&handle.svc.authority),
        Arc::new(ShamirUnsealProvider::new(2, 3).unwrap()),
        IdVaultConfig {
            issuer: "https://id.gamja.test".to_owned(),
            region: "us-east-1".to_owned(),
            admin_token: Some("adm-tok".to_owned().into()),
            allow_loopback_webhooks: true,
            max_http_body_bytes: max_body,
            max_inflight_body_bytes: max_inflight,
            body_read_timeout: timeout,
        },
        None,
    );
    (handle, svc)
}

#[tokio::test]
async fn id_vault_rejects_oversize_content_length_with_413_and_zero_budget_use() {
    let (_h, svc) = test_svc_with_limits(64, 128, Duration::from_secs(2)).await;
    let (_tx, rx) = mpsc::channel(1);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/sys/seal-status")
        .header(header::CONTENT_LENGTH, "1024")
        .body(ChannelBody::new(rx, Some(1024)))
        .unwrap();

    let resp = handle_http_body(Arc::clone(&svc), req, None, None).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(svc.http_body_budget.in_use(), 0);
}

#[tokio::test]
async fn id_vault_enforces_shared_byte_budget_429_and_releases_on_drop() {
    let (_h, svc) = test_svc_with_limits(128, 128, Duration::from_secs(2)).await;
    let lease = svc
        .http_body_budget
        .try_reserve(100)
        .expect("reserve 100 bytes");
    assert_eq!(svc.http_body_budget.in_use(), 100);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/sys/seal-status")
        .header(header::CONTENT_LENGTH, "64")
        .body(Full::new(Bytes::from(vec![b'a'; 64])))
        .unwrap();
    let resp = handle_http_body(Arc::clone(&svc), req, None, None).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(svc.http_body_budget.in_use(), 100);

    drop(lease);
    assert_eq!(svc.http_body_budget.in_use(), 0);
}

#[tokio::test]
async fn id_vault_times_out_stalled_body_with_408_and_zero_budget_leak() {
    let (_h, svc) = test_svc_with_limits(256, 256, Duration::from_millis(60)).await;
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Frame::data(Bytes::from_static(b"partial"))))
        .await
        .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/sys/seal-status")
        .header(header::CONTENT_LENGTH, "128")
        .body(ChannelBody::new(rx, Some(128)))
        .unwrap();

    let resp = handle_http_body(Arc::clone(&svc), req, None, None).await;
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(svc.http_body_budget.in_use(), 0);
    drop(tx);
}

#[tokio::test]
async fn id_vault_releases_budget_immediately_on_request_cancellation() {
    let (_h, svc) = test_svc_with_limits(256, 256, Duration::from_secs(5)).await;
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Frame::data(Bytes::from(vec![b'x'; 64]))))
        .await
        .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/sys/seal-status")
        .header(header::CONTENT_LENGTH, "128")
        .body(ChannelBody::new(rx, Some(128)))
        .unwrap();

    let svc_task = Arc::clone(&svc);
    let task = tokio::spawn(async move { handle_http_body(svc_task, req, None, None).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while svc.http_body_budget.in_use() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("in-flight body should reserve budget");
    assert!(svc.http_body_budget.in_use() > 0);

    task.abort();
    let _ = task.await;
    assert_eq!(svc.http_body_budget.in_use(), 0);
    drop(tx);
}
