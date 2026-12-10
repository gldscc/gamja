//! #647: per-request deadlines on one multiplexed HTTP/2 connection. A blob download that
//! the client stops reading (hyper waiting for stream send capacity, never polling the body)
//! must release its admission permit and blob producer at the deadline, and a handler-timeout
//! OCI error must be delivered whole beside a healthy sibling stream.

use crate::support::*;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

type H2 = hyper::client::conn::http2::SendRequest<StalledAfter>;

/// Request body that yields `first` and then never completes (a stalled upload).
struct StalledAfter(Option<Bytes>);

impl Body for StalledAfter {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.0.take() {
            Some(data) => Poll::Ready(Some(Ok(Frame::data(data)))),
            None => Poll::Pending,
        }
    }
}

/// One h2c connection with a 64 KiB per-stream receive window, so an unread blob response
/// exhausts its send capacity quickly while the connection window keeps siblings flowing.
async fn h2c(addr: std::net::SocketAddr) -> H2 {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(16 << 20)
            .handshake(hyper_util::rt::TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(conn);
    sender
}

fn get(addr: std::net::SocketAddr, tgt: &str) -> http::Request<StalledAfter> {
    http::Request::builder()
        .uri(format!("http://{addr}{tgt}"))
        .header("authorization", "Bearer reader")
        .body(StalledAfter(None))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_h2_blob_download_releases_admission_at_the_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let p = pool(&dir.path().join("pool.img"));
    let srv = Running::configured(&p, |c| {
        c.request_timeout = Duration::from_millis(1500);
        c.max_active_requests = 1;
    })
    .await;
    let blob = pattern(2 << 20, 7);
    let d = srv.blob("team/app", &blob).await;

    let mut h2 = h2c(srv.address).await;
    let resp = h2
        .send_request(get(srv.address, &format!("/v2/team/app/blobs/{d}")))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // The client never reads the 2 MiB body: the server stalls on the 64 KiB stream window.
    let stalled = resp.into_body();

    // Before the deadline the single admission permit is held by the stalled download.
    let early = tokio::time::timeout(Duration::from_millis(300), srv.get("/v2/")).await;
    assert!(
        early.is_err(),
        "the only permit must still be held by the stalled download"
    );

    // After the deadline the watchdog drops the producer and releases the permit although
    // hyper never polled the body again: a sibling request is admitted at once.
    tokio::time::sleep(Duration::from_millis(1700)).await;
    let sibling = tokio::time::timeout(Duration::from_millis(500), srv.get("/v2/"))
        .await
        .expect("sibling must not wait for another deadline");
    assert_eq!(sibling.status, 200);
    assert!(
        stalled.collect().await.is_err(),
        "the expired stream is reset"
    );
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_handler_timeout_error_is_delivered_whole_beside_a_healthy_sibling() {
    let dir = tempfile::tempdir().unwrap();
    let p = pool(&dir.path().join("pool.img"));
    let srv = Running::configured(&p, |c| c.request_timeout = Duration::from_millis(600)).await;
    let loc = srv.begin("team/app").await;

    let mut h2 = h2c(srv.address).await;
    // A PATCH whose body stalls after 3 of 10 bytes keeps its handler waiting past the deadline.
    let stalled = http::Request::builder()
        .method("PATCH")
        .uri(format!("http://{}{}", srv.address, path(&loc)))
        .header("authorization", "Bearer writer")
        .header("content-type", "application/octet-stream")
        .header("content-length", "10")
        .body(StalledAfter(Some(Bytes::from_static(b"abc"))))
        .unwrap();
    let timed_out = tokio::spawn(h2.send_request(stalled));
    let sibling = h2.send_request(get(srv.address, "/v2/")).await.unwrap();
    assert_eq!(sibling.status(), 200);
    sibling.into_body().collect().await.unwrap();

    let resp = tokio::time::timeout(Duration::from_secs(3), timed_out)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 408);
    let body = tokio::time::timeout(Duration::from_secs(3), resp.into_body().collect())
        .await
        .unwrap()
        .expect("the generated 408 must not inherit the expired request deadline")
        .to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json["errors"][0]["message"], "registry request deadline exceeded",
        "{json}"
    );

    // The connection stays healthy for later streams.
    let after = h2.send_request(get(srv.address, "/v2/")).await.unwrap();
    assert_eq!(after.status(), 200);
    srv.stop().await;
}
