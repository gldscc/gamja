//! Live `gamja-edge` (`PeerRole::Edge`) -> `gw-s3` cluster HTTP/2 + mTLS hop: a multi-MiB
//! SigV4 `PutObject`/`GetObject` sent over h2c with only `:authority` (no `Host` header) must
//! verify upstream and stream through the bounded `Http2Tuning::streaming()` windows.

use super::*;
use bytes::Bytes;
use gamja_edge::{router::EdgeRole, test_support::EdgeUnderTest};
use gateway_kit::http::test_support::{SignedCall, signed_h2_request};
use http::{Method, StatusCode, Version};
use http_body_util::BodyExt;

const PAYLOAD_BYTES: usize = 8 << 20;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_h2_sigv4_streams_multi_mib_put_and_get_without_host_header() -> Result<()> {
    let h = Harness::start(&["demo"], Duration::ZERO, |_| {}).await?;
    let gw_addr = h.gw.s3_addr().to_string();
    let edge = EdgeUnderTest::start(EdgeRole::Data, h.edge_tls.clone(), |up| {
        up.gw_s3 = gamja_edge::config::UpstreamTarget::new(gw_addr, "localhost");
    })
    .await;
    let port = edge.addr.port();
    let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i % 251) as u8).collect();
    let mut sender = edge.h2c().await;

    let put = signed_h2_request(
        port,
        &h.ak,
        &h.sk,
        &SignedCall {
            method: Method::PUT,
            path: "/demo/edge/large.bin",
            service: "s3",
            region: "us-east-1",
            headers: &[],
            body: &payload,
        },
    );
    assert!(put.headers().get(http::header::HOST).is_none());
    let put = sender.send_request(put).await.unwrap();
    let put_status = put.status();
    let put_body = put.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(put_status, StatusCode::OK, "{put_body:?}");

    let get = signed_h2_request(
        port,
        &h.ak,
        &h.sk,
        &SignedCall {
            method: Method::GET,
            path: "/demo/edge/large.bin",
            service: "s3",
            region: "us-east-1",
            headers: &[],
            body: b"",
        },
    );
    let got = sender.send_request(get).await.unwrap();
    assert_eq!(got.status(), StatusCode::OK);
    assert_eq!(got.version(), Version::HTTP_2);
    let body: Bytes = got.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.len(), PAYLOAD_BYTES);
    assert!(body.as_ref() == payload.as_slice(), "8 MiB body mismatch");

    // A signature over a different `:authority` port must fail closed upstream.
    let forged = signed_h2_request(
        port.wrapping_add(1),
        &h.ak,
        &h.sk,
        &SignedCall {
            method: Method::GET,
            path: "/demo/edge/large.bin",
            service: "s3",
            region: "us-east-1",
            headers: &[],
            body: b"",
        },
    );
    let (mut parts, body) = forged.into_parts();
    parts.uri = format!("https://localhost:{port}/demo/edge/large.bin")
        .parse()
        .unwrap();
    let denied = sender
        .send_request(http::Request::from_parts(parts, body))
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    drop(sender);
    edge.stop().await;
    h.shutdown().await
}
