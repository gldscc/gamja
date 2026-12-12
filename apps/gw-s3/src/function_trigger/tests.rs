use super::*;
use contracts::{
    events::{NoopTraceEventPublisher, TraceCloudEvent, TraceEventType, payload_digest_sha256},
    test_support::MemTable,
};

async fn test_authority() -> Arc<Authority> {
    let client = contracts::table::PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    Authority::new(
        client,
        auth::Config::new("https://auth.example.test").unwrap(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn unreachable_endpoint_dispatch_is_non_blocking_and_records_failure() {
    // Bind and immediately drop a loopback listener so the port refuses connections fast.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let auth = test_authority().await;
    let dispatcher = HttpFunctionEventDispatcher::new(
        &format!("http://{addr}"),
        auth,
        None,
        Arc::new(NoopTraceEventPublisher),
    )
    .unwrap();

    // Validation fails closed when gw-function is unreachable.
    assert!(
        dispatcher
            .validate_s3_trigger(
                "arn:aws:lambda:us-east-1:root:function:fn1",
                "arn:aws:s3:::bucket1",
                "root",
            )
            .await
            .is_err()
    );

    // Event dispatch returns immediately (non-blocking) and logs/counts failure asynchronously.
    dispatcher
        .dispatch_s3_event(
            "arn:aws:lambda:us-east-1:root:function:fn1",
            "arn:aws:s3:::bucket1",
            "root",
            r#"{"Records":[]}"#.to_owned(),
            None,
        )
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        while dispatcher.metrics().failed.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(dispatcher.metrics().dispatched.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn burst_exceeding_http_concurrency_limit_is_buffered_and_fully_delivered() {
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let inflight_now = Arc::new(AtomicUsize::new(0));
    let max_inflight_seen = Arc::new(AtomicUsize::new(0));
    let received = Arc::new(AtomicUsize::new(0));

    let srv_inflight = Arc::clone(&inflight_now);
    let srv_max = Arc::clone(&max_inflight_seen);
    let srv_recv = Arc::clone(&received);
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = streaming::net::accept_resilient(&listener).await;
            let cur = Arc::clone(&srv_inflight);
            let max = Arc::clone(&srv_max);
            let recv = Arc::clone(&srv_recv);
            tokio::spawn(async move {
                let active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                max.fetch_max(active, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                recv.fetch_add(1, Ordering::SeqCst);
                cur.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    let auth = test_authority().await;
    let max_inflight = 4;
    let burst = 24;
    let dispatcher = HttpFunctionEventDispatcher::with_limits(
        &format!("http://{addr}"),
        auth,
        None,
        Arc::new(NoopTraceEventPublisher),
        max_inflight,
        128,
    )
    .unwrap();

    for idx in 0..burst {
        dispatcher
            .dispatch_s3_event(
                "arn:aws:lambda:us-east-1:root:function:fn1",
                "arn:aws:s3:::bucket1",
                "root",
                format!(r#"{{"Records":[{{"seq":{idx}}}]}}"#),
                None,
            )
            .await
            .unwrap();
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        while dispatcher.metrics().dispatched.load(Ordering::Relaxed) < burst as u64 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    server.abort();
    assert_eq!(received.load(Ordering::SeqCst), burst);
    assert!(
        max_inflight_seen.load(Ordering::SeqCst) <= max_inflight,
        "in-flight HTTP calls exceeded concurrency limit"
    );
    assert_eq!(
        dispatcher
            .metrics()
            .dropped_saturated
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(dispatcher.metrics().failed.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn dropping_last_dispatcher_closes_queue_and_stops_worker() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let auth = test_authority().await;
    let dispatcher = HttpFunctionEventDispatcher::new(
        &format!("http://{addr}"),
        auth,
        None,
        Arc::new(NoopTraceEventPublisher),
    )
    .unwrap();
    let clone = dispatcher.clone();
    let weak_tx = dispatcher.queue_tx.downgrade();

    dispatcher
        .dispatch_s3_event(
            "arn:aws:lambda:us-east-1:root:function:fn1",
            "arn:aws:s3:::bucket1",
            "root",
            r#"{"Records":[]}"#.to_owned(),
            None,
        )
        .await
        .unwrap();

    let worker_handle = dispatcher.take_worker_handle().unwrap();

    // Dropping one handle while a clone remains must keep the queue and worker alive.
    drop(dispatcher);
    tokio::task::yield_now().await;
    assert!(weak_tx.upgrade().is_some());
    assert!(!worker_handle.is_finished());

    // Dropping the last dispatcher handle closes the channel and terminates the worker cleanly.
    drop(clone);
    assert!(weak_tx.upgrade().is_none());
    tokio::time::timeout(Duration::from_secs(2), worker_handle)
        .await
        .unwrap()
        .unwrap();
}
struct Capture(Mutex<Vec<TraceCloudEvent>>);

impl TraceEventPublisher for Capture {
    fn publish(&self, event: TraceCloudEvent) {
        self.0.lock().push(event);
    }
}

#[tokio::test]
async fn dispatched_trace_requires_gateway_acceptance() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (status, accepted) in [("403 Forbidden", false), ("202 Accepted", true)] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = streaming::net::accept_resilient(&listener).await;
            let mut request = Vec::new();
            while !request.ends_with(br#"{"Records":[]}"#) {
                assert!(stream.read_buf(&mut request).await.unwrap() > 0);
            }
            arrived_tx.send(()).unwrap();
            reply_rx.await.unwrap();
            let response =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        let capture = Arc::new(Capture(Mutex::new(Vec::new())));
        let dispatcher = HttpFunctionEventDispatcher::new(
            &format!("http://{addr}"),
            test_authority().await,
            None,
            capture.clone(),
        )
        .unwrap();
        let trace = S3DispatchTrace::new(
            "root",
            "bucket1",
            "s3:ObjectCreated:Put",
            "arn:aws:lambda:us-east-1:root:function:fn1",
            "test-request",
            payload_digest_sha256(br#"{"Records":[]}"#),
        )
        .unwrap();
        let metrics = Arc::clone(dispatcher.metrics());
        dispatcher
            .dispatch_s3_event(
                "arn:aws:lambda:us-east-1:root:function:fn1",
                "arn:aws:s3:::bucket1",
                "root",
                r#"{"Records":[]}"#.to_owned(),
                Some(trace),
            )
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), arrived_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(capture.0.lock().is_empty());
        reply_tx.send(()).unwrap();
        server.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while metrics.dispatched.load(Ordering::Relaxed)
                + metrics.failed.load(Ordering::Relaxed)
                == 0
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        if accepted {
            let events = capture.0.lock();
            let [event] = events.as_slice() else {
                panic!("expected one dispatch trace");
            };
            assert_eq!(event.event_type, TraceEventType::S3EventDispatched);
            assert_eq!(event.data.invocation_id.as_deref(), Some("test-request"));
        } else {
            assert_eq!(metrics.failed.load(Ordering::Relaxed), 1);
            assert!(capture.0.lock().is_empty());
        }
    }
}
