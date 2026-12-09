use super::*;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::{Body, Frame, SizeHint};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::mpsc;

struct ChannelBody {
    rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, std::io::Error>>,
    hint: SizeHint,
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

#[tokio::test]
async fn budgeted_body_enforces_exact_and_chunked_limits_and_releases_on_drop() {
    let budget = Arc::new(BodyByteBudget::new(16));
    let collected = collect_budgeted_body(
        Full::new(Bytes::from_static(b"0123456789abcdef")),
        Some(16),
        16,
        &budget,
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(collected.as_bytes(), b"0123456789abcdef");
    assert_eq!(collected.reserved_bytes(), 16);
    assert_eq!(budget.in_use(), 16);
    assert_eq!(budget.available(), 0);

    let exhausted = collect_budgeted_body(
        Full::new(Bytes::from_static(b"a")),
        Some(1),
        16,
        &budget,
        Duration::from_secs(1),
    )
    .await
    .unwrap_err();
    assert_eq!(exhausted, BodyCollectError::BudgetExhausted);
    assert_eq!(exhausted.request_status(), 429);

    drop(collected);
    assert_eq!(budget.in_use(), 0);

    // Oversized body fails closed without leaking budget.
    let too_large = collect_budgeted_body(
        Full::new(Bytes::from_static(b"0123456789abcdefX")),
        Some(17),
        16,
        &budget,
        Duration::from_secs(1),
    )
    .await
    .unwrap_err();
    assert_eq!(too_large, BodyCollectError::Read(BodyReadError::TooLarge));
    assert_eq!(too_large.request_status(), 413);
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn budgeted_body_times_out_and_releases_partial_chunk_reservation() {
    let budget = Arc::new(BodyByteBudget::new(32));
    let (tx, rx) = mpsc::channel(4);
    tx.send(Ok(Frame::data(Bytes::from_static(b"partial-"))))
        .await
        .unwrap();
    let body = ChannelBody {
        rx,
        hint: SizeHint::default(),
    };

    let err = collect_budgeted_body(body, None, 32, &budget, Duration::from_millis(40))
        .await
        .unwrap_err();
    assert_eq!(err, BodyCollectError::Read(BodyReadError::TimedOut));
    assert_eq!(err.request_status(), 408);
    assert_eq!(budget.in_use(), 0);
    drop(tx);
}

#[tokio::test]
async fn budgeted_body_chunked_exhaustion_and_cancellation_release_budget() {
    let budget = Arc::new(BodyByteBudget::new(10));
    let (tx, rx) = mpsc::channel(4);
    tx.send(Ok(Frame::data(Bytes::from_static(b"123456"))))
        .await
        .unwrap();
    tx.send(Ok(Frame::data(Bytes::from_static(b"78901"))))
        .await
        .unwrap();
    drop(tx);

    let body = ChannelBody {
        rx,
        hint: SizeHint::default(),
    };
    let err = collect_budgeted_body(body, None, 16, &budget, Duration::from_secs(1))
        .await
        .unwrap_err();
    assert_eq!(err, BodyCollectError::BudgetExhausted);
    assert_eq!(budget.in_use(), 0);

    // Cancelled future mid-stream releases reserved bytes via Drop.
    let (tx2, rx2) = mpsc::channel(4);
    tx2.send(Ok(Frame::data(Bytes::from_static(b"12345"))))
        .await
        .unwrap();
    let body2 = ChannelBody {
        rx: rx2,
        hint: SizeHint::with_exact(8),
    };
    let task = tokio::spawn({
        let budget = Arc::clone(&budget);
        async move {
            let _ =
                collect_budgeted_body(body2, Some(8), 10, &budget, Duration::from_secs(5)).await;
        }
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        while budget.in_use() != 8 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    task.abort();
    let _ = task.await;
    assert_eq!(budget.in_use(), 0);
    drop(tx2);
}

struct ReadyFramesBody {
    frames: std::collections::VecDeque<Bytes>,
    hint: SizeHint,
    budget: Arc<BodyByteBudget>,
    peak_in_use: Arc<AtomicUsize>,
    per_frame_delay: Duration,
}

impl Body for ReadyFramesBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        let observed = self.budget.in_use();
        assert!(
            observed <= self.budget.limit(),
            "aggregate budget in_use ({observed}) exceeded limit ({})",
            self.budget.limit()
        );
        self.peak_in_use.fetch_max(observed, Ordering::AcqRel);
        if !self.per_frame_delay.is_zero() {
            #[allow(clippy::disallowed_methods)]
            std::thread::sleep(self.per_frame_delay);
        }
        Poll::Ready(self.frames.pop_front().map(|b| Ok(Frame::data(b))))
    }

    fn size_hint(&self) -> SizeHint {
        self.hint
    }
}

#[tokio::test]
async fn budgeted_body_multi_frame_capacity_respects_ceiling_and_retains_backing_charge() {
    // 1. Slack capacity from Vec doubling stays charged until BudgetedBody is dropped.
    let budget = Arc::new(BodyByteBudget::new(64));
    let peak = Arc::new(AtomicUsize::new(0));
    let body = ReadyFramesBody {
        frames: std::collections::VecDeque::from(vec![
            Bytes::from_static(b"aaaaaaaaaa"),
            Bytes::from_static(b"bbbbbbbbbb"),
            Bytes::from_static(b"cccccccccc"),
        ]),
        hint: SizeHint::default(),
        budget: Arc::clone(&budget),
        peak_in_use: Arc::clone(&peak),
        per_frame_delay: Duration::ZERO,
    };
    let collected = collect_budgeted_body(body, None, 64, &budget, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(collected.len(), 30);
    // Frame 2 allocates cap 20; frame 3 doubles to cap 40 and retains that backing allocation.
    assert_eq!(collected.reserved_bytes(), 40);
    assert_eq!(budget.in_use(), 40);
    assert_eq!(budget.available(), 24);
    assert!(peak.load(Ordering::Acquire) <= 64);

    // Concurrent request exceeding remaining capacity above the 40-byte backing allocation fails.
    let err = collect_budgeted_body(
        Full::new(Bytes::from(vec![b'x'; 25])),
        Some(25),
        64,
        &budget,
        Duration::from_secs(1),
    )
    .await
    .unwrap_err();
    assert_eq!(err, BodyCollectError::BudgetExhausted);

    // Exact remaining 24 bytes fits cleanly within the 64-byte ceiling.
    let second = collect_budgeted_body(
        Full::new(Bytes::from(vec![b'y'; 24])),
        Some(24),
        64,
        &budget,
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(budget.in_use(), 64);
    drop(second);
    drop(collected);
    assert_eq!(budget.in_use(), 0);

    // 2. Tight ceiling (35 bytes) prevents Vec doubling (20 -> 40) from exceeding the limit.
    let tight_budget = Arc::new(BodyByteBudget::new(35));
    let tight_peak = Arc::new(AtomicUsize::new(0));
    let tight_body = ReadyFramesBody {
        frames: std::collections::VecDeque::from(vec![
            Bytes::from_static(b"aaaaaaaaaa"),
            Bytes::from_static(b"bbbbbbbbbb"),
            Bytes::from_static(b"cccccccccc"),
        ]),
        hint: SizeHint::default(),
        budget: Arc::clone(&tight_budget),
        peak_in_use: Arc::clone(&tight_peak),
        per_frame_delay: Duration::ZERO,
    };
    let tight = collect_budgeted_body(tight_body, None, 64, &tight_budget, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(tight.len(), 30);
    assert_eq!(tight.reserved_bytes(), 30);
    assert_eq!(tight_budget.in_use(), 30);
    assert!(tight_peak.load(Ordering::Acquire) <= 35);
    drop(tight);
    assert_eq!(tight_budget.in_use(), 0);

    // 3. Truncated exact-length body releases only unallocated excess above Vec::capacity().
    let trunc_budget = Arc::new(BodyByteBudget::new(100));
    let trunc_peak = Arc::new(AtomicUsize::new(0));
    let trunc_body = ReadyFramesBody {
        frames: std::collections::VecDeque::from(vec![
            Bytes::from_static(b"aaaaaaaaaa"),
            Bytes::from_static(b"bbbbbbbbbb"),
            Bytes::from_static(b"cccccccccc"),
        ]),
        hint: SizeHint::default(),
        budget: Arc::clone(&trunc_budget),
        peak_in_use: Arc::clone(&trunc_peak),
        per_frame_delay: Duration::ZERO,
    };
    let trunc = collect_budgeted_body(
        trunc_body,
        Some(60),
        100,
        &trunc_budget,
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(trunc.len(), 30);
    assert_eq!(trunc.reserved_bytes(), 40);
    assert_eq!(trunc_budget.in_use(), 40);
    drop(trunc);
    assert_eq!(trunc_budget.in_use(), 0);
}

#[tokio::test]
async fn budgeted_body_rejects_ready_frame_and_eof_after_deadline_and_releases_budget() {
    tokio::time::pause();

    let budget = Arc::new(BodyByteBudget::new(64));
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);

    // 1. Ready frame arriving at/after deadline must not be accepted.
    let (tx, rx) = mpsc::channel(4);
    tx.send(Ok(Frame::data(Bytes::from_static(b"abcde"))))
        .await
        .unwrap();
    let body = ChannelBody {
        rx,
        hint: SizeHint::default(),
    };
    let mut fut = Box::pin(collect_budgeted_body(
        body,
        None,
        64,
        &budget,
        Duration::from_millis(20),
    ));
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    assert_eq!(budget.in_use(), 5);

    tx.send(Ok(Frame::data(Bytes::from_static(b"fghij"))))
        .await
        .unwrap();
    drop(tx);
    tokio::time::advance(Duration::from_millis(20)).await;

    let res = match fut.as_mut().poll(&mut cx) {
        Poll::Ready(res) => res,
        Poll::Pending => panic!("expected immediate timeout after deadline"),
    };
    assert_eq!(
        res.unwrap_err(),
        BodyCollectError::Read(BodyReadError::TimedOut)
    );
    assert_eq!(budget.in_use(), 0);

    // 2. Ready end-of-stream arriving at/after deadline must not succeed.
    let (tx2, rx2) = mpsc::channel(4);
    tx2.send(Ok(Frame::data(Bytes::from_static(b"abcde"))))
        .await
        .unwrap();
    let body2 = ChannelBody {
        rx: rx2,
        hint: SizeHint::default(),
    };
    let mut fut2 = Box::pin(collect_budgeted_body(
        body2,
        None,
        64,
        &budget,
        Duration::from_millis(20),
    ));
    assert!(fut2.as_mut().poll(&mut cx).is_pending());
    assert_eq!(budget.in_use(), 5);

    drop(tx2);
    tokio::time::advance(Duration::from_millis(30)).await;

    let res2 = match fut2.as_mut().poll(&mut cx) {
        Poll::Ready(res) => res,
        Poll::Pending => panic!("expected immediate timeout at completion boundary"),
    };
    assert_eq!(
        res2.unwrap_err(),
        BodyCollectError::Read(BodyReadError::TimedOut)
    );
    assert_eq!(budget.in_use(), 0);

    // 3. Zero-duration deadline rejects even an immediately ready single-frame body.
    let err3 = collect_budgeted_body(
        Full::new(Bytes::from_static(b"ready")),
        Some(5),
        64,
        &budget,
        Duration::ZERO,
    )
    .await
    .unwrap_err();
    assert_eq!(err3, BodyCollectError::Read(BodyReadError::TimedOut));
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn budgeted_body_rejects_continuously_ready_body_crossing_deadline() {
    let budget = Arc::new(BodyByteBudget::new(64));
    let peak = Arc::new(AtomicUsize::new(0));
    let body = ReadyFramesBody {
        frames: std::collections::VecDeque::from(vec![
            Bytes::from_static(b"aaaa"),
            Bytes::from_static(b"bbbb"),
            Bytes::from_static(b"cccc"),
            Bytes::from_static(b"dddd"),
        ]),
        hint: SizeHint::default(),
        budget: Arc::clone(&budget),
        peak_in_use: Arc::clone(&peak),
        per_frame_delay: Duration::from_millis(12),
    };
    let err = collect_budgeted_body(body, None, 64, &budget, Duration::from_millis(20))
        .await
        .unwrap_err();
    assert_eq!(err, BodyCollectError::Read(BodyReadError::TimedOut));
    assert_eq!(budget.in_use(), 0);
}
