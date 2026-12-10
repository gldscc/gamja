use super::*;
use http_body_util::{BodyExt, Full};
use std::sync::atomic::{AtomicUsize, Ordering};

type TestBody = http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error>;

fn full(bytes: &'static [u8]) -> TestBody {
    Full::new(Bytes::from_static(bytes))
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// Body that never yields a frame and holds its sender until dropped.
struct Stalled(
    #[expect(dead_code, reason = "held only for its drop signal")] tokio::sync::oneshot::Sender<()>,
);

impl Body for Stalled {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Pending
    }
}

#[derive(Default)]
struct Counting {
    completed: AtomicUsize,
    failed: AtomicUsize,
}

impl DeadlineLease for Counting {
    fn release(&self, completed: bool) {
        let n = if completed {
            &self.completed
        } else {
            &self.failed
        };
        n.fetch_add(1, Ordering::SeqCst);
    }
}

fn soon(ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(ms)
}

#[tokio::test]
async fn permit_is_released_on_end_drop_and_expiry() {
    let slots = Arc::new(tokio::sync::Semaphore::new(1));
    let lease = |slots: &Arc<tokio::sync::Semaphore>| {
        PermitLease::new(Some(slots.clone().try_acquire_owned().unwrap()))
    };

    let body = DeadlineBody::new(full(b"done"), soon(5_000), lease(&slots));
    assert_eq!(slots.available_permits(), 0);
    assert_eq!(&body.collect().await.unwrap().to_bytes()[..], b"done");
    assert_eq!(slots.available_permits(), 1);

    let body = DeadlineBody::new(full(b"reset"), soon(5_000), lease(&slots));
    drop(body);
    assert_eq!(slots.available_permits(), 1);

    let mut body = DeadlineBody::new(full(b"late"), soon(5), lease(&slots));
    tokio::time::sleep(Duration::from_millis(20)).await;
    let err = body.frame().await.unwrap().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(slots.available_permits(), 1);
    assert!(body.is_end_stream() && body.frame().await.is_none());
}

#[tokio::test]
async fn watchdog_releases_an_unpolled_body_and_its_lease_at_the_deadline() {
    let counting = Arc::new(Counting::default());
    let (held, closed) = tokio::sync::oneshot::channel::<()>();
    let mut body = DeadlineBody::new(Stalled(held), soon(5), counting.clone());
    // Nobody polls the body (hyper waiting for send capacity): the producer is still dropped
    // and the lease released by the watchdog alone.
    tokio::time::timeout(Duration::from_secs(1), closed)
        .await
        .unwrap()
        .unwrap_err();
    tokio::task::yield_now().await;
    assert_eq!(counting.failed.load(Ordering::SeqCst), 1);
    assert!(body.frame().await.unwrap().is_err());
    assert!(body.frame().await.is_none());
    drop(body);
    assert_eq!(
        counting.failed.load(Ordering::SeqCst),
        1,
        "released exactly once"
    );
    assert_eq!(counting.completed.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn generated_error_outlives_the_expired_request_deadline() {
    let counting = Arc::new(Counting::default());
    // The request deadline already passed when the timeout payload is built.
    let body = DeadlineBody::generated(
        full(b"<Error><Code>RequestTimeout</Code></Error>"),
        counting.clone(),
    );
    assert_eq!(
        counting.failed.load(Ordering::SeqCst),
        1,
        "request lease released up front"
    );
    let bytes = body.collect().await.unwrap().to_bytes();
    assert_eq!(&bytes[..], b"<Error><Code>RequestTimeout</Code></Error>");
    assert_eq!(counting.completed.load(Ordering::SeqCst), 0);
}
