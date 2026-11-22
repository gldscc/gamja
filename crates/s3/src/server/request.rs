use contracts::admission::{Credit, Credits};
use model::{
    Result,
    io::{
        Class,
        trace::{Span, Stage, Trace},
    },
};
use s3s::S3Result;
use std::{
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};
use tokio_util::sync::PollSemaphore;

tokio::task_local! { pub(super) static IO: Arc<RequestIo>; }

pub(crate) struct RequestIo {
    pub(super) trace: Option<Arc<Trace>>,
    _credit: Option<Credit>,
    staged: Option<Staged>,
}

struct Staged {
    credits: Arc<Credits>,
    deadline: Instant,
    ingress: Arc<Semaphore>,
}

pub(super) struct BodyIngress {
    gate: PollSemaphore,
    permit: Option<OwnedSemaphorePermit>,
    trace: Option<Arc<Trace>>,
    waiting: Option<Span>,
}

impl BodyIngress {
    pub(super) fn poll_permit(&mut self, cx: &mut Context<'_>) -> Poll<S3Result<()>> {
        if self.permit.is_none() {
            match self.gate.poll_acquire(cx) {
                Poll::Pending => {
                    if self.waiting.is_none() {
                        self.waiting = self
                            .trace
                            .as_ref()
                            .map(|trace| trace.span(Stage::IngressWait));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(permit) => {
                    self.waiting = None;
                    self.permit = permit;
                    if self.permit.is_none() {
                        return Poll::Ready(Err(s3s::s3_error!(SlowDown, "S3 ingress is closed")));
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    pub(super) fn poll<T>(
        &mut self,
        cx: &mut Context<'_>,
        receive: impl FnOnce(&mut Context<'_>) -> Poll<Option<T>>,
    ) -> Poll<S3Result<Option<T>>> {
        std::task::ready!(self.poll_permit(cx))?;
        match receive(cx) {
            Poll::Ready(Some(frame)) => Poll::Ready(Ok(Some(frame))),
            Poll::Ready(None) => {
                self.permit = None;
                Poll::Ready(Ok(None))
            }
            Poll::Pending => {
                // The parked body keeps its byte lease but gives ready bodies a turn.
                self.permit = None;
                Poll::Pending
            }
        }
    }
}

pub(super) fn body_ingress() -> Option<BodyIngress> {
    IO.try_with(|io| {
        io.staged.as_ref().map(|staged| BodyIngress {
            gate: PollSemaphore::new(staged.ingress.clone()),
            permit: None,
            trace: io.trace.clone(),
            waiting: None,
        })
    })
    .ok()
    .flatten()
}

pub(super) async fn admit(
    credits: Option<Arc<Credits>>,
    ingress: Option<Arc<Semaphore>>,
    body: Option<usize>,
    window: usize,
    deadline: Instant,
    trace: Option<Arc<Trace>>,
) -> Result<Option<Arc<RequestIo>>> {
    let bytes = window + body.unwrap_or(0);
    let (credit, staged) = match (credits, ingress) {
        (Some(credits), Some(ingress)) if body.is_some_and(|length| length != 0) => {
            let waiting = trace.as_ref().map(|trace| trace.span(Stage::BytesWait));
            let credit = credits
                .reserve_bytes_async(Class::S3, bytes, deadline)
                .await?;
            drop(waiting);
            (
                Some(credit),
                Some(Staged {
                    credits,
                    deadline,
                    ingress,
                }),
            )
        }
        (Some(credits), _) => (
            Some(credits.acquire_async(Class::S3, bytes, deadline).await?),
            None,
        ),
        (None, _) => (None, None),
    };
    if let Some(trace) = &trace {
        if credit.is_some() {
            trace.mark(Stage::BytesAdmitted);
        }
        if staged.is_none() {
            trace.mark(Stage::Admitted);
        }
    }
    Ok((credit.is_some() || trace.is_some()).then(|| {
        Arc::new(RequestIo {
            _credit: credit.map(|credit| credit.observe(trace.as_ref())),
            trace,
            staged,
        })
    }))
}

pub(crate) fn hold() -> Option<Arc<RequestIo>> {
    IO.try_with(Arc::clone).ok()
}

pub(crate) fn trace() -> Option<Arc<Trace>> {
    IO.try_with(|io| io.trace.clone()).ok().flatten()
}

pub(super) async fn storage_slot() -> S3Result<Option<Credit>> {
    let Some((credits, deadline, trace)) = IO
        .try_with(|io| {
            io.staged
                .as_ref()
                .map(|staged| (staged.credits.clone(), staged.deadline, io.trace.clone()))
        })
        .ok()
        .flatten()
    else {
        return Ok(None);
    };
    let queue = trace.as_ref().map(|trace| trace.span(Stage::SlotWait));
    let credit = credits
        .acquire_async(Class::S3, 0, deadline)
        .await
        .map_err(crate::object::storage_error)?;
    drop(queue);
    if let Some(trace) = &trace {
        trace.mark(Stage::Admitted);
    }
    Ok(Some(credit.observe(trace.as_ref())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    #[test]
    fn a_pending_body_yields_its_ingress_permit() {
        let gate = Arc::new(Semaphore::new(1));
        let ingress = || BodyIngress {
            gate: PollSemaphore::new(gate.clone()),
            permit: None,
            trace: None,
            waiting: None,
        };
        let mut slow = ingress();
        let mut fast = ingress();
        let cx = &mut Context::from_waker(futures_util::task::noop_waker_ref());
        assert!(matches!(
            slow.poll(cx, |_| Poll::Ready(Some(1))),
            Poll::Ready(Ok(Some(1)))
        ));
        assert!(
            fast.poll::<()>(cx, |_| panic!("poll requires a permit"))
                .is_pending()
        );
        assert!(slow.poll::<()>(cx, |_| Poll::Pending).is_pending());
        assert!(matches!(
            fast.poll(cx, |_| Poll::Ready(Some(2))),
            Poll::Ready(Ok(Some(2)))
        ));
        assert!(matches!(
            fast.poll::<()>(cx, |_| Poll::Ready(None)),
            Poll::Ready(Ok(None))
        ));
        assert_eq!(gate.available_permits(), 1);
    }

    #[tokio::test]
    async fn staged_upload_credits_follow_the_detached_worker() {
        let credits = Credits::configured(4, 16 * 1024, 1024, [true; 3], true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let ingress = Arc::new(Semaphore::new(1));
        let response = admit(
            Some(credits.clone()),
            Some(ingress.clone()),
            Some(4096),
            0,
            deadline,
            None,
        )
        .await
        .unwrap()
        .unwrap();
        let usage = || credits.stats().classes[Class::S3 as usize];
        assert_eq!((usage().requests, usage().bytes), (0, 4096));

        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, finished) = mpsc::channel();
        let task = tokio::spawn(IO.scope(response.clone(), async {
            let slot = storage_slot().await.unwrap().unwrap();
            super::super::storage_task(move || {
                let _slot = slot;
                started.send(()).unwrap();
                finished.recv().unwrap();
            })
            .await
            .unwrap();
        }));
        ready.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(response);
        assert_eq!((usage().requests, usage().bytes), (1, 4096));
        assert_eq!(ingress.available_permits(), 1);
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while {
                let row = usage();
                (row.requests, row.bytes, ingress.available_permits()) != (0, 0, 1)
            } {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
