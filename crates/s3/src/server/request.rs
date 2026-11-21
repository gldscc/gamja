use contracts::admission::{Credit, Credits};
use model::{
    Error, Result,
    io::{
        Class,
        trace::{Stage, Trace},
    },
};
use s3s::S3Result;
use std::sync::Arc;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

tokio::task_local! { pub(super) static IO: Arc<RequestIo>; }

pub(crate) struct RequestIo {
    pub(super) trace: Option<Arc<Trace>>,
    _credit: Option<Credit>,
    _ingress: Option<OwnedSemaphorePermit>,
    staged: Option<Staged>,
}

#[derive(Clone)]
struct Staged {
    credits: Arc<Credits>,
    deadline: Instant,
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
    let (credit, staged, ingress) = match (credits, ingress) {
        (Some(credits), Some(ingress)) if body.is_some_and(|length| length != 0) => {
            // Preserve the original body concurrency while only actual storage work owns a node slot.
            let ingress = match tokio::time::timeout_at(deadline, ingress.acquire_owned()).await {
                Ok(Ok(permit)) => permit,
                _ => return Err(Error::ResourceExhausted("S3 staged ingress is busy".into())),
            };
            let credit = credits
                .reserve_bytes_async(Class::S3, bytes, deadline)
                .await?;
            (
                Some(credit),
                Some(Staged { credits, deadline }),
                Some(ingress),
            )
        }
        (Some(credits), _) => (
            Some(credits.acquire_async(Class::S3, bytes, deadline).await?),
            None,
            None,
        ),
        (None, _) => (None, None, None),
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
            _ingress: ingress,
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
    let Some((Staged { credits, deadline }, trace)) = IO
        .try_with(|io| io.staged.clone().map(|staged| (staged, io.trace.clone())))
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
        assert!(ingress.try_acquire().is_err());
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
