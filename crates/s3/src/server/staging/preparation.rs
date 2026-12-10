//! Bounded async preparation pipeline for streaming `PreparingPut` ingestion.

use crate::server::request::upload_error;
use bytes::Bytes;
use contracts::{puts::PreparingPut, upload::UploadControl};
use s3s::{S3Result, s3_error};
use tokio::{sync::mpsc, task::JoinHandle};

// The HTTP/1 transport normally delivers frames within this bound. One
// executing frame and one queued frame share the original pool budget.
pub(super) const FRAME_BYTES: usize = 64 * 1024;
pub(super) const QUEUE_BYTES: usize = 2 * FRAME_BYTES;

struct Task {
    sender: Option<mpsc::Sender<Bytes>>,
    result: JoinHandle<S3Result<Box<dyn PreparingPut>>>,
}

impl Drop for Task {
    fn drop(&mut self) {
        self.result.abort();
    }
}

pub(super) struct Preparation {
    inline: Option<Box<dyn PreparingPut>>,
    task: Option<Task>,
    control: UploadControl,
    #[cfg(test)]
    used_task: bool,
}

impl Preparation {
    pub(super) fn new(
        mut input: Box<dyn PreparingPut>,
        charge: Option<Box<dyn Send>>,
        control: UploadControl,
    ) -> Self {
        let mut preparation = Self {
            inline: None,
            task: None,
            control: control.clone(),
            #[cfg(test)]
            used_task: false,
        };
        if let Some(charge) = charge {
            let (sender, mut receiver) = mpsc::channel::<Bytes>(1);
            let request = crate::server::hold_request();
            let result = tokio::spawn(async move {
                // The task retains the charge even if the HTTP body is canceled.
                let _charge = charge;
                let _request = request;
                while let Some(frame) = receiver.recv().await {
                    control
                        .run(input.ingest(&frame, &control))
                        .await
                        .map_err(|err| upload_error(err.into()))?
                        .map_err(upload_error)?;
                    control.progress().map_err(|err| upload_error(err.into()))?;
                }
                Ok(input)
            });
            preparation.task = Some(Task {
                sender: Some(sender),
                result,
            });
            #[cfg(test)]
            {
                preparation.used_task = true;
            }
        } else {
            preparation.inline = Some(input);
        }
        preparation
    }

    pub(super) async fn handle_size(&mut self, bytes: usize) -> S3Result<()> {
        if self.task.is_some() && bytes > FRAME_BYTES {
            self.finish_task().await?;
        }
        Ok(())
    }

    pub(super) async fn feed(&mut self, bytes: &Bytes) -> S3Result<()> {
        if let Some(task) = &self.task {
            let sender = task
                .sender
                .as_ref()
                .ok_or_else(|| s3_error!(InternalError, "PUT preparation sender missing"))?;
            if self
                .control
                .run(sender.send(bytes.clone()))
                .await
                .map_err(|err| upload_error(err.into()))?
                .is_err()
            {
                self.finish_task().await?;
                return Err(s3_error!(
                    InternalError,
                    "PUT preparation stopped before EOF"
                ));
            }
            return Ok(());
        }
        let inline = self
            .inline
            .as_deref_mut()
            .ok_or_else(|| s3_error!(InternalError, "inline PUT preparation missing"))?;
        self.control
            .run(inline.ingest(bytes, &self.control))
            .await
            .map_err(|err| upload_error(err.into()))?
            .map_err(upload_error)?;
        self.control
            .progress()
            .map_err(|err| upload_error(err.into()))
    }

    async fn finish_task(&mut self) -> S3Result<()> {
        if let Some(mut task) = self.task.take() {
            drop(task.sender.take());
            let input = self
                .control
                .run(&mut task.result)
                .await
                .map_err(|err| upload_error(err.into()))?
                .map_err(|_| s3_error!(InternalError))??;
            self.inline = Some(input);
        }
        Ok(())
    }

    pub(super) async fn finish(mut self) -> S3Result<Box<dyn PreparingPut>> {
        self.finish_task().await?;
        self.inline
            .take()
            .ok_or_else(|| s3_error!(InternalError, "finished PUT preparation missing"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::puts::{PutFuture, PutWorker, VerifiedPut};
    use model::Error;
    use parking_lot::Mutex;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    struct Input(Arc<Mutex<Vec<u8>>>);
    impl PreparingPut for Input {
        fn ingest<'a>(
            &'a mut self,
            b: &'a [u8],
            control: &'a contracts::upload::UploadControl,
        ) -> PutFuture<'a, ()> {
            Box::pin(async move {
                control.check()?;
                self.0.lock().extend(b);
                Ok(())
            })
        }
        fn publish<'a>(
            self: Box<Self>,
            _: VerifiedPut,
            _: &'a dyn PutWorker,
        ) -> PutFuture<'a, model::PutOutcome> {
            Box::pin(async { Err(Error::InvalidArgument("never published".into())) })
        }
    }

    struct PacedInput {
        entered: Option<tokio::sync::oneshot::Sender<()>>,
        consumed: Arc<AtomicBool>,
        released: Arc<AtomicBool>,
    }

    impl Drop for PacedInput {
        fn drop(&mut self) {
            self.released.store(true, Ordering::Release);
        }
    }

    impl PreparingPut for PacedInput {
        fn ingest<'a>(&'a mut self, _: &'a [u8], control: &'a UploadControl) -> PutFuture<'a, ()> {
            Box::pin(async move {
                self.entered.take().unwrap().send(()).unwrap();
                control
                    .run(tokio::time::sleep(std::time::Duration::from_secs(5)))
                    .await?;
                self.consumed.store(true, Ordering::Release);
                Ok(())
            })
        }

        fn publish<'a>(
            self: Box<Self>,
            _: VerifiedPut,
            _: &'a dyn PutWorker,
        ) -> PutFuture<'a, model::PutOutcome> {
            Box::pin(async { Err(Error::InvalidArgument("never published".into())) })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn paced_preparation_is_interruptible_for_inline_and_queued_ingress() {
        use std::{io::ErrorKind, time::Duration};
        use tokio::time::{self, Instant};
        for spawned in [false, true] {
            for failure in [
                None,
                Some(ErrorKind::ConnectionAborted),
                Some(ErrorKind::TimedOut),
            ] {
                let timeout = if failure == Some(ErrorKind::TimedOut) {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(10)
                };
                let control = UploadControl::new(timeout, Some(Instant::now() + timeout));
                let (entered, waiting) = tokio::sync::oneshot::channel();
                let consumed = Arc::new(AtomicBool::new(false));
                let released = Arc::new(AtomicBool::new(false));
                let input = PacedInput {
                    entered: Some(entered),
                    consumed: consumed.clone(),
                    released: released.clone(),
                };
                let mut preparation = Preparation::new(
                    Box::new(input),
                    spawned.then(|| Box::new(()) as Box<dyn Send>),
                    control.clone(),
                );
                let task = tokio::spawn(async move {
                    preparation.feed(&Bytes::from_static(b"paced")).await?;
                    preparation.finish().await.map(drop)
                });
                waiting.await.unwrap();
                // The reactor can poll the test while the real staging path is
                // waiting for a bandwidth grant. Nothing has been fed yet.
                assert!(!consumed.load(Ordering::Acquire));
                match failure {
                    Some(ErrorKind::ConnectionAborted) => {
                        control.fail(ErrorKind::ConnectionAborted)
                    }
                    Some(ErrorKind::TimedOut) => time::advance(timeout).await,
                    None => time::advance(Duration::from_secs(5)).await,
                    _ => unreachable!(),
                }
                let result = task.await.unwrap();
                match failure {
                    Some(ErrorKind::ConnectionAborted) => assert_eq!(
                        result.unwrap_err().code(),
                        &s3s::S3ErrorCode::OperationAborted
                    ),
                    Some(ErrorKind::TimedOut) => assert_eq!(
                        result.unwrap_err().code(),
                        &s3s::S3ErrorCode::RequestTimeout
                    ),
                    None => result.unwrap(),
                    _ => unreachable!(),
                }
                tokio::task::yield_now().await;
                assert_eq!(consumed.load(Ordering::Acquire), failure.is_none());
                assert!(released.load(Ordering::Acquire));
            }
        }
    }

    #[tokio::test]
    async fn preparation_preserves_order_on_inline_fallback_and_releases_charge_on_cancel()
    -> S3Result<()> {
        let got = Arc::new(Mutex::new(Vec::new()));
        let mut p = Preparation::new(
            Box::new(Input(got.clone())),
            Some(Box::new(())),
            UploadControl::current(),
        );
        p.feed(&Bytes::from_static(b"first")).await?;
        assert_eq!(
            p.task.as_ref().unwrap().sender.as_ref().unwrap().capacity(),
            0
        );
        p.feed(&Bytes::from_static(b"second")).await?;
        let large = Bytes::from(vec![3; FRAME_BYTES + 1]);
        p.handle_size(large.len()).await?;
        p.feed(&large).await?;
        assert!(p.used_task);
        p.finish().await?;
        {
            let data = got.lock();
            assert_eq!(
                (&data[..11], &data[11..]),
                (b"firstsecond".as_slice(), large.as_ref())
            );
        }

        struct Charge(Arc<AtomicBool>);
        impl Drop for Charge {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let released = Arc::new(AtomicBool::new(false));
        let mut p = Preparation::new(
            Box::new(Input(Arc::default())),
            Some(Box::new(Charge(released.clone()))),
            UploadControl::current(),
        );
        p.feed(&Bytes::from_static(b"unverified")).await?;
        assert!(!released.load(Ordering::Acquire));
        drop(p);
        tokio::task::yield_now().await;
        assert!(released.load(Ordering::Acquire));
        Ok(())
    }
}
