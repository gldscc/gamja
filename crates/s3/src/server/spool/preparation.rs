use bytes::Bytes;
use contracts::puts::PreparingPut;
use s3s::{S3Result, s3_error};
use std::time::{Duration, Instant};
use tokio::{sync::mpsc, task::JoinHandle};

// The HTTP/1 transport normally delivers frames within this bound. One
// executing frame and one queued frame share the original pool budget.
pub(super) const FRAME_BYTES: usize = 64 * 1024;
pub(super) const QUEUE_BYTES: usize = 2 * FRAME_BYTES;

type Prepared = (Box<dyn PreparingPut>, Duration);

struct Task {
    sender: Option<mpsc::Sender<Bytes>>,
    result: JoinHandle<S3Result<Prepared>>,
}

impl Drop for Task {
    fn drop(&mut self) {
        self.result.abort();
    }
}

pub(super) struct Preparation {
    inline: Option<Box<dyn PreparingPut>>,
    task: Option<Task>,
    used_task: bool,
    trace: bool,
    service: Duration,
    wait: Duration,
}

impl Preparation {
    pub(super) fn new(
        mut input: Box<dyn PreparingPut>,
        charge: Option<Box<dyn Send>>,
        trace: bool,
    ) -> Self {
        let mut preparation = Self {
            inline: None,
            task: None,
            used_task: false,
            trace,
            service: Duration::ZERO,
            wait: Duration::ZERO,
        };
        if let Some(charge) = charge {
            let (sender, mut receiver) = mpsc::channel::<Bytes>(1);
            let request = crate::server::hold_request();
            let result = tokio::spawn(async move {
                // The task retains the charge even if the HTTP body is canceled.
                let _charge = charge;
                let _request = request;
                let mut service = Duration::ZERO;
                while let Some(frame) = receiver.recv().await {
                    service += feed(&mut *input, &frame, trace)?;
                }
                Ok((input, service))
            });
            preparation.task = Some(Task {
                sender: Some(sender),
                result,
            });
            preparation.used_task = true;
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

    pub(super) async fn feed(&mut self, bytes: &Bytes) -> S3Result<Duration> {
        if let Some(task) = &self.task {
            let began = self.trace.then(Instant::now);
            let sender = task
                .sender
                .as_ref()
                .ok_or_else(|| s3_error!(InternalError, "PUT preparation sender missing"))?;
            let sent = sender.send(bytes.clone()).await;
            let elapsed = began.map_or(Duration::ZERO, |began| began.elapsed());
            self.wait += elapsed;
            if sent.is_err() {
                self.finish_task().await?;
                return Err(s3_error!(
                    InternalError,
                    "PUT preparation stopped before EOF"
                ));
            }
            return Ok(elapsed);
        }
        let inline = self
            .inline
            .as_deref_mut()
            .ok_or_else(|| s3_error!(InternalError, "inline PUT preparation missing"))?;
        let elapsed = feed(inline, bytes, self.trace)?;
        self.service += elapsed;
        Ok(elapsed)
    }

    async fn finish_task(&mut self) -> S3Result<()> {
        if let Some(mut task) = self.task.take() {
            drop(task.sender.take());
            let began = self.trace.then(Instant::now);
            let (input, service) = (&mut task.result)
                .await
                .map_err(|_| s3_error!(InternalError))??;
            if let Some(began) = began {
                self.wait += began.elapsed();
            }
            self.service += service;
            self.inline = Some(input);
        }
        Ok(())
    }

    pub(super) async fn finish(mut self) -> S3Result<(Prepared, Duration, bool)> {
        self.finish_task().await?;
        let inline = self
            .inline
            .take()
            .ok_or_else(|| s3_error!(InternalError, "finished PUT preparation missing"))?;
        Ok(((inline, self.service), self.wait, self.used_task))
    }
}

fn feed(input: &mut dyn PreparingPut, bytes: &[u8], trace: bool) -> S3Result<Duration> {
    let start = trace.then(Instant::now);
    input.feed(bytes).map_err(crate::object::storage_error)?;
    Ok(start.map_or(Duration::ZERO, |start| start.elapsed()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::puts::{PutFuture, PutWorker, VerifiedPut};
    use model::{Error, ObjectInfo, Result};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    struct Input(Arc<Mutex<Vec<u8>>>);

    impl PreparingPut for Input {
        fn feed(&mut self, bytes: &[u8]) -> Result<()> {
            self.0.lock().unwrap().extend(bytes);
            Ok(())
        }

        fn publish<'a>(
            self: Box<Self>,
            _: VerifiedPut,
            _: &'a dyn PutWorker,
        ) -> PutFuture<'a, ObjectInfo> {
            Box::pin(async {
                Err(Error::InvalidArgument(
                    "test preparation is never published",
                ))
            })
        }
    }

    #[tokio::test]
    async fn preparation_preserves_order_on_inline_fallback_and_releases_charge_on_cancel()
    -> S3Result<()> {
        let received = Arc::new(Mutex::new(Vec::new()));
        let mut p = Preparation::new(Box::new(Input(received.clone())), Some(Box::new(())), false);
        p.feed(&Bytes::from_static(b"first")).await?;
        assert_eq!(
            p.task.as_ref().unwrap().sender.as_ref().unwrap().capacity(),
            0
        );
        p.feed(&Bytes::from_static(b"second")).await?;
        let large = Bytes::from(vec![3; FRAME_BYTES + 1]);
        p.handle_size(large.len()).await?;
        p.feed(&large).await?;
        assert!(p.finish().await?.2);
        {
            let data = received.lock().unwrap();
            assert_eq!(&data[..11], b"firstsecond");
            assert_eq!(&data[11..], large.as_ref());
        }

        struct Charge(Arc<AtomicBool>);
        impl Drop for Charge {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let released = Arc::new(AtomicBool::new(false));
        let mut p = Preparation::new(
            Box::new(Input(Arc::new(Mutex::new(Vec::new())))),
            Some(Box::new(Charge(released.clone()))),
            false,
        );
        p.feed(&Bytes::from_static(b"unverified")).await?;
        assert!(!released.load(Ordering::Acquire));
        drop(p);
        tokio::task::yield_now().await;
        assert!(released.load(Ordering::Acquire));
        Ok(())
    }
}
