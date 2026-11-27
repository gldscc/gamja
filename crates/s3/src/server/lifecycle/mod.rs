use crate::Gateway;
use model::{Error, Result};
use s3s::S3Result;
use std::{sync::atomic::Ordering, time::Duration};
use tokio::sync::OwnedSemaphorePermit;

impl Gateway {
    pub(crate) async fn acquire_worker(&self, read: bool) -> S3Result<OwnedSemaphorePermit> {
        if self.state.closing.load(Ordering::Acquire) {
            return Err(s3s::s3_error!(ServiceUnavailable));
        }
        let pool = if self.background && !read {
            &self.state.web_workers
        } else if read {
            &self.state.read_workers
        } else {
            &self.state.workers
        };
        let permit = pool
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| s3s::s3_error!(ServiceUnavailable))?;
        if self.state.closing.load(Ordering::Acquire) {
            return Err(s3s::s3_error!(ServiceUnavailable));
        }
        Ok(permit)
    }

    /// Permanently stop new storage work and wait for actual blocking workers, including tasks
    /// whose HTTP futures were canceled. Call after listener shutdown; timeout keeps admission shut.
    pub async fn quiesce(&self, timeout: Duration) -> Result<()> {
        self.state.closing.store(true, Ordering::Release);
        tokio::time::timeout(timeout, async {
            loop {
                let changed = self.state.web_jobs.changed.notified();
                if self
                    .state
                    .web_jobs
                    .active
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_empty()
                {
                    break;
                }
                changed.await;
            }
            let handles = std::mem::take(
                &mut *self
                    .state
                    .web_jobs
                    .handles
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            for task in handles {
                task.await.map_err(|_| {
                    Error::ResourceExhausted("upload completion task failed".into())
                })?;
            }
            let _web_worker = self
                .state
                .web_workers
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Error::Conflict("upload completion workers closed".into()))?;
            let _workers = self
                .state
                .workers
                .clone()
                .acquire_many_owned(self.state.config.storage_workers as u32)
                .await
                .map_err(|_| Error::Conflict("S3 workers closed".into()))?;
            let _readers = self
                .state
                .read_workers
                .clone()
                .acquire_many_owned(self.state.config.read_workers as u32)
                .await
                .map_err(|_| Error::Conflict("S3 read workers closed".into()))?;
            Ok(())
        })
        .await
        .map_err(|_| {
            Error::ResourceExhausted("S3 blocking workers did not quiesce before deadline".into())
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::*;
    use std::{
        io::{Read, Write},
        sync::Arc,
    };
    struct Empty;
    impl contracts::ObjectService for Empty {
        fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
            Err(Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> Result<ObjectInfo> {
            Err(Error::NotFound)
        }
        fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
            Err(Error::NotFound)
        }
        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
            Err(Error::NotFound)
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<ObjectPage> {
            Err(Error::NotFound)
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn canceled_requests_keep_worker_lease_until_real_work_finishes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct BytesLease(Arc<AtomicBool>);
        impl Drop for BytesLease {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::Config::new(dir.path().to_owned());
        config.buckets.insert("test-bucket".into(), DatasetId(1));
        config.credentials.push(crate::Credential {
            access_key: "key".into(),
            secret_key: "secret".into(),
            buckets: vec!["test-bucket".into()],
            read: true,
            write: true,
        });
        config.storage_workers = 1;
        config.read_workers = 3;
        let gateway = Gateway::new(Arc::new(Empty), config).unwrap();
        assert_eq!(gateway.state.workers.available_permits(), 1);
        assert_eq!(gateway.state.read_workers.available_permits(), 3);
        let worker = gateway.clone();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let reserved = Arc::new(AtomicBool::new(true));
        let plan = contracts::puts::BufferedPut::new(
            Arc::new(Empty),
            DatasetId(1),
            "prepared".into(),
            3,
            Box::new(BytesLease(reserved.clone())),
        );
        let request = tokio::spawn(async move {
            worker
                .blocking(move || {
                    let _ = started.send(());
                    blocked.recv().unwrap();
                    assert!(matches!(
                        plan.publish(b"put".to_vec(), ObjectCondition::Any, &[]),
                        Err(Error::NotFound)
                    ));
                    Ok(())
                })
                .await
        });
        ready.await.unwrap();
        request.abort();
        assert!(reserved.load(Ordering::Acquire));
        assert!(matches!(
            gateway.quiesce(Duration::from_millis(10)).await,
            Err(Error::ResourceExhausted(_))
        ));
        release.send(()).unwrap();
        gateway.quiesce(Duration::from_secs(2)).await.unwrap();
        assert!(!reserved.load(Ordering::Acquire));
        assert!(gateway.blocking(|| Ok(())).await.is_err());
        assert!(gateway.acquire_worker(true).await.is_err());
    }
}
