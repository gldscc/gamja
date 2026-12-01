use crate::Gateway;
use model::{Error, MutexExt, Result};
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
                if self.state.web_jobs.active.lock_or_recover().is_empty() {
                    break;
                }
                changed.await;
            }
            let handles = std::mem::take(&mut *self.state.web_jobs.handles.lock_or_recover());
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
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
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
        struct Lease(Arc<AtomicBool>);
        impl Drop for Lease {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::Config::new(
            dir.path().to_owned(),
            crate::test_support::in_memory_persistent_state(),
        );
        cfg.buckets.insert("test-bucket".into(), DatasetId(1));
        cfg.credentials.push(crate::Credential {
            access_key: "key".into(),
            secret_key: "secret".into(),
            buckets: vec!["test-bucket".into()],
            read: true,
            write: true,
        });
        (cfg.storage_workers, cfg.read_workers) = (1, 3);
        let gw = Gateway::new(Arc::new(Empty), cfg).unwrap();
        assert!(
            gw.state.workers.available_permits() == 1
                && gw.state.read_workers.available_permits() == 3
        );

        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let reserved = Arc::new(AtomicBool::new(true));
        let plan = contracts::puts::BufferedPut::new(
            Arc::new(Empty),
            DatasetId(1),
            "p".into(),
            3,
            Box::new(Lease(reserved.clone())),
        );
        let req = tokio::spawn({
            let w = gw.clone();
            async move {
                w.blocking(move || {
                    let _ = started.send(());
                    blocked.recv().unwrap();
                    assert!(matches!(
                        plan.publish(b"put".to_vec(), ObjectCondition::Any, &[]),
                        Err(Error::NotFound)
                    ));
                    Ok(())
                })
                .await
            }
        });
        ready.await.unwrap();
        req.abort();
        assert!(reserved.load(Ordering::Acquire));
        assert!(matches!(
            gw.quiesce(Duration::from_millis(10)).await,
            Err(Error::ResourceExhausted(_))
        ));
        release.send(()).unwrap();
        gw.quiesce(Duration::from_secs(2)).await.unwrap();
        assert!(
            !reserved.load(Ordering::Acquire)
                && gw.blocking(|| Ok(())).await.is_err()
                && gw.acquire_worker(true).await.is_err()
        );
    }
}
