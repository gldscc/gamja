//! Bounded per-key concurrency gate for blocking CSI operations.
use crate::config;
use parking_lot::Mutex;
use std::{collections::HashSet, hash::Hash, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::{Response, Status};

pub(crate) type Reply<T> = Result<Response<T>, Status>;

pub(crate) const MAX_CONCURRENT_CSI_OPS: usize = 16;

/// Canonical per-volume gate key so mixed-case hex IDs serialize identically.
pub(crate) fn volume_key(volume_id: &str) -> String {
    config::identity(volume_id)
        .map(config::hex)
        .unwrap_or_else(|_| volume_id.to_owned())
}

pub(crate) struct KeyGuard<K: Eq + Hash> {
    key: Option<K>,
    in_flight: Arc<Mutex<HashSet<K>>>,
    // Dropped after `Drop::drop` removes `key`, so permit availability implies key release.
    _permit: OwnedSemaphorePermit,
}

impl<K: Eq + Hash> Drop for KeyGuard<K> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.in_flight.lock().remove(&key);
        }
    }
}

pub(crate) struct KeyedGate<K> {
    in_flight: Arc<Mutex<HashSet<K>>>,
    permits: Arc<Semaphore>,
}

impl<K> KeyedGate<K> {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    pub fn default_bounded() -> Self {
        Self::new(MAX_CONCURRENT_CSI_OPS)
    }
}

impl<K: Eq + Hash + Clone + Send + 'static> KeyedGate<K> {
    pub fn try_acquire(&self, key: K, busy: &'static str) -> Result<KeyGuard<K>, Status> {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::aborted(busy))?;
        let mut in_flight = self.in_flight.lock();
        if !in_flight.insert(key.clone()) {
            return Err(Status::aborted(busy));
        }
        Ok(KeyGuard {
            key: Some(key),
            in_flight: self.in_flight.clone(),
            _permit: permit,
        })
    }

    pub async fn run<U: Send + 'static>(
        &self,
        key: K,
        busy: &'static str,
        call: impl FnOnce() -> Result<U, Status> + Send + 'static,
    ) -> Reply<U> {
        let guard = self.try_acquire(key, busy)?;
        tokio::task::spawn_blocking(move || {
            // The operation owns per-key admission and global permit even if the RPC is cancelled.
            let _guard = guard;
            call()
        })
        .await
        .map_err(|_| Status::internal("CSI operation worker stopped"))?
        .map(Response::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    #[tokio::test]
    async fn distinct_keys_overlap_while_same_key_is_rejected() {
        let gate = Arc::new(KeyedGate::<String>::new(4));
        let barrier = Arc::new(Barrier::new(2));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (entered_a, wait_a) = tokio::sync::oneshot::channel();
        let (release_a, done_a) = std::sync::mpsc::channel();

        let g1 = gate.clone();
        let b1 = barrier.clone();
        let a1 = active.clone();
        let p1 = peak.clone();
        let task_a = tokio::spawn(async move {
            g1.run("vol-a".to_owned(), "busy", move || {
                let now = a1.fetch_add(1, Ordering::AcqRel) + 1;
                p1.fetch_max(now, Ordering::AcqRel);
                let _ = entered_a.send(());
                b1.wait();
                done_a.recv().unwrap();
                a1.fetch_sub(1, Ordering::AcqRel);
                Ok("a")
            })
            .await
        });

        wait_a.await.unwrap();
        let duplicate = gate.run("vol-a".to_owned(), "busy", || Ok("dup")).await;
        assert_eq!(duplicate.unwrap_err().code(), tonic::Code::Aborted);

        let g2 = gate.clone();
        let b2 = barrier.clone();
        let a2 = active.clone();
        let p2 = peak.clone();
        let task_b = tokio::spawn(async move {
            g2.run("vol-b".to_owned(), "busy", move || {
                let now = a2.fetch_add(1, Ordering::AcqRel) + 1;
                p2.fetch_max(now, Ordering::AcqRel);
                b2.wait();
                a2.fetch_sub(1, Ordering::AcqRel);
                Ok("b")
            })
            .await
        });

        assert_eq!(task_b.await.unwrap().unwrap().into_inner(), "b");
        release_a.send(()).unwrap();
        assert_eq!(task_a.await.unwrap().unwrap().into_inner(), "a");
        assert_eq!(peak.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn global_concurrency_bound_rejects_excess_keys() {
        let gate = Arc::new(KeyedGate::<String>::new(2));
        let _g1 = gate.try_acquire("vol-1".to_owned(), "busy").unwrap();
        let _g2 = gate.try_acquire("vol-2".to_owned(), "busy").unwrap();
        let err = gate.try_acquire("vol-3".to_owned(), "busy").err().unwrap();
        assert_eq!(err.code(), tonic::Code::Aborted);
        drop(_g1);
        assert!(gate.try_acquire("vol-3".to_owned(), "busy").is_ok());
    }

    #[tokio::test]
    async fn cancelled_request_keeps_per_key_admission_until_blocking_op_finishes() {
        let gate = Arc::new(KeyedGate::<String>::new(2));
        let completed = Arc::new(AtomicUsize::new(0));
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, done) = std::sync::mpsc::channel();

        let worker = gate.clone();
        let done_flag = completed.clone();
        let caller = tokio::spawn(async move {
            worker
                .run("vol-a".to_owned(), "busy", move || {
                    entered.send(()).unwrap();
                    done.recv().unwrap();
                    done_flag.store(1, Ordering::Release);
                    Ok(())
                })
                .await
        });
        started.await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());

        // Same key remains rejected while the cancelled blocking task is still running.
        let rejected = gate.run("vol-a".to_owned(), "busy", || Ok(())).await;
        assert_eq!(rejected.unwrap_err().code(), tonic::Code::Aborted);

        // Unrelated key still executes concurrently.
        let other = gate.run("vol-b".to_owned(), "busy", || Ok(42)).await;
        assert_eq!(other.unwrap().into_inner(), 42);

        release.send(()).unwrap();
        // Wait for all permits to drain; key removal happens before permit release.
        let _all = gate.permits.acquire_many(2).await.unwrap();
        drop(_all);
        assert_eq!(completed.load(Ordering::Acquire), 1);
        assert_eq!(
            gate.run("vol-a".to_owned(), "busy", || Ok(7))
                .await
                .unwrap()
                .into_inner(),
            7
        );
    }

    #[tokio::test]
    async fn panicking_operation_releases_key_and_permit() {
        let gate = KeyedGate::<String>::new(1);
        let err = gate
            .run("vol-panic".to_owned(), "busy", || -> Result<(), Status> {
                panic!("simulated worker panic")
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert_eq!(
            gate.run("vol-panic".to_owned(), "busy", || Ok(9))
                .await
                .unwrap()
                .into_inner(),
            9
        );
    }
}
