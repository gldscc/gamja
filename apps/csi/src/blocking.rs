//! One in-flight blocking operation per CSI service.
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;
use tonic::{Response, Status};

pub(crate) type Reply<T> = Result<Response<T>, Status>;

pub(crate) struct Serial<T> {
    state: Arc<Mutex<T>>,
    gate: Arc<Semaphore>,
}

impl<T: Send + 'static> Serial<T> {
    pub fn new(state: T) -> Self {
        Self {
            state: Arc::new(Mutex::new(state)),
            gate: Arc::new(Semaphore::new(1)),
        }
    }

    pub async fn run<U: Send + 'static>(
        &self,
        busy: &'static str,
        call: impl FnOnce(&mut T) -> Result<U, Status> + Send + 'static,
    ) -> Reply<U> {
        let permit = self
            .gate
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::aborted(busy))?;
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            // The operation owns admission even if the RPC that started it is cancelled.
            let _permit = permit;
            let mut state = state
                .lock()
                .map_err(|_| Status::internal("CSI state lock poisoned"))?;
            call(&mut state)
        })
        .await
        .map_err(|_| Status::internal("CSI operation worker stopped"))?
        .map(Response::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_request_keeps_admission_until_the_blocking_operation_finishes() {
        let state = Arc::new(Serial::new(0));
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, done) = std::sync::mpsc::channel();
        let worker = state.clone();
        let caller = tokio::spawn(async move {
            worker
                .run("busy", move |value| {
                    entered.send(()).unwrap();
                    done.recv().unwrap();
                    *value = 1;
                    Ok(())
                })
                .await
        });
        started.await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        let rejected = state.run("busy", |_| Ok(())).await;
        release.send(()).unwrap();
        assert_eq!(rejected.unwrap_err().code(), tonic::Code::Aborted);
        drop(state.gate.acquire().await.unwrap());
        assert_eq!(
            state
                .run("busy", |value| Ok(*value))
                .await
                .unwrap()
                .into_inner(),
            1
        );
    }
}
