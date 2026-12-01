//! RPC request admission, credit/memory reservation, and bounded inbound body preparation.

use crate::{
    server::{
        ServerState,
        limits::{self, InboundBody},
    },
    wire,
};
use bytes::Bytes;
use model::{
    Error, Result,
    io::{
        Class,
        trace::{self, Operation, Stage, Trace},
    },
};
use std::sync::Arc;
use tokio::sync::OwnedSemaphorePermit;

pub(crate) struct Work {
    _worker: OwnedSemaphorePermit,
    credit: Option<contracts::admission::Credit>,
    memory: Vec<Box<dyn Send + Sync>>,
    bytes: usize,
    pub(super) class: Class,
    pub(in crate::server) trace: Option<Arc<Trace>>,
}

impl Work {
    pub(crate) fn extend(&mut self, state: &ServerState, bytes: usize) -> Result<()> {
        let delta = bytes.saturating_sub(self.bytes);
        if delta == 0 {
            return Ok(());
        }
        if let Some(credit) = &mut self.credit {
            credit.extend_bytes(bytes)?;
        }
        if let Some(reserve) = &state.config.memory_reserve {
            self.memory.push(reserve(delta)?);
        }
        self.bytes = bytes;
        Ok(())
    }
}

pub(crate) async fn admit_class(state: &ServerState, class: Class, bytes: usize) -> Result<Work> {
    let trace = Trace::begin(class, Operation::Other);
    let deadline = tokio::time::Instant::now() + state.config.request_timeout;
    let credit = match &state.config.node_credits {
        Some(credits) => Some(
            credits
                .acquire_async(class, bytes, deadline)
                .await?
                .observe(trace.as_ref()),
        ),
        None => None,
    };
    if let Some(trace) = &trace {
        trace.mark(Stage::BytesAdmitted);
        trace.mark(Stage::Admitted);
    }
    let worker = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::ResourceExhausted("RPC workers are busy".into()))?;
    let memory = state
        .config
        .memory_reserve
        .as_ref()
        .map(|reserve| reserve(bytes))
        .transpose()?;
    Ok(Work {
        _worker: worker,
        credit,
        memory: memory.into_iter().collect(),
        bytes,
        class,
        trace,
    })
}

pub(in crate::server) struct PreparedMessage {
    permit: Work,
    queued: Option<trace::Span>,
}

impl PreparedMessage {
    pub(in crate::server) fn new(permit: Work) -> Self {
        let queued = permit
            .trace
            .as_ref()
            .map(|trace| trace.span(Stage::StorageQueue));
        Self { permit, queued }
    }

    pub(in crate::server) fn trace(&self) -> Option<&Arc<Trace>> {
        self.permit.trace.as_ref()
    }

    pub(in crate::server) fn observe_worker_start(&mut self) {
        let first = self.queued.take().is_some();
        if let Some(trace) = self.trace()
            && first
        {
            trace.mark(Stage::WorkerStart);
        }
    }

    pub(in crate::server) fn observe_worker_done(&self) {
        if let Some(trace) = self.trace() {
            trace.mark(Stage::WorkerDone);
        }
    }

    pub(in crate::server) fn execute<T>(&mut self, dispatch: impl FnOnce() -> T) -> T {
        self.observe_worker_start();
        let result = trace::with_trace(self.permit.trace.clone(), || {
            let _storage = self.trace().map(|trace| trace.span(Stage::Storage));
            model::io::with_class(self.permit.class, dispatch)
        });
        self.observe_worker_done();
        result
    }
}

pub(in crate::server) async fn prepare_message_bytes(
    body: InboundBody,
    state: &ServerState,
    class: Class,
    max_bytes: usize,
) -> Result<(PreparedMessage, Bytes)> {
    let charged = body
        .size_hint_upper()
        .unwrap_or(max_bytes as u64)
        .min(max_bytes as u64) as usize;
    let permit = admit_class(state, class, charged).await?;
    let bytes = read_body_bytes(body, max_bytes, state.config.request_timeout).await?;
    if let Some(trace) = &permit.trace {
        trace.mark(Stage::BodyReady);
    }
    Ok((PreparedMessage::new(permit), bytes))
}

/// Collect an [`InboundBody`] as [`Bytes`] without copying when it arrives in a single frame.
async fn read_body_bytes(
    mut body: InboundBody,
    limit: usize,
    timeout: std::time::Duration,
) -> Result<Bytes> {
    if let InboundBody::Inline(slot) = &mut body {
        let bytes = slot.take().unwrap_or_default();
        if bytes.len() > limit {
            return Err(Error::ResourceExhausted(
                "RPC request body exceeds limit".into(),
            ));
        }
        return Ok(bytes);
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let declared = body.size_hint_upper().and_then(|n| usize::try_from(n).ok());
    if declared.is_some_and(|bytes| bytes > limit) {
        return Err(Error::ResourceExhausted(
            "RPC request body exceeds limit".into(),
        ));
    }
    let limit = declared.unwrap_or(limit);
    let mut first: Option<Bytes> = None;
    let mut acc: Option<Vec<u8>> = None;
    while let Some(chunk) = tokio::time::timeout_at(deadline, body.next_chunk())
        .await
        .map_err(|_| Error::OutcomeUnknown("RPC request body timed out".into()))?
    {
        let data = chunk?;
        if data.is_empty() {
            continue;
        }
        if let Some(vec) = &mut acc {
            append_bounded_chunk(vec, &data, limit)?;
        } else if let Some(prev) = first.take() {
            let total = prev
                .len()
                .checked_add(data.len())
                .ok_or_else(|| Error::ResourceExhausted("RPC request body exceeds limit".into()))?;
            if total > limit {
                return Err(Error::ResourceExhausted(
                    "RPC request body exceeds limit".into(),
                ));
            }
            let mut vec = Vec::with_capacity(declared.unwrap_or(limit.min(4096)).max(total));
            vec.extend_from_slice(&prev);
            vec.extend_from_slice(&data);
            acc = Some(vec);
        } else if data.len() > limit {
            return Err(Error::ResourceExhausted(
                "RPC request body exceeds limit".into(),
            ));
        } else {
            first = Some(data);
        }
    }
    if let Some(vec) = acc {
        Ok(Bytes::from(vec))
    } else {
        Ok(first.unwrap_or_default())
    }
}

fn append_bounded_chunk(vec: &mut Vec<u8>, data: &[u8], limit: usize) -> Result<()> {
    if data.len() > limit.saturating_sub(vec.len()) {
        return Err(Error::ResourceExhausted(
            "RPC request body exceeds limit".into(),
        ));
    }
    let total = vec.len() + data.len();
    if total > vec.capacity() {
        let capacity = vec.capacity().saturating_mul(2).clamp(total, limit);
        vec.try_reserve_exact(capacity - vec.len())
            .map_err(|_| Error::ResourceExhausted("RPC body allocation failed".into()))?;
    }
    vec.extend_from_slice(data);
    Ok(())
}

pub(in crate::server) async fn prepare_message_class(
    body: InboundBody,
    state: &ServerState,
    class: Class,
) -> Result<(PreparedMessage, Vec<u8>)> {
    prepare_message_bounded(body, state, class, wire::MAX_MESSAGE).await
}

pub(in crate::server) async fn prepare_message_bounded(
    body: InboundBody,
    state: &ServerState,
    class: Class,
    max_bytes: usize,
) -> Result<(PreparedMessage, Vec<u8>)> {
    let charged = body
        .size_hint_upper()
        .unwrap_or(max_bytes as u64)
        .min(max_bytes as u64) as usize;
    let permit = admit_class(state, class, charged).await?;
    let bytes = limits::body(body, max_bytes, state.config.request_timeout).await?;
    if let Some(trace) = &permit.trace {
        trace.mark(Stage::BodyReady);
    }
    Ok((PreparedMessage::new(permit), bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn read_body_bytes_inline_mux_zero_copy_and_limits() {
        let t = Duration::from_secs(2);
        let (_, rx0) = mpsc::channel(1);
        assert!(
            read_body_bytes(
                InboundBody::Mux {
                    declared_len: Some(0),
                    rx: rx0,
                    eof: true
                },
                1024,
                t
            )
            .await
            .unwrap()
            .is_empty()
        );

        let orig = Bytes::from(vec![0xAB; 4096]);
        let ptr = orig.as_ptr();
        let (tx1, rx1) = mpsc::channel(2);
        tx1.send(Ok(orig)).await.unwrap();
        drop(tx1);
        let single = read_body_bytes(
            InboundBody::Mux {
                declared_len: Some(4096),
                rx: rx1,
                eof: false,
            },
            8192,
            t,
        )
        .await
        .unwrap();
        assert_eq!((single.len(), single.as_ptr()), (4096, ptr));

        let (tx2, rx2) = mpsc::channel(4);
        for s in [&b""[..], b"hello ", b"world!"] {
            tx2.send(Ok(Bytes::from_static(s))).await.unwrap();
        }
        drop(tx2);
        assert_eq!(
            read_body_bytes(
                InboundBody::Mux {
                    declared_len: None,
                    rx: rx2,
                    eof: false
                },
                64,
                t
            )
            .await
            .unwrap(),
            b"hello world!"[..]
        );

        let (tx3, rx3) = mpsc::channel(2);
        tx3.send(Ok(Bytes::from(vec![1; 32]))).await.unwrap();
        tx3.send(Ok(Bytes::from(vec![2; 33]))).await.unwrap();
        drop(tx3);
        assert!(matches!(
            read_body_bytes(
                InboundBody::Mux {
                    declared_len: None,
                    rx: rx3,
                    eof: false
                },
                64,
                t
            )
            .await,
            Err(Error::ResourceExhausted(_))
        ));

        for empty in [
            InboundBody::Inline(None),
            InboundBody::Inline(Some(Bytes::new())),
        ] {
            assert!(empty.is_end_stream() && empty.size_hint_upper() == Some(0));
            assert!(read_body_bytes(empty, 64, t).await.unwrap().is_empty());
        }
        let orig2 = Bytes::from(vec![0x5A; 2048]);
        let ptr2 = orig2.as_ptr();
        let inl = InboundBody::Inline(Some(orig2));
        assert!(!inl.is_end_stream() && inl.size_hint_upper() == Some(2048));
        let col = read_body_bytes(inl, 4096, t).await.unwrap();
        assert_eq!((col.len(), col.as_ptr()), (2048, ptr2));
        assert!(matches!(
            read_body_bytes(InboundBody::Inline(Some(Bytes::from(vec![1; 65]))), 64, t).await,
            Err(Error::ResourceExhausted(_))
        ));

        let (tx, rx) = mpsc::channel(4);
        let rdr = tokio::task::spawn_blocking(move || {
            let (mut r, mut out) = (limits::InputReader::new(rx), Vec::new());
            std::io::Read::read_to_end(&mut r, &mut out).unwrap();
            out
        });
        limits::pump(
            InboundBody::Inline(Some(Bytes::from_static(b"inline-pump"))),
            tx,
            64,
            t,
        )
        .await;
        assert_eq!(rdr.await.unwrap(), b"inline-pump");
    }

    #[tokio::test]
    async fn credits_async_waiter_wakes_on_drop_and_tracks_wait_ns() {
        let credits = contracts::admission::Credits::new(1, 1024, 1024, [false; 3]).unwrap();
        let held = credits.acquire(Class::S3, 1, 1024).unwrap();
        assert_eq!(
            credits.stats().classes[Class::S3 as usize].admission_wait_ns,
            0
        );
        assert!(matches!(
            credits
                .acquire_async(
                    Class::S3,
                    512,
                    tokio::time::Instant::now() + Duration::from_millis(10)
                )
                .await,
            Err(Error::ResourceExhausted(_))
        ));
        let after_to = credits.stats().classes[Class::S3 as usize];
        assert!(after_to.denied == 1 && after_to.admission_wait_ns > 0);
        let cw = credits.clone();
        let w = tokio::spawn(async move {
            cw.acquire_async(
                Class::S3,
                512,
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        drop(held);
        let _g = w.await.unwrap().unwrap();
        let after = credits.stats().classes[Class::S3 as usize];
        assert!(after.accepted == 2 && after.admission_wait_ns > after_to.admission_wait_ns);
    }
}
