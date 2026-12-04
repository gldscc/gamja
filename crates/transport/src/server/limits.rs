use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use model::{Error, Result};
use std::time::Duration;
use streaming::http::BodyReadError;
use tokio::sync::mpsc;

pub(crate) const HEADER_BYTES: usize = 16 * 1024;
pub(crate) const HEADER_COUNT: usize = 16;

pub(crate) enum InboundBody {
    Hyper(Incoming),
    Inline(Option<Bytes>),
    Mux {
        declared_len: Option<u64>,
        rx: mpsc::Receiver<Result<Bytes>>,
        eof: bool,
    },
}

impl InboundBody {
    pub(crate) fn is_end_stream(&self) -> bool {
        match self {
            Self::Hyper(body) => body.is_end_stream(),
            Self::Inline(bytes) => bytes.as_ref().is_none_or(Bytes::is_empty),
            Self::Mux {
                declared_len, eof, ..
            } => *eof && declared_len.is_none_or(|n| n == 0),
        }
    }

    pub(crate) fn size_hint_upper(&self) -> Option<u64> {
        match self {
            Self::Hyper(body) => body.size_hint().upper(),
            Self::Inline(bytes) => Some(bytes.as_ref().map_or(0, |b| b.len() as u64)),
            Self::Mux { declared_len, .. } => *declared_len,
        }
    }

    pub(crate) async fn next_chunk(&mut self) -> Option<Result<Bytes>> {
        match self {
            Self::Hyper(body) => match body.frame().await {
                None => None,
                Some(Err(_)) => Some(Err(BodyReadError::StreamFailed.into())),
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => Some(Ok(data)),
                    Err(_) => Some(Err(Error::InvalidArgument(
                        "RPC trailers are unsupported".into(),
                    ))),
                },
            },
            Self::Inline(slot) => slot.take().filter(|data| !data.is_empty()).map(Ok),
            Self::Mux { rx, eof, .. } => {
                if *eof {
                    return None;
                }
                match rx.recv().await {
                    Some(item) => Some(item),
                    None => {
                        *eof = true;
                        None
                    }
                }
            }
        }
    }
}

/// Why an RPC request body could not be collected. The handler never ran in
/// either case, so every variant is a definite non-execution.
#[derive(Debug)]
pub(crate) enum BodyError {
    /// The body itself was refused: oversized, broken stream or deadline. The
    /// shared [`BodyReadError`] authority owns its status and domain kind.
    Read(BodyReadError),
    /// The transport delivered a typed failure for the body (a multiplexed
    /// upload error) or the buffer could not be allocated.
    Rejected(Error),
}

impl BodyError {
    /// HTTP status for an endpoint that answers a body failure directly.
    pub(crate) fn request_status(&self) -> u16 {
        match self {
            Self::Read(error) => error.request_status(),
            Self::Rejected(error) => error.kind().rpc_status(),
        }
    }
}

impl From<BodyReadError> for BodyError {
    fn from(error: BodyReadError) -> Self {
        Self::Read(error)
    }
}

impl From<BodyError> for Error {
    fn from(error: BodyError) -> Self {
        match error {
            BodyError::Read(error) => error.into(),
            BodyError::Rejected(error) => error,
        }
    }
}

/// Collect an [`InboundBody`] of at most `limit` bytes before `timeout`.
///
/// The single RPC request-body reader: a body that arrives in one frame is
/// returned without copying.
pub(crate) async fn read(
    mut body: InboundBody,
    limit: usize,
    timeout: Duration,
) -> std::result::Result<Bytes, BodyError> {
    if let InboundBody::Inline(slot) = &mut body {
        let bytes = slot.take().unwrap_or_default();
        if bytes.len() > limit {
            return Err(BodyReadError::TooLarge.into());
        }
        return Ok(bytes);
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let declared = body.size_hint_upper().and_then(|n| usize::try_from(n).ok());
    if declared.is_some_and(|bytes| bytes > limit) {
        return Err(BodyReadError::TooLarge.into());
    }
    let limit = declared.unwrap_or(limit);
    let mut first: Option<Bytes> = None;
    let mut acc: Option<Vec<u8>> = None;
    while let Some(chunk) = tokio::time::timeout_at(deadline, body.next_chunk())
        .await
        .map_err(|_| BodyReadError::TimedOut)?
    {
        let data = chunk.map_err(BodyError::Rejected)?;
        if data.is_empty() {
            continue;
        }
        if let Some(vec) = &mut acc {
            append_bounded_chunk(vec, &data, limit)?;
        } else if let Some(prev) = first.take() {
            let total = prev
                .len()
                .checked_add(data.len())
                .filter(|total| *total <= limit)
                .ok_or(BodyReadError::TooLarge)?;
            let mut vec = Vec::new();
            vec.try_reserve_exact(declared.unwrap_or(limit.min(4096)).max(total))
                .map_err(|_| allocation_failed())?;
            vec.extend_from_slice(&prev);
            vec.extend_from_slice(&data);
            acc = Some(vec);
        } else if data.len() > limit {
            return Err(BodyReadError::TooLarge.into());
        } else {
            first = Some(data);
        }
    }
    Ok(match acc {
        Some(vec) => Bytes::from(vec),
        None => first.unwrap_or_default(),
    })
}

/// [`read`] as an owned buffer, failing with the domain error.
pub(crate) async fn body(body: InboundBody, limit: usize, timeout: Duration) -> Result<Vec<u8>> {
    Ok(Vec::from(read(body, limit, timeout).await?))
}

/// [`read`] failing with the domain error.
pub(crate) async fn bytes(body: InboundBody, limit: usize, timeout: Duration) -> Result<Bytes> {
    Ok(read(body, limit, timeout).await?)
}

fn allocation_failed() -> BodyError {
    BodyError::Rejected(Error::ResourceExhausted(
        "RPC body allocation failed".into(),
    ))
}

fn append_bounded_chunk(
    vec: &mut Vec<u8>,
    data: &[u8],
    limit: usize,
) -> std::result::Result<(), BodyError> {
    if data.len() > limit.saturating_sub(vec.len()) {
        return Err(BodyReadError::TooLarge.into());
    }
    let total = vec.len() + data.len();
    if total > vec.capacity() {
        let capacity = vec.capacity().saturating_mul(2).clamp(total, limit);
        vec.try_reserve_exact(capacity - vec.len())
            .map_err(|_| allocation_failed())?;
    }
    vec.extend_from_slice(data);
    Ok(())
}

pub(crate) enum Input {
    Data(Bytes),
    End,
    Failed(std::io::ErrorKind),
}

pub(crate) struct InputReader {
    receiver: mpsc::Receiver<Input>,
    current: Bytes,
    position: usize,
    ended: bool,
}

impl InputReader {
    pub fn new(receiver: mpsc::Receiver<Input>) -> Self {
        Self {
            receiver,
            current: Bytes::new(),
            position: 0,
            ended: false,
        }
    }
}

impl std::io::Read for InputReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        while self.position == self.current.len() && !self.ended {
            match self.receiver.blocking_recv() {
                Some(Input::Data(bytes)) => {
                    self.current = bytes;
                    self.position = 0
                }
                Some(Input::End) => self.ended = true,
                Some(Input::Failed(kind)) => {
                    return Err(std::io::Error::new(kind, "RPC upload body failed"));
                }
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "RPC upload ended without EOF frame",
                    ));
                }
            }
        }
        let count = buffer.len().min(self.current.len() - self.position);
        buffer[..count].copy_from_slice(&self.current[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

pub(crate) async fn pump(
    mut body: InboundBody,
    sender: mpsc::Sender<Input>,
    limit: u64,
    timeout: Duration,
) {
    if let InboundBody::Inline(slot) = &mut body {
        if let Some(bytes) = slot.take()
            && !bytes.is_empty()
        {
            if bytes.len() as u64 > limit {
                let _ = sender
                    .send(Input::Failed(std::io::ErrorKind::FileTooLarge))
                    .await;
                return;
            }
            let mut offset = 0usize;
            while offset < bytes.len() {
                let end = (offset + crate::wire::FRAME_BYTES).min(bytes.len());
                if sender
                    .send(Input::Data(bytes.slice(offset..end)))
                    .await
                    .is_err()
                {
                    return;
                }
                offset = end;
            }
        }
        let _ = sender.send(Input::End).await;
        return;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut received = 0u64;
    loop {
        let chunk = tokio::time::timeout_at(deadline, body.next_chunk()).await;
        match chunk {
            Err(_) => {
                let _ = sender
                    .send(Input::Failed(std::io::ErrorKind::TimedOut))
                    .await;
                return;
            }
            Ok(None) => {
                let _ = sender.send(Input::End).await;
                return;
            }
            Ok(Some(Err(Error::ResourceExhausted(_)))) => {
                let _ = sender
                    .send(Input::Failed(std::io::ErrorKind::FileTooLarge))
                    .await;
                return;
            }
            Ok(Some(Err(Error::OutcomeUnknown(_)))) => {
                let _ = sender
                    .send(Input::Failed(std::io::ErrorKind::TimedOut))
                    .await;
                return;
            }
            Ok(Some(Err(_))) => {
                let _ = sender
                    .send(Input::Failed(std::io::ErrorKind::UnexpectedEof))
                    .await;
                return;
            }
            Ok(Some(Ok(bytes))) => {
                received = match received.checked_add(bytes.len() as u64) {
                    Some(n) if n <= limit => n,
                    _ => {
                        let _ = sender
                            .send(Input::Failed(std::io::ErrorKind::FileTooLarge))
                            .await;
                        return;
                    }
                };
                for chunk in bytes.chunks(crate::wire::FRAME_BYTES) {
                    if sender
                        .send(Input::Data(Bytes::copy_from_slice(chunk)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::ErrorKind;

    fn mux(declared_len: Option<u64>) -> (mpsc::Sender<Result<Bytes>>, InboundBody) {
        let (tx, rx) = mpsc::channel(4);
        (
            tx,
            InboundBody::Mux {
                declared_len,
                rx,
                eof: false,
            },
        )
    }

    #[tokio::test]
    async fn an_oversized_body_is_a_non_retryable_413() {
        let long = Duration::from_secs(5);
        for body in [
            InboundBody::Inline(Some(Bytes::from(vec![0; 65]))),
            mux(Some(65)).1,
        ] {
            let error = read(body, 64, long).await.expect_err("oversized");
            assert!(matches!(error, BodyError::Read(BodyReadError::TooLarge)));
            assert_eq!(error.request_status(), 413);
            assert_eq!(Error::from(error).kind(), ErrorKind::InvalidArgument);
        }
        let (tx, streamed) = mux(None);
        tx.send(Ok(Bytes::from(vec![1; 40]))).await.unwrap();
        tx.send(Ok(Bytes::from(vec![2; 40]))).await.unwrap();
        drop(tx);
        let error = super::body(streamed, 64, long)
            .await
            .expect_err("streamed oversize");
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        assert_eq!(error.message(), Some(BodyReadError::TooLarge.message()));
    }

    #[tokio::test]
    async fn a_stalled_body_is_a_definite_408_never_outcome_unknown() {
        let (_tx, body) = mux(None);
        let error = read(body, 64, Duration::from_millis(5))
            .await
            .expect_err("stalled");
        assert!(matches!(error, BodyError::Read(BodyReadError::TimedOut)));
        assert_eq!(error.request_status(), 408);
        let domain = Error::from(error);
        assert_eq!(domain.kind(), ErrorKind::ResourceExhausted);
        assert_ne!(domain.kind(), ErrorKind::OutcomeUnknown);
    }

    #[tokio::test]
    async fn a_typed_upload_failure_keeps_its_kind() {
        let (tx, body) = mux(None);
        tx.send(Err(Error::Unauthorized)).await.unwrap();
        let error = read(body, 64, Duration::from_secs(5))
            .await
            .expect_err("rejected upload");
        assert_eq!(error.request_status(), ErrorKind::Unauthorized.rpc_status());
        assert!(matches!(Error::from(error), Error::Unauthorized));
    }
}
