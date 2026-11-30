use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use model::{Error, Result};
use std::time::Duration;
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
                Some(Err(_)) => Some(Err(Error::InvalidArgument("incomplete RPC request body"))),
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => Some(Ok(data)),
                    Err(_) => Some(Err(Error::InvalidArgument("RPC trailers are unsupported"))),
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

pub(crate) async fn body(
    mut body: InboundBody,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if let InboundBody::Inline(slot) = &mut body {
        let data = slot.take().unwrap_or_default();
        if data.len() > limit {
            return Err(Error::ResourceExhausted(
                "RPC request body exceeds limit".into(),
            ));
        }
        return Ok(data.to_vec());
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let declared = body.size_hint_upper().and_then(|n| usize::try_from(n).ok());
    if declared.is_some_and(|bytes| bytes > limit) {
        return Err(Error::ResourceExhausted(
            "RPC request body exceeds limit".into(),
        ));
    }
    let limit = declared.unwrap_or(limit);
    let mut bytes = Vec::with_capacity(declared.unwrap_or(limit.min(4096)));
    while let Some(chunk) = tokio::time::timeout_at(deadline, body.next_chunk())
        .await
        .map_err(|_| Error::OutcomeUnknown("RPC request body timed out".into()))?
    {
        let data = chunk?;
        if data.len() > limit.saturating_sub(bytes.len()) {
            return Err(Error::ResourceExhausted(
                "RPC request body exceeds limit".into(),
            ));
        }
        let total = bytes.len() + data.len();
        if total > bytes.capacity() {
            let capacity = bytes.capacity().saturating_mul(2).clamp(total, limit);
            bytes
                .try_reserve_exact(capacity - bytes.len())
                .map_err(|_| Error::ResourceExhausted("RPC body allocation failed".into()))?;
        }
        bytes.extend_from_slice(&data);
    }
    Ok(bytes)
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
