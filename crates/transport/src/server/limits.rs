use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use model::{Error, Result};
use std::time::Duration;

pub(crate) const HEADER_BYTES: usize = 16 * 1024;
pub(crate) const HEADER_COUNT: usize = 16;
pub(crate) async fn body(mut body: Incoming, limit: usize, timeout: Duration) -> Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let declared = body
        .size_hint()
        .upper()
        .and_then(|n| usize::try_from(n).ok());
    if declared.is_some_and(|bytes| bytes > limit) {
        return Err(Error::ResourceExhausted(
            "RPC request body exceeds limit".into(),
        ));
    }
    let limit = declared.unwrap_or(limit);
    let mut bytes = Vec::with_capacity(declared.unwrap_or(limit.min(4096)));
    while let Some(frame) = tokio::time::timeout_at(deadline, body.frame())
        .await
        .map_err(|_| Error::OutcomeUnknown("RPC request body timed out".into()))?
    {
        let frame = frame.map_err(|_| Error::InvalidArgument("incomplete RPC request body"))?;
        if let Ok(data) = frame.into_data() {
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
        } else {
            return Err(Error::InvalidArgument("RPC trailers are unsupported"));
        }
    }
    Ok(bytes)
}

pub(crate) enum Input {
    Data(Bytes),
    End,
    Failed(std::io::ErrorKind),
}
pub(crate) struct InputReader {
    receiver: tokio::sync::mpsc::Receiver<Input>,
    current: Bytes,
    position: usize,
    ended: bool,
}
impl InputReader {
    pub fn new(receiver: tokio::sync::mpsc::Receiver<Input>) -> Self {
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
    mut body: Incoming,
    sender: tokio::sync::mpsc::Sender<Input>,
    limit: u64,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut received = 0u64;
    loop {
        let frame = tokio::time::timeout_at(deadline, body.frame()).await;
        match frame {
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
            Ok(Some(Err(_))) => {
                let _ = sender
                    .send(Input::Failed(std::io::ErrorKind::UnexpectedEof))
                    .await;
                return;
            }
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(bytes) => {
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
                Err(_) => {
                    let _ = sender
                        .send(Input::Failed(std::io::ErrorKind::InvalidData))
                        .await;
                    return;
                }
            },
        }
    }
}
