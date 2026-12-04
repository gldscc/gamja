use super::HttpClientError;
use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use serde::de::DeserializeOwned;
use std::{
    io::{self, Read},
    sync::mpsc,
};

/// Buffered HTTP/1.1 response.
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl HttpResponse {
    pub fn json<T: DeserializeOwned>(&self) -> std::result::Result<T, HttpClientError> {
        serde_json::from_slice(&self.body)
            .map_err(|e| HttpClientError::Transport(format!("invalid JSON response: {e}")))
    }

    pub fn text(&self) -> std::result::Result<&str, HttpClientError> {
        std::str::from_utf8(&self.body)
            .map_err(|e| HttpClientError::Transport(format!("non-UTF-8 response body: {e}")))
    }
}

/// Synchronous `std::io::Read` handle over a streaming HTTP/1.1 response body (e.g. SSE).
pub struct HttpBlockingStream {
    pub status: StatusCode,
    pub headers: HeaderMap,
    rx: mpsc::Receiver<std::result::Result<Bytes, io::Error>>,
    current: Bytes,
    pos: usize,
    ended: bool,
}

impl HttpBlockingStream {
    pub(super) fn new(
        status: StatusCode,
        headers: HeaderMap,
        rx: mpsc::Receiver<std::result::Result<Bytes, io::Error>>,
    ) -> Self {
        Self {
            status,
            headers,
            rx,
            current: Bytes::new(),
            pos: 0,
            ended: false,
        }
    }
}

impl Read for HttpBlockingStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.ended {
            return Ok(0);
        }
        while self.pos >= self.current.len() {
            match self.rx.recv() {
                Ok(Ok(chunk)) if chunk.is_empty() => continue,
                Ok(Ok(chunk)) => {
                    self.current = chunk;
                    self.pos = 0;
                }
                Ok(Err(err)) => {
                    self.ended = true;
                    return Err(err);
                }
                Err(_) => {
                    self.ended = true;
                    return Ok(0);
                }
            }
        }
        let n = buf.len().min(self.current.len() - self.pos);
        buf[..n].copy_from_slice(&self.current[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
