use bytes::{Buf, Bytes};
use std::io::IoSlice;

/// A body chunk whose short wire header need not own or copy the payload.
pub(super) struct ResponseChunk {
    payload: Bytes,
    header: [u8; 5],
    offset: u8,
}

impl ResponseChunk {
    pub(super) fn with_header(header: [u8; 5], payload: Bytes) -> Self {
        Self {
            payload,
            header,
            offset: 0,
        }
    }

    fn pending_header(&self) -> &[u8] {
        &self.header[usize::from(self.offset)..]
    }
}

impl From<Bytes> for ResponseChunk {
    fn from(payload: Bytes) -> Self {
        Self {
            payload,
            header: [0; 5],
            offset: 5,
        }
    }
}

impl Buf for ResponseChunk {
    fn remaining(&self) -> usize {
        self.pending_header().len() + self.payload.len()
    }

    fn chunk(&self) -> &[u8] {
        let header = self.pending_header();
        if header.is_empty() {
            self.payload.chunk()
        } else {
            header
        }
    }

    fn advance(&mut self, count: usize) {
        let header = count.min(self.pending_header().len());
        self.offset += header as u8;
        self.payload.advance(count - header);
    }

    fn chunks_vectored<'a>(&'a self, dst: &mut [IoSlice<'a>]) -> usize {
        let header = self.pending_header();
        if dst.is_empty() || header.is_empty() {
            return self.payload.chunks_vectored(dst);
        }
        dst[0] = IoSlice::new(header);
        1 + self.payload.chunks_vectored(&mut dst[1..])
    }
}
