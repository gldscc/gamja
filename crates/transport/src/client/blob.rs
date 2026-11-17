use super::{ClientConfig, Connection};
use crate::wire::{self, Encoder};
use contracts::BlobPort;
use model::{DatasetId, Error, OperationDecision, OperationId, PreparedReceipt, Result};
use std::{
    io::{self, Read, Write},
    net::SocketAddr,
};

#[derive(Clone)]
pub struct BlobClient {
    connection: Connection,
}
impl BlobClient {
    pub fn new(address: SocketAddr, token: impl Into<String>) -> Result<Self> {
        Self::with_config(ClientConfig::new(address, token))
    }
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Ok(Self {
            connection: Connection::new(config)?,
        })
    }
}
impl BlobPort for BlobClient {
    fn prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let mut e = Encoder::request(wire::PREPARE);
        e.dataset(dataset);
        e.operation(operation);
        let prefix = e.finish()?;
        let mut limited = LimitRead {
            input,
            remaining: self.connection.config.max_stream_bytes,
            exceeded: false,
            hash: blake3::Hasher::new(),
        };
        let mut body = io::Cursor::new(prefix).chain(&mut limited);
        let response = self
            .connection
            .post("/v1/blob/prepare", ureq::SendBody::from_reader(&mut body));
        if limited.exceeded {
            return Err(Error::ResourceExhausted(
                "upload exceeds RPC client stream limit".into(),
            ));
        }
        let receipt = self.connection.decode(response?, |d| d.receipt())?;
        if receipt.dataset_id != dataset || receipt.operation_id != operation {
            return Err(Error::Corruption(
                "remote prepare receipt identity mismatch".into(),
            ));
        }
        if receipt.logical_bytes != self.connection.config.max_stream_bytes - limited.remaining
            || receipt.content_hash.0 != *limited.hash.finalize().as_bytes()
        {
            return Err(Error::Corruption(
                "remote receipt does not match uploaded stream".into(),
            ));
        }
        Ok(receipt)
    }
    fn read_range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        if length > self.connection.config.max_stream_bytes
            || offset
                .checked_add(length)
                .is_none_or(|end| end > receipt.logical_bytes)
        {
            return Err(Error::InvalidArgument("invalid RPC read range"));
        }
        let mut e = Encoder::request(wire::RANGE);
        e.receipt(receipt);
        e.u64(offset);
        e.u64(length);
        let response = self.connection.post("/v1/blob/read", e.finish()?)?;
        if !response.status().is_success() {
            return self.connection.decode(response, |_| {
                Err(Error::Corruption(
                    "unexpected successful error response".into(),
                ))
            });
        }
        wire::stream::decode(&mut response.into_body().into_reader(), length, output)
    }
    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        let mut e = Encoder::request(wire::APPLY);
        e.decision(decision)?;
        let response = self.connection.post("/v1/blob/apply", e.finish()?)?;
        self.connection.decode(response, |_| Ok(()))
    }
}
struct LimitRead<'a> {
    input: &'a mut dyn Read,
    remaining: u64,
    exceeded: bool,
    hash: blake3::Hasher,
}
impl Read for LimitRead<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut byte = [0];
            let count = self.input.read(&mut byte)?;
            if count != 0 {
                self.exceeded = true;
                return Err(io::Error::other("RPC stream limit exceeded"));
            }
            return Ok(0);
        }
        let maximum = buffer
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        let count = self.input.read(&mut buffer[..maximum])?;
        self.remaining -= count as u64;
        self.hash.update(&buffer[..count]);
        Ok(count)
    }
}
