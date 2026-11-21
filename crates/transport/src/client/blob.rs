use super::{ClientConfig, Connection};
use crate::wire::{self, Encoder};
use contracts::BlobPort;
use model::{DatasetId, Error, OperationDecision, OperationId, PreparedReceipt, Result};
use std::{
    io::{Read, Write},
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
        let (response, length, digest) =
            self.connection
                .upload("/v1/blob/prepare", e.finish()?, input)?;
        let receipt = self.connection.decode(response, |d| d.receipt())?;
        if receipt.dataset_id != dataset || receipt.operation_id != operation {
            return Err(Error::Corruption(
                "remote prepare receipt identity mismatch".into(),
            ));
        }
        if receipt.logical_bytes != length || receipt.content_hash.0 != digest {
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
