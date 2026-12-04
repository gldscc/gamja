mod outbox;
mod publication;
use super::{ClientConfig, Connection};
use crate::wire::{self, Encoder};
use contracts::{
    DecisionOutbox, MAX_DECISION_BATCH, MAX_OBJECT_BATCH, MetadataPort, NamespacePort,
    NamespacePublication,
};
use model::{
    CommittedObject, DatasetId, Error, NamespacePage, ObjectCondition, OperationCursor,
    OperationDecision, OperationId, PreparedReceipt, Result, UploadRequest,
};
use std::net::SocketAddr;

#[derive(Clone)]
pub struct MetadataClient {
    connection: Connection,
    capabilities: u8,
}
impl MetadataClient {
    /// Authenticate and negotiate optional ports with an already-running server.
    /// Recreate the client when replacing the server with a different backend composition.
    pub fn new(address: SocketAddr, token: impl Into<String>) -> Result<Self> {
        Self::with_config(ClientConfig::new(address, token))
    }
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        let connection = Connection::new(config)?;
        let capabilities = connection.call(Encoder::request(wire::CAPABILITIES), |d| {
            let flags = d.u8()?;
            if flags & !(wire::CAP_OUTBOX | wire::CAP_PUBLICATION) != 0 {
                return Err(Error::Corruption(
                    "unsupported Metadata RPC capabilities".into(),
                ));
            }
            Ok(flags)
        })?;
        Ok(Self {
            connection,
            capabilities,
        })
    }
}
impl MetadataPort for MetadataClient {
    fn decision_outbox(&self) -> Option<&dyn DecisionOutbox> {
        (self.capabilities & wire::CAP_OUTBOX != 0).then_some(self)
    }
    fn begin_upload(&self, request: &UploadRequest) -> Result<()> {
        let mut e = Encoder::request(wire::BEGIN);
        e.request_value(request)?;
        self.connection.call(e, |_| Ok(()))
    }
    fn commit_upload(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<CommittedObject> {
        let mut e = Encoder::request(wire::COMMIT);
        e.request_value(request)?;
        e.receipt(receipt);
        self.connection.call(e, |d| d.object())
    }
    fn abort_upload(
        &self,
        dataset: DatasetId,
        operation: OperationId,
    ) -> Result<OperationDecision> {
        let mut e = Encoder::request(wire::ABORT);
        e.dataset(dataset);
        e.operation(operation);
        self.connection.call(e, |d| d.decision())
    }
    fn decision(&self, dataset: DatasetId, operation: OperationId) -> Result<OperationDecision> {
        let mut e = Encoder::request(wire::DECISION);
        e.dataset(dataset);
        e.operation(operation);
        self.connection.call(e, |d| d.decision())
    }
    fn head(&self, dataset: DatasetId, key: &str) -> Result<CommittedObject> {
        let mut e = Encoder::request(wire::HEAD);
        e.dataset(dataset);
        e.string(key)?;
        self.connection.call(e, |d| d.object())
    }
    fn scan_decisions(
        &self,
        after: Option<OperationCursor>,
        limit: usize,
    ) -> Result<Vec<OperationDecision>> {
        if limit == 0 || limit > MAX_DECISION_BATCH {
            return Err(Error::InvalidArgument(
                "RPC decision batch must contain 1..=128 entries".into(),
            ));
        }
        let mut e = Encoder::request(wire::SCAN);
        e.u8(u8::from(after.is_some()));
        if let Some((dataset, operation)) = after {
            e.dataset(dataset);
            e.operation(operation)
        }
        e.u32(limit as u32);
        self.connection.call(e, |d| {
            let count = d.u32()? as usize;
            if count > limit {
                return Err(Error::Corruption(
                    "remote decision batch exceeds requested limit".into(),
                ));
            }
            let mut result = Vec::with_capacity(count);
            for _ in 0..count {
                result.push(d.decision()?)
            }
            Ok(result)
        })
    }
}
impl NamespacePort for MetadataClient {
    fn publication_metadata(&self) -> Option<&dyn NamespacePublication> {
        (self.capabilities & wire::CAP_PUBLICATION != 0).then_some(self)
    }
    fn commit_object(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<CommittedObject> {
        let mut e = Encoder::request(wire::COMMIT_OBJECT);
        e.request_value(request)?;
        e.receipt(receipt);
        e.condition(condition);
        e.metadata(metadata)?;
        self.connection.call(e, |d| d.object())
    }
    fn object_metadata(&self, dataset: DatasetId, operation: OperationId) -> Result<Vec<u8>> {
        let mut e = Encoder::request(wire::OBJECT_METADATA);
        e.dataset(dataset);
        e.operation(operation);
        self.connection.call(e, |d| d.metadata())
    }
    fn allocate_operation(&self, dataset: DatasetId) -> Result<OperationId> {
        let mut e = Encoder::request(wire::ALLOCATE);
        e.dataset(dataset);
        self.connection.call(e, |d| d.operation())
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let mut e = Encoder::request(wire::DELETE);
        e.dataset(dataset);
        e.string(key)?;
        e.condition(condition);
        self.connection.call(e, |_| Ok(()))
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<NamespacePage> {
        if limit == 0 || limit > MAX_OBJECT_BATCH {
            return Err(Error::InvalidArgument(
                "RPC object batch must contain 1..=128 entries".into(),
            ));
        }
        let mut e = Encoder::request(wire::LIST);
        e.dataset(dataset);
        e.string(prefix)?;
        e.optional_string(after)?;
        e.u32(limit as u32);
        self.connection.call(e, |d| {
            let page = d.page()?;
            if page.objects.len() > limit {
                return Err(Error::Corruption(
                    "remote object batch exceeds requested limit".into(),
                ));
            }
            Ok(page)
        })
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let mut e = Encoder::request(wire::RENAME);
        e.dataset(dataset);
        e.string(source)?;
        e.string(destination)?;
        self.connection.call(e, |_| Ok(()))
    }
}
