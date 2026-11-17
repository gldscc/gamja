#![allow(dead_code)] // Shared integration fixture; each test target uses a different subset.
use contracts::BlobPort;
use model::{
    CommittedObject, DatasetId, OperationDecision, OperationId, PreparedReceipt, Result,
    UploadRequest,
};
use pool::blob::{NativeBlob, PREFIX};
use std::{path::PathBuf, sync::Arc};
use volume::{Limits, Store, device::Group};

pub struct Fixture {
    pub _directory: tempfile::TempDir,
    pub path: PathBuf,
    pub store: Arc<Store>,
    pub blob: NativeBlob,
}
impl Fixture {
    pub fn new() -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("pool.img");
        let group = Group::create_image(&path, 512 * 1024 * 1024)?;
        let store = Arc::new(Store::new(group, Limits::default())?);
        let blob = NativeBlob::initialize(store.clone())?;
        Ok(Self {
            _directory: directory,
            path,
            store,
            blob,
        })
    }
}
pub fn receipt(blob: &NativeBlob, operation: u128, bytes: &[u8]) -> Result<PreparedReceipt> {
    blob.prepare(DatasetId(7), OperationId(operation), &mut &bytes[..])
}
pub fn read(blob: &NativeBlob, receipt: &PreparedReceipt) -> Result<Vec<u8>> {
    let mut result = Vec::new();
    blob.read_range(receipt, 0, receipt.logical_bytes, &mut result)?;
    Ok(result)
}
pub fn commit(receipt: &PreparedReceipt) -> OperationDecision {
    OperationDecision::Committed(CommittedObject {
        dataset_id: receipt.dataset_id,
        key: "file".into(),
        generation: 1,
        receipt: receipt.clone(),
    })
}
pub fn abort(operation: u128) -> OperationDecision {
    OperationDecision::Aborted(UploadRequest {
        dataset_id: DatasetId(7),
        operation_id: OperationId(operation),
        key: "file".into(),
        expected_generation: 0,
    })
}
pub fn key(tag: u8, dataset: DatasetId, suffix: &[u8]) -> Vec<u8> {
    let mut key = PREFIX.to_vec();
    key.push(tag);
    key.extend_from_slice(&dataset.0.to_be_bytes());
    key.extend_from_slice(suffix);
    key
}
