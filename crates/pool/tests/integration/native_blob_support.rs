use contracts::{BlobPort, replication::ReplicaId};
use model::{
    CommittedObject, DatasetId, OperationDecision, OperationId, PreparedReceipt, Result,
    UploadRequest,
};
use pool::blob::{NativeBlob, PREFIX};
use replication::slab::{LocalTransport, SlabConfig, SlabFabric};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use volume::{Limits, Store, device::Group};

pub fn open_test_slab_fabric(store: &Arc<Store>, image_path: &Path) -> Result<Arc<SlabFabric>> {
    let mut root = image_path.as_os_str().to_os_string();
    root.push(".slab");
    let root = PathBuf::from(root);
    let transport = Arc::new(LocalTransport::open(&root)?);
    let replica = ReplicaId(store.id());
    let target = placement::replication::ReplicaTarget {
        replica,
        pool: model::hex::encode(&store.id()),
        node: "local".into(),
        zone: None,
        rack: None,
        backing_devices: Vec::new(),
        capacity_bytes: 32 << 20,
        unavailable_bytes: 0,
        weight: 1,
        media_class: placement::MediaClass::Nvme,
        tier_role: placement::TierRole::Hot,
        labels: Default::default(),
        primary_affinity: placement::default_primary_affinity(),
        draining: false,
        unhealthy: false,
    };
    let mut cfg = SlabConfig::new(vec![target]);
    cfg.fault_tolerance = 0;
    cfg.cache_budget_bytes = store.limits().cache_bytes;
    cfg.volume_store = Some(Arc::clone(store));
    cfg.meta_root = Some(root);
    Ok(Arc::new(SlabFabric::new(cfg, transport)?))
}

pub fn init_test_blob(store: Arc<Store>, image_path: &Path) -> Result<NativeBlob> {
    let fabric = open_test_slab_fabric(&store, image_path)?;
    NativeBlob::initialize_with_fabric(store, fabric)
}

pub fn open_test_blob(store: Arc<Store>, image_path: &Path) -> Result<NativeBlob> {
    let fabric = open_test_slab_fabric(&store, image_path)?;
    NativeBlob::open_with_fabric(store, fabric)
}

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
        let group = Group::create_image(&path, 32 << 20)?;
        let store = Arc::new(Store::new(group, Limits::default())?);
        let blob = init_test_blob(store.clone(), &path)?;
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
